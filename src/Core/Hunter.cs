using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using System.Xml;
using Microsoft.Win32;

namespace Gutiti
{
    /// <summary>
    /// GUTITI HUNTER ENGINE — cacería de amenazas por comportamiento y evidencia técnica.
    /// Cada módulo piensa como un atacante: "¿dónde me escondería yo para sobrevivir a un reinicio o a un formateo?"
    /// </summary>
    public class Hunter
    {
        readonly Action<string, LogKind> log;
        readonly Action<string, int, int> progress;
        List<Finding> list;
        public static List<string> SystemInfo = new List<string>();
        public static DateTime LastRun;

        public Hunter(Action<string, LogKind> log, Action<string, int, int> progress)
        {
            this.log = log; this.progress = progress;
        }

        void L(string s, LogKind k) { if (log != null) log(s, k); }
        void L(string s) { L(s, LogKind.Normal); }

        /// <summary>
        /// Acciones que Gutiti puede marcar solas: todas reversibles desde la cuarentena.
        /// Cerrar procesos, deshabilitar servicios/drivers, desinstalar o tocar la red SIEMPRE las decide la persona.
        /// </summary>
        static readonly HashSet<Fix> AutoFix = new HashSet<Fix> { Fix.RegValue, Fix.Task, Fix.File, Fix.Wmi, Fix.DefExclusion, Fix.DefThreat, Fix.DefEnable, Fix.RegSet };

        Finding Add(Sev sev, string cat, string title, string detail, string path, Fix fix, params string[] data)
        {
            var f = new Finding();
            f.Severity = sev; f.Category = cat; f.Title = title ?? ""; f.Detail = detail ?? ""; f.Path = path ?? "";
            f.FixKind = fix; f.Data = data ?? new string[0];
            f.Selected = sev == Sev.Critico && AutoFix.Contains(fix);
            list.Add(f);
            if (sev >= Sev.Medio)
                L(string.Format("   [{0}] {1}: {2}", Theme.SevName(sev), cat, f.Title), sev >= Sev.Alto ? LogKind.Bad : LogKind.Warn);
            return f;
        }

        Finding AddAssessed(Assessment a, string cat, string title, string extra, Fix fix, params string[] data)
        {
            string detail = a.Reason + (string.IsNullOrEmpty(extra) ? "" : "\n" + extra);
            if (a.Techniques.Count > 0) detail += "\nMITRE ATT&CK: " + string.Join(" · ", a.Techniques.Distinct());
            var f = Add(a.Sev, cat, title, detail, a.File, fix, data);
            if (a.Sev >= Sev.Alto && !string.IsNullOrEmpty(a.Payload) && Safety.CanQuarantine(a.Payload)) f.QuarantineFile = a.Payload;
            return f;
        }

        public List<Finding> Run()
        {
            list = new List<Finding>();
            SystemInfo = new List<string>();
            Shell.CancelRequested = false;
            var steps = new List<KeyValuePair<string, Action>> {
                new KeyValuePair<string, Action>("Reconocimiento del sistema", SysRecon),
                new KeyValuePair<string, Action>("Motor Microsoft Defender: estado, exclusiones y amenazas", DefenderIntel),
                new KeyValuePair<string, Action>("Persistencia en el registro (Run, RunOnce, Active Setup)", RunKeys),
                new KeyValuePair<string, Action>("Carpetas de inicio", StartupFolders),
                new KeyValuePair<string, Action>("Tareas programadas", Tasks),
                new KeyValuePair<string, Action>("Servicios desconocidos", Services),
                new KeyValuePair<string, Action>("Drivers (controladores) del kernel", Drivers),
                new KeyValuePair<string, Action>("Procesos: suplantación, árbol padre-hijo y ocultos", Processes),
                new KeyValuePair<string, Action>("DLL sospechosas cargadas (secuestro / sideloading)", Dlls),
                new KeyValuePair<string, Action>("Consumo de CPU (criptomineros)", CpuHogs),
                new KeyValuePair<string, Action>("Comunicaciones de red", Network),
                new KeyValuePair<string, Action>("Persistencia WMI (sin archivos)", Wmi),
                new KeyValuePair<string, Action>("Secuestros del sistema (IFEO, Winlogon, AppInit, LSA, COM)", Hijacks),
                new KeyValuePair<string, Action>("Protecciones desactivadas (Firewall, UAC, SmartScreen)", Protections),
                new KeyValuePair<string, Action>("Red: hosts, proxy y DNS", NetConfig),
                new KeyValuePair<string, Action>("Navegadores: políticas, extensiones y notificaciones", Browsers),
                new KeyValuePair<string, Action>("Accesos directos secuestrados", Shortcuts),
                new KeyValuePair<string, Action>("Programas instalados y adware", Programs),
                new KeyValuePair<string, Action>("Ejecutables ocultos en carpetas de usuario", LooseFiles),
                new KeyValuePair<string, Action>("Rastro de descargas (cómo llegó la amenaza)", Downloads),
                new KeyValuePair<string, Action>("Indicios de ransomware", Ransomware),
                new KeyValuePair<string, Action>("Unidades, particiones y USB (reinfección)", DrivesCheck)
            };
            for (int i = 0; i < steps.Count; i++)
            {
                if (Shell.CancelRequested) { L("Revisión detenida por el usuario.", LogKind.Warn); break; }
                if (progress != null) progress(steps[i].Key, i + 1, steps.Count);
                L("» [" + (i + 1) + "/" + steps.Count + "] " + steps[i].Key, LogKind.Accent);
                int before = list.Count;
                var sw = Stopwatch.StartNew();
                try { steps[i].Value(); }
                catch (Exception ex) { L("   ! error en este módulo: " + ex.Message, LogKind.Warn); }
                int added = list.Count - before;
                L(string.Format("   {0} elemento(s) revisado(s) · {1:0.0}s", added, sw.Elapsed.TotalSeconds), LogKind.Dim);
            }
            Correlate();
            LastRun = DateTime.Now;
            return list;
        }

        // ═════════════════════════ 1. Reconocimiento ═════════════════════════
        void SysRecon()
        {
            using (var s = new ManagementObjectSearcher("SELECT Caption,Version,InstallDate,LastBootUpTime,CSName FROM Win32_OperatingSystem"))
                foreach (ManagementObject o in s.Get())
                {
                    string cap = Convert.ToString(o["Caption"]), ver = Convert.ToString(o["Version"]);
                    DateTime inst = ManagementDateTimeConverter.ToDateTime(Convert.ToString(o["InstallDate"]));
                    DateTime boot = ManagementDateTimeConverter.ToDateTime(Convert.ToString(o["LastBootUpTime"]));
                    int days = (int)(DateTime.Now - inst).TotalDays;
                    SystemInfo.Add("Equipo: " + Convert.ToString(o["CSName"]));
                    SystemInfo.Add("Sistema: " + cap + " (" + ver + ")");
                    SystemInfo.Add("Windows instalado: " + inst.ToString("dd/MM/yyyy HH:mm") + " (hace " + days + " días)");
                    SystemInfo.Add("Último arranque: " + boot.ToString("dd/MM/yyyy HH:mm"));
                    Add(Sev.Info, "Sistema", "Windows instalado el " + inst.ToString("dd/MM/yyyy") + " (hace " + days + " días)",
                        cap + " " + ver + "\nSi el equipo se 'formateó' hace poco y esta fecha es más antigua, el formateo NO fue una instalación limpia " +
                        "(por ejemplo 'Restablecer este PC conservando archivos'), y el malware pudo sobrevivir en los datos conservados.", "", Fix.None);
                }
            object sb = Reg.Get("HKLM", "64", @"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled");
            bool secure = sb != null && Convert.ToInt32(sb) == 1;
            SystemInfo.Add("Secure Boot: " + (secure ? "activado" : "desactivado / no soportado"));
            if (!secure)
                Add(Sev.Bajo, "Integridad", "Secure Boot desactivado",
                    "Con Secure Boot apagado un bootkit podría cargarse antes que Windows y sobrevivir a un formateo. Se activa desde la BIOS/UEFI (no desde Windows).", "", Fix.Manual)
                    .Manual = "Secure Boot: entra a la BIOS/UEFI al encender (F2/Supr/F10) → Boot/Security → Secure Boot = Enabled.";
            object hv = Reg.Get("HKLM", "64", @"SYSTEM\CurrentControlSet\Control\CI\Config", "VulnerableDriverBlocklistEnable");
            if (hv != null && Convert.ToInt32(hv) == 0)
                Add(Sev.Medio, "Integridad", "Lista de bloqueo de drivers vulnerables DESACTIVADA",
                    "Windows bloquea drivers con vulnerabilidades conocidas que el malware usa para apagar antivirus (técnica BYOVD). Está apagada.",
                    "", Fix.RegSet, "HKLM", "64", @"SYSTEM\CurrentControlSet\Control\CI\Config", "VulnerableDriverBlocklistEnable", "1", "dword");
            SystemInfo.Add("Administrador: " + (Safety.IsAdmin ? "sí" : "NO"));
            SystemInfo.Add("Usuario: " + Environment.UserName);
        }

        // ═════════════════════════ 2. Defender ═════════════════════════
        void DefenderIntel()
        {
            var st = Defender.Status();
            if (!st.Available)
            {
                Add(st.OtherAv.Count > 0 ? Sev.Medio : Sev.Critico, "Defender", "Microsoft Defender no responde",
                    "No se pudo consultar Defender (" + st.Error + ")." + (st.OtherAv.Count > 0 ? " Antivirus registrado: " + string.Join(", ", st.OtherAv) : " No hay otro antivirus registrado: el equipo está desprotegido."),
                    "", Fix.DefEnable);
            }
            else
            {
                SystemInfo.Add("Defender: " + (st.RealTime ? "tiempo real ACTIVO" : "tiempo real APAGADO") + " · firmas de hace " + st.SignatureAge + " día(s) · motor " + st.EngineVersion);
                if (!st.RealTime || !st.AntivirusEnabled)
                {
                    bool passive = st.OtherAv.Count > 0;
                    string pup = passive ? Pup.Match(string.Join(" ", st.OtherAv)) : null;
                    Add(passive && pup == null ? Sev.Medio : Sev.Critico, "Defender", "Protección en tiempo real APAGADA",
                        passive ? "Hay otro antivirus registrado (" + string.Join(", ", st.OtherAv) + "). " + (pup != null ? "¡Ese 'antivirus' es software no deseado conocido!" : "Si no lo instalaste tú, es sospechoso.")
                                : "El malware suele apagar Defender para trabajar tranquilo (T1562.001 Impair Defenses).", "", Fix.DefEnable);
                }
                if (st.SignatureAge > 3)
                    Add(Sev.Medio, "Defender", "Firmas de Defender desactualizadas (" + st.SignatureAge + " días)", "Las escaneos de DEEP SCAN actualizan las firmas primero.", "", Fix.None);
                if (!st.Tamper)
                    Add(Sev.Bajo, "Defender", "Protección contra alteraciones desactivada",
                        "Tamper Protection impide que el malware apague Defender. Actívala en Seguridad de Windows → Protección contra virus → Administrar configuración.", "", Fix.Manual)
                        .Manual = "Seguridad de Windows → Protección antivirus y contra amenazas → Administrar configuración → Protección contra alteraciones = Activado.";
                foreach (var av in st.OtherAv)
                {
                    string pup = Pup.Match(av);
                    Add(pup != null ? Sev.Alto : Sev.Info, "Defender", "Antivirus registrado: " + av,
                        pup != null ? "Es un 'antivirus' falso / software no deseado conocido (" + pup + ")." : "Otro producto de seguridad registrado en Windows.", "", pup != null ? Fix.Manual : Fix.None)
                        .Manual = pup != null ? "Desinstala '" + av + "' desde Configuración → Aplicaciones." : null;
                }
            }

            // Políticas que apagan Defender (T1562.001)
            string pol = @"SOFTWARE\Policies\Microsoft\Windows Defender";
            foreach (var v in Defs.Get("defender.policy")) CheckPolicy(pol, v);
            foreach (var v in Defs.Get("defender.rtp")) CheckPolicy(pol + @"\Real-Time Protection", v);
            CheckPolicy(pol + @"\Spynet", "SpynetReporting", 0);
            foreach (var sub in new[] { "Paths", "Processes", "Extensions", "IpAddresses" })
            {
                using (var k = Reg.Open("HKLM", "64", pol + @"\Exclusions\" + sub))
                    if (k != null)
                        foreach (var n in k.GetValueNames())
                            Add(Sev.Alto, "Defender", "Exclusión por política: " + n,
                                "Una política de grupo impide que Defender revise '" + n + "'. El malware se auto-excluye así para ser invisible.",
                                n, Fix.RegValue, "HKLM", "64", pol + @"\Exclusions\" + sub, n);
            }

            if (!st.Available) return;
            // Exclusiones locales
            try
            {
                var scope = new ManagementScope(Defender.Ns); scope.Connect();
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM MSFT_MpPreference")))
                    foreach (ManagementObject mo in s.Get())
                    {
                        foreach (var kind in new[] { "Path", "Process", "Extension" })
                        {
                            var arr = mo["Exclusion" + kind] as string[];
                            if (arr == null) continue;
                            foreach (var ex in arr)
                            {
                                if (ex.StartsWith("N/A")) { Add(Sev.Info, "Defender", "Exclusiones ocultas", "Windows no deja leer las exclusiones sin permisos de administrador.", "", Fix.None); continue; }
                                bool broad = ex.Length <= 3 || ex == "*" || ex.EndsWith(":\\") || PathUtil.IsUserWritable(ex) || kind == "Extension" && Regex.IsMatch(ex, @"^\.?(exe|dll|ps1|vbs|js|bat|cmd|scr)$", RegexOptions.IgnoreCase);
                                Add(broad ? Sev.Critico : Sev.Alto, "Defender", "Exclusión (" + kind + "): " + ex,
                                    (broad ? "Exclusión MUY amplia o en carpeta de usuario: " : "") + "Defender NO revisa esto. Si no la creaste tú, es la firma clásica de un malware que se esconde de Defender (T1562.001).",
                                    ex, Fix.DefExclusion, kind, ex);
                            }
                        }
                    }
            }
            catch (Exception ex) { L("   No se pudieron leer exclusiones: " + ex.Message, LogKind.Dim); }

            // Historial de amenazas: ¿hay algo que REAPARECE?
            try
            {
                foreach (var t in Defender.Threats())
                {
                    string res = string.Join("\n", t.Resources.Take(8).Select(r => "  • " + r));
                    if (t.Active)
                        Add(Sev.Critico, "Amenaza", t.Name, "Amenaza ACTIVA detectada por Defender" + (t.Executed ? " (llegó a ejecutarse)" : "") + ".\nUbicaciones:\n" + res,
                            t.Resources.FirstOrDefault() ?? "", Fix.DefThreat, t.Id.ToString());
                    else if (t.Detections >= 2 && t.First != DateTime.MaxValue && (t.Last - t.First).TotalHours < 1)
                        Add(Sev.Bajo, "Amenaza", t.Name + " (ya tratada · " + t.Detections + " intentos seguidos)",
                            "Defender la bloqueó " + t.Detections + " veces en " + Math.Max(1, (int)(t.Last - t.First).TotalMinutes) + " minuto(s), el " + t.Last.ToString("dd/MM/yyyy HH:mm") +
                            ". Suele pasar cuando se intenta abrir o descomprimir el mismo archivo varias veces. No indica que algo la esté reinstalando.\nUbicaciones:\n" + res,
                            t.Resources.FirstOrDefault() ?? "", Fix.None);
                    else if (t.Detections >= 2)
                        Add(Sev.Alto, "Amenaza", t.Name + " — REINCIDENTE (" + t.Detections + " detecciones)",
                            "Defender la eliminó pero VOLVIÓ a aparecer. Hay un mecanismo de reinfección (tarea, servicio, USB, navegador o programa que la reinstala). Última: " +
                            (t.Last == DateTime.MinValue ? "?" : t.Last.ToString("dd/MM/yyyy HH:mm")) + "\nUbicaciones:\n" + res, t.Resources.FirstOrDefault() ?? "", Fix.None);
                    else
                        Add(Sev.Bajo, "Amenaza", t.Name + " (ya tratada)", "Detectada el " + (t.Last == DateTime.MinValue ? "?" : t.Last.ToString("dd/MM/yyyy HH:mm")) + ".\nUbicaciones:\n" + res,
                            t.Resources.FirstOrDefault() ?? "", Fix.None);
                }
            }
            catch (Exception ex) { L("   Historial de amenazas no disponible: " + ex.Message, LogKind.Dim); }
        }

        void CheckPolicy(string path, string name) { CheckPolicy(path, name, 1); }
        void CheckPolicy(string path, string name, int bad)
        {
            object v = Reg.Get("HKLM", "64", path, name);
            if (v == null) return;
            int iv; if (!int.TryParse(v.ToString(), out iv) || iv != bad) return;
            Add(Sev.Critico, "Defender", "Política que debilita Defender: " + name + "=" + iv,
                "HKLM\\" + path + "\nEsta política de grupo apaga una protección de Defender. En un PC de casa casi siempre la pone el malware (T1562.001).",
                "", Fix.RegValue, "HKLM", "64", path, name);
        }

        // ═════════════════════════ 3. Run keys ═════════════════════════
        static readonly string[] RunPaths = {
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce" };

        void RunKeys()
        {
            foreach (var view in new[] { "64", "32" })
                foreach (var p in RunPaths) RunKey("HKLM", view, p, "todos los usuarios");
            foreach (var sid in Reg.UserSids())
                foreach (var p in RunPaths) RunKey("HKU", "64", sid + "\\" + p, Reg.UserName(sid));

            // Valores Run/Load de Windows NT\CurrentVersion\Windows (técnica antigua, todavía funciona)
            var legacy = new List<string[]> { new[] { "HKLM", "64", "" }, new[] { "HKLM", "32", "" } };
            foreach (var sid in Reg.UserSids()) legacy.Add(new[] { "HKU", "64", sid + "\\" });
            foreach (var r in legacy)
            {
                string kp = r[2] + @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
                foreach (var vn in new[] { "Run", "Load" })
                {
                    string cmd = Reg.Str(Reg.Get(r[0], r[1], kp, vn));
                    if (string.IsNullOrWhiteSpace(cmd)) continue;
                    var a = PathUtil.Assess(cmd);
                    if (a.Sev < Sev.Medio) a.Sev = Sev.Medio;
                    a.Techniques.Add("T1547.001 Registry Run Keys");
                    AddAssessed(a, "Inicio", "Valor " + vn + " de Windows NT (" + (r[0] == "HKU" ? Reg.UserName(r[2].TrimEnd('\\')) : "todos los usuarios") + ")",
                        "Comando: " + cmd + "\nClave: " + Reg.Display(r[0], r[1], kp), Fix.RegValue, r[0], r[1], kp, vn);
                }
            }

            // Active Setup (se ejecuta al iniciar sesión cada usuario)
            foreach (var view in new[] { "64", "32" })
                using (var k = Reg.Open("HKLM", view, @"SOFTWARE\Microsoft\Active Setup\Installed Components"))
                    if (k != null)
                        foreach (var sub in k.GetSubKeyNames())
                            using (var sk = k.OpenSubKey(sub))
                            {
                                string stub = sk == null ? null : Reg.Str(sk.GetValue("StubPath"));
                                if (string.IsNullOrEmpty(stub)) continue;
                                var a = PathUtil.Assess(stub);
                                if (a.Sev < Sev.Medio) continue;
                                a.Techniques.Add("T1547.014 Active Setup");
                                AddAssessed(a, "Persistencia", "Active Setup: " + (Reg.Str(sk.GetValue("")) ?? sub), "Comando: " + stub, Fix.RegKey, "HKLM", view, @"SOFTWARE\Microsoft\Active Setup\Installed Components\" + sub);
                            }
        }

        void RunKey(string hive, string view, string path, string who)
        {
            using (var k = Reg.Open(hive, view, path))
            {
                if (k == null) return;
                foreach (var n in k.GetValueNames())
                {
                    string cmd = Reg.Str(k.GetValue(n));
                    if (string.IsNullOrWhiteSpace(cmd)) continue;
                    var a = PathUtil.Assess(cmd);
                    string pup = Pup.Match(n + " " + cmd);
                    if (pup != null && a.Sev < Sev.Alto) { a.Sev = Sev.Alto; a.Reason = "Software no deseado conocido (" + pup + ") · " + a.Reason; a.Payload = null; }
                    a.Techniques.Add("T1547.001 Registry Run Keys");
                    AddAssessed(a, "Inicio", (n.Length == 0 ? "(predeterminado)" : n) + " · " + who,
                        "Comando: " + cmd + "\nClave: " + Reg.Display(hive, view, path), Fix.RegValue, hive, view, path, n);
                }
            }
        }

        // ═════════════════════════ 4. Carpetas de inicio ═════════════════════════
        void StartupFolders()
        {
            var dirs = new List<string>();
            foreach (var u in PathUtil.UserProfiles())
                dirs.Add(Path.Combine(u, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
            dirs.Add(Path.Combine(PathUtil.ProgramData, @"Microsoft\Windows\Start Menu\Programs\StartUp"));
            foreach (var d in dirs)
            {
                if (!Directory.Exists(d)) continue;
                foreach (var f in PathUtil.SafeFiles(d, false, 0))
                {
                    string name = Path.GetFileName(f);
                    if (name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                    Assessment a;
                    string extra = "Archivo: " + f;
                    if (f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
                    {
                        string target, args; Lnk.Read(f, out target, out args);
                        a = PathUtil.Assess((target.Contains(" ") ? "\"" + target + "\"" : target) + " " + args);
                        extra += "\nApunta a: " + target + " " + args;
                    }
                    else
                    {
                        a = PathUtil.Assess("\"" + f + "\"");
                        if (a.Sev < Sev.Medio) { a.Sev = Sev.Medio; a.Reason = "Archivo ejecutable directamente en la carpeta de Inicio · " + a.Reason; }
                    }
                    a.Techniques.Add("T1547.001 Startup Folder");
                    var fi = AddAssessed(a, "Inicio", name, extra, Fix.File, f);
                    fi.Path = f;
                }
            }
        }

        // ═════════════════════════ 5. Tareas programadas ═════════════════════════
        void Tasks()
        {
            string root = Path.Combine(Environment.SystemDirectory, "Tasks");
            int count = 0;
            foreach (var file in PathUtil.SafeFiles(root, true, 8))
            {
                count++;
                string rel = file.Substring(root.Length);
                bool ms = rel.StartsWith("\\Microsoft\\", StringComparison.OrdinalIgnoreCase);
                try
                {
                    var doc = new XmlDocument();
                    doc.Load(file);
                    var ns = new XmlNamespaceManager(doc.NameTable);
                    ns.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");
                    var hiddenN = doc.SelectSingleNode("//t:Settings/t:Hidden", ns);
                    bool hidden = hiddenN != null && hiddenN.InnerText.Trim().ToLower() == "true";
                    var authorN = doc.SelectSingleNode("//t:RegistrationInfo/t:Author", ns);
                    var dateN = doc.SelectSingleNode("//t:RegistrationInfo/t:Date", ns);
                    var userN = doc.SelectSingleNode("//t:Principals/t:Principal/t:UserId", ns);
                    var runLevel = doc.SelectSingleNode("//t:Principals/t:Principal/t:RunLevel", ns);
                    var repN = doc.SelectSingleNode("//t:Triggers//t:Repetition/t:Interval", ns);
                    foreach (XmlNode ex in doc.SelectNodes("//t:Actions/t:Exec", ns))
                    {
                        var cN = ex.SelectSingleNode("t:Command", ns); var aN = ex.SelectSingleNode("t:Arguments", ns);
                        string cmd = cN == null ? "" : cN.InnerText.Trim();
                        string args = aN == null ? "" : aN.InnerText.Trim();
                        string full = (cmd.Contains(" ") && !cmd.StartsWith("\"") ? "\"" + cmd + "\"" : cmd) + " " + args;
                        // La tarea de inicio del propio Gutiti (\Gutiti\Antivirus Gutiti) no es una amenaza
                        if (rel.StartsWith(@"\Gutiti\", StringComparison.OrdinalIgnoreCase) && cmd.EndsWith(AppInfo.ExeName, StringComparison.OrdinalIgnoreCase)) continue;
                        var a = PathUtil.Assess(full);
                        string pup = Pup.Match(rel + " " + full);
                        if (pup != null && a.Sev < Sev.Alto) { a.Sev = Sev.Alto; a.Reason = "Tarea de software no deseado conocido (" + pup + "): suele REINSTALARLO · " + a.Reason; }
                        if (hidden && !ms && a.Sev >= Sev.Bajo && a.Sev < Sev.Critico) { a.Sev++; a.Reason += " · tarea OCULTA"; }
                        if (repN != null && Regex.IsMatch(repN.InnerText, @"^PT([1-9]|1[0-5])M$") && !ms && a.Sev >= Sev.Medio && a.Sev < Sev.Critico) { a.Sev++; a.Reason += " · se repite cada " + repN.InnerText.Substring(2); }
                        if (ms && a.Sev < Sev.Medio) continue;
                        if (ms && a.Sev >= Sev.Medio) a.Reason = "Tarea dentro de la carpeta \\Microsoft\\ con comportamiento anómalo (camuflaje) · " + a.Reason;
                        a.Techniques.Add("T1053.005 Scheduled Task");
                        string extra = "Comando: " + full
                            + (authorN != null ? "\nAutor: " + authorN.InnerText : "")
                            + (dateN != null ? "\nCreada: " + dateN.InnerText : "")
                            + (userN != null ? "\nCuenta: " + userN.InnerText : "")
                            + (runLevel != null && runLevel.InnerText == "HighestAvailable" ? "\nSe ejecuta con privilegios máximos" : "");
                        AddAssessed(a, "Tarea programada", rel, extra, Fix.Task, rel);
                    }
                }
                catch (Exception ex) { L("   No se pudo leer la tarea " + rel + ": " + ex.Message, LogKind.Dim); }
            }
            L("   " + count + " tareas analizadas", LogKind.Dim);
        }

        // ═════════════════════════ 6. Servicios ═════════════════════════
        void Services()
        {
            int n = 0;
            using (var s = new ManagementObjectSearcher("SELECT Name,DisplayName,PathName,StartMode,State,StartName FROM Win32_Service"))
                foreach (ManagementObject o in s.Get())
                {
                    n++;
                    string name = Convert.ToString(o["Name"]), disp = Convert.ToString(o["DisplayName"]), path = Convert.ToString(o["PathName"]);
                    if (string.IsNullOrEmpty(path)) continue;
                    string target = path;
                    if (path.ToLowerInvariant().Contains("svchost.exe"))
                    {
                        string dll = Reg.Str(Reg.Get("HKLM", "64", @"SYSTEM\CurrentControlSet\Services\" + name + @"\Parameters", "ServiceDll"))
                                  ?? Reg.Str(Reg.Get("HKLM", "64", @"SYSTEM\CurrentControlSet\Services\" + name, "ServiceDll"));
                        if (!string.IsNullOrEmpty(dll)) target = "\"" + PathUtil.Expand(dll) + "\"";
                        else if (PathUtil.Expand(path).Trim().TrimStart('"').StartsWith(Path.Combine(Environment.SystemDirectory, "svchost.exe"), StringComparison.OrdinalIgnoreCase)) continue;
                    }
                    var a = PathUtil.Assess(target);
                    string pup = Pup.Match(name + " " + disp + " " + path);
                    if (pup != null && a.Sev < Sev.Alto) { a.Sev = Sev.Alto; a.Reason = "Servicio de software no deseado (" + pup + ") · " + a.Reason; }
                    if (a.Sev == Sev.Bajo && !a.Exists) continue; // binario borrado: no aporta
                    if (a.Sev < Sev.Medio) continue;
                    a.Techniques.Add("T1543.003 Windows Service");
                    AddAssessed(a, "Servicio", disp + " (" + name + ")",
                        "Ruta: " + path + "\nInicio: " + o["StartMode"] + " · Estado: " + o["State"] + " · Cuenta: " + o["StartName"], Fix.Service, name);
                }
            L("   " + n + " servicios analizados", LogKind.Dim);
        }

        // ═════════════════════════ 7. Drivers ═════════════════════════
        void Drivers()
        {
            int n = 0;
            using (var s = new ManagementObjectSearcher("SELECT Name,DisplayName,PathName,StartMode,State FROM Win32_SystemDriver"))
                foreach (ManagementObject o in s.Get())
                {
                    n++;
                    string name = Convert.ToString(o["Name"]), disp = Convert.ToString(o["DisplayName"]);
                    string path = PathUtil.Expand(Convert.ToString(o["PathName"]));
                    if (string.IsNullOrEmpty(path) || !File.Exists(path)) continue;
                    var sig = Sig.Check(path);
                    bool uw = PathUtil.IsUserWritable(path);
                    bool inDrivers = path.ToLowerInvariant().Contains("\\system32\\drivers\\") || path.ToLowerInvariant().Contains("\\driverstore\\");
                    Sev sev = Sev.Info; string reason = null;
                    if (uw) { sev = sig.Signed ? Sev.Alto : Sev.Critico; reason = "Driver de kernel cargado desde una carpeta de usuario/temporal (" + (sig.Signed ? "firmado por " + sig.Signer : "SIN firma") + "). Los rootkits hacen esto."; }
                    else if (!sig.Signed) { sev = inDrivers ? Sev.Alto : Sev.Critico; reason = "Driver de kernel SIN firma digital válida. Windows de 64 bits no debería cargarlo: posible rootkit o modo de prueba activado."; }
                    else if (!inDrivers && !PathUtil.IsWindows(path) && !PathUtil.IsProgramFiles(path)) { sev = Sev.Medio; reason = "Driver fuera de las carpetas normales (firmado por " + sig.Signer + ")"; }
                    string pup = Pup.Match(name + " " + disp + " " + path);
                    if (pup != null && sev < Sev.Alto) { sev = Sev.Alto; reason = "Driver de software no deseado (" + pup + ")"; }
                    if (sev < Sev.Medio) continue;
                    var f = Add(sev, "Driver", disp + " (" + name + ")",
                        reason + "\nArchivo: " + path + "\nInicio: " + o["StartMode"] + " · Estado: " + o["State"] + "\nMITRE ATT&CK: T1014 Rootkit · T1543.003",
                        path, Fix.Service, name);
                    if (sev >= Sev.Alto && Safety.CanQuarantine(path)) f.QuarantineFile = path;
                    f.Manual = "Driver: tras neutralizarlo queda deshabilitado (no arranca) y su archivo en cuarentena. Reinicia el PC para que salga de memoria.";
                }
            // Modo de prueba de firmas (permite drivers sin firma)
            try
            {
                string opts = (Reg.Str(Reg.Get("HKLM", "64", @"SYSTEM\CurrentControlSet\Control", "SystemStartOptions")) ?? "").ToUpperInvariant();
                if (opts.Contains("TESTSIGNING"))
                    Add(Sev.Critico, "Driver", "Modo de prueba de firmas ACTIVADO (testsigning)",
                        "Windows acepta drivers sin firma. Los rootkits lo activan para cargarse. Se desactiva con 'bcdedit /set testsigning off' en una consola de administrador (requiere reinicio).",
                        "", Fix.Manual).Manual = "Ejecuta en una consola de administrador: bcdedit /set testsigning off  y reinicia.";
                if (opts.Contains("DISABLE_INTEGRITY_CHECKS"))
                    Add(Sev.Critico, "Driver", "Comprobación de integridad de drivers DESACTIVADA", "bcdedit nointegritychecks = Yes. Ejecuta: bcdedit /set nointegritychecks off", "", Fix.Manual)
                        .Manual = "Ejecuta en una consola de administrador: bcdedit /set nointegritychecks off  y reinicia.";
            }
            catch { }
            L("   " + n + " drivers analizados", LogKind.Dim);
        }

        // ═════════════════════════ 8. Procesos ═════════════════════════
        public class ProcInfo { public int Pid, Ppid; public string Name = "", Path = "", Cmd = ""; }
        Dictionary<int, ProcInfo> procs = new Dictionary<int, ProcInfo>();

        public static Dictionary<int, ProcInfo> Snapshot()
        {
            var d = new Dictionary<int, ProcInfo>();
            using (var s = new ManagementObjectSearcher("SELECT ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine FROM Win32_Process"))
                foreach (ManagementObject o in s.Get())
                {
                    var p = new ProcInfo();
                    p.Pid = Convert.ToInt32(o["ProcessId"]); p.Ppid = Convert.ToInt32(o["ParentProcessId"]);
                    p.Name = Convert.ToString(o["Name"]); p.Path = Convert.ToString(o["ExecutablePath"]); p.Cmd = Convert.ToString(o["CommandLine"]);
                    d[p.Pid] = p;
                }
            return d;
        }

        static readonly string[] OfficeLike = { "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe", "acrord32.exe", "acrobat.exe", "wmplayer.exe", "vlc.exe", "foxitreader.exe", "hwp.exe" };
        static readonly string[] BrowserLike = { "chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "brave.exe", "iexplore.exe", "vivaldi.exe" };
        public static bool IsShell(string name) { return Shells.Contains((name ?? "").ToLowerInvariant()); }
        /// <summary>Programas que, si abren una consola, es señal de ataque (documentos, navegadores, herramientas de Windows abusables).</summary>
        public static bool IsRiskyLauncher(string name) { string n = (name ?? "").ToLowerInvariant(); return OfficeLike.Contains(n) || BrowserLike.Contains(n) || PathUtil.Lol.Contains(n); }
        static readonly string[] Shells = { "powershell.exe", "pwsh.exe", "cmd.exe", "bash.exe", "sh.exe", "mintty.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe" };
        static Dictionary<string, string> RemoteTools { get { return Defs.Pairs("remote"); } }

        void Processes()
        {
            procs = Snapshot();
            var remoteTools = RemoteTools;
            int self = Process.GetCurrentProcess().Id;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in procs.Values)
            {
                if (p.Pid <= 4 || p.Pid == self) continue;
                string lname = p.Name.ToLowerInvariant();

                foreach (var rt in remoteTools)
                    if (lname.Contains(rt.Key) && seen.Add("rt|" + rt.Key))
                    {
                        bool any = rt.Key == "anydesk";
                        var f = Add(any ? Sev.Info : Sev.Medio, "Acceso remoto", rt.Value + " en ejecución (PID " + p.Pid + ")",
                            (any ? "Probablemente es la sesión que se está usando ahora para ayudar. Desinstálalo al terminar si no lo usas." :
                                   "Herramienta de control remoto. Si nadie de confianza la instaló, un atacante podría estar controlando el PC.") + "\nRuta: " + p.Path,
                            p.Path, any ? Fix.None : Fix.Manual);
                        f.Manual = any ? null : "Si no reconoces " + rt.Value + ", desinstálalo desde Configuración → Aplicaciones y cambia tus contraseñas desde OTRO dispositivo.";
                    }

                // Árbol de procesos: un documento/reproductor que lanza una consola = exploit o macro
                ProcInfo parent;
                procs.TryGetValue(p.Ppid, out parent);
                string pname = parent == null ? "" : parent.Name.ToLowerInvariant();
                if (parent != null && Shells.Contains(lname) && OfficeLike.Contains(pname))
                {
                    Add(Sev.Critico, "Proceso", p.Name + " lanzado por " + parent.Name + " (PID " + p.Pid + ")",
                        "Un programa de documentos/multimedia abrió una consola de comandos: patrón clásico de macro maliciosa o exploit (T1204.002 / T1059).\nComando: " + p.Cmd,
                        p.Path, Fix.Process, "PID", p.Pid.ToString());
                    continue;
                }
                // Procesos críticos con padre incorrecto (process hollowing / suplantación)
                string expected = null;
                if (lname == "svchost.exe") expected = "services.exe";
                else if (lname == "lsass.exe" || lname == "services.exe") expected = "wininit.exe";
                if (expected != null && parent != null && pname != expected && !string.IsNullOrEmpty(pname))
                {
                    Add(Sev.Critico, "Proceso", p.Name + " con padre anómalo: " + parent.Name + " (PID " + p.Pid + ")",
                        "En Windows " + p.Name + " siempre lo inicia " + expected + ". Otro padre indica suplantación o 'process hollowing' (T1055.012).\nRuta: " + p.Path,
                        p.Path, Fix.Process, "PID", p.Pid.ToString());
                    continue;
                }

                if (string.IsNullOrEmpty(p.Path)) continue;
                Assessment a = PathUtil.Lol.Contains(lname) ? PathUtil.Assess(string.IsNullOrEmpty(p.Cmd) ? p.Path : p.Cmd) : PathUtil.Assess("\"" + p.Path + "\"");
                if (Defs.Get("miner").Any(mk => lname.Contains(mk) || (p.Cmd ?? "").ToLowerInvariant().Contains(mk)))
                { a.Sev = Sev.Critico; a.Reason = "Criptominero (minando criptomonedas con este PC) · " + a.Reason; a.Techniques.Add("T1496 Resource Hijacking"); }
                if (a.Sev < Sev.Medio) continue;
                string key = a.Lol ? "pid|" + p.Pid : "path|" + p.Path;
                if (!seen.Add(key)) continue;
                a.Techniques.Add("T1059 Execution");
                string extra = "Ruta: " + p.Path + "\nPID " + p.Pid + (parent != null ? " · Iniciado por: " + parent.Name + " (PID " + parent.Pid + ")" : "") + (string.IsNullOrEmpty(p.Cmd) ? "" : "\nComando: " + p.Cmd);
                if (a.Lol)
                {
                    // ¿Quién la lanzó? Se sube por la cadena de consolas hasta el programa que las abrió.
                    var origin = parent; int hops = 0;
                    while (origin != null && Shells.Contains(origin.Name.ToLowerInvariant()) && hops++ < 6) { ProcInfo up; procs.TryGetValue(origin.Ppid, out up); origin = up; }
                    if (origin != null && a.Sev == Sev.Critico && !string.IsNullOrEmpty(origin.Path))
                    {
                        string on = origin.Name.ToLowerInvariant();
                        var osig = Sig.Check(origin.Path);
                        bool risky = OfficeLike.Contains(on) || BrowserLike.Contains(on) || PathUtil.Lol.Contains(on);
                        if (osig.Signed && !osig.Microsoft && !risky)
                        {
                            a.Sev = Sev.Medio; // igual que en la vigilancia en tiempo real: sospechoso, no peligroso
                            a.Reason += " · lanzado por " + origin.Name + ", un programa firmado por " + osig.Signer + ". Herramientas de desarrollo y de automatización hacen esto legítimamente: verifica que sea tuyo.";
                        }
                    }
                    var pf = AddAssessed(a, "Proceso", p.Name + " (PID " + p.Pid + ")", extra + (parent != null && Sig.Check(parent.Path).Signed ? "\nPadre firmado por: " + Sig.Check(parent.Path).Signer + " (verifica que sea un programa tuyo)" : ""), Fix.Process, "PID", p.Pid.ToString());
                    pf.Selected = false;
                }
                else AddAssessed(a, "Proceso", p.Name + " (PID " + p.Pid + ")", extra, Fix.Process, "PATH", p.Path);
            }

            // Vista cruzada: procesos que WMI ve y la API de Windows no (o al revés) → posible ocultamiento
            try
            {
                var api = new HashSet<int>(Process.GetProcesses().Select(x => x.Id));
                var wmiOnly = procs.Keys.Where(k => k > 4 && !api.Contains(k)).ToList();
                if (wmiOnly.Count > 0)
                {
                    System.Threading.Thread.Sleep(1500);
                    var api2 = new HashSet<int>(Process.GetProcesses().Select(x => x.Id));
                    var again = Snapshot();
                    foreach (var pid in wmiOnly)
                        if (!api2.Contains(pid) && again.ContainsKey(pid))
                            Add(Sev.Alto, "Proceso", "Proceso invisible para la API de Windows: " + again[pid].Name + " (PID " + pid + ")",
                                "WMI lo ve, pero la lista estándar de procesos no. Inconsistencias así son típicas de rootkits en modo usuario (T1014/T1564).\nRuta: " + again[pid].Path,
                                again[pid].Path, Fix.Process, "PID", pid.ToString());
                }
            }
            catch { }
        }

        // ═════════════════════════ 9. DLL sospechosas ═════════════════════════
        static readonly HashSet<string> HijackNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "version.dll","winmm.dll","dbghelp.dll","dwmapi.dll","uxtheme.dll","cryptsp.dll","wtsapi32.dll","userenv.dll","secur32.dll","dxgi.dll",
            "d3d11.dll","msimg32.dll","iphlpapi.dll","winhttp.dll","wininet.dll","profapi.dll","dbgcore.dll","libcurl.dll","vcruntime140.dll","mscoree.dll","oleacc.dll","propsys.dll","cryptbase.dll"
        };

        void Dlls()
        {
            int scanned = 0;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var pr in Process.GetProcesses())
            {
                if (pr.Id <= 4) continue;
                ProcessModuleCollection mods;
                string exe;
                try { mods = pr.Modules; exe = pr.MainModule.FileName; }
                catch { continue; }
                scanned++;
                string exeDir = (Path.GetDirectoryName(exe) ?? "").ToLowerInvariant();
                foreach (ProcessModule m in mods)
                {
                    string f;
                    try { f = m.FileName; } catch { continue; }
                    if (string.IsNullOrEmpty(f) || f.Equals(exe, StringComparison.OrdinalIgnoreCase)) continue;
                    if (!PathUtil.IsUserWritable(f)) continue;
                    if (!seen.Add(f)) continue;
                    var sig = Sig.Check(f);
                    string fname = Path.GetFileName(f);
                    bool sysName = HijackNames.Contains(fname) || File.Exists(Path.Combine(Environment.SystemDirectory, fname));
                    if (sig.Signed) continue;
                    Sev sev; string why;
                    if (sysName && !sig.Signed) { sev = Sev.Critico; why = "DLL con nombre de sistema (" + fname + ") cargada desde una carpeta de usuario y SIN firma: secuestro/sideloading de DLL (T1574.001/002)"; }
                    else
                    {
                        var esig = Sig.Check(exe);
                        if (!esig.Signed) continue; // proceso no firmado: ya lo evalúa el módulo de procesos
                        string ext = Path.GetExtension(f).ToLowerInvariant();
                        if (ext == ".node" || ext == ".pyd")
                        {
                            // Módulos nativos de Node.js / Python: casi nunca vienen firmados y los carga el propio programa.
                            Add(Sev.Bajo, "DLL", fname + " dentro de " + pr.ProcessName + " (PID " + pr.Id + ")", "Módulo nativo sin firma (" + (ext == ".node" ? "Node.js" : "Python") + "). Es normal en programas hechos con estas tecnologías; solo es relevante si no reconoces el programa.\nMódulo: " + f + "\nProceso: " + exe, f, Fix.Manual, "");
                            continue;
                        }
                        sev = Sev.Alto; why = "DLL SIN firma cargada dentro de un programa firmado (" + Path.GetFileName(exe) + "): técnica para esconder código malicioso en un proceso confiable (T1574.002)";
                    }
                    var fi = Add(sev, "DLL", fname + " dentro de " + pr.ProcessName + " (PID " + pr.Id + ")", why + "\nDLL: " + f + "\nProceso: " + exe, f, Fix.File, f);
                    fi.Selected = sev >= Sev.Critico;
                }
            }
            L("   " + scanned + " procesos con módulos inspeccionados", LogKind.Dim);
        }

        // ═════════════════════════ 10. CPU ═════════════════════════
        void CpuHogs()
        {
            var first = new Dictionary<int, TimeSpan>();
            foreach (var p in Process.GetProcesses()) { try { first[p.Id] = p.TotalProcessorTime; } catch { } }
            var sw = Stopwatch.StartNew();
            System.Threading.Thread.Sleep(2500);
            double elapsed = sw.Elapsed.TotalMilliseconds * Environment.ProcessorCount;
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    TimeSpan t0;
                    if (!first.TryGetValue(p.Id, out t0)) continue;
                    double pct = (p.TotalProcessorTime - t0).TotalMilliseconds / elapsed * 100.0;
                    if (pct < 25) continue;
                    string path = ""; try { path = p.MainModule.FileName; } catch { }
                    if (path.Length == 0) continue; // proceso protegido del sistema: no se puede verificar, no se acusa
                    var sig = Sig.Check(path);
                    bool sus = !sig.Signed || PathUtil.IsUserWritable(path) || Pup.Match(p.ProcessName) != null;
                    Add(sus ? Sev.Alto : Sev.Info, "Proceso", string.Format("{0} usa {1:0}% de la CPU", p.ProcessName, pct),
                        (sus ? "Consumo alto sostenido por un programa sin firma o en carpeta de usuario: patrón de criptominero (T1496)." : "Consumo alto por un programa firmado (" + sig.Signer + ").") + "\nRuta: " + path,
                        path, sus ? Fix.Process : Fix.None, "PATH", path);
                }
                catch { }
            }
        }

        // ═════════════════════════ 11. Red ═════════════════════════
        void Network()
        {
            var conns = Net.Tcp();
            if (procs.Count == 0) procs = Snapshot();
            var seen = new HashSet<string>();
            int ext = 0;
            foreach (var c in conns)
            {
                ProcInfo p; procs.TryGetValue(c.Pid, out p);
                string name = p == null ? "PID " + c.Pid : p.Name;
                string path = p == null ? "" : p.Path;
                string lname = name.ToLowerInvariant();
                if (c.State == "ESTABLISHED" && c.IsExternal) ext++;
                string bad;
                if (c.State == "ESTABLISHED" && c.IsExternal && Net.BadPorts.TryGetValue(c.RemotePort, out bad) && seen.Add("bp" + c.Pid + c.RemotePort))
                {
                    Add(Sev.Alto, "Red", name + " → " + c.Remote + ":" + c.RemotePort,
                        "Conexión a un puerto típico de " + bad + ".\nProceso: " + path + " (PID " + c.Pid + ")\nMITRE ATT&CK: T1071 / T1571 Non-Standard Port",
                        path, Fix.Process, "PID", c.Pid.ToString());
                    continue;
                }
                if (c.State == "ESTABLISHED" && c.IsExternal && (lname == "powershell.exe" || lname == "pwsh.exe" || lname == "mshta.exe" || lname == "rundll32.exe" ||
                    lname == "regsvr32.exe" || lname == "wscript.exe" || lname == "cscript.exe" || lname == "certutil.exe") && seen.Add("lol" + c.Pid))
                {
                    Add(Sev.Alto, "Red", name + " conectado a internet (" + c.Remote + ":" + c.RemotePort + ")",
                        "Una herramienta de sistema hablando con internet es típico de malware que descarga código o se comunica con su servidor de control (T1105 / T1071).\nComando: " + (p == null ? "" : p.Cmd),
                        path, Fix.Process, "PID", c.Pid.ToString());
                    continue;
                }
                if (string.IsNullOrEmpty(path)) continue;
                bool uw = PathUtil.IsUserWritable(path);
                if (!uw) continue;
                var sig = Sig.Check(path);
                if (sig.Signed) continue;
                if (c.State == "LISTEN" && seen.Add("ls" + path + c.LocalPort))
                    Add(Sev.Alto, "Red", name + " escucha en el puerto " + c.LocalPort,
                        "Programa SIN firma en carpeta de usuario esperando conexiones entrantes: comportamiento de puerta trasera/backdoor (T1571).\nRuta: " + path,
                        path, Fix.Process, "PATH", path).QuarantineFile = Safety.CanQuarantine(path) ? path : null;
                else if (c.State == "ESTABLISHED" && c.IsExternal && seen.Add("es" + path))
                    Add(Sev.Alto, "Red", name + " → " + c.Remote + ":" + c.RemotePort,
                        "Programa SIN firma en carpeta de usuario con conexión activa a internet (posible comunicación con servidor de control, T1071).\nRuta: " + path,
                        path, Fix.Process, "PATH", path).QuarantineFile = Safety.CanQuarantine(path) ? path : null;
            }
            L("   " + conns.Count + " conexiones TCP · " + ext + " externas establecidas", LogKind.Dim);
        }

        // ═════════════════════════ 12. WMI ═════════════════════════
        void Wmi()
        {
            var scope = new ManagementScope(@"\\.\root\subscription");
            scope.Connect();
            foreach (var cls in new[] { "CommandLineEventConsumer", "ActiveScriptEventConsumer" })
            {
                try
                {
                    using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM " + cls)))
                        foreach (ManagementObject o in s.Get())
                        {
                            string name = Convert.ToString(o["Name"]);
                            string body = cls == "CommandLineEventConsumer"
                                ? Convert.ToString(o["CommandLineTemplate"]) + " " + Convert.ToString(o["ExecutablePath"])
                                : Convert.ToString(o["ScriptText"]) + " " + Convert.ToString(o["ScriptFileName"]);
                            if (name == "BVTConsumer" && body.Contains("KernCap.vbs")) continue; // consumidor de prueba de Microsoft
                            Add(Sev.Critico, "Persistencia WMI", cls + ": " + name,
                                "Suscripción de eventos WMI que ejecuta código automáticamente. No deja archivos en Inicio ni en Tareas: es una de las técnicas de persistencia más sigilosas (T1546.003).\nCódigo: " +
                                (body.Length > 600 ? body.Substring(0, 600) + "…" : body), "", Fix.Wmi, cls, name);
                        }
                }
                catch { }
            }
        }

        // ═════════════════════════ 13. Secuestros ═════════════════════════
        void Hijacks()
        {
            Try(() =>
            {
            // IFEO Debugger: bloquea antivirus o se inyecta al abrir programas
            foreach (var view in new[] { "64", "32" })
            {
                string ifeo = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
                using (var k = Reg.Open("HKLM", view, ifeo))
                    if (k != null)
                        foreach (var sub in k.GetSubKeyNames())
                            using (var sk = k.OpenSubKey(sub))
                            {
                                if (sk == null) continue;
                                string dbg = Reg.Str(sk.GetValue("Debugger"));
                                if (!string.IsNullOrEmpty(dbg))
                                {
                                    bool vsjit = dbg.ToLowerInvariant().Contains("vsjitdebugger");
                                    Add(vsjit ? Sev.Bajo : Sev.Critico, "Secuestro", "IFEO Debugger en " + sub,
                                        "Cada vez que se intente abrir " + sub + ", Windows ejecuta en su lugar: " + dbg + "\nEl malware lo usa para impedir que se abran antivirus/administrador de tareas o para persistir (T1546.012).",
                                        PathUtil.ExtractExe(dbg), Fix.RegValue, "HKLM", view, ifeo + "\\" + sub, "Debugger");
                                }
                                object gf = sk.GetValue("GlobalFlag");
                                long gfv = 0;
                                if (gf is int) gfv = (int)gf;
                                else if (gf != null) { string gs = gf.ToString().Trim(); if (gs.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) long.TryParse(gs.Substring(2), System.Globalization.NumberStyles.HexNumber, null, out gfv); else long.TryParse(gs, out gfv); }
                                if ((gfv & 0x200) != 0)
                                {
                                    string mon = Reg.Str(Reg.Get("HKLM", view, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\" + sub, "MonitorProcess"));
                                    if (!string.IsNullOrEmpty(mon))
                                        Add(Sev.Critico, "Secuestro", "SilentProcessExit en " + sub, "Al cerrarse " + sub + " se lanza: " + mon + " (T1546.012).",
                                            PathUtil.ExtractExe(mon), Fix.RegKey, "HKLM", view, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\" + sub);
                                }
                            }
            }
            });
            Try(() =>
            {
            // Winlogon
            string wl = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
            string shell = Reg.Str(Reg.Get("HKLM", "64", wl, "Shell"));
            if (shell != null && !shell.Trim().Equals("explorer.exe", StringComparison.OrdinalIgnoreCase))
                Add(Sev.Critico, "Secuestro", "Winlogon Shell modificado", "Debería ser 'explorer.exe' y es: " + shell + " (T1547.004)", PathUtil.ExtractExe(shell),
                    Fix.RegSet, "HKLM", "64", wl, "Shell", "explorer.exe", "sz");
            string ui = Reg.Str(Reg.Get("HKLM", "64", wl, "Userinit"));
            string defUi = Path.Combine(Environment.SystemDirectory, "userinit.exe") + ",";
            if (ui != null && !ui.Trim().TrimEnd(',').Equals(defUi.TrimEnd(','), StringComparison.OrdinalIgnoreCase))
                Add(Sev.Critico, "Secuestro", "Winlogon Userinit modificado", "Debería ser '" + defUi + "' y es: " + ui + " (T1547.004)", "",
                    Fix.RegSet, "HKLM", "64", wl, "Userinit", defUi, "sz");
            foreach (var sid in Reg.UserSids())
            {
                string us = Reg.Str(Reg.Get("HKU", "64", sid + @"\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell"));
                if (!string.IsNullOrEmpty(us))
                    Add(Sev.Critico, "Secuestro", "Shell de usuario reemplazado (" + Reg.UserName(sid) + ")", "Shell = " + us + " (T1547.004)", PathUtil.ExtractExe(us),
                        Fix.RegValue, "HKU", "64", sid + @"\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell");
            }
            using (var k = Reg.Open("HKLM", "64", wl + @"\Notify"))
                if (k != null) foreach (var sub in k.GetSubKeyNames())
                        Add(Sev.Alto, "Secuestro", "Winlogon Notify: " + sub, "DLL de notificación de inicio de sesión (técnica antigua de persistencia, T1547.004).", "", Fix.RegKey, "HKLM", "64", wl + @"\Notify\" + sub);
            });
            Try(() =>
            {
            // AppInit_DLLs: DLL inyectada en todos los programas
            foreach (var view in new[] { "64", "32" })
            {
                string p = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
                string v = Reg.Str(Reg.Get("HKLM", view, p, "AppInit_DLLs"));
                if (!string.IsNullOrWhiteSpace(v))
                    Add(Sev.Critico, "Secuestro", "AppInit_DLLs" + (view == "32" ? " (32 bits)" : ""), "Se inyecta en cada programa que usa user32.dll: " + v + " (T1546.010)",
                        PathUtil.ExtractExe(v), Fix.RegSet, "HKLM", view, p, "AppInit_DLLs", "", "sz");
            }
            });
            Try(() =>
            {
            // AppCertDlls
            using (var k = Reg.Open("HKLM", "64", @"SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls"))
                if (k != null) foreach (var n in k.GetValueNames())
                        Add(Sev.Critico, "Secuestro", "AppCertDlls: " + n, "DLL inyectada en cada proceso que se crea: " + Reg.Str(k.GetValue(n)) + " (T1546.009)", PathUtil.Expand(Reg.Str(k.GetValue(n))),
                            Fix.RegValue, "HKLM", "64", @"SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls", n);
            });
            Try(() =>
            {
            // LSA: paquetes de autenticación (robo de contraseñas)
            var lsaDefault = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "msv1_0", "scecli", "kerberos", "negoexts", "pku2u", "schannel", "wdigest", "tspkg", "cloudap", "\"\"", "", "rassfm", "livessp", "msoidssp", "wsauth" };
            foreach (var val in new[] { "Authentication Packages", "Notification Packages", "Security Packages" })
            {
                object o = Reg.Get("HKLM", "64", @"SYSTEM\CurrentControlSet\Control\Lsa", val);
                var arr = o as string[];
                if (arr == null) continue;
                foreach (var pkg in arr)
                {
                    if (lsaDefault.Contains(pkg.Trim())) continue;
                    string dll = Path.Combine(Environment.SystemDirectory, pkg.Trim() + ".dll");
                    var sig = Sig.Check(dll);
                    if (sig.Signed && sig.Microsoft) continue;
                    Add(sig.Signed ? Sev.Medio : Sev.Critico, "Secuestro", "Paquete LSA desconocido: " + pkg,
                        "LSA (" + val + ") carga '" + pkg + "'. Los ladrones de contraseñas se instalan aquí para leer credenciales (T1547.002/005)." + (sig.Signed ? " Firmado por " + sig.Signer : " SIN firma."),
                        dll, Fix.Manual).Manual = "Paquete LSA '" + pkg + "': revisar con un técnico antes de quitarlo (un error aquí impide iniciar sesión).";
                }
            }
            });
            Try(() =>
            {
            // COM hijacking en HKCU (no necesita administrador, muy usado)
            foreach (var sid in Reg.UserSids())
            {
                using (var k = Reg.Open("HKU", "64", sid + @"_Classes\CLSID"))
                {
                    if (k == null) continue;
                    foreach (var clsid in k.GetSubKeyNames())
                    {
                        foreach (var srv in new[] { "InprocServer32", "LocalServer32" })
                            using (var sk = k.OpenSubKey(clsid + "\\" + srv))
                            {
                                if (sk == null) continue;
                                string dll = PathUtil.Expand(Reg.Str(sk.GetValue("")));
                                if (string.IsNullOrEmpty(dll)) continue;
                                string file = PathUtil.ExtractExe(dll);
                                if (!File.Exists(file)) continue;
                                // Apps de la Microsoft Store (MSIX): carpeta protegida que solo Windows puede escribir; su firma va en el paquete, no en el .exe
                                if (file.IndexOf(@"\Program Files\WindowsApps\", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                                var sig = Sig.Check(file);
                                if (sig.Signed) continue;
                                bool shadows;
                                using (var hk = Reg.Open("HKLM", "64", @"SOFTWARE\Classes\CLSID\" + clsid)) shadows = hk != null;
                                Add(shadows ? Sev.Critico : PathUtil.IsHighRisk(file) ? Sev.Medio : Sev.Bajo, "Secuestro", "COM " + (shadows ? "secuestrado" : "de usuario") + ": " + clsid + " (" + Reg.UserName(sid) + ")",
                                    (shadows ? "Este objeto COM existe en el sistema y el usuario lo REEMPLAZÓ por un archivo sin firma: " : "Objeto COM de usuario que carga un archivo sin firma: ") + file + " (T1546.015)",
                                    file, Fix.RegKey, "HKU", "64", sid + @"_Classes\CLSID\" + clsid).QuarantineFile = Safety.CanQuarantine(file) && PathUtil.IsUserWritable(file) ? file : null;
                            }
                    }
                }
            }
            });
        }

        void Try(Action a)
        {
            try { a(); }
            catch (Exception ex) { L("   (subsección omitida: " + ex.Message + ")", LogKind.Dim); }
        }

        // ═════════════════════════ 14. Protecciones ═════════════════════════
        void Protections()
        {
            string fw = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\";
            foreach (var prof in new[] { "StandardProfile", "PublicProfile", "DomainProfile" })
            {
                object v = Reg.Get("HKLM", "64", fw + prof, "EnableFirewall");
                if (v != null && Convert.ToInt32(v) == 0)
                    Add(prof == "DomainProfile" ? Sev.Medio : Sev.Alto, "Protección", "Firewall de Windows APAGADO (" + prof.Replace("Profile", "") + ")",
                        "El malware apaga el firewall para recibir conexiones (T1562.004).", "", Fix.RegSet, "HKLM", "64", fw + prof, "EnableFirewall", "1", "dword");
                object pv = Reg.Get("HKLM", "64", @"SOFTWARE\Policies\Microsoft\WindowsFirewall\" + prof, "EnableFirewall");
                if (pv != null && Convert.ToInt32(pv) == 0)
                    Add(Sev.Critico, "Protección", "Política que apaga el Firewall (" + prof + ")", "Política de grupo forzando el firewall apagado (T1562.004).", "",
                        Fix.RegValue, "HKLM", "64", @"SOFTWARE\Policies\Microsoft\WindowsFirewall\" + prof, "EnableFirewall");
            }
            string sys = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
            object lua = Reg.Get("HKLM", "64", sys, "EnableLUA");
            if (lua != null && Convert.ToInt32(lua) == 0)
                Add(Sev.Alto, "Protección", "Control de cuentas (UAC) DESACTIVADO", "Cualquier programa obtiene permisos de administrador sin preguntar (T1548.002).", "",
                    Fix.RegSet, "HKLM", "64", sys, "EnableLUA", "1", "dword");
            object cpa = Reg.Get("HKLM", "64", sys, "ConsentPromptBehaviorAdmin");
            if (cpa != null && Convert.ToInt32(cpa) == 0 && (lua == null || Convert.ToInt32(lua) == 1))
                Add(Sev.Medio, "Protección", "UAC eleva sin preguntar", "ConsentPromptBehaviorAdmin = 0.", "", Fix.RegSet, "HKLM", "64", sys, "ConsentPromptBehaviorAdmin", "5", "dword");
            object ss = Reg.Get("HKLM", "64", @"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen");
            if (ss != null && Convert.ToInt32(ss) == 0)
                Add(Sev.Alto, "Protección", "SmartScreen desactivado por política", "SmartScreen avisa de descargas peligrosas.", "", Fix.RegValue, "HKLM", "64", @"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen");

            foreach (var sid in Reg.UserSids())
            {
                string u = Reg.UserName(sid);
                foreach (var t in new[] {
                    new[] { sid + @"\Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableTaskMgr", "Administrador de tareas BLOQUEADO" },
                    new[] { sid + @"\Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableRegistryTools", "Editor del registro BLOQUEADO" },
                    new[] { sid + @"\Software\Policies\Microsoft\Windows\System", "DisableCMD", "Símbolo del sistema BLOQUEADO" },
                    new[] { sid + @"\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoFolderOptions", "Opciones de carpeta BLOQUEADAS" },
                    new[] { sid + @"\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoRun", "Ejecutar (Win+R) BLOQUEADO" } })
                {
                    object v = Reg.Get("HKU", "64", t[0], t[1]);
                    if (v != null && v.ToString() != "0")
                        Add(Sev.Alto, "Protección", t[2] + " (" + u + ")", "El malware bloquea las herramientas que usarías para encontrarlo y eliminarlo (T1562).", "",
                            Fix.RegValue, "HKU", "64", t[0], t[1]);
                }
                object hid = Reg.Get("HKU", "64", sid + @"\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Hidden");
                object ext = Reg.Get("HKU", "64", sid + @"\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt");
                if (ext != null && Convert.ToInt32(ext) == 1)
                    Add(Sev.Bajo, "Protección", "Extensiones de archivo ocultas (" + u + ")", "Con las extensiones ocultas 'cancion.mp3.exe' se ve como 'cancion.mp3'. Gutiti las muestra.", "",
                        Fix.RegSet, "HKU", "64", sid + @"\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt", "0", "dword");
            }
            // Servicios de seguridad deshabilitados
            foreach (var svc in new[] { new[] { "WinDefend", "Microsoft Defender Antivirus" }, new[] { "mpssvc", "Firewall de Windows" }, new[] { "wscsvc", "Centro de seguridad" }, new[] { "wuauserv", "Windows Update" }, new[] { "SecurityHealthService", "Seguridad de Windows" } })
            {
                object st = Reg.Get("HKLM", "64", @"SYSTEM\CurrentControlSet\Services\" + svc[0], "Start");
                if (st != null && Convert.ToInt32(st) == 4)
                    Add(Sev.Critico, "Protección", "Servicio " + svc[1] + " DESHABILITADO", "El servicio " + svc[0] + " está configurado para no arrancar (T1562.001 / T1489).", "",
                        Fix.RegSet, "HKLM", "64", @"SYSTEM\CurrentControlSet\Services\" + svc[0], "Start", svc[0] == "wuauserv" ? "3" : "2", "dword");
            }
        }

        // ═════════════════════════ 15. Configuración de red ═════════════════════════
        public static readonly Regex HostsSecurityRx = new Regex(@"(^|\.)(microsoft|windowsupdate|defender|smartscreen|avast|kaspersky|eset|malwarebytes|norton|mcafee|bitdefender|virustotal|avg|sophos|trendmicro|f-secure)\b", RegexOptions.IgnoreCase);
        static readonly Regex HostsSensitiveRx = new Regex(@"(^|\.)(google|gmail|facebook|instagram|whatsapp|paypal|apple|icloud|amazon|mercadolibre|banco|bancoestado|santander|bci|itau|scotiabank|bank)\b", RegexOptions.IgnoreCase);

        static string HostsName(string line)
        {
            var p = Regex.Split(line.Split('#')[0].Trim(), @"\s+");
            return p.Length > 1 ? p[1] : "";
        }

        /// <summary>Una línea es peligrosa si envía un sitio de seguridad/banco/red social a una IP real (no a 0.0.0.0 ni a localhost).</summary>
        public static bool HostsLineIsMalicious(string line)
        {
            var p = Regex.Split(line.Split('#')[0].Trim(), @"\s+");
            if (p.Length < 2) return false;
            string ip = p[0];
            bool sink = ip == "0.0.0.0" || ip == "::" || ip == "::1" || ip.StartsWith("127.");
            if (sink) return false;
            for (int i = 1; i < p.Length; i++) if (HostsSecurityRx.IsMatch(p[i]) || HostsSensitiveRx.IsMatch(p[i])) return true;
            return false;
        }
        void NetConfig()
        {
            string hosts = Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts");
            try
            {
                var lines = File.ReadAllLines(hosts).Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith("#")).ToList();
                lines = lines.Where(l => !Regex.IsMatch(l, @"^(127\.0\.0\.1|::1)\s+localhost\s*$", RegexOptions.IgnoreCase)).ToList();
                if (lines.Count > 0)
                {
                    var bad = lines.Where(HostsLineIsMalicious).ToList();
                    var blockedSec = lines.Where(l => !HostsLineIsMalicious(l) && HostsSecurityRx.IsMatch(HostsName(l))).ToList();
                    if (bad.Count > 0)
                        Add(Sev.Critico, "Red", "Archivo hosts redirige sitios importantes (" + bad.Count + " línea(s))",
                            "Estas líneas envían sitios de seguridad, bancos o redes sociales a otra dirección: técnica de páginas falsas (T1565.001).\n" + string.Join("\n", bad.Take(15)) +
                            "\nLa solución desactiva SOLO esas líneas (las demás se conservan) y guarda una copia del archivo.", hosts, Fix.Hosts);
                    else if (blockedSec.Count > 0)
                        Add(Sev.Medio, "Red", "Archivo hosts bloquea sitios de seguridad o actualización (" + blockedSec.Count + ")",
                            "Si usas una herramienta de privacidad que bloquea telemetría, puede ser intencional. Si no, el malware hace esto para impedir que el antivirus se actualice.\n" + string.Join("\n", blockedSec.Take(15)),
                            hosts, Fix.Hosts);
                    else
                        Add(Sev.Info, "Red", "Archivo hosts con " + lines.Count + " entrada(s) personalizada(s)", "Ninguna redirige sitios de seguridad, bancos ni redes sociales.\n" + string.Join("\n", lines.Take(10)), hosts, Fix.None);
                }
            }
            catch { }
            foreach (var sid in Reg.UserSids())
            {
                string p = sid + @"\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
                object en = Reg.Get("HKU", "64", p, "ProxyEnable");
                string srv = Reg.Str(Reg.Get("HKU", "64", p, "ProxyServer"));
                string pac = Reg.Str(Reg.Get("HKU", "64", p, "AutoConfigURL"));
                if (!string.IsNullOrEmpty(pac))
                    Add(Sev.Alto, "Red", "Proxy automático (PAC) configurado (" + Reg.UserName(sid) + ")", "AutoConfigURL = " + pac + "\nUn PAC malicioso intercepta tu navegación (T1090).", "", Fix.Proxy, sid);
                else if (en != null && Convert.ToInt32(en) == 1)
                    Add(Sev.Medio, "Red", "Proxy activado (" + Reg.UserName(sid) + ")", "ProxyServer = " + srv + "\nSi no lo configuraste tú, alguien podría estar espiando tu tráfico.", "", Fix.Proxy, sid);
            }
            var known = new HashSet<string> { "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15", "76.76.2.0", "76.76.10.0" };
            using (var s = new ManagementObjectSearcher("SELECT Index,Description,DNSServerSearchOrder,DHCPEnabled FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled=True"))
                foreach (ManagementObject o in s.Get())
                {
                    var dns = o["DNSServerSearchOrder"] as string[];
                    if (dns == null) continue;
                    SystemInfo.Add("DNS (" + o["Description"] + "): " + string.Join(", ", dns));
                    var odd = dns.Where(d => !known.Contains(d) && !Regex.IsMatch(d, @"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80|fec0|::1|127\.)")).ToList();
                    if (odd.Count > 0)
                        Add(Sev.Bajo, "Red", "DNS no habitual en " + o["Description"], "Servidores: " + string.Join(", ", dns) +
                            "\nPuede ser el DNS normal de tu proveedor de internet. Un DNS malicioso redirige bancos y redes sociales a páginas falsas (T1565). La neutralización lo devuelve a automático (DHCP).",
                            "", Fix.Dns, Convert.ToString(o["Index"]));
                }
        }

        // ═════════════════════════ 16. Navegadores ═════════════════════════
        static readonly string[][] BrowserDefs = {
            new[] { "Chrome", @"AppData\Local\Google\Chrome\User Data", "chrome" },
            new[] { "Edge", @"AppData\Local\Microsoft\Edge\User Data", "edge" },
            new[] { "Brave", @"AppData\Local\BraveSoftware\Brave-Browser\User Data", "brave" },
            new[] { "Opera", @"AppData\Roaming\Opera Software\Opera Stable", "opera" },
            new[] { "Opera GX", @"AppData\Roaming\Opera Software\Opera GX Stable", "opera" },
            new[] { "Wave Browser", @"AppData\Local\WaveBrowser\User Data", "chrome" },
            new[] { "OneLaunch", @"AppData\Local\OneLaunch\User Data", "chrome" }
        };
        static readonly HashSet<string> SafeExt = new HashSet<string> {
            "ghbmnnjooekpmoecnnnilnnbdlolhkhi","nmmhkkegccagdldgiimedpiccmgmieda","pkedcjkdefgpdelpbcmbmeomcjbeemfm","aapocclcgogkmnckokdopfmhonfmgoek",
            "aohghmighlieiainnegkcijnfilokake","apdfllckaahabafndbhieahigkjlhalf","blpcfgokakmgnkcojhhkbfbldkacnbeo","felcaaldnbdncclmgdcncolpebgiejap",
            "pjkljhegncpnkpknbcohdijeoejaedia","mhjfbmdgcfjbbpaeojofohoefgiehjai","jmjflgjpcpepeafmmgdpfkogkghcpiha","neajdppkdcdipfabeoofebfddakdcjhd",
            "kmendfapggjehodndflmmgagdbamhnfd","nkeimhogjdpnpccoofpliimaahmaaome","fignfifoniblkonapihmkfakmlgkbkcf","dgiklkfkllikcanfonkcabmbdfmgleag","iglcjdemknebjbklcgkfaebgojjphkec"
        };

        void Browsers()
        {
            // Políticas forzadas: "Administrado por tu organización"
            var polKeys = new[] { @"SOFTWARE\Policies\Google\Chrome", @"SOFTWARE\Policies\Microsoft\Edge", @"SOFTWARE\Policies\BraveSoftware\Brave", @"SOFTWARE\Policies\Mozilla\Firefox", @"SOFTWARE\Policies\Chromium" };
            var roots = new List<string[]> { new[] { "HKLM", "64", "" }, new[] { "HKLM", "32", "" } };
            foreach (var sid in Reg.UserSids()) roots.Add(new[] { "HKU", "64", sid + "\\" });
            foreach (var r in roots)
                foreach (var pk in polKeys)
                {
                    string path = r[2] + pk;
                    using (var k = Reg.Open(r[0], r[1], path))
                    {
                        if (k == null || (k.ValueCount == 0 && k.SubKeyCount == 0)) continue;
                        var sb = new StringBuilder();
                        bool forced = false, offStore = false;
                        foreach (var n in k.GetValueNames().Take(12)) sb.AppendLine("  " + n + " = " + Reg.Str(k.GetValue(n)));
                        foreach (var sub in k.GetSubKeyNames())
                            using (var sk = k.OpenSubKey(sub))
                            {
                                if (sk == null) continue;
                                if (sub.Equals("ExtensionInstallForcelist", StringComparison.OrdinalIgnoreCase))
                                    foreach (var vn in sk.GetValueNames())
                                    {
                                        forced = true;
                                        string fv = (Reg.Str(sk.GetValue(vn)) ?? "").ToLowerInvariant();
                                        int semi = fv.IndexOf(';');
                                        if (semi > 0)
                                        {
                                            string upd = fv.Substring(semi + 1);
                                            if (!upd.Contains("clients2.google.com") && !upd.Contains("edge.microsoft.com") && !upd.Contains("addons.mozilla.org")) offStore = true;
                                        }
                                    }
                                foreach (var n in sk.GetValueNames().Take(8)) sb.AppendLine("  " + sub + "\\" + n + " = " + Reg.Str(sk.GetValue(n)));
                            }
                        string br = pk.Split('\\').Last();
                        var sevPol = offStore ? Sev.Critico : forced ? Sev.Medio : Sev.Bajo;
                        var pf = Add(sevPol, "Navegador", "Políticas en " + br + (offStore ? " (instala extensiones desde FUERA de la tienda oficial)" : forced ? " (instala extensiones a la fuerza)" : ""),
                            "Clave: " + Reg.Display(r[0], r[1], path) +
                            (offStore ? "\nUna extensión instalada a la fuerza desde fuera de la tienda oficial es la marca típica de un secuestrador de navegador (T1176)."
                                      : "\nLas empresas, colegios y controles parentales usan estas políticas. Si este PC es de casa y no configuraste nada, revisa la lista.") + "\n" + sb,
                            "", offStore ? Fix.RegKey : Fix.Manual, r[0], r[1], path);
                        if (!offStore) pf.Manual = "Si no reconoces estas políticas de " + br + ", revisa chrome://policy (o edge://policy) y quítalas desde la clave " + Reg.Display(r[0], r[1], path) + ".";
                    }
                }

            var ser = new JavaScriptSerializer(); ser.MaxJsonLength = int.MaxValue; ser.RecursionLimit = 512;
            foreach (var user in PathUtil.UserProfiles())
                foreach (var b in BrowserDefs)
                {
                    string root = Path.Combine(user, b[1]);
                    if (!Directory.Exists(root)) continue;
                    if (b[0] == "Wave Browser" || b[0] == "OneLaunch")
                        Add(Sev.Alto, "Navegador", b[0] + " instalado (" + Path.GetFileName(user) + ")",
                            "Navegador considerado software no deseado: se instala junto a convertidores de música/video, cambia el buscador y se reinstala con tareas programadas.", root, Fix.Manual)
                            .Manual = "Desinstala " + b[0] + " desde Configuración → Aplicaciones. Gutiti ya neutraliza sus tareas/servicios si están marcados.";
                    var profiles = new List<string>();
                    if (File.Exists(Path.Combine(root, "Preferences"))) profiles.Add(root);
                    try { profiles.AddRange(Directory.GetDirectories(root).Where(d => (Path.GetFileName(d) == "Default" || Path.GetFileName(d).StartsWith("Profile ")) && File.Exists(Path.Combine(d, "Preferences")))); } catch { }
                    foreach (var prof in profiles)
                    {
                        string pname = b[0] + " · " + Path.GetFileName(user) + (prof == root ? "" : " · " + Path.GetFileName(prof));
                        Extensions(prof, pname, b[2], ser);
                        Notifications(prof, pname, b[2], ser);
                    }
                }
        }

        void Extensions(string prof, string pname, string scheme, JavaScriptSerializer ser)
        {
            string ed = Path.Combine(prof, "Extensions");
            if (!Directory.Exists(ed)) return;
            foreach (var idDir in Directory.GetDirectories(ed))
            {
                string id = Path.GetFileName(idDir);
                if (SafeExt.Contains(id) || id == "Temp") continue;
                try
                {
                    var ver = Directory.GetDirectories(idDir).OrderByDescending(x => x).FirstOrDefault();
                    if (ver == null) continue;
                    string mf = Path.Combine(ver, "manifest.json");
                    if (!File.Exists(mf)) continue;
                    var m = ser.DeserializeObject(File.ReadAllText(mf)) as Dictionary<string, object>;
                    if (m == null) continue;
                    string name = Convert.ToString(m.ContainsKey("name") ? m["name"] : id);
                    if (name.StartsWith("__MSG_")) name = Msg(ver, name.Substring(6).TrimEnd('_'), ser) ?? name;
                    string upd = m.ContainsKey("update_url") ? Convert.ToString(m["update_url"]) : "";
                    var perms = new List<string>();
                    foreach (var key in new[] { "permissions", "host_permissions", "optional_permissions" })
                        if (m.ContainsKey(key) && m[key] is IEnumerable && !(m[key] is string))
                            foreach (var o in (IEnumerable)m[key]) if (o is string) perms.Add((string)o);
                    bool allUrls = perms.Any(p => p == "<all_urls>" || p.StartsWith("*://*/") || p.StartsWith("http://*/") || p.StartsWith("https://*/"));
                    bool powerful = perms.Any(p => p == "webRequest" || p == "webRequestBlocking" || p == "cookies" || p == "debugger" || p == "proxy" || p == "nativeMessaging" || p == "management" || p == "declarativeNetRequest");
                    bool store = upd.Contains("clients2.google.com") || upd.Contains("edge.microsoft.com") || upd.Contains("extension-updates.opera.com") || upd.Length == 0 && false;
                    Sev sev = Sev.Info; string why = "Extensión de la tienda oficial.";
                    if (!store && upd.Length > 0) { sev = Sev.Alto; why = "Se actualiza desde un servidor que NO es la tienda oficial: " + upd; }
                    else if (upd.Length == 0) { sev = Sev.Medio; why = "Instalada fuera de la tienda (sin URL de actualización: cargada manualmente o por un programa)."; }
                    if (allUrls && powerful) { if (sev == Sev.Info) sev = Sev.Bajo; else if (sev < Sev.Alto) sev = Sev.Alto; why += " Puede leer y modificar TODAS las páginas y su tráfico (" + string.Join(", ", perms.Where(p => !p.Contains("/")).Take(6)) + ")."; }
                    if (Pup.Match(name) != null || Regex.IsMatch(name, @"search|buscador|converter|pdf|weather|clima|coupon|cupones|mp3|youtube.*download|video.*download", RegexOptions.IgnoreCase) && sev >= Sev.Medio)
                    { if (sev < Sev.Alto) sev++; why += " Nombre típico de extensiones adware."; }
                    var f = Add(sev, "Extensión", name + " (" + pname + ")", why + "\nID: " + id + "\nCarpeta: " + ver + "\nMITRE ATT&CK: T1176 Browser Extensions", ver, sev >= Sev.Medio ? Fix.Manual : Fix.None);
                    f.Manual = "Quita la extensión '" + name + "' en " + scheme + "://extensions (" + pname + "). Si vuelve a aparecer, la trae la SINCRONIZACIÓN de tu cuenta: quítala estando conectado o desactiva la sincronización de extensiones.";
                }
                catch { }
            }
        }

        static string Msg(string ver, string key, JavaScriptSerializer ser)
        {
            foreach (var loc in new[] { "es", "es_419", "en", "en_US" })
            {
                string f = Path.Combine(ver, "_locales", loc, "messages.json");
                if (!File.Exists(f)) continue;
                try
                {
                    var d = ser.DeserializeObject(File.ReadAllText(f)) as Dictionary<string, object>;
                    if (d == null) continue;
                    foreach (var kv in d)
                        if (kv.Key.Equals(key, StringComparison.OrdinalIgnoreCase))
                        {
                            var inner = kv.Value as Dictionary<string, object>;
                            if (inner != null && inner.ContainsKey("message")) return Convert.ToString(inner["message"]);
                        }
                }
                catch { }
            }
            return null;
        }

        void Notifications(string prof, string pname, string scheme, JavaScriptSerializer ser)
        {
            try
            {
                var d = ser.DeserializeObject(File.ReadAllText(Path.Combine(prof, "Preferences"))) as Dictionary<string, object>;
                object o = Dig(d, "profile", "content_settings", "exceptions", "notifications");
                var n = o as Dictionary<string, object>;
                if (n == null) return;
                var allowed = new List<string>();
                foreach (var kv in n)
                {
                    var v = kv.Value as Dictionary<string, object>;
                    if (v != null && v.ContainsKey("setting") && Convert.ToInt32(v["setting"]) == 1) allowed.Add(kv.Key.Split(',')[0]);
                }
                if (allowed.Count == 0) return;
                var sus = allowed.Where(a => Regex.IsMatch(a, @"\.(xyz|top|online|site|click|live|space|icu|buzz|monster|rest|cfd|sbs|pw|tk|ml|ga|cf|gq|fun)(:\d+)?$|push|notif|captcha|robot|verify-|click-?allow|news\d{2,}", RegexOptions.IgnoreCase)).ToList();
                var f = Add(sus.Count > 0 ? Sev.Alto : Sev.Bajo, "Navegador",
                    allowed.Count + " sitio(s) pueden enviar notificaciones (" + pname + ")",
                    (sus.Count > 0 ? "Sitios sospechosos con permiso de notificación — son las típicas ventanas falsas de '¡Tienes virus!' (no son un virus en el PC, son anuncios del navegador):\n  • " + string.Join("\n  • ", sus) + "\n\n" : "")
                    + "Todos:\n  • " + string.Join("\n  • ", allowed.Take(30)), "", Fix.Manual);
                f.Manual = "Abre " + scheme + "://settings/content/notifications en " + pname + " y bloquea/elimina: " + string.Join(", ", (sus.Count > 0 ? sus : allowed).Take(15));
            }
            catch { }
        }

        static object Dig(Dictionary<string, object> d, params string[] keys)
        {
            object cur = d;
            foreach (var k in keys)
            {
                var dd = cur as Dictionary<string, object>;
                if (dd == null || !dd.ContainsKey(k)) return null;
                cur = dd[k];
            }
            return cur;
        }

        // ═════════════════════════ 17. Accesos directos ═════════════════════════
        static readonly HashSet<string> BrowserExe = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "launcher.exe", "iexplore.exe", "vivaldi.exe" };

        void Shortcuts()
        {
            var dirs = new List<KeyValuePair<string, bool>>();
            foreach (var u in PathUtil.UserProfiles())
            {
                dirs.Add(new KeyValuePair<string, bool>(Path.Combine(u, "Desktop"), false));
                dirs.Add(new KeyValuePair<string, bool>(Path.Combine(u, @"OneDrive\Desktop"), false));
                dirs.Add(new KeyValuePair<string, bool>(Path.Combine(u, @"OneDrive\Escritorio"), false));
                dirs.Add(new KeyValuePair<string, bool>(Path.Combine(u, @"AppData\Roaming\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar"), false));
                dirs.Add(new KeyValuePair<string, bool>(Path.Combine(u, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs"), true));
            }
            dirs.Add(new KeyValuePair<string, bool>(Path.Combine(PathUtil.UsersRoot, @"Public\Desktop"), false));
            dirs.Add(new KeyValuePair<string, bool>(Path.Combine(PathUtil.ProgramData, @"Microsoft\Windows\Start Menu\Programs"), true));
            int n = 0;
            Shell.RunSta(() =>
            {
                foreach (var d in dirs)
                {
                    if (!Directory.Exists(d.Key)) continue;
                    foreach (var f in PathUtil.SafeFiles(d.Key, d.Value, 4))
                    {
                        if (!f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)) continue;
                        n++;
                        string target, args;
                        if (!Lnk.Read(f, out target, out args)) continue;
                        string tname = PathUtil.FileName(target);
                        string la = (args ?? "").ToLowerInvariant();
                        if (BrowserExe.Contains(tname) && Regex.IsMatch(la, @"https?://|www\.|\.com|\.net|\.xyz|--load-extension|--disable-extensions-except"))
                        {
                            Add(Sev.Alto, "Acceso directo", Path.GetFileNameWithoutExtension(f) + " abre una página/extensión forzada",
                                "El acceso directo del navegador fue modificado para abrir: " + args + "\nArchivo: " + f + "\nMITRE ATT&CK: T1547.009 Shortcut Modification", f, Fix.Shortcut, f);
                        }
                        else if (PathUtil.Lol.Contains(tname))
                        {
                            var a = PathUtil.Assess("\"" + target + "\" " + args);
                            if (a.Sev < Sev.Medio) continue;
                            a.Techniques.Add("T1547.009 Shortcut Modification");
                            AddAssessed(a, "Acceso directo", Path.GetFileName(f), "Apunta a: " + target + " " + args + "\nArchivo: " + f, Fix.File, f).Path = f;
                        }
                    }
                }
            });
            L("   " + n + " accesos directos revisados", LogKind.Dim);
        }

        // ═════════════════════════ 18. Programas ═════════════════════════
        void Programs()
        {
            var roots = new List<string[]> {
                new[] { "HKLM", "64", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" },
                new[] { "HKLM", "32", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" } };
            foreach (var sid in Reg.UserSids()) roots.Add(new[] { "HKU", "64", sid + @"\Software\Microsoft\Windows\CurrentVersion\Uninstall" });
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int total = 0;
            foreach (var r in roots)
                using (var k = Reg.Open(r[0], r[1], r[2]))
                {
                    if (k == null) continue;
                    foreach (var sub in k.GetSubKeyNames())
                        using (var sk = k.OpenSubKey(sub))
                        {
                            if (sk == null) continue;
                            string name = Reg.Str(sk.GetValue("DisplayName"));
                            if (string.IsNullOrEmpty(name) || !seen.Add(name)) continue;
                            if (sk.GetValue("SystemComponent") != null && sk.GetValue("SystemComponent").ToString() == "1") continue;
                            total++;
                            string pub = Reg.Str(sk.GetValue("Publisher")) ?? "";
                            string date = Reg.Str(sk.GetValue("InstallDate")) ?? "";
                            string unins = Reg.Str(sk.GetValue("QuietUninstallString")) ?? Reg.Str(sk.GetValue("UninstallString")) ?? "";
                            string loc = Reg.Str(sk.GetValue("InstallLocation")) ?? "";
                            string pup = Pup.Match(name + " " + pub);
                            DateTime d;
                            bool recent = DateTime.TryParseExact(date, "yyyyMMdd", null, System.Globalization.DateTimeStyles.None, out d) && (DateTime.Now - d).TotalDays <= 45;
                            if (pup != null)
                                Add(Sev.Alto, "Programa", name, "Software no deseado / adware conocido (" + pup + "). Editor: " + pub + (date.Length > 0 ? " · Instalado: " + date : "") + "\nSuele llegar escondido dentro de instaladores de música, video o 'cracks'.",
                                    loc, Fix.Uninstall, name).Manual = "Desinstala '" + name + "' desde Configuración → Aplicaciones.";
                            else if (recent)
                                Add(Sev.Info, "Programa", "Instalado recientemente: " + name, "Fecha: " + d.ToString("dd/MM/yyyy") + " · Editor: " + (pub.Length > 0 ? pub : "(desconocido)") + "\nSi no reconoces este programa, podría ser lo que trajo el problema.", loc, Fix.None);
                        }
                }
            L("   " + total + " programas instalados revisados", LogKind.Dim);
        }

        // ═════════════════════════ 19. Archivos sueltos ═════════════════════════
        void LooseFiles()
        {
            var targets = new List<KeyValuePair<string, int>>();
            foreach (var u in PathUtil.UserProfiles())
            {
                targets.Add(new KeyValuePair<string, int>(Path.Combine(u, @"AppData\Roaming"), 1));
                targets.Add(new KeyValuePair<string, int>(Path.Combine(u, @"AppData\Local"), 1));
                targets.Add(new KeyValuePair<string, int>(Path.Combine(u, @"AppData\Local\Temp"), 0));
                targets.Add(new KeyValuePair<string, int>(Path.Combine(u, @"AppData\LocalLow"), 1));
                targets.Add(new KeyValuePair<string, int>(u, 0));
            }
            targets.Add(new KeyValuePair<string, int>(PathUtil.ProgramData, 1));
            targets.Add(new KeyValuePair<string, int>(Path.Combine(PathUtil.UsersRoot, "Public"), 1));
            targets.Add(new KeyValuePair<string, int>(PathUtil.WinDir + @"\Temp", 0));
            int n = 0;
            foreach (var t in targets)
            {
                if (!Directory.Exists(t.Key)) continue;
                foreach (var f in PathUtil.SafeFiles(t.Key, t.Value > 0, t.Value))
                {
                    string ext = Path.GetExtension(f);
                    if (!PathUtil.ExecExt.Contains(ext) || ext.Equals(".sys", StringComparison.OrdinalIgnoreCase)) continue;
                    if (!Safety.CanQuarantine(f)) continue;
                    if (f.ToLowerInvariant().Contains("\\appdata\\roaming\\npm\\")) continue;
                    n++;
                    bool root = string.Equals(Path.GetDirectoryName(f), t.Key, StringComparison.OrdinalIgnoreCase);
                    bool temp = t.Key.EndsWith("Temp", StringComparison.OrdinalIgnoreCase);
                    bool script = PathUtil.ScriptExt.Contains(ext);
                    FileAttributes attr = 0; try { attr = File.GetAttributes(f); } catch { }
                    bool hidden = (attr & FileAttributes.Hidden) != 0;
                    if (!root && !script && !hidden) continue; // dentro de subcarpetas sólo interesan scripts u ocultos
                    if (ext.Equals(".dll", StringComparison.OrdinalIgnoreCase) && !root) continue;
                    var sig = Sig.Check(f);
                    if (sig.Signed && !script) continue;
                    Sev sev;
                    if (script) sev = Sev.Medio;
                    else sev = temp ? Sev.Bajo : Sev.Alto;
                    if (hidden && sev < Sev.Critico) sev++;
                    string why = (script ? "Script " + ext : "Ejecutable SIN firma") + (root ? " suelto en la raíz de " : " dentro de ") + t.Key + (hidden ? " · OCULTO" : "")
                        + ". Los droppers y troyanos se copian justo aquí (T1036.005 / T1564.001).";
                    DateTime ct = DateTime.MinValue; try { ct = File.GetCreationTime(f); } catch { }
                    string url = Forensic.DownloadUrl(f);
                    var fi = Add(sev, "Archivo", Path.GetFileName(f), why + "\nRuta: " + f + "\nCreado: " + ct.ToString("dd/MM/yyyy HH:mm") + (url != null ? "\nDescargado desde: " + url : ""), f, Fix.File, f);
                    if (temp && !hidden) fi.Selected = false;
                }
            }
            L("   " + n + " archivos ejecutables revisados", LogKind.Dim);
        }

        // ═════════════════════════ 20. Descargas ═════════════════════════
        void Downloads()
        {
            foreach (var u in PathUtil.UserProfiles())
            {
                string d = Path.Combine(u, "Downloads");
                if (!Directory.Exists(d)) continue;
                foreach (var f in PathUtil.SafeFiles(d, true, 2))
                {
                    string ext = Path.GetExtension(f).ToLowerInvariant();
                    if (!(PathUtil.ExecExt.Contains(ext) || ext == ".zip" || ext == ".rar" || ext == ".7z" || ext == ".iso" || ext == ".img")) continue;
                    DateTime ct; try { ct = File.GetCreationTime(f); } catch { continue; }
                    if ((DateTime.Now - ct).TotalDays > 120) continue;
                    string url = Forensic.DownloadUrl(f);
                    var sig = PathUtil.ExecExt.Contains(ext) ? Sig.Check(f) : null;
                    bool dbl = Regex.IsMatch(Path.GetFileName(f), @"\.(mp3|mp4|pdf|doc|docx|jpg|png|txt)\.(exe|scr|com|bat|vbs|js|cmd|msi|lnk)$", RegexOptions.IgnoreCase);
                    bool musicy = Regex.IsMatch(Path.GetFileName(f) + " " + (url ?? ""), @"\b(mp3|music|musica|música|song|cancion|canción|spotify|youtube|yt|ytmp3|converter|downloader|crack|cracked|keygen|activator|kms|kmspico|repack)\b", RegexOptions.IgnoreCase);
                    Sev sev = Sev.Info; string why = "Archivo descargado recientemente.";
                    if (dbl) { sev = Sev.Critico; why = "Doble extensión: se disfraza de música/documento pero es un programa (T1036.007)."; }
                    else if (sig != null && !sig.Signed && musicy) { sev = Sev.Alto; why = "Ejecutable SIN firma con nombre/origen típico de descargadores de música, cracks o activadores: candidato fuerte a ser el origen de la infección."; }
                    else if (sig != null && !sig.Signed) { sev = Sev.Medio; why = "Ejecutable descargado SIN firma digital."; }
                    else if (musicy) { sev = Sev.Bajo; why = "Descarga relacionada con música/conversores: revisa si es lo que se instaló."; }
                    if (sev == Sev.Info && url == null) continue;
                    Add(sev, "Origen", Path.GetFileName(f), why + "\nRuta: " + f + "\nDescargado: " + ct.ToString("dd/MM/yyyy HH:mm") + (url != null ? "\nDesde: " + url : "") + (sig != null && sig.Signed ? "\nFirmado por: " + sig.Signer : ""),
                        f, sev >= Sev.Medio ? Fix.File : Fix.None, f);
                }
            }
        }

        // ═════════════════════════ 21. Ransomware ═════════════════════════
        void Ransomware()
        {
            var rx = new Regex(Defs.One("ransom", "note") ?? "^$", RegexOptions.IgnoreCase);
            var extRx = new Regex(Defs.One("ransom", "ext") ?? "^$", RegexOptions.IgnoreCase);
            foreach (var u in PathUtil.UserProfiles())
            {
                int encrypted = 0; var notes = new List<string>();
                foreach (var dir in new[] { "Desktop", "Documents", "Pictures", @"OneDrive\Desktop", @"OneDrive\Documentos", @"OneDrive\Escritorio" })
                {
                    string d = Path.Combine(u, dir);
                    if (!Directory.Exists(d)) continue;
                    int c = 0;
                    foreach (var f in PathUtil.SafeFiles(d, true, 2))
                    {
                        if (++c > 4000) break;
                        string fn = Path.GetFileName(f);
                        if (extRx.IsMatch(fn)) encrypted++;
                        if (rx.IsMatch(fn) && (fn.EndsWith(".txt", StringComparison.OrdinalIgnoreCase) || fn.EndsWith(".html", StringComparison.OrdinalIgnoreCase) || fn.EndsWith(".hta", StringComparison.OrdinalIgnoreCase))) notes.Add(f);
                    }
                }
                if (encrypted >= 5 || notes.Count >= 2)
                    Add(Sev.Critico, "Ransomware", "Indicios de ransomware en el perfil " + Path.GetFileName(u),
                        encrypted + " archivo(s) con extensión de cifrado y " + notes.Count + " posible(s) nota(s) de rescate.\n" + string.Join("\n", notes.Take(8)) +
                        "\nNO pagues. Consulta nomoreransom.org para herramientas gratuitas de descifrado (T1486).", notes.FirstOrDefault() ?? "", Fix.Manual)
                        .Manual = "Ransomware: no borres los archivos cifrados. Identifica la variante en https://id-ransomware.malwarehunterteam.com y busca descifrador en https://www.nomoreransom.org.";
            }
        }

        // ═════════════════════════ 22. Unidades ═════════════════════════
        void DrivesCheck()
        {
            string sys = PathUtil.SysDrive.ToUpperInvariant();
            foreach (var d in DriveInfo.GetDrives())
            {
                try
                {
                    if (!d.IsReady) continue;
                    string root = d.RootDirectory.FullName;
                    bool removable = d.DriveType == DriveType.Removable;
                    if (d.DriveType == DriveType.Fixed && !root.Equals(sys, StringComparison.OrdinalIgnoreCase))
                        Add(Sev.Info, "Unidad", "Otra partición/disco: " + root + " (" + d.VolumeLabel + ", " + (d.TotalSize / 1073741824) + " GB)",
                            "Si al 'formatear' sólo se borró " + sys + ", esta unidad conservó sus archivos y un virus aquí puede volver a infectar el PC. DEEP SCAN → Escaneo total la revisa.", root, Fix.None);
                    if (removable)
                        Add(Sev.Info, "Unidad", "USB / extraíble conectado: " + root + " (" + d.VolumeLabel + ")",
                            "Las memorias USB son la vía #1 de reinfección después de formatear. DEEP SCAN la escanea completa.", root, Fix.None);
                    if (d.DriveType != DriveType.Fixed && !removable) continue;

                    string ar = Path.Combine(root, "autorun.inf");
                    if (File.Exists(ar))
                    {
                        string txt = ""; try { txt = File.ReadAllText(ar); } catch { }
                        Add(removable ? Sev.Alto : Sev.Medio, "Unidad", "autorun.inf en " + root, "Archivo de autoejecución (técnica de gusanos USB, T1091).\n" + (txt.Length > 300 ? txt.Substring(0, 300) : txt), ar, Fix.File, ar);
                    }
                    if (!removable) continue;
                    bool shortcutVirus = false;
                    Shell.RunSta(() =>
                    {
                        foreach (var f in PathUtil.SafeFiles(root, false, 0))
                        {
                            string ext = Path.GetExtension(f).ToLowerInvariant();
                            FileAttributes at = 0; try { at = File.GetAttributes(f); } catch { }
                            if (ext == ".lnk")
                            {
                                string t, a; Lnk.Read(f, out t, out a);
                                string tn = PathUtil.FileName(t);
                                if (PathUtil.Lol.Contains(tn) || Regex.IsMatch(a ?? "", @"\.(vbs|js|jse|wsf|exe|dll|bat|cmd)", RegexOptions.IgnoreCase))
                                {
                                    shortcutVirus = true;
                                    Add(Sev.Critico, "USB", "Acceso directo malicioso: " + Path.GetFileName(f), "Virus de accesos directos de USB: al abrir 'tu carpeta' ejecuta: " + t + " " + a + " (T1091 / T1204.002)", f, Fix.File, f);
                                }
                            }
                            else if (PathUtil.ScriptExt.Contains(ext) || (ext == ".exe" && (at & FileAttributes.Hidden) != 0))
                                Add(Sev.Alto, "USB", Path.GetFileName(f) + " en la raíz de " + root, ((at & FileAttributes.Hidden) != 0 ? "Archivo OCULTO " : "Script ") + "en la raíz del USB: típico gusano de USB (T1091).", f, Fix.File, f);
                        }
                    });
                    foreach (var dir in Directory.GetDirectories(root))
                    {
                        var di = new DirectoryInfo(dir);
                        string n = di.Name.ToLowerInvariant();
                        if (n == "system volume information" || n == "$recycle.bin") continue;
                        if ((di.Attributes & FileAttributes.Hidden) != 0 && (di.Attributes & FileAttributes.System) != 0)
                            Add(shortcutVirus ? Sev.Alto : Sev.Medio, "USB", "Carpeta escondida por el virus: " + dir,
                                "El virus oculta tus carpetas y pone accesos directos falsos en su lugar. Gutiti la vuelve visible (no borra nada).", dir, Fix.Unhide, dir);
                    }
                }
                catch { }
            }
        }

        // ═════════════════════════ Correlación ═════════════════════════
        void Correlate()
        {
            // Si el mismo archivo aparece en varios lugares (inicio + tarea + proceso + red...), es una cadena de persistencia.
            var groups = list.Where(f => f.Severity >= Sev.Medio && !string.IsNullOrEmpty(f.Path) && File.Exists(f.Path))
                             .GroupBy(f => f.Path.ToLowerInvariant()).Where(g => g.Select(x => x.Category).Distinct().Count() >= 2).ToList();
            foreach (var g in groups)
            {
                var cats = g.Select(x => x.Category).Distinct().ToList();
                foreach (var f in g)
                {
                    if (f.Severity < Sev.Alto) f.Severity++;
                    f.Detail += "\n⛓ CORRELACIÓN: este mismo archivo aparece en " + cats.Count + " mecanismos (" + string.Join(", ", cats) + "): es una cadena de persistencia/reinfección.";
                }
                L("⛓ Cadena detectada: " + Path.GetFileName(g.Key) + " → " + string.Join(" + ", cats), LogKind.Bad);
            }
        }
    }

    // ───────────────────────────── Lectura/escritura de accesos directos (.lnk) ─────────────────────────────
    static class Lnk
    {
        public static bool Read(string path, out string target, out string args)
        {
            target = ""; args = "";
            try
            {
                Type t = Type.GetTypeFromProgID("WScript.Shell");
                object sh = Activator.CreateInstance(t);
                object lnk = t.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, sh, new object[] { path });
                target = Convert.ToString(lnk.GetType().InvokeMember("TargetPath", BindingFlags.GetProperty, null, lnk, null));
                args = Convert.ToString(lnk.GetType().InvokeMember("Arguments", BindingFlags.GetProperty, null, lnk, null));
                System.Runtime.InteropServices.Marshal.FinalReleaseComObject(lnk);
                System.Runtime.InteropServices.Marshal.FinalReleaseComObject(sh);
                return true;
            }
            catch { return false; }
        }

        public static bool ClearArgs(string path)
        {
            bool ok = false;
            Shell.RunSta(() =>
            {
                Type t = Type.GetTypeFromProgID("WScript.Shell");
                object sh = Activator.CreateInstance(t);
                object lnk = t.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, sh, new object[] { path });
                lnk.GetType().InvokeMember("Arguments", BindingFlags.SetProperty, null, lnk, new object[] { "" });
                lnk.GetType().InvokeMember("Save", BindingFlags.InvokeMethod, null, lnk, null);
                ok = true;
            });
            return ok;
        }
    }
}
