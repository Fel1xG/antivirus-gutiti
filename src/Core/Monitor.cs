using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Text;
using System.Threading;

namespace Gutiti
{
    public class Alert
    {
        public DateTime Time = DateTime.Now;
        public Sev Severity;
        public string Kind = "", Text = "", Path = "";
    }

    /// <summary>
    /// Vigilancia en tiempo real (mientras Gutiti está abierto o en la bandeja).
    /// · Por EVENTOS (instantáneo y casi sin CPU): inicio de procesos (Win32_ProcessStartTrace), detecciones y cambios
    ///   de Microsoft Defender (registro Operational 1116/1117/5001/5007/5010/5012) y servicios nuevos (System 7045).
    /// · Por COMPARACIÓN cada ~30 s: servicios, drivers, tareas, inicio, exclusiones, Firewall, WMI y hosts.
    /// Gutiti AVISA; el bloqueo de archivos al abrirlos lo hace Microsoft Defender, que Gutiti mantiene encendido.
    /// </summary>
    class LiveMonitor
    {
        public event Action<Alert> OnAlert;
        Thread thread;
        volatile bool running;
        volatile int generation; // cada Start() crea una generación nueva; un hilo viejo que sigue vivo se retira solo
        public bool Running { get { return running; } }

        readonly List<IDisposable> watchers = new List<IDisposable>();
        ManagementEventWatcher procWatcher;
        volatile bool eventProcesses; // true = los procesos llegan por eventos y no hace falta sondear

        public void Start()
        {
            if (running) return;
            running = true;
            int gen = ++generation;
            StartEventWatchers();
            thread = new Thread(() => Loop(gen)) { IsBackground = true, Name = "GutitiMonitor", Priority = ThreadPriority.BelowNormal };
            thread.Start();
        }

        public void Stop()
        {
            running = false; generation++;
            StopEventWatchers();
        }

        // ───── Eventos de Windows ─────
        void StartEventWatchers()
        {
            eventProcesses = false;
            if (Safety.IsAdmin)
            {
                try
                {
                    procWatcher = new ManagementEventWatcher(new WqlEventQuery("SELECT ProcessID, ParentProcessID, ProcessName FROM Win32_ProcessStartTrace"));
                    procWatcher.EventArrived += (s, e) =>
                    {
                        try
                        {
                            int pid = Convert.ToInt32(e.NewEvent["ProcessID"]), ppid = Convert.ToInt32(e.NewEvent["ParentProcessID"]);
                            AssessNewProcess(pid, ppid);
                        }
                        catch { }
                    };
                    procWatcher.Start();
                    eventProcesses = true;
                }
                catch { procWatcher = null; }
            }
            Watch("Microsoft-Windows-Windows Defender/Operational",
                "*[System[(EventID=1116 or EventID=1117 or EventID=5001 or EventID=5007 or EventID=5010 or EventID=5012)]]", OnDefenderEvent);
            Watch("System", "*[System[(EventID=7045)]]", OnServiceInstalled);
        }

        void Watch(string log, string xpath, Action<EventRecord> handler)
        {
            try
            {
                var w = new EventLogWatcher(new EventLogQuery(log, PathType.LogName, xpath));
                w.EventRecordWritten += (s, e) => { if (e.EventRecord != null) using (e.EventRecord) { try { handler(e.EventRecord); } catch { } } };
                w.Enabled = true;
                lock (watchers) watchers.Add(w);
            }
            catch { }
        }

        void StopEventWatchers()
        {
            try { if (procWatcher != null) { procWatcher.Stop(); procWatcher.Dispose(); } } catch { }
            procWatcher = null; eventProcesses = false;
            lock (watchers)
            {
                foreach (var w in watchers) try { var ew = w as EventLogWatcher; if (ew != null) ew.Enabled = false; w.Dispose(); } catch { }
                watchers.Clear();
            }
        }

        static string Prop(EventRecord r, int i) { try { return r.Properties.Count > i ? Convert.ToString(r.Properties[i].Value) : ""; } catch { return ""; } }

        /// <summary>Ruta del archivo en eventos 1116/1117 ("file:_C:\x.exe; containerfile:_…" → "C:\x.exe").</summary>
        static string DefPath(EventRecord r)
        {
            string p = Prop(r, 21);
            foreach (var part in p.Split(';'))
            {
                string t = part.Trim();
                int i = t.IndexOf(":_");
                if (i > 0 && t.StartsWith("file", StringComparison.OrdinalIgnoreCase)) return t.Substring(i + 2);
            }
            return "";
        }

        static string Describe(EventRecord r)
        {
            string d = null;
            try { d = r.FormatDescription(); } catch { }
            if (string.IsNullOrEmpty(d)) return "";
            d = d.Replace("\r", "").Trim();
            return d.Length > 400 ? d.Substring(0, 400) + "…" : d;
        }

        void OnDefenderEvent(EventRecord r)
        {
            switch (r.Id)
            {
                case 1116: Raise(Sev.Critico, "Amenaza detectada", "Microsoft Defender detectó una amenaza: " + Prop(r, 7) + (DefPath(r).Length > 0 ? " en " + DefPath(r) : "") + ".", DefPath(r)); break;
                case 1117: Raise(Sev.Alto, "Amenaza bloqueada", "Microsoft Defender actuó contra " + Prop(r, 7) + (DefPath(r).Length > 0 ? " en " + DefPath(r) : "") + ".", DefPath(r)); break;
                case 5001: Raise(Sev.Critico, "Defensa desactivada", "La protección en tiempo real de Microsoft Defender se APAGÓ. Si no fuiste tú, actívala en Gutiti → Protección.", ""); break;
                case 5010: Raise(Sev.Alto, "Defensa desactivada", "Se desactivó el análisis de spyware y software no deseado de Defender.", ""); break;
                case 5012: Raise(Sev.Alto, "Defensa desactivada", "Se desactivó el análisis antivirus de Defender.", ""); break;
                case 5007:
                    string d = Describe(r);
                    if (d.IndexOf("Exclusions", StringComparison.OrdinalIgnoreCase) >= 0 || d.IndexOf("Exclusion", StringComparison.OrdinalIgnoreCase) >= 0)
                        Raise(Sev.Critico, "Cambio en Defender", "Se agregó o cambió una EXCLUSIÓN de Defender (el malware lo hace para esconderse).\n" + d, "");
                    else if (d.IndexOf("Disable", StringComparison.OrdinalIgnoreCase) >= 0)
                        Raise(Sev.Alto, "Cambio en Defender", "Se cambió la configuración de Defender.\n" + d, "");
                    break;
            }
        }

        void OnServiceInstalled(EventRecord r)
        {
            string name = Prop(r, 0), image = Prop(r, 1);
            var a = PathUtil.Assess(image);
            Sev sev = a.Sev < Sev.Medio ? Sev.Medio : a.Sev;
            Raise(sev, "Servicio nuevo", "Se instaló el servicio '" + name + "': " + image + " → " + a.Reason, a.File);
        }

        void AssessNewProcess(int pid, int ppid)
        {
            Hunter.ProcInfo p = null, parent = null;
            using (var s = new ManagementObjectSearcher("SELECT ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine FROM Win32_Process WHERE ProcessId=" + pid + " OR ProcessId=" + ppid))
                foreach (ManagementObject o in s.Get())
                {
                    var pi = new Hunter.ProcInfo { Pid = Convert.ToInt32(o["ProcessId"]), Ppid = Convert.ToInt32(o["ParentProcessId"]), Name = Convert.ToString(o["Name"]), Path = Convert.ToString(o["ExecutablePath"]), Cmd = Convert.ToString(o["CommandLine"]) };
                    if (pi.Pid == pid) p = pi; else parent = pi;
                }
            if (p == null || string.IsNullOrEmpty(p.Path)) return;
            var a = PathUtil.Lol.Contains(p.Name) ? PathUtil.Assess(string.IsNullOrEmpty(p.Cmd) ? p.Path : p.Cmd) : PathUtil.Assess("\"" + p.Path + "\"");
            if (a.Sev < Sev.Medio) return;
            Raise(a.Sev, "Proceso nuevo", p.Name + " (PID " + pid + ")" + (parent != null ? " iniciado por " + parent.Name : "") + " — " + a.Reason, p.Path);
        }

        bool Alive(int gen) { return running && gen == generation; }

        void Raise(Sev s, string kind, string text, string path)
        {
            var a = new Alert { Severity = s, Kind = kind, Text = text, Path = path ?? "" };
            var h = OnAlert;
            if (h != null) h(a);
        }

        void Loop(int gen)
        {
            Dictionary<string, string> baseline;
            HashSet<int> knownPids;
            var reinfected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            DateTime boot = LastBoot();
            try
            {
                baseline = Capture();
                knownPids = Pids();
                Raise(Sev.Info, "Monitor", "Línea base registrada: " + baseline.Count + " puntos críticos vigilados.", "");
            }
            catch (Exception ex) { Raise(Sev.Medio, "Monitor", "No se pudo crear la línea base: " + ex.Message, ""); if (gen == generation) running = false; return; }
            int tick = 0, failures = 0;
            bool warned = false;
            while (Alive(gen))
            {
                bool ok = true;
                if (!eventProcesses) { try { WatchProcesses(ref knownPids); } catch { ok = false; } }
                if (tick % 15 == 0 && Alive(gen)) // ~30 s: la comparación completa es la parte costosa
                {
                    try { Diff(ref baseline); } catch { ok = false; }
                    try { Reinfection(boot, reinfected); } catch { ok = false; }
                }
                failures = ok ? 0 : failures + 1;
                if (failures >= 5 && !warned)
                {
                    warned = true;
                    Raise(Sev.Medio, "Monitor", "La vigilancia tiene problemas para leer el sistema (WMI no responde). Algunas revisiones pueden estar fallando; reinicia Gutiti si persiste.", "");
                }
                if (failures == 0) warned = false;
                tick++;
                for (int i = 0; i < 20 && Alive(gen); i++) Thread.Sleep(100);
            }
            if (gen == generation || !running) Raise(Sev.Info, "Monitor", "Monitoreo detenido.", "");
        }

        static HashSet<int> Pids()
        {
            var set = new HashSet<int>();
            foreach (var p in Process.GetProcesses()) { set.Add(p.Id); p.Dispose(); }
            return set;
        }

        static DateTime LastBoot()
        {
            try
            {
                using (var s = new ManagementObjectSearcher("SELECT LastBootUpTime FROM Win32_OperatingSystem"))
                    foreach (ManagementObject o in s.Get()) return ManagementDateTimeConverter.ToDateTime(Convert.ToString(o["LastBootUpTime"]));
            }
            catch { }
            return DateTime.Now;
        }

        void WatchProcesses(ref HashSet<int> knownPids)
        {
            var nowIds = Pids();
            var known = knownPids;
            var fresh = nowIds.Where(id => !known.Contains(id)).ToList();
            knownPids = nowIds;
            if (fresh.Count == 0) return;
            var snap = Hunter.Snapshot();
            foreach (var pid in fresh)
            {
                Hunter.ProcInfo p;
                if (!snap.TryGetValue(pid, out p) || string.IsNullOrEmpty(p.Path)) continue;
                var a = PathUtil.Lol.Contains(p.Name) ? PathUtil.Assess(string.IsNullOrEmpty(p.Cmd) ? p.Path : p.Cmd) : PathUtil.Assess("\"" + p.Path + "\"");
                if (a.Sev < Sev.Medio) continue;
                Hunter.ProcInfo parent; snap.TryGetValue(p.Ppid, out parent);
                Raise(a.Sev, "Proceso nuevo", p.Name + " (PID " + pid + ")" + (parent != null ? " iniciado por " + parent.Name : "") + " — " + a.Reason, p.Path);
            }
        }

        static Dictionary<string, string> Capture()
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            using (var s = new ManagementObjectSearcher("SELECT Name,PathName,StartMode FROM Win32_Service"))
                foreach (ManagementObject o in s.Get()) d["Servicio|" + o["Name"]] = Convert.ToString(o["PathName"]) + " [" + o["StartMode"] + "]";
            using (var s = new ManagementObjectSearcher("SELECT Name,PathName FROM Win32_SystemDriver"))
                foreach (ManagementObject o in s.Get()) d["Driver|" + o["Name"]] = Convert.ToString(o["PathName"]);
            string troot = Path.Combine(Environment.SystemDirectory, "Tasks");
            foreach (var f in PathUtil.SafeFiles(troot, true, 8))
            {
                try { d["Tarea|" + f.Substring(troot.Length)] = File.GetLastWriteTimeUtc(f).Ticks.ToString(); } catch { }
            }
            var runs = new List<string[]> {
                new[] { "HKLM", "64", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run" }, new[] { "HKLM", "32", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run" },
                new[] { "HKLM", "64", @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" } };
            foreach (var sid in Reg.UserSids())
            {
                runs.Add(new[] { "HKU", "64", sid + @"\Software\Microsoft\Windows\CurrentVersion\Run" });
                runs.Add(new[] { "HKU", "64", sid + @"\Software\Microsoft\Windows\CurrentVersion\RunOnce" });
            }
            foreach (var r in runs)
                using (var k = Reg.Open(r[0], r[1], r[2]))
                    if (k != null) foreach (var n in k.GetValueNames()) d["Inicio|" + Reg.Display(r[0], r[1], r[2]) + "\\" + n] = Reg.Str(k.GetValue(n));
            foreach (var u in PathUtil.UserProfiles())
            {
                string sf = Path.Combine(u, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup");
                if (Directory.Exists(sf)) foreach (var f in PathUtil.SafeFiles(sf, false, 0)) d["Carpeta Inicio|" + f] = "";
            }
            try
            {
                var st = Defender.Status();
                d["Defender|TiempoReal"] = st.RealTime ? "ON" : "OFF";
                var scope = new ManagementScope(Defender.Ns); scope.Connect();
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT ExclusionPath,ExclusionProcess,ExclusionExtension FROM MSFT_MpPreference")))
                    foreach (ManagementObject mo in s.Get())
                        foreach (var kind in new[] { "Path", "Process", "Extension" })
                        {
                            var arr = mo["Exclusion" + kind] as string[];
                            if (arr != null) foreach (var e in arr) d["Exclusión Defender|" + kind + ":" + e] = "";
                        }
            }
            catch { }
            foreach (var prof in new[] { "StandardProfile", "PublicProfile" })
            {
                object v = Reg.Get("HKLM", "64", @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\" + prof, "EnableFirewall");
                d["Firewall|" + prof] = v == null ? "?" : v.ToString() == "1" ? "ON" : "OFF";
            }
            try
            {
                var scope = new ManagementScope(@"\\.\root\subscription"); scope.Connect();
                foreach (var cls in new[] { "CommandLineEventConsumer", "ActiveScriptEventConsumer" })
                    using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT Name FROM " + cls)))
                        foreach (ManagementObject o in s.Get()) d["WMI|" + cls + ":" + o["Name"]] = "";
            }
            catch { }
            try { d["hosts|"] = File.GetLastWriteTimeUtc(Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts")).Ticks.ToString(); } catch { }
            return d;
        }

        void Diff(ref Dictionary<string, string> baseline)
        {
            var now = Capture();
            foreach (var kv in now)
            {
                string old;
                string kind = kv.Key.Split('|')[0], name = kv.Key.Substring(kind.Length + 1);
                if (!baseline.TryGetValue(kv.Key, out old))
                {
                    Sev s = kind == "WMI" || kind == "Exclusión Defender" || kind == "Driver" ? Sev.Critico : Sev.Alto;
                    string val = kv.Value;
                    string path = "";
                    if (kind == "Servicio" || kind == "Inicio")
                    {
                        var a = PathUtil.Assess(val.Split('[')[0]);
                        path = a.File;
                        if (a.Sev < Sev.Medio && kind == "Servicio") s = Sev.Medio;
                        val += " → " + a.Reason;
                    }
                    Raise(s, "Nuevo " + kind, name + (string.IsNullOrEmpty(val) ? "" : " = " + val), path);
                }
                else if (old != kv.Value)
                {
                    if (kind == "Defender" && kv.Value == "OFF") Raise(Sev.Critico, "Defensa desactivada", "¡La protección en tiempo real de Defender se APAGÓ!", "");
                    else if (kind == "Firewall" && kv.Value == "OFF") Raise(Sev.Critico, "Defensa desactivada", "¡El Firewall (" + name + ") se APAGÓ!", "");
                    else if (kind == "hosts") Raise(Sev.Alto, "Modificación", "El archivo hosts fue modificado.", "");
                    else if (kind == "Tarea") Raise(Sev.Medio, "Modificación", "Tarea programada modificada: " + name, "");
                    else if (kind != "Defender" && kind != "Firewall") Raise(Sev.Medio, "Modificación", kind + " cambiado: " + name + " = " + kv.Value, "");
                }
            }
            baseline = now;
        }

        void Reinfection(DateTime boot, HashSet<string> alreadyRaised)
        {
            var all = Quarantine.Entries(); // se lee UNA vez por ciclo
            var restored = new HashSet<string>(all.Where(x => x.Kind == "RESTAURADO").Select(x => x.Original), StringComparer.OrdinalIgnoreCase);
            foreach (var e in all.Where(x => x.Kind == "ARCHIVO" || x.Kind == "BORRADO-AL-REINICIAR").GroupBy(x => x.Original, StringComparer.OrdinalIgnoreCase).Select(g => g.Last()))
            {
                if (restored.Contains(e.Original) || alreadyRaised.Contains(e.Original)) continue;
                if (e.Kind == "BORRADO-AL-REINICIAR")
                {
                    // Sigue existiendo hasta el próximo reinicio: eso es normal, no una reinfección.
                    DateTime t; if (!DateTime.TryParse(e.Time, out t) || t > boot) continue;
                }
                if (File.Exists(e.Original))
                {
                    alreadyRaised.Add(e.Original); // avisar una vez, no cada 10 segundos
                    Raise(Sev.Critico, "REINFECCIÓN", "Un archivo que Gutiti aisló volvió a aparecer: " + e.Original + " — algo lo está reinstalando (revisa tareas, servicios, USB y extensiones).", e.Original);
                }
            }
        }
    }

    /// <summary>SYSTEM INTEGRITY — estado real de las defensas y reparación de Windows con herramientas oficiales.</summary>
    static class Integrity
    {
        public class Check { public string Name, Value; public bool Ok; }

        public static List<Check> Status()
        {
            var l = new List<Check>();
            var st = Defender.Status();
            l.Add(new Check { Name = "Defender: protección en tiempo real", Ok = st.RealTime, Value = st.Available ? (st.RealTime ? "Activa" : "APAGADA") : "No disponible" });
            l.Add(new Check { Name = "Defender: protección contra alteraciones", Ok = st.Tamper, Value = st.Tamper ? "Activa" : "Desactivada" });
            l.Add(new Check { Name = "Defender: antigüedad de firmas", Ok = st.SignatureAge >= 0 && st.SignatureAge <= 3, Value = st.SignatureAge < 0 ? "?" : st.SignatureAge + " día(s)" });
            foreach (var prof in new[] { "StandardProfile", "PublicProfile" })
            {
                object v = Reg.Get("HKLM", "64", @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\" + prof, "EnableFirewall");
                bool on = v != null && Convert.ToInt32(v) == 1;
                l.Add(new Check { Name = "Firewall (" + (prof == "PublicProfile" ? "red pública" : "red privada") + ")", Ok = on, Value = on ? "Activo" : "APAGADO" });
            }
            object lua = Reg.Get("HKLM", "64", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA");
            l.Add(new Check { Name = "Control de cuentas de usuario (UAC)", Ok = lua == null || Convert.ToInt32(lua) == 1, Value = lua == null || Convert.ToInt32(lua) == 1 ? "Activo" : "DESACTIVADO" });
            object sb = Reg.Get("HKLM", "64", @"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled");
            bool sbOn = sb != null && Convert.ToInt32(sb) == 1;
            l.Add(new Check { Name = "Secure Boot (arranque seguro)", Ok = sbOn, Value = sbOn ? "Activo" : "Desactivado (se cambia en la BIOS)" });
            object vb = Reg.Get("HKLM", "64", @"SYSTEM\CurrentControlSet\Control\CI\Config", "VulnerableDriverBlocklistEnable");
            bool vbOn = vb == null || Convert.ToInt32(vb) == 1;
            l.Add(new Check { Name = "Bloqueo de drivers vulnerables (anti-BYOVD)", Ok = vbOn, Value = vbOn ? "Activo" : "DESACTIVADO" });
            object hvci = Reg.Get("HKLM", "64", @"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled");
            bool hv = hvci != null && Convert.ToInt32(hvci) == 1;
            l.Add(new Check { Name = "Integridad de memoria (HVCI)", Ok = hv, Value = hv ? "Activa" : "Desactivada (opcional, protege contra drivers maliciosos)" });
            string bcd = "";
            try { bcd = Shell.Capture(Path.Combine(Environment.SystemDirectory, "bcdedit.exe"), "/enum {current}", 15000).ToLowerInvariant(); } catch { }
            bool test = System.Text.RegularExpressions.Regex.IsMatch(bcd, @"testsigning\s+yes");
            l.Add(new Check { Name = "Modo de prueba de drivers (testsigning)", Ok = !test, Value = test ? "ACTIVADO (peligroso)" : "Desactivado" });
            object wu = Reg.Get("HKLM", "64", @"SYSTEM\CurrentControlSet\Services\wuauserv", "Start");
            bool wuOk = wu == null || Convert.ToInt32(wu) != 4;
            l.Add(new Check { Name = "Servicio Windows Update", Ok = wuOk, Value = wuOk ? "Habilitado" : "DESHABILITADO" });
            object ss = Reg.Get("HKLM", "64", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled");
            bool ssOk = ss == null || !string.Equals(ss.ToString(), "Off", StringComparison.OrdinalIgnoreCase);
            l.Add(new Check { Name = "SmartScreen (descargas)", Ok = ssOk, Value = ssOk ? "Activo" : "DESACTIVADO" });
            return l;
        }

        public static void HardenAll(Action<string, LogKind> log)
        {
            string sys = Environment.SystemDirectory;
            log("Reactivando defensas esenciales…", LogKind.Accent);
            Shell.Run(Path.Combine(sys, "sc.exe"), "config WinDefend start= auto");
            try { Defender.EnableProtections(true); log("   Defender: protecciones activadas + bloqueo de software no deseado (PUA)", LogKind.Ok); }
            catch (Exception ex) { log("   Defender no aceptó el cambio: " + ex.Message, LogKind.Warn); }
            Shell.Run(Path.Combine(sys, "netsh.exe"), "advfirewall set allprofiles state on", l => log("   " + l, LogKind.Dim), 60000, Shell.Oem);
            log("   Firewall: activado en todos los perfiles", LogKind.Ok);
            using (var r = Reg.Root("HKLM", "64"))
            {
                using (var k = r.CreateSubKey(@"SYSTEM\CurrentControlSet\Control\CI\Config")) k.SetValue("VulnerableDriverBlocklistEnable", 1, Microsoft.Win32.RegistryValueKind.DWord);
                log("   Bloqueo de drivers vulnerables: activado", LogKind.Ok);
                using (var k = r.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", true))
                    if (k != null && k.GetValue("EnableLUA") != null && Convert.ToInt32(k.GetValue("EnableLUA")) == 0) { k.SetValue("EnableLUA", 1, Microsoft.Win32.RegistryValueKind.DWord); log("   UAC: reactivado (requiere reinicio)", LogKind.Ok); }
            }
            Shell.Run(Path.Combine(sys, "sc.exe"), "config wuauserv start= demand");
            log("✔ Defensas reforzadas. Nota: Secure Boot y la protección contra alteraciones se activan manualmente (BIOS / Seguridad de Windows).", LogKind.Ok);
        }

        public static void Sfc(Action<string, LogKind> log)
        {
            log("SFC: verificando y reparando archivos protegidos de Windows (10–30 min)…", LogKind.Accent);
            var last = "";
            Shell.Run(Path.Combine(Environment.SystemDirectory, "sfc.exe"), "/scannow", l =>
            {
                string t = l.Trim();
                if (t.Length == 0 || t == last) return;
                last = t;
                log("   " + t, LogKind.Dim);
            }, 0, Encoding.Unicode);
        }

        public static void Dism(Action<string, LogKind> log)
        {
            log("DISM: reparando la imagen de Windows desde Windows Update (puede tardar)…", LogKind.Accent);
            Shell.Run(Path.Combine(Environment.SystemDirectory, "dism.exe"), "/Online /Cleanup-Image /RestoreHealth", l =>
            {
                string t = l.Trim();
                if (t.Length == 0 || t.StartsWith("[") && !t.Contains("100")) return;
                log("   " + t, LogKind.Dim);
            }, 0, Shell.Oem);
        }
    }
}
