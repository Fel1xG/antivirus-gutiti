using System;
using System.Collections.Generic;
using System.Diagnostics;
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
    /// LIVE MONITORING — vigila los puntos donde una amenaza intenta volver mientras Gutiti está abierto:
    /// procesos nuevos, servicios, tareas, claves Run, carpetas de inicio, Defender, Firewall y archivos en cuarentena que reaparecen.
    /// </summary>
    class LiveMonitor
    {
        public event Action<Alert> OnAlert;
        Thread thread;
        volatile bool running;
        public bool Running { get { return running; } }

        Dictionary<string, string> baseline;
        HashSet<int> knownPids;

        public void Start()
        {
            if (running) return;
            running = true;
            thread = new Thread(Loop) { IsBackground = true, Name = "GutitiMonitor" };
            thread.Start();
        }

        public void Stop() { running = false; }

        void Raise(Sev s, string kind, string text, string path)
        {
            var a = new Alert { Severity = s, Kind = kind, Text = text, Path = path ?? "" };
            var h = OnAlert;
            if (h != null) h(a);
        }

        void Loop()
        {
            try
            {
                baseline = Capture();
                knownPids = new HashSet<int>(Process.GetProcesses().Select(p => p.Id));
                Raise(Sev.Info, "Monitor", "Línea base registrada: " + baseline.Count + " puntos críticos vigilados.", "");
            }
            catch (Exception ex) { Raise(Sev.Medio, "Monitor", "No se pudo crear la línea base: " + ex.Message, ""); running = false; return; }
            int tick = 0;
            while (running)
            {
                try { WatchProcesses(); } catch { }
                if (tick % 5 == 0)
                {
                    try { Diff(); } catch { }
                    try { Reinfection(); } catch { }
                }
                tick++;
                for (int i = 0; i < 20 && running; i++) Thread.Sleep(100);
            }
            Raise(Sev.Info, "Monitor", "Monitoreo detenido.", "");
        }

        void WatchProcesses()
        {
            var now = Process.GetProcesses();
            var nowIds = new HashSet<int>(now.Select(p => p.Id));
            var fresh = nowIds.Where(id => !knownPids.Contains(id)).ToList();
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

        void Diff()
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

        void Reinfection()
        {
            foreach (var e in Quarantine.Entries().Where(x => x.Kind == "ARCHIVO" || x.Kind == "BORRADO-AL-REINICIAR").GroupBy(x => x.Original).Select(g => g.Last()))
            {
                if (e.Original.Contains("(")) continue;
                bool restored = Quarantine.Entries().Any(x => x.Kind == "RESTAURADO" && x.Original == e.Original);
                if (restored) continue;
                if (File.Exists(e.Original))
                {
                    Raise(Sev.Critico, "REINFECCIÓN", "¡Un archivo neutralizado volvió a aparecer! " + e.Original + " — algo lo está reinstalando (revisa tareas, servicios, USB y extensiones).", e.Original);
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
