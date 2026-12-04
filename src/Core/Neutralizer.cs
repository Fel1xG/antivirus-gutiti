using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace Gutiti
{
    // ───────────────────────────── Reglas de seguridad: lo que Gutiti NUNCA toca ─────────────────────────────
    static class Safety
    {
        public static bool IsAdmin
        {
            get
            {
                try { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); }
                catch { return false; }
            }
        }

        /// <summary>
        /// Abre una URL o un archivo con los permisos del usuario, no de administrador.
        /// El Explorador ya está corriendo sin elevar y es quien abre el navegador o el visor.
        /// </summary>
        public static void OpenAsUser(string target)
        {
            if (string.IsNullOrEmpty(target)) return;
            Process.Start(new ProcessStartInfo(Path.Combine(PathUtil.WinDir, "explorer.exe"), "\"" + target.Replace("\"", "") + "\"") { UseShellExecute = false });
        }

        public static bool CanQuarantine(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string l;
            try { l = Path.GetFullPath(path).ToLowerInvariant(); } catch { return false; }
            string w = PathUtil.WinDir.ToLowerInvariant();
            // Nunca archivos del núcleo de Windows (excepto Temp)
            if (l.StartsWith(w + "\\") && !l.StartsWith(w + "\\temp\\")) return false;
            if (l.Contains("\\windows defender\\") || l.Contains("\\windowsapps\\")) return false;
            if (l.Contains("anydesk")) return false; // la sesión de soporte en curso
            if (l.StartsWith(Quarantine.Root.ToLowerInvariant())) return false;
            try { if (l == Process.GetCurrentProcess().MainModule.FileName.ToLowerInvariant()) return false; } catch { }
            // Firmado por Microsoft = no se toca
            var s = Sig.Check(path);
            if (s.Signed && s.Microsoft) return false;
            return true;
        }

        static readonly HashSet<string> CriticalProcs = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "csrss","lsass","wininit","winlogon","services","smss","system","registry","dwm","fontdrvhost","msmpeng","memcompression","secure system","lsaiso"
        };

        public static bool CanKill(Process p)
        {
            try
            {
                if (p.Id <= 4 || p.Id == Process.GetCurrentProcess().Id) return false;
                if (CriticalProcs.Contains(p.ProcessName)) return false;
                if (p.ProcessName.ToLowerInvariant().Contains("anydesk")) return false;
                string f = "";
                try { f = p.MainModule.FileName; } catch { }
                if (f.Length == 0) return false; // proceso protegido o ilegible: no se puede verificar qué es
                if (PathUtil.IsWindows(f) && !PathUtil.Lol.Contains(Path.GetFileName(f))) return false;
                return true;
            }
            catch { return false; }
        }
    }

    // ───────────────────────────── Cuarentena reversible ─────────────────────────────
    public class QEntry
    {
        public string Time, Kind, Original, Stored, Note;
        public string Line() { return string.Join("\t", new[] { Time, Kind, Original, Stored, Note ?? "" }); }
        public static QEntry Parse(string l)
        {
            var p = l.Split('\t');
            if (p.Length < 4) return null;
            return new QEntry { Time = p[0], Kind = p[1], Original = p[2], Stored = p[3], Note = p.Length > 4 ? p[4] : "" };
        }
    }

    static class Quarantine
    {
        /// <summary>
        /// %ProgramData%\Gutiti\Cuarentena con permisos SOLO para Administradores y SYSTEM.
        /// Así un programa sin permisos no puede editar el índice ni los respaldos para que "Restaurar" ejecute algo como administrador.
        /// </summary>
        public static readonly string Root = Path.Combine(PathUtil.ProgramData, @"Gutiti\Cuarentena");
        public static readonly string LegacyRoot = Path.Combine(PathUtil.SysDrive, "GutitiCuarentena");
        static string session;
        static bool secured;

        public static void EnsureRoot()
        {
            Directory.CreateDirectory(Root);
            if (secured) return;
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(true, false); // sin herencia (C:\ da Modificar a cualquier usuario)
            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            foreach (var who in new[] { admins, system })
                sec.AddAccessRule(new FileSystemAccessRule(who, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            sec.SetOwner(admins);
            Directory.SetAccessControl(Root, sec);
            secured = true;
        }

        /// <summary>Solo se restaura algo guardado dentro de la cuarentena protegida.</summary>
        static bool InsideRoot(string p)
        {
            if (string.IsNullOrEmpty(p)) return false;
            try { return Path.GetFullPath(p).StartsWith(Path.GetFullPath(Root).TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase); }
            catch { return false; }
        }

        /// <summary>Nombre único dentro de la sesión (evita que dos respaldos con el mismo nombre se pisen).</summary>
        public static string NewFile(string name)
        {
            string clean = new string((name ?? "archivo").Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c).ToArray());
            string dest = Path.Combine(Session, clean);
            int i = 1;
            while (File.Exists(dest)) dest = Path.Combine(Session, Path.GetFileNameWithoutExtension(clean) + "." + (i++) + Path.GetExtension(clean));
            return dest;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool MoveFileEx(string existing, string newName, int flags);

        public static string Session
        {
            get
            {
                if (session == null)
                {
                    EnsureRoot();
                    session = Path.Combine(Root, DateTime.Now.ToString("yyyyMMdd_HHmmss"));
                    Directory.CreateDirectory(session);
                    try { File.WriteAllText(Path.Combine(Root, "LEEME.txt"), "Cuarentena de Antivirus Gutiti.\r\nLos archivos aislados se guardan con extensión .gutiti para que no se abran por accidente con doble clic.\r\nSolo Administradores y SYSTEM pueden leer o modificar esta carpeta.\r\nindice.tsv registra la ruta original de cada uno; se restauran desde Gutiti.\r\n"); } catch { }
                }
                return session;
            }
        }

        static string Index { get { return Path.Combine(Root, "indice.tsv"); } }

        public static void Record(string kind, string original, string stored, string note)
        {
            var e = new QEntry { Time = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), Kind = kind, Original = Clean(original), Stored = Clean(stored), Note = Clean(note) };
            EnsureRoot();
            lock (Root) File.AppendAllText(Index, e.Line() + "\r\n", Encoding.UTF8);
        }

        static string Clean(string v) { return (v ?? "").Replace("\t", " ").Replace("\r", " ").Replace("\n", " "); }

        public static List<QEntry> Entries()
        {
            var l = new List<QEntry>();
            try { foreach (var line in File.ReadAllLines(Index, Encoding.UTF8)) { var e = QEntry.Parse(line); if (e != null) l.Add(e); } } catch { }
            return l;
        }

        public static bool Put(string path, Action<string, LogKind> log)
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return true;
            if (!Safety.CanQuarantine(path)) { log("   Protegido, no se toca: " + path, LogKind.Warn); return false; }
            KillByPath(path, log);
            string sha = Forensic.Sha256(path);
            string dest = NewFile(Path.GetFileName(path) + ".gutiti");
            try
            {
                File.SetAttributes(path, FileAttributes.Normal);
                File.Move(path, dest);
                Record("ARCHIVO", path, dest, "sha256=" + sha);
                log("   ✔ En cuarentena: " + path, LogKind.Ok);
                return true;
            }
            catch (Exception ex)
            {
                // Archivo bloqueado (en uso): primero se guarda una COPIA en cuarentena y recién entonces
                // se programa su eliminación para el próximo arranque. Sin copia no se borra nada.
                bool copied = false;
                try
                {
                    using (var src = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    using (var dst = new FileStream(dest, FileMode.CreateNew, FileAccess.Write))
                        src.CopyTo(dst);
                    copied = true;
                }
                catch { try { if (File.Exists(dest)) File.Delete(dest); } catch { } }
                if (copied && MoveFileEx(path, null, 4))
                {
                    Record("BORRADO-AL-REINICIAR", path, dest, "sha256=" + sha + " · " + ex.Message);
                    log("   ⟳ En uso (" + ex.Message + "): copia guardada en cuarentena; el original se elimina al REINICIAR.", LogKind.Warn);
                    return true;
                }
                log("   ✖ No se pudo aislar " + path + ": " + ex.Message, LogKind.Bad);
                return false;
            }
        }

        public static void KillByPath(string path, Action<string, LogKind> log)
        {
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    if (string.Equals(p.MainModule.FileName, path, StringComparison.OrdinalIgnoreCase) && Safety.CanKill(p))
                    {
                        p.Kill(); p.WaitForExit(3000);
                        log("   ✔ Proceso detenido: " + p.ProcessName + " (PID " + p.Id + ")", LogKind.Ok);
                    }
                }
                catch { }
            }
        }

        public static bool Restore(QEntry e, Action<string, LogKind> log)
        {
            try
            {
                if (e.Kind != "SERVICIO" && !InsideRoot(e.Stored)) { log("Respaldo fuera de la cuarentena protegida: no se restaura por seguridad (" + e.Stored + ")", LogKind.Bad); return false; }
                if (!string.IsNullOrEmpty(e.Stored) && e.Kind != "SERVICIO" && !File.Exists(e.Stored)) { log("El respaldo ya no existe: " + e.Stored, LogKind.Bad); return false; }
                if (e.Kind == "ARCHIVO" || e.Kind == "BORRADO-AL-REINICIAR")
                {
                    if (File.Exists(e.Original)) { log("Ya existe un archivo en " + e.Original, LogKind.Warn); return false; }
                    Directory.CreateDirectory(Path.GetDirectoryName(e.Original));
                    File.Move(e.Stored, e.Original);
                }
                else if (e.Kind == "HOSTS" || e.Kind == "ATAJO")
                {
                    if (File.Exists(e.Original)) File.SetAttributes(e.Original, FileAttributes.Normal);
                    File.Copy(e.Stored, e.Original, true);
                    if (e.Kind == "HOSTS") Shell.Run(Path.Combine(Environment.SystemDirectory, "ipconfig.exe"), "/flushdns");
                }
                else if (e.Kind == "REGISTRO")
                {
                    string view = e.Note == "32" ? " /reg:32" : " /reg:64";
                    int rc = Shell.Run(Path.Combine(Environment.SystemDirectory, "reg.exe"), "import \"" + e.Stored + "\"" + view);
                    if (rc != 0) { log("reg import falló (" + rc + ")", LogKind.Bad); return false; }
                }
                else if (e.Kind == "TAREA")
                {
                    int rc = Shell.Run(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), "/Create /TN \"" + e.Original + "\" /XML \"" + e.Stored + "\" /F");
                    if (rc != 0) { log("schtasks /create falló (" + rc + ")", LogKind.Bad); return false; }
                }
                else if (e.Kind == "SERVICIO")
                {
                    string start = string.IsNullOrEmpty(e.Note) ? "demand" : e.Note;
                    if (!System.Text.RegularExpressions.Regex.IsMatch(start, "^(boot|system|auto|demand|disabled)$")) start = "demand";
                    int rc = Shell.Run(Path.Combine(Environment.SystemDirectory, "sc.exe"), "config \"" + e.Original.Replace("\"", "") + "\" start= " + start);
                    if (rc != 0) { log("sc config falló (" + rc + ")", LogKind.Bad); return false; }
                }
                else { log("Esta acción no se puede deshacer automáticamente: " + e.Kind, LogKind.Warn); return false; }
                Record("RESTAURADO", e.Original, e.Stored, e.Kind);
                log("✔ Restaurado: " + e.Original, LogKind.Ok);
                return true;
            }
            catch (Exception ex) { log("No se pudo restaurar: " + ex.Message, LogKind.Bad); return false; }
        }
    }

    // ───────────────────────────── Neutralización de amenazas ─────────────────────────────
    static class Neutralizer
    {
        static int Order(Fix f)
        {
            switch (f)
            {
                case Fix.Process: return 0;
                case Fix.Wmi: return 1;
                case Fix.Task: return 2;
                case Fix.Service: return 3;
                case Fix.RegValue: case Fix.RegKey: case Fix.RegSet: return 4;
                case Fix.DefExclusion: return 5;
                case Fix.Shortcut: case Fix.File: case Fix.Unhide: return 6;
                default: return 7;
            }
        }

        public static List<Finding> Sort(IEnumerable<Finding> l) { return l.OrderBy(f => Order(f.FixKind)).ThenByDescending(f => f.Severity).ToList(); }

        public static bool CreateRestorePoint(Action<string, LogKind> log)
        {
            log("Creando punto de restauración del sistema (para poder deshacer todo)…", LogKind.Accent);
            try
            {
                const string srKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore";
                object oldFreq = Reg.Get("HKLM", "64", srKey, "SystemRestorePointCreationFrequency");
                object rc;
                try
                {
                    using (var k = Reg.Open("HKLM", "64", srKey, true))
                        if (k != null) k.SetValue("SystemRestorePointCreationFrequency", 0, RegistryValueKind.DWord);
                    var sr = new ManagementClass(new ManagementScope(@"\\.\root\default"), new ManagementPath("SystemRestore"), null);
                    rc = sr.InvokeMethod("CreateRestorePoint", new object[] { "Antivirus Gutiti - antes de solucionar", 12, 100 });
                }
                finally
                {
                    using (var k = Reg.Open("HKLM", "64", srKey, true))
                        if (k != null) { if (oldFreq == null) k.DeleteValue("SystemRestorePointCreationFrequency", false); else k.SetValue("SystemRestorePointCreationFrequency", oldFreq, RegistryValueKind.DWord); }
                }
                if (Convert.ToInt32(rc) == 0) { log("✔ Punto de restauración creado.", LogKind.Ok); return true; }
                log("No se pudo crear el punto de restauración (código " + rc + "; puede que Restaurar sistema esté apagado). Se continúa: los cambios igual quedan respaldados en la cuarentena.", LogKind.Warn);
            }
            catch (Exception ex) { log("Punto de restauración no disponible: " + ex.Message, LogKind.Warn); }
            return false;
        }

        static string Sys(string exe) { return Path.Combine(Environment.SystemDirectory, exe); }

        public static bool Apply(Finding f, Action<string, LogKind> log, List<string> manual)
        {
            var d = f.Data;
            log("→ " + f.Category + ": " + f.Title, LogKind.Accent);
            try
            {
                switch (f.FixKind)
                {
                    case Fix.Manual:
                        manual.Add(f.Manual ?? f.Detail);
                        f.Status = "Manual";
                        return true;

                    case Fix.RegValue:
                        {
                            if (!BackupKey(d[0], d[1], d[2])) throw new Exception("no se pudo respaldar la clave; por seguridad no se modifica");
                            using (var k = Reg.Open(d[0], d[1], d[2], true))
                                if (k != null) k.DeleteValue(d[3], false);
                            using (var k = Reg.Open(d[0], d[1], d[2]))
                                if (k != null && k.GetValue(d[3]) != null) throw new Exception("el valor sigue presente");
                            log("   ✔ Entrada de registro eliminada (respaldo en cuarentena)", LogKind.Ok);
                            break;
                        }
                    case Fix.RegKey:
                        {
                            if (!BackupKey(d[0], d[1], d[2])) throw new Exception("no se pudo respaldar la clave; por seguridad no se modifica");
                            using (var r = Reg.Root(d[0], d[1])) r.DeleteSubKeyTree(d[2], false);
                            log("   ✔ Clave eliminada (respaldo en cuarentena)", LogKind.Ok);
                            break;
                        }
                    case Fix.RegSet:
                        {
                            if (!BackupKey(d[0], d[1], d[2])) throw new Exception("no se pudo respaldar la clave; por seguridad no se modifica");
                            using (var r = Reg.Root(d[0], d[1]))
                            using (var k = r.CreateSubKey(d[2]))
                            {
                                if (d[5] == "dword") k.SetValue(d[3], int.Parse(d[4]), RegistryValueKind.DWord);
                                else k.SetValue(d[3], d[4], RegistryValueKind.String);
                            }
                            log("   ✔ Valor restaurado: " + d[3] + " = " + (d[4].Length == 0 ? "(vacío)" : d[4]), LogKind.Ok);
                            if (d[2].EndsWith("FirewallPolicy\\StandardProfile") || d[2].Contains("FirewallPolicy")) Shell.Run(Sys("netsh.exe"), "advfirewall set allprofiles state on");
                            break;
                        }
                    case Fix.Task:
                        {
                            if (d[0].StartsWith("\\Microsoft\\", StringComparison.OrdinalIgnoreCase))
                            { manual.Add("La tarea " + d[0] + " está en la carpeta de Windows. Revísala en el Programador de tareas; Gutiti no borra tareas del sistema."); f.Status = "Manual"; return true; }
                            string xml = Path.Combine(Environment.SystemDirectory, "Tasks") + d[0];
                            string bak = Quarantine.NewFile("tarea_" + Path.GetFileName(d[0]) + ".xml");
                            File.Copy(xml, bak, false);
                            Quarantine.Record("TAREA", d[0], bak, "");
                            int rc = Shell.Run(Sys("schtasks.exe"), "/Delete /TN \"" + d[0] + "\" /F");
                            if (rc != 0 && File.Exists(xml)) throw new Exception("schtasks devolvió " + rc);
                            log("   ✔ Tarea eliminada (XML respaldado)", LogKind.Ok);
                            break;
                        }
                    case Fix.Service:
                        {
                            string start = "demand";
                            object st = Reg.Get("HKLM", "64", @"SYSTEM\CurrentControlSet\Services\" + d[0], "Start");
                            string img = PathUtil.ExtractExe(PathUtil.Expand(Reg.Str(Reg.Get("HKLM", "64", @"SYSTEM\CurrentControlSet\Services\" + d[0], "ImagePath")) ?? ""));
                            if (img.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) img = PathUtil.WinDir + img.Substring(11);
                            else if (img.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase)) img = Path.Combine(PathUtil.WinDir, img);
                            int stv = st == null ? 3 : Convert.ToInt32(st);
                            var isig = File.Exists(img) ? Sig.Check(img) : null;
                            if (stv <= 1 || (isig != null && isig.Signed && isig.Microsoft) || (img.Length > 0 && PathUtil.IsWindows(img) && (isig == null || isig.Signed)))
                            {
                                manual.Add("El servicio/driver '" + d[0] + "' es de arranque o del sistema: deshabilitarlo podría impedir que Windows inicie. Revísalo con un técnico o con el escaneo de arranque de Defender.");
                                f.Status = "Manual";
                                return true;
                            }
                            if (st != null) start = new[] { "boot", "system", "auto", "demand", "disabled" }[Math.Min(4, Math.Max(0, Convert.ToInt32(st)))];
                            Quarantine.Record("SERVICIO", d[0], "", start);
                            Shell.Run(Sys("sc.exe"), "stop \"" + d[0] + "\"");
                            int rc = Shell.Run(Sys("sc.exe"), "config \"" + d[0] + "\" start= disabled");
                            if (rc != 0)
                            {
                                using (var k = Reg.Open("HKLM", "64", @"SYSTEM\CurrentControlSet\Services\" + d[0], true))
                                    if (k != null) k.SetValue("Start", 4, RegistryValueKind.DWord); else throw new Exception("sc config devolvió " + rc);
                            }
                            log("   ✔ Servicio/driver detenido y DESHABILITADO (no volverá a arrancar)", LogKind.Ok);
                            break;
                        }
                    case Fix.Wmi:
                        {
                            var scope = new ManagementScope(@"\\.\root\subscription"); scope.Connect();
                            var sb = new StringBuilder();
                            using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM __FilterToConsumerBinding")))
                                foreach (ManagementObject b in s.Get())
                                {
                                    string c = Convert.ToString(b["Consumer"]);
                                    if (c.Contains(d[0]) && c.Contains("\"" + d[1] + "\""))
                                    {
                                        string filt = Convert.ToString(b["Filter"]);
                                        sb.AppendLine("Binding: " + c + " <- " + filt);
                                        b.Delete();
                                        try { new ManagementObject(scope, new ManagementPath(filt), null).Delete(); sb.AppendLine("Filter borrado: " + filt); } catch { }
                                    }
                                }
                            using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM " + d[0])))
                                foreach (ManagementObject c in s.Get())
                                    if (Convert.ToString(c["Name"]) == d[1]) { sb.AppendLine(c.GetText(TextFormat.Mof)); c.Delete(); }
                            string bak = Path.Combine(Quarantine.Session, "wmi_" + d[1] + ".txt");
                            File.WriteAllText(bak, sb.ToString());
                            Quarantine.Record("WMI", d[0] + ":" + d[1], bak, "no reversible automáticamente");
                            log("   ✔ Suscripción WMI eliminada (consumer + filter + binding)", LogKind.Ok);
                            break;
                        }
                    case Fix.Process:
                        {
                            if (d[0] == "PID")
                            {
                                int pid = int.Parse(d[1]);
                                try
                                {
                                    var p = Process.GetProcessById(pid);
                                    if (!Safety.CanKill(p)) throw new Exception("proceso protegido o imposible de verificar");
                                    string now = ""; try { now = p.MainModule.FileName; } catch { }
                                    if (!string.IsNullOrEmpty(f.Path) && !string.Equals(now, f.Path, StringComparison.OrdinalIgnoreCase))
                                    { log("   (el PID " + pid + " ahora es otro programa: no se toca)", LogKind.Dim); break; }
                                    p.Kill(); p.WaitForExit(3000);
                                    log("   ✔ Proceso " + pid + " detenido", LogKind.Ok);
                                }
                                catch (ArgumentException) { log("   (el proceso ya no existe)", LogKind.Dim); }
                            }
                            else Quarantine.KillByPath(d[1], log);
                            break;
                        }
                    case Fix.File:
                        if (!Quarantine.Put(d[0], log)) throw new Exception("no se pudo aislar");
                        break;
                    case Fix.Hosts:
                        {
                            string hosts = Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts");
                            string bak = Quarantine.NewFile("hosts.bak");
                            File.Copy(hosts, bak, false);
                            Quarantine.Record("HOSTS", hosts, bak, "copia del hosts antes de limpiarlo");
                            var lines = File.ReadAllLines(hosts);
                            int off = 0;
                            for (int i = 0; i < lines.Length; i++)
                            {
                                string t = lines[i].Trim();
                                if (t.Length == 0 || t.StartsWith("#")) continue;
                                bool sec = Hunter.HostsLineIsMalicious(t) || Hunter.HostsSecurityRx.IsMatch(t);
                                if (sec) { lines[i] = "# [desactivada por Antivirus Gutiti " + DateTime.Now.ToString("dd/MM/yyyy") + "] " + lines[i]; off++; }
                            }
                            File.SetAttributes(hosts, FileAttributes.Normal);
                            File.WriteAllLines(hosts, lines);
                            Shell.Run(Sys("ipconfig.exe"), "/flushdns");
                            log("   ✔ hosts: " + off + " línea(s) peligrosa(s) desactivada(s); el resto se conserva", LogKind.Ok);
                            break;
                        }
                    case Fix.Proxy:
                        {
                            string p = d[0] + @"\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
                            BackupKey("HKU", "64", p);
                            using (var k = Reg.Open("HKU", "64", p, true))
                                if (k != null) { k.SetValue("ProxyEnable", 0, RegistryValueKind.DWord); k.DeleteValue("AutoConfigURL", false); }
                            Shell.Run(Sys("netsh.exe"), "winhttp reset proxy");
                            log("   ✔ Proxy desactivado", LogKind.Ok);
                            break;
                        }
                    case Fix.DefExclusion:
                        {
                            string kind = d[0];
                            Defender.RemoveExclusion(kind, d[1]);
                            Quarantine.Record("DEFENDER", "Exclusión " + kind + ": " + d[1], "", "se puede volver a añadir en Seguridad de Windows → Exclusiones");
                            log("   ✔ Exclusión eliminada: Defender vuelve a vigilar " + d[1], LogKind.Ok);
                            break;
                        }
                    case Fix.DefThreat:
                        Defender.RemoveActiveThreats(log);
                        break;
                    case Fix.DefEnable:
                        {
                            string pol = @"SOFTWARE\Policies\Microsoft\Windows Defender";
                            BackupKey("HKLM", "64", pol);
                            using (var k = Reg.Open("HKLM", "64", pol, true))
                                if (k != null) { k.DeleteValue("DisableAntiSpyware", false); k.DeleteValue("DisableAntiVirus", false); }
                            using (var k = Reg.Open("HKLM", "64", pol + @"\Real-Time Protection", true))
                                if (k != null) foreach (var v in k.GetValueNames()) if (v.StartsWith("Disable")) k.DeleteValue(v, false);
                            Shell.Run(Sys("sc.exe"), "config WinDefend start= auto");
                            try { Defender.EnableProtections(false); } catch (Exception ex) { log("   Defender rechazó el cambio: " + ex.Message, LogKind.Warn); }
                            log("   ✔ Protección de Defender reactivada", LogKind.Ok);
                            break;
                        }
                    case Fix.Shortcut:
                        {
                            string bak = Quarantine.NewFile(Path.GetFileName(d[0]));
                            File.Copy(d[0], bak, false);
                            Quarantine.Record("ATAJO", d[0], bak, "acceso directo original (copia)");
                            Lnk.ClearArgs(d[0]);
                            log("   ✔ Acceso directo limpiado", LogKind.Ok);
                            break;
                        }
                    case Fix.Uninstall:
                        {
                            // La cadena de desinstalación viene del registro (un usuario sin permisos puede escribirla):
                            // ejecutarla como administrador sería un riesgo. Se abre la lista oficial de Windows.
                            Safety.OpenAsUser("ms-settings:appsfeatures");
                            manual.Add("Se abrió Configuración → Aplicaciones. Busca '" + f.Title + "' y pulsa Desinstalar.");
                            f.Status = "Manual";
                            log("   ✔ Abierta la lista de aplicaciones de Windows", LogKind.Ok);
                            break;
                        }
                    case Fix.Dns:
                        {
                            using (var s = new ManagementObjectSearcher("SELECT * FROM Win32_NetworkAdapterConfiguration WHERE Index=" + int.Parse(d[0])))
                                foreach (ManagementObject o in s.Get())
                                {
                                    var inp = o.GetMethodParameters("SetDNSServerSearchOrder");
                                    inp["DNSServerSearchOrder"] = null;
                                    o.InvokeMethod("SetDNSServerSearchOrder", inp, null);
                                }
                            Shell.Run(Sys("ipconfig.exe"), "/flushdns");
                            log("   ✔ DNS devuelto a automático", LogKind.Ok);
                            break;
                        }
                    case Fix.Unhide:
                        Shell.Run(Sys("attrib.exe"), "-h -s -r \"" + d[0] + "\"");
                        Shell.Run(Sys("attrib.exe"), "-h -s -r \"" + d[0].TrimEnd('\\') + "\\*\" /s /d");
                        log("   ✔ Carpeta visible otra vez", LogKind.Ok);
                        break;
                }
                if (!string.IsNullOrEmpty(f.QuarantineFile)) Quarantine.Put(f.QuarantineFile, log);
                if (f.Status != "Manual") f.Status = "Neutralizado";
                return true;
            }
            catch (Exception ex)
            {
                f.Status = "Error";
                log("   ✖ " + ex.Message, LogKind.Bad);
                return false;
            }
        }

        static bool BackupKey(string hive, string view, string path)
        {
            using (var k = Reg.Open(hive, view, path)) if (k == null) return true; // no existe: nada que respaldar
            try
            {
                string safe = new string(path.Select(c => char.IsLetterOrDigit(c) ? c : '_').ToArray());
                if (safe.Length > 80) safe = safe.Substring(safe.Length - 80);
                string file = Quarantine.NewFile("reg_" + safe + ".reg");
                if (Reg.Export(hive, view, path, file) && File.Exists(file)) { Quarantine.Record("REGISTRO", Reg.Display(hive, view, path), file, view); return true; }
            }
            catch { }
            return false;
        }

        public static long CleanTemp(Action<string, LogKind> log)
        {
            long freed = 0; int files = 0;
            var dirs = PathUtil.UserProfiles().Select(u => Path.Combine(u, @"AppData\Local\Temp")).ToList();
            dirs.Add(Path.Combine(PathUtil.WinDir, "Temp"));
            foreach (var d in dirs)
            {
                if (!Directory.Exists(d)) continue;
                foreach (var f in PathUtil.SafeFiles(d, true, 10))
                {
                    try
                    {
                        var fi = new FileInfo(f);
                        if ((DateTime.Now - fi.LastWriteTime).TotalMinutes < 30) continue;
                        long len = fi.Length;
                        fi.Attributes = FileAttributes.Normal;
                        fi.Delete();
                        freed += len; files++;
                    }
                    catch { }
                }
                try
                {
                    foreach (var sub in Directory.GetDirectories(d))
                        try { if (!Directory.EnumerateFileSystemEntries(sub).Any()) Directory.Delete(sub); } catch { }
                }
                catch { }
            }
            log(string.Format("✔ Temporales: {0} archivos eliminados, {1:0.0} MB liberados", files, freed / 1048576.0), LogKind.Ok);
            return freed;
        }
    }
}
