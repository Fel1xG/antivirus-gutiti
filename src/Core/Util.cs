using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Gutiti
{
    // ───────────────────────────── Procesos externos ─────────────────────────────
    static class Shell
    {
        static Process current;
        static readonly object lk = new object();
        public static volatile bool CancelRequested;

        public static Encoding Oem
        {
            get
            {
                try { return Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage); }
                catch { return Encoding.Default; }
            }
        }

        public static int Run(string file, string args, Action<string> line, int timeoutMs, Encoding enc)
        {
            var psi = new ProcessStartInfo(file, args);
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.WindowStyle = ProcessWindowStyle.Hidden;
            if (enc != null) { psi.StandardOutputEncoding = enc; psi.StandardErrorEncoding = enc; }
            using (var p = new Process())
            {
                p.StartInfo = psi;
                DataReceivedEventHandler h = (s, e) =>
                {
                    if (e.Data == null || line == null) return;
                    string t = e.Data.Replace("\0", "").TrimEnd();
                    if (t.Trim().Length > 0) line(t);
                };
                p.OutputDataReceived += h;
                p.ErrorDataReceived += h;
                p.Start();
                lock (lk) current = p;
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();
                bool done = timeoutMs > 0 ? p.WaitForExit(timeoutMs) : WaitInfinite(p);
                if (!done) { try { p.Kill(); } catch { } lock (lk) current = null; return -999; }
                p.WaitForExit();
                lock (lk) current = null;
                return p.ExitCode;
            }
        }

        static bool WaitInfinite(Process p) { p.WaitForExit(); return true; }

        public static int Run(string file, string args) { return Run(file, args, null, 120000, null); }

        public static string Capture(string file, string args, int timeoutMs)
        {
            var sb = new StringBuilder();
            Run(file, args, l => { lock (sb) sb.AppendLine(l); }, timeoutMs, Oem);
            return sb.ToString();
        }

        public static void KillCurrent()
        {
            CancelRequested = true;
            lock (lk)
            {
                if (current != null) { try { current.Kill(); } catch { } }
            }
        }

        public static void RunSta(Action a)
        {
            Exception err = null;
            var t = new Thread(() => { try { a(); } catch (Exception ex) { err = ex; } });
            t.SetApartmentState(ApartmentState.STA);
            t.IsBackground = true;
            t.Start();
            t.Join();
            if (err != null) throw err;
        }
    }

    // ───────────────────────────── Registro ─────────────────────────────
    static class Reg
    {
        public static RegistryKey Root(string hive, string view)
        {
            var v = view == "32" ? RegistryView.Registry32 : RegistryView.Registry64;
            RegistryHive h = hive == "HKLM" ? RegistryHive.LocalMachine : hive == "HKU" ? RegistryHive.Users : RegistryHive.CurrentUser;
            return RegistryKey.OpenBaseKey(h, v);
        }

        public static RegistryKey Open(string hive, string view, string path, bool writable)
        {
            try { using (var r = Root(hive, view)) return r.OpenSubKey(path, writable); }
            catch { return null; }
        }

        public static RegistryKey Open(string hive, string view, string path) { return Open(hive, view, path, false); }

        public static object Get(string hive, string view, string path, string name)
        {
            using (var k = Open(hive, view, path)) return k == null ? null : k.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        }

        public static string Str(object o)
        {
            if (o == null) return null;
            var arr = o as string[];
            if (arr != null) return string.Join(" ", arr);
            return o.ToString();
        }

        public static List<string> UserSids()
        {
            var l = new List<string>();
            try
            {
                foreach (var n in Registry.Users.GetSubKeyNames())
                    if (n.StartsWith("S-1-5-21-") && !n.EndsWith("_Classes")) l.Add(n);
            }
            catch { }
            return l;
        }

        public static string UserName(string sid)
        {
            try
            {
                string p = Str(Get("HKLM", "64", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + sid, "ProfileImagePath"));
                if (!string.IsNullOrEmpty(p)) return Path.GetFileName(p);
            }
            catch { }
            return sid;
        }

        public static string Display(string hive, string view, string path)
        {
            string h = hive == "HKLM" ? "HKLM" : hive == "HKU" ? "HKU" : "HKCU";
            return h + "\\" + path + (view == "32" ? " (32 bits)" : "");
        }

        public static bool Export(string hive, string view, string path, string file)
        {
            string h = hive == "HKLM" ? "HKLM" : hive == "HKU" ? "HKU" : "HKCU";
            int rc = Shell.Run(Path.Combine(Environment.SystemDirectory, "reg.exe"),
                "export \"" + h + "\\" + path + "\" \"" + file + "\" /y /reg:" + (view == "32" ? "32" : "64"));
            return rc == 0;
        }
    }

    // ───────────────────────────── Firmas digitales (Authenticode + catálogo) ─────────────────────────────
    public class SigInfo
    {
        public bool Signed;
        public bool Catalog;
        public string Signer = "";
        public bool Microsoft { get { return Signer.IndexOf("Microsoft", StringComparison.OrdinalIgnoreCase) >= 0 || Catalog; } } // en el catálogo de Windows = parte del sistema
    }

    static class Sig
    {
        static readonly Dictionary<string, SigInfo> cache = new Dictionary<string, SigInfo>(StringComparer.OrdinalIgnoreCase);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        class WINTRUST_FILE_INFO
        {
            public uint cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
            public string pcwszFilePath;
            public IntPtr hFile = IntPtr.Zero;
            public IntPtr pgKnownSubject = IntPtr.Zero;
        }

        [StructLayout(LayoutKind.Sequential)]
        class WINTRUST_DATA
        {
            public uint cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
            public IntPtr pPolicyCallbackData = IntPtr.Zero;
            public IntPtr pSIPClientData = IntPtr.Zero;
            public uint dwUIChoice = 2;             // WTD_UI_NONE
            public uint fdwRevocationChecks = 0;    // WTD_REVOKE_NONE
            public uint dwUnionChoice = 1;          // WTD_CHOICE_FILE
            public IntPtr pFile;
            public uint dwStateAction = 0;
            public IntPtr hWVTStateData = IntPtr.Zero;
            public IntPtr pwszURLReference = IntPtr.Zero;
            public uint dwProvFlags = 0x00001000;   // WTD_CACHE_ONLY_URL_RETRIEVAL (sin red)
            public uint dwUIContext = 0;
            public IntPtr pSignatureSettings = IntPtr.Zero;
        }

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
        static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid action, WINTRUST_DATA data);

        [DllImport("wintrust.dll", SetLastError = true)]
        static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, IntPtr pgSubsystem, [MarshalAs(UnmanagedType.LPWStr)] string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);
        [DllImport("wintrust.dll", SetLastError = true)]
        static extern bool CryptCATAdminAcquireContext(out IntPtr phCatAdmin, IntPtr pgSubsystem, uint dwFlags);
        [DllImport("wintrust.dll", SetLastError = true)]
        static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile, ref uint pcbHash, byte[] pbHash, uint dwFlags);
        [DllImport("wintrust.dll", SetLastError = true)]
        static extern bool CryptCATAdminCalcHashFromFileHandle(IntPtr hFile, ref uint pcbHash, byte[] pbHash, uint dwFlags);
        [DllImport("wintrust.dll", SetLastError = true)]
        static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, IntPtr phPrevCatInfo);
        [DllImport("wintrust.dll", SetLastError = true)]
        static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);
        [DllImport("wintrust.dll", SetLastError = true)]
        static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

        static readonly Guid GenericVerifyV2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        public static SigInfo Check(string path)
        {
            if (string.IsNullOrEmpty(path)) return new SigInfo();
            lock (cache) { SigInfo c; if (cache.TryGetValue(path, out c)) return c; }
            var r = new SigInfo();
            try
            {
                if (File.Exists(path))
                {
                    r.Signed = VerifyEmbedded(path);
                    if (r.Signed)
                    {
                        try { r.Signer = CN(X509Certificate.CreateFromSignedFile(path).Subject); } catch { }
                    }
                    else if (InCatalog(path))
                    {
                        r.Signed = true; r.Catalog = true; r.Signer = "Catálogo de Windows";
                    }
                }
            }
            catch { }
            lock (cache) cache[path] = r;
            return r;
        }

        static bool VerifyEmbedded(string path)
        {
            var fi = new WINTRUST_FILE_INFO();
            fi.pcwszFilePath = path;
            IntPtr p = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
            try
            {
                Marshal.StructureToPtr(fi, p, false);
                var d = new WINTRUST_DATA();
                d.pFile = p;
                return WinVerifyTrust(IntPtr.Zero, GenericVerifyV2, d) == 0;
            }
            finally
            {
                Marshal.DestroyStructure(p, typeof(WINTRUST_FILE_INFO));
                Marshal.FreeHGlobal(p);
            }
        }

        static bool InCatalog(string path)
        {
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                IntPtr h = fs.SafeFileHandle.DangerousGetHandle();
                IntPtr admin;
                bool v2 = false;
                try { v2 = CryptCATAdminAcquireContext2(out admin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0); }
                catch (EntryPointNotFoundException) { admin = IntPtr.Zero; }
                if (v2)
                {
                    try
                    {
                        uint size = 0;
                        CryptCATAdminCalcHashFromFileHandle2(admin, h, ref size, null, 0);
                        if (size > 0 && size < 1024)
                        {
                            var hash = new byte[size];
                            if (CryptCATAdminCalcHashFromFileHandle2(admin, h, ref size, hash, 0))
                            {
                                IntPtr cat = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, IntPtr.Zero);
                                if (cat != IntPtr.Zero) { CryptCATAdminReleaseCatalogContext(admin, cat, 0); return true; }
                            }
                        }
                    }
                    finally { CryptCATAdminReleaseContext(admin, 0); }
                }
                // Catálogos antiguos con SHA1
                if (CryptCATAdminAcquireContext(out admin, IntPtr.Zero, 0))
                {
                    try
                    {
                        uint size = 0;
                        CryptCATAdminCalcHashFromFileHandle(h, ref size, null, 0);
                        if (size > 0 && size < 1024)
                        {
                            var hash = new byte[size];
                            if (CryptCATAdminCalcHashFromFileHandle(h, ref size, hash, 0))
                            {
                                IntPtr cat = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, IntPtr.Zero);
                                if (cat != IntPtr.Zero) { CryptCATAdminReleaseCatalogContext(admin, cat, 0); return true; }
                            }
                        }
                    }
                    finally { CryptCATAdminReleaseContext(admin, 0); }
                }
            }
            return false;
        }

        public static string CN(string subject)
        {
            if (string.IsNullOrEmpty(subject)) return "";
            var m = Regex.Match(subject, "CN=(\"[^\"]+\"|[^,]+)");
            return m.Success ? m.Groups[1].Value.Trim('"', ' ') : subject;
        }
    }

    // ───────────────────────────── Evaluación de rutas y comandos ─────────────────────────────
    public class Assessment
    {
        public Sev Sev;
        public string Reason = "";
        public string File = "";
        public bool Exists;
        public bool Signed;
        public string Signer = "";
        public string Payload;
        public bool Lol;
        public List<string> Techniques = new List<string>();
    }

    static class PathUtil
    {
        public static readonly string WinDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\');
        public static readonly string ProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData).TrimEnd('\\');
        public static readonly string UsersRoot = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)).TrimEnd('\\');
        public static readonly string SysDrive = Path.GetPathRoot(Environment.SystemDirectory);

        public static readonly HashSet<string> Lol = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "powershell.exe","pwsh.exe","cmd.exe","wscript.exe","cscript.exe","mshta.exe","rundll32.exe","regsvr32.exe",
            "conhost.exe","forfiles.exe","bitsadmin.exe","certutil.exe","curl.exe","msbuild.exe","installutil.exe",
            "regasm.exe","regsvcs.exe","wmic.exe","msiexec.exe","java.exe","javaw.exe","pythonw.exe","python.exe",
            "node.exe","hh.exe","cmstp.exe","odbcconf.exe","pcalua.exe","scriptrunner.exe","schtasks.exe","bash.exe","wsl.exe"
        };

        public static readonly HashSet<string> SystemNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "svchost.exe","csrss.exe","lsass.exe","winlogon.exe","services.exe","smss.exe","wininit.exe","dllhost.exe",
            "taskhostw.exe","spoolsv.exe","lsm.exe","explorer.exe","ctfmon.exe","dwm.exe","sihost.exe","runtimebroker.exe",
            "searchindexer.exe","audiodg.exe","fontdrvhost.exe","taskmgr.exe","wuauclt.exe","msmpeng.exe","securityhealthservice.exe"
        };

        public static readonly HashSet<string> ScriptExt = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            ".vbs",".vbe",".js",".jse",".wsf",".wsh",".hta",".ps1",".psm1",".bat",".cmd",".py",".pyw",".jar",".lnk"
        };

        public static readonly HashSet<string> ExecExt = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            ".exe",".dll",".scr",".com",".pif",".cpl",".ocx",".sys",".msi",".vbs",".vbe",".js",".jse",".wsf",".wsh",".hta",
            ".ps1",".psm1",".bat",".cmd",".jar",".py",".pyw"
        };

        public static string Expand(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            s = Environment.ExpandEnvironmentVariables(s.Trim());
            if (s.StartsWith(@"\??\")) s = s.Substring(4);
            if (s.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) s = WinDir + s.Substring(11);
            else if (s.StartsWith(@"SystemRoot\", StringComparison.OrdinalIgnoreCase)) s = WinDir + "\\" + s.Substring(11);
            else if (s.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase)) s = WinDir + "\\" + s;
            return s;
        }

        static readonly Regex ExeEnd = new Regex(@"\.(exe|com|bat|cmd|vbs|vbe|js|jse|wsf|ps1|scr|dll|hta|lnk|msi|sys|cpl|jar|py|pyw)$", RegexOptions.IgnoreCase);

        public static string ExtractExe(string cmd)
        {
            cmd = Expand(cmd);
            if (cmd.Length == 0) return "";
            if (cmd.StartsWith("\""))
            {
                int e = cmd.IndexOf('"', 1);
                if (e > 1) return Resolve(cmd.Substring(1, e - 1));
            }
            var parts = cmd.Split(' ');
            string acc = "";
            for (int i = 0; i < parts.Length && i < 12; i++)
            {
                acc = i == 0 ? parts[0] : acc + " " + parts[i];
                string c = acc.TrimEnd(',');
                int comma = c.IndexOf(',');
                if (comma > 0 && c.Substring(0, comma).EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) c = c.Substring(0, comma);
                try
                {
                    if (c.IndexOf('\\') >= 0 && File.Exists(c)) return c;
                    if (c.IndexOf('\\') >= 0 && File.Exists(c + ".exe")) return c + ".exe";
                }
                catch { }
                if (ExeEnd.IsMatch(c)) return Resolve(c);
            }
            return Resolve(parts[0].TrimEnd(','));
        }

        public static string Resolve(string p)
        {
            p = Expand(p).Trim('"', ' ');
            if (p.Length == 0) return p;
            try
            {
                if (Path.IsPathRooted(p)) return p;
                var dirs = new List<string> { Environment.SystemDirectory, WinDir, Path.Combine(WinDir, "SysWOW64") };
                string envPath = Environment.GetEnvironmentVariable("PATH") ?? "";
                dirs.AddRange(envPath.Split(';').Where(d => d.Trim().Length > 0));
                foreach (var d in dirs)
                {
                    try
                    {
                        string c = Path.Combine(d.Trim(), p);
                        if (File.Exists(c)) return c;
                        if (!Path.HasExtension(p) && File.Exists(c + ".exe")) return c + ".exe";
                    }
                    catch { }
                }
            }
            catch { }
            return p;
        }

        public static string FileName(string p)
        {
            try { return Path.GetFileName(p) ?? ""; } catch { return p ?? ""; }
        }

        public static bool IsUserWritable(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string l = path.ToLowerInvariant();
            string users = UsersRoot.ToLowerInvariant() + "\\";
            return l.StartsWith(users) || l.Contains("\\appdata\\") || l.Contains("\\temp\\") || l.Contains("\\$recycle.bin\\")
                || l.StartsWith(ProgramData.ToLowerInvariant() + "\\") || l.StartsWith((WinDir + "\\Temp\\").ToLowerInvariant())
                || l.Contains("\\downloads\\") || l.StartsWith(@"c:\perflogs\") || l.StartsWith(@"c:\intel\");
        }

        /// <summary>Carpetas que el malware usa para esconderse (más sospechosas que Descargas/Escritorio).</summary>
        public static bool IsHighRisk(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string l = path.ToLowerInvariant();
            if (l.Contains("\\appdata\\local\\programs\\") || l.Contains("\\appdata\\local\\packages\\") || l.Contains("\\appdata\\roaming\\npm\\")) return false;
            return l.Contains("\\appdata\\") || l.Contains("\\temp\\") || l.Contains("\\users\\public\\") || l.Contains("\\$recycle.bin\\")
                || l.StartsWith(ProgramData.ToLowerInvariant() + "\\") || l.StartsWith(@"c:\perflogs\") || l.StartsWith(@"c:\intel\");
        }

        public static bool IsPackagedApp(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string l = path.ToLowerInvariant();
            return l.Contains("\\windowsapps\\") || l.Contains("\\systemapps\\");
        }

        public static bool IsWindows(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string l = path.ToLowerInvariant();
            string w = WinDir.ToLowerInvariant() + "\\";
            return l.StartsWith(w) && !l.StartsWith(w + "temp\\");
        }

        public static bool IsProgramFiles(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string l = path.ToLowerInvariant();
            return l.Contains(":\\program files\\") || l.Contains(":\\program files (x86)\\");
        }

        static bool LegitSystemLocation(string path, string name)
        {
            string dir = (Path.GetDirectoryName(path) ?? "").ToLowerInvariant();
            string w = WinDir.ToLowerInvariant();
            if (dir == w + "\\system32" || dir == w + "\\syswow64") return true;
            if (dir.StartsWith(w + "\\winsxs") || dir.StartsWith(w + "\\servicing") || dir.StartsWith(w + "\\systemapps")) return true;
            if (name == "explorer.exe" && dir == w) return true;
            if (name == "msmpeng.exe" && (dir.Contains("windows defender"))) return true;
            if (name == "securityhealthservice.exe" && dir.Contains("system32")) return true;
            return false;
        }

        // Palabras que indican comportamiento ofensivo dentro de una línea de comandos
        static string[] Strong { get { return Defs.Get("cmd.strong"); } }
        static string[] Medium { get { return Defs.Get("cmd.medium"); } }

        public static int ArgScore(string low, List<string> hits)
        {
            low = " " + low + " ";
            int s = 0, med = 0;
            foreach (var k in Strong) if (low.Contains(k)) { s = 3; hits.Add(k.Trim()); }
            foreach (var k in Medium) if (low.Contains(k)) { med++; hits.Add(k.Trim()); }
            if (s == 0) s = med >= 2 ? 2 : med;
            return s;
        }

        static readonly Regex PathRx = new Regex(@"([a-zA-Z]:\\[^""<>|*?\r\n,]+?\.(exe|dll|vbs|vbe|js|jse|wsf|wsh|hta|ps1|bat|cmd|scr|cpl|ocx|jar|py|pyw|txt|dat|bin|log|tmp))(?=$|[\s""',;)])", RegexOptions.IgnoreCase);

        public static List<string> PathsIn(string cmd)
        {
            var l = new List<string>();
            foreach (Match m in PathRx.Matches(Expand(cmd ?? ""))) l.Add(m.Groups[1].Value);
            return l;
        }

        public static string FindPayload(string cmd)
        {
            foreach (var p in PathsIn(cmd))
            {
                try { if (File.Exists(p) && !IsWindows(p)) return p; } catch { }
            }
            return null;
        }

        public static Assessment Assess(string command)
        {
            var a = new Assessment();
            if (string.IsNullOrWhiteSpace(command)) { a.Sev = Sev.Info; return a; }
            string cmd = Expand(command);
            string exe = ExtractExe(cmd);
            a.File = exe;
            string name = FileName(exe).ToLowerInvariant();
            string low = cmd.ToLowerInvariant();
            try { a.Exists = exe.Length > 0 && File.Exists(exe); } catch { }

            // T1036 · Suplantación de procesos de Windows
            if (a.Exists && SystemNames.Contains(name) && !LegitSystemLocation(exe, name))
            {
                a.Sev = Sev.Critico;
                a.Reason = "Se hace pasar por un proceso de Windows (" + name + ") pero está en una carpeta incorrecta";
                a.Payload = exe;
                a.Techniques.Add("T1036 Masquerading");
                return a;
            }
            if (a.Exists && !SystemNames.Contains(name) && Lookalike(name))
            {
                a.Sev = Sev.Alto;
                a.Reason = "Nombre casi idéntico a un proceso de Windows (" + name + ") — técnica de camuflaje";
                a.Payload = exe;
                a.Techniques.Add("T1036 Masquerading");
            }

            if (Lol.Contains(name))
            {
                a.Lol = true;
                var hits = new List<string>();
                int score = ArgScore(low, hits);
                string payload = FindPayload(cmd);
                a.Payload = payload;
                string hitTxt = hits.Count > 0 ? " [indicadores: " + string.Join(", ", hits.Distinct().Take(6)) + "]" : "";
                a.Techniques.Add("T1218 Signed Binary Proxy Execution (" + name + ")");
                if (score >= 3) { a.Sev = Sev.Critico; a.Reason = "Usa " + name + " con un comando ofuscado, oculto o que descarga/ejecuta código" + hitTxt; }
                else if (score >= 2) { a.Sev = Sev.Alto; a.Reason = "Usa " + name + " con opciones típicas de malware (ventana oculta, saltar seguridad, rutas temporales)" + hitTxt; }
                else if (payload != null)
                {
                    var ps = Sig.Check(payload);
                    string pext = Path.GetExtension(payload).ToLowerInvariant();
                    if (ScriptExt.Contains(pext) && IsHighRisk(payload)) { a.Sev = Sev.Alto; a.Reason = "Ejecuta un script escondido en una carpeta de usuario/temporal: " + payload; }
                    else if (!ps.Signed && IsHighRisk(payload)) { a.Sev = Sev.Alto; a.Reason = "Carga un archivo sin firma desde una carpeta de usuario/temporal: " + payload; }
                    else if (!ps.Signed && IsUserWritable(payload)) { a.Sev = Sev.Medio; a.Reason = "Carga un archivo sin firma desde una carpeta de usuario: " + payload; }
                    else if (!ps.Signed) { a.Sev = Sev.Bajo; a.Reason = "Carga un archivo sin firma de una carpeta de programas: " + payload; }
                    else { a.Sev = Sev.Bajo; a.Reason = "Carga " + payload + " (firmado por " + ps.Signer + ")"; }
                }
                else if (score == 1) { a.Sev = Sev.Medio; a.Reason = "Usa " + name + " con un argumento a revisar" + hitTxt; }
                else { a.Sev = Sev.Info; a.Reason = "Herramienta de Windows (" + name + ")"; }
                return a;
            }

            if (!a.Exists) { a.Sev = Sev.Bajo; a.Reason = "El archivo ya no existe (entrada huérfana)"; return a; }

            if (IsPackagedApp(exe)) { a.Sev = Sev.Info; a.Reason = "Aplicación empaquetada de Windows/Store (firmada por su paquete)"; a.Signed = true; return a; }
            var s = Sig.Check(exe);
            a.Signed = s.Signed; a.Signer = s.Signer;
            bool uw = IsUserWritable(exe), win = IsWindows(exe);
            string ext = Path.GetExtension(exe).ToLowerInvariant();
            Sev sev; string reason;
            if (ScriptExt.Contains(ext) && ext != ".lnk")
            {
                sev = IsHighRisk(exe) ? Sev.Alto : uw ? Sev.Medio : Sev.Bajo; reason = "Script (" + ext + ") que se ejecuta automáticamente"; a.Payload = exe;
            }
            else if (ext == ".scr" || ext == ".pif" || ext == ".com")
            {
                sev = Sev.Alto; reason = "Extensión " + ext + " (muy usada para disfrazar malware)"; a.Payload = exe;
            }
            else if (s.Signed)
            {
                sev = uw ? Sev.Bajo : Sev.Info; reason = "Firmado por " + (s.Signer.Length > 0 ? s.Signer : "editor verificado");
            }
            else if (win && !uw) { sev = Sev.Medio; reason = "Archivo dentro de Windows SIN firma ni catálogo de Microsoft"; a.Payload = exe; }
            else if (IsHighRisk(exe)) { sev = Sev.Alto; reason = "Sin firma digital y escondido en AppData/Temp/ProgramData (patrón típico de malware)"; a.Payload = exe; }
            else if (uw) { sev = Sev.Medio; reason = "Sin firma digital, en una carpeta de usuario (Descargas/Escritorio/Documentos). Puede ser un programa portable legítimo: verifica que lo reconoces"; a.Payload = exe; }
            else { sev = Sev.Medio; reason = "Sin firma digital (no se puede verificar el fabricante)"; }

            if (a.Sev > sev) { sev = a.Sev; reason = a.Reason + " · " + reason; }
            try
            {
                if ((System.IO.File.GetAttributes(exe) & FileAttributes.Hidden) != 0 && !win && !s.Signed && sev < Sev.Critico)
                {
                    sev++; reason += " · archivo OCULTO"; if (a.Payload == null) a.Payload = exe;
                    a.Techniques.Add("T1564 Hide Artifacts");
                }
            }
            catch { }
            if (Regex.IsMatch(FileName(exe), @"\.(pdf|doc|docx|jpg|png|mp3|mp4|txt|xls)\.(exe|scr|com|bat|vbs|js)$", RegexOptions.IgnoreCase))
            {
                sev = Sev.Critico; reason = "Doble extensión (" + FileName(exe) + "): se disfraza de documento/música"; a.Payload = exe;
                a.Techniques.Add("T1036.007 Double File Extension");
            }
            a.Sev = sev; a.Reason = reason;
            return a;
        }

        static readonly string[] LookTargets = { "svchost", "csrss", "lsass", "winlogon", "services", "explorer", "smss", "wininit", "spoolsv", "taskhostw", "dllhost", "rundll32", "conhost" };

        static bool Lookalike(string name)
        {
            string n = Path.GetFileNameWithoutExtension(name ?? "").ToLowerInvariant();
            if (n.Length < 4) return false;
            foreach (var t in LookTargets)
            {
                if (n == t) return false;
                if (n == "service") continue; // nombre común de programas legítimos
                if (Distance(n, t) == 1 || n == t.Replace("o", "0") || n == t.Replace("l", "1") || n == t + "32" || n == t + "s" && t != "services")
                    return true;
            }
            return false;
        }

        static int Distance(string a, string b)
        {
            var d = new int[a.Length + 1, b.Length + 1];
            for (int i = 0; i <= a.Length; i++) d[i, 0] = i;
            for (int j = 0; j <= b.Length; j++) d[0, j] = j;
            for (int i = 1; i <= a.Length; i++)
                for (int j = 1; j <= b.Length; j++)
                    d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1));
            return d[a.Length, b.Length];
        }

        public static IEnumerable<string> SafeFiles(string root, bool recursive, int maxDepth)
        {
            var stack = new Stack<KeyValuePair<string, int>>();
            stack.Push(new KeyValuePair<string, int>(root, 0));
            while (stack.Count > 0)
            {
                var cur = stack.Pop();
                string[] files = null, dirs = null;
                try { files = Directory.GetFiles(cur.Key); } catch { }
                if (files != null) foreach (var f in files) yield return f;
                if (!recursive || cur.Value >= maxDepth) continue;
                try { dirs = Directory.GetDirectories(cur.Key); } catch { }
                if (dirs != null)
                    foreach (var d in dirs)
                    {
                        try
                        {
                            if ((new DirectoryInfo(d).Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        }
                        catch { continue; }
                        stack.Push(new KeyValuePair<string, int>(d, cur.Value + 1));
                    }
            }
        }

        public static List<string> UserProfiles()
        {
            var l = new List<string>();
            try
            {
                foreach (var d in Directory.GetDirectories(UsersRoot))
                {
                    string n = Path.GetFileName(d).ToLowerInvariant();
                    if (n == "public" || n == "default" || n == "default user" || n == "all users" || n == "defaultapppool") continue;
                    if (Directory.Exists(Path.Combine(d, "AppData"))) l.Add(d);
                }
            }
            catch { }
            return l;
        }
    }

    // ───────────────────────────── Software no deseado conocido ─────────────────────────────
    static class Pup
    {
        static string[] Names { get { return Defs.Get("pup"); } }

        public static string Match(string text)
        {
            if (string.IsNullOrEmpty(text)) return null;
            string l = text.ToLowerInvariant();
            foreach (var n in Names) if (l.Contains(n)) return n;
            return null;
        }
    }

    // ───────────────────────────── Forense: hashes, ADS, entropía ─────────────────────────────
    static class Forensic
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);

        /// <summary>Lee el flujo Zone.Identifier (Mark of the Web): de qué URL se descargó el archivo.</summary>
        public static string ZoneIdentifier(string path)
        {
            try
            {
                using (var h = CreateFile(path + ":Zone.Identifier", 0x80000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero))
                {
                    if (h.IsInvalid) return null;
                    using (var fs = new FileStream(h, FileAccess.Read))
                    using (var sr = new StreamReader(fs))
                        return sr.ReadToEnd();
                }
            }
            catch { return null; }
        }

        public static string DownloadUrl(string path)
        {
            string z = ZoneIdentifier(path);
            if (z == null) return null;
            var m = Regex.Match(z, @"HostUrl=(.+)");
            if (m.Success) return m.Groups[1].Value.Trim();
            var r = Regex.Match(z, @"ReferrerUrl=(.+)");
            return r.Success ? r.Groups[1].Value.Trim() : "(descargado de internet, sin URL registrada)";
        }

        public static string Hash(string path, HashAlgorithm alg)
        {
            using (alg)
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                return BitConverter.ToString(alg.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
        }

        public static string Sha256(string path)
        {
            try { return Hash(path, SHA256.Create()); } catch { return ""; }
        }

        public static double Entropy(byte[] data, int offset, int count)
        {
            if (count <= 0) return 0;
            var freq = new int[256];
            for (int i = offset; i < offset + count && i < data.Length; i++) freq[data[i]]++;
            double e = 0;
            foreach (var f in freq)
            {
                if (f == 0) continue;
                double p = (double)f / count;
                e -= p * Math.Log(p, 2);
            }
            return e;
        }
    }
}
