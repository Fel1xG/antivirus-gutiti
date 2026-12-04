using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Gutiti
{
    /// <summary>
    /// FORENSIC LAB — análisis ESTÁTICO: el archivo se lee como bytes, nunca se ejecuta en el Windows real.
    /// Para ver su comportamiento en vivo se usa Windows Sandbox (máquina virtual desechable, sin red).
    /// </summary>
    public class LabResult
    {
        public string Path = "", Sha256 = "", Verdict = "";
        public int Score;
        public Sev Level;
        public List<string> Evidence = new List<string>();
        public StringBuilder Report = new StringBuilder();
        public bool DefenderHit;
    }

    static class Lab
    {

        static readonly Regex UrlRx = new Regex(@"(https?|ftp)://[A-Za-z0-9\-\._~:/\?#\[\]@!\$&'\(\)\*\+,;=%]{4,200}", RegexOptions.Compiled);
        static readonly Regex IpRx = new Regex(@"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{2,5})?\b", RegexOptions.Compiled);
        static readonly Regex B64Rx = new Regex(@"[A-Za-z0-9+/]{120,}={0,2}", RegexOptions.Compiled);
        static readonly Regex BtcRx = new Regex(@"\b(bc1[a-z0-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b", RegexOptions.Compiled);
        static readonly Regex XmrRx = new Regex(@"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b", RegexOptions.Compiled);
        static readonly Regex RegRx = new Regex(@"(HKEY_[A-Z_]+|HKLM|HKCU)\\[^\s""']{6,160}", RegexOptions.Compiled | RegexOptions.IgnoreCase);

        public static LabResult Analyze(string path, Action<string, LogKind> log)
        {
            var r = new LabResult();
            r.Path = path;
            var R = r.Report;
            var fi = new FileInfo(path);
            R.AppendLine("══════════ GUTITI FORENSIC LAB ══════════");
            R.AppendLine("Archivo:    " + path);
            R.AppendLine("Tamaño:     " + fi.Length.ToString("N0") + " bytes");
            R.AppendLine("Creado:     " + fi.CreationTime.ToString("dd/MM/yyyy HH:mm:ss"));
            R.AppendLine("Modificado: " + fi.LastWriteTime.ToString("dd/MM/yyyy HH:mm:ss"));
            R.AppendLine("Atributos:  " + fi.Attributes);
            if ((fi.Attributes & FileAttributes.Hidden) != 0) Ev(r, 10, "Archivo oculto");
            string url = Forensic.DownloadUrl(path);
            if (url != null) R.AppendLine("Origen (Mark of the Web): " + url);
            R.AppendLine("Modo:       solo lectura de bytes — el archivo NO se ejecuta");
            R.AppendLine();

            log("Calculando hashes…", LogKind.Dim);
            R.AppendLine("── HASHES ──");
            R.AppendLine("MD5:    " + Forensic.Hash(path, MD5.Create()));
            R.AppendLine("SHA1:   " + Forensic.Hash(path, SHA1.Create()));
            r.Sha256 = Forensic.Hash(path, SHA256.Create());
            R.AppendLine("SHA256: " + r.Sha256);
            R.AppendLine();

            log("Verificando firma digital…", LogKind.Dim);
            var sig = Sig.Check(path);
            R.AppendLine("── FIRMA DIGITAL ──");
            R.AppendLine(sig.Signed ? "✔ Firmado y válido: " + sig.Signer + (sig.Catalog ? " (catálogo)" : "") : "✖ SIN firma digital válida");
            R.AppendLine();

            long maxRead = Math.Min(fi.Length, 64L * 1024 * 1024);
            byte[] data = new byte[maxRead];
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                int off = 0;
                while (off < data.Length) { int n = fs.Read(data, off, data.Length - off); if (n <= 0) break; off += n; }
            }

            string ext = System.IO.Path.GetExtension(path).ToLowerInvariant();
            string kind = Magic(data);
            R.AppendLine("── TIPO REAL ──");
            R.AppendLine("Contenido: " + kind + " · Extensión: " + (ext.Length > 0 ? ext : "(ninguna)"));
            if (kind.StartsWith("Ejecutable") && !new[] { ".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".efi", ".mui", ".drv", ".gutiti" }.Contains(ext))
                Ev(r, 45, "Es un PROGRAMA disfrazado con extensión " + ext + " (T1036.008)");
            if (Regex.IsMatch(fi.Name, @"\.(mp3|mp4|pdf|doc|docx|jpg|png|txt)\.(exe|scr|com|bat|vbs|js|cmd|lnk)$", RegexOptions.IgnoreCase))
                Ev(r, 50, "Doble extensión engañosa (T1036.007)");
            R.AppendLine();

            if (kind.StartsWith("Ejecutable")) Pe(data, r, sig.Signed);

            log("Extrayendo cadenas e indicadores de compromiso (IOC)…", LogKind.Dim);
            var strings = Strings(data, 5);
            R.AppendLine("── CADENAS ── " + strings.Count.ToString("N0") + " cadenas legibles encontradas");
            string all = string.Join("\n", strings);
            bool isText = kind.StartsWith("Texto") || kind.StartsWith("Script");
            if (isText) all = SafeText(data);

            R.AppendLine();
            R.AppendLine("── COMPORTAMIENTOS (APIs y palabras clave presentes) ──");
            int groups = 0;
            foreach (var g in Defs.Weighted("api"))
            {
                var hits = g.Item3.Split(',').Select(x => x.Trim()).Where(a => a.Length > 0 && all.IndexOf(a, StringComparison.OrdinalIgnoreCase) >= 0).ToList();
                if (hits.Count == 0) continue;
                groups++;
                R.AppendLine("• " + g.Item2 + ": " + string.Join(", ", hits));
                if (hits.Count >= 2) Ev(r, g.Item1, g.Item2);
            }
            if (groups == 0) R.AppendLine("(ninguno de los patrones vigilados)");
            R.AppendLine();

            R.AppendLine("── INDICADORES DE COMPROMISO (IOC) ──");
            var urls = UrlRx.Matches(all).Cast<Match>().Select(m => m.Value).Where(u => !Regex.IsMatch(u, @"(microsoft|windows|w3\.org|xmlsoap|digicert|verisign|symantec|globalsign|sectigo|comodo|usertrust|godaddy|entrust|thawte|openssl|apache\.org|schemas\.)", RegexOptions.IgnoreCase)).Distinct().Take(25).ToList();
            var ips = IpRx.Matches(all).Cast<Match>().Select(m => m.Value).Where(i => !i.StartsWith("0.") && !i.StartsWith("127.") && !i.StartsWith("255.") && !Regex.IsMatch(i, @"^\d\.\d\.\d\.\d$")).Distinct().Take(20).ToList();
            var regs = RegRx.Matches(all).Cast<Match>().Select(m => m.Value).Distinct().Take(15).ToList();
            var btc = BtcRx.Matches(all).Cast<Match>().Select(m => m.Value).Where(v => v.Length > 30).Distinct().Take(5).ToList();
            var xmr = XmrRx.Matches(all).Cast<Match>().Select(m => m.Value).Distinct().Take(3).ToList();
            List(R, "URLs", urls); List(R, "IPs", ips); List(R, "Claves de registro", regs); List(R, "Billeteras Bitcoin", btc); List(R, "Billeteras Monero", xmr);
            foreach (var ioc in Defs.Weighted("ioc"))
            {
                try { if (Regex.IsMatch(all, ioc.Item3, RegexOptions.IgnoreCase)) Ev(r, ioc.Item1, ioc.Item2); } catch { }
            }
            if (xmr.Count > 0) Ev(r, 40, "Billetera de Monero embebida (criptominero o extorsión)");
            if (regs.Any(x => Regex.IsMatch(x, @"CurrentVersion\\Run|Winlogon|Image File Execution|Policies\\Microsoft\\Windows Defender", RegexOptions.IgnoreCase))) Ev(r, 15, "Referencia claves de persistencia o de Defender");
            R.AppendLine();

            if (isText || ext == ".ps1" || ext == ".vbs" || ext == ".js" || ext == ".bat" || ext == ".cmd" || ext == ".hta" || ext == ".wsf")
                Script(all, r);

            Yara(path, r, log);

            log("Consultando al motor Microsoft Defender sobre este archivo…", LogKind.Dim);
            R.AppendLine("── MICROSOFT DEFENDER ──");
            string mp = Defender.MpCmdRun();
            if (mp != null)
            {
                var outp = new List<string>();
                int rc = Shell.Run(mp, "-Scan -ScanType 3 -File \"" + path + "\" -DisableRemediation", l => { lock (outp) outp.Add(l); }, 5 * 60 * 1000, Shell.Oem);
                foreach (var l in outp.Where(x => x.Trim().Length > 0).Take(12)) R.AppendLine("  " + l.Trim());
                if (rc == 2) { r.DefenderHit = true; Ev(r, 100, "Microsoft Defender lo identifica como AMENAZA"); }
                else if (rc == 0) R.AppendLine("  Defender: sin detección por firmas (no garantiza que sea seguro).");
            }
            else R.AppendLine("  Defender no disponible.");
            R.AppendLine();

            if (sig.Signed && !r.DefenderHit) { r.Score = Math.Max(0, r.Score - 35); R.AppendLine("(La firma digital válida reduce la sospecha.)"); }
            if (!sig.Signed && kind.StartsWith("Ejecutable")) Ev(r, 10, "Ejecutable sin firma");

            r.Level = r.DefenderHit || r.Score >= 90 ? Sev.Critico : r.Score >= 55 ? Sev.Alto : r.Score >= 25 ? Sev.Medio : r.Score >= 10 ? Sev.Bajo : Sev.Info;
            r.Verdict = r.DefenderHit ? "MALICIOSO (confirmado por Defender)" : r.Level == Sev.Critico ? "MALICIOSO MUY PROBABLE" : r.Level == Sev.Alto ? "SOSPECHOSO" :
                        r.Level == Sev.Medio ? "DUDOSO — revisar" : "SIN EVIDENCIA DE MALICIA";
            R.AppendLine("══════════ VEREDICTO: " + r.Verdict + " ══════════");
            R.AppendLine("Puntaje de evidencia: " + r.Score + " (suma de las evidencias listadas, no es un porcentaje)");
            foreach (var e in r.Evidence) R.AppendLine("  ▸ " + e);
            R.AppendLine();
            R.AppendLine("Siguiente paso: buscar el SHA256 en VirusTotal (solo se envía el hash, no el archivo) o abrirlo en Windows Sandbox para ver qué hace en un entorno desechable.");
            return r;
        }

        static void Ev(LabResult r, int w, string text) { r.Score += w; r.Evidence.Add(text + "  [+" + w + "]"); }

        static void List(StringBuilder R, string name, List<string> l)
        {
            if (l.Count == 0) return;
            R.AppendLine(name + ":");
            foreach (var x in l) R.AppendLine("   " + x);
        }

        static string Magic(byte[] d)
        {
            if (d.Length >= 2 && d[0] == 'M' && d[1] == 'Z') return "Ejecutable de Windows (PE)";
            if (d.Length >= 4 && d[0] == 0x7F && d[1] == 'E' && d[2] == 'L' && d[3] == 'F') return "Ejecutable Linux (ELF)";
            if (d.Length >= 4 && d[0] == 'P' && d[1] == 'K' && d[2] == 3 && d[3] == 4) return "Archivo comprimido ZIP (o .jar/.docx/.apk)";
            if (d.Length >= 4 && d[0] == 'R' && d[1] == 'a' && d[2] == 'r' && d[3] == '!') return "Archivo comprimido RAR";
            if (d.Length >= 6 && d[0] == '7' && d[1] == 'z' && d[2] == 0xBC && d[3] == 0xAF) return "Archivo comprimido 7z";
            if (d.Length >= 4 && d[0] == '%' && d[1] == 'P' && d[2] == 'D' && d[3] == 'F') return "Documento PDF";
            if (d.Length >= 8 && d[0] == 0xD0 && d[1] == 0xCF && d[2] == 0x11 && d[3] == 0xE0) return "Documento Office antiguo / MSI (OLE)";
            if (d.Length >= 4 && d[0] == 0x4C && d[1] == 0 && d[2] == 0 && d[3] == 0) return "Acceso directo (.lnk)";
            if (d.Length >= 3 && d[0] == 'I' && d[1] == 'D' && d[2] == '3' || d.Length >= 2 && d[0] == 0xFF && (d[1] & 0xE0) == 0xE0) return "Audio MP3";
            if (d.Length >= 8 && d[4] == 'f' && d[5] == 't' && d[6] == 'y' && d[7] == 'p') return "Video/Audio MP4";
            if (d.Length >= 4 && d[0] == 0x89 && d[1] == 'P' && d[2] == 'N' && d[3] == 'G') return "Imagen PNG";
            if (d.Length >= 3 && d[0] == 0xFF && d[1] == 0xD8 && d[2] == 0xFF) return "Imagen JPEG";
            int sample = Math.Min(d.Length, 4096), printable = 0;
            for (int i = 0; i < sample; i++) if (d[i] == 9 || d[i] == 10 || d[i] == 13 || (d[i] >= 32 && d[i] < 127) || d[i] >= 0xC2) printable++;
            if (sample > 0 && printable > sample * 0.92) return "Texto / Script";
            return "Binario desconocido";
        }

        static string SafeText(byte[] d)
        {
            if (d.Length >= 2 && d[0] == 0xFF && d[1] == 0xFE) return Encoding.Unicode.GetString(d);
            return Encoding.UTF8.GetString(d);
        }

        static List<string> Strings(byte[] d, int min)
        {
            var l = new List<string>();
            var sb = new StringBuilder();
            for (int i = 0; i < d.Length; i++)
            {
                byte b = d[i];
                if (b >= 32 && b < 127) sb.Append((char)b);
                else { if (sb.Length >= min) l.Add(sb.ToString()); sb.Clear(); }
                if (l.Count > 200000) break;
            }
            if (sb.Length >= min) l.Add(sb.ToString());
            sb.Clear();
            for (int i = 0; i + 1 < d.Length; i += 2)
            {
                char c = (char)(d[i] | (d[i + 1] << 8));
                if (c >= 32 && c < 127) sb.Append(c);
                else { if (sb.Length >= min) l.Add(sb.ToString()); sb.Clear(); }
                if (l.Count > 300000) break;
            }
            return l;
        }

        static void Pe(byte[] d, LabResult r, bool signed)
        {
            var R = r.Report;
            R.AppendLine("── ESTRUCTURA PE ──");
            try
            {
                int pe = BitConverter.ToInt32(d, 0x3C);
                if (pe <= 0 || pe + 24 > d.Length || d[pe] != 'P' || d[pe + 1] != 'E') { R.AppendLine("Cabecera PE inválida o corrupta"); Ev(r, 15, "Cabecera PE malformada"); return; }
                ushort machine = BitConverter.ToUInt16(d, pe + 4);
                int nsec = BitConverter.ToUInt16(d, pe + 6);
                uint ts = BitConverter.ToUInt32(d, pe + 8);
                ushort optSize = BitConverter.ToUInt16(d, pe + 20);
                ushort chars = BitConverter.ToUInt16(d, pe + 22);
                int opt = pe + 24;
                ushort magic = BitConverter.ToUInt16(d, opt);
                bool pe64 = magic == 0x20B;
                ushort subsys = BitConverter.ToUInt16(d, opt + 68);
                var compiled = new DateTime(1970, 1, 1).AddSeconds(ts);
                R.AppendLine("Arquitectura: " + (machine == 0x8664 ? "x64" : machine == 0x14C ? "x86" : machine == 0xAA64 ? "ARM64" : "0x" + machine.ToString("X")) + (pe64 ? " (PE32+)" : " (PE32)"));
                R.AppendLine("Tipo: " + ((chars & 0x2000) != 0 ? "DLL" : "Programa") + " · Subsistema: " + (subsys == 2 ? "Ventanas" : subsys == 3 ? "Consola" : subsys == 1 ? "Nativo (driver)" : subsys.ToString()));
                R.AppendLine("Fecha de compilación declarada: " + compiled.ToString("dd/MM/yyyy HH:mm") + (compiled.Year < 2000 || compiled > DateTime.Now.AddDays(2) ? "  ← falsificada/irreal" : ""));
                if (compiled > DateTime.Now.AddDays(2) || (compiled.Year < 1995 && ts != 0)) Ev(r, 5, "Fecha de compilación falsificada (timestomping)");
                int dirBase = opt + (pe64 ? 112 : 96);
                uint clr = BitConverter.ToUInt32(d, dirBase + 14 * 8);
                if (clr != 0) R.AppendLine("Plataforma: .NET (código administrado)");
                long secTable = opt + optSize;
                long maxEnd = 0;
                R.AppendLine("Secciones:");
                var packers = new[] { "upx", ".aspack", "aspack", ".themida", "themida", ".vmp", "vmp0", "vmp1", ".petite", "mpress", ".enigma", ".mpress", "pec2", "nsp0", ".ndata", ".boom", ".adata" };
                int highEnt = 0;
                for (int i = 0; i < nsec && i < 40; i++)
                {
                    long s = secTable + i * 40;
                    if (s + 40 > d.Length) break;
                    string name = Encoding.ASCII.GetString(d, (int)s, 8).TrimEnd('\0');
                    uint vsize = BitConverter.ToUInt32(d, (int)s + 8);
                    uint rawSize = BitConverter.ToUInt32(d, (int)s + 16);
                    uint rawPtr = BitConverter.ToUInt32(d, (int)s + 20);
                    uint sc = BitConverter.ToUInt32(d, (int)s + 36);
                    double ent = rawPtr < d.Length && rawSize > 0 ? Forensic.Entropy(d, (int)rawPtr, (int)Math.Min(rawSize, d.Length - rawPtr)) : 0;
                    bool wx = (sc & 0x20000000) != 0 && (sc & 0x80000000) != 0;
                    R.AppendLine(string.Format("   {0,-9} tamaño={1,10:N0}  entropía={2:0.00}{3}{4}", name, rawSize, ent, ent > 7.2 ? "  ← comprimida/cifrada" : "", wx ? "  ← ejecutable+escribible" : ""));
                    if (ent > 7.2 && rawSize > 4096) highEnt++;
                    if (wx) Ev(r, 8, "Sección '" + name + "' ejecutable y escribible (código que se modifica a sí mismo)");
                    if (packers.Any(p => name.ToLowerInvariant().StartsWith(p))) Ev(r, 15, "Empaquetador/protector detectado: " + name + " (oculta el código real, T1027.002)");
                    if (rawSize == 0 && vsize > 0x10000 && (sc & 0x20000000) != 0) Ev(r, 10, "Sección '" + name + "' vacía en disco pero grande en memoria (desempaquetado en ejecución)");
                    maxEnd = Math.Max(maxEnd, (long)rawPtr + rawSize);
                }
                if (highEnt > 0) Ev(r, signed ? 3 : 15, highEnt + " sección(es) con entropía muy alta (código comprimido o cifrado, T1027)");
                long fileLen = d.Length;
                if (maxEnd > 0 && fileLen > maxEnd + 1024)
                {
                    long overlay = fileLen - maxEnd;
                    R.AppendLine("Datos extra al final (overlay): " + overlay.ToString("N0") + " bytes" + (signed ? " (puede ser la firma)" : ""));
                    if (!signed && overlay > 100 * 1024) Ev(r, 8, "Overlay grande sin firma: puede esconder otra carga útil");
                }
            }
            catch (Exception ex) { R.AppendLine("Error leyendo PE: " + ex.Message); }
            R.AppendLine();
        }

        static void Script(string text, LabResult r)
        {
            var R = r.Report;
            R.AppendLine("── ANÁLISIS DE SCRIPT ──");
            string low = text.ToLowerInvariant();
            var hits = new List<string>();
            int s = PathUtil.ArgScore(low, hits);
            if (hits.Count > 0) R.AppendLine("Indicadores: " + string.Join(", ", hits.Distinct().Take(20)));
            if (s >= 3) Ev(r, 35, "Script con técnicas ofensivas (ofuscación/descarga/ejecución en memoria)");
            else if (s == 2) Ev(r, 15, "Script con opciones de ocultamiento");
            int caret = text.Count(c => c == '^');
            if (caret > 30) Ev(r, 15, "Ofuscación con '^' en CMD (" + caret + ")");
            if (Regex.Matches(text, @"chr\(\d+\)|\[char\]\s*\d+|String\.fromCharCode", RegexOptions.IgnoreCase).Count > 15) Ev(r, 20, "Cadenas construidas carácter a carácter (ofuscación, T1027)");
            if (Regex.IsMatch(low, @"wscript\.shell|shell\.application|createobject\(""wscript|activexobject")) Ev(r, 8, "Ejecuta comandos vía WScript/COM");
            // Decodificar comandos -EncodedCommand y blobs base64
            int shown = 0;
            foreach (Match m in B64Rx.Matches(text))
            {
                if (shown >= 3) break;
                try
                {
                    var bytes = Convert.FromBase64String(m.Value.Length % 4 == 0 ? m.Value : m.Value.Substring(0, m.Value.Length - m.Value.Length % 4));
                    string dec = bytes.Length > 1 && bytes[1] == 0 ? Encoding.Unicode.GetString(bytes) : Encoding.UTF8.GetString(bytes);
                    int pr = dec.Count(c => c >= 32 && c < 127 || c == '\n' || c == '\r');
                    shown++;
                    if (dec.Length > 0 && pr > dec.Length * 0.85)
                    {
                        R.AppendLine("Bloque Base64 decodificado #" + shown + ":");
                        R.AppendLine("   " + (dec.Length > 700 ? dec.Substring(0, 700) + "…" : dec).Replace("\n", "\n   "));
                        var h2 = new List<string>();
                        if (PathUtil.ArgScore(dec.ToLowerInvariant(), h2) >= 2) Ev(r, 30, "Código oculto en Base64 con comportamiento malicioso: " + string.Join(", ", h2.Distinct().Take(5)));
                    }
                    else { R.AppendLine("Bloque Base64 #" + shown + " (" + bytes.Length.ToString("N0") + " bytes binarios" + (bytes.Length > 1 && bytes[0] == 'M' && bytes[1] == 'Z' ? " — ¡contiene un EJECUTABLE embebido!" : "") + ")"); if (bytes.Length > 1 && bytes[0] == 'M' && bytes[1] == 'Z') Ev(r, 40, "Ejecutable embebido dentro de un script (dropper)"); }
                }
                catch { }
            }
            R.AppendLine();
        }

        // YARA opcional: si junto a Gutiti existen tools\yara64.exe y la carpeta rules\, se usan.
        public static string YaraExe { get { return System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"tools\yara64.exe"); } }
        public static string RulesDir { get { return System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "rules"); } }

        static void Yara(string path, LabResult r, Action<string, LogKind> log)
        {
            if (!File.Exists(YaraExe) || !Directory.Exists(RulesDir)) return;
            log("Aplicando reglas YARA…", LogKind.Dim);
            r.Report.AppendLine("── REGLAS YARA ──");
            int hits = 0;
            foreach (var rule in Directory.GetFiles(RulesDir, "*.yar*", SearchOption.AllDirectories))
            {
                var outp = new List<string>();
                Shell.Run(YaraExe, "-w \"" + rule + "\" \"" + path + "\"", l => { lock (outp) outp.Add(l); }, 60000, Encoding.UTF8);
                foreach (var l in outp) if (l.Trim().Length > 0 && !l.StartsWith("error") && !l.Contains(": error") && !l.Contains(": warning")) { hits++; r.Report.AppendLine("  ✖ " + l.Split(' ')[0] + "  (" + System.IO.Path.GetFileName(rule) + ")"); }
            }
            if (hits > 0) Ev(r, 25 + Math.Min(hits, 5) * 10, hits + " regla(s) YARA coinciden");
            else r.Report.AppendLine("  Ninguna regla coincide.");
            r.Report.AppendLine();
        }

        public static bool SandboxAvailable { get { return File.Exists(System.IO.Path.Combine(Environment.SystemDirectory, "WindowsSandbox.exe")); } }

        /// <summary>Prepara un Windows Sandbox SIN red, carpeta de solo lectura y sin portapapeles: un PC desechable.</summary>
        public static string LaunchSandbox(string path, string sha)
        {
            // Fuera de la cuarentena protegida: Windows Sandbox se ejecuta con tu usuario y necesita leer esta carpeta.
            string dir = System.IO.Path.Combine(PathUtil.ProgramData, @"Gutiti\Laboratorio", sha.Substring(0, 16));
            Directory.CreateDirectory(dir);
            string copy = System.IO.Path.Combine(dir, System.IO.Path.GetFileName(path) + ".muestra");
            File.Copy(path, copy, true);
            File.WriteAllText(System.IO.Path.Combine(dir, "LEEME.txt"),
                "Estás dentro de Windows Sandbox: una máquina virtual desechable sin internet.\r\nQuita la extensión .muestra para ejecutarla AQUÍ y observa qué hace (Administrador de tareas, carpetas, etc.).\r\nAl cerrar la ventana todo se borra.\r\nSHA256: " + sha + "\r\n");
            string wsb = System.IO.Path.Combine(dir, "gutiti_lab.wsb");
            File.WriteAllText(wsb,
                "<Configuration>\r\n  <VGpu>Disable</VGpu>\r\n  <Networking>Disable</Networking>\r\n  <ClipboardRedirection>Disable</ClipboardRedirection>\r\n  <PrinterRedirection>Disable</PrinterRedirection>\r\n  <AudioInput>Disable</AudioInput>\r\n  <VideoInput>Disable</VideoInput>\r\n  <ProtectedClient>Enable</ProtectedClient>\r\n" +
                "  <MappedFolders>\r\n    <MappedFolder>\r\n      <HostFolder>" + System.Security.SecurityElement.Escape(dir) + "</HostFolder>\r\n      <SandboxFolder>C:\\Muestra</SandboxFolder>\r\n      <ReadOnly>true</ReadOnly>\r\n    </MappedFolder>\r\n  </MappedFolders>\r\n" +
                "  <LogonCommand>\r\n    <Command>explorer.exe C:\\Muestra</Command>\r\n  </LogonCommand>\r\n</Configuration>\r\n");
            Process.Start(new ProcessStartInfo(wsb) { UseShellExecute = true });
            return wsb;
        }
    }
}
