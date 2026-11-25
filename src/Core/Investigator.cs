using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using Microsoft.Win32;

namespace Gutiti
{
    /// <summary>
    /// Investigación de 10 pasos para cada hallazgo: identificar, recopilar, origen, relaciones, llegada,
    /// persistencia, riesgo, acción, ejecución (con autorización) y re-verificación.
    /// </summary>
    static class Investigator
    {
        public static string Investigate(Finding f, List<Finding> all)
        {
            var R = new StringBuilder();
            string file = !string.IsNullOrEmpty(f.QuarantineFile) ? f.QuarantineFile : f.Path;
            bool exists = false;
            try { exists = !string.IsNullOrEmpty(file) && File.Exists(file); } catch { }

            R.AppendLine("1 ▸ IDENTIFICACIÓN");
            R.AppendLine("   " + f.Category + " · " + f.Title);
            R.AppendLine("   Nivel: " + Theme.SevName(f.Severity));
            if (!string.IsNullOrEmpty(file)) R.AppendLine("   Archivo: " + file + (exists ? "" : "  (no existe en disco)"));
            R.AppendLine();

            R.AppendLine("2 ▸ INFORMACIÓN TÉCNICA");
            if (exists)
            {
                var fi = new FileInfo(file);
                var sig = Sig.Check(file);
                R.AppendLine("   Tamaño: " + fi.Length.ToString("N0") + " bytes · Atributos: " + fi.Attributes);
                R.AppendLine("   Creado: " + fi.CreationTime.ToString("dd/MM/yyyy HH:mm:ss") + " · Modificado: " + fi.LastWriteTime.ToString("dd/MM/yyyy HH:mm:ss"));
                R.AppendLine("   SHA256: " + Forensic.Sha256(file));
                R.AppendLine("   Firma: " + (sig.Signed ? "válida — " + sig.Signer : "NINGUNA"));
                try
                {
                    var vi = FileVersionInfo.GetVersionInfo(file);
                    if (!string.IsNullOrEmpty(vi.CompanyName) || !string.IsNullOrEmpty(vi.FileDescription))
                        R.AppendLine("   Dice ser: " + vi.FileDescription + " · " + vi.CompanyName + " · v" + vi.FileVersion + (string.IsNullOrEmpty(vi.OriginalFilename) ? "" : " · nombre original: " + vi.OriginalFilename));
                    if (!string.IsNullOrEmpty(vi.OriginalFilename) && !vi.OriginalFilename.Equals(Path.GetFileName(file), StringComparison.OrdinalIgnoreCase) && !sig.Signed)
                        R.AppendLine("   ⚠ El nombre original compilado (" + vi.OriginalFilename + ") no coincide con el nombre actual: fue RENOMBRADO.");
                    if ((vi.CompanyName ?? "").IndexOf("Microsoft", StringComparison.OrdinalIgnoreCase) >= 0 && !sig.Signed)
                        R.AppendLine("   ⚠ Dice ser de Microsoft pero NO tiene firma de Microsoft: suplantación.");
                }
                catch { }
            }
            else R.AppendLine("   (sin archivo que inspeccionar; el elemento es una configuración)");
            R.AppendLine("   " + f.Detail.Replace("\n", "\n   "));
            R.AppendLine();

            R.AppendLine("3 ▸ ¿QUÉ PROCESO LO INICIÓ / LO ESTÁ USANDO?");
            var procs = Hunter.Snapshot();
            bool systemBinary = PathUtil.IsWindows(file);
            var running = systemBinary ? new List<Hunter.ProcInfo>() : procs.Values.Where(p => exists && string.Equals(p.Path, file, StringComparison.OrdinalIgnoreCase)).ToList();
            int pidData;
            if (f.FixKind == Fix.Process && f.Data.Length > 1 && f.Data[0] == "PID" && int.TryParse(f.Data[1], out pidData) && procs.ContainsKey(pidData)) running.Add(procs[pidData]);
            if (running.Count == 0) R.AppendLine("   No está en ejecución ahora mismo.");
            foreach (var p in running.Take(5))
            {
                R.AppendLine("   PID " + p.Pid + " " + p.Name + (string.IsNullOrEmpty(p.Cmd) ? "" : " · " + Trim(p.Cmd, 200)));
                var chain = new List<string>();
                var cur = p; int guard = 0;
                Hunter.ProcInfo parent;
                while (procs.TryGetValue(cur.Ppid, out parent) && guard++ < 8 && parent.Pid != cur.Pid) { chain.Add(parent.Name + " (" + parent.Pid + ")"); cur = parent; }
                R.AppendLine("     Cadena de padres: " + (chain.Count == 0 ? "(padre ya terminó)" : string.Join(" ← ", chain)));
                try
                {
                    var conns = Net.Tcp().Where(c => c.Pid == p.Pid && (c.State == "ESTABLISHED" || c.State == "LISTEN")).Take(8).ToList();
                    foreach (var c in conns) R.AppendLine("     Red: " + c.State + " " + c.Local + ":" + c.LocalPort + " → " + c.Remote + ":" + c.RemotePort);
                }
                catch { }
                var kids = procs.Values.Where(x => x.Ppid == p.Pid).Take(6).ToList();
                if (kids.Count > 0) R.AppendLine("     Procesos hijos: " + string.Join(", ", kids.Select(k => k.Name + " (" + k.Pid + ")")));
            }
            R.AppendLine();

            R.AppendLine("4 ▸ ARCHIVOS Y ELEMENTOS RELACIONADOS");
            string fname = string.IsNullOrEmpty(file) || systemBinary ? "" : Path.GetFileName(file);
            var related = all.Where(o => o != f && fname.Length > 3 && (o.Path.EndsWith(fname, StringComparison.OrdinalIgnoreCase) || o.Detail.IndexOf(fname, StringComparison.OrdinalIgnoreCase) >= 0)).ToList();
            foreach (var o in related.Take(12)) R.AppendLine("   ↔ [" + Theme.SevName(o.Severity) + "] " + o.Category + ": " + o.Title);
            if (exists && !systemBinary)
            {
                try
                {
                    string dir = Path.GetDirectoryName(file);
                    var siblings = Directory.GetFiles(dir).Where(x => PathUtil.ExecExt.Contains(Path.GetExtension(x)) && !x.Equals(file, StringComparison.OrdinalIgnoreCase)).Take(40).ToList();
                    var unsigned = siblings.Where(x => !Sig.Check(x).Signed).ToList();
                    R.AppendLine("   Misma carpeta (" + dir + "): " + siblings.Count + " ejecutables/scripts, " + unsigned.Count + " sin firma");
                    foreach (var u in unsigned.Take(8)) R.AppendLine("     · " + Path.GetFileName(u));
                }
                catch { }
            }
            if (related.Count == 0) R.AppendLine("   Ningún otro hallazgo lo menciona.");
            R.AppendLine();

            R.AppendLine("5 ▸ ¿CÓMO LLEGÓ AL SISTEMA?");
            bool evidence = false;
            if (exists)
            {
                string url = Forensic.DownloadUrl(file);
                if (url != null) { R.AppendLine("   Marca de descarga (Mark of the Web): " + url); evidence = true; }
                DateTime ct = File.GetCreationTime(file);
                foreach (var u in PathUtil.UserProfiles())
                {
                    string dl = Path.Combine(u, "Downloads");
                    if (!Directory.Exists(dl)) continue;
                    foreach (var d in PathUtil.SafeFiles(dl, true, 2))
                    {
                        try
                        {
                            DateTime dct = File.GetCreationTime(d);
                            if (Math.Abs((dct - ct).TotalMinutes) <= 15)
                            {
                                string du = Forensic.DownloadUrl(d);
                                R.AppendLine("   ⏱ Descargado " + (int)(ct - dct).TotalMinutes + " min antes de que apareciera: " + d + (du != null ? " (desde " + du + ")" : ""));
                                evidence = true;
                            }
                        }
                        catch { }
                    }
                }
                foreach (var p in all.Where(o => o.Category == "Programa"))
                    if (p.Detail.Contains(ct.ToString("dd/MM/yyyy"))) { R.AppendLine("   📦 Mismo día se instaló: " + p.Title); evidence = true; }
            }
            if (!evidence) R.AppendLine("   Sin evidencia directa del origen (el instalador pudo borrarse o no tener marca de descarga).");
            R.AppendLine();

            R.AppendLine("6 ▸ MECANISMOS DE PERSISTENCIA");
            var persist = related.Where(o => o.Category == "Inicio" || o.Category == "Tarea programada" || o.Category == "Servicio" || o.Category == "Driver" || o.Category == "Persistencia WMI" || o.Category == "Secuestro" || o.Category == "Acceso directo").ToList();
            bool selfPersist = f.Category == "Inicio" || f.Category == "Tarea programada" || f.Category == "Servicio" || f.Category == "Driver" || f.Category == "Persistencia WMI" || f.Category == "Secuestro";
            if (selfPersist) R.AppendLine("   Este elemento ES un mecanismo de persistencia (" + f.Category + ").");
            foreach (var o in persist) R.AppendLine("   ⛓ " + o.Category + ": " + o.Title);
            if (!selfPersist && persist.Count == 0) R.AppendLine("   No se encontró ningún mecanismo que lo vuelva a ejecutar.");
            R.AppendLine();

            R.AppendLine("7 ▸ EVALUACIÓN DE RIESGO");
            int chain2 = persist.Count + running.Count + (related.Count > 0 ? 1 : 0);
            R.AppendLine("   " + Theme.SevName(f.Severity) + (chain2 >= 2 ? " · forma parte de una cadena (" + chain2 + " piezas conectadas)" : ""));
            R.AppendLine();

            R.AppendLine("8 ▸ ACCIÓN DE NEUTRALIZACIÓN PROPUESTA");
            R.AppendLine("   " + Describe(f));
            foreach (var o in persist.Where(x => x.Fixable)) R.AppendLine("   + también: " + Describe(o));
            R.AppendLine();
            R.AppendLine("9 ▸ EJECUCIÓN: requiere tu autorización (botón NEUTRALIZAR).");
            R.AppendLine("10 ▸ RE-VERIFICACIÓN: después de neutralizar, Gutiti comprueba que no quede activo.");
            return R.ToString();
        }

        static string Trim(string s, int n) { return s.Length > n ? s.Substring(0, n) + "…" : s; }

        public static string Describe(Finding f)
        {
            string q = string.IsNullOrEmpty(f.QuarantineFile) ? "" : " y mover " + Path.GetFileName(f.QuarantineFile) + " a cuarentena";
            switch (f.FixKind)
            {
                case Fix.RegValue: return "Borrar el valor de registro '" + f.Data[3] + "' (respaldo .reg)" + q;
                case Fix.RegKey: return "Borrar la clave de registro (respaldo .reg)" + q;
                case Fix.RegSet: return "Restaurar " + f.Data[3] + " al valor seguro '" + f.Data[4] + "' (respaldo .reg)";
                case Fix.File: return "Mover el archivo a cuarentena (reversible)";
                case Fix.Task: return "Eliminar la tarea programada (XML respaldado)" + q;
                case Fix.Service: return "Detener y deshabilitar el servicio/driver (reversible)" + q;
                case Fix.Wmi: return "Eliminar la suscripción WMI (consumer, filter y binding)";
                case Fix.Process: return "Detener el proceso" + q;
                case Fix.Hosts: return "Restaurar el archivo hosts original (copia guardada)";
                case Fix.Proxy: return "Desactivar el proxy";
                case Fix.DefExclusion: return "Quitar la exclusión de Defender";
                case Fix.DefThreat: return "Ordenar a Defender eliminar la amenaza";
                case Fix.DefEnable: return "Reactivar la protección de Defender";
                case Fix.Shortcut: return "Quitar los argumentos maliciosos del acceso directo";
                case Fix.Uninstall: return "Abrir el desinstalador del programa";
                case Fix.Dns: return "Devolver el DNS a automático";
                case Fix.Unhide: return "Hacer visible la carpeta oculta";
                case Fix.Manual: return "Acción manual: " + (f.Manual ?? "ver detalle");
                default: return "Solo informativo";
            }
        }

        /// <summary>Paso 10: comprobar que la neutralización realmente funcionó.</summary>
        public static bool Verify(Finding f, out string msg)
        {
            msg = "";
            try
            {
                var d = f.Data;
                switch (f.FixKind)
                {
                    case Fix.RegValue:
                        using (var k = Reg.Open(d[0], d[1], d[2])) if (k != null && k.GetValue(d[3]) != null) { msg = "el valor de registro sigue ahí"; return false; }
                        break;
                    case Fix.RegKey:
                        using (var k = Reg.Open(d[0], d[1], d[2])) if (k != null) { msg = "la clave sigue ahí"; return false; }
                        break;
                    case Fix.Task:
                        if (File.Exists(Path.Combine(Environment.SystemDirectory, "Tasks") + d[0])) { msg = "la tarea sigue registrada"; return false; }
                        break;
                    case Fix.Service:
                        {
                            object st = Reg.Get("HKLM", "64", @"SYSTEM\CurrentControlSet\Services\" + d[0], "Start");
                            if (st != null && Convert.ToInt32(st) != 4) { msg = "el servicio no quedó deshabilitado"; return false; }
                            break;
                        }
                    case Fix.File:
                        if (File.Exists(d[0])) { msg = "el archivo sigue en su lugar (se borrará al reiniciar si estaba bloqueado)"; return false; }
                        break;
                    case Fix.Process:
                        if (d[0] == "PID") { try { Process.GetProcessById(int.Parse(d[1])); msg = "el proceso sigue vivo"; return false; } catch (ArgumentException) { } }
                        else if (Process.GetProcesses().Any(p => { try { return string.Equals(p.MainModule.FileName, d[1], StringComparison.OrdinalIgnoreCase); } catch { return false; } })) { msg = "el proceso volvió a arrancar"; return false; }
                        break;
                }
                if (!string.IsNullOrEmpty(f.QuarantineFile) && File.Exists(f.QuarantineFile)) { msg = "el archivo asociado sigue en disco (¿bloqueado? se borra al reiniciar)"; return false; }
                msg = "sin rastros activos";
                return true;
            }
            catch (Exception ex) { msg = ex.Message; return false; }
        }
    }
}
