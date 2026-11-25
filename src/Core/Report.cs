using System;
using System.Collections.Generic;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;

namespace Gutiti
{
    static class Report
    {
        static string H(string s) { return WebUtility.HtmlEncode(s ?? ""); }

        public static string Save(List<Finding> findings, List<Alert> alerts, List<string> log)
        {
            string desk = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
            string file = Path.Combine(desk, "Informe_Gutiti_" + DateTime.Now.ToString("yyyyMMdd_HHmm") + ".html");
            string logo = "";
            try
            {
                using (var bmp = GutitiLogo.Render(128))
                using (var ms = new MemoryStream()) { bmp.Save(ms, ImageFormat.Png); logo = Convert.ToBase64String(ms.ToArray()); }
            }
            catch { }
            var sb = new StringBuilder();
            sb.Append("<!doctype html><html lang='es'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Informe Gutiti</title><style>");
            sb.Append(":root{--bg:#0a0a09;--p:#151411;--p2:#211f18;--b:#3a3522;--t:#f6f3e8;--d:#a8a084;--c:#facc15;--v:#eab308}");
            sb.Append("body{margin:0;background:var(--bg);color:var(--t);font:14px/1.5 'Segoe UI',system-ui,sans-serif}main{max-width:1150px;margin:auto;padding:24px 16px}");
            sb.Append("header{display:flex;gap:16px;align-items:center}header img{width:72px;height:72px}h1{margin:0;font-size:28px;background:linear-gradient(90deg,#facc15,#fef08a);-webkit-background-clip:text;color:transparent}");
            sb.Append(".sub{color:var(--d)}.card{background:var(--p);border:1px solid var(--b);border-radius:14px;padding:16px;margin:16px 0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}");
            sb.Append(".k{background:var(--p2);border-radius:10px;padding:12px}.k b{font-size:26px;display:block}table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid var(--b);vertical-align:top;text-align:left}");
            sb.Append("th{color:var(--d);font-weight:600}.pill{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:700;color:#0b0f1d}pre{white-space:pre-wrap;color:var(--d);margin:4px 0 0;font:12px Consolas,monospace}");
            sb.Append(".s4{background:#ef4444}.s3{background:#f97316}.s2{background:#fbbf24}.s1{background:#38bdf8}.s0{background:#64748b}.st{color:var(--c);font-size:12px}");
            sb.Append("@media(max-width:640px){td:nth-child(3),th:nth-child(3){display:none}}</style></head><body><main>");
            sb.Append("<header>" + (logo.Length > 0 ? "<img alt='Gutiti' src='data:image/png;base64," + logo + "'>" : "") + "<div><h1>Antivirus Gutiti · Informe de seguridad</h1><div class='sub'>Generado el " + DateTime.Now.ToString("dd/MM/yyyy HH:mm") + " · GUTITI HUNTER ENGINE · " + Theme.Maker + "</div></div></header>");
            sb.Append("<div class='card'><h3>Sistema</h3>" + string.Join("<br>", Hunter.SystemInfo.Select(H)) + "</div>");
            sb.Append("<div class='card grid'>");
            foreach (Sev s in new[] { Sev.Critico, Sev.Alto, Sev.Medio, Sev.Bajo, Sev.Info })
                sb.Append("<div class='k'><b style='color:" + Hex(Theme.SevColor(s)) + "'>" + findings.Count(f => f.Severity == s) + "</b>" + Theme.SevName(s) + "</div>");
            sb.Append("<div class='k'><b style='color:#22c55e'>" + findings.Count(f => f.Status == "Neutralizado") + "</b>NEUTRALIZADOS</div></div>");
            sb.Append("<div class='card'><h3>Hallazgos</h3><table><tr><th>Nivel</th><th>Elemento</th><th>Categoría</th></tr>");
            foreach (var f in findings.OrderByDescending(x => x.Severity))
                sb.Append("<tr><td><span class='pill s" + (int)f.Severity + "'>" + Theme.SevName(f.Severity) + "</span></td><td><b>" + H(f.Title) + "</b>" +
                    (f.Status.Length > 0 ? " <span class='st'>[" + H(f.Status) + "]</span>" : "") + "<pre>" + H(f.Detail) + "</pre></td><td>" + H(f.Category) + "</td></tr>");
            sb.Append("</table></div>");
            if (alerts != null && alerts.Count > 0)
            {
                sb.Append("<div class='card'><h3>Alertas del monitoreo en vivo</h3><table>");
                foreach (var a in alerts) sb.Append("<tr><td>" + a.Time.ToString("HH:mm:ss") + "</td><td><span class='pill s" + (int)a.Severity + "'>" + Theme.SevName(a.Severity) + "</span> " + H(a.Kind) + "</td><td>" + H(a.Text) + "</td></tr>");
                sb.Append("</table></div>");
            }
            var q = Quarantine.Entries();
            if (q.Count > 0)
            {
                sb.Append("<div class='card'><h3>Acciones registradas (cuarentena " + H(Quarantine.Root) + ")</h3><table>");
                foreach (var e in q) sb.Append("<tr><td>" + H(e.Time) + "</td><td>" + H(e.Kind) + "</td><td>" + H(e.Original) + "</td></tr>");
                sb.Append("</table></div>");
            }
            sb.Append("<div class='card'><h3>Registro técnico</h3><pre>" + H(string.Join("\n", log.Skip(Math.Max(0, log.Count - 1500)))) + "</pre></div>");
            sb.Append("<p class='sub'>Antivirus Gutiti · " + Theme.Maker + " · usa Microsoft Defender como motor de firmas y su propio motor de caza por comportamiento. Ningún hallazgo de este informe es simulado.</p></main></body></html>");
            File.WriteAllText(file, sb.ToString(), Encoding.UTF8);
            return file;
        }

        static string Hex(System.Drawing.Color c) { return "#" + c.R.ToString("x2") + c.G.ToString("x2") + c.B.ToString("x2"); }
    }
}
