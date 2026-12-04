using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace Gutiti
{
    static class Theme
    {
        // Paleta grafito, calmada. Un solo color de marca (dorado Gutiti); verde/ámbar/rojo SOLO para estados.
        public static readonly Color Bg = Color.FromArgb(14, 16, 20);
        public static readonly Color Panel = Color.FromArgb(22, 25, 32);
        public static readonly Color PanelAlt = Color.FromArgb(25, 28, 36);
        public static readonly Color Panel2 = Color.FromArgb(31, 35, 45);
        public static readonly Color Border = Color.FromArgb(40, 45, 57);
        public static readonly Color Text = Color.FromArgb(236, 238, 242);
        public static readonly Color Dim = Color.FromArgb(156, 163, 175);
        public static readonly Color Faint = Color.FromArgb(107, 114, 128);
        public static readonly Color Accent = Color.FromArgb(245, 184, 0);
        public static readonly Color AccentSoft = Color.FromArgb(255, 211, 92);
        // Nombres antiguos (se mantienen para el código existente; ahora son la misma familia de marca)
        public static readonly Color Purple = Accent;
        public static readonly Color Violet = Accent;
        public static readonly Color Cyan = AccentSoft;
        public static readonly Color Pink = Color.FromArgb(239, 68, 68);
        public static readonly Color Green = Color.FromArgb(34, 197, 94);
        public static readonly Color Amber = Color.FromArgb(245, 158, 11);
        public static readonly Color Orange = Color.FromArgb(249, 115, 22);
        public static readonly Color Red = Color.FromArgb(239, 68, 68);
        public static readonly Color Sky = Color.FromArgb(125, 168, 252);
        public static readonly Color Slate = Color.FromArgb(120, 128, 142);
        public static readonly Color ConsoleBg = Color.FromArgb(10, 12, 15);
        public static readonly Color Selection = Color.FromArgb(52, 46, 24);

        public static readonly Color OnAccent = Color.FromArgb(20, 18, 10); // texto sobre dorado
        public const string Maker = "Creado y desarrollado por Fel1xG";

        public static float Scale = 1f;
        public static string IconFont = "Segoe MDL2 Assets";

        public static void Init()
        {
            using (var b = new Bitmap(1, 1))
            using (var g = Graphics.FromImage(b))
                Scale = g.DpiX / 96f;
            try { using (var f = new Font("Segoe Fluent Icons", 10f)) if (f.Name == "Segoe Fluent Icons") IconFont = f.Name; }
            catch { }
        }

        public static int S(float v) { return (int)Math.Round(v * Scale); }

        static readonly System.Collections.Generic.Dictionary<string, Font> fonts = new System.Collections.Generic.Dictionary<string, Font>();
        static Font Cached(string family, float size, FontStyle st)
        {
            string k = family + "|" + size + "|" + (int)st;
            lock (fonts)
            {
                Font f;
                if (!fonts.TryGetValue(k, out f)) { f = new Font(family, size, st); fonts[k] = f; }
                return f;
            }
        }
        public static Font F(float size) { return Cached("Segoe UI", size, FontStyle.Regular); }
        public static Font F(float size, FontStyle st) { return Cached("Segoe UI", size, st); }
        public static Font Semi(float size) { return Cached("Segoe UI Semibold", size, FontStyle.Regular); }
        public static Font Light(float size) { return Cached("Segoe UI Light", size, FontStyle.Regular); }
        public static Font Icon(float size) { return Cached(IconFont, size, FontStyle.Regular); }
        public static Font Mono(float size) { return Cached("Consolas", size, FontStyle.Regular); }

        public static readonly StringFormat Center = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
        public static readonly StringFormat Left = new StringFormat { LineAlignment = StringAlignment.Center, Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap };
        public static readonly StringFormat TopLeft = new StringFormat { Trimming = StringTrimming.EllipsisWord };

        public static Color SevColor(Sev s)
        {
            switch (s)
            {
                case Sev.Critico: return Red;
                case Sev.Alto: return Orange;
                case Sev.Medio: return Amber;
                case Sev.Bajo: return Sky;
                default: return Slate;
            }
        }

        public static string SevName(Sev s)
        {
            switch (s)
            {
                case Sev.Critico: return "Peligroso";
                case Sev.Alto: return "Riesgo alto";
                case Sev.Medio: return "Sospechoso";
                case Sev.Bajo: return "Poco riesgo";
                default: return "Info";
            }
        }

        /// <summary>Nombre de categoría en palabras de todos los días.</summary>
        public static string CatName(string c)
        {
            switch (c)
            {
                case "Inicio": return "Se inicia con Windows";
                case "Tarea programada": return "Tarea programada";
                case "Servicio": return "Servicio";
                case "Driver": return "Controlador";
                case "Proceso": return "Programa abierto";
                case "Secuestro": return "Ajuste alterado";
                case "Persistencia WMI": return "Ejecución oculta";
                case "Persistencia": return "Se inicia con Windows";
                case "Extensión": return "Extensión del navegador";
                case "Programa": return "Programa instalado";
                case "Origen": return "Descarga";
                case "Amenaza": return "Detectado por Defender";
                case "Defender": return "Microsoft Defender";
                case "Protección": return "Protección de Windows";
                case "Unidad": case "USB": return "Disco o USB";
                case "Acceso remoto": return "Control remoto";
                default: return c;
            }
        }

        public static string StatusName(string s)
        {
            switch (s)
            {
                case "Neutralizado": return "Solucionado";
                case "Verificado": return "Solucionado ✓";
                case "Persiste": return "Sigue activo";
                case "Error": return "No se pudo";
                case "Manual": return "Paso manual";
                default: return s ?? "";
            }
        }

        public static Color LogColor(LogKind k)
        {
            switch (k)
            {
                case LogKind.Ok: return Green;
                case LogKind.Warn: return Amber;
                case LogKind.Bad: return Color.FromArgb(255, 110, 110);
                case LogKind.Accent: return AccentSoft;
                case LogKind.Dim: return Dim;
                default: return Color.FromArgb(205, 210, 220);
            }
        }

        public static GraphicsPath Round(RectangleF r, float rad)
        {
            var p = new GraphicsPath();
            float d = rad * 2;
            if (d > r.Height) d = r.Height;
            if (d > r.Width) d = r.Width;
            if (d <= 0.5f) { p.AddRectangle(r); return p; }
            p.AddArc(r.X, r.Y, d, d, 180, 90);
            p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }

        public static Color Mix(Color a, Color b, float t)
        {
            if (t < 0) t = 0; if (t > 1) t = 1;
            return Color.FromArgb(
                (int)(a.A + (b.A - a.A) * t),
                (int)(a.R + (b.R - a.R) * t),
                (int)(a.G + (b.G - a.G) * t),
                (int)(a.B + (b.B - a.B) * t));
        }

        public static Color Alpha(Color c, int a)
        {
            if (a < 0) a = 0; if (a > 255) a = 255;
            return Color.FromArgb(a, c);
        }

        public static void HQ(Graphics g)
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            g.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
        }

        [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
        static extern int SetWindowTheme(IntPtr hWnd, string app, string idList);

        public static void Dark(Control c)
        {
            try
            {
                SetWindowTheme(c.Handle, "DarkMode_Explorer", null);
                foreach (Control ch in c.Controls) SetWindowTheme(ch.Handle, "DarkMode_Explorer", null);
            }
            catch { }
        }
    }
}
