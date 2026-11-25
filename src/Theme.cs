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
        public static readonly Color Bg = Color.FromArgb(10, 10, 9);
        public static readonly Color Panel = Color.FromArgb(21, 20, 17);
        public static readonly Color PanelAlt = Color.FromArgb(25, 24, 20);
        public static readonly Color Panel2 = Color.FromArgb(33, 31, 24);
        public static readonly Color Border = Color.FromArgb(58, 53, 34);
        public static readonly Color Text = Color.FromArgb(246, 243, 232);
        public static readonly Color Dim = Color.FromArgb(168, 160, 132);
        public static readonly Color Purple = Color.FromArgb(234, 179, 8);
        public static readonly Color Violet = Color.FromArgb(250, 204, 21);
        public static readonly Color Cyan = Color.FromArgb(253, 230, 92);
        public static readonly Color Pink = Color.FromArgb(236, 72, 153);
        public static readonly Color Green = Color.FromArgb(34, 197, 94);
        public static readonly Color Amber = Color.FromArgb(251, 191, 36);
        public static readonly Color Orange = Color.FromArgb(249, 115, 22);
        public static readonly Color Red = Color.FromArgb(239, 68, 68);
        public static readonly Color Sky = Color.FromArgb(125, 211, 252);
        public static readonly Color Slate = Color.FromArgb(100, 116, 139);
        public static readonly Color ConsoleBg = Color.FromArgb(5, 5, 4);
        public static readonly Color Selection = Color.FromArgb(70, 58, 8);

        public static readonly Color OnAccent = Color.FromArgb(14, 13, 10); // texto sobre amarillo
        public const string Maker = "Hecho por LM LaborSoft SpA";

        public static float Scale = 1f;
        public static string IconFont = "Segoe MDL2 Assets";

        public static void Init()
        {
            using (var b = new Bitmap(1, 1))
            using (var g = Graphics.FromImage(b))
                Scale = g.DpiX / 96f;
            try
            {
                using (var fc = new InstalledFontCollection())
                    foreach (var f in fc.Families)
                        if (f.Name == "Segoe Fluent Icons") IconFont = f.Name;
            }
            catch { }
        }

        public static int S(float v) { return (int)Math.Round(v * Scale); }

        public static Font F(float size) { return new Font("Segoe UI", size, FontStyle.Regular); }
        public static Font F(float size, FontStyle st) { return new Font("Segoe UI", size, st); }
        public static Font Semi(float size) { return new Font("Segoe UI Semibold", size, FontStyle.Regular); }
        public static Font Icon(float size) { return new Font(IconFont, size, FontStyle.Regular); }
        public static Font Mono(float size) { return new Font("Consolas", size, FontStyle.Regular); }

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
                case Sev.Critico: return "CRÍTICO";
                case Sev.Alto: return "ALTO";
                case Sev.Medio: return "MEDIO";
                case Sev.Bajo: return "BAJO";
                default: return "INFO";
            }
        }

        public static Color LogColor(LogKind k)
        {
            switch (k)
            {
                case LogKind.Ok: return Green;
                case LogKind.Warn: return Amber;
                case LogKind.Bad: return Color.FromArgb(255, 110, 110);
                case LogKind.Accent: return Cyan;
                case LogKind.Dim: return Dim;
                default: return Color.FromArgb(200, 206, 228);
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
