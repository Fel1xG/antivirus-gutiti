using System;
using System.Drawing;
using System.Drawing.Drawing2D;

namespace Gutiti
{
    /// <summary>
    /// Logo de Gutiti (diseño de Fel1xG): un escudo sólido con una "G" geométrica recortada.
    /// Plano y sin efectos para que se lea igual de bien a 16 px (bandeja) que a 256 px.
    /// </summary>
    static class GutitiLogo
    {
        static PointF P(RectangleF r, float u, float v) { return new PointF(r.X + u * r.Width, r.Y + v * r.Height); }

        public static GraphicsPath Shield(RectangleF r)
        {
            var p = new GraphicsPath();
            p.AddBezier(P(r, .5f, 0f), P(r, .66f, .09f), P(r, .84f, .12f), P(r, 1f, .13f));
            p.AddLine(P(r, 1f, .13f), P(r, 1f, .50f));
            p.AddBezier(P(r, 1f, .50f), P(r, 1f, .77f), P(r, .78f, .92f), P(r, .5f, 1f));
            p.AddBezier(P(r, .5f, 1f), P(r, .22f, .92f), P(r, 0f, .77f), P(r, 0f, .50f));
            p.AddLine(P(r, 0f, .50f), P(r, 0f, .13f));
            p.AddBezier(P(r, 0f, .13f), P(r, .16f, .12f), P(r, .34f, .09f), P(r, .5f, 0f));
            p.CloseFigure();
            return p;
        }

        /// <summary>Dibuja el logo. <paramref name="body"/> es el color del escudo (por defecto, el dorado de marca).</summary>
        public static void Draw(Graphics g, RectangleF r, Color body, Color mark)
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            float s = Math.Min(r.Width, r.Height);
            var box = new RectangleF(r.X + (r.Width - s * 0.84f) / 2f, r.Y + (r.Height - s * 0.94f) / 2f, s * 0.84f, s * 0.94f);

            using (var sh = Shield(box))
            using (var br = new LinearGradientBrush(new RectangleF(box.X, box.Y - 1, box.Width, box.Height + 2), Lighten(body, 0.18f), body, 90f))
                g.FillPath(br, sh);

            // "G": arco grueso abierto arriba a la derecha + barra hacia el centro
            float gs = box.Width * 0.50f;
            float cx = box.X + box.Width / 2f, cy = box.Y + box.Height * 0.47f;
            var gr = new RectangleF(cx - gs / 2f, cy - gs / 2f, gs, gs);
            float th = Math.Max(1.6f, s * 0.105f);
            using (var pen = new Pen(mark, th) { StartCap = LineCap.Flat, EndCap = LineCap.Flat })
            {
                g.DrawArc(pen, gr, -4f, 296f); // abierta arriba a la derecha, como una G
                var bar = new RectangleF(cx + gs * 0.02f, cy - th / 2f, gs / 2f - gs * 0.02f + th / 2f, th);
                using (var b = new SolidBrush(mark)) g.FillRectangle(b, bar);
            }
        }

        public static void Draw(Graphics g, RectangleF r) { Draw(g, r, Theme.Accent, Color.FromArgb(18, 20, 26)); }

        static Color Lighten(Color c, float t) { return Theme.Mix(c, Color.White, t); }

        public static Bitmap Render(int size) { return Render(size, Theme.Accent); }

        public static Bitmap Render(int size, Color body)
        {
            var bmp = new Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
            using (var g = Graphics.FromImage(bmp))
            {
                g.Clear(Color.Transparent);
                Draw(g, new RectangleF(0, 0, size, size), body, Color.FromArgb(18, 20, 26));
            }
            return bmp;
        }
    }
}
