using System;
using System.Drawing;
using System.Drawing.Drawing2D;

namespace Gutiti
{
    /// <summary>Logo de Gutiti: escudo con degradado violeta-cian, una "G" de neón y un destello de pureza.</summary>
    static class GutitiLogo
    {
        static PointF P(RectangleF r, float u, float v) { return new PointF(r.X + u * r.Width, r.Y + v * r.Height); }

        public static GraphicsPath Shield(RectangleF r)
        {
            var p = new GraphicsPath();
            p.AddBezier(P(r, .5f, 0f), P(r, .68f, .10f), P(r, .86f, .12f), P(r, 1f, .13f));
            p.AddLine(P(r, 1f, .13f), P(r, 1f, .47f));
            p.AddBezier(P(r, 1f, .47f), P(r, 1f, .76f), P(r, .76f, .91f), P(r, .5f, 1f));
            p.AddBezier(P(r, .5f, 1f), P(r, .24f, .91f), P(r, 0f, .76f), P(r, 0f, .47f));
            p.AddLine(P(r, 0f, .47f), P(r, 0f, .13f));
            p.AddBezier(P(r, 0f, .13f), P(r, .14f, .12f), P(r, .32f, .10f), P(r, .5f, 0f));
            p.CloseFigure();
            return p;
        }

        static RectangleF Inset(RectangleF r, float d)
        {
            return new RectangleF(r.X + d, r.Y + d * 1.05f, r.Width - 2 * d, r.Height - 2.25f * d);
        }

        public static void Draw(Graphics g, RectangleF r)
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;

            float s = Math.Min(r.Width, r.Height);
            bool tiny = s < 28;
            var box = new RectangleF(r.X + (r.Width - s * 0.80f) / 2f, r.Y + (r.Height - s * 0.92f) / 2f + s * 0.02f, s * 0.80f, s * 0.92f);

            // Halo exterior
            if (!tiny)
            {
                for (int i = 4; i >= 1; i--)
                {
                    var gr = new RectangleF(box.X - i * s * 0.012f, box.Y - i * s * 0.012f, box.Width + i * s * 0.024f, box.Height + i * s * 0.024f);
                    using (var gp = Shield(gr))
                    using (var b = new SolidBrush(Color.FromArgb(22, 250, 204, 21)))
                        g.FillPath(b, gp);
                }
            }

            using (var outer = Shield(box))
            using (var br = new LinearGradientBrush(new RectangleF(box.X, box.Y, box.Width, box.Height), Color.FromArgb(253, 224, 71), Color.FromArgb(202, 138, 4), 55f))
            {
                g.FillPath(br, outer);
            }

            var ib = Inset(box, s * (tiny ? 0.07f : 0.075f));
            using (var inner = Shield(ib))
            using (var br2 = new LinearGradientBrush(new RectangleF(ib.X, ib.Y - 1, ib.Width, ib.Height + 2), Color.FromArgb(30, 28, 22), Color.FromArgb(8, 8, 7), 90f))
            {
                g.FillPath(br2, inner);
            }

            // Brillo superior
            if (!tiny)
            {
                var hl = new RectangleF(ib.X, ib.Y, ib.Width, ib.Height * 0.5f);
                using (var inner = Shield(ib))
                using (var br3 = new LinearGradientBrush(new RectangleF(hl.X, hl.Y - 1, hl.Width, hl.Height + 2), Color.FromArgb(40, 255, 255, 255), Color.FromArgb(0, 255, 255, 255), 90f))
                {
                    var old = g.Clip;
                    g.SetClip(inner);
                    g.FillRectangle(br3, hl);
                    g.Clip = old;
                }
            }

            // La "G"
            float gsz = ib.Width * 0.58f;
            float cx = ib.X + ib.Width / 2f;
            float cy = ib.Y + ib.Height * 0.46f;
            var gRect = new RectangleF(cx - gsz / 2f, cy - gsz / 2f, gsz, gsz);
            float th = s * (tiny ? 0.11f : 0.085f);
            using (var gb = new LinearGradientBrush(new RectangleF(gRect.X - 1, gRect.Y - 1, gRect.Width + 2, gRect.Height + 2), Color.FromArgb(254, 240, 138), Color.FromArgb(234, 179, 8), 120f))
            using (var pen = new Pen(gb, th))
            {
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                if (!tiny)
                {
                    using (var glow = new Pen(Color.FromArgb(55, 250, 204, 21), th * 1.9f))
                    {
                        glow.StartCap = LineCap.Round; glow.EndCap = LineCap.Round;
                        g.DrawArc(glow, gRect, 0, 305);
                    }
                }
                g.DrawArc(pen, gRect, 0, 305);
                g.DrawLine(pen, cx + gsz * 0.06f, cy, cx + gsz / 2f, cy);
            }

            // Destello de pureza
            if (!tiny)
            {
                float sx = box.Right - s * 0.04f, sy = box.Y + s * 0.10f, R = s * 0.13f, rr = s * 0.032f;
                using (var star = Star(sx, sy, R, rr))
                {
                    using (var glowB = new SolidBrush(Color.FromArgb(80, 250, 204, 21)))
                    using (var glowStar = Star(sx, sy, R * 1.35f, rr * 1.8f))
                        g.FillPath(glowB, glowStar);
                    g.FillPath(Brushes.White, star);
                }
                using (var star2 = Star(box.X + s * 0.02f, box.Bottom - s * 0.20f, s * 0.055f, s * 0.014f))
                using (var b2 = new SolidBrush(Color.FromArgb(230, 254, 240, 138)))
                    g.FillPath(b2, star2);
            }
        }

        static GraphicsPath Star(float cx, float cy, float R, float r)
        {
            var pts = new PointF[8];
            for (int i = 0; i < 8; i++)
            {
                double a = -Math.PI / 2 + i * Math.PI / 4;
                float rad = (i % 2 == 0) ? R : r;
                pts[i] = new PointF(cx + (float)Math.Cos(a) * rad, cy + (float)Math.Sin(a) * rad);
            }
            var p = new GraphicsPath();
            p.AddPolygon(pts);
            return p;
        }

        public static Bitmap Render(int size)
        {
            var bmp = new Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
            using (var g = Graphics.FromImage(bmp))
            {
                g.Clear(Color.Transparent);
                Draw(g, new RectangleF(0, 0, size, size));
            }
            return bmp;
        }
    }
}
