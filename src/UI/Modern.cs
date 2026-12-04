using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace Gutiti
{
    /// <summary>Animación suave y barata: un valor que se acerca a su objetivo y apaga su temporizador al llegar.</summary>
    class Tween
    {
        public float Value, Target;
        readonly Timer t = new Timer { Interval = 15 };
        readonly Action onStep;
        readonly float speed;
        public Tween(Action onStep, float speed = 0.22f) { this.onStep = onStep; this.speed = speed; t.Tick += (s, e) => Step(); }
        public void To(float target) { Target = target; if (Math.Abs(Value - Target) > 0.001f) t.Start(); }
        public void Jump(float v) { Value = Target = v; t.Stop(); onStep(); }
        void Step()
        {
            Value += (Target - Value) * speed;
            if (Math.Abs(Target - Value) < 0.004f) { Value = Target; t.Stop(); }
            onStep();
        }
        public void Dispose() { t.Stop(); t.Dispose(); }
    }

    enum HeroState { Unknown, Good, Warn, Bad, Busy }

    /// <summary>
    /// Indicador principal de Inicio: un anillo con un escudo y una frase clara ("Estás protegido").
    /// En reposo no anima (0 % de CPU); solo gira mientras hay una revisión en curso y cambia de color con un fundido.
    /// </summary>
    class StatusHero : Smooth
    {
        HeroState state = HeroState.Unknown;
        Color from = Theme.Slate, to = Theme.Slate;
        readonly Tween fade;
        readonly Timer spin = new Timer { Interval = 16 };
        float angle;
        public string Title = "Comprobando…", Subtitle = "";
        public int Progress = -1, ProgressMax = 0; // -1 = indeterminado

        public StatusHero()
        {
            fade = new Tween(Invalidate, 0.12f);
            spin.Tick += (s, e) => { angle = (angle + 4f) % 360f; Invalidate(); };
            AccessibleRole = AccessibleRole.StaticText;
        }

        public static Color ColorOf(HeroState s)
        {
            switch (s)
            {
                case HeroState.Good: return Theme.Green;
                case HeroState.Warn: return Theme.Amber;
                case HeroState.Bad: return Theme.Red;
                case HeroState.Busy: return Theme.Accent;
                default: return Theme.Slate;
            }
        }

        public void Set(HeroState s, string title, string subtitle)
        {
            Title = title; Subtitle = subtitle ?? "";
            AccessibleName = title + ". " + Subtitle;
            if (s != state)
            {
                from = Current; to = ColorOf(s); state = s;
                fade.Jump(0); fade.To(1);
            }
            if (s == HeroState.Busy && Visible) spin.Start(); else spin.Stop();
            Invalidate();
        }

        Color Current { get { return Theme.Mix(from, to, fade.Value); } }

        protected override void OnVisibleChanged(EventArgs e)
        {
            base.OnVisibleChanged(e);
            if (state == HeroState.Busy && Visible) spin.Start(); else spin.Stop();
        }

        /// <summary>Coordenada X donde empieza el texto (para alinear botones debajo).</summary>
        public int ContentLeft
        {
            get { float d = Math.Min(Height - Theme.S(8), Theme.S(150)); return (int)(Theme.S(6) + d + Theme.S(28)); }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.HQ(g);
            g.Clear(Parent != null ? Parent.BackColor : Theme.Bg);
            Color c = Current;
            float d = Math.Min(Height - Theme.S(8), Theme.S(150));
            var ring = new RectangleF(Theme.S(6), (Height - d) / 2f, d, d);
            float w = Theme.S(7);
            // halo muy suave
            using (var b = new SolidBrush(Theme.Alpha(c, 18))) g.FillEllipse(b, RectangleF.Inflate(ring, Theme.S(4), Theme.S(4)));
            using (var b = new SolidBrush(Theme.Panel)) g.FillEllipse(b, ring);
            var inner = RectangleF.Inflate(ring, -w / 2f - Theme.S(2), -w / 2f - Theme.S(2));
            using (var pen = new Pen(Theme.Border, w)) g.DrawEllipse(pen, inner);
            if (state == HeroState.Busy)
            {
                float sweep = ProgressMax > 0 && Progress >= 0 ? Math.Max(6f, 360f * Progress / ProgressMax) : 90f;
                float start = ProgressMax > 0 && Progress >= 0 ? -90f : angle;
                using (var pen = new Pen(c, w) { StartCap = LineCap.Round, EndCap = LineCap.Round }) g.DrawArc(pen, inner, start, sweep);
                if (ProgressMax > 0) using (var pen = new Pen(Theme.Alpha(c, 90), Theme.S(2))) g.DrawArc(pen, RectangleF.Inflate(inner, -w, -w), angle, 40);
            }
            else using (var pen = new Pen(c, w)) g.DrawEllipse(pen, inner);

            // escudo central con el logo en el color del estado
            float ls = d * 0.42f;
            GutitiLogo.Draw(g, new RectangleF(ring.X + (d - ls) / 2f, ring.Y + (d - ls) / 2f, ls, ls), state == HeroState.Unknown ? Theme.Slate : c, Theme.Panel);

            float tx = ring.Right + Theme.S(28);
            var tr = new RectangleF(tx, Height / 2f - Theme.S(42), Width - tx - Theme.S(8), Theme.S(44));
            using (var b = new SolidBrush(Theme.Text)) g.DrawString(Title, Theme.Semi(20f), b, tr, Theme.Left);
            var sr = new RectangleF(tx, Height / 2f + Theme.S(4), Width - tx - Theme.S(8), Height / 2f - Theme.S(6));
            using (var b = new SolidBrush(Theme.Dim)) g.DrawString(Subtitle, Theme.F(10.5f), b, sr, Theme.TopLeft);
        }

        protected override void Dispose(bool disposing) { if (disposing) { spin.Dispose(); fade.Dispose(); } base.Dispose(disposing); }
    }

    /// <summary>Interruptor encendido/apagado con deslizamiento animado. Funciona con mouse, Espacio y Enter.</summary>
    class ToggleSwitch : Smooth
    {
        bool on;
        readonly Tween knob;
        public event EventHandler CheckedChanged;
        public ToggleSwitch()
        {
            knob = new Tween(Invalidate, 0.25f);
            Size = new Size(Theme.S(44), Theme.S(24));
            Cursor = Cursors.Hand; TabStop = true;
            SetStyle(ControlStyles.Selectable, true);
            AccessibleRole = AccessibleRole.CheckButton;
        }
        public bool Checked
        {
            get { return on; }
            set { if (on == value) return; on = value; knob.To(on ? 1 : 0); AccessibleDescription = on ? "Activado" : "Desactivado"; Invalidate(); }
        }
        public void SetSilently(bool v) { on = v; knob.Jump(v ? 1 : 0); }
        void Flip() { if (!Enabled) return; Checked = !Checked; if (CheckedChanged != null) CheckedChanged(this, EventArgs.Empty); }
        protected override void OnClick(EventArgs e) { Focus(); Flip(); base.OnClick(e); }
        protected override void OnKeyDown(KeyEventArgs e) { if (e.KeyCode == Keys.Space || e.KeyCode == Keys.Enter) { Flip(); e.Handled = true; } base.OnKeyDown(e); }
        protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }
        protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.HQ(g); g.Clear(Parent != null ? Parent.BackColor : Theme.Bg);
            var r = new RectangleF(1, 1, Width - 3, Height - 3);
            float t = knob.Value;
            using (var p = Theme.Round(r, r.Height / 2f))
            {
                using (var b = new SolidBrush(Theme.Mix(Theme.Panel2, Theme.Green, t))) g.FillPath(b, p);
                using (var pen = new Pen(Focused ? Theme.AccentSoft : Theme.Mix(Theme.Border, Theme.Green, t), Focused ? 1.6f : 1f)) g.DrawPath(pen, p);
            }
            float kd = r.Height - Theme.S(6);
            float kx = r.X + Theme.S(3) + (r.Width - kd - Theme.S(6)) * t;
            using (var b = new SolidBrush(Enabled ? Color.White : Theme.Dim)) g.FillEllipse(b, kx, r.Y + Theme.S(3), kd, kd);
            if (!Enabled) using (var b = new SolidBrush(Color.FromArgb(110, Parent != null ? Parent.BackColor : Theme.Bg))) g.FillRectangle(b, ClientRectangle);
        }
        protected override void Dispose(bool disposing) { if (disposing) knob.Dispose(); base.Dispose(disposing); }
    }

    /// <summary>Contenedor con fondo de tarjeta y esquinas redondeadas.</summary>
    class Card : Panel
    {
        public Card()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            BackColor = Theme.Panel; Padding = new Padding(Theme.S(18));
        }
        protected override void OnPaintBackground(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.HQ(g);
            g.Clear(Parent != null ? Parent.BackColor : Theme.Bg);
            var r = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            using (var p = Theme.Round(r, Theme.S(10)))
            {
                using (var b = new SolidBrush(Theme.Panel)) g.FillPath(b, p);
                using (var pen = new Pen(Theme.Border)) g.DrawPath(pen, p);
            }
        }
    }

    /// <summary>Tarjeta pequeña de información: ícono, título y valor (ej. "Última revisión · hace 2 días").</summary>
    class InfoTile : Smooth
    {
        public string Glyph = G.Shield, Caption = "", Value = "", Note = "";
        public Color Tone = Theme.Slate;
        readonly Tween hover;
        public InfoTile() { hover = new Tween(Invalidate); Height = Theme.S(92); }
        protected override void OnMouseEnter(EventArgs e) { if (Cursor == Cursors.Hand) hover.To(1); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover.To(0); base.OnMouseLeave(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.HQ(g); g.Clear(Parent != null ? Parent.BackColor : Theme.Bg);
            var r = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            using (var p = Theme.Round(r, Theme.S(10)))
            {
                using (var b = new SolidBrush(Theme.Mix(Theme.Panel, Theme.Panel2, hover.Value))) g.FillPath(b, p);
                using (var pen = new Pen(Theme.Border)) g.DrawPath(pen, p);
            }
            int d = Theme.S(34);
            var ic = new RectangleF(Theme.S(16), Theme.S(16), d, d);
            using (var b = new SolidBrush(Theme.Alpha(Tone, 36))) g.FillEllipse(b, ic);
            using (var b = new SolidBrush(Tone)) g.DrawString(Glyph, Theme.Icon(12f), b, ic, Theme.Center);
            float tx = ic.Right + Theme.S(12);
            using (var b = new SolidBrush(Theme.Dim)) g.DrawString(Caption, Theme.F(9f), b, new RectangleF(tx, Theme.S(14), Width - tx - Theme.S(10), Theme.S(20)), Theme.Left);
            using (var b = new SolidBrush(Theme.Text)) g.DrawString(Value, Theme.Semi(11f), b, new RectangleF(tx, Theme.S(33), Width - tx - Theme.S(10), Theme.S(24)), Theme.Left);
            if (Note.Length > 0) using (var b = new SolidBrush(Theme.Faint)) g.DrawString(Note, Theme.F(8.5f), b, new RectangleF(Theme.S(16), Theme.S(62), Width - Theme.S(26), Theme.S(22)), Theme.Left);
        }
        protected override void Dispose(bool disposing) { if (disposing) hover.Dispose(); base.Dispose(disposing); }
    }

    /// <summary>Fila de configuración: título + descripción a la izquierda, un control a la derecha.</summary>
    class SettingRow : Panel
    {
        public SettingRow(string title, string desc, Control right)
        {
            Height = Theme.S(desc.Length > 0 ? 64 : 48); BackColor = Theme.Panel; Dock = DockStyle.Top;
            var t = new Label { Text = title, Font = Theme.Semi(10f), ForeColor = Theme.Text, AutoSize = false, BackColor = Theme.Panel, Location = new Point(0, Theme.S(8)), Height = Theme.S(22) };
            var d = new Label { Text = desc, Font = Theme.F(9f), ForeColor = Theme.Dim, AutoSize = false, BackColor = Theme.Panel, Location = new Point(0, Theme.S(31)), Height = Theme.S(22), AutoEllipsis = true };
            Controls.Add(t); if (desc.Length > 0) Controls.Add(d); Controls.Add(right);
            Resize += (s, e) =>
            {
                right.Left = Width - right.Width; right.Top = (Height - right.Height) / 2;
                t.Width = d.Width = Math.Max(10, right.Left - Theme.S(16));
            };
            AccessibleName = title;
        }
    }

    /// <summary>Selector de opciones en forma de pastillas (ej. Apagada · Diaria · Semanal).</summary>
    class Segmented : Smooth
    {
        public string[] Options = new string[0];
        int index;
        int hover = -1;
        public event EventHandler Changed;
        public Segmented() { Height = Theme.S(32); Cursor = Cursors.Hand; TabStop = true; SetStyle(ControlStyles.Selectable, true); AccessibleRole = AccessibleRole.PageTabList; }
        public int Index { get { return index; } set { index = Math.Max(0, Math.Min(Options.Length - 1, value)); Invalidate(); } }
        public void Fit() { using (var g = CreateGraphics()) { float w = 0; foreach (var o in Options) w += g.MeasureString(o, Theme.Semi(9f)).Width + Theme.S(26); Width = (int)w + Theme.S(6); } }
        RectangleF Seg(int i)
        {
            float x = Theme.S(3);
            using (var g = CreateGraphics())
                for (int k = 0; k < Options.Length; k++)
                {
                    float w = g.MeasureString(Options[k], Theme.Semi(9f)).Width + Theme.S(26);
                    if (k == i) return new RectangleF(x, Theme.S(3), w, Height - Theme.S(7));
                    x += w;
                }
            return RectangleF.Empty;
        }
        protected override void OnMouseMove(MouseEventArgs e) { int h = -1; for (int i = 0; i < Options.Length; i++) if (Seg(i).Contains(e.Location)) h = i; if (h != hover) { hover = h; Invalidate(); } base.OnMouseMove(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = -1; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseClick(MouseEventArgs e) { Focus(); for (int i = 0; i < Options.Length; i++) if (Seg(i).Contains(e.Location)) Choose(i); base.OnMouseClick(e); }
        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Left) { Choose(Math.Max(0, index - 1)); e.Handled = true; }
            if (e.KeyCode == Keys.Right) { Choose(Math.Min(Options.Length - 1, index + 1)); e.Handled = true; }
            base.OnKeyDown(e);
        }
        protected override bool IsInputKey(Keys k) { return k == Keys.Left || k == Keys.Right || base.IsInputKey(k); }
        void Choose(int i) { if (i == index) return; index = i; Invalidate(); if (Changed != null) Changed(this, EventArgs.Empty); }
        protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.HQ(g); g.Clear(Parent != null ? Parent.BackColor : Theme.Bg);
            var r = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            using (var p = Theme.Round(r, r.Height / 2f))
            {
                using (var b = new SolidBrush(Theme.Bg)) g.FillPath(b, p);
                using (var pen = new Pen(Focused ? Theme.AccentSoft : Theme.Border)) g.DrawPath(pen, p);
            }
            for (int i = 0; i < Options.Length; i++)
            {
                var s = Seg(i);
                if (i == index || i == hover)
                    using (var p = Theme.Round(s, s.Height / 2f)) using (var b = new SolidBrush(i == index ? Theme.Panel2 : Theme.Alpha(Theme.Panel2, 120))) g.FillPath(b, p);
                using (var b = new SolidBrush(i == index ? Theme.Text : Theme.Dim)) g.DrawString(Options[i], Theme.Semi(9f), b, s, Theme.Center);
            }
        }
    }

    /// <summary>Barra de progreso fina y de un solo color, con avance suavizado.</summary>
    class SlimProgress : Smooth
    {
        public int Max = 100; int value; bool indet; float off;
        readonly Tween shown;
        readonly Timer t = new Timer { Interval = 20 };
        public SlimProgress() { Height = Theme.S(4); shown = new Tween(Invalidate, 0.15f); t.Tick += (s, e) => { off += Theme.S(6); if (off > Width) off = -Width / 3f; Invalidate(); }; }
        public int Value { get { return value; } set { this.value = value; shown.To(Max <= 0 ? 0 : Math.Min(1f, (float)value / Max)); } }
        public bool Indeterminate { get { return indet; } set { indet = value; if (value && Visible) t.Start(); else t.Stop(); Invalidate(); } }
        public void Reset() { value = 0; shown.Jump(0); }
        protected override void OnVisibleChanged(EventArgs e) { base.OnVisibleChanged(e); if (indet && Visible) t.Start(); else t.Stop(); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.HQ(g); g.Clear(Parent != null ? Parent.BackColor : Theme.Bg);
            var r = new RectangleF(0, 0, Width, Height);
            using (var b = new SolidBrush(Theme.Panel2)) g.FillRectangle(b, r);
            RectangleF f = indet ? new RectangleF(off, 0, Width / 3f, Height) : new RectangleF(0, 0, Width * shown.Value, Height);
            using (var b = new SolidBrush(Theme.Accent)) g.FillRectangle(b, f);
        }
        protected override void Dispose(bool disposing) { if (disposing) { t.Dispose(); shown.Dispose(); } base.Dispose(disposing); }
    }

    /// <summary>Menú de la bandeja con el estilo oscuro de Gutiti.</summary>
    class DarkMenuRenderer : ToolStripProfessionalRenderer
    {
        public DarkMenuRenderer() : base(new DarkColors()) { RoundedEdges = false; }
        protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e) { e.TextColor = e.Item.Enabled ? Theme.Text : Theme.Faint; base.OnRenderItemText(e); }
        class DarkColors : ProfessionalColorTable
        {
            public override Color ToolStripDropDownBackground { get { return Theme.Panel; } }
            public override Color MenuBorder { get { return Theme.Border; } }
            public override Color MenuItemBorder { get { return Theme.Panel2; } }
            public override Color MenuItemSelected { get { return Theme.Panel2; } }
            public override Color ImageMarginGradientBegin { get { return Theme.Panel; } }
            public override Color ImageMarginGradientMiddle { get { return Theme.Panel; } }
            public override Color ImageMarginGradientEnd { get { return Theme.Panel; } }
            public override Color SeparatorDark { get { return Theme.Border; } }
            public override Color SeparatorLight { get { return Theme.Panel; } }
        }
    }
}
