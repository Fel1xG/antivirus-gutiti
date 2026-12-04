using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace Gutiti
{
    static class G
    {
        public const string Search = "", Bolt = "", Shield = "", Erase = "", Power = "", Doc = "",
            Close = "", Min = "", Max = "", Restore = "", Check = "", Radar = "", Bug = "",
            Lab = "", Heart = "", Eye = "", Globe = "", Folder = "", Stop = "", Lock = "",
            Repair = "", Info = "", Target = "", Play = "", Refresh = "", Warning = "";
    }

    class Smooth : Control
    {
        public Smooth()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor, true);
        }
    }

    /// <summary>Control pintado que se comporta como botón: Tab lo enfoca, Enter o Espacio lo pulsan, y el lector de pantalla lo anuncia.</summary>
    class Pressable : Smooth
    {
        public Pressable()
        {
            SetStyle(ControlStyles.Selectable, true); TabStop = true;
            AccessibleRole = AccessibleRole.PushButton;
        }
        protected override void OnKeyDown(KeyEventArgs e)
        {
            if ((e.KeyCode == Keys.Enter || e.KeyCode == Keys.Space) && Enabled) { OnClick(EventArgs.Empty); e.Handled = true; }
            base.OnKeyDown(e);
        }
        protected override void OnMouseDown(MouseEventArgs e) { if (CanFocus) Focus(); base.OnMouseDown(e); }
        protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }
        protected override void OnTextChanged(EventArgs e) { AccessibleName = Text; Invalidate(); base.OnTextChanged(e); }
        /// <summary>Anillo de foco (solo visible al navegar con el teclado).</summary>
        protected void FocusRing(Graphics g, float radius)
        {
            if (!Focused || !ShowFocusCues) return;
            var r = new RectangleF(1.5f, 1.5f, Width - 4f, Height - 4f);
            using (var p = Theme.Round(r, radius)) using (var pen = new Pen(Theme.AccentSoft, 1.6f) { DashStyle = DashStyle.Solid }) g.DrawPath(pen, p);
        }
    }

    // ───────────────── Botón de acción grande ─────────────────
    class ActionButton : Pressable
    {
        public string Glyph = G.Search, Title = "", Sub = "";
        public Color A1 = Theme.Purple, A2 = Theme.Cyan;
        public bool Primary;
        float hoverT; bool hover, down;
        readonly Timer anim = new Timer { Interval = 15 };
        readonly Font fTitle = Theme.Semi(11f), fSub = Theme.F(9f), fIcon = Theme.Icon(15f);

        public ActionButton()
        {
            Cursor = Cursors.Hand;
            anim.Tick += (s, e) =>
            {
                float target = hover ? 1f : 0f;
                hoverT += (target - hoverT) * 0.2f;
                if (Math.Abs(target - hoverT) < 0.02f) { hoverT = target; anim.Stop(); }
                Invalidate();
            };
        }
        protected override void OnMouseEnter(EventArgs e) { hover = true; anim.Start(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = false; down = false; anim.Start(); base.OnMouseLeave(e); }
        protected override void OnMouseDown(MouseEventArgs e) { down = true; Invalidate(); base.OnMouseDown(e); }
        protected override void OnMouseUp(MouseEventArgs e) { down = false; Invalidate(); base.OnMouseUp(e); }
        protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.HQ(g);
            g.Clear(Parent != null ? Parent.BackColor : Theme.Bg);
            float inset = down ? 1.5f : 0.5f;
            var r = new RectangleF(inset, inset, Width - 1 - inset * 2, Height - 1 - inset * 2);
            using (var path = Theme.Round(r, Theme.S(12)))
            {
                if (Primary)
                    using (var b = new SolidBrush(Theme.Alpha(Theme.Mix(Theme.Accent, Theme.AccentSoft, hoverT * 0.6f), Enabled ? 255 : 90))) g.FillPath(b, path);
                else
                {
                    using (var b = new SolidBrush(Theme.Mix(Theme.Panel, Theme.Panel2, hoverT))) g.FillPath(b, path);
                    using (var pen = new Pen(Theme.Mix(Theme.Border, Theme.Alpha(A1, 200), hoverT * 0.7f), 1.1f)) g.DrawPath(pen, path);
                }
            }
            int d = Theme.S(40);
            var ic = new RectangleF(Theme.S(14), (Height - d) / 2f, d, d);
            using (var ip = Theme.Round(ic, Theme.S(10)))
            {
                if (Primary) using (var b = new SolidBrush(Color.FromArgb(40, Theme.OnAccent))) g.FillPath(b, ip);
                else using (var b = new SolidBrush(Theme.Alpha(A1, 34))) g.FillPath(b, ip);
            }
            var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
            using (var gb = new SolidBrush(Primary ? Theme.OnAccent : A1)) g.DrawString(Glyph, fIcon, gb, ic, sf);
            float tx = ic.Right + Theme.S(12);
            var tr = new RectangleF(tx, Theme.S(8), Width - tx - Theme.S(8), Height / 2f - Theme.S(6));
            var sr = new RectangleF(tx, Height / 2f, Width - tx - Theme.S(8), Height / 2f - Theme.S(4));
            var left = new StringFormat { LineAlignment = StringAlignment.Far, Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap };
            var top = new StringFormat { LineAlignment = StringAlignment.Near, Trimming = StringTrimming.EllipsisCharacter };
            using (var tb = new SolidBrush(!Enabled ? Theme.Dim : Primary ? Theme.OnAccent : Theme.Text)) g.DrawString(Title, fTitle, tb, tr, left);
            using (var sb = new SolidBrush(Primary ? Color.FromArgb(200, Theme.OnAccent) : Theme.Dim)) g.DrawString(Sub, fSub, sb, sr, top);
            if (!Enabled) using (var b = new SolidBrush(Color.FromArgb(120, Theme.Bg))) g.FillRectangle(b, ClientRectangle);
            FocusRing(g, Theme.S(12));
        }
    }

    // ───────────────── Botón plano pequeño ─────────────────
    class FlatButton : Pressable
    {
        public bool Primary; public Color Accent = Theme.Accent; public string Glyph;
        bool hover;
        readonly Font f = Theme.Semi(9.5f), fi = Theme.Icon(10f);
        public FlatButton() { Cursor = Cursors.Hand; Height = Theme.S(34); }
        protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }
        protected override void OnTextChanged(EventArgs e) { Invalidate(); base.OnTextChanged(e); }
        public void FitWidth()
        {
            using (var g = CreateGraphics()) Width = (int)g.MeasureString(Text, f).Width + Theme.S(Glyph != null ? 52 : 30);
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.HQ(g);
            g.Clear(Parent != null ? Parent.BackColor : Theme.Bg);
            var r = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            using (var p = Theme.Round(r, Theme.S(8)))
            {
                if (Primary) using (var b = new SolidBrush(Theme.Alpha(hover ? Theme.Mix(Accent, Color.White, 0.12f) : Accent, Enabled ? 255 : 80))) g.FillPath(b, p);
                else
                {
                    using (var b = new SolidBrush(hover && Enabled ? Theme.Panel2 : Theme.Panel)) g.FillPath(b, p);
                    using (var pen = new Pen(hover && Enabled ? Theme.Mix(Theme.Border, Accent, 0.6f) : Theme.Border)) g.DrawPath(pen, p);
                }
            }
            Color tc = Enabled ? (Primary ? (Accent.GetBrightness() > 0.55f ? Theme.OnAccent : Color.White) : Theme.Text) : Theme.Dim;
            using (var b = new SolidBrush(tc))
            {
                var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
                if (Glyph != null)
                {
                    var gs = g.MeasureString(Text, f);
                    float total = Theme.S(22) + gs.Width;
                    float x = (Width - total) / 2f;
                    g.DrawString(Glyph, fi, b, new RectangleF(x, 0, Theme.S(20), Height), sf);
                    g.DrawString(Text, f, b, new RectangleF(x + Theme.S(22), 0, gs.Width + 4, Height), new StringFormat { LineAlignment = StringAlignment.Center });
                }
                else g.DrawString(Text, f, b, new RectangleF(0, 0, Width, Height), sf);
            }
            FocusRing(g, Theme.S(8));
        }
    }

    // ───────────────── Ítem del menú lateral ─────────────────
    class NavItem : Pressable
    {
        public string Glyph, Title, Tag2; public bool Active; public int Badge;
        bool hover;
        readonly Font f = Theme.Semi(10f), fi = Theme.Icon(13f), fb = Theme.Semi(8f);
        public NavItem() { Cursor = Cursors.Hand; Height = Theme.S(40); }
        protected override void OnClick(EventArgs e) { AccessibleName = Title; base.OnClick(e); }
        protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.HQ(g);
            g.Clear(Parent.BackColor);
            var r = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            if (Active || hover)
                using (var p = Theme.Round(r, Theme.S(8)))
                using (var b = new SolidBrush(Active ? Theme.Panel2 : Theme.Alpha(Theme.Panel2, 150))) g.FillPath(b, p);
            if (Active)
                using (var p = Theme.Round(new RectangleF(0, Theme.S(12), Theme.S(3), Height - Theme.S(24)), Theme.S(1.5f)))
                using (var b = new SolidBrush(Theme.Accent)) g.FillPath(b, p);
            var sf = Theme.Center;
            using (var b = new SolidBrush(Active ? Theme.Accent : Theme.Dim)) g.DrawString(Glyph, fi, b, new RectangleF(Theme.S(10), 0, Theme.S(30), Height), sf);
            using (var b = new SolidBrush(Active ? Theme.Text : Theme.Dim))
                g.DrawString(Title, f, b, new RectangleF(Theme.S(46), 0, Width - Theme.S(80), Height), new StringFormat { LineAlignment = StringAlignment.Center, Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap });
            if (Badge > 0)
            {
                string t = Badge > 99 ? "99+" : Badge.ToString();
                var sz = g.MeasureString(t, fb);
                var br = new RectangleF(Width - sz.Width - Theme.S(22), (Height - Theme.S(20)) / 2f, sz.Width + Theme.S(12), Theme.S(20));
                using (var p = Theme.Round(br, Theme.S(10))) using (var b = new SolidBrush(Theme.Red)) g.FillPath(b, p);
                g.DrawString(t, fb, Brushes.White, br, sf);
            }
            FocusRing(g, Theme.S(8));
        }
    }

    // ───────────────── Tabla oscura ─────────────────
    static class GridFactory
    {
        public static DataGridView Make()
        {
            var grid = new DataGridView();
            typeof(DataGridView).InvokeMember("DoubleBuffered", BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.SetProperty, null, grid, new object[] { true });
            grid.Dock = DockStyle.Fill;
            grid.BackgroundColor = Theme.Panel;
            grid.BorderStyle = BorderStyle.None;
            grid.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
            grid.GridColor = Theme.Border;
            grid.RowHeadersVisible = false;
            grid.AllowUserToAddRows = false; grid.AllowUserToDeleteRows = false; grid.AllowUserToResizeRows = false;
            grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            grid.MultiSelect = true; grid.ReadOnly = true;
            grid.EnableHeadersVisualStyles = false;
            grid.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None;
            grid.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
            grid.ColumnHeadersHeight = Theme.S(36);
            grid.RowTemplate.Height = Theme.S(38);
            var h = grid.ColumnHeadersDefaultCellStyle;
            h.BackColor = Theme.Panel; h.ForeColor = Theme.Dim; h.Font = Theme.Semi(9f); h.SelectionBackColor = Theme.Panel2; h.Padding = new Padding(Theme.S(6), 0, 0, 0);
            var c = grid.DefaultCellStyle;
            c.BackColor = Theme.Panel; c.ForeColor = Theme.Text; c.SelectionBackColor = Theme.Selection; c.SelectionForeColor = Color.White;
            c.Font = Theme.F(9.25f); c.Padding = new Padding(Theme.S(6), 0, Theme.S(6), 0); c.WrapMode = DataGridViewTriState.False;
            grid.AlternatingRowsDefaultCellStyle.BackColor = Theme.Panel;
            grid.ShowCellToolTips = true;
            grid.HandleCreated += (s, e) => Theme.Dark(grid);
            // Barras de desplazamiento oscuras: se aplica el tema cuando cada barra aparece.
            foreach (Control sb in grid.Controls)
                if (sb is ScrollBar) { var bar = sb; bar.VisibleChanged += (s, e) => { if (bar.Visible) Theme.Dark(bar); }; }
            return grid;
        }

        public static DataGridViewTextBoxColumn Col(string header, int width, bool fill)
        {
            var col = new DataGridViewTextBoxColumn { HeaderText = header, SortMode = DataGridViewColumnSortMode.NotSortable };
            if (fill) col.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill; else col.Width = Theme.S(width);
            return col;
        }

        public static void PaintPill(DataGridViewCellPaintingEventArgs e, string text, Color color)
        {
            bool sel = (e.State & DataGridViewElementStates.Selected) != 0;
            e.PaintBackground(e.CellBounds, sel);
            var g = e.Graphics; Theme.HQ(g);
            var f = Theme.Semi(8f);
            {
                var sz = g.MeasureString(text, f);
                var r = new RectangleF(e.CellBounds.X + Theme.S(8), e.CellBounds.Y + (e.CellBounds.Height - Theme.S(20)) / 2f, sz.Width + Theme.S(12), Theme.S(20));
                using (var p = Theme.Round(r, Theme.S(10)))
                {
                    using (var b = new SolidBrush(Theme.Alpha(color, 40))) g.FillPath(b, p);
                    using (var pen = new Pen(Theme.Alpha(color, 170))) g.DrawPath(pen, p);
                }
                using (var b = new SolidBrush(color)) g.DrawString(text, f, b, r, new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center });
            }
            e.Handled = true;
        }
    }

    // ───────────────── Tabla de hallazgos ─────────────────
    class FindingsGrid : Panel
    {
        public readonly DataGridView Grid;
        public Func<Finding, bool> Filter = f => true;
        public bool ShowInfo;
        /// <summary>Riesgo mínimo que se muestra (por defecto todo lo que no es informativo).</summary>
        public Sev MinSev = Sev.Bajo;
        public string EmptyText;
        public event Action SelectionChangedByUser;
        List<Finding> source = new List<Finding>();
        bool userPicked;
        /// <summary>Bloquea marcar/desmarcar mientras otra operación modifica los hallazgos.</summary>
        public bool Locked;

        public FindingsGrid()
        {
            Padding = new Padding(1); BackColor = Theme.Border;
            Grid = GridFactory.Make();
            Grid.Columns.Add(GridFactory.Col("", 40, false));
            Grid.Columns.Add(GridFactory.Col("Riesgo", 112, false));
            Grid.Columns.Add(GridFactory.Col("Tipo", 150, false));
            var colItem = GridFactory.Col("Elemento", 0, true); colItem.FillWeight = 42; colItem.MinimumWidth = Theme.S(160);
            var colWhy = GridFactory.Col("Por qué lo marcamos", 0, true); colWhy.FillWeight = 58; colWhy.MinimumWidth = Theme.S(180);
            Grid.Columns.Add(colItem);
            Grid.Columns.Add(colWhy);
            Grid.Columns.Add(GridFactory.Col("Estado", 120, false));
            Grid.Paint += (s, e) =>
            {
                if (Grid.Rows.Count > 0 || EmptyText == null) return;
                var r = new Rectangle(0, Grid.ColumnHeadersHeight, Grid.Width, Grid.Height - Grid.ColumnHeadersHeight);
                using (var b = new SolidBrush(Theme.Dim)) e.Graphics.DrawString(EmptyText, Theme.F(10f), b, r, Theme.Center);
            };
            Controls.Add(Grid);
            Grid.CellPainting += OnCellPainting;
            // Solo hay "seleccionado" si la persona eligió una fila (DataGridView marca la primera sola).
            Grid.CellMouseDown += (s, e) => { if (e.RowIndex >= 0) userPicked = true; };
            Grid.KeyDown += (s, e) => { if (e.KeyCode == Keys.Up || e.KeyCode == Keys.Down || e.KeyCode == Keys.PageUp || e.KeyCode == Keys.PageDown || e.KeyCode == Keys.Home || e.KeyCode == Keys.End) userPicked = true; };
            Grid.CellMouseClick += (s, e) =>
            {
                if (e.RowIndex < 0 || e.ColumnIndex != 0 || Locked) return;
                var f = Grid.Rows[e.RowIndex].Tag as Finding;
                if (f == null || !f.Fixable) return;
                f.Selected = !f.Selected;
                Grid.InvalidateRow(e.RowIndex);
                if (SelectionChangedByUser != null) SelectionChangedByUser();
            };
            Grid.KeyDown += (s, e) =>
            {
                if (e.KeyCode != Keys.Space || Locked) return;
                foreach (DataGridViewRow r in Grid.SelectedRows) { var f = r.Tag as Finding; if (f != null && f.Fixable) f.Selected = !f.Selected; }
                Grid.Invalidate(); e.Handled = true;
                if (SelectionChangedByUser != null) SelectionChangedByUser();
            };
        }

        public void Bind(List<Finding> list) { source = list; Refill(); }

        public void Refill()
        {
            int first = Grid.FirstDisplayedScrollingRowIndex;
            Grid.SuspendLayout();
            Grid.Rows.Clear();
            foreach (var f in source.Where(x => Filter(x) && (ShowInfo ? true : x.Severity >= MinSev && x.Severity > Sev.Info)).OrderByDescending(x => x.Severity).ThenBy(x => x.Category))
            {
                string one = f.Detail.Replace("\r", "").Split('\n')[0];
                int i = Grid.Rows.Add("", Theme.SevName(f.Severity), Theme.CatName(f.Category), f.Title, one, Theme.StatusName(f.Status));
                Grid.Rows[i].Tag = f;
                Grid.Rows[i].Cells[4].ToolTipText = f.Detail.Length > 1500 ? f.Detail.Substring(0, 1500) + "…" : f.Detail;
                Grid.Rows[i].Cells[3].ToolTipText = f.Path;
            }
            Grid.ResumeLayout();
            userPicked = false;
            if (first >= 0 && first < Grid.Rows.Count) try { Grid.FirstDisplayedScrollingRowIndex = first; } catch { }
        }

        public Finding Current
        {
            get { return !userPicked || Grid.CurrentRow == null ? null : Grid.CurrentRow.Tag as Finding; }
        }

        public List<Finding> SelectedRowsFindings()
        {
            return Grid.SelectedRows.Cast<DataGridViewRow>().Select(r => r.Tag as Finding).Where(f => f != null).ToList();
        }

        void OnCellPainting(object s, DataGridViewCellPaintingEventArgs e)
        {
            if (e.RowIndex < 0) return;
            var f = Grid.Rows[e.RowIndex].Tag as Finding;
            if (f == null) return;
            if (e.ColumnIndex == 1) { GridFactory.PaintPill(e, Theme.SevName(f.Severity), Theme.SevColor(f.Severity)); return; }
            if (e.ColumnIndex == 5 && f.Status.Length > 0)
            {
                Color c = f.Status == "Neutralizado" || f.Status == "Verificado" ? Theme.Green : f.Status == "Error" || f.Status == "Persiste" ? Theme.Red : Theme.Amber;
                GridFactory.PaintPill(e, Theme.StatusName(f.Status), c);
                return;
            }
            if (e.ColumnIndex != 0) return;
            bool sel = (e.State & DataGridViewElementStates.Selected) != 0;
            e.PaintBackground(e.CellBounds, sel);
            var g = e.Graphics; Theme.HQ(g);
            int sz = Theme.S(18);
            var r = new RectangleF(e.CellBounds.X + (e.CellBounds.Width - sz) / 2f, e.CellBounds.Y + (e.CellBounds.Height - sz) / 2f, sz, sz);
            if (!f.Fixable)
            {
                using (var b = new SolidBrush(Theme.Border)) g.FillEllipse(b, r.X + sz / 2f - 2, r.Y + sz / 2f - 2, 4, 4);
            }
            else
            {
                using (var p = Theme.Round(r, Theme.S(5)))
                {
                    if (f.Selected)
                    {
                        using (var b = new SolidBrush(Theme.Accent)) g.FillPath(b, p);
                        var fi = Theme.Icon(8.5f); using (var ck = new SolidBrush(Theme.OnAccent)) g.DrawString(G.Check, fi, ck, r, new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center });
                    }
                    else using (var pen = new Pen(Theme.Dim, 1.3f)) g.DrawPath(pen, p);
                }
            }
            e.Handled = true;
        }
    }

    // ───────────────── Diálogo oscuro ─────────────────
    class GDialog : Form
    {
        bool result;
        GDialog(string title, string msg, string ok, string cancel, Color accent)
        {
            FormBorderStyle = FormBorderStyle.None; StartPosition = FormStartPosition.CenterParent;
            BackColor = Theme.Panel; ShowInTaskbar = false; KeyPreview = true;
            Width = Theme.S(640);
            Padding = new Padding(Theme.S(22), Theme.S(18), Theme.S(22), Theme.S(18));
            var lt = new Label { Text = title, Font = Theme.Semi(13f), ForeColor = Theme.Text, Dock = DockStyle.Top, Height = Theme.S(36), BackColor = Theme.Panel };
            int lines = msg.Split('\n').Length + msg.Length / 80;
            var tb = new TextBox
            {
                Multiline = true, ReadOnly = true, BorderStyle = BorderStyle.None, BackColor = Theme.Panel, ForeColor = Theme.Text,
                Font = Theme.F(9.75f), Text = msg.Replace("\r\n", "\n").Replace("\n", "\r\n"), Dock = DockStyle.Fill, TabStop = false,
                ScrollBars = lines > 18 ? ScrollBars.Vertical : ScrollBars.None
            };
            var bar = new Panel { Dock = DockStyle.Bottom, Height = Theme.S(46), BackColor = Theme.Panel };
            var bOk = new FlatButton { Text = ok, Primary = true, Accent = accent, Top = Theme.S(10) };
            bOk.FitWidth(); bOk.Width = Math.Max(bOk.Width, Theme.S(120));
            bOk.Click += (s, e) => { result = true; Close(); };
            bar.Controls.Add(bOk);
            FlatButton bNo = null;
            if (cancel != null)
            {
                bNo = new FlatButton { Text = cancel, Accent = Theme.Dim, Top = Theme.S(10) };
                bNo.FitWidth(); bNo.Width = Math.Max(bNo.Width, Theme.S(110));
                bNo.Click += (s, e) => { result = false; Close(); };
                bar.Controls.Add(bNo);
            }
            bar.Resize += (s, e) =>
            {
                bOk.Left = bar.Width - bOk.Width;
                if (bNo != null) bNo.Left = bOk.Left - bNo.Width - Theme.S(10);
            };
            Controls.Add(tb); Controls.Add(bar); Controls.Add(lt);
            Height = Math.Min(Theme.S(620), Theme.S(150) + Math.Min(lines, 22) * Theme.S(19));
            KeyDown += (s, e) =>
            {
                if (e.KeyCode == Keys.Escape) { result = false; Close(); }
                else if (e.KeyCode == Keys.Enter && !tb.Focused) { result = true; Close(); }
            };
            Paint += (s, e) =>
            {
                using (var b = new SolidBrush(accent)) e.Graphics.FillRectangle(b, 0, 0, Width, Theme.S(2));
                using (var p = new Pen(Theme.Border)) e.Graphics.DrawRectangle(p, 0, 0, Width - 1, Height - 1);
            };
            Shown += (s, e) => { tb.SelectionLength = 0; bOk.Focus(); };
        }

        protected override CreateParams CreateParams { get { var cp = base.CreateParams; cp.ClassStyle |= 0x20000; return cp; } }

        public static bool Ask(IWin32Window owner, string title, string msg, string ok, string cancel)
        {
            using (var d = new GDialog(title, msg, ok, cancel, Theme.Accent)) { d.ShowDialog(owner); return d.result; }
        }
        public static bool Danger(IWin32Window owner, string title, string msg, string ok, string cancel)
        {
            using (var d = new GDialog(title, msg, ok, cancel, Theme.Red)) { d.ShowDialog(owner); return d.result; }
        }
        public static void Info(IWin32Window owner, string title, string msg)
        {
            using (var d = new GDialog(title, msg, "Entendido", null, Theme.Accent)) d.ShowDialog(owner);
        }
    }

    // ───────────────── Etiqueta enlace ─────────────────
    class LinkLbl : Label
    {
        public LinkLbl() { ForeColor = Theme.AccentSoft; Cursor = Cursors.Hand; AutoSize = true; Font = Theme.Semi(8.75f); BackColor = Color.Transparent; }
        protected override void OnMouseEnter(EventArgs e) { ForeColor = Color.White; base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { ForeColor = Theme.AccentSoft; base.OnMouseLeave(e); }
    }
}
