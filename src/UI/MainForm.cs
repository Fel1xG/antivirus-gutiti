using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Timer = System.Windows.Forms.Timer;

namespace Gutiti
{
    /// <summary>
    /// Ventana principal de Antivirus Gutiti (diseño de Fel1xG).
    /// Por fuera: cinco pantallas simples (Inicio, Analizar, Protección, Cuarentena, Historial).
    /// Por dentro: el motor completo; las herramientas técnicas aparecen al activar el "Modo avanzado".
    /// </summary>
    public class MainForm : Form
    {
        readonly Settings cfg = Settings.Current;
        readonly bool startHidden;
        bool reallyExit, trayTipShown, hunting;

        Header header;
        Panel side, viewHost, consoleWrap, busyBar, railItems;
        RichTextBox con;
        readonly List<string> logLines = new List<string>();
        readonly List<NavItem> navs = new List<NavItem>();
        readonly Dictionary<string, Panel> views = new Dictionary<string, Panel>();
        string currentView;

        Label busyLbl, busyTime;
        SlimProgress prog;
        FlatButton stopBtn;

        // Inicio
        StatusHero hero; FlatButton heroBtn, heroBtn2; InfoTile tProt, tLast, tQuar;
        Action heroAction;
        // Analizar
        FindingsGrid huntGrid; Label scanSummary; CheckBox showLow;
        // Protección
        ToggleSwitch tgMonitor, tgAutostart; DataGridView integGrid, alertGrid;
        // Cuarentena e historial
        DataGridView qGrid, histGrid;
        // Avanzado
        FindingsGrid intelGrid, neutGrid;
        RichTextBox labOut; string labFile; LabResult labRes;

        List<Finding> findings = new List<Finding>();
        readonly List<Alert> alerts = new List<Alert>();
        readonly LiveMonitor monitor = new LiveMonitor();
        readonly List<Control> lockable = new List<Control>();
        DefenderStatus defStatus;
        NotifyIcon tray; ContextMenuStrip trayMenu; ToolStripMenuItem trayMonitor;
        readonly Dictionary<HeroState, Icon> trayIcons = new Dictionary<HeroState, Icon>();
        EventWaitHandle showEvent, exitEvent;
        bool busy; DateTime started;
        readonly Timer clock = new Timer { Interval = 500 };
        readonly Timer scheduler = new Timer { Interval = 60000 };
        int unseenAlerts;
        string balloonView;

        public MainForm() : this(false) { }

        public MainForm(bool hidden)
        {
            startHidden = hidden;
            Text = AppInfo.Name;
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }
            FormBorderStyle = FormBorderStyle.None;
            BackColor = Theme.Bg; ForeColor = Theme.Text;
            DoubleBuffered = true;
            StartPosition = FormStartPosition.CenterScreen;
            Font = Theme.F(9.5f);
            KeyPreview = true;
            var wa = Screen.PrimaryScreen.WorkingArea;
            Size = new Size(Math.Min(Theme.S(1120), wa.Width - 40), Math.Min(Theme.S(740), wa.Height - 40));
            MinimumSize = new Size(Math.Min(Theme.S(880), wa.Width - 20), Math.Min(Theme.S(580), wa.Height - 20));
            Padding = new Padding(1);
            Build();
            clock.Tick += (s, e) => { if (busy) busyTime.Text = (DateTime.Now - started).ToString(@"hh\:mm\:ss"); };
            scheduler.Tick += (s, e) => CheckSchedule();
            monitor.OnAlert += a => { try { if (!IsDisposed) BeginInvoke(new Action<Alert>(OnAlert), a); } catch { } };
            FormClosing += OnClosingWindow;
            if (startHidden) { ShowInTaskbar = false; CreateHandle(); BeginInvoke(new Action(Startup)); }
            else Shown += (s, e) => Startup();
        }

        // ═════════════════════ Ventana sin bordes ═════════════════════
        bool allowShow; // con --tray la ventana queda oculta hasta que la persona la abre desde la bandeja

        protected override void SetVisibleCore(bool value)
        {
            if (startHidden && !allowShow)
            {
                if (!IsHandleCreated) CreateHandle();
                value = false;
            }
            base.SetVisibleCore(value);
        }

        protected override CreateParams CreateParams
        {
            get { var cp = base.CreateParams; cp.Style |= 0x00020000 | 0x00040000 | 0x00010000; cp.ClassStyle |= 0x00020000; return cp; } // MINIMIZEBOX | THICKFRAME | MAXIMIZEBOX
        }

        [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr h, int attr, ref int val, int size);
        [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr h);

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            try { int round = 2; DwmSetWindowAttribute(Handle, 33, ref round, 4); int dark = 1; DwmSetWindowAttribute(Handle, 20, ref dark, 4); } catch { }
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == 0x83 && m.WParam != IntPtr.Zero) { m.Result = IntPtr.Zero; return; } // WM_NCCALCSIZE: sin marco visible, pero con redimensionado y Aero Snap
            base.WndProc(ref m);
            if (m.Msg == 0x84 && WindowState == FormWindowState.Normal)
            {
                var p = PointToClient(Cursor.Position);
                int g = Theme.S(6);
                bool l = p.X <= g, r = p.X >= Width - g, t = p.Y <= g, b = p.Y >= Height - g;
                if (t && l) m.Result = (IntPtr)13; else if (t && r) m.Result = (IntPtr)14; else if (b && l) m.Result = (IntPtr)16; else if (b && r) m.Result = (IntPtr)17;
                else if (l) m.Result = (IntPtr)10; else if (r) m.Result = (IntPtr)11; else if (t) m.Result = (IntPtr)12; else if (b) m.Result = (IntPtr)15;
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            using (var p = new Pen(Theme.Border)) e.Graphics.DrawRectangle(p, 0, 0, Width - 1, Height - 1);
        }

        public void ToggleMax()
        {
            if (WindowState == FormWindowState.Maximized) WindowState = FormWindowState.Normal;
            else
            {
                var scr = Screen.FromHandle(Handle);
                MaximizedBounds = new Rectangle(scr.WorkingArea.X - scr.Bounds.X, scr.WorkingArea.Y - scr.Bounds.Y, scr.WorkingArea.Width, scr.WorkingArea.Height);
                WindowState = FormWindowState.Maximized;
            }
        }

        // ═════════════════════ Construcción ═════════════════════
        void Build()
        {
            var body = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg, Padding = new Padding(Theme.S(28), Theme.S(8), Theme.S(28), Theme.S(20)) };
            side = new Panel { Dock = DockStyle.Left, Width = Theme.S(216), BackColor = Theme.Bg, Padding = new Padding(Theme.S(12), Theme.S(8), Theme.S(8), Theme.S(14)) };
            var sideLine = new Panel { Dock = DockStyle.Left, Width = 1, BackColor = Theme.Border };
            header = new Header(this) { Dock = DockStyle.Top, Height = Theme.S(52) };
            Controls.Add(body); Controls.Add(sideLine); Controls.Add(side); Controls.Add(header);

            // Registro técnico (oculto salvo que se pida)
            consoleWrap = new Panel { Dock = DockStyle.Bottom, Height = Theme.S(170), BackColor = Theme.Bg, Padding = new Padding(0, Theme.S(12), 0, 0), Visible = cfg.ShowDetails };
            var conTitle = new Label { Dock = DockStyle.Top, Height = Theme.S(22), Text = "Registro técnico", ForeColor = Theme.Dim, Font = Theme.Semi(9f) };
            var conBorder = new Panel { Dock = DockStyle.Fill, Padding = new Padding(1), BackColor = Theme.Border };
            con = new RichTextBox { Dock = DockStyle.Fill, BackColor = Theme.ConsoleBg, ForeColor = Theme.Dim, BorderStyle = BorderStyle.None, ReadOnly = true, Font = Theme.Mono(9f), WordWrap = false, DetectUrls = false };
            con.HandleCreated += (s, e) => Theme.Dark(con);
            conBorder.Controls.Add(con);
            consoleWrap.Controls.Add(conBorder); consoleWrap.Controls.Add(conTitle);

            BuildBusyBar();
            viewHost = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg };
            body.Controls.Add(viewHost); body.Controls.Add(consoleWrap); body.Controls.Add(busyBar);

            views["home"] = BuildHome();
            views["scan"] = BuildScan();
            views["protect"] = BuildProtect();
            views["quarantine"] = BuildQuarantine();
            views["history"] = BuildHistory();
            views["settings"] = BuildSettings();
            views["about"] = BuildAbout();
            views["intel"] = BuildIntel();
            views["lab"] = BuildLab();
            views["actions"] = BuildActions();
            foreach (var v in views.Values) { v.Dock = DockStyle.Fill; v.Visible = false; viewHost.Controls.Add(v); }
            BuildSide();
            ShowView("home");
        }

        void BuildBusyBar()
        {
            busyBar = new Panel { Dock = DockStyle.Top, Height = Theme.S(52), BackColor = Theme.Bg, Visible = false, Padding = new Padding(0, 0, 0, Theme.S(10)) };
            var card = new Card { Dock = DockStyle.Fill, Padding = new Padding(Theme.S(14), Theme.S(5), Theme.S(6), Theme.S(5)) };
            busyLbl = new Label { Dock = DockStyle.Fill, Text = "", ForeColor = Theme.Text, Font = Theme.F(9.5f), BackColor = Theme.Panel, TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = true };
            busyTime = new Label { Dock = DockStyle.Right, Width = Theme.S(76), ForeColor = Theme.Dim, Font = Theme.Mono(9f), BackColor = Theme.Panel, TextAlign = ContentAlignment.MiddleRight };
            stopBtn = new FlatButton { Text = "Detener", Glyph = G.Stop, Dock = DockStyle.Right };
            stopBtn.FitWidth();
            stopBtn.Click += (s, e) => { Log("Deteniendo operación…", LogKind.Warn); Shell.CancelRequested = true; Shell.KillCurrent(); Task.Run(() => Defender.Cancel()); };
            prog = new SlimProgress { Dock = DockStyle.Bottom };
            var spacer = new Panel { Dock = DockStyle.Right, Width = Theme.S(10), BackColor = Theme.Panel };
            card.Controls.Add(busyLbl); card.Controls.Add(busyTime); card.Controls.Add(spacer); card.Controls.Add(stopBtn);
            busyBar.Controls.Add(card); busyBar.Controls.Add(prog);
        }

        void BuildSide()
        {
            railItems = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg };
            var bottom = new Panel { Dock = DockStyle.Bottom, Height = Theme.S(92), BackColor = Theme.Bg };
            side.Controls.Add(railItems); side.Controls.Add(bottom);
            AddNav(bottom, "settings", G.Repair, "Configuración", 0);
            AddNav(bottom, "about", G.Info, "Acerca de", Theme.S(44));
            RebuildRail();
        }

        void RebuildRail()
        {
            foreach (var n in navs.Where(n => n.Parent == railItems).ToList()) navs.Remove(n);
            foreach (Control c in railItems.Controls.Cast<Control>().ToList()) { railItems.Controls.Remove(c); c.Dispose(); }
            int y = Theme.S(4);
            var main = new[] { new[] { "home", G.Shield, "Inicio" }, new[] { "scan", G.Search, "Analizar" }, new[] { "protect", G.Eye, "Protección" },
                               new[] { "quarantine", G.Lock, "Cuarentena" }, new[] { "history", G.Doc, "Historial" } };
            foreach (var d in main) { AddNav(railItems, d[0], d[1], d[2], y); y += Theme.S(44); }
            if (cfg.Advanced)
            {
                y += Theme.S(14);
                var lbl = new Label { Text = "AVANZADO", ForeColor = Theme.Faint, Font = Theme.Semi(8f), AutoSize = true, Location = new Point(Theme.S(14), y) };
                railItems.Controls.Add(lbl);
                y += Theme.S(24);
                foreach (var d in new[] { new[] { "intel", G.Bug, "Amenazas de Defender" }, new[] { "lab", G.Lab, "Laboratorio" }, new[] { "actions", G.Erase, "Acciones realizadas" } })
                { AddNav(railItems, d[0], d[1], d[2], y); y += Theme.S(44); }
            }
            UpdateBadges();
            if (currentView != null) ShowView(navs.Any(n => n.Tag2 == currentView) ? currentView : "home");
        }

        void AddNav(Panel host, string key, string glyph, string title, int y)
        {
            var n = new NavItem { Glyph = glyph, Title = title, Tag2 = key, AccessibleName = title };
            n.SetBounds(0, y, Math.Max(host.Width, side.Width - side.Padding.Horizontal), Theme.S(40));
            n.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top;
            n.Click += (s, e) => ShowView(key);
            host.Controls.Add(n); navs.Add(n);
        }

        void ShowView(string key)
        {
            if (!views.ContainsKey(key)) key = "home";
            currentView = key;
            viewHost.SuspendLayout();
            foreach (var kv in views) kv.Value.Visible = kv.Key == key;
            viewHost.ResumeLayout();
            foreach (var n in navs) { n.Active = n.Tag2 == key; n.Invalidate(); }
            if (key == "home") UpdateHome();
            if (key == "quarantine") RefreshQuarantine();
            if (key == "history") RefreshHistory();
            if (key == "actions") neutGrid.Refill();
            if (key == "protect") { unseenAlerts = 0; UpdateBadges(); if (integGrid.Rows.Count == 0) RefreshIntegrity(); }
        }

        // ───── Utilidades de vistas ─────
        Panel Page(string title, string desc, out Panel content)
        {
            var v = new Panel { BackColor = Theme.Bg };
            content = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg };
            var top = new Panel { Dock = DockStyle.Top, Height = Theme.S(desc.Length > 0 ? 84 : 56), BackColor = Theme.Bg };
            var t = new Label { Text = title, Font = Theme.Semi(18f), ForeColor = Theme.Text, AutoSize = true, Location = new Point(0, Theme.S(8)) };
            var d = new Label { Text = desc, Font = Theme.F(10f), ForeColor = Theme.Dim, AutoSize = false, AutoEllipsis = true, Location = new Point(Theme.S(1), Theme.S(48)), Height = Theme.S(24) };
            top.Controls.Add(t); if (desc.Length > 0) top.Controls.Add(d);
            top.Resize += (s, e) => d.Width = Math.Max(10, top.Width - Theme.S(4));
            v.Controls.Add(content); v.Controls.Add(top);
            return v;
        }

        FlowLayoutPanel Row(int height)
        {
            return new FlowLayoutPanel { Dock = DockStyle.Top, Height = Theme.S(height), BackColor = Theme.Bg, WrapContents = false, AutoScroll = false, Padding = new Padding(0), Margin = new Padding(0) };
        }

        ActionButton Big(string glyph, string title, string sub, Action click, bool primary)
        {
            var b = new ActionButton { Glyph = glyph, Title = title, Sub = sub, Primary = primary, A1 = Theme.Accent, A2 = Theme.AccentSoft, Size = new Size(Theme.S(286), Theme.S(74)), Margin = new Padding(0, 0, Theme.S(12), Theme.S(12)), AccessibleName = title + ". " + sub };
            b.Click += (s, e) => { if (b.Enabled && !busy) click(); };
            lockable.Add(b);
            return b;
        }

        FlatButton Small(string glyph, string text, Action click, bool primary)
        {
            var b = new FlatButton { Glyph = glyph, Text = text, Primary = primary, Margin = new Padding(0, 0, Theme.S(8), 0) };
            b.FitWidth();
            b.Click += (s, e) => { if (b.Enabled && !busy) click(); };
            lockable.Add(b);
            return b;
        }

        Panel Spacer(int h) { return new Panel { Dock = DockStyle.Top, Height = Theme.S(h), BackColor = Theme.Bg }; }

        Label Section(string text)
        {
            return new Label { Text = text, Dock = DockStyle.Top, Height = Theme.S(34), Font = Theme.Semi(11f), ForeColor = Theme.Text, TextAlign = ContentAlignment.BottomLeft, Padding = new Padding(0, 0, 0, Theme.S(6)) };
        }

        static Panel Bordered(Control inner)
        {
            var b = new Panel { Padding = new Padding(1), BackColor = Theme.Border };
            inner.Dock = DockStyle.Fill; b.Controls.Add(inner);
            return b;
        }

        static void EmptyMessage(DataGridView grid, string text)
        {
            grid.Paint += (s, e) =>
            {
                if (grid.Rows.Count > 0) return;
                var r = new Rectangle(0, grid.ColumnHeadersHeight, grid.Width, grid.Height - grid.ColumnHeadersHeight);
                using (var b = new SolidBrush(Theme.Dim)) e.Graphics.DrawString(text, Theme.F(10f), b, r, Theme.Center);
            };
        }

        // ═════════════════════ 1. INICIO ═════════════════════
        Panel BuildHome()
        {
            var v = new Panel { BackColor = Theme.Bg, Padding = new Padding(0, Theme.S(18), 0, 0) };
            hero = new StatusHero { Dock = DockStyle.Top, Height = Theme.S(190) };
            hero.Set(HeroState.Unknown, "Comprobando tu PC…", "Leyendo el estado de Microsoft Defender y de la última revisión.");

            var actions = Row(56);
            heroBtn = new FlatButton { Text = "Revisar mi PC", Primary = true, Margin = new Padding(0, 0, Theme.S(10), 0) };
            heroBtn.Click += (s, e) => { if (!busy && heroAction != null) heroAction(); };
            heroBtn2 = new FlatButton { Text = "Revisión completa", Margin = new Padding(0) };
            heroBtn2.Click += (s, e) => { if (!busy) Scan(2); };
            SizeHeroButton(heroBtn); SizeHeroButton(heroBtn2);
            lockable.Add(heroBtn); lockable.Add(heroBtn2);
            actions.Controls.Add(heroBtn); actions.Controls.Add(heroBtn2);
            actions.Resize += (s, e) => actions.Padding = new Padding(hero.ContentLeft, 0, 0, 0);
            heroAction = () => Hunt(false);

            var tiles = new TableLayoutPanel { Dock = DockStyle.Top, Height = Theme.S(100), ColumnCount = 3, RowCount = 1, BackColor = Theme.Bg, Padding = new Padding(0), Margin = new Padding(0) };
            for (int i = 0; i < 3; i++) tiles.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33.33f));
            tProt = new InfoTile { Dock = DockStyle.Fill, Glyph = G.Shield, Caption = "Protección en tiempo real", Value = "…", Margin = new Padding(0, 0, Theme.S(8), 0), Cursor = Cursors.Hand };
            tLast = new InfoTile { Dock = DockStyle.Fill, Glyph = G.Search, Caption = "Última revisión", Value = "…", Margin = new Padding(Theme.S(4), 0, Theme.S(4), 0), Cursor = Cursors.Hand };
            tQuar = new InfoTile { Dock = DockStyle.Fill, Glyph = G.Lock, Caption = "Archivos aislados", Value = "…", Margin = new Padding(Theme.S(8), 0, 0, 0), Cursor = Cursors.Hand };
            tProt.Click += (s, e) => ShowView("protect"); tLast.Click += (s, e) => ShowView("history"); tQuar.Click += (s, e) => ShowView("quarantine");
            tiles.Controls.Add(tProt, 0, 0); tiles.Controls.Add(tLast, 1, 0); tiles.Controls.Add(tQuar, 2, 0);

            var foot = new Label { Dock = DockStyle.Bottom, Height = Theme.S(40), ForeColor = Theme.Faint, Font = Theme.F(8.75f), TextAlign = ContentAlignment.BottomLeft,
                Text = "Gutiti trabaja junto a Microsoft Defender: Defender bloquea archivos peligrosos al abrirlos, y Gutiti caza lo que se esconde, te lo explica y vigila que no vuelva." };
            v.Controls.Add(foot); v.Controls.Add(tiles); v.Controls.Add(Spacer(28)); v.Controls.Add(actions); v.Controls.Add(hero);
            return v;
        }

        static void SizeHeroButton(FlatButton b)
        {
            b.FitWidth();
            b.Width = Math.Max(b.Width + Theme.S(28), Theme.S(b.Primary ? 180 : 150));
            b.Height = Theme.S(42);
        }

        static bool Unresolved(Finding f) { return f.Status.Length == 0 || f.Status == "Persiste" || f.Status == "Error"; }

        void UpdateHome()
        {
            if (hero == null) return;
            int danger = findings.Count(f => f.Severity >= Sev.Alto && Unresolved(f));
            int sus = findings.Count(f => f.Severity == Sev.Medio && Unresolved(f));
            bool defKnown = defStatus != null;
            bool defOk = defKnown && defStatus.Available && defStatus.RealTime;
            var last = History.LastScan;
            double days = last == null ? 999 : (DateTime.Now - last.Time).TotalDays;
            HeroState st; string title, sub, btn; Action act = () => Hunt(false);

            if (hunting) { st = HeroState.Busy; title = "Revisando tu PC…"; sub = busyLbl.Text; btn = "Revisando…"; }
            else if (defKnown && !defOk)
            {
                st = HeroState.Bad; title = "Tu PC no está protegido";
                sub = defStatus.Available ? "La protección en tiempo real de Microsoft Defender está apagada." : "Microsoft Defender no responde. Puede que otro antivirus lo haya reemplazado o que esté desactivado.";
                btn = "Activar protección"; act = Harden;
            }
            else if (danger > 0) { st = HeroState.Bad; title = "Acción necesaria"; sub = danger + (danger == 1 ? " problema importante encontrado." : " problemas importantes encontrados.") + " Revisa los resultados y decide qué solucionar."; btn = "Ver resultados"; act = () => ShowView("scan"); }
            else if (sus > 0) { st = HeroState.Warn; title = "Revisa esto"; sub = sus + (sus == 1 ? " elemento sospechoso" : " elementos sospechosos") + ". Probablemente nada grave, pero vale la pena mirarlo."; btn = "Ver resultados"; act = () => ShowView("scan"); }
            else if (days > 7) { st = HeroState.Warn; title = "Te recomendamos una revisión"; sub = last == null ? "Aún no has revisado este PC con Gutiti. Toma alrededor de un minuto." : "Tu última revisión fue " + Ago(last.Time) + "."; btn = "Revisar mi PC"; }
            else if (!defKnown) { st = HeroState.Unknown; title = "Comprobando tu PC…"; sub = "Leyendo el estado de Microsoft Defender."; btn = "Revisar mi PC"; }
            else { st = HeroState.Good; title = "Estás protegido"; sub = "Sin amenazas activas  ·  Defender encendido  ·  Vigilancia " + (monitor.Running ? "activada" : "apagada"); btn = "Revisar mi PC"; }

            hero.Set(st, title, sub);
            heroAction = act;
            if (heroBtn.Text != btn) { heroBtn.Text = btn; SizeHeroButton(heroBtn); }
            if (!hunting) SetTrayState(st);

            tProt.Value = !defKnown ? "Comprobando…" : defOk ? "Activada" : "Apagada";
            tProt.Tone = !defKnown ? Theme.Slate : defOk ? Theme.Green : Theme.Red;
            tProt.Note = !defKnown ? "" : (defStatus.Available ? "Defender · firmas de hace " + defStatus.SignatureAge + " día(s)" : "Defender no disponible") + " · Vigilancia " + (monitor.Running ? "activa" : "apagada");
            tLast.Value = last == null ? "Nunca" : Ago(last.Time);
            tLast.Tone = days <= 7 ? Theme.Green : Theme.Amber;
            tLast.Note = last == null ? "Pulsa “Revisar mi PC”" : last.Result;
            int q = 0; try { q = Quarantine.Entries().Count(e => e.Kind == "ARCHIVO" || e.Kind == "BORRADO-AL-REINICIAR"); } catch { }
            tQuar.Value = q == 0 ? "Ninguno" : q + (q == 1 ? " archivo" : " archivos");
            tQuar.Tone = Theme.Slate;
            tQuar.Note = q == 0 ? "Nada aislado por ahora" : "Se pueden restaurar en Cuarentena";
            tProt.Invalidate(); tLast.Invalidate(); tQuar.Invalidate();
        }

        static string Ago(DateTime t)
        {
            var d = DateTime.Now - t;
            if (d.TotalMinutes < 2) return "hace un momento";
            if (d.TotalMinutes < 60) return "hace " + (int)d.TotalMinutes + " minutos";
            if (d.TotalHours < 24) return "hace " + (int)d.TotalHours + (d.TotalHours < 2 ? " hora" : " horas");
            if (d.TotalDays < 2) return "ayer";
            return "hace " + (int)d.TotalDays + " días";
        }

        // ═════════════════════ 2. ANALIZAR ═════════════════════
        Panel BuildScan()
        {
            Panel c;
            var v = Page("Analizar", "Elige qué revisar. Gutiti nunca borra ni cambia nada sin preguntarte.", out c);
            var options = new FlowLayoutPanel { Dock = DockStyle.Top, Height = Theme.S(86), BackColor = Theme.Bg, WrapContents = true, Padding = new Padding(0), Margin = new Padding(0) };
            options.Controls.Add(Big(G.Radar, "Revisión rápida", "Lo más importante, en alrededor de un minuto", () => Hunt(false), true));
            options.Controls.Add(Big(G.Shield, "Revisión completa", "Todo el disco con Microsoft Defender (puede tardar horas)", () => Scan(2), false));
            options.Controls.Add(Big(G.Folder, "Revisar carpeta o USB", "Elige una carpeta o un pendrive", ScanFolder, false));
            options.Resize += (s, e) =>
            {
                // Las tarjetas ocupan todo el ancho: 3 por fila si caben (mínimo 240 px cada una), si no, menos.
                int gap = Theme.S(12), n = options.Controls.Count;
                int per = Math.Max(1, Math.Min(n, (options.Width + gap) / (Theme.S(240) + gap)));
                int w = (options.Width - (per - 1) * gap) / per - 1;
                for (int i = 0; i < n; i++)
                {
                    var card = options.Controls[i];
                    card.Width = Math.Max(Theme.S(200), w);
                    card.Margin = new Padding(0, 0, (i % per) == per - 1 ? 0 : gap, gap);
                }
                int rows = (int)Math.Ceiling(n / (double)per);
                int h = rows * (Theme.S(74) + gap);
                if (options.Height != h) options.Height = h;
            };
            var boot = new LinkLbl { Text = "Revisión antes de iniciar Windows (para infecciones muy difíciles)…", Dock = DockStyle.Top, Height = Theme.S(26), AutoSize = false };
            boot.Click += (s, e) => { if (!busy) Offline(); };

            var head = new Panel { Dock = DockStyle.Top, Height = Theme.S(46), BackColor = Theme.Bg };
            scanSummary = new Label { Text = "Resultados", Font = Theme.Semi(11.5f), ForeColor = Theme.Text, AutoSize = true, Location = new Point(0, Theme.S(14)) };
            var btns = new FlowLayoutPanel { Dock = DockStyle.Right, Width = Theme.S(400), FlowDirection = FlowDirection.RightToLeft, WrapContents = false, BackColor = Theme.Bg, Padding = new Padding(0, Theme.S(6), 0, 0) };
            var fix = Small(G.Erase, "Solucionar marcados", () => NeutralizeMarked(), true);
            var det = Small(G.Search, "Ver detalles", () => InvestigateCurrent(huntGrid), false);
            btns.Controls.Add(fix); btns.Controls.Add(det);
            head.Controls.Add(scanSummary); head.Controls.Add(btns);

            var filters = new Panel { Dock = DockStyle.Top, Height = Theme.S(30), BackColor = Theme.Bg };
            showLow = new CheckBox { Text = "Mostrar también lo de poco riesgo e informativo", ForeColor = Theme.Dim, AutoSize = true, FlatStyle = FlatStyle.Flat, Location = new Point(0, Theme.S(4)) };
            var hint = new Label { Text = "Marca la casilla de lo que quieras solucionar · doble clic para ver detalles", ForeColor = Theme.Faint, Font = Theme.F(8.75f), AutoSize = true };
            filters.Controls.Add(showLow); filters.Controls.Add(hint);
            filters.Resize += (s, e) => { hint.Left = filters.Width - hint.Width; hint.Top = Theme.S(6); hint.Visible = hint.Left > showLow.Right + Theme.S(20); };

            huntGrid = new FindingsGrid { Dock = DockStyle.Fill, MinSev = Sev.Medio, EmptyText = "Aún no hay resultados. Elige una revisión arriba." };
            showLow.CheckedChanged += (s, e) => { huntGrid.ShowInfo = showLow.Checked; huntGrid.Refill(); };
            huntGrid.Grid.CellDoubleClick += (s, e) => { if (e.RowIndex >= 0) InvestigateCurrent(huntGrid); };
            huntGrid.SelectionChangedByUser += UpdateBadges;

            c.Controls.Add(huntGrid); c.Controls.Add(filters); c.Controls.Add(head); c.Controls.Add(Spacer(6)); c.Controls.Add(boot); c.Controls.Add(options);
            return v;
        }

        // ═════════════════════ 3. PROTECCIÓN ═════════════════════
        Panel BuildProtect()
        {
            Panel c;
            var v = Page("Protección", "Gutiti vigila tu PC en segundo plano y mantiene encendidas las defensas de Windows.", out c);
            var card = new Card { Dock = DockStyle.Top, Padding = new Padding(Theme.S(20), Theme.S(4), Theme.S(20), Theme.S(4)) };
            tgMonitor = new ToggleSwitch();
            tgMonitor.CheckedChanged += (s, e) => { if (tgMonitor.Checked) StartMonitor(); else StopMonitor(); };
            tgAutostart = new ToggleSwitch { Enabled = false };
            tgAutostart.CheckedChanged += (s, e) =>
            {
                bool on = tgAutostart.Checked;
                RunOp(on ? "Activando inicio con Windows" : "Quitando inicio con Windows", 1, () => Installer.SetAutostart(on, Log), null);
            };
            var r2 = new SettingRow("Proteger desde que enciendes el PC", "Gutiti se abre solo en la bandeja al iniciar Windows (disponible al instalarlo).", tgAutostart);
            var r1 = new SettingRow("Vigilancia en tiempo real", "Avisa al instante si algo intenta instalarse, apagar tus defensas o volver después de eliminado.", tgMonitor);
            card.Controls.Add(r2); card.Controls.Add(r1);
            card.Height = r1.Height + r2.Height + Theme.S(8);

            var row = Row(52); row.Padding = new Padding(0, Theme.S(12), 0, 0);
            row.Controls.Add(Small(G.Shield, "Activar todas las protecciones", Harden, true));
            row.Controls.Add(Small(G.Refresh, "Actualizar Microsoft Defender", () => RunOp("Actualizando Microsoft Defender", 1, () => Defender.UpdateSignatures(Log), RefreshDefender), false));
            row.Controls.Add(Small(G.Repair, "Reparar Windows", RepairWindows, false));

            integGrid = GridFactory.Make();
            integGrid.Columns.Add(GridFactory.Col("Estado", 110, false));
            integGrid.Columns.Add(GridFactory.Col("Protección", 330, false));
            integGrid.Columns.Add(GridFactory.Col("Valor actual", 0, true));
            integGrid.CellPainting += (s, e) =>
            {
                if (e.RowIndex < 0 || e.ColumnIndex != 0) return;
                bool ok = integGrid.Rows[e.RowIndex].Tag is bool && (bool)integGrid.Rows[e.RowIndex].Tag;
                GridFactory.PaintPill(e, ok ? "Bien" : "Revisar", ok ? Theme.Green : Theme.Amber);
            };
            EmptyMessage(integGrid, "Leyendo el estado de Windows…");
            var integBox = Bordered(integGrid); integBox.Dock = DockStyle.Top; integBox.Height = Theme.S(200);

            alertGrid = GridFactory.Make();
            alertGrid.Columns.Add(GridFactory.Col("Hora", 90, false));
            alertGrid.Columns.Add(GridFactory.Col("Riesgo", 112, false));
            alertGrid.Columns.Add(GridFactory.Col("Qué pasó", 170, false));
            alertGrid.Columns.Add(GridFactory.Col("Detalle", 0, true));
            EmptyMessage(alertGrid, "Sin alertas. Si algo intenta instalarse o apagar tus defensas, aparecerá aquí.");
            alertGrid.CellPainting += (s, e) =>
            {
                if (e.RowIndex < 0 || e.ColumnIndex != 1) return;
                var a = alertGrid.Rows[e.RowIndex].Tag as Alert;
                if (a != null) GridFactory.PaintPill(e, Theme.SevName(a.Severity), Theme.SevColor(a.Severity));
            };
            alertGrid.CellDoubleClick += (s, e) =>
            {
                if (e.RowIndex < 0) return;
                var a = alertGrid.Rows[e.RowIndex].Tag as Alert;
                if (a != null) GridDetail("Alerta · " + a.Kind, a.Text + (string.IsNullOrEmpty(a.Path) ? "" : "\n\nRuta: " + a.Path), a.Path);
            };
            var alertBox = Bordered(alertGrid); alertBox.Dock = DockStyle.Fill;
            alertBox.MinimumSize = new Size(0, Theme.S(120));

            c.Controls.Add(alertBox); c.Controls.Add(Section("Alertas recientes"));
            c.Controls.Add(integBox); c.Controls.Add(Section("Defensas de Windows")); c.Controls.Add(row); c.Controls.Add(card);
            return v;
        }

        // ═════════════════════ 4. CUARENTENA ═════════════════════
        Panel BuildQuarantine()
        {
            Panel c;
            var v = Page("Cuarentena", "Lo que Gutiti aisló o cambió. Si algo era de confianza, puedes restaurarlo.", out c);
            var row = Row(46);
            row.Controls.Add(Small(G.Refresh, "Restaurar seleccionado", RestoreSelected, false));
            qGrid = GridFactory.Make();
            qGrid.MultiSelect = false;
            qGrid.Columns.Add(GridFactory.Col("Fecha", 150, false));
            qGrid.Columns.Add(GridFactory.Col("Qué es", 200, false));
            qGrid.Columns.Add(GridFactory.Col("Ubicación original", 0, true));
            EmptyMessage(qGrid, "La cuarentena está vacía.");
            var box = Bordered(qGrid); box.Dock = DockStyle.Fill;
            c.Controls.Add(box); c.Controls.Add(row);
            return v;
        }

        static string QKind(string k)
        {
            switch (k)
            {
                case "ARCHIVO": return "Archivo aislado";
                case "BORRADO-AL-REINICIAR": return "Archivo (se quita al reiniciar)";
                case "REGISTRO": return "Copia de registro";
                case "TAREA": return "Tarea programada";
                case "SERVICIO": return "Servicio deshabilitado";
                case "HOSTS": return "Archivo hosts";
                case "ATAJO": return "Acceso directo";
                case "WMI": return "Ejecución oculta (WMI)";
                case "DEFENDER": return "Exclusión de Defender";
                case "RESTAURADO": return "Restaurado";
                default: return k;
            }
        }

        void RefreshQuarantine()
        {
            qGrid.Rows.Clear();
            List<QEntry> list;
            try { list = Quarantine.Entries(); } catch { list = new List<QEntry>(); }
            foreach (var e in list.AsEnumerable().Reverse())
            {
                int i = qGrid.Rows.Add(e.Time, QKind(e.Kind), e.Original);
                qGrid.Rows[i].Tag = e;
                qGrid.Rows[i].Cells[2].ToolTipText = e.Original + (string.IsNullOrEmpty(e.Note) ? "" : "\n" + e.Note);
            }
            qGrid.ClearSelection();
        }

        // ═════════════════════ 5. HISTORIAL ═════════════════════
        Panel BuildHistory()
        {
            Panel c;
            var v = Page("Historial", "Cada revisión, solución y alerta importante, con su resultado.", out c);
            var row = Row(46);
            row.Controls.Add(Small(G.Doc, "Generar informe completo", MakeReport, false));
            histGrid = GridFactory.Make();
            histGrid.Columns.Add(GridFactory.Col("Fecha", 150, false));
            histGrid.Columns.Add(GridFactory.Col("Qué", 200, false));
            histGrid.Columns.Add(GridFactory.Col("Resultado", 0, true));
            EmptyMessage(histGrid, "Aún no hay actividad.");
            var box = Bordered(histGrid); box.Dock = DockStyle.Fill;
            c.Controls.Add(box); c.Controls.Add(row);
            return v;
        }

        void RefreshHistory()
        {
            histGrid.Rows.Clear();
            List<HistoryEntry> items;
            lock (History.Items) items = History.Items.ToList();
            foreach (var h in items.OrderByDescending(x => x.Time))
            {
                int i = histGrid.Rows.Add(h.Time.ToString("dd/MM/yyyy HH:mm"), h.Kind + (h.Scheduled ? " (programada)" : ""), h.Result);
                histGrid.Rows[i].Cells[2].ToolTipText = h.Result;
            }
            histGrid.ClearSelection();
        }

        // ═════════════════════ 6. CONFIGURACIÓN ═════════════════════
        Panel BuildSettings()
        {
            Panel c;
            var v = Page("Configuración", "Ajusta Gutiti a tu manera. Los cambios se guardan al instante.", out c);
            var scroll = new Panel { Dock = DockStyle.Fill, AutoScroll = true, BackColor = Theme.Bg };
            var card = new Card { Dock = DockStyle.Top, Padding = new Padding(Theme.S(20), Theme.S(4), Theme.S(20), Theme.S(4)) };

            var tMon = new ToggleSwitch(); tMon.SetSilently(cfg.MonitorOnStart);
            tMon.CheckedChanged += (s, e) => { cfg.MonitorOnStart = tMon.Checked; Settings.SaveCurrent(); };
            var tTray = new ToggleSwitch(); tTray.SetSilently(cfg.CloseToTray);
            tTray.CheckedChanged += (s, e) => { cfg.CloseToTray = tTray.Checked; Settings.SaveCurrent(); };
            var sched = new Segmented { Options = new[] { "Apagada", "Diaria", "Semanal" } }; sched.Fit(); sched.Index = (int)cfg.Schedule;
            sched.Changed += (s, e) => { cfg.Schedule = (ScanSchedule)sched.Index; Settings.SaveCurrent(); };
            var notif = new Segmented { Options = new[] { "Todas", "Importantes", "Ninguna" } }; notif.Fit(); notif.Index = (int)cfg.Notify;
            notif.Changed += (s, e) => { cfg.Notify = (NotifyLevel)notif.Index; Settings.SaveCurrent(); };
            var tTemp = new ToggleSwitch(); tTemp.SetSilently(cfg.CleanTempOnFix);
            tTemp.CheckedChanged += (s, e) => { cfg.CleanTempOnFix = tTemp.Checked; Settings.SaveCurrent(); };
            var tLog = new ToggleSwitch(); tLog.SetSilently(cfg.ShowDetails);
            tLog.CheckedChanged += (s, e) => { cfg.ShowDetails = tLog.Checked; consoleWrap.Visible = tLog.Checked; if (tLog.Checked) ReplayLog(); Settings.SaveCurrent(); };
            var tAdv = new ToggleSwitch(); tAdv.SetSilently(cfg.Advanced);
            tAdv.CheckedChanged += (s, e) => { cfg.Advanced = tAdv.Checked; Settings.SaveCurrent(); RebuildRail(); };

            var rows = new List<Control> {
                new SettingRow("Vigilancia al abrir Gutiti", "Activa la vigilancia en tiempo real automáticamente.", tMon),
                new SettingRow("Seguir protegiendo al cerrar la ventana", "Gutiti queda en la bandeja (junto al reloj) en vez de cerrarse.", tTray),
                new SettingRow("Revisión programada", "Una revisión rápida automática a las " + cfg.ScheduleHour + ":00, o apenas se pueda si el PC estaba apagado.", sched),
                new SettingRow("Notificaciones", "Qué avisos mostrar junto al reloj de Windows.", notif),
                new SettingRow("Limpiar archivos temporales al solucionar", "Borra temporales con más de 30 minutos y la caché DNS.", tTemp),
                new SettingRow("Mostrar registro técnico", "Muestra todo lo que Gutiti hace, paso a paso.", tLog),
                new SettingRow("Modo avanzado", "Agrega herramientas técnicas: amenazas de Defender, laboratorio de archivos y acciones realizadas.", tAdv) };
            int h = card.Padding.Vertical;
            foreach (var r in rows.AsEnumerable().Reverse()) { card.Controls.Add(r); h += r.Height; }
            card.Height = h;

            var instRow = Row(60); instRow.Padding = new Padding(0, Theme.S(16), 0, 0);
            if (!Installer.IsInstalled)
                instRow.Controls.Add(Small(G.Shield, Installer.ExistsInstalled ? "Actualizar Gutiti instalado con esta versión" : "Instalar Gutiti en este PC", () => OfferInstall(true), true));
            else
                instRow.Controls.Add(Small(G.Erase, "Desinstalar Gutiti…", () => { try { Process.Start(new ProcessStartInfo(Installer.InstalledExe, "--uninstall") { UseShellExecute = false }); } catch (Exception ex) { GDialog.Info(this, "Desinstalar", ex.Message); } }, false));

            scroll.Controls.Add(instRow); scroll.Controls.Add(card);
            c.Controls.Add(scroll);
            return v;
        }

        void ReplayLog()
        {
            con.Clear();
            foreach (var l in logLines.Skip(Math.Max(0, logLines.Count - 400)))
            {
                con.SelectionStart = con.TextLength; con.SelectionColor = Theme.Dim; con.AppendText(l + "\n");
            }
            con.SelectionStart = con.TextLength; con.ScrollToCaret();
        }

        // ═════════════════════ 7. ACERCA DE ═════════════════════
        Label aboutEngine;
        Panel BuildAbout()
        {
            var v = new Panel { BackColor = Theme.Bg, AutoScroll = true };
            var logo = new PictureBox { Size = new Size(Theme.S(88), Theme.S(88)), SizeMode = PictureBoxSizeMode.Zoom, Image = GutitiLogo.Render(Theme.S(88)), Location = new Point(0, Theme.S(24)), BackColor = Theme.Bg };
            var name = new Label { Text = AppInfo.Name, Font = Theme.Semi(22f), ForeColor = Theme.Text, AutoSize = true, Location = new Point(Theme.S(108), Theme.S(30)) };
            var ver = new Label { Text = "Versión " + AppInfo.Version + "   ·   Creado y desarrollado por " + AppInfo.Author, Font = Theme.F(10.5f), ForeColor = Theme.AccentSoft, AutoSize = true, Location = new Point(Theme.S(110), Theme.S(74)) };
            var text = new Label
            {
                Location = new Point(0, Theme.S(140)), AutoSize = false, Size = new Size(Theme.S(760), Theme.S(230)), Font = Theme.F(10.5f), ForeColor = Theme.Text,
                Text = "Gratis para siempre: sin suscripciones, sin versión prémium, sin publicidad y sin funciones bloqueadas.\n" +
                       "Código abierto con licencia MIT: cualquiera puede revisar exactamente qué hace.\n\n" +
                       "Cómo te protege:\n" +
                       "•  Microsoft Defender, el motor que ya trae Windows, bloquea archivos peligrosos al abrirlos. Gutiti lo mantiene encendido y actualizado.\n" +
                       "•  El motor de Gutiti busca lo que se esconde: programas que se inician solos, tareas, servicios, navegadores secuestrados, cambios de red y más.\n" +
                       "•  La vigilancia en tiempo real te avisa si algo intenta instalarse o apagar tus defensas.\n" +
                       "•  Nada se borra sin tu permiso: todo va a una cuarentena desde la que se puede restaurar."
            };
            aboutEngine = new Label { Location = new Point(0, Theme.S(380)), AutoSize = true, Font = Theme.F(9f), ForeColor = Theme.Dim, Text = "Motor de comportamiento: Gutiti Hunter Engine · definiciones " + Defs.Version };
            var links = new FlowLayoutPanel { Location = new Point(0, Theme.S(430)), Size = new Size(Theme.S(700), Theme.S(44)), BackColor = Theme.Bg, WrapContents = false };
            var gh = new FlatButton { Text = "Ver el código en GitHub", Glyph = G.Globe, Margin = new Padding(0, 0, Theme.S(8), 0) }; gh.FitWidth();
            gh.Click += (s, e) => Safety.OpenAsUser(AppInfo.Repo);
            var bug = new FlatButton { Text = "Reportar un problema o idea", Glyph = G.Bug, Margin = new Padding(0, 0, Theme.S(8), 0) }; bug.FitWidth();
            bug.Click += (s, e) => Safety.OpenAsUser(AppInfo.Repo + "/issues");
            links.Controls.Add(gh); links.Controls.Add(bug);
            v.Controls.AddRange(new Control[] { logo, name, ver, text, aboutEngine, links });
            v.Resize += (s, e) => text.Width = Math.Max(Theme.S(300), v.Width - Theme.S(10));
            return v;
        }

        // ═════════════════════ Avanzado: Amenazas de Defender ═════════════════════
        static readonly HashSet<string> IntelCats = new HashSet<string> { "Amenaza", "Defender", "Origen", "Red", "Ransomware", "Acceso remoto", "Programa", "Extensión" };

        Panel BuildIntel()
        {
            Panel c;
            var v = Page("Amenazas de Defender", "Lo que Microsoft Defender detectó, exclusiones que podrían ocultar algo, descargas, red y programas no deseados.", out c);
            var row = Row(46);
            row.Controls.Add(Small(G.Refresh, "Actualizar firmas de Defender", () => RunOp("Actualizando firmas", 1, () => Defender.UpdateSignatures(Log), RefreshDefender), true));
            row.Controls.Add(Small(G.Search, "Ver detalles", () => InvestigateCurrent(intelGrid), false));
            row.Controls.Add(Small(G.Lab, "Analizar en el laboratorio", () => { var f = intelGrid.Current; if (f != null) LabFromFinding(f); else GDialog.Info(this, "Laboratorio", "Selecciona primero un elemento de la lista."); }, false));
            intelGrid = new FindingsGrid { Dock = DockStyle.Fill, ShowInfo = true, Filter = f => IntelCats.Contains(f.Category), EmptyText = "Haz una revisión para ver esta información." };
            intelGrid.Grid.CellDoubleClick += (s, e) => { if (e.RowIndex >= 0) InvestigateCurrent(intelGrid); };
            c.Controls.Add(intelGrid); c.Controls.Add(row);
            return v;
        }

        // ═════════════════════ Avanzado: Laboratorio ═════════════════════
        Panel BuildLab()
        {
            Panel c;
            var v = Page("Laboratorio", "Análisis de un archivo SIN ejecutarlo: huellas, firma, estructura, indicadores y veredicto de Defender.", out c);
            var row = Row(46);
            row.Controls.Add(Small(G.Folder, "Elegir archivo…", PickLabFile, true));
            row.Controls.Add(Small(G.Play, "Abrir en Windows Sandbox", Sandbox, false));
            row.Controls.Add(Small(G.Globe, "Buscar en VirusTotal", VirusTotal, false));
            row.Controls.Add(Small(G.Lock, "Aislar", LabQuarantine, false));
            labOut = new RichTextBox { BackColor = Theme.Panel, ForeColor = Theme.Text, BorderStyle = BorderStyle.None, ReadOnly = true, Font = Theme.Mono(9.25f), WordWrap = true, DetectUrls = false };
            labOut.Text = "\n   Usa 'Elegir archivo…' para seleccionar un archivo sospechoso.\n\n   El laboratorio lee sus bytes sin ejecutarlo y reúne evidencias técnicas.\n   Para observar su comportamiento real usa 'Abrir en Windows Sandbox' (máquina virtual desechable, sin internet).";
            labOut.HandleCreated += (s, e) => Theme.Dark(labOut);
            var box = Bordered(labOut); box.Dock = DockStyle.Fill;
            c.Controls.Add(box); c.Controls.Add(row);
            return v;
        }

        // ═════════════════════ Avanzado: Acciones realizadas ═════════════════════
        Panel BuildActions()
        {
            Panel c;
            var v = Page("Acciones realizadas", "Lo marcado para solucionar y lo que ya se hizo en esta sesión.", out c);
            var row = Row(46);
            row.Controls.Add(Small(G.Erase, "Solucionar marcados", () => NeutralizeMarked(), true));
            neutGrid = new FindingsGrid { Dock = DockStyle.Fill, ShowInfo = true, Filter = f => f.Selected || f.Status.Length > 0, EmptyText = "Nada marcado ni solucionado todavía." };
            neutGrid.SelectionChangedByUser += () => { huntGrid.Grid.Invalidate(); UpdateBadges(); };
            c.Controls.Add(neutGrid); c.Controls.Add(row);
            return v;
        }

        // ═════════════════════ Infraestructura de operaciones ═════════════════════
        public void Log(string text, LogKind k)
        {
            if (IsDisposed) return;
            if (InvokeRequired) { try { BeginInvoke(new Action<string, LogKind>(Log), text, k); } catch { } return; }
            string ts = DateTime.Now.ToString("HH:mm:ss");
            logLines.Add(ts + "  " + text);
            if (logLines.Count > 20000) logLines.RemoveRange(0, 5000);
            if (!consoleWrap.Visible) return; // sin registro visible no se gasta en pintar texto
            if (con.TextLength > 400000) { con.Select(0, 100000); con.SelectedText = ""; }
            con.SelectionStart = con.TextLength; con.SelectionLength = 0;
            con.SelectionColor = Theme.Faint; con.AppendText(ts + "  ");
            con.SelectionColor = Theme.LogColor(k); con.AppendText(text + "\n");
            con.SelectionStart = con.TextLength; con.ScrollToCaret();
        }

        void SetTask(string text, int step, int total)
        {
            if (IsDisposed) return;
            if (InvokeRequired) { try { BeginInvoke(new Action<string, int, int>(SetTask), text, step, total); } catch { } return; }
            busyLbl.Text = text + (total > 0 ? "   ·   paso " + step + " de " + total : "");
            if (total > 0) { prog.Indeterminate = false; prog.Max = total; prog.Value = step; }
            else prog.Indeterminate = true;
            if (hunting)
            {
                hero.ProgressMax = total; hero.Progress = step;
                hero.Set(HeroState.Busy, "Revisando tu PC…", text);
            }
        }

        void SetBusy(bool b, string title, bool ok)
        {
            busy = b;
            foreach (var c in lockable) c.Enabled = !b;
            foreach (var fg in new[] { huntGrid, intelGrid, neutGrid }) if (fg != null) fg.Locked = b;
            tgAutostart.Enabled = !b && Installer.IsInstalled;
            busyBar.Visible = b;
            if (b)
            {
                started = DateTime.Now; clock.Start(); busyTime.Text = "00:00:00";
                busyLbl.Text = title; prog.Reset(); prog.Indeterminate = true;
            }
            else
            {
                clock.Stop(); prog.Indeterminate = false;
                Log(title, ok ? LogKind.Ok : LogKind.Warn);
            }
            if (trayMenu != null) foreach (ToolStripItem i in trayMenu.Items) if (Equals(i.Tag, "scan")) i.Enabled = !b;
        }

        /// <summary>Ejecuta el trabajo en segundo plano y SIEMPRE vuelve al hilo de la interfaz para mostrar resultados.</summary>
        void RunOp(string title, int steps, Action work, Action after)
        {
            if (busy) return;
            Shell.CancelRequested = false;
            SetBusy(true, title, true);
            if (steps > 1) SetTask(title, 0, steps);
            Log("══ " + title.ToUpperInvariant() + " ══", LogKind.Accent);
            Task.Run(work).ContinueWith(t =>
            {
                Action finish = () =>
                {
                    bool ok = !t.IsFaulted && !Shell.CancelRequested;
                    if (t.IsFaulted) Log("Error: " + t.Exception.GetBaseException().Message, LogKind.Bad);
                    var elapsed = DateTime.Now - started;
                    string how = t.IsFaulted ? " con errores" : Shell.CancelRequested ? " detenido" : " terminado";
                    SetBusy(false, title + how + " en " + elapsed.ToString(@"hh\:mm\:ss"), ok);
                    if (after != null) { try { after(); } catch (Exception ex) { Log("Error: " + ex.Message, LogKind.Bad); } }
                    if (t.IsFaulted) GDialog.Info(this, title, "No se pudo completar: " + t.Exception.GetBaseException().Message);
                };
                try { if (!IsDisposed) BeginInvoke(finish); } catch { }
            });
        }

        // ═════════════════════ Arranque, bandeja y cierre ═════════════════════
        void Startup()
        {
            BuildTray();
            ListenForSignals();
            Log(AppInfo.Name + " v" + AppInfo.Version + " · " + Theme.Maker, LogKind.Accent);
            Log(Safety.IsAdmin ? "✔ Permisos de administrador concedidos" : "✖ Sin permisos de administrador: muchas revisiones fallarán. Abre Gutiti como administrador.", Safety.IsAdmin ? LogKind.Ok : LogKind.Bad);
            if (Defs.Loaded) Log("✔ Definiciones del motor cargadas (versión " + Defs.Version + ")", LogKind.Ok);
            else Log("✖ No se encontró definitions\\gutiti-defs.txt junto al programa: la detección por comportamiento queda limitada.", LogKind.Bad);
            if (File.Exists(Lab.YaraExe)) Log("YARA disponible: " + Lab.YaraExe, LogKind.Ok);
            RefreshDefender();
            if (cfg.MonitorOnStart) StartMonitor(); else tgMonitor.SetSilently(false);
            Task.Run(() =>
            {
                bool inst = Installer.IsInstalled, on = inst && Installer.AutostartEnabled;
                try { BeginInvoke(new Action(() => { tgAutostart.SetSilently(on); tgAutostart.Enabled = inst && !busy; tgAutostart.Invalidate(); })); } catch { }
            });
            scheduler.Start();
            UpdateHome();
            if (!startHidden) BeginInvoke(new Action(() => OfferInstall(false)));
        }

        void RefreshDefender()
        {
            Task.Run(() =>
            {
                DefenderStatus st;
                try { st = Defender.Status(); }
                catch (Exception ex) { st = new DefenderStatus { Available = false, Error = ex.Message }; }
                if (IsDisposed) return;
                try
                {
                    BeginInvoke(new Action(() =>
                    {
                        defStatus = st;
                        if (st.Available) Log("Microsoft Defender " + st.EngineVersion + " · firmas " + st.SignatureVersion + " (hace " + st.SignatureAge + " día(s))", LogKind.Normal);
                        else Log("Defender no responde: " + st.Error, LogKind.Bad);
                        aboutEngine.Text = (st.Available ? "Motor de archivos: Microsoft Defender " + st.EngineVersion + " · firmas " + st.SignatureVersion : "Motor de archivos: Microsoft Defender (no disponible)") +
                                           "\nMotor de comportamiento: Gutiti Hunter Engine · definiciones " + Defs.Version;
                        UpdateHome();
                    }));
                }
                catch { }
            });
        }

        void OfferInstall(bool fromSettings)
        {
            if (Installer.IsInstalled || busy) return;
            if (!fromSettings && cfg.InstallPromptDismissed) return;
            bool update = Installer.ExistsInstalled;
            bool yes = GDialog.Ask(this, update ? "Actualizar Gutiti" : "Instalar Gutiti en este PC",
                update ? "Ya tienes Gutiti instalado. ¿Quieres reemplazarlo por esta versión (" + AppInfo.Version + ")?\n\nTu configuración, historial y cuarentena se conservan."
                       : "Para protegerte siempre, Gutiti se instala en Archivos de programa y se abre solo en la bandeja al encender el PC.\n\n•  Es gratis y no instala nada más.\n•  Aparece en Configuración → Aplicaciones para desinstalarlo cuando quieras.\n•  Instalado es más seguro: ningún programa sin permisos puede modificarlo.",
                update ? "Actualizar" : "Instalar", "Ahora no");
            if (!yes) { if (!fromSettings) { cfg.InstallPromptDismissed = true; Settings.SaveCurrent(); } return; }
            RunOp(update ? "Actualizando Gutiti" : "Instalando Gutiti", 1, () => Installer.Install(Log), () =>
            {
                if (!File.Exists(Installer.InstalledExe)) return;
                History.Add(new HistoryEntry { Kind = update ? "Actualización" : "Instalación", Result = "Gutiti " + AppInfo.Version + " en " + Installer.InstallDir });
                try { Process.Start(new ProcessStartInfo(Installer.InstalledExe, "--after-install") { UseShellExecute = false, WorkingDirectory = Installer.InstallDir }); }
                catch (Exception ex) { Log("No se pudo abrir la copia instalada: " + ex.Message, LogKind.Bad); return; }
                reallyExit = true; Close();
            });
        }

        void BuildTray()
        {
            trayMenu = new ContextMenuStrip { Renderer = new DarkMenuRenderer(), ShowImageMargin = false, Font = Theme.F(9.5f) };
            var open = new ToolStripMenuItem("Abrir Gutiti") { Font = Theme.Semi(9.5f) };
            open.Click += (s, e) => ShowFromTray(null);
            var scan = new ToolStripMenuItem("Revisar mi PC") { Tag = "scan" };
            scan.Click += (s, e) => { ShowFromTray("home"); if (!busy) Hunt(false); };
            trayMonitor = new ToolStripMenuItem("Vigilancia en tiempo real");
            trayMonitor.Click += (s, e) => { if (monitor.Running) StopMonitor(); else StartMonitor(); };
            var exit = new ToolStripMenuItem("Salir de Gutiti");
            exit.Click += (s, e) =>
            {
                if (!Visible) ShowFromTray(null);
                if (GDialog.Ask(this, "Salir de Gutiti", "Si sales, la vigilancia en tiempo real de Gutiti se detiene hasta que lo vuelvas a abrir.\nMicrosoft Defender sigue protegiéndote.", "Salir", "Seguir protegido"))
                { reallyExit = true; Close(); }
            };
            trayMenu.Items.AddRange(new ToolStripItem[] { open, scan, new ToolStripSeparator(), trayMonitor, new ToolStripSeparator(), exit });
            trayMenu.Opening += (s, e) => { trayMonitor.Text = monitor.Running ? "Vigilancia: activada (clic para pausar)" : "Vigilancia: apagada (clic para activar)"; };
            tray = new NotifyIcon { Icon = Icon, Text = AppInfo.Name, Visible = true, ContextMenuStrip = trayMenu };
            tray.MouseClick += (s, e) => { if (e.Button == MouseButtons.Left) ShowFromTray(null); };
            tray.BalloonTipClicked += (s, e) => ShowFromTray(balloonView);
        }

        void SetTrayState(HeroState s)
        {
            if (tray == null) return;
            if (s == HeroState.Busy || s == HeroState.Unknown) s = HeroState.Good;
            Icon ic;
            if (!trayIcons.TryGetValue(s, out ic))
            {
                Color body = s == HeroState.Bad ? Theme.Red : s == HeroState.Warn ? Theme.Amber : Theme.Accent;
                using (var bmp = GutitiLogo.Render(32, body))
                {
                    IntPtr h = bmp.GetHicon();
                    using (var tmp = Icon.FromHandle(h)) ic = (Icon)tmp.Clone();
                    DestroyIcon(h);
                }
                trayIcons[s] = ic;
            }
            tray.Icon = ic;
            tray.Text = s == HeroState.Bad ? "Gutiti · Acción necesaria" : s == HeroState.Warn ? "Gutiti · Revisa tu PC" : "Gutiti · Estás protegido";
        }

        /// <summary>
        /// Señales entre procesos: "muéstrate" (al abrir Gutiti otra vez) y "ciérrate" (al desinstalar o actualizar).
        /// Solo Administradores y SYSTEM pueden enviarlas: un programa sin permisos no puede apagar Gutiti.
        /// </summary>
        void ListenForSignals()
        {
            try
            {
                var sec = new EventWaitHandleSecurity();
                sec.AddAccessRule(new EventWaitHandleAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), EventWaitHandleRights.FullControl, AccessControlType.Allow));
                sec.AddAccessRule(new EventWaitHandleAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), EventWaitHandleRights.FullControl, AccessControlType.Allow));
                bool c1, c2;
                showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, AppInfo.ShowEventName, out c1, sec);
                exitEvent = new EventWaitHandle(false, EventResetMode.AutoReset, AppInfo.ExitEventName, out c2, sec);
                var th = new Thread(() =>
                {
                    var handles = new WaitHandle[] { showEvent, exitEvent };
                    while (true)
                    {
                        int i;
                        try { i = WaitHandle.WaitAny(handles); } catch { return; }
                        if (IsDisposed) return;
                        try
                        {
                            if (i == 0) BeginInvoke(new Action(() => ShowFromTray(null)));
                            else { BeginInvoke(new Action(() => { reallyExit = true; Close(); })); return; }
                        }
                        catch { return; }
                    }
                }) { IsBackground = true, Name = "GutitiSignals" };
                th.Start();
            }
            catch (Exception ex) { Log("Aviso: no se pudo registrar la señal entre ventanas (" + ex.Message + ")", LogKind.Dim); }
        }

        void ShowFromTray(string view)
        {
            allowShow = true;
            ShowInTaskbar = true;
            Show();
            if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
            Activate(); BringToFront();
            if (view != null) ShowView(view); else if (currentView == "home") UpdateHome();
            if (!cfg.InstallPromptDismissed) BeginInvoke(new Action(() => OfferInstall(false)));
        }

        void HideToTray()
        {
            Hide();
            ShowInTaskbar = false;
            if (!trayTipShown && cfg.Notify != NotifyLevel.None)
            {
                trayTipShown = true;
                Notify("Gutiti sigue protegiéndote", "Está aquí, junto al reloj. Haz clic en el escudo para abrirlo.", Sev.Info, null, true);
            }
        }

        void OnClosingWindow(object sender, FormClosingEventArgs e)
        {
            if (!reallyExit && cfg.CloseToTray && e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; HideToTray(); return; }
            if (busy && e.CloseReason == CloseReason.UserClosing && !GDialog.Ask(this, "Hay una operación en curso", "¿Seguro que quieres cerrar Gutiti? La operación actual se detendrá.", "Cerrar", "Seguir"))
            { e.Cancel = true; reallyExit = false; return; }
            Shell.CancelRequested = true; Shell.KillCurrent();
            monitor.Stop(); scheduler.Stop(); clock.Stop();
            if (tray != null) { tray.Visible = false; tray.Dispose(); tray = null; }
            foreach (var ic in trayIcons.Values) ic.Dispose();
            trayIcons.Clear();
        }

        void Notify(string title, string text, Sev sev, string view, bool force)
        {
            if (tray == null) return;
            if (!force)
            {
                if (cfg.Notify == NotifyLevel.None) return;
                if (cfg.Notify == NotifyLevel.Important && sev < Sev.Alto) return;
                if (cfg.Notify == NotifyLevel.All && sev < Sev.Medio) return;
            }
            balloonView = view;
            tray.ShowBalloonTip(6000, title, text.Length > 220 ? text.Substring(0, 220) + "…" : text, sev >= Sev.Critico ? ToolTipIcon.Error : sev >= Sev.Alto ? ToolTipIcon.Warning : ToolTipIcon.Info);
        }

        void CheckSchedule()
        {
            if (busy || cfg.Schedule == ScanSchedule.Off) return;
            if (DateTime.Now < cfg.NextScheduled()) return;
            cfg.LastScheduled = DateTime.Now; Settings.SaveCurrent();
            Hunt(true);
        }

        // ═════════════════════ Vigilancia ═════════════════════
        void StartMonitor()
        {
            if (!monitor.Running) { monitor.Start(); Log("Vigilancia en tiempo real: ACTIVADA", LogKind.Ok); }
            tgMonitor.SetSilently(true); tgMonitor.Invalidate();
            UpdateHome();
        }

        void StopMonitor()
        {
            if (monitor.Running) { monitor.Stop(); Log("Vigilancia en tiempo real: detenida", LogKind.Warn); }
            tgMonitor.SetSilently(false); tgMonitor.Invalidate();
            UpdateHome();
        }

        void OnAlert(Alert a)
        {
            alerts.Add(a);
            if (alerts.Count > 2000) alerts.RemoveRange(0, alerts.Count - 2000);
            if (alertGrid.Rows.Count >= 500) alertGrid.Rows.RemoveAt(alertGrid.Rows.Count - 1);
            alertGrid.Rows.Insert(0, a.Time.ToString("HH:mm:ss"), "", a.Kind, a.Text);
            alertGrid.Rows[0].Tag = a;
            alertGrid.Rows[0].Cells[3].ToolTipText = a.Text;
            alertGrid.ClearSelection();
            Log("[VIGILANCIA] " + a.Kind + ": " + a.Text, a.Severity >= Sev.Alto ? LogKind.Bad : a.Severity >= Sev.Medio ? LogKind.Warn : LogKind.Dim);
            if (currentView != "protect" && a.Severity >= Sev.Medio) { unseenAlerts++; UpdateBadges(); }
            if (a.Severity >= Sev.Alto) History.Add(new HistoryEntry { Kind = "Alerta", Result = a.Kind + ": " + (a.Text.Length > 160 ? a.Text.Substring(0, 160) + "…" : a.Text), Dangerous = a.Severity >= Sev.Critico ? 1 : 0 });
            if (a.Kind.IndexOf("Defender", StringComparison.OrdinalIgnoreCase) >= 0 || a.Kind.IndexOf("Amenaza", StringComparison.OrdinalIgnoreCase) >= 0) RefreshDefender();
            // Al instalar un programa siempre se avisa el resultado de la revisión (salvo con notificaciones apagadas).
            bool installNotice = a.Kind == "Programa revisado" || (a.Kind == "Programa instalado" && a.Path.Length == 0);
            if (installNotice) History.Add(new HistoryEntry { Kind = "Programa nuevo", Result = a.Text });
            Notify("Gutiti · " + a.Kind, a.Text, a.Severity, "protect", installNotice && cfg.Notify != NotifyLevel.None);
        }

        // ═════════════════════ Revisiones ═════════════════════
        void Hunt(bool scheduled)
        {
            if (busy) return;
            List<Finding> res = null;
            hunting = true;
            hero.ProgressMax = 22; hero.Progress = 0;
            UpdateHome();
            string kind = scheduled ? "Revisión programada" : "Revisión rápida";
            RunOp(kind, 22, () => { res = new Hunter(Log, SetTask).Run(); }, () =>
            {
                hunting = false;
                if (res == null) { UpdateHome(); return; }
                findings = MergeState(findings, res);
                BindAll();
                var e = Summarize(kind, scheduled);
                UpdateHome();
                if (!scheduled) { if (e.Dangerous + e.Suspicious > 0) ShowView("scan"); }
                else if (e.Dangerous > 0) Notify("Gutiti encontró problemas", e.Result, Sev.Alto, "scan", false);
            });
            if (!busy) hunting = false; // RunOp no arrancó
        }

        /// <summary>Conserva el estado (solucionado/persiste) de hallazgos que vuelven a aparecer en una nueva revisión.</summary>
        static List<Finding> MergeState(List<Finding> old, List<Finding> fresh)
        {
            var prev = new Dictionary<string, Finding>();
            foreach (var f in old) { string k = Key(f); if (!prev.ContainsKey(k)) prev[k] = f; }
            foreach (var f in fresh)
            {
                Finding o;
                if (prev.TryGetValue(Key(f), out o) && o.Status.Length > 0) { f.Status = o.Status == "Verificado" || o.Status == "Neutralizado" ? "Persiste" : o.Status; f.Selected = false; }
            }
            return fresh;
        }
        static string Key(Finding f) { return f.Category + "|" + f.Title + "|" + (f.Path ?? ""); }

        void BindAll()
        {
            huntGrid.Bind(findings); intelGrid.Bind(findings); neutGrid.Bind(findings);
            UpdateBadges();
        }

        void UpdateBadges()
        {
            foreach (var n in navs)
            {
                if (n.Tag2 == "scan") n.Badge = findings.Count(f => f.Severity >= Sev.Alto && Unresolved(f));
                if (n.Tag2 == "protect") n.Badge = unseenAlerts;
                if (n.Tag2 == "actions") n.Badge = findings.Count(f => f.Selected && f.Status.Length == 0);
                n.Invalidate();
            }
        }

        HistoryEntry Summarize(string kind, bool scheduled)
        {
            int dang = findings.Count(f => f.Severity >= Sev.Alto && Unresolved(f));
            int sus = findings.Count(f => f.Severity == Sev.Medio && Unresolved(f));
            int marked = findings.Count(f => f.Selected && f.Status.Length == 0);
            string result = dang + sus == 0 ? "Sin problemas" :
                (dang > 0 ? dang + (dang == 1 ? " importante" : " importantes") : "") + (dang > 0 && sus > 0 ? " · " : "") + (sus > 0 ? sus + (sus == 1 ? " sospechoso" : " sospechosos") : "");
            scanSummary.Text = dang + sus == 0 ? "No encontramos problemas" : "Encontramos " + result;
            Log(string.Format("Resultado: {0} importante(s) · {1} sospechoso(s) · {2} marcado(s) para solucionar", dang, sus, marked), dang > 0 ? LogKind.Bad : LogKind.Ok);
            if (findings.Any(f => f.Title.Contains("REINCIDENTE"))) Log("⚠ Hay amenazas que vuelven a aparecer: algo las reinstala. Revisa tareas, servicios, extensiones y USB.", LogKind.Bad);
            var e = new HistoryEntry { Kind = kind, Result = result, Dangerous = dang, Suspicious = sus, Scheduled = scheduled };
            History.Add(e);
            return e;
        }

        void InvestigateCurrent(FindingsGrid grid)
        {
            var f = grid.Current;
            if (f == null) { GDialog.Info(this, "Ver detalles", "Selecciona primero un elemento de la lista (haz clic sobre él)."); return; }
            string text = null;
            var snapshot = findings.ToList();
            RunOp("Investigando: " + f.Title, 1, () => { text = Investigator.Investigate(f, snapshot); }, () =>
            {
                if (text == null) return;
                if (f.Fixable && f.FixKind != Fix.Manual && Unresolved(f))
                {
                    if (GDialog.Ask(this, f.Title, text, "Solucionar", "Cerrar"))
                    {
                        var targets = new List<Finding> { f };
                        if (!string.IsNullOrEmpty(f.Path))
                            targets.AddRange(findings.Where(o => o != f && o.Fixable && o.FixKind != Fix.Manual && Unresolved(o) &&
                                string.Equals(o.Path, f.Path, StringComparison.OrdinalIgnoreCase))); // misma ruta exacta, no coincidencias de nombre
                        Neutralize(targets);
                    }
                }
                else GDialog.Info(this, f.Title, text);
            });
        }

        void NeutralizeMarked()
        {
            var sel = findings.Where(f => f.Selected && Unresolved(f)).ToList();
            if (sel.Count == 0) { GDialog.Info(this, "Nada marcado", "Marca con la casilla de la izquierda lo que quieres solucionar, o haz primero una revisión."); return; }
            Neutralize(sel);
        }

        void Neutralize(List<Finding> sel)
        {
            sel = Neutralizer.Sort(sel.Distinct());
            bool cleanTemp = cfg.CleanTempOnFix;
            var msg = "Gutiti hará lo siguiente:\n\n" +
                string.Join("\n", sel.Take(40).Select(f => "•  " + f.Title + "\n     → " + Investigator.Describe(f))) +
                (sel.Count > 40 ? "\n… y " + (sel.Count - 40) + " más" : "") +
                "\n\nAntes se crea un punto de restauración de Windows. Los archivos van a la cuarentena y los cambios se respaldan: todo se puede restaurar desde Cuarentena." +
                "\nGutiti no toca archivos de Windows, programas firmados por Microsoft, tareas del sistema ni drivers de arranque." +
                (cleanTemp ? "\nAdemás: limpieza de archivos temporales y caché DNS." : "");
            if (!GDialog.Danger(this, "¿Solucionar " + sel.Count + (sel.Count == 1 ? " elemento?" : " elementos?"), msg, "Solucionar", "Cancelar")) return;
            var manual = new List<string>();
            int okCount = 0, verified = 0;
            bool needReboot = false;
            RunOp("Solucionando", sel.Count + 3, () =>
            {
                SetTask("Creando punto de restauración", 1, sel.Count + 3);
                Neutralizer.CreateRestorePoint(Log);
                int i = 1;
                foreach (var f in sel)
                {
                    if (Shell.CancelRequested) break;
                    SetTask("Solucionando: " + f.Title, ++i, sel.Count + 3);
                    if (Neutralizer.Apply(f, Log, manual)) okCount++;
                    if (f.FixKind == Fix.Service && f.Category == "Driver" && f.Status == "Neutralizado") needReboot = true;
                }
                SetTask("Comprobando que no queden rastros", sel.Count + 2, sel.Count + 3);
                foreach (var f in sel.Where(x => x.Status == "Neutralizado"))
                {
                    string m;
                    if (Investigator.Verify(f, out m)) { f.Status = "Verificado"; verified++; Log("   ✔ " + f.Title + ": " + m, LogKind.Ok); }
                    else { f.Status = "Persiste"; Log("   ⚠ " + f.Title + ": " + m, LogKind.Warn); needReboot = true; }
                }
                try { if (Quarantine.Entries().Any(e => e.Kind == "BORRADO-AL-REINICIAR")) needReboot = true; } catch { }
                if (cleanTemp)
                {
                    SetTask("Limpiando temporales", sel.Count + 3, sel.Count + 3);
                    Neutralizer.CleanTemp(Log);
                    Shell.Run(Path.Combine(Environment.SystemDirectory, "ipconfig.exe"), "/flushdns");
                }
            }, () =>
            {
                huntGrid.Refill(); intelGrid.Refill(); neutGrid.Refill(); UpdateBadges();
                History.Add(new HistoryEntry { Kind = "Solución", Result = okCount + " de " + sel.Count + " aplicadas · " + verified + " comprobadas", Fixed = okCount });
                UpdateHome();
                var sb = new System.Text.StringBuilder();
                sb.AppendLine(okCount + " de " + sel.Count + " acciones aplicadas, " + verified + " comprobadas sin rastros activos.");
                if (needReboot) sb.AppendLine("\n⟳ Reinicia el PC: hay elementos en uso que se terminan de quitar al reiniciar.");
                if (manual.Count > 0) { sb.AppendLine("\nPasos que debes hacer tú (por seguridad Gutiti no los hace solo):"); foreach (var m in manual.Distinct()) sb.AppendLine("•  " + m); }
                sb.AppendLine("\nRecomendado: deja activada la vigilancia y, después de reiniciar, haz otra revisión rápida para confirmar que nada vuelve.");
                GDialog.Info(this, "Listo", sb.ToString());
            });
        }

        void Scan(int type)
        {
            var extra = new List<string>();
            List<Finding> res = null;
            string kind = type == 1 ? "Revisión rápida de Defender" : "Revisión completa";
            RunOp(type == 1 ? "Revisión rápida con Microsoft Defender" : "Revisión completa (Microsoft Defender + Gutiti)", 0, () =>
            {
                if (type == 2)
                    foreach (var d in DriveInfo.GetDrives())
                        try { if (d.DriveType == DriveType.Removable && d.IsReady) extra.Add(d.RootDirectory.FullName); } catch { }
                int steps = 2 + extra.Count + 1;
                int i = 0;
                SetTask("Actualizando Microsoft Defender", ++i, steps);
                Defender.UpdateSignatures(Log);
                SetTask(type == 1 ? "Revisión rápida en curso…" : "Revisando cada archivo de todos los discos (puede tardar horas)…", ++i, steps);
                Defender.Scan(type, null, Log);
                foreach (var d in extra)
                {
                    if (Shell.CancelRequested) break;
                    SetTask("Revisando la unidad extraíble " + d, ++i, steps);
                    Defender.Scan(3, d, Log);
                }
                if (Shell.CancelRequested) return;
                SetTask("Buscando lo que se esconde (motor Gutiti)", ++i, steps);
                res = new Hunter(Log, null).Run();
            }, () =>
            {
                RefreshDefender();
                if (res == null) return;
                findings = MergeState(findings, res); BindAll(); Summarize(kind, false); UpdateHome(); ShowView("scan");
            });
        }

        void ScanFolder()
        {
            using (var dlg = new FolderBrowserDialog { Description = "Elige la carpeta o unidad (pendrive) que quieres revisar", ShowNewFolderButton = false })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                string p = dlg.SelectedPath;
                RunOp("Revisando " + p, 2, () =>
                {
                    SetTask("Actualizando Microsoft Defender", 1, 2);
                    Defender.UpdateSignatures(Log);
                    SetTask("Revisando " + p, 2, 2);
                    Defender.Scan(3, p, Log);
                }, () =>
                {
                    History.Add(new HistoryEntry { Kind = "Revisión de carpeta", Result = p + " · revisada por Microsoft Defender" });
                    RefreshDefender();
                    GDialog.Info(this, "Revisión terminada", "Microsoft Defender revisó " + p + ".\n\nSi encontró algo, ya lo trató con su acción recomendada: lo verás en Protección → Alertas recientes y en Seguridad de Windows → Historial de protección.");
                });
            }
        }

        void Offline()
        {
            if (!GDialog.Danger(this, "Revisión antes de iniciar Windows",
                "El PC se REINICIARÁ en aproximadamente un minuto y Microsoft Defender revisará el disco ANTES de que cargue Windows (ideal para infecciones que se esconden mientras Windows está encendido).\n\nDura unos 15 minutos y luego Windows arranca normal. Los resultados quedan en Seguridad de Windows → Historial de protección.\n\nGuarda y cierra todo antes de continuar.",
                "Reiniciar y revisar", "Cancelar")) return;
            RunOp("Programando la revisión de arranque", 1, () => Defender.StartOffline(Log), null);
        }

        void RepairWindows()
        {
            if (!GDialog.Ask(this, "Reparar Windows", "Gutiti usará las herramientas oficiales de Microsoft (DISM y SFC) para revisar y reparar los archivos de Windows.\n\nPuede tardar entre 10 y 40 minutos. Puedes seguir usando el PC mientras tanto.", "Reparar", "Cancelar")) return;
            RunOp("Reparando Windows", 2, () =>
            {
                SetTask("Reparando la imagen de Windows (DISM)", 1, 2);
                Integrity.Dism(Log);
                if (Shell.CancelRequested) return;
                SetTask("Revisando archivos del sistema (SFC)", 2, 2);
                Integrity.Sfc(Log);
            }, () => { History.Add(new HistoryEntry { Kind = "Reparación de Windows", Result = "DISM + SFC ejecutados (detalle en el registro técnico)" }); RefreshIntegrity(); });
        }

        // ═════════════════════ Laboratorio ═════════════════════
        void PickLabFile()
        {
            using (var dlg = new OpenFileDialog { Title = "Archivo sospechoso a analizar (no se ejecutará)", Filter = "Todos los archivos|*.*" })
                if (dlg.ShowDialog(this) == DialogResult.OK) RunLab(dlg.FileName);
        }

        void LabFromFinding(Finding f)
        {
            string p = !string.IsNullOrEmpty(f.QuarantineFile) && File.Exists(f.QuarantineFile) ? f.QuarantineFile : f.Path;
            if (string.IsNullOrEmpty(p) || !File.Exists(p)) { GDialog.Info(this, "Laboratorio", "Este elemento no tiene un archivo en disco para analizar."); return; }
            RunLab(p);
        }

        void RunLab(string path)
        {
            if (!cfg.Advanced) { cfg.Advanced = true; Settings.SaveCurrent(); RebuildRail(); }
            ShowView("lab");
            labFile = path; labRes = null;
            LabResult res = null;
            RunOp("Laboratorio: " + Path.GetFileName(path), 1, () => { res = Lab.Analyze(path, Log); }, () =>
            {
                if (res == null) return;
                labRes = res;
                labOut.Text = res.Report.ToString();
                int idx = labOut.Text.IndexOf("══════════ VEREDICTO");
                if (idx >= 0)
                {
                    int end = labOut.Text.IndexOf('\n', idx);
                    labOut.Select(idx, (end < 0 ? labOut.TextLength : end) - idx);
                    labOut.SelectionColor = res.Level == Sev.Info ? Theme.Green : Theme.SevColor(res.Level);
                    labOut.SelectionFont = Theme.Semi(10.5f);
                    labOut.Select(0, 0);
                }
                Log("Laboratorio: " + Path.GetFileName(path) + " → " + res.Verdict + " (evidencia " + res.Score + ")", res.Level >= Sev.Alto ? LogKind.Bad : res.Level >= Sev.Medio ? LogKind.Warn : LogKind.Ok);
            });
        }

        void Sandbox()
        {
            if (labFile == null || labRes == null) { GDialog.Info(this, "Windows Sandbox", "Primero analiza un archivo en el laboratorio."); return; }
            if (!Lab.SandboxAvailable)
            {
                GDialog.Info(this, "Windows Sandbox no está activado",
                    "Windows Sandbox es una máquina virtual desechable incluida en Windows 10/11 Pro, Enterprise y Education (no en Home).\n\n" +
                    "Para activarlo: Inicio → 'Activar o desactivar las características de Windows' → marcar 'Espacio aislado de Windows' → reiniciar.\n\n" +
                    "En Windows Home, la alternativa segura es buscar el archivo en VirusTotal (solo se envía su huella).");
                return;
            }
            if (!GDialog.Ask(this, "Abrir en Windows Sandbox", "Se abrirá una máquina virtual SIN internet, con la muestra en una carpeta de solo lectura. Lo que ocurra dentro se borra al cerrarla y no toca este Windows.", "Abrir Sandbox", "Cancelar")) return;
            string f = labFile, sha = labRes.Sha256;
            RunOp("Preparando Windows Sandbox", 1, () => { string w = Lab.LaunchSandbox(f, sha); Log("Windows Sandbox iniciado (" + w + ")", LogKind.Ok); }, null);
        }

        void VirusTotal()
        {
            if (labRes == null) { GDialog.Info(this, "VirusTotal", "Primero analiza un archivo en el laboratorio."); return; }
            if (!GDialog.Ask(this, "Buscar en VirusTotal", "Se abrirá el navegador con la búsqueda de la huella (SHA256):\n" + labRes.Sha256 + "\n\nSolo se envía la huella, NO el archivo.", "Abrir", "Cancelar")) return;
            Safety.OpenAsUser("https://www.virustotal.com/gui/file/" + labRes.Sha256);
        }

        void LabQuarantine()
        {
            if (labFile == null) { GDialog.Info(this, "Aislar", "Primero analiza un archivo."); return; }
            if (!GDialog.Danger(this, "Aislar archivo", "¿Mover " + labFile + " a la cuarentena de Gutiti? Se puede restaurar después.", "Aislar", "Cancelar")) return;
            string f = labFile;
            RunOp("Aislando archivo", 1, () => Quarantine.Put(f, Log), () => History.Add(new HistoryEntry { Kind = "Aislado manual", Result = f, Fixed = 1 }));
        }

        // ═════════════════════ Protección de Windows ═════════════════════
        bool integrityLoading;
        void RefreshIntegrity()
        {
            if (integrityLoading) return;
            integrityLoading = true;
            List<Integrity.Check> res = null;
            Task.Run(() => { try { res = Integrity.Status(); } catch (Exception ex) { Log("No se pudo leer el estado de Windows: " + ex.Message, LogKind.Bad); } }).ContinueWith(t =>
            {
                if (IsDisposed) return;
                try { BeginInvoke(new Action(() => { integrityLoading = false; FillIntegrity(res); })); } catch { }
            });
        }

        void FillIntegrity(List<Integrity.Check> res)
        {
            if (res == null) return;
            integGrid.Rows.Clear();
            foreach (var c in res) { int i = integGrid.Rows.Add("", c.Name, c.Value); integGrid.Rows[i].Tag = c.Ok; }
            integGrid.ClearSelection();
        }

        void Harden()
        {
            if (!GDialog.Ask(this, "Activar todas las protecciones",
                "Gutiti encenderá:\n•  Microsoft Defender: tiempo real, comportamiento, scripts, descargas y bloqueo de software no deseado\n•  Firewall en todas las redes\n•  Bloqueo de controladores vulnerables\n•  Control de cuentas de usuario (UAC), si estaba apagado\n•  Servicio de Windows Update\n\nTambién activa la protección en la nube de Defender (envía información de archivos sospechosos a Microsoft para detectarlos más rápido).\n\nNo apaga nada. Secure Boot y la protección contra alteraciones se activan a mano.",
                "Activar", "Cancelar")) return;
            RunOp("Activando protecciones", 1, () => Integrity.HardenAll(Log), () => { RefreshIntegrity(); RefreshDefender(); History.Add(new HistoryEntry { Kind = "Protecciones", Result = "Protecciones de Windows activadas" }); });
        }

        void RestoreSelected()
        {
            if (qGrid.SelectedRows.Count == 0) { GDialog.Info(this, "Restaurar", "Selecciona primero un elemento de la lista."); return; }
            var e = qGrid.SelectedRows[0].Tag as QEntry;
            if (e == null) return;
            if (e.Kind == "RESTAURADO") { GDialog.Info(this, "Restaurar", "Este elemento ya fue restaurado."); return; }
            if (!GDialog.Danger(this, "Restaurar desde la cuarentena", "Restaurar:\n" + e.Original + "\n\nHazlo solo si estás seguro de que es de confianza (una falsa alarma).", "Restaurar", "Cancelar")) return;
            RunOp("Restaurando", 1, () => { if (!Quarantine.Restore(e, Log)) throw new Exception("no se pudo restaurar (detalle en el registro técnico)"); },
                () => { History.Add(new HistoryEntry { Kind = "Restauración", Result = e.Original }); RefreshQuarantine(); });
        }

        void GridDetail(string title, string text, string path)
        {
            if (!string.IsNullOrEmpty(path) && File.Exists(path))
            {
                if (GDialog.Ask(this, title, text, "Analizar en el laboratorio", "Cerrar")) RunLab(path);
            }
            else GDialog.Info(this, title, text);
        }

        void MakeReport()
        {
            try
            {
                string f = Report.Save(findings, alerts, logLines);
                Log("✔ Informe guardado: " + f, LogKind.Ok);
                Safety.OpenAsUser(f);
            }
            catch (Exception ex) { GDialog.Info(this, "Informe", "No se pudo generar el informe: " + ex.Message); }
        }
    }

    // ═════════════════════ Cabecera: logo, nombre y botones de ventana ═════════════════════
    class Header : Smooth
    {
        readonly MainForm form;
        readonly Bitmap logo;
        readonly WinBtn bMin, bMax, bClose;

        [DllImport("user32.dll")] static extern bool ReleaseCapture();
        [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr h, int msg, int w, int l);

        public Header(MainForm f)
        {
            form = f;
            logo = GutitiLogo.Render(Theme.S(26));
            bMin = new WinBtn(G.Min, false) { AccessibleName = "Minimizar" };
            bMax = new WinBtn(G.Max, false) { AccessibleName = "Maximizar" };
            bClose = new WinBtn(G.Close, true) { AccessibleName = "Cerrar" };
            bMin.Click += (s, e) => form.WindowState = FormWindowState.Minimized;
            bMax.Click += (s, e) => form.ToggleMax();
            bClose.Click += (s, e) => form.Close();
            Controls.AddRange(new Control[] { bMin, bMax, bClose });
            Resize += (s, e) =>
            {
                int w = Theme.S(46), h = Theme.S(34);
                bClose.SetBounds(Width - w, 0, w, h); bMax.SetBounds(Width - 2 * w, 0, w, h); bMin.SetBounds(Width - 3 * w, 0, w, h);
            };
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Button == MouseButtons.Left && e.Clicks == 1) { ReleaseCapture(); SendMessage(form.Handle, 0xA1, 2, 0); }
        }
        protected override void OnMouseDoubleClick(MouseEventArgs e) { base.OnMouseDoubleClick(e); form.ToggleMax(); }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.HQ(g);
            g.Clear(Theme.Bg);
            int x0 = Theme.S(20);
            g.DrawImage(logo, x0, (Height - logo.Height) / 2);
            float tx = x0 + logo.Width + Theme.S(10);
            var sz = g.MeasureString("Gutiti", Theme.Semi(12f));
            using (var b = new SolidBrush(Theme.Text)) g.DrawString("Gutiti", Theme.Semi(12f), b, new RectangleF(tx, 0, sz.Width + 4, Height), Theme.Left);
            using (var b = new SolidBrush(Theme.Faint)) g.DrawString("Antivirus", Theme.F(9.5f), b, new RectangleF(tx + sz.Width, Theme.S(1), Theme.S(90), Height), Theme.Left);
            using (var p = new Pen(Theme.Border)) g.DrawLine(p, 0, Height - 1, Width, Height - 1);
        }

        protected override void Dispose(bool disposing) { if (disposing) logo.Dispose(); base.Dispose(disposing); }
    }

    class WinBtn : Smooth
    {
        readonly string glyph; readonly bool close; bool hover;
        public WinBtn(string glyph, bool close) { this.glyph = glyph; this.close = close; AccessibleRole = AccessibleRole.PushButton; }
        protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.HQ(g);
            g.Clear(hover ? (close ? Color.FromArgb(196, 43, 28) : Theme.Panel2) : Theme.Bg);
            using (var b = new SolidBrush(hover ? Color.White : Theme.Dim)) g.DrawString(glyph, Theme.Icon(8.5f), b, ClientRectangle, Theme.Center);
        }
    }
}
