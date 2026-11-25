using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Gutiti
{
    public class MainForm : Form
    {
        const string Version = "2.0";

        Header header;
        Panel side, viewHost, taskStrip, consoleWrap;
        RichTextBox con;
        readonly List<string> logLines = new List<string>();
        readonly List<NavItem> navs = new List<NavItem>();
        readonly Dictionary<string, Panel> views = new Dictionary<string, Panel>();
        string currentView;

        Label taskLbl, stepLbl, timeLbl;
        NeonProgress prog;
        FlatButton stopBtn;
        Action layoutStrip;

        ThreatLevel threat; StatsBar stats;
        FindingsGrid huntGrid, intelGrid, neutGrid;
        DataGridView qGrid, integGrid, alertGrid;
        RichTextBox labOut; string labFile; LabResult labRes;
        FlatButton monBtn; Label repSummary;
        CheckBox optTemp;

        List<Finding> findings = new List<Finding>();
        readonly List<Alert> alerts = new List<Alert>();
        readonly LiveMonitor monitor = new LiveMonitor();
        readonly List<Control> lockable = new List<Control>();
        NotifyIcon tray;
        bool busy; DateTime started; readonly Timer clock = new Timer { Interval = 500 };
        int unseenAlerts;

        public MainForm()
        {
            Text = "Antivirus Gutiti";
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }
            FormBorderStyle = FormBorderStyle.None;
            BackColor = Theme.Bg; ForeColor = Theme.Text;
            DoubleBuffered = true;
            StartPosition = FormStartPosition.CenterScreen;
            Font = Theme.F(9.5f);
            var wa = Screen.PrimaryScreen.WorkingArea;
            Size = new Size(Math.Min(Theme.S(1320), wa.Width - 40), Math.Min(Theme.S(860), wa.Height - 40));
            MinimumSize = new Size(Theme.S(1040), Theme.S(680));
            Padding = new Padding(Theme.S(4));
            Build();
            clock.Tick += (s, e) => { if (busy) timeLbl.Text = (DateTime.Now - started).ToString(@"hh\:mm\:ss"); };
            monitor.OnAlert += a => { try { BeginInvoke(new Action<Alert>(OnAlert), a); } catch { } };
            Shown += (s, e) => Startup();
            FormClosing += (s, e) =>
            {
                if (busy && !GDialog.Ask(this, "Hay una operación en curso", "¿Seguro que quieres cerrar Gutiti? La operación actual se detendrá.", "Cerrar", "Seguir")) { e.Cancel = true; return; }
                Shell.KillCurrent(); monitor.Stop();
                if (tray != null) tray.Visible = false;
            };
        }

        // ═════════════════════ Ventana sin bordes ═════════════════════
        protected override CreateParams CreateParams
        {
            get { var cp = base.CreateParams; cp.Style |= 0x00020000 | 0x00080000; cp.ClassStyle |= 0x00020000; return cp; }
        }

        [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr h, int attr, ref int val, int size);

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            try { int round = 2; DwmSetWindowAttribute(Handle, 33, ref round, 4); int dark = 1; DwmSetWindowAttribute(Handle, 20, ref dark, 4); } catch { }
        }

        protected override void WndProc(ref Message m)
        {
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
            else { MaximizedBounds = Screen.FromHandle(Handle).WorkingArea; WindowState = FormWindowState.Maximized; }
        }

        // ═════════════════════ Construcción ═════════════════════
        void Build()
        {
            var body = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg, Padding = new Padding(Theme.S(14), 0, Theme.S(16), Theme.S(12)) };
            side = new Panel { Dock = DockStyle.Left, Width = Theme.S(250), BackColor = Theme.Bg, Padding = new Padding(Theme.S(12), Theme.S(4), Theme.S(4), Theme.S(12)) };
            header = new Header(this) { Dock = DockStyle.Top, Height = Theme.S(78) };
            Controls.Add(body); Controls.Add(side); Controls.Add(header);

            // Consola compartida + barra de tarea
            consoleWrap = new Panel { Dock = DockStyle.Bottom, Height = Theme.S(190), BackColor = Theme.Bg, Padding = new Padding(0, Theme.S(10), 0, 0) };
            var conTitle = new Label { Dock = DockStyle.Top, Height = Theme.S(24), Text = "●  REGISTRO TÉCNICO EN VIVO", ForeColor = Theme.Dim, Font = Theme.Semi(8.25f) };
            var conBorder = new Panel { Dock = DockStyle.Fill, Padding = new Padding(1), BackColor = Theme.Border };
            con = new RichTextBox { Dock = DockStyle.Fill, BackColor = Theme.ConsoleBg, ForeColor = Theme.Dim, BorderStyle = BorderStyle.None, ReadOnly = true, Font = Theme.Mono(9f), WordWrap = false, DetectUrls = false };
            con.HandleCreated += (s, e) => Theme.Dark(con);
            conBorder.Controls.Add(con);
            consoleWrap.Controls.Add(conBorder); consoleWrap.Controls.Add(conTitle);

            taskStrip = new Panel { Dock = DockStyle.Top, Height = Theme.S(52), BackColor = Theme.Bg, Padding = new Padding(0, Theme.S(4), 0, Theme.S(8)) };
            BuildTaskStrip();
            viewHost = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg };
            body.Controls.Add(viewHost); body.Controls.Add(consoleWrap); body.Controls.Add(taskStrip);

            BuildSide();
            views["hunter"] = BuildHunter();
            views["intel"] = BuildIntel();
            views["scan"] = BuildScan();
            views["lab"] = BuildLab();
            views["integrity"] = BuildIntegrity();
            views["neutral"] = BuildNeutral();
            views["monitor"] = BuildMonitor();
            views["report"] = BuildReport();
            foreach (var v in views.Values) { v.Dock = DockStyle.Fill; v.Visible = false; viewHost.Controls.Add(v); }
            ShowView("hunter");
        }

        void BuildTaskStrip()
        {
            var card = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Panel };
            card.Paint += (s, e) => { using (var p = new Pen(Theme.Border)) e.Graphics.DrawRectangle(p, 0, 0, card.Width - 1, card.Height - 1); };
            taskLbl = new Label { AutoSize = false, Text = "Listo · esperando órdenes", ForeColor = Theme.Text, Font = Theme.Semi(9.5f), BackColor = Theme.Panel, TextAlign = ContentAlignment.MiddleLeft };
            stepLbl = new Label { AutoSize = false, Text = "", ForeColor = Theme.Cyan, Font = Theme.Semi(8.5f), BackColor = Theme.Panel, TextAlign = ContentAlignment.MiddleRight };
            timeLbl = new Label { AutoSize = false, Text = "", ForeColor = Theme.Dim, Font = Theme.Mono(9f), BackColor = Theme.Panel, TextAlign = ContentAlignment.MiddleRight };
            prog = new NeonProgress();
            stopBtn = new FlatButton { Text = "Detener", Glyph = G.Stop, Accent = Theme.Pink, Visible = false };
            stopBtn.FitWidth();
            stopBtn.Click += (s, e) => { Log("Deteniendo operación…", LogKind.Warn); Shell.KillCurrent(); Task.Run(() => Defender.Cancel()); };
            card.Controls.AddRange(new Control[] { taskLbl, stepLbl, timeLbl, prog, stopBtn });
            layoutStrip = () =>
            {
                int h = card.Height, pad = Theme.S(14);
                stopBtn.SetBounds(card.Width - stopBtn.Width - Theme.S(6), (h - stopBtn.Height) / 2, stopBtn.Width, stopBtn.Height);
                int right = stopBtn.Visible ? stopBtn.Left - Theme.S(10) : card.Width - pad;
                timeLbl.SetBounds(right - Theme.S(80), 0, Theme.S(80), h);
                int pw = Math.Max(Theme.S(120), card.Width / 4);
                prog.SetBounds(timeLbl.Left - pw - Theme.S(12), (h - prog.Height) / 2, pw, prog.Height);
                stepLbl.SetBounds(prog.Left - Theme.S(110), 0, Theme.S(100), h);
                taskLbl.SetBounds(pad, 0, Math.Max(10, stepLbl.Left - pad - Theme.S(6)), h);
            };
            card.Resize += (s, e) => layoutStrip();
            taskStrip.Controls.Add(card);
        }

        void BuildSide()
        {
            var defs = new[] {
                new[] { "hunter", G.Target, "GUTITI HUNTER" }, new[] { "intel", G.Bug, "THREAT INTELLIGENCE" }, new[] { "scan", G.Shield, "DEEP SCAN" },
                new[] { "lab", G.Lab, "FORENSIC ANALYSIS" }, new[] { "integrity", G.Heart, "SYSTEM INTEGRITY" }, new[] { "neutral", G.Erase, "THREAT NEUTRALIZATION" },
                new[] { "monitor", G.Eye, "LIVE MONITORING" }, new[] { "report", G.Doc, "SECURITY REPORT" } };
            var lbl = new Label { Text = "MÓDULOS", ForeColor = Theme.Dim, Font = Theme.Semi(8f), AutoSize = true, Location = new Point(Theme.S(14), Theme.S(10)) };
            side.Controls.Add(lbl);
            int y = Theme.S(34);
            foreach (var d in defs)
            {
                var n = new NavItem { Glyph = d[1], Title = d[2], Tag2 = d[0] };
                n.SetBounds(Theme.S(12), y, side.Width - Theme.S(16), Theme.S(44));
                n.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top;
                string key = d[0];
                n.Click += (s, e) => ShowView(key);
                side.Controls.Add(n); navs.Add(n);
                y += Theme.S(48);
            }
            var foot = new Label
            {
                Text = "Antivirus Gutiti v" + Version + "\n" + Theme.Maker + "\nMotor: Microsoft Defender + Hunter Engine\nCuarentena: " + Quarantine.Root,
                ForeColor = Theme.Dim, Font = Theme.F(8f), AutoSize = false, Dock = DockStyle.Bottom, Height = Theme.S(70), Padding = new Padding(Theme.S(14), 0, 0, 0)
            };
            side.Controls.Add(foot);
        }

        void ShowView(string key)
        {
            currentView = key;
            foreach (var kv in views) kv.Value.Visible = kv.Key == key;
            foreach (var n in navs) { n.Active = n.Tag2 == key; n.Invalidate(); }
            if (key == "neutral") RefreshNeutral();
            if (key == "monitor") { unseenAlerts = 0; UpdateBadges(); }
            if (key == "integrity" && integGrid.Rows.Count == 0) RefreshIntegrity();
            if (key == "report") UpdateReportSummary();
        }

        // ───── Utilidades de vistas ─────
        Panel View(string title, string desc, out Panel content)
        {
            var v = new Panel { BackColor = Theme.Bg };
            content = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg };
            var top = new Panel { Dock = DockStyle.Top, Height = Theme.S(58), BackColor = Theme.Bg };
            var t = new Label { Text = title, Font = Theme.F(15f, FontStyle.Bold), ForeColor = Color.White, AutoSize = true, Location = new Point(0, Theme.S(2)) };
            var d = new Label { Text = desc, Font = Theme.F(9f), ForeColor = Theme.Dim, AutoSize = true, Location = new Point(Theme.S(2), Theme.S(34)) };
            top.Controls.Add(t); top.Controls.Add(d);
            v.Controls.Add(content); v.Controls.Add(top);
            return v;
        }

        FlowLayoutPanel Row(int height)
        {
            return new FlowLayoutPanel { Dock = DockStyle.Top, Height = Theme.S(height), BackColor = Theme.Bg, WrapContents = false, AutoScroll = false, Padding = new Padding(0), Margin = new Padding(0) };
        }

        ActionButton Big(string glyph, string title, string sub, Action click, bool primary, Color a1, Color a2)
        {
            var b = new ActionButton { Glyph = glyph, Title = title, Sub = sub, Primary = primary, A1 = a1, A2 = a2, Size = new Size(Theme.S(292), Theme.S(66)), Margin = new Padding(0, 0, Theme.S(12), 0) };
            b.Click += (s, e) => { if (b.Enabled && !busy) click(); };
            lockable.Add(b);
            return b;
        }
        ActionButton Big(string glyph, string title, string sub, Action click) { return Big(glyph, title, sub, click, false, Theme.Purple, Theme.Cyan); }

        FlatButton Small(string glyph, string text, Action click, bool primary)
        {
            var b = new FlatButton { Glyph = glyph, Text = text, Primary = primary, Margin = new Padding(0, 0, Theme.S(8), 0) };
            b.FitWidth();
            b.Click += (s, e) => { if (b.Enabled && !busy) click(); };
            lockable.Add(b);
            return b;
        }

        Panel Spacer(int h) { return new Panel { Dock = DockStyle.Top, Height = Theme.S(h), BackColor = Theme.Bg }; }

        // ═════════════════════ 1. HUNTER ═════════════════════
        Panel BuildHunter()
        {
            Panel c;
            var v = View("GUTITI HUNTER", "Cacería profunda por comportamiento: persistencia, drivers, DLL, procesos, red, Defender y reinfección. Nada se borra sin tu autorización.", out c);
            var hero = new Panel { Dock = DockStyle.Top, Height = Theme.S(104), BackColor = Theme.Bg };
            threat = new ThreatLevel { Location = new Point(0, 0), Size = new Size(Theme.S(330), Theme.S(104)) };
            stats = new StatsBar { Location = new Point(Theme.S(344), 0), Height = Theme.S(104) };
            hero.Controls.Add(threat); hero.Controls.Add(stats);
            hero.Resize += (s, e) => stats.Width = hero.Width - stats.Left;

            var actions = Row(66);
            actions.Controls.Add(Big(G.Radar, "INICIAR CACERÍA", "22 módulos de investigación (~1-3 min)", Hunt, true, Theme.Violet, Theme.Cyan));
            actions.Controls.Add(Big(G.Search, "INVESTIGAR HALLAZGO", "Investigación en 10 pasos del seleccionado", InvestigateCurrent));
            actions.Controls.Add(Big(G.Erase, "NEUTRALIZAR MARCADOS", "Aislar, deshabilitar y verificar", () => NeutralizeMarked(), false, Theme.Pink, Theme.Orange));

            var filter = new Panel { Dock = DockStyle.Top, Height = Theme.S(40), BackColor = Theme.Bg };
            var hl = new Label { Text = "Hallazgos", Font = Theme.Semi(11f), ForeColor = Color.White, AutoSize = true, Location = new Point(0, Theme.S(12)) };
            var showInfo = new CheckBox { Text = "Mostrar informativos", ForeColor = Theme.Dim, AutoSize = true, Location = new Point(Theme.S(100), Theme.S(13)), FlatStyle = FlatStyle.Flat };
            var all = new LinkLbl { Text = "Marcar todo lo neutralizable", Location = new Point(Theme.S(270), Theme.S(14)) };
            var none = new LinkLbl { Text = "Desmarcar todo", Location = new Point(Theme.S(470), Theme.S(14)) };
            var hint = new Label { Text = "Clic en la casilla para marcar · doble clic para investigar", ForeColor = Theme.Dim, Font = Theme.F(8.25f), AutoSize = true, Location = new Point(Theme.S(600), Theme.S(15)) };
            filter.Controls.AddRange(new Control[] { hl, showInfo, all, none, hint });

            huntGrid = new FindingsGrid { Dock = DockStyle.Fill };
            showInfo.CheckedChanged += (s, e) => { huntGrid.ShowInfo = showInfo.Checked; huntGrid.Refill(); };
            all.Click += (s, e) => { foreach (var f in findings) if (f.Fixable && f.FixKind != Fix.Manual && f.Severity >= Sev.Medio && f.Status.Length == 0) f.Selected = true; huntGrid.Grid.Invalidate(); };
            none.Click += (s, e) => { foreach (var f in findings) f.Selected = false; huntGrid.Grid.Invalidate(); };
            huntGrid.Grid.CellDoubleClick += (s, e) => { if (e.RowIndex >= 0) InvestigateCurrent(); };

            c.Controls.Add(huntGrid); c.Controls.Add(filter); c.Controls.Add(Spacer(10)); c.Controls.Add(actions); c.Controls.Add(Spacer(12)); c.Controls.Add(hero);
            return v;
        }

        // ═════════════════════ 2. THREAT INTELLIGENCE ═════════════════════
        static readonly HashSet<string> IntelCats = new HashSet<string> { "Amenaza", "Defender", "Origen", "Red", "Ransomware", "Acceso remoto", "Programa", "Extensión" };

        Panel BuildIntel()
        {
            Panel c;
            var v = View("THREAT INTELLIGENCE", "Lo que Defender ya detectó (y si REAPARECE), exclusiones que ocultan malware, origen de las descargas, red y software no deseado. Técnicas mapeadas a MITRE ATT&CK.", out c);
            var row = Row(40);
            row.Controls.Add(Small(G.Refresh, "Actualizar firmas de Defender", () => RunOp("Actualizando firmas", 1, () => Defender.UpdateSignatures(Log), null), true));
            row.Controls.Add(Small(G.Bug, "Releer historial de amenazas", () => Hunt(), false));
            row.Controls.Add(Small(G.Search, "Investigar seleccionado", () => InvestigateCurrent(intelGrid), false));
            row.Controls.Add(Small(G.Lab, "Analizar en el laboratorio", () => { var f = intelGrid.Current; if (f != null) LabFromFinding(f); }, false));
            intelGrid = new FindingsGrid { Dock = DockStyle.Fill, ShowInfo = true, Filter = f => IntelCats.Contains(f.Category) };
            intelGrid.Grid.CellDoubleClick += (s, e) => { if (e.RowIndex >= 0) InvestigateCurrent(intelGrid); };
            c.Controls.Add(intelGrid); c.Controls.Add(Spacer(10)); c.Controls.Add(row);
            return v;
        }

        // ═════════════════════ 3. DEEP SCAN ═════════════════════
        Panel BuildScan()
        {
            Panel c;
            var v = View("DEEP SCAN", "Escaneo por firmas con el motor de Microsoft Defender (actualizado antes de cada escaneo). Al terminar, Gutiti vuelve a cazar para correlacionar.", out c);
            var r1 = Row(66); var r2 = Row(66);
            r1.Controls.Add(Big(G.Bolt, "ESCANEO RÁPIDO", "Memoria, inicio y zonas críticas (~5-15 min)", () => Scan(1)));
            r1.Controls.Add(Big(G.Shield, "ESCANEO TOTAL EXTREMO", "Todos los discos + USB, archivo por archivo (horas)", () => Scan(2), true, Theme.Violet, Theme.Cyan));
            r2.Controls.Add(Big(G.Folder, "ESCANEAR CARPETA O UNIDAD", "Elige qué revisar (ej. un pendrive)", ScanFolder));
            r2.Controls.Add(Big(G.Power, "ESCANEO DE ARRANQUE", "Reinicia y limpia ANTES de que cargue Windows", Offline, false, Theme.Pink, Theme.Red));
            var info = new Label
            {
                Dock = DockStyle.Top, Height = Theme.S(170), ForeColor = Theme.Dim, Font = Theme.F(9.25f), Padding = new Padding(Theme.S(2), Theme.S(14), 0, 0),
                Text = "¿Cuál usar?\n" +
                       "•  Rápido: primera pasada para encontrar lo que está activo ahora.\n" +
                       "•  Total extremo: revisa CADA archivo de todos los discos y memorias USB conectadas. Si el virus sobrevivió a un formateo, suele estar en otra partición (D:) o en un pendrive.\n" +
                       "•  Arranque (Defender Offline): para rootkits que se esconden mientras Windows está encendido. El PC se reinicia y tarda ~15 min. Guarda todo antes.\n" +
                       "Las amenazas que Defender encuentra se limpian automáticamente con su acción recomendada y aparecen en THREAT INTELLIGENCE."
            };
            c.Controls.Add(info); c.Controls.Add(r2); c.Controls.Add(Spacer(12)); c.Controls.Add(r1);
            return v;
        }

        // ═════════════════════ 4. FORENSIC ANALYSIS ═════════════════════
        Panel BuildLab()
        {
            Panel c;
            var v = View("FORENSIC ANALYSIS · LABORATORIO", "Análisis ESTÁTICO: hashes, firma, tipo real, estructura PE, entropía, IOC, scripts ofuscados, YARA y veredicto de Defender. La muestra nunca se ejecuta en este Windows.", out c);
            var row = Row(40);
            row.Controls.Add(Small(G.Folder, "Elegir archivo…", PickLabFile, true));
            row.Controls.Add(Small(G.Target, "Analizar hallazgo seleccionado", () => { var f = huntGrid.Current ?? intelGrid.Current; if (f == null) GDialog.Info(this, "Laboratorio", "Selecciona un hallazgo en GUTITI HUNTER primero."); else LabFromFinding(f); }, false));
            row.Controls.Add(Small(G.Play, "Abrir en Windows Sandbox", Sandbox, false));
            row.Controls.Add(Small(G.Globe, "Buscar hash en VirusTotal", VirusTotal, false));
            row.Controls.Add(Small(G.Lock, "Enviar a cuarentena", LabQuarantine, false));
            var border = new Panel { Dock = DockStyle.Fill, Padding = new Padding(1), BackColor = Theme.Border };
            labOut = new RichTextBox { Dock = DockStyle.Fill, BackColor = Theme.Panel, ForeColor = Theme.Text, BorderStyle = BorderStyle.None, ReadOnly = true, Font = Theme.Mono(9.25f), WordWrap = true, AllowDrop = true, DetectUrls = false };
            labOut.Text = "\n   Arrastra aquí un archivo sospechoso o usa 'Elegir archivo…'.\n\n   El laboratorio lee sus bytes sin ejecutarlo y reúne evidencias técnicas.\n   Para observar su comportamiento real usa 'Abrir en Windows Sandbox' (máquina virtual desechable, sin internet).";
            labOut.DragEnter += (s, e) => { if (e.Data.GetDataPresent(DataFormats.FileDrop)) e.Effect = DragDropEffects.Copy; };
            labOut.DragDrop += (s, e) => { var f = e.Data.GetData(DataFormats.FileDrop) as string[]; if (f != null && f.Length > 0 && File.Exists(f[0])) RunLab(f[0]); };
            labOut.HandleCreated += (s, e) => Theme.Dark(labOut);
            border.Controls.Add(labOut);
            c.Controls.Add(border); c.Controls.Add(Spacer(10)); c.Controls.Add(row);
            return v;
        }

        // ═════════════════════ 5. SYSTEM INTEGRITY ═════════════════════
        Panel BuildIntegrity()
        {
            Panel c;
            var v = View("SYSTEM INTEGRITY", "Estado real de las defensas de Windows y reparación de archivos del sistema con las herramientas oficiales de Microsoft (SFC y DISM).", out c);
            var row = Row(40);
            row.Controls.Add(Small(G.Shield, "Reforzar defensas", Harden, true));
            row.Controls.Add(Small(G.Repair, "Reparar archivos de Windows (SFC)", () => RunOp("SFC /scannow", 1, () => Integrity.Sfc(Log), RefreshIntegrity), false));
            row.Controls.Add(Small(G.Repair, "Reparar imagen de Windows (DISM)", () => RunOp("DISM RestoreHealth", 1, () => Integrity.Dism(Log), RefreshIntegrity), false));
            row.Controls.Add(Small(G.Refresh, "Refrescar", RefreshIntegrity, false));
            var border = new Panel { Dock = DockStyle.Fill, Padding = new Padding(1), BackColor = Theme.Border };
            integGrid = GridFactory.Make();
            integGrid.Columns.Add(GridFactory.Col("ESTADO", 110, false));
            integGrid.Columns.Add(GridFactory.Col("PROTECCIÓN", 380, false));
            integGrid.Columns.Add(GridFactory.Col("VALOR ACTUAL", 0, true));
            integGrid.CellPainting += (s, e) =>
            {
                if (e.RowIndex < 0 || e.ColumnIndex != 0) return;
                bool ok = (bool)integGrid.Rows[e.RowIndex].Tag;
                GridFactory.PaintPill(e, ok ? "OK" : "REVISAR", ok ? Theme.Green : Theme.Orange);
            };
            border.Controls.Add(integGrid);
            c.Controls.Add(border); c.Controls.Add(Spacer(10)); c.Controls.Add(row);
            return v;
        }

        // ═════════════════════ 6. THREAT NEUTRALIZATION ═════════════════════
        Panel BuildNeutral()
        {
            Panel c;
            var v = View("THREAT NEUTRALIZATION", "Lo marcado se aísla, se deshabilita su persistencia y se re-verifica. Antes se crea un punto de restauración; todo queda respaldado en cuarentena.", out c);
            var row = Row(40);
            row.Controls.Add(Small(G.Erase, "NEUTRALIZAR AHORA", () => NeutralizeMarked(), true));
            optTemp = new CheckBox { Text = "Además limpiar temporales y caché DNS", Checked = true, ForeColor = Theme.Dim, AutoSize = true, FlatStyle = FlatStyle.Flat, Margin = new Padding(Theme.S(6), Theme.S(9), Theme.S(16), 0) };
            row.Controls.Add(optTemp);
            neutGrid = new FindingsGrid { Dock = DockStyle.Fill, ShowInfo = true, Filter = f => f.Selected || f.Status.Length > 0 };
            neutGrid.SelectionChangedByUser += () => { huntGrid.Grid.Invalidate(); };

            var qHead = new Panel { Dock = DockStyle.Bottom, Height = Theme.S(250), BackColor = Theme.Bg, Padding = new Padding(0, Theme.S(12), 0, 0) };
            var qRow = Row(40);
            var ql = new Label { Text = "Cuarentena y acciones registradas", Font = Theme.Semi(11f), ForeColor = Color.White, AutoSize = true, Margin = new Padding(0, Theme.S(8), Theme.S(16), 0) };
            qRow.Controls.Add(ql);
            qRow.Controls.Add(Small(G.Refresh, "Restaurar seleccionado", RestoreSelected, false));
            qRow.Controls.Add(Small(G.Folder, "Abrir carpeta", () => { Directory.CreateDirectory(Quarantine.Root); Process.Start("explorer.exe", "\"" + Quarantine.Root + "\""); }, false));
            var qb = new Panel { Dock = DockStyle.Fill, Padding = new Padding(1), BackColor = Theme.Border };
            qGrid = GridFactory.Make();
            qGrid.Columns.Add(GridFactory.Col("FECHA", 150, false));
            qGrid.Columns.Add(GridFactory.Col("TIPO", 150, false));
            qGrid.Columns.Add(GridFactory.Col("ORIGINAL", 0, true));
            qGrid.Columns.Add(GridFactory.Col("RESPALDO", 330, false));
            qb.Controls.Add(qGrid);
            qHead.Controls.Add(qb); qHead.Controls.Add(Spacer(6)); qHead.Controls.Add(qRow);
            c.Controls.Add(neutGrid); c.Controls.Add(qHead); c.Controls.Add(Spacer(10)); c.Controls.Add(row);
            return v;
        }

        // ═════════════════════ 7. LIVE MONITORING ═════════════════════
        Panel BuildMonitor()
        {
            Panel c;
            var v = View("LIVE MONITORING", "Vigila mientras Gutiti está abierto: procesos nuevos, servicios, drivers, tareas, inicio, exclusiones de Defender, Firewall, WMI y archivos neutralizados que REAPARECEN.", out c);
            var row = Row(40);
            monBtn = new FlatButton { Glyph = G.Eye, Text = "ACTIVAR MONITOREO", Primary = true, Margin = new Padding(0, 0, Theme.S(8), 0) };
            monBtn.FitWidth(); monBtn.Width += Theme.S(20);
            monBtn.Click += (s, e) => ToggleMonitor();
            row.Controls.Add(monBtn);
            row.Controls.Add(Small(G.Erase, "Limpiar alertas", () => { alerts.Clear(); alertGrid.Rows.Clear(); }, false));
            var border = new Panel { Dock = DockStyle.Fill, Padding = new Padding(1), BackColor = Theme.Border };
            alertGrid = GridFactory.Make();
            alertGrid.Columns.Add(GridFactory.Col("HORA", 90, false));
            alertGrid.Columns.Add(GridFactory.Col("NIVEL", 92, false));
            alertGrid.Columns.Add(GridFactory.Col("TIPO", 170, false));
            alertGrid.Columns.Add(GridFactory.Col("DETALLE", 0, true));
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
                if (a != null) GridDetail("Alerta · " + a.Kind, a.Text + (a.Path.Length > 0 ? "\n\nRuta: " + a.Path : ""), a.Path);
            };
            border.Controls.Add(alertGrid);
            c.Controls.Add(border); c.Controls.Add(Spacer(10)); c.Controls.Add(row);
            return v;
        }

        // ═════════════════════ 8. SECURITY REPORT ═════════════════════
        Panel BuildReport()
        {
            Panel c;
            var v = View("SECURITY REPORT", "Informe HTML en el escritorio con el sistema, cada hallazgo y su evidencia, las acciones realizadas y el registro técnico completo.", out c);
            var row = Row(66);
            row.Controls.Add(Big(G.Doc, "GENERAR INFORME", "Se guarda en el escritorio y se abre", MakeReport, true, Theme.Violet, Theme.Cyan));
            repSummary = new Label { Dock = DockStyle.Top, Height = Theme.S(260), ForeColor = Theme.Text, Font = Theme.F(10f), Padding = new Padding(0, Theme.S(16), 0, 0) };
            c.Controls.Add(repSummary); c.Controls.Add(row);
            return v;
        }

        // ═════════════════════ Infraestructura de operaciones ═════════════════════
        public void Log(string text, LogKind k)
        {
            if (IsDisposed) return;
            if (InvokeRequired) { try { BeginInvoke(new Action<string, LogKind>(Log), text, k); } catch { } return; }
            string ts = DateTime.Now.ToString("HH:mm:ss");
            logLines.Add(ts + "  " + text);
            if (con.TextLength > 400000) { con.Select(0, 100000); con.SelectedText = ""; }
            con.SelectionStart = con.TextLength; con.SelectionLength = 0;
            con.SelectionColor = Color.FromArgb(105, 98, 70); con.AppendText(ts + "  ");
            con.SelectionColor = Theme.LogColor(k); con.AppendText(text + "\n");
            con.SelectionStart = con.TextLength; con.ScrollToCaret();
        }

        void SetTask(string text, int step, int total)
        {
            if (InvokeRequired) { try { BeginInvoke(new Action<string, int, int>(SetTask), text, step, total); } catch { } return; }
            taskLbl.Text = text;
            if (total > 0) { stepLbl.Text = "Paso " + step + " / " + total; prog.SetIndeterminate(false); prog.Max = total; prog.Value = step; prog.Invalidate(); }
            else { stepLbl.Text = ""; prog.SetIndeterminate(true); }
        }

        void SetBusy(bool b, string title)
        {
            busy = b;
            foreach (var c in lockable) c.Enabled = !b;
            if (monBtn != null) monBtn.Enabled = true;
            stopBtn.Visible = b;
            if (layoutStrip != null) layoutStrip();
            if (b)
            {
                started = DateTime.Now; clock.Start(); timeLbl.Text = "00:00:00";
                taskLbl.Text = title; stepLbl.Text = ""; prog.SetIndeterminate(true);
            }
            else
            {
                clock.Stop(); prog.SetIndeterminate(false); prog.Value = prog.Max; prog.Invalidate();
                taskLbl.Text = "Listo · " + (title ?? "esperando órdenes");
                stepLbl.Text = "";
            }
        }

        /// <summary>Ejecuta el trabajo en segundo plano y SIEMPRE vuelve al hilo de la interfaz para mostrar resultados.</summary>
        void RunOp(string title, int steps, Action work, Action after)
        {
            if (busy) return;
            Shell.CancelRequested = false;
            SetBusy(true, title);
            if (steps > 1) SetTask(title, 0, steps);
            Log("══ " + title.ToUpperInvariant() + " ══", LogKind.Accent);
            Task.Run(work).ContinueWith(t =>
            {
                Action finish = () =>
                {
                    bool ok = !t.IsFaulted;
                    if (t.IsFaulted) { var ex = t.Exception.GetBaseException(); Log("Error: " + ex.Message, LogKind.Bad); }
                    var elapsed = DateTime.Now - started;
                    SetBusy(false, title + (ok ? " terminado" : " con errores") + " en " + elapsed.ToString(@"hh\:mm\:ss"));
                    if (after != null) { try { after(); } catch (Exception ex) { Log("Error: " + ex.Message, LogKind.Bad); } }
                };
                try { if (!IsDisposed) BeginInvoke(finish); } catch { }
            });
        }

        void Startup()
        {
            tray = new NotifyIcon { Icon = Icon, Text = "Antivirus Gutiti", Visible = true };
            tray.DoubleClick += (s, e) => { Show(); WindowState = FormWindowState.Normal; Activate(); };
            Log("ANTIVIRUS GUTITI v" + Version + " · GUTITI HUNTER ENGINE en línea · " + Theme.Maker, LogKind.Accent);
            Log("Regla fundamental: agresivo contra el malware, extremadamente cuidadoso con Windows.", LogKind.Dim);
            Log(Safety.IsAdmin ? "✔ Permisos de administrador concedidos" : "✖ SIN permisos de administrador: muchas revisiones y limpiezas fallarán. Ejecuta Gutiti como administrador.", Safety.IsAdmin ? LogKind.Ok : LogKind.Bad);
            header.Admin = Safety.IsAdmin; header.Invalidate();
            Task.Run(() =>
            {
                var st = Defender.Status();
                BeginInvoke(new Action(() =>
                {
                    header.Def = !st.Available ? "DEFENDER NO DISPONIBLE" : st.RealTime ? "DEFENDER ACTIVO" : "DEFENDER APAGADO";
                    header.DefColor = st.Available && st.RealTime ? Theme.Green : Theme.Red;
                    header.Invalidate();
                    if (st.Available) Log("Motor Microsoft Defender " + st.EngineVersion + " · firmas " + st.SignatureVersion + " (hace " + st.SignatureAge + " día(s))", LogKind.Normal);
                    else Log("Defender no responde: " + st.Error, LogKind.Bad);
                    Log("Paso 1 recomendado: pulsa INICIAR CACERÍA.", LogKind.Accent);
                }));
            });
            if (Defs.Loaded) Log("✔ Definiciones del Hunter Engine cargadas (versión " + Defs.Version + ")", LogKind.Ok);
            else Log("✖ No se encontró definitions\\gutiti-defs.txt junto al programa: la detección por comportamiento queda limitada.", LogKind.Bad);
            if (File.Exists(Lab.YaraExe)) Log("YARA disponible: " + Lab.YaraExe, LogKind.Ok);
        }

        // ═════════════════════ Acciones ═════════════════════
        void Hunt()
        {
            List<Finding> res = null;
            RunOp("Cacería profunda (GUTITI HUNTER)", 22, () =>
            {
                var h = new Hunter(Log, SetTask);
                res = h.Run();
            }, () =>
            {
                if (res == null) return;
                // Conservar el estado de neutralizaciones previas en elementos que siguen apareciendo
                findings = res;
                BindAll();
                Summarize();
            });
        }

        void BindAll()
        {
            huntGrid.Bind(findings); intelGrid.Bind(findings); neutGrid.Bind(findings);
            UpdateCounts();
        }

        void UpdateCounts()
        {
            for (int i = 0; i < 5; i++) stats.Counts[i] = findings.Count(f => (int)f.Severity == i && f.Status != "Neutralizado" && f.Status != "Verificado");
            stats.Neutralized = findings.Count(f => f.Status == "Neutralizado" || f.Status == "Verificado");
            stats.Invalidate();
            UpdateBadges();
        }

        void UpdateBadges()
        {
            foreach (var n in navs)
            {
                if (n.Tag2 == "hunter") n.Badge = findings.Count(f => f.Severity >= Sev.Alto && f.Status.Length == 0);
                if (n.Tag2 == "intel") n.Badge = findings.Count(f => f.Category == "Amenaza" && f.Severity >= Sev.Alto);
                if (n.Tag2 == "neutral") n.Badge = findings.Count(f => f.Selected && f.Status.Length == 0);
                if (n.Tag2 == "monitor") n.Badge = unseenAlerts;
                n.Invalidate();
            }
        }

        void Summarize()
        {
            int c = stats.Counts[4], a = stats.Counts[3], m = stats.Counts[2];
            if (c > 0) { threat.Level = "CRÍTICO"; threat.Color1 = Theme.Red; threat.Note = c + " crítico(s), " + a + " alto(s). Investiga y neutraliza lo marcado."; }
            else if (a > 0) { threat.Level = "ALTO"; threat.Color1 = Theme.Orange; threat.Note = a + " hallazgo(s) de riesgo alto que requieren acción."; }
            else if (m > 0) { threat.Level = "MODERADO"; threat.Color1 = Theme.Amber; threat.Note = m + " elemento(s) para revisar; nada crítico activo."; }
            else { threat.Level = "SIN AMENAZAS"; threat.Color1 = Theme.Green; threat.Note = "No se encontraron evidencias de amenazas activas."; }
            threat.Invalidate();
            Log(string.Format("Resultado: {0} crítico(s) · {1} alto(s) · {2} medio(s) · {3} bajo(s) · {4} informativo(s)", c, a, m, stats.Counts[1], stats.Counts[0]), c + a > 0 ? LogKind.Bad : LogKind.Ok);
            if (findings.Any(f => f.Title.Contains("REINCIDENTE"))) Log("⚠ Hay amenazas REINCIDENTES: algo las reinstala. Neutraliza las tareas/servicios/extensiones marcados y escanea los USB.", LogKind.Bad);
            if (findings.Any(f => f.Category == "Unidad" && f.Title.StartsWith("USB"))) Log("⚠ Hay memorias USB conectadas: usa DEEP SCAN → Escaneo total o escanéalas antes de volver a usarlas.", LogKind.Warn);
            if (findings.Any(f => f.Category == "Navegador" && f.Title.Contains("notificaciones"))) Log("ℹ Las ventanas de '¡virus!' en el navegador suelen ser permisos de notificación: revisa los hallazgos de Navegador.", LogKind.Normal);
            Log("Marcados para neutralizar: " + findings.Count(f => f.Selected) + " (los de nivel ALTO/CRÍTICO se marcan solos; revisa los MEDIOS).", LogKind.Accent);
        }

        void InvestigateCurrent() { InvestigateCurrent(currentView == "intel" ? intelGrid : huntGrid); }

        void InvestigateCurrent(FindingsGrid grid)
        {
            var f = grid.Current;
            if (f == null) { GDialog.Info(this, "Investigar", "Selecciona primero un hallazgo de la lista."); return; }
            string text = null;
            RunOp("Investigando: " + f.Title, 10, () =>
            {
                for (int i = 1; i <= 8; i++) SetTask("Investigación · paso " + i + " de 10", i, 10);
                text = Investigator.Investigate(f, findings);
                SetTask("Investigación lista", 10, 10);
            }, () =>
            {
                if (text == null) return;
                Log("Investigación completada: " + f.Title, LogKind.Ok);
                if (f.Fixable && f.Status.Length == 0)
                {
                    if (GDialog.Ask(this, "Investigación · " + f.Title, text, "NEUTRALIZAR", "Cerrar"))
                    {
                        var targets = new List<Finding> { f };
                        string fname = string.IsNullOrEmpty(f.Path) ? "" : Path.GetFileName(f.Path);
                        if (fname.Length > 3)
                            targets.AddRange(findings.Where(o => o != f && o.Fixable && o.FixKind != Fix.Manual && o.Status.Length == 0 &&
                                (o.Path.EndsWith(fname, StringComparison.OrdinalIgnoreCase) || o.Detail.IndexOf(fname, StringComparison.OrdinalIgnoreCase) >= 0)));
                        Neutralize(targets);
                    }
                }
                else GDialog.Info(this, "Investigación · " + f.Title, text);
            });
        }

        void NeutralizeMarked()
        {
            var sel = findings.Where(f => f.Selected && f.Status != "Neutralizado" && f.Status != "Verificado").ToList();
            if (sel.Count == 0 && !optTemp.Checked) { GDialog.Info(this, "Nada marcado", "Marca hallazgos con la casilla de la izquierda (en GUTITI HUNTER) o ejecuta una cacería primero."); return; }
            Neutralize(sel);
        }

        void Neutralize(List<Finding> sel)
        {
            sel = Neutralizer.Sort(sel.Distinct());
            var msg = "Gutiti aplicará estas " + sel.Count + " acciones:\n\n" +
                string.Join("\n", sel.Take(40).Select(f => "•  [" + Theme.SevName(f.Severity) + "] " + f.Title + "\n     → " + Investigator.Describe(f))) +
                (sel.Count > 40 ? "\n… y " + (sel.Count - 40) + " más" : "") +
                "\n\nAntes se crea un PUNTO DE RESTAURACIÓN. Los archivos van a cuarentena (" + Quarantine.Root + "), las claves y tareas se respaldan. Nada de Windows ni firmado por Microsoft se toca." +
                (optTemp.Checked ? "\nAdemás: limpieza de temporales y caché DNS." : "");
            if (!GDialog.Danger(this, "Confirmar neutralización", msg, "NEUTRALIZAR", "Cancelar")) return;
            var manual = new List<string>();
            int okCount = 0, verified = 0;
            bool needReboot = false;
            RunOp("Neutralizando amenazas", sel.Count + 3, () =>
            {
                SetTask("Creando punto de restauración", 1, sel.Count + 3);
                Neutralizer.CreateRestorePoint(Log);
                int i = 1;
                foreach (var f in sel)
                {
                    if (Shell.CancelRequested) break;
                    SetTask("Neutralizando: " + f.Title, ++i, sel.Count + 3);
                    if (Neutralizer.Apply(f, Log, manual)) okCount++;
                    if (f.FixKind == Fix.Service && f.Category == "Driver") needReboot = true;
                }
                SetTask("Re-verificando (paso 10)", sel.Count + 2, sel.Count + 3);
                Log("Re-verificación: comprobando que no queden rastros activos…", LogKind.Accent);
                foreach (var f in sel.Where(x => x.Status == "Neutralizado"))
                {
                    string m;
                    if (Investigator.Verify(f, out m)) { f.Status = "Verificado"; verified++; Log("   ✔ " + f.Title + ": " + m, LogKind.Ok); }
                    else { f.Status = "Persiste"; Log("   ⚠ " + f.Title + ": " + m, LogKind.Warn); needReboot = true; }
                }
                if (Quarantine.Entries().Any(e => e.Kind == "BORRADO-AL-REINICIAR")) needReboot = true;
                if (optTemp.Checked)
                {
                    SetTask("Limpiando temporales", sel.Count + 3, sel.Count + 3);
                    Neutralizer.CleanTemp(Log);
                    Shell.Run(Path.Combine(Environment.SystemDirectory, "ipconfig.exe"), "/flushdns");
                    Log("✔ Caché DNS vaciada", LogKind.Ok);
                }
            }, () =>
            {
                huntGrid.Refill(); intelGrid.Refill(); RefreshNeutral(); UpdateCounts();
                Log(string.Format("Neutralización: {0}/{1} acciones aplicadas · {2} verificadas sin rastros.", okCount, sel.Count, verified), LogKind.Ok);
                var sb = new System.Text.StringBuilder();
                sb.AppendLine(okCount + " de " + sel.Count + " acciones aplicadas, " + verified + " verificadas sin rastros activos.");
                if (needReboot) sb.AppendLine("\n⟳ REINICIA el PC: hay archivos/drivers bloqueados que se eliminan antes de que Windows cargue.");
                if (manual.Count > 0) { sb.AppendLine("\nPasos manuales (Gutiti no los hace solo por seguridad):"); foreach (var m in manual.Distinct()) sb.AppendLine("•  " + m); }
                sb.AppendLine("\nRecomendado: activa LIVE MONITORING y, tras reiniciar, vuelve a INICIAR CACERÍA para confirmar que nada reaparece.");
                GDialog.Info(this, "Neutralización terminada", sb.ToString());
            });
        }

        void Scan(int type)
        {
            var extra = new List<string>();
            if (type == 2)
                foreach (var d in DriveInfo.GetDrives())
                    try { if (d.IsReady && d.DriveType == DriveType.Removable) extra.Add(d.RootDirectory.FullName); } catch { }
            int steps = 2 + extra.Count + 1;
            List<Finding> res = null;
            RunOp(type == 1 ? "Escaneo rápido (Microsoft Defender)" : "Escaneo total extremo (Microsoft Defender)", steps, () =>
            {
                int i = 0;
                SetTask("Actualizando firmas", ++i, steps);
                Defender.UpdateSignatures(Log);
                SetTask(type == 1 ? "Escaneo rápido en curso…" : "Escaneo completo de todos los discos (puede tardar horas)…", ++i, steps);
                Defender.Scan(type, null, Log);
                foreach (var d in extra)
                {
                    if (Shell.CancelRequested) break;
                    SetTask("Escaneando unidad extraíble " + d, ++i, steps);
                    Log("Escaneando USB/extraíble " + d + "…", LogKind.Accent);
                    Defender.Scan(3, d, Log);
                }
                if (Shell.CancelRequested) return;
                SetTask("Correlacionando con GUTITI HUNTER", ++i, steps);
                res = new Hunter(Log, null).Run();
            }, () => { if (res != null) { findings = res; BindAll(); Summarize(); ShowView("intel"); } });
        }

        void ScanFolder()
        {
            using (var dlg = new FolderBrowserDialog { Description = "Elige la carpeta o unidad (pendrive) que Defender debe revisar", ShowNewFolderButton = false })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                string p = dlg.SelectedPath;
                RunOp("Escaneando " + p, 2, () =>
                {
                    SetTask("Actualizando firmas", 1, 2);
                    Defender.UpdateSignatures(Log);
                    SetTask("Escaneando " + p, 2, 2);
                    Defender.Scan(3, p, Log);
                }, null);
            }
        }

        void Offline()
        {
            if (!GDialog.Danger(this, "Escaneo de arranque (Defender Offline)",
                "El PC se REINICIARÁ en aproximadamente un minuto y Microsoft Defender revisará el disco ANTES de que cargue Windows (ideal para rootkits).\n\nDura unos 15 minutos y luego Windows arranca normal. Los resultados quedan en Seguridad de Windows → Historial de protección.\n\nGuarda y cierra todo antes de continuar.\n\nSi estás conectado por AnyDesk, la conexión se cortará y tendrás que volver a conectarte cuando termine.",
                "Reiniciar y escanear", "Cancelar")) return;
            RunOp("Programando Defender Offline", 1, () => Defender.StartOffline(Log), null);
        }

        void PickLabFile()
        {
            using (var dlg = new OpenFileDialog { Title = "Archivo sospechoso a analizar (no se ejecutará)", Filter = "Todos los archivos|*.*" })
                if (dlg.ShowDialog(this) == DialogResult.OK) RunLab(dlg.FileName);
        }

        void LabFromFinding(Finding f)
        {
            string p = !string.IsNullOrEmpty(f.QuarantineFile) && File.Exists(f.QuarantineFile) ? f.QuarantineFile : f.Path;
            if (string.IsNullOrEmpty(p) || !File.Exists(p)) { GDialog.Info(this, "Laboratorio", "Este hallazgo no tiene un archivo en disco para analizar."); return; }
            ShowView("lab");
            RunLab(p);
        }

        void RunLab(string path)
        {
            ShowView("lab");
            labFile = path; labRes = null;
            LabResult res = null;
            RunOp("Laboratorio forense: " + Path.GetFileName(path), 1, () => { res = Lab.Analyze(path, Log); }, () =>
            {
                if (res == null) return;
                labRes = res;
                labOut.Text = res.Report.ToString();
                int idx = labOut.Text.IndexOf("══════════ VEREDICTO");
                if (idx >= 0)
                {
                    int end = labOut.Text.IndexOf('\n', idx);
                    labOut.Select(idx, (end < 0 ? labOut.TextLength : end) - idx);
                    labOut.SelectionColor = Theme.SevColor(res.Level == Sev.Info ? Sev.Info : res.Level);
                    if (res.Level == Sev.Info) labOut.SelectionColor = Theme.Green;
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
                    "En Windows Home, la alternativa segura es subir el archivo a un sandbox en línea (por ejemplo VirusTotal o Hybrid Analysis) desde el navegador, sin ejecutarlo en este PC.");
                return;
            }
            if (!GDialog.Ask(this, "Abrir en Windows Sandbox", "Se abrirá una máquina virtual SIN internet, con la muestra en una carpeta de solo lectura. Lo que ocurra dentro se borra al cerrarla y no toca este Windows.", "Abrir Sandbox", "Cancelar")) return;
            try { string w = Lab.LaunchSandbox(labFile, labRes.Sha256); Log("Windows Sandbox iniciado (" + w + ")", LogKind.Ok); }
            catch (Exception ex) { Log("No se pudo abrir Sandbox: " + ex.Message, LogKind.Bad); }
        }

        void VirusTotal()
        {
            if (labRes == null) { GDialog.Info(this, "VirusTotal", "Primero analiza un archivo en el laboratorio."); return; }
            if (!GDialog.Ask(this, "Buscar en VirusTotal", "Se abrirá el navegador con la búsqueda del SHA256:\n" + labRes.Sha256 + "\n\nSolo se envía la huella (hash), NO el archivo.", "Abrir", "Cancelar")) return;
            Process.Start(new ProcessStartInfo("https://www.virustotal.com/gui/file/" + labRes.Sha256) { UseShellExecute = true });
        }

        void LabQuarantine()
        {
            if (labFile == null) { GDialog.Info(this, "Cuarentena", "Primero analiza un archivo."); return; }
            if (!GDialog.Danger(this, "Enviar a cuarentena", "Mover " + labFile + " a la cuarentena de Gutiti (reversible)?", "Aislar", "Cancelar")) return;
            string f = labFile;
            RunOp("Aislando archivo", 1, () => Quarantine.Put(f, Log), null);
        }

        void RefreshIntegrity()
        {
            List<Integrity.Check> res = null;
            Task.Run(() => { res = Integrity.Status(); }).ContinueWith(t => BeginInvoke(new Action(() =>
            {
                if (res == null) return;
                integGrid.Rows.Clear();
                foreach (var c in res) { int i = integGrid.Rows.Add("", c.Name, c.Value); integGrid.Rows[i].Tag = c.Ok; }
            })));
        }

        void Harden()
        {
            if (!GDialog.Ask(this, "Reforzar defensas",
                "Gutiti activará:\n•  Defender: tiempo real, comportamiento, scripts, descargas y bloqueo de software no deseado (PUA)\n•  Firewall en todos los perfiles\n•  Bloqueo de drivers vulnerables\n•  UAC (si estaba apagado)\n•  Servicio de Windows Update\n\nNo desactiva nada. Secure Boot y la protección contra alteraciones se activan a mano (te dice cómo SYSTEM INTEGRITY).",
                "Reforzar", "Cancelar")) return;
            RunOp("Reforzando defensas", 1, () => Integrity.HardenAll(Log), RefreshIntegrity);
        }

        void RefreshNeutral()
        {
            neutGrid.Refill();
            qGrid.Rows.Clear();
            foreach (var e in Quarantine.Entries().AsEnumerable().Reverse())
            {
                int i = qGrid.Rows.Add(e.Time, e.Kind, e.Original, e.Stored);
                qGrid.Rows[i].Tag = e;
            }
            UpdateBadges();
        }

        void RestoreSelected()
        {
            if (qGrid.CurrentRow == null) return;
            var e = qGrid.CurrentRow.Tag as QEntry;
            if (e == null) return;
            if (!GDialog.Danger(this, "Restaurar desde cuarentena", "Restaurar:\n" + e.Original + "\n\nSolo hazlo si estás seguro de que es legítimo (un falso positivo).", "Restaurar", "Cancelar")) return;
            RunOp("Restaurando", 1, () => Quarantine.Restore(e, Log), RefreshNeutral);
        }

        void ToggleMonitor()
        {
            if (monitor.Running)
            {
                monitor.Stop();
                monBtn.Text = "ACTIVAR MONITOREO"; header.Mon = false;
                Log("Monitoreo en vivo: detenido", LogKind.Warn);
            }
            else
            {
                monitor.Start();
                monBtn.Text = "DETENER MONITOREO"; header.Mon = true;
                Log("Monitoreo en vivo: ACTIVO. Gutiti avisará si algo intenta instalarse, reaparecer o apagar las defensas.", LogKind.Ok);
            }
            monBtn.Invalidate(); header.Invalidate();
        }

        void OnAlert(Alert a)
        {
            alerts.Add(a);
            int i = alertGrid.Rows.Add(a.Time.ToString("HH:mm:ss"), "", a.Kind, a.Text);
            alertGrid.Rows[i].Tag = a;
            alertGrid.Rows[i].Cells[3].ToolTipText = a.Text;
            alertGrid.FirstDisplayedScrollingRowIndex = i;
            Log("[MONITOR] " + a.Kind + ": " + a.Text, a.Severity >= Sev.Alto ? LogKind.Bad : a.Severity >= Sev.Medio ? LogKind.Warn : LogKind.Dim);
            if (currentView != "monitor" && a.Severity >= Sev.Medio) { unseenAlerts++; UpdateBadges(); }
            if (a.Severity >= Sev.Alto && tray != null)
                tray.ShowBalloonTip(6000, "Gutiti · " + a.Kind, a.Text.Length > 200 ? a.Text.Substring(0, 200) + "…" : a.Text, a.Severity >= Sev.Critico ? ToolTipIcon.Error : ToolTipIcon.Warning);
        }

        void GridDetail(string title, string text, string path)
        {
            if (!string.IsNullOrEmpty(path) && File.Exists(path))
            {
                if (GDialog.Ask(this, title, text, "Analizar en laboratorio", "Cerrar")) RunLab(path);
            }
            else GDialog.Info(this, title, text);
        }

        void MakeReport()
        {
            try
            {
                string f = Report.Save(findings, alerts, logLines);
                Log("✔ Informe guardado: " + f, LogKind.Ok);
                Process.Start(new ProcessStartInfo(f) { UseShellExecute = true });
            }
            catch (Exception ex) { Log("No se pudo generar el informe: " + ex.Message, LogKind.Bad); }
        }

        void UpdateReportSummary()
        {
            if (findings.Count == 0) { repSummary.Text = "Aún no hay datos. Ejecuta una cacería en GUTITI HUNTER para que el informe tenga contenido."; return; }
            repSummary.Text =
                "Última cacería: " + Hunter.LastRun.ToString("dd/MM/yyyy HH:mm") + "\n\n" +
                string.Join("\n", Hunter.SystemInfo.Take(6)) + "\n\n" +
                "Hallazgos: " + findings.Count + "  ·  críticos " + findings.Count(f => f.Severity == Sev.Critico) + "  ·  altos " + findings.Count(f => f.Severity == Sev.Alto) +
                "  ·  neutralizados " + findings.Count(f => f.Status == "Neutralizado" || f.Status == "Verificado") + "\n" +
                "Alertas del monitor: " + alerts.Count + "  ·  Acciones en cuarentena: " + Quarantine.Entries().Count;
        }
    }

    // ═════════════════════ Cabecera ═════════════════════
    class Header : Smooth
    {
        readonly MainForm form;
        readonly Bitmap logo;
        public bool Admin, Mon;
        public string Def = "DEFENDER …";
        public Color DefColor = Theme.Dim;
        readonly WinBtn bMin, bMax, bClose;
        readonly Font fSmall = Theme.Semi(8f), fChip = Theme.Semi(7.75f), fSub = Theme.F(8.5f);

        [DllImport("user32.dll")] static extern bool ReleaseCapture();
        [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr h, int msg, int w, int l);

        public Header(MainForm f)
        {
            form = f;
            logo = GutitiLogo.Render(Theme.S(54));
            bMin = new WinBtn(G.Min, false); bMax = new WinBtn(G.Max, false); bClose = new WinBtn(G.Close, true);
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
            int x0 = Theme.S(16);
            g.DrawImage(logo, x0, (Height - logo.Height) / 2);
            float tx = x0 + logo.Width + Theme.S(12);
            using (var b = new SolidBrush(Theme.Dim)) g.DrawString("A N T I V I R U S", fSmall, b, tx + Theme.S(2), Theme.S(14));
            float em = 23f * g.DpiY / 72f;
            using (var path = new GraphicsPath())
            {
                path.AddString("GUTITI", new FontFamily("Segoe UI"), (int)FontStyle.Bold, em, new PointF(tx, Theme.S(26)), StringFormat.GenericTypographic);
                var bounds = path.GetBounds();
                using (var glow = new Pen(Color.FromArgb(40, Theme.Cyan), Theme.S(4)) { LineJoin = LineJoin.Round }) g.DrawPath(glow, path);
                using (var br = new LinearGradientBrush(new RectangleF(bounds.X - 1, bounds.Y - 1, bounds.Width + 2, bounds.Height + 2), Theme.Violet, Color.FromArgb(255, 241, 150), 0f)) g.FillPath(br, path);
                float px = bounds.Right + Theme.S(14);
                var pill = new RectangleF(px, Theme.S(32), Theme.S(118), Theme.S(22));
                using (var p = Theme.Round(pill, Theme.S(11)))
                {
                    using (var b = new SolidBrush(Color.FromArgb(40, Theme.Purple))) g.FillPath(b, p);
                    using (var pen = new Pen(Color.FromArgb(150, Theme.Violet))) g.DrawPath(pen, p);
                }
                using (var b = new SolidBrush(Theme.Violet)) g.DrawString("HUNTER ENGINE", fChip, b, pill, new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center });
                using (var b = new SolidBrush(Theme.Dim)) g.DrawString("Centro de operaciones de ciberseguridad  ·  " + Theme.Maker, fSub, b, pill.Right + Theme.S(12), Theme.S(35));
            }
            // Chips de estado
            float cx = Width - Theme.S(150) - Theme.S(12);
            cx = Chip(g, cx, Mon ? "MONITOR ACTIVO" : "MONITOR APAGADO", Mon ? Theme.Cyan : Theme.Slate);
            cx = Chip(g, cx, Def, DefColor);
            Chip(g, cx, Admin ? "ADMINISTRADOR" : "SIN ADMIN", Admin ? Theme.Green : Theme.Red);
            using (var b = new LinearGradientBrush(new RectangleF(0, Height - 2, Width, 2), Color.FromArgb(0, Theme.Violet), Color.FromArgb(0, Theme.Cyan), 0f))
            {
                var cb = new ColorBlend(3) { Colors = new[] { Color.FromArgb(0, Theme.Violet), Color.FromArgb(120, Theme.Violet), Color.FromArgb(0, Theme.Cyan) }, Positions = new[] { 0f, 0.35f, 1f } };
                b.InterpolationColors = cb;
                g.FillRectangle(b, 0, Height - 1, Width, 1);
            }
        }

        float Chip(Graphics g, float right, string text, Color c)
        {
            var sz = g.MeasureString(text, fChip);
            float w = sz.Width + Theme.S(28);
            var r = new RectangleF(right - w, Theme.S(44), w, Theme.S(24));
            using (var p = Theme.Round(r, Theme.S(12)))
            {
                using (var b = new SolidBrush(Color.FromArgb(30, c))) g.FillPath(b, p);
                using (var pen = new Pen(Color.FromArgb(140, c))) g.DrawPath(pen, p);
            }
            using (var b = new SolidBrush(c)) g.FillEllipse(b, r.X + Theme.S(10), r.Y + r.Height / 2 - Theme.S(3), Theme.S(6), Theme.S(6));
            using (var b = new SolidBrush(c)) g.DrawString(text, fChip, b, r.X + Theme.S(20), r.Y + (r.Height - sz.Height) / 2 + 1);
            return r.X - Theme.S(8);
        }
    }

    class WinBtn : Smooth
    {
        readonly string glyph; readonly bool close; bool hover;
        readonly Font f = Theme.Icon(8.5f);
        public WinBtn(string glyph, bool close) { this.glyph = glyph; this.close = close; }
        protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.HQ(g);
            g.Clear(hover ? (close ? Color.FromArgb(196, 43, 28) : Theme.Panel2) : Theme.Bg);
            using (var b = new SolidBrush(hover ? Color.White : Theme.Dim))
                g.DrawString(glyph, f, b, ClientRectangle, new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center });
        }
    }
}
