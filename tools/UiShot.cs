using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Reflection;
using System.Windows.Forms;

// Herramienta de desarrollo: abre la ventana real fuera de pantalla, hace una revisión rápida y guarda
// una captura PNG de cada pantalla en la carpeta indicada (por defecto obj\shots). Sirve para revisar el diseño.
static class UiShot
{
    [STAThread]
    static void Main(string[] args)
    {
        string dir = args.Length > 0 ? args[0] : Path.Combine("obj", "shots");
        bool scan = !(args.Length > 1 && args[1] == "noscan");
        Directory.CreateDirectory(dir);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Gutiti.Theme.Init();
        Gutiti.Defs.Load();
        Gutiti.Settings.Current.InstallPromptDismissed = true; // solo en memoria: sin diálogo de instalación
        var f = new Gutiti.MainForm();
        f.StartPosition = FormStartPosition.Manual;
        f.Location = new Point(-4000, 100);
        f.Size = new Size(Gutiti.Theme.S(1120), Gutiti.Theme.S(740));
        f.Show();
        Pump(2500);
        var t = typeof(Gutiti.MainForm);
        var show = t.GetMethod("ShowView", BindingFlags.NonPublic | BindingFlags.Instance);
        Save(f, Path.Combine(dir, "1_home_before.png"));
        if (scan)
        {
            t.GetMethod("Hunt", BindingFlags.NonPublic | BindingFlags.Instance).Invoke(f, new object[] { false });
            Pump(2500);
            Save(f, Path.Combine(dir, "2_home_busy.png"));
            var busy = t.GetField("busy", BindingFlags.NonPublic | BindingFlags.Instance);
            var end = DateTime.Now.AddSeconds(180);
            while ((bool)busy.GetValue(f) && DateTime.Now < end) Pump(200);
            Pump(1500);
        }
        foreach (var v in new[] { "scan", "home", "protect", "quarantine", "history", "settings", "about" })
        {
            show.Invoke(f, new object[] { v });
            Pump(v == "protect" ? 5000 : 900);
            Save(f, Path.Combine(dir, "3_" + v + ".png"));
        }
        Environment.Exit(0);
    }

    static void Pump(int ms)
    {
        var until = DateTime.Now.AddMilliseconds(ms);
        while (DateTime.Now < until) { Application.DoEvents(); System.Threading.Thread.Sleep(15); }
    }

    static void Save(Form f, string path)
    {
        using (var bmp = new Bitmap(f.Width, f.Height))
        {
            f.DrawToBitmap(bmp, new Rectangle(0, 0, f.Width, f.Height));
            bmp.Save(path, ImageFormat.Png);
        }
        Console.WriteLine("saved " + path);
    }
}
