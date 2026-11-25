using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Reflection;
using System.Windows.Forms;

// Captura de la interfaz real (para revisiÃ³n de diseÃ±o): abre la ventana fuera de pantalla, ejecuta una cacerÃ­a y guarda PNGs.
static class UiShot
{
    [STAThread]
    static void Main(string[] args)
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Gutiti.Theme.Init();
        Gutiti.Defs.Load();
        var f = new Gutiti.MainForm();
        f.StartPosition = FormStartPosition.Manual;
        f.Location = new Point(-4000, 100);
        f.Size = new Size(Gutiti.Theme.S(1320), Gutiti.Theme.S(860));
        f.Show();
        Pump(1500);
        var t = typeof(Gutiti.MainForm);
        if (args.Length > 2 && args[2] == "idle") { Save(f, args[0]); Environment.Exit(0); }
        t.GetMethod("Hunt", BindingFlags.NonPublic | BindingFlags.Instance).Invoke(f, null);
        var busy = t.GetField("busy", BindingFlags.NonPublic | BindingFlags.Instance);
        var end = DateTime.Now.AddSeconds(150);
        Pump(500);
        while ((bool)busy.GetValue(f) && DateTime.Now < end) Pump(200);
        Pump(3000);
        System.IO.File.AppendAllText("obj\\uidiag.txt", "ctx=" + (System.Threading.SynchronizationContext.Current == null ? "null" : System.Threading.SynchronizationContext.Current.GetType().Name) + " findings=" + ((System.Collections.IList)t.GetField("findings", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(f)).Count + "\r\n");
        foreach (var mn in new[] { "BindAll", "Summarize" })
        {
            try { t.GetMethod(mn, BindingFlags.NonPublic | BindingFlags.Instance).Invoke(f, null); System.IO.File.AppendAllText("obj\\uidiag.txt", mn + " OK\r\n"); }
            catch (Exception ex) { System.IO.File.AppendAllText("obj\\uidiag.txt", mn + " FAIL " + (ex.InnerException ?? ex) + "\r\n"); }
        }
        var ll = (System.Collections.Generic.List<string>)t.GetField("logLines", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(f); System.IO.File.WriteAllLines("obj\\uilog.txt", ll);
        Save(f, args.Length > 0 ? args[0] : "shot_hunter.png");
        var show = t.GetMethod("ShowView", BindingFlags.NonPublic | BindingFlags.Instance);
        show.Invoke(f, new object[] { "integrity" });
        Pump(4000);
        Save(f, args.Length > 1 ? args[1] : "shot_integrity.png");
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

