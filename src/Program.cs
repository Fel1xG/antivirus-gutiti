using System;
using System.IO;
using System.Threading;
using System.Windows.Forms;

[assembly: System.Reflection.AssemblyTitle("Antivirus Gutiti")]
[assembly: System.Reflection.AssemblyDescription("Antivirus Gutiti - Hunter Engine")]
[assembly: System.Reflection.AssemblyProduct("Antivirus Gutiti")]
[assembly: System.Reflection.AssemblyCompany("LM LaborSoft SpA")]
[assembly: System.Reflection.AssemblyCopyright("© 2026 LM LaborSoft SpA · MIT License")]
[assembly: System.Reflection.AssemblyVersion("2.0.0.0")]
[assembly: System.Reflection.AssemblyFileVersion("2.0.0.0")]

namespace Gutiti
{
    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            bool created;
            using (var mutex = new Mutex(true, "Global\\AntivirusGutiti_SingleInstance", out created))
            {
                if (!created) { MessageBox.Show("Antivirus Gutiti ya está abierto.", "Antivirus Gutiti"); return; }
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
                Application.ThreadException += (s, e) => Crash(e.Exception);
                AppDomain.CurrentDomain.UnhandledException += (s, e) => Crash(e.ExceptionObject as Exception);
                Theme.Init();
                Defs.Load();
                Application.Run(new MainForm());
            }
        }

        static void Crash(Exception ex)
        {
            try
            {
                string f = Path.Combine(Path.GetTempPath(), "gutiti_error.log");
                File.AppendAllText(f, DateTime.Now + "\r\n" + ex + "\r\n\r\n");
            }
            catch { }
        }
    }
}
