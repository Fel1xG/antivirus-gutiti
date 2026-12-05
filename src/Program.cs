using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Forms;

[assembly: System.Reflection.AssemblyTitle("Antivirus Gutiti")]
[assembly: System.Reflection.AssemblyDescription("Antivirus Gutiti - antivirus gratuito y de código abierto. Creado y desarrollado por Fel1xG.")]
[assembly: System.Reflection.AssemblyProduct("Antivirus Gutiti")]
[assembly: System.Reflection.AssemblyCompany("Fel1xG")]
[assembly: System.Reflection.AssemblyCopyright("© 2026 Fel1xG · Creado y desarrollado por Fel1xG · MIT License")]
[assembly: System.Reflection.AssemblyVersion("3.0.2.0")]
[assembly: System.Reflection.AssemblyFileVersion("3.0.2.0")]
[assembly: System.Reflection.AssemblyInformationalVersion("3.0.2")]

namespace Gutiti
{
    static class Program
    {

        [STAThread]
        static void Main(string[] args)
        {
            bool tray = args.Any(a => a.Equals("--tray", StringComparison.OrdinalIgnoreCase));
            bool uninstall = args.Any(a => a.Equals("--uninstall", StringComparison.OrdinalIgnoreCase));
            bool afterInstall = args.Any(a => a.Equals("--after-install", StringComparison.OrdinalIgnoreCase));

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Theme.Init();

            if (uninstall) { RunUninstall(); return; }

            bool created;
            using (var mutex = new Mutex(true, "Global\\AntivirusGutiti_SingleInstance", out created))
            {
                // Recién instalado: la copia anterior puede estar terminando; se espera un momento.
                if (!created && afterInstall) created = WaitMutex(mutex, 8000);
                // Esta copia es una versión MÁS NUEVA que la instalada (que está abierta en la bandeja): se le pide
                // cerrarse para poder ofrecer la actualización. Si es la misma versión o más vieja, solo se muestra la abierta.
                if (!created && !Installer.IsInstalled && NewerThanInstalled())
                {
                    try { using (var ev = EventWaitHandle.OpenExisting(AppInfo.ExitEventName)) ev.Set(); } catch { }
                    created = WaitMutex(mutex, 10000);
                }
                if (!created)
                {
                    // Ya está abierto (quizás en la bandeja): se le pide que se muestre.
                    try { using (var ev = EventWaitHandle.OpenExisting(AppInfo.ShowEventName)) ev.Set(); }
                    catch { MessageBox.Show("Antivirus Gutiti ya está abierto.", "Antivirus Gutiti"); }
                    return;
                }
                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
                Application.ThreadException += (s, e) => Crash(e.Exception, true);
                AppDomain.CurrentDomain.UnhandledException += (s, e) => Crash(e.ExceptionObject as Exception, false);
                AppStore.Ensure();
                Defs.Load();
                Application.Run(new MainForm(tray));
                try { mutex.ReleaseMutex(); } catch { }
            }
        }

        static bool NewerThanInstalled()
        {
            try
            {
                if (!Installer.ExistsInstalled) return false;
                var installed = new Version(System.Diagnostics.FileVersionInfo.GetVersionInfo(Installer.InstalledExe).FileVersion);
                return new Version(AppInfo.Version) > new Version(installed.Major, installed.Minor, Math.Max(0, installed.Build));
            }
            catch { return false; }
        }

        static bool WaitMutex(Mutex m, int ms)
        {
            try { return m.WaitOne(ms); }
            catch (AbandonedMutexException) { return true; }
        }

        static void RunUninstall()
        {
            var r = MessageBox.Show("¿Desinstalar Antivirus Gutiti?\n\nLa cuarentena (archivos aislados) se conserva por si necesitas restaurar algo.",
                "Desinstalar Antivirus Gutiti", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (r != DialogResult.Yes) return;
            // Si está abierto en la bandeja, se le pide cerrarse.
            try { using (var ev = EventWaitHandle.OpenExisting(AppInfo.ExitEventName)) ev.Set(); Thread.Sleep(1500); } catch { }
            var log = new System.Text.StringBuilder();
            try { Installer.Uninstall(true, (s, k) => log.AppendLine(s)); }
            catch (Exception ex) { log.AppendLine("Error: " + ex.Message); }
            MessageBox.Show(log.ToString(), "Antivirus Gutiti", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        static void Crash(Exception ex, bool uiThread)
        {
            try
            {
                AppStore.Ensure();
                string f = AppStore.FilePath("error.log");
                File.AppendAllText(f, DateTime.Now + "\r\n" + ex + "\r\n\r\n");
            }
            catch { }
            if (uiThread)
                try { MessageBox.Show("Ocurrió un error inesperado y Gutiti lo registró.\n\n" + (ex == null ? "" : ex.Message) + "\n\nPuedes seguir usando el programa. Si se repite, reinícialo.", "Antivirus Gutiti", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
                catch { }
        }
    }
}
