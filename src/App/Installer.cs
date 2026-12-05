using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security;
using System.Text;
using Microsoft.Win32;

namespace Gutiti
{
    static class AppInfo
    {
        public const string Name = "Antivirus Gutiti";
        public const string Version = "3.0.2";
        public const string Author = "Fel1xG";
        public const string Repo = "https://github.com/Fel1xG/antivirus-gutiti";
        public const string ExeName = "AntivirusGutiti.exe";
        public const string ShowEventName = @"Global\AntivirusGutiti_Show";
        public const string ExitEventName = @"Global\AntivirusGutiti_Exit";
    }

    /// <summary>
    /// Instalación sin herramientas externas: el mismo .exe se copia a Archivos de programa, aparece en
    /// Configuración → Aplicaciones (para desinstalarlo), en el menú Inicio, y arranca con Windows en la bandeja.
    /// Instalarlo en Archivos de programa también es más seguro: un programa sin permisos no puede reemplazar
    /// sus archivos (en Descargas, sí podría).
    /// </summary>
    static class Installer
    {
        public static readonly string InstallDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Gutiti");
        public static string InstalledExe { get { return Path.Combine(InstallDir, AppInfo.ExeName); } }
        static string CurrentExe { get { return Assembly.GetExecutingAssembly().Location; } }
        const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AntivirusGutiti";
        const string TaskName = @"\Gutiti\Antivirus Gutiti";
        static string StartMenuLink { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), AppInfo.Name + ".lnk"); } }

        public static bool IsInstalled
        {
            get
            {
                try { return string.Equals(Path.GetFullPath(CurrentExe), Path.GetFullPath(InstalledExe), StringComparison.OrdinalIgnoreCase); }
                catch { return false; }
            }
        }

        public static bool ExistsInstalled { get { return File.Exists(InstalledExe); } }

        static string Sys(string exe) { return Path.Combine(Environment.SystemDirectory, exe); }

        public static void Install(Action<string, LogKind> log)
        {
            // 1. Archivos
            Directory.CreateDirectory(InstallDir);
            string from = Path.GetDirectoryName(CurrentExe);
            if (!IsInstalled)
            {
                // La versión anterior puede estar terminando de cerrarse: se reintenta unos segundos si el archivo sigue en uso.
                for (int i = 0; ; i++)
                {
                    try { File.Copy(CurrentExe, InstalledExe, true); break; }
                    catch (IOException) { if (i >= 20) throw; System.Threading.Thread.Sleep(500); }
                    catch (UnauthorizedAccessException) { if (i >= 20) throw; System.Threading.Thread.Sleep(500); }
                }
                string defsFrom = Path.Combine(from, "definitions"), defsTo = Path.Combine(InstallDir, "definitions");
                if (Directory.Exists(defsFrom))
                {
                    Directory.CreateDirectory(defsTo);
                    foreach (var f in Directory.GetFiles(defsFrom)) File.Copy(f, Path.Combine(defsTo, Path.GetFileName(f)), true);
                }
                string lic = Path.Combine(from, "LICENSE");
                if (File.Exists(lic)) File.Copy(lic, Path.Combine(InstallDir, "LICENSE"), true);
            }
            log("✔ Archivos copiados a " + InstallDir, LogKind.Ok);

            // 2. Configuración → Aplicaciones
            using (var k = Registry.LocalMachine.CreateSubKey(UninstallKey))
            {
                k.SetValue("DisplayName", AppInfo.Name);
                k.SetValue("DisplayVersion", AppInfo.Version);
                k.SetValue("Publisher", AppInfo.Author);
                k.SetValue("DisplayIcon", InstalledExe);
                k.SetValue("InstallLocation", InstallDir);
                k.SetValue("UninstallString", "\"" + InstalledExe + "\" --uninstall");
                k.SetValue("URLInfoAbout", AppInfo.Repo);
                k.SetValue("HelpLink", AppInfo.Repo + "/issues");
                k.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd"));
                k.SetValue("NoModify", 1, RegistryValueKind.DWord);
                k.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                try { k.SetValue("EstimatedSize", (int)(new FileInfo(InstalledExe).Length / 1024) + 64, RegistryValueKind.DWord); } catch { }
            }
            log("✔ Registrado en Configuración → Aplicaciones", LogKind.Ok);

            // 3. Menú Inicio
            try { CreateShortcut(StartMenuLink, InstalledExe, "", "Antivirus gratuito y de código abierto, creado por Fel1xG"); log("✔ Acceso directo en el menú Inicio", LogKind.Ok); }
            catch (Exception ex) { log("No se pudo crear el acceso del menú Inicio: " + ex.Message, LogKind.Warn); }

            // 4. Inicio con Windows (en la bandeja, sin pedir permisos cada vez)
            SetAutostart(true, log);
        }

        /// <summary>
        /// Tarea programada al iniciar sesión con "privilegios más altos": Windows abre Gutiti en la bandeja sin la
        /// ventana de permisos (UAC). Es el mecanismo recomendado para programas que necesitan ser administrador.
        /// </summary>
        public static bool SetAutostart(bool on, Action<string, LogKind> log)
        {
            if (!on)
            {
                int r = Shell.Run(Sys("schtasks.exe"), "/Delete /TN \"" + TaskName + "\" /F");
                log(r == 0 ? "✔ Gutiti ya no arranca con Windows" : "Inicio con Windows: no había tarea que quitar", LogKind.Ok);
                return true;
            }
            string exe = File.Exists(InstalledExe) ? InstalledExe : CurrentExe;
            string xml =
"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" +
"<Task version=\"1.3\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n" +
"  <RegistrationInfo><Author>" + AppInfo.Author + "</Author><Description>Antivirus Gutiti: vigilancia en segundo plano desde la bandeja del sistema.</Description><URI>" + TaskName + "</URI></RegistrationInfo>\r\n" +
"  <Triggers><LogonTrigger><Enabled>true</Enabled><Delay>PT20S</Delay></LogonTrigger></Triggers>\r\n" +
"  <Principals><Principal id=\"Author\"><GroupId>S-1-5-32-545</GroupId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n" +
"  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>" +
"<AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>true</StartWhenAvailable><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>7</Priority></Settings>\r\n" +
"  <Actions Context=\"Author\"><Exec><Command>" + SecurityElement.Escape(exe) + "</Command><Arguments>--tray</Arguments></Exec></Actions>\r\n" +
"</Task>\r\n";
            AppStore.Ensure();
            string tmp = AppStore.FilePath("autostart.xml");
            File.WriteAllText(tmp, xml, Encoding.Unicode);
            int rc = Shell.Run(Sys("schtasks.exe"), "/Create /TN \"" + TaskName + "\" /XML \"" + tmp + "\" /F");
            try { File.Delete(tmp); } catch { }
            if (rc == 0) log("✔ Gutiti arrancará con Windows (en la bandeja)", LogKind.Ok);
            else log("No se pudo programar el inicio con Windows (schtasks " + rc + ")", LogKind.Warn);
            return rc == 0;
        }

        public static bool AutostartEnabled
        {
            get { return Shell.Run(Sys("schtasks.exe"), "/Query /TN \"" + TaskName + "\"") == 0; }
        }

        public static void Uninstall(bool keepData, Action<string, LogKind> log)
        {
            SetAutostart(false, log);
            try { Registry.LocalMachine.DeleteSubKeyTree(UninstallKey, false); } catch { }
            try { if (File.Exists(StartMenuLink)) File.Delete(StartMenuLink); } catch { }
            if (!keepData)
                try { foreach (var f in new[] { "settings.json", "history.json" }) { string p = AppStore.FilePath(f); if (File.Exists(p)) File.Delete(p); } } catch { }
            // Los archivos del programa se borran cuando este proceso termina (no puede borrarse a sí mismo en uso).
            if (Directory.Exists(InstallDir))
            {
                string cmd = "/c ping 127.0.0.1 -n 4 >nul & rmdir /s /q \"" + InstallDir + "\"";
                Process.Start(new ProcessStartInfo(Sys("cmd.exe"), cmd) { CreateNoWindow = true, UseShellExecute = false, WorkingDirectory = Path.GetTempPath() });
            }
            log("✔ Gutiti desinstalado" + (keepData ? " (la cuarentena se conserva en " + Quarantine.Root + ")" : ""), LogKind.Ok);
        }

        static void CreateShortcut(string lnk, string target, string args, string desc)
        {
            Exception err = null;
            Shell.RunSta(() =>
            {
                try
                {
                    Type t = Type.GetTypeFromProgID("WScript.Shell");
                    object sh = Activator.CreateInstance(t);
                    object l = t.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, sh, new object[] { lnk });
                    var lt = l.GetType();
                    lt.InvokeMember("TargetPath", BindingFlags.SetProperty, null, l, new object[] { target });
                    lt.InvokeMember("Arguments", BindingFlags.SetProperty, null, l, new object[] { args });
                    lt.InvokeMember("Description", BindingFlags.SetProperty, null, l, new object[] { desc });
                    lt.InvokeMember("IconLocation", BindingFlags.SetProperty, null, l, new object[] { target + ",0" });
                    lt.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, l, new object[] { Path.GetDirectoryName(target) });
                    lt.InvokeMember("Save", BindingFlags.InvokeMethod, null, l, null);
                }
                catch (Exception ex) { err = ex; }
            });
            if (err != null) throw err;
        }
    }
}
