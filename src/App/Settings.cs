using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;

namespace Gutiti
{
    /// <summary>
    /// Carpeta de datos de Gutiti: %ProgramData%\Gutiti.
    /// Administradores y SYSTEM pueden escribir; los usuarios solo leer. Así ningún programa sin permisos
    /// puede cambiar la configuración del antivirus (por ejemplo, apagar la vigilancia).
    /// </summary>
    static class AppStore
    {
        public static readonly string Root = Path.Combine(PathUtil.ProgramData, "Gutiti");
        static bool secured;

        public static void Ensure()
        {
            Directory.CreateDirectory(Root);
            if (secured || !Safety.IsAdmin) return;
            try
            {
                var sec = new DirectorySecurity();
                sec.SetAccessRuleProtection(true, false);
                var inh = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
                sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
                sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, inh, PropagationFlags.None, AccessControlType.Allow));
                sec.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
                Directory.SetAccessControl(Root, sec);
                secured = true;
            }
            catch { }
        }

        public static string FilePath(string name) { return Path.Combine(Root, name); }

        public static T Load<T>(string name) where T : class, new()
        {
            try
            {
                string f = FilePath(name);
                if (File.Exists(f)) return new JavaScriptSerializer().Deserialize<T>(File.ReadAllText(f, Encoding.UTF8)) ?? new T();
            }
            catch { }
            return new T();
        }

        public static bool Save<T>(string name, T value)
        {
            try
            {
                Ensure();
                string f = FilePath(name), tmp = f + ".tmp";
                File.WriteAllText(tmp, new JavaScriptSerializer().Serialize(value), Encoding.UTF8);
                if (File.Exists(f)) File.Replace(tmp, f, null); else File.Move(tmp, f);
                return true;
            }
            catch { return false; }
        }
    }

    public enum ScanSchedule { Off = 0, Daily = 1, Weekly = 2 }
    public enum NotifyLevel { All = 0, Important = 1, None = 2 }

    /// <summary>Preferencias de la persona. Se guardan en %ProgramData%\Gutiti\settings.json.</summary>
    public class Settings
    {
        public bool MonitorOnStart = true;      // vigilancia en tiempo real al abrir
        public bool CloseToTray = true;         // al cerrar la ventana, Gutiti sigue protegiendo desde la bandeja
        public ScanSchedule Schedule = ScanSchedule.Weekly;
        public int ScheduleHour = 13;           // hora de la revisión programada
        public DateTime LastScheduled = DateTime.MinValue;
        public NotifyLevel Notify = NotifyLevel.Important;
        public bool Advanced = false;           // muestra las herramientas técnicas
        public bool CleanTempOnFix = false;
        public bool ShowDetails = false;        // registro técnico visible
        public bool InstallPromptDismissed = false; // la persona eligió "Ahora no" al ofrecer la instalación

        static Settings current;
        public static Settings Current { get { if (current == null) current = AppStore.Load<Settings>("settings.json"); return current; } }
        public static void SaveCurrent() { AppStore.Save("settings.json", Current); }

        public DateTime NextScheduled()
        {
            if (Schedule == ScanSchedule.Off) return DateTime.MaxValue;
            var days = Schedule == ScanSchedule.Daily ? 1 : 7;
            if (LastScheduled == DateTime.MinValue) return DateTime.Today.AddHours(ScheduleHour) < DateTime.Now ? DateTime.Now.AddMinutes(10) : DateTime.Today.AddHours(ScheduleHour);
            return LastScheduled.Date.AddDays(days).AddHours(ScheduleHour);
        }
    }

    /// <summary>Una entrada del historial: qué se revisó o hizo, cuándo y con qué resultado.</summary>
    public class HistoryEntry
    {
        public DateTime Time = DateTime.Now;
        public string Kind = "";     // Revisión rápida, Revisión completa, Solución, Alerta…
        public string Result = "";   // texto en palabras simples
        public int Dangerous, Suspicious, Fixed;
        public bool Scheduled;
    }

    static class History
    {
        const string FileName = "history.json";
        static List<HistoryEntry> items;

        public static List<HistoryEntry> Items
        {
            get
            {
                if (items == null) items = AppStore.Load<List<HistoryEntry>>(FileName);
                return items;
            }
        }

        public static void Add(HistoryEntry e)
        {
            lock (Items)
            {
                Items.Add(e);
                if (Items.Count > 200) Items.RemoveRange(0, Items.Count - 200);
                AppStore.Save(FileName, Items);
            }
        }

        public static HistoryEntry LastScan
        {
            get { lock (Items) return Items.Where(x => x.Kind.StartsWith("Revisión")).OrderByDescending(x => x.Time).FirstOrDefault(); }
        }
    }
}
