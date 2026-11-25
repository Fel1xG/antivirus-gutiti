namespace Gutiti
{
    public enum Sev { Info = 0, Bajo = 1, Medio = 2, Alto = 3, Critico = 4 }

    public enum Fix
    {
        None, Manual, RegValue, RegKey, RegSet, File, Task, Service, Wmi, Process,
        Hosts, Proxy, DefExclusion, DefThreat, DefEnable, Shortcut, Uninstall, Dns, Unhide
    }

    public enum LogKind { Normal, Ok, Warn, Bad, Accent, Dim }

    public class Finding
    {
        public Sev Severity;
        public string Category = "";
        public string Title = "";
        public string Detail = "";
        public string Path = "";
        public Fix FixKind;
        public string[] Data = new string[0];
        public string QuarantineFile;
        public string Manual;
        public bool Selected;
        public string Status = "";

        public bool Fixable { get { return FixKind != Fix.None; } }
    }
}
