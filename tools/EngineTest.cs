using System;
using System.Diagnostics;
using System.IO;
using System.Linq;

// Prueba de humo del motor (sin interfaz): cacería completa, laboratorio e investigación. No modifica nada.
static class EngineTest
{
    static void Main(string[] args)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        Gutiti.Theme.Init();
        Gutiti.Defs.Load();
        Console.WriteLine("Definiciones cargadas: " + Gutiti.Defs.Loaded + " v" + Gutiti.Defs.Version + " · admin=" + Gutiti.Safety.IsAdmin);
        var sw = Stopwatch.StartNew();
        var h = new Gutiti.Hunter((s, k) => { if (k != Gutiti.LogKind.Dim || s.Contains("error")) Console.WriteLine(s); }, null);
        var list = h.Run();
        Console.WriteLine("\n=== CACERÍA: " + list.Count + " hallazgos en " + sw.Elapsed.TotalSeconds.ToString("0.0") + "s ===");
        foreach (Gutiti.Sev s in Enum.GetValues(typeof(Gutiti.Sev))) Console.WriteLine("  " + s + ": " + list.Count(f => f.Severity == s));
        Console.WriteLine("\n--- Top 25 ---");
        foreach (var f in list.OrderByDescending(f => f.Severity).Take(25))
            Console.WriteLine("[" + f.Severity + "] " + f.Category + " | " + f.Title + " | fix=" + f.FixKind + " | " + f.Detail.Split('\n')[0]);
        Console.WriteLine("\n--- Categorías ---");
        foreach (var g in list.GroupBy(f => f.Category).OrderByDescending(g => g.Count())) Console.WriteLine("  " + g.Key + ": " + g.Count());

        string sample = args.Length > 0 ? args[0] : Path.Combine(Environment.SystemDirectory, "notepad.exe");
        Console.WriteLine("\n=== LABORATORIO: " + sample + " ===");
        var r = Gutiti.Lab.Analyze(sample, (s, k) => { });
        Console.WriteLine(r.Report.ToString());

        var target = list.OrderByDescending(f => f.Severity).FirstOrDefault(f => !string.IsNullOrEmpty(f.Path));
        if (target != null)
        {
            Console.WriteLine("\n=== INVESTIGACIÓN: " + target.Title + " ===");
            Console.WriteLine(Gutiti.Investigator.Investigate(target, list));
        }
        Console.WriteLine("\n=== INTEGRIDAD ===");
        foreach (var c in Gutiti.Integrity.Status()) Console.WriteLine((c.Ok ? "  OK      " : "  REVISAR ") + c.Name + ": " + c.Value);
    }
}
