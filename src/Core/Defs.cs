using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace Gutiti
{
    /// <summary>
    /// Definiciones de amenazas (indicadores, software no deseado, patrones de IOC, puertos, etc.).
    /// Viven en definitions\gutiti-defs.txt, separadas del motor, para poder actualizarlas sin recompilar.
    /// </summary>
    static class Defs
    {
        static Dictionary<string, List<string>> data;
        public static string FilePath { get { return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"definitions\gutiti-defs.txt"); } }
        public static bool Loaded { get { return data != null && data.Count > 0; } }
        public static string Version = "";

        public static void Load()
        {
            data = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            if (!File.Exists(FilePath)) return;
            string section = "";
            foreach (var raw in File.ReadAllLines(FilePath, Encoding.UTF8))
            {
                string line = raw.TrimEnd('\r');
                string t = line.Trim();
                if (t.Length == 0 || t.StartsWith("#")) continue;
                if (t.StartsWith("[") && t.EndsWith("]")) { section = t.Substring(1, t.Length - 2).Trim(); if (!data.ContainsKey(section)) data[section] = new List<string>(); continue; }
                if (t.Length >= 2 && t.StartsWith("\"") && t.EndsWith("\"")) t = t.Substring(1, t.Length - 2);
                if (section == "meta" && t.StartsWith("version=")) Version = t.Substring(8);
                if (!data.ContainsKey(section)) data[section] = new List<string>();
                data[section].Add(t);
            }
        }

        public static string[] Get(string section)
        {
            if (data == null) Load();
            List<string> l;
            return data.TryGetValue(section, out l) ? l.ToArray() : new string[0];
        }

        public static Dictionary<string, string> Pairs(string section)
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var l in Get(section))
            {
                int i = l.IndexOf('=');
                if (i > 0) d[l.Substring(0, i).Trim()] = l.Substring(i + 1).Trim();
            }
            return d;
        }

        /// <summary>Líneas con formato  peso | descripción | valor</summary>
        public static List<Tuple<int, string, string>> Weighted(string section)
        {
            var r = new List<Tuple<int, string, string>>();
            foreach (var l in Get(section))
            {
                var p = l.Split(new[] { '|' }, 3);
                int w;
                if (p.Length == 3 && int.TryParse(p[0].Trim(), out w)) r.Add(Tuple.Create(w, p[1].Trim(), p[2].Trim()));
            }
            return r;
        }

        public static string One(string section, string key)
        {
            string v;
            return Pairs(section).TryGetValue(key, out v) ? v : null;
        }
    }
}
