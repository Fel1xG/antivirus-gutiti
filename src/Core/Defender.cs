using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Runtime.InteropServices;

namespace Gutiti
{
    public class DefenderStatus
    {
        public bool Available;
        public bool AntivirusEnabled;
        public bool RealTime;
        public bool Tamper;
        public int SignatureAge = -1;
        public string EngineVersion = "";
        public string SignatureVersion = "";
        public List<string> OtherAv = new List<string>();
        public string Error = "";
    }

    /// <summary>Motor principal de detección: Microsoft Defender (WMI + MpCmdRun).</summary>
    static class Defender
    {
        public const string Ns = @"\\.\root\Microsoft\Windows\Defender";

        public static string MpCmdRun()
        {
            try
            {
                string plat = Path.Combine(PathUtil.ProgramData, @"Microsoft\Windows Defender\Platform");
                if (Directory.Exists(plat))
                {
                    var best = Directory.GetDirectories(plat)
                        .Where(d => File.Exists(Path.Combine(d, "MpCmdRun.exe")))
                        .OrderByDescending(d => ParseVer(Path.GetFileName(d))).FirstOrDefault();
                    if (best != null) return Path.Combine(best, "MpCmdRun.exe");
                }
            }
            catch { }
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string p = Path.Combine(pf, @"Windows Defender\MpCmdRun.exe");
            return File.Exists(p) ? p : null;
        }

        static Version ParseVer(string s)
        {
            Version v;
            string clean = s.Split('-')[0];
            return Version.TryParse(clean, out v) ? v : new Version(0, 0);
        }

        public static bool B(object o) { try { return o != null && Convert.ToBoolean(o); } catch { return false; } }
        public static int I(object o) { try { return o == null ? -1 : Convert.ToInt32(o); } catch { return -1; } }

        public static DefenderStatus Status()
        {
            var st = new DefenderStatus();
            try
            {
                var scope = new ManagementScope(Ns);
                scope.Connect();
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM MSFT_MpComputerStatus")))
                    foreach (ManagementObject mo in s.Get())
                    {
                        st.Available = true;
                        st.AntivirusEnabled = B(mo["AntivirusEnabled"]);
                        st.RealTime = B(mo["RealTimeProtectionEnabled"]);
                        st.Tamper = B(mo["IsTamperProtected"]);
                        st.SignatureAge = I(mo["AntivirusSignatureAge"]);
                        st.EngineVersion = Convert.ToString(mo["AMEngineVersion"]);
                        st.SignatureVersion = Convert.ToString(mo["AntivirusSignatureVersion"]);
                    }
            }
            catch (Exception ex) { st.Error = ex.Message; }
            try
            {
                var sc = new ManagementScope(@"\\.\root\SecurityCenter2");
                sc.Connect();
                using (var s = new ManagementObjectSearcher(sc, new ObjectQuery("SELECT displayName FROM AntiVirusProduct")))
                    foreach (ManagementObject mo in s.Get())
                    {
                        string n = Convert.ToString(mo["displayName"]);
                        if (n.IndexOf("Defender", StringComparison.OrdinalIgnoreCase) < 0) st.OtherAv.Add(n);
                    }
            }
            catch { }
            return st;
        }

        public static int UpdateSignatures(Action<string, LogKind> log)
        {
            string mp = MpCmdRun();
            if (mp == null) { log("MpCmdRun.exe no encontrado: Defender no está instalado.", LogKind.Bad); return -1; }
            log("Actualizando firmas de Microsoft Defender…", LogKind.Accent);
            int rc = Shell.Run(mp, "-SignatureUpdate", l => log("   " + l, LogKind.Dim), 15 * 60 * 1000, Shell.Oem);
            if (rc == 0) log("Firmas actualizadas.", LogKind.Ok);
            else log("No se pudieron actualizar las firmas (código " + rc + "). ¿Hay internet? Se escanea con las firmas actuales.", LogKind.Warn);
            return rc;
        }

        /// <summary>type: 1 rápido, 2 completo, 3 personalizado (target)</summary>
        public static int Scan(int type, string target, Action<string, LogKind> log)
        {
            string mp = MpCmdRun();
            if (mp == null) { log("Defender no disponible.", LogKind.Bad); return -1; }
            string args = "-Scan -ScanType " + type;
            if (type == 3)
            {
                string t = target.TrimEnd('\\');
                if (t.Length == 2) t += "\\\\"; // raíz de unidad: E:\\ para que la comilla final no se escape
                args += " -File \"" + t + "\"";
            }
            int rc = Shell.Run(mp, args, l => log("   " + l, LogKind.Dim), 0, Shell.Oem);
            if (rc == 0) log("Defender: sin amenazas en este escaneo.", LogKind.Ok);
            else if (rc == 2) log("Defender ENCONTRÓ amenazas y aplicó su acción de limpieza. Lo verás en Protección → Alertas recientes.", LogKind.Bad);
            else if (rc == -999 || Shell.CancelRequested) log("Escaneo detenido.", LogKind.Warn);
            else log("Defender terminó con código " + rc + ".", LogKind.Warn);
            return rc;
        }

        public static void Cancel()
        {
            string mp = MpCmdRun();
            if (mp != null) try { Shell.Run(mp, "-Cancel"); } catch { }
        }

        static ManagementClass Cls(string name) { return new ManagementClass(new ManagementScope(Ns), new ManagementPath(name), null); }

        static void Check(object rc, string what)
        {
            var mbo = rc as ManagementBaseObject;
            object v = mbo != null ? mbo["ReturnValue"] : rc;
            if (v != null && Convert.ToInt64(v) != 0) throw new Exception(what + " devolvió " + v);
        }

        /// <summary>Elimina todas las amenazas activas (MSFT_MpThreat.Remove).</summary>
        public static void RemoveActiveThreats(Action<string, LogKind> log)
        {
            log("Ordenando a Defender eliminar todas las amenazas activas…", LogKind.Accent);
            using (var c = Cls("MSFT_MpThreat")) Check(c.InvokeMethod("Remove", null, null), "MSFT_MpThreat.Remove");
            log("   ✔ Defender procesó las amenazas activas", LogKind.Ok);
        }

        /// <summary>Programa Microsoft Defender Offline (MSFT_MpWDOScan.Start).</summary>
        public static void StartOffline(Action<string, LogKind> log)
        {
            log("Programando Microsoft Defender Offline (el PC se reiniciará)…", LogKind.Accent);
            using (var c = Cls("MSFT_MpWDOScan")) Check(c.InvokeMethod("Start", null, null), "MSFT_MpWDOScan.Start");
            log("   ✔ Programado. Windows se reiniciará en breve.", LogKind.Ok);
        }

        /// <summary>Quita una exclusión (kind = Path | Process | Extension).</summary>
        public static void RemoveExclusion(string kind, string value)
        {
            using (var c = Cls("MSFT_MpPreference"))
            {
                var inp = c.GetMethodParameters("Remove");
                inp["Exclusion" + kind] = new[] { value };
                Check(c.InvokeMethod("Remove", inp, null), "MSFT_MpPreference.Remove");
            }
        }

        /// <summary>Vuelve a encender las protecciones de Defender (nunca apaga nada).</summary>
        public static void EnableProtections(bool alsoPua)
        {
            using (var c = Cls("MSFT_MpPreference"))
            {
                var inp = c.GetMethodParameters("Set");
                foreach (var p in new[] { "DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection", "DisableScriptScanning" }) inp[p] = false;
                if (alsoPua) { inp["PUAProtection"] = (byte)1; inp["MAPSReporting"] = (byte)2; inp["SubmitSamplesConsent"] = (byte)1; }
                Check(c.InvokeMethod("Set", inp, null), "MSFT_MpPreference.Set");
            }
        }

        public class Threat
        {
            public long Id; public string Name = ""; public int Severity; public bool Active; public bool Executed;
            public List<string> Resources = new List<string>(); public int Detections; public DateTime Last, First = DateTime.MaxValue;
        }

        public static List<Threat> Threats()
        {
            var map = new Dictionary<long, Threat>();
            var scope = new ManagementScope(Ns);
            scope.Connect();
            try
            {
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM MSFT_MpThreat")))
                    foreach (ManagementObject mo in s.Get())
                    {
                        var t = new Threat();
                        t.Id = Convert.ToInt64(mo["ThreatID"]);
                        t.Name = Convert.ToString(mo["ThreatName"]);
                        t.Severity = I(mo["SeverityID"]);
                        t.Active = B(mo["IsActive"]);
                        t.Executed = B(mo["DidThreatExecute"]);
                        var res = mo["Resources"] as string[];
                        if (res != null) t.Resources.AddRange(res);
                        map[t.Id] = t;
                    }
            }
            catch { }
            try
            {
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM MSFT_MpThreatDetection")))
                    foreach (ManagementObject mo in s.Get())
                    {
                        long id = Convert.ToInt64(mo["ThreatID"]);
                        Threat t;
                        if (!map.TryGetValue(id, out t)) { t = new Threat { Id = id, Name = "ThreatID " + id }; map[id] = t; }
                        t.Detections++;
                        try
                        {
                            var d = ManagementDateTimeConverter.ToDateTime(Convert.ToString(mo["InitialDetectionTime"]));
                            if (d > t.Last) t.Last = d;
                            if (d < t.First) t.First = d;
                        }
                        catch { }
                        var res = mo["Resources"] as string[];
                        if (res != null) foreach (var r in res) if (!t.Resources.Contains(r)) t.Resources.Add(r);
                    }
            }
            catch { }
            return map.Values.ToList();
        }
    }

    // ───────────────────────────── Conexiones de red (tabla TCP con PID) ─────────────────────────────
    public class Conn
    {
        public IPAddress Local, Remote; public int LocalPort, RemotePort, Pid; public string State;
        public bool IsExternal
        {
            get
            {
                if (Remote == null || IPAddress.IsLoopback(Remote) || Remote.Equals(IPAddress.Any) || Remote.Equals(IPAddress.IPv6Any)) return false;
                var b = Remote.GetAddressBytes();
                if (b.Length == 4)
                {
                    if (b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254) || b[0] == 0) return false;
                }
                else if (Remote.IsIPv6LinkLocal || Remote.IsIPv6SiteLocal) return false;
                return true;
            }
        }
    }

    static class Net
    {
        [DllImport("iphlpapi.dll", SetLastError = true)]
        static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int dwOutBufLen, bool sort, int ipVersion, int tblClass, uint reserved);

        static readonly string[] States = { "", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT1", "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB" };

        public static List<Conn> Tcp()
        {
            var list = new List<Conn>();
            Read(list, 2);   // AF_INET
            Read(list, 23);  // AF_INET6
            return list;
        }

        static void Read(List<Conn> list, int af)
        {
            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, 5, 0); // TCP_TABLE_OWNER_PID_ALL
            if (size <= 0) return;
            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                if (GetExtendedTcpTable(buf, ref size, false, af, 5, 0) != 0) return;
                int n = Marshal.ReadInt32(buf);
                IntPtr row = buf + 4;
                for (int i = 0; i < n; i++)
                {
                    var c = new Conn();
                    if (af == 2)
                    {
                        int state = Marshal.ReadInt32(row);
                        uint la = (uint)Marshal.ReadInt32(row, 4);
                        int lp = Marshal.ReadInt32(row, 8);
                        uint ra = (uint)Marshal.ReadInt32(row, 12);
                        int rp = Marshal.ReadInt32(row, 16);
                        c.Pid = Marshal.ReadInt32(row, 20);
                        c.Local = new IPAddress(la); c.Remote = new IPAddress(ra);
                        c.LocalPort = Port(lp); c.RemotePort = Port(rp);
                        c.State = state > 0 && state < States.Length ? States[state] : state.ToString();
                        row += 24;
                    }
                    else
                    {
                        var lb = new byte[16]; Marshal.Copy(row, lb, 0, 16);
                        int lp = Marshal.ReadInt32(row, 20);
                        var rb = new byte[16]; Marshal.Copy(row + 24, rb, 0, 16);
                        int rp = Marshal.ReadInt32(row, 44);
                        int state = Marshal.ReadInt32(row, 48);
                        c.Pid = Marshal.ReadInt32(row, 52);
                        c.Local = new IPAddress(lb); c.Remote = new IPAddress(rb);
                        c.LocalPort = Port(lp); c.RemotePort = Port(rp);
                        c.State = state > 0 && state < States.Length ? States[state] : state.ToString();
                        row += 56;
                    }
                    list.Add(c);
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        static int Port(int raw) { return ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF); }

        // Puertos típicos de RATs, backdoors y pools de minería
        public static Dictionary<int, string> BadPorts
        {
            get
            {
                var d = new Dictionary<int, string>();
                foreach (var kv in Defs.Pairs("port")) { int p; if (int.TryParse(kv.Key, out p)) d[p] = kv.Value; }
                return d;
            }
        }
    }
}
