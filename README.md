<p align="center"><img src="assets/logo.png" width="120" alt="Antivirus Gutiti logo"></p>

<h1 align="center">Antivirus Gutiti</h1>

<p align="center">
  <b>A free, open-source security companion for Windows that finds what hides, explains it in plain words, and never deletes anything without asking.</b><br>
  Created and developed by <a href="https://github.com/Fel1xG">Fel1xG</a>.
</p>

<p align="center">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-f5b800">
  <img alt="Platform: Windows 10/11" src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-1f2937">
  <img alt="Price: free forever" src="https://img.shields.io/badge/price-free%20forever-22c55e">
  <img alt="Size: about 370 KB" src="https://img.shields.io/badge/size-~370%20KB-1f2937">
</p>

<p align="center"><img src="assets/screenshots/home-scanning.png" width="820" alt="Gutiti home screen during a quick scan"></p>

---

## What is Gutiti?

Gutiti is a lightweight Windows app (one ~370 KB executable, no installer framework, no dependencies) that sits in the system tray and protects your PC in two layers:

1. **Files**: it uses **Microsoft Defender**, the antivirus engine already built into Windows, and keeps it switched on and up to date. Defender blocks malicious files the moment they are opened.
2. **Behaviour**: Gutiti's own **Hunter Engine** looks for what file scanners often miss. That includes programs that start themselves, hidden scheduled tasks, rogue services, hijacked browsers, tampered network settings and disabled defences. It explains every finding in plain language and fixes only what you approve.

The interface is in Spanish today. English and other translations are welcome (see [Contributing](#contributing)).

### Free forever

No subscriptions, no "premium" tier, no ads, no telemetry, no locked features. Every line of code is public under the MIT license.

### What Gutiti is not (honest limits)

- **It does not replace Microsoft Defender.** Windows only lets antivirus products signed by Microsoft (members of the *Microsoft Virus Initiative*) register as the system's primary antivirus or use a kernel driver for on-access blocking. Gutiti deliberately works *with* Defender and never turns it off.
- **Real-time protection works like this:** Defender blocks files on access. Gutiti adds event-driven alerts (new processes, new services, Defender detections or settings changes), reviews newly installed programs within about 10 seconds, and checks the most important persistence points about every 30 seconds. It is not a kernel-level blocker.
- **Its own detections are heuristics**, built from behaviour and technical evidence. They are not a signature database. False positives are possible, which is why Gutiti never deletes anything on its own and every change can be undone.

---

## Features

| | |
|---|---|
| **Quick scan** | About a minute. 22 hunting modules cover autostart entries, scheduled tasks, services, drivers, WMI persistence, running processes and loaded DLLs, network connections and listening ports, hosts file, proxy/DNS, browser policies and extensions, Defender exclusions and history, remote-access tools, crypto-miners, ransomware traces, PUPs, USB autorun and more. |
| **Full scan** | A full Microsoft Defender disk scan, plus all removable drives, plus the Hunter Engine. |
| **Folder / USB scan** | Scan any folder or pendrive with Defender. |
| **Boot-time scan** | Schedules Microsoft Defender Offline to scan before Windows starts, for rootkits and hard-to-remove infections. |
| **Real-time monitoring** | Alerts the instant something installs a service, turns off a defence, changes Defender settings, or a removed threat comes back. Console windows opened by trusted, signed apps (developer tools, installers) are recognised so you aren't flooded with false alarms. |
| **New program check** | When you install a program, Gutiti notices it within seconds, has Microsoft Defender scan its folder in the background, and notifies you of the result. |
| **Scheduled scans** | Daily or weekly at a fixed hour. If the PC was off, the scan runs as soon as possible afterwards. |
| **Safe fixing** | A Windows restore point is created first. Files go to a protected quarantine, and registry keys, tasks and services are backed up before any change. Everything can be restored with one click. After fixing, Gutiti re-checks that nothing is still active. |
| **Windows hardening** | Turns on Defender's real-time, behaviour, script and PUA protection, the firewall on all networks, the vulnerable driver blocklist, UAC and Windows Update. It never turns anything off. |
| **Windows repair** | Runs Microsoft's official DISM and SFC tools. |
| **File lab** *(advanced mode)* | Static analysis of a suspicious file **without running it**: hashes, signature, PE structure, entropy, suspicious APIs and IOCs, optional YARA rules, and Defender's verdict. One click opens it in Windows Sandbox or looks up its hash (not the file) on VirusTotal. |
| **History and reports** | Every scan, fix and important alert is recorded. You can export a full HTML report. |
| **Notifications** | Choose all, important only, or none. |

### Design principles

- **Looks light, is thorough.** A calm, minimal interface with a single status screen. The technical tools stay hidden until you enable *Advanced mode*.
- **Never surprises you.** Nothing is changed without showing exactly what will happen first.
- **Careful with Windows.** Gutiti never touches Windows system files, Microsoft-signed programs, system tasks or boot drivers.
- **Small footprint.** The monitor runs at below-normal priority and relies on Windows events instead of constant polling.

<p align="center">
  <img src="assets/screenshots/protection.png" width="410" alt="Protection screen">
  <img src="assets/screenshots/settings.png" width="410" alt="Settings screen">
</p>

---

## Install

**Requirements:** Windows 10 or 11. .NET Framework 4.8, which is already part of Windows 10 (1903+) and 11. Administrator rights.

1. Download `AntivirusGutiti.zip` from [**Releases**](https://github.com/Fel1xG/antivirus-gutiti/releases).
2. Extract the whole folder. The `.exe` needs the `definitions` folder next to it.
3. Run `AntivirusGutiti.exe` and accept the administrator prompt.
4. Gutiti offers to **install itself**:
   - it copies itself to `C:\Program Files\Gutiti`;
   - it adds a Start-menu entry;
   - it appears in *Settings → Apps* so you can uninstall it like any other program;
   - it starts silently in the tray at sign-in, through a scheduled task, so there is no UAC prompt each time.

   You can also skip this and run it portable.

> **SmartScreen warning?** New executables without a paid code-signing certificate trigger *"Windows protected your PC"*. Click **More info → Run anyway**. Then verify the SHA-256 of the `.exe` against `SHA256.txt` in the release.

### Uninstall

Use *Settings → Apps → Antivirus Gutiti → Uninstall*, or *Gutiti → Settings → Uninstall*. Your quarantine stays in `C:\ProgramData\Gutiti\Cuarentena`, in case you need to restore something later.

---

## How to use it

1. **Home** shows one clear status: *You're protected*, *Check this*, or *Action needed*. Press **Revisar mi PC** ("Check my PC").
2. **Analizar** (Scan) lists what was found, sorted by risk. Double-click any item to read *why* it was flagged, where it comes from, what keeps it running, and what the fix would do. Tick the items you want fixed and press **Solucionar marcados** ("Fix selected").
3. **Protección** (Protection) holds the real-time monitor switch, start-with-Windows, the Windows defences checklist and recent alerts.
4. **Cuarentena** (Quarantine) restores anything that turned out to be safe.
5. **Configuración** (Settings) covers scheduled scans, notifications, close-to-tray, and *Advanced mode* (Defender threat details, file lab, action log, technical log).

Closing the window keeps Gutiti protecting you from the tray. Use *Exit* in the tray menu to stop it completely.

---

## Privacy

- Gutiti sends **nothing** to any server it runs.
- Microsoft Defender's own cloud protection follows your Windows settings. *Activate all protections* turns it on, and the dialog says so before you confirm.
- The VirusTotal button only opens your browser with the file's SHA-256 hash, and only when you click it.
- Settings, history and quarantine live in `C:\ProgramData\Gutiti`. Only Administrators and SYSTEM can write there, so unprivileged malware cannot switch Gutiti off or tamper with the quarantine.

---

## Build from source

No Visual Studio and no SDK needed: Windows already includes the C# compiler.

```powershell
git clone https://github.com/Fel1xG/antivirus-gutiti.git
cd antivirus-gutiti
powershell -ExecutionPolicy Bypass -File build.ps1
```

The result is `dist\AntivirusGutiti.exe`, the `dist\definitions` folder and `dist\SHA256.txt`. The logo and icon are drawn in code (`src/Logo.cs`) and regenerated on every build.

### Project layout

```
src/
  Program.cs          entry point: single instance, --tray, --uninstall
  App/                settings, history, self-installer
  Core/               Hunter Engine, Defender bridge, monitor, neutralizer, quarantine, lab, reports
  UI/                 main window and custom controls (animations, toggles, cards)
definitions/          detection indicators (plain text, editable without recompiling)
tools/                EngineTest (read-only engine smoke test), UiShot (screenshots), IconGen
```

### Tests

`tools/EngineTest.cs` runs the whole Hunter Engine **read-only** on your machine and prints every finding with its explanation. It never fixes anything. See [CONTRIBUTING.md](CONTRIBUTING.md#running-the-engine-test).

---

## Contributing

Gutiti is built to be easy to contribute to, even without C# experience:

- **Detection rules** live in [`definitions/gutiti-defs.txt`](definitions/gutiti-defs.txt), a plain text file. Add a PUP name, a malicious command pattern, a backdoor port or a lab IOC, with no compiling needed.
- **False positive?** [Open an issue](https://github.com/Fel1xG/antivirus-gutiti/issues). Reducing false positives matters as much as catching malware.
- **Translations**, UI polish, new hunting modules and documentation are all welcome.

Read [CONTRIBUTING.md](CONTRIBUTING.md) to get started.

## Security

If you find a vulnerability in Gutiti itself (for example, a way for an unprivileged program to abuse it), please report it privately as described in [SECURITY.md](SECURITY.md) rather than in a public issue.

## License

[MIT](LICENSE) © 2026 **Fel1xG**. Antivirus Gutiti was created and developed by Fel1xG.

Microsoft Defender, Windows and Windows Sandbox are trademarks of Microsoft Corporation. Gutiti is an independent project and is not affiliated with or endorsed by Microsoft.
