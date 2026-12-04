# Contributing to Antivirus Gutiti

Thanks for helping make Windows safer for everyone. Gutiti is free forever and every contribution, big or small, is welcome. You can help in many ways:

| I want to… | Start here |
|---|---|
| Report a false positive or a missed threat | [Open an issue](https://github.com/Fel1xG/antivirus-gutiti/issues/new/choose) |
| Add a detection rule (no C# needed) | [Detection rules](#detection-rules-no-compiling-needed) |
| Translate the interface | [Translations](#translations) |
| Improve the engine or the UI | [Code contributions](#code-contributions) |
| Report a security vulnerability in Gutiti | [SECURITY.md](SECURITY.md) (please don't use a public issue) |

Look for issues labelled **good first issue** if you're new.

---

## Detection rules (no compiling needed)

All behaviour indicators live in [`definitions/gutiti-defs.txt`](definitions/gutiti-defs.txt). It's a plain text file loaded at start-up, so you can test a change by editing the copy next to the `.exe` and restarting Gutiti.

Format rules:

- `[section]` starts a list.
- Lines starting with `#` are comments.
- Wrap an entry in `"quotes"` to keep leading or trailing spaces, as in `" -enc "`.
- Matching is case-insensitive.

| Section | What it is | Example entry |
|---|---|---|
| `[cmd.strong]` | Strong signs of malicious command lines (obfuscation, download-and-run) | `frombase64string` |
| `[cmd.medium]` | Weaker signs that only count together with others | `"-w hidden"` |
| `[pup]` | Names of potentially unwanted programs (adware, fake optimizers) | `onelaunch` |
| `[remote]` | Remote-access tools: `process=Display name` | `anydesk=AnyDesk` |
| `[port]` | Listening ports typical of backdoors: `port=description` | `4444=Metasploit / backdoor` |
| `[miner]` | Crypto-miner strings | `xmrig` |
| `[ransom]` | Regexes for ransom notes (`note=`) and encrypted-file extensions (`ext=`) | — |
| `[api]` | File lab: `weight\|group\|comma-separated API names` | — |
| `[ioc]` | File lab: `weight\|description\|regex` | — |

When you add a rule, please:

1. Explain in the pull request **where the indicator comes from**. A public malware report, a sample hash, or a vendor write-up are all good sources.
2. Think about **false positives**. Would a legitimate program trigger it? A rule that flags common software does more harm than good.
3. Bump `version=` under `[meta]` to today's date (`YYYY.MM.DD`).

## Translations

The interface is currently in Spanish. Strings are in `src/UI/MainForm.cs`, `src/UI/Controls.cs` and the explanations in `src/Core/*.cs`. If you'd like to add a language, open an issue first so we can agree on a simple resource approach together.

## Code contributions

### Build

No Visual Studio or SDK is required. Windows ships the C# 5 compiler with .NET Framework 4.8:

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

> Because the built-in compiler only supports **C# 5**, please avoid newer syntax. That rules out `$"..."` interpolation, `?.`, `nameof`, expression-bodied members, `out var`, pattern matching and tuples.

### Running the engine test

`tools/EngineTest.cs` runs every Hunter Engine module **read-only** (it never fixes anything) and prints the findings with full explanations. Run it before and after your change:

```powershell
$csc = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$src = Get-ChildItem src -Recurse -Filter *.cs | Where-Object Name -ne 'Program.cs' | ForEach-Object FullName
& $csc /nologo /out:obj\EngineTest.exe /r:System.Management.dll /r:System.Web.Extensions.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:Microsoft.CSharp.dll /r:System.Xml.dll tools\EngineTest.cs @src
Copy-Item -Recurse -Force definitions obj\
.\obj\EngineTest.exe     # run from an elevated terminal for full coverage
```

`tools/UiShot.cs` builds the same way (`/target:winexe /win32manifest:app.manifest`). It saves a PNG of every screen to `obj\shots`, which is useful when changing the UI.

### Ground rules for engine changes

Gutiti's promise is *aggressive against malware, extremely careful with Windows*. A pull request that changes detection or fixing behaviour must keep these rules:

- **Never act without consent.** Only `Critical` findings with a reversible fix may be pre-selected, and nothing runs until the user confirms.
- **Always back up first.** Files go to quarantine (never a plain delete), and registry keys, tasks and services are exported before any change. Restore must work.
- **Never touch Windows itself:** no system files, Microsoft-signed binaries, `\Microsoft\` scheduled tasks, or boot/system drivers.
- **Explain every finding** in plain words: what it is, why it was flagged, and what the fix will do.
- **Prefer a lower severity when unsure.** Use `Medio` (suspicious) or `Bajo`, and describe the uncertainty.

### Pull requests

- Keep each PR focused on one change.
- Describe what you tested. Include EngineTest output or screenshots for UI changes.
- By contributing you agree your work is released under the project's [MIT license](LICENSE).

## Code of conduct

Be kind and constructive. Everyone here is volunteering their time to protect other people's computers. Harassment or discrimination of any kind is not tolerated.
