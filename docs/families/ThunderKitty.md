# ThunderKitty

## 1. Overview

ThunderKitty is an open-source Go stealer kit (github.com/TaxMachine/
ThunderKitty, a fork of EvilBytecode's ThunderKitty — itself built on
hackirby's browser base; the go.mod module is `ThunderKitty-Grabber`)
with a Fyne GUI builder that generates, stamps and compiles the stub.
No MalwareBazaar samples existed at collection time, so this is a
**source-only round**: every finding below is verified against the
public source bytes, and the PE-form rules are additionally validated
against inert synthetic PEs (marker strings only, no code — built
with the repo's own fixturegen PE-builder skeleton for the validation
record, not shipped in the fixture corpus). Nothing was ever executed,
interpreted or emulated.

| material | role |
|---|---|
| `main_gui.go` | the Fyne builder: config widgets, the embedded stub template, `go build main.go`, the zero-pad pumper |
| `utils/browsers/*` (13 files) | the 37-Chromium + 10-Gecko harvest battery |
| `utils/telegramsend/*` | the Telegram `sendDocument` uploader + the `localhost:6969/yoink` dev endpoint |
| `utils/antidbgandvm` | the EvilBytecode/GoDefender anti-analysis battery |
| `utils/{defender,exclude,powershellpatcher,fakeerror,hideconsole,taskmanager,disablefactoryreset}` | the defensive-kill and trollware modules |
| `powershellstuff/*.ps1`, `main.bat` | the operator-side defender script (delivered from the EvilBytecode GitHub) and the IEX loader |

## 2. Provenance

- Public source, TaxMachine/ThunderKitty (README credits
  EvilBytecode's original and hackirby's base; the Defender
  disable-script delivery URL is still
  `raw.githubusercontent.com/EvilBytecode/ThunderKitty/main/
  powershellstuff/defenderstuff.ps1` — a live operator-controlled
  delivery endpoint and a first-class IOC).
- The kit's teaching lineage: ThunderKitty's stub template is the
  "browser grabber" archetype — Go + modernc.org/sqlite +
  gopsutil — with the Telegram multipart sender used by many open
  grabbers. The module path `ThunderKitty-Grabber` in pclntab
  function names is the compiled-form identity that separates its
  stubs from every sibling grabber.

## 3. Technical analysis (all findings static-verified)

### 3.1 The builder (`main_gui.go`)

The Fyne window "ThunderKitty Builder" carries three tabs: **Grabber
Configuration** (Telegram Bot Token / Chat ID entries; checkboxes for
Anti-Debugging, Fake Error, Browser Info Grabbing, Hide Console
Window, Disable Factory Reset, Disable Task Manager, Patch
PowerShell (AMSI & ETW)), **Trollware Configuration** (open-website,
TTS message, swap-mouse-buttons) and **File Pumper** (size in MB).
The Build button regenerates `main.go` from the embedded template with
`telebottoken = "%s"` / `telechatid = "%s"` stamped in and the `%t`
switches set, runs plain `go build main.go`, and optionally
zero-pads `main.exe` to the requested size (`pumpExecutable` —
append zero bytes; AV-scoring inflation, the same trick as
SryxenGo's `pump.go`).

### 3.2 The generated stub (the template, verbatim in source)

The stub imports `ThunderKitty-Grabber/utils/*` and runs, in order:
`HideConsoleWindow.HideWindow()` (GetConsoleWindow/ShowWindow),
`AntiDebugVMAnalysis.ThunderKitty()` (the GoDefender battery:
IsDebuggerPresent, CheckRemoteWindowsNames, InternetCheck,
KillBadProcesses, ParentAntiDebug, RemoteDebugger,
RunningProcesses, UserAntiAntiDebug, pcuptime; virtualization:
KVMCheck, MonitorMetrics, USBCheck, UsernameCheck,
VMWareDetection and `TriageDetection` — the tria.ge sandbox check),
`FakeError.Show()` (a MessageBoxW titled
**"Missing Dependencies - Fatal Error"** with the text
**"The code execution cannot proceed because VCRUNTIME140_1.dll was
not found. Reinstalling the program may fix this problem."** —
UTF-16 literals that survive plain builds), `Exclude.
FileExtensions()` (a `powershell -C "Add-MpPreference
-ExclusionPath '<volume>'"` drop via raw CreateProcess),
`Defender.Disable()` (an `iwr` + `iex` download of the operator's
defenderstuff.ps1 from the EvilBytecode GitHub),
`browsers.ThunderKittyGrab(telebottoken, telechatid)`,
`FactoryReset.Disable()` (`reagentc.exe /disable`),
`TaskManager.Disable()` (the `DisableTaskMgr` registry value under
`Software\Microsoft\Windows\CurrentVersion\Policies\System`), the
optional open-site/TTS (`SAPI.SpVoice`)/mouse-swap
(`rundll32.exe user32.dll,SwapMouseButton`) trollware, and
`PowerShellPatcher.Patch()`.

**PowerShellPatcher** is the kit's most notable module: it injects a
C# `Patcher` class into a PowerShell session via a here-string
(`$amsixetwpatch`), with `PatchAmsi()` writing `31 C0 C3`
(xor eax,eax; ret) over `AmsiScanBuffer` and `PatchEtwEventWrite()`
patching `ntdll!EtwEventWrite` with a ret (`retOpcode` via
VirtualProtect + WriteProcessMemory) — an in-process AMSI+ETW blind
that makes the Defender-exclusion and delivery traffic invisible to
script-layer telemetry.

**The browsers battery** (`utils/browsers/`): `GetChromiumBrowsers`
— 37 Chromium targets (Chrome/Edge/Brave/Opera/OperaGX/Vivaldi/
Yandex/Thorium/Iridium/7Star/CentBrowser/Chedot/Maple/Elements/Epic/
Uran/Fenrir/Catalina/Coowon/Liebao/QIP/Orbitum/Dragon/360Browser/
Maxthon/K-Melon/CocCoc/Amigo/Torch/Sputnik/DCBrowser/UR/Slimjet/
Kometa/Chromium/Chrome SxS/Chrome x86) and `GetGeckoBrowsers` — 10
Gecko targets (Firefox/SeaMonkey/Waterfox/K-Meleon/Thunderbird/
IceDragon/Cyberfox/BlackHaw/Pale Moon/Mercury). SQLite opens use the
read-only immutable URI `file:%s?mode=ro&immutable=1` (modernc.org/
sqlite, CGO-free). Per-table dippers: logins, cookies, credit cards,
history, downloads, autofill; `masterkey.go` reads the Local State
`os_crypt.encrypted_key` and unwraps with `CryptUnprotectData`
(crypt32, pre-app-bound generation — no IElevator battery);
`crypto.go` implements the Gecko NSS PBE key derivation
(HA(sha1(globalSalt||masterPwd)) — the nssPBE decryptor) for Firefox
logins; `conn.go` holds the DB connection helper;
`browsers.go` walks all user profiles (`disk.Partitions`, the
`//Users` directory per drive when elevated via `IsUserAnAdmin`),
zips the harvest and sends it via `requests.SendToTelegram`
(multipart `sendDocument`, `https://api.telegram.org/bot` +
token). The `requests` package also contains `SendToAPI` — the
developer's test sink at `http://localhost:6969/yoink` ("description"
+ file form fields) — which the shipped stub path does not call but
which compiles into builds that reference the package.

## 4. YARA suite

`rules/thunderkitty_suite.yar` — three rules:

| rule | weight | conjunction |
|---|---|---|
| `ThunderKitty_Stub_ID` | 3 | PE + the `ThunderKitty-Grabber` module path + (ThunderKittyGrab or the anti-VM wrapper) + 3 of 10 (telebottoken/telechatid constants, the EvilBytecode defender URL, the fake-error MessageBoxW pair, localhost:6969, PatchAmsi/PatchEtwEventWrite, DisableTaskMgr, reagentc.exe, Add-MpPreference) |
| `ThunderKitty_Support` | 1 | PE + 4 of 9 (fake-error pair, defender URL, /yoink, AMSI/ETW, reagentc, Add-MpPreference, GoDefender) — survives garble with `-literals=false` |
| `ThunderKitty_Builder_Source` | 1 | non-PE source text, 3 of 13 (module path, Fyne widget labels, template constants, import set, pumper) |

Validation: the PE forms against the inert synthetic (w3+w1), the
source forms against `main_gui.go`/`browsers.go` (the shared
telegramsend boilerplate is an honest non-identifying file), 0 fires
on 608 negatives and 0 self-matches.

## 5. Extractor

`toolsrc/thunderkittyextractor` → `extractors/ThunderKitty{,.exe}`.
Variants: `stub` (module path + battery), `stub-strings-only` (the
literal battery without the module path — garble/strip suspect),
`builder` (the Fyne widget labels; config values are UI placeholders,
not credentials), `source`. It recovers the stamped Telegram
credentials from the Go string tables (token/chat patterns), the
Defender-delivery and dev endpoints as IOCs, the component battery,
and Go build metadata (version, build ID). The
`Enter Telegram Bot Token`/`ThunderKitty Builder` labels discriminate
builder binaries from stubs. 5/5 positives, 0 identification fires
on 713 negatives, 0 self-matches, ≤0.01 s per input.

## 6. IOCs (recovered statically from this round)

- `https://raw.githubusercontent.com/EvilBytecode/ThunderKitty/main/powershellstuff/defenderstuff.ps1` — the live Defender-disable delivery URL
- `http://localhost:6969` + `/yoink` — the developer sink compiled into builds that import the requests package
- `ThunderKitty-Grabber` module path, `ThunderKittyGrab` / `AntiDebugVMAnalysis.ThunderKitty` / `FakeError.Show` symbol names
- The fake-error MessageBoxW pair ("Missing Dependencies - Fatal Error" / "VCRUNTIME140_1.dll was not found. …")
- `Add-MpPreference -ExclusionPath` / `reagentc.exe /disable` / `DisableTaskMgr` / PatchAmsi `31 C0 C3` / `EtwEventWrite` patch — the behavior battery
- `github.com/EvilBytecode/GoDefender` (TriageDetection, VMWareDetection, KVMCheck, USBCheck) — the anti-analysis dependency
- Per-build: the stamped Telegram token + chat id (recovered from the stub's string tables by the extractor)

## 7. Validation record

Full matrix in `work/validations/thunder-kitty.json`.

## 8. Limitations

- Source-only kit: no wild samples existed, so the PE-form rules are
  validated against inert synthetic PEs built from the verified source
  literals (the repo's established synthetic-coverage scope, as with
  the Vidar/Penumbra rounds) — the first live sample will confirm the
  conjunction end to end.
- A builder run with `garble -literals` strips the string literals;
  the module path survives only in mangled form — the
  `stub-strings-only` support path covers `-literals=false` builds,
  fully-literal-stripped builds are a documented gap.
- The kit ships no wallet/messenger/desktop modules — it is a
  browser-credential grabber with trollware; samples presenting
  Telegram exfil plus a wider harvest are sibling-family material.
