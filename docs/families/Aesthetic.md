# Aesthetic (stealer family)

> KillStealers family dossier — Aesthetic, integrated 2026-12-15.
> Handling: TLP:AMBER. The Aesthetic material is a **full C# source-code leak
> of the stealer itself plus 14 compiled builder outputs** ("Aesthetic Suite",
> ~638 entries, pulled from a since-deleted GitHub repository). Samples were
> never executed; every finding below is static analysis (PE parsing, .NET
> metadata walks, YARA scans, byte-level string verification).

## 1. Family overview

**Aesthetic** (self-branded *"Aesthetic by Arsentiy"*) is a .NET (C#,
`net462`, x64) infostealer that borrows its entire collector stack from the
**InteliX** stealer kit (plus **CvMega** helpers) and is built to report into
a **LiberiumRAT 3.1 [RECODE]** panel — the full server source for that panel
ships inside the same leak (`Reference2/`, ~72 directories: WinForms control
panel, dnlib-based build obfuscator, RU changelog `v3.1 [12.05.2026]`, author
handle `@liberiumSeller`, HWID auth salt `LiberiumSalt2024`).

Two product shapes ship from the same builder project (`Main/Stealer.csproj`,
assembly `WindowsHostManager`, root namespace `Microsoft.Security.Health`):

- **steal-only builds** — run the 8 collectors, zip the loot
  (`Stealer_<user>_<timestamp>.zip`), push it to the panel (HTTP multipart,
  `x-panel-key` header) or to Telegram (`sendDocument`), done. Both builder
  generations in the corpus are this shape.
- **FULL-C2 builds** — despite the stealer label, a full RAT: persistent
  WebSocket C2 (`<panel>/api/c2/ws`), remote desktop (JPEG screen streaming,
  tile-delta mode), live camera capture (AForge), mouse/keyboard injection,
  streaming `cmd.exe`/PowerShell shells, file manager, clipboard get/set,
  keylogger, process list/kill, power control, `send_file:` dropper,
  self-uninstall. `WindowsHostManager.exe` is this shape.

Capabilities (from `Main/` source + verified in the binaries): Chromium and
Gecko browser credential theft (AES-GCM/ChaCha20-Poly1305 + DPAPI + NSS
masterkey dumping), ~30 crypto wallets (MetaMask, Phantom, Exodus, Atomic,
Electrum, Ledger Live, Binance…), messengers (Discord incl. PTB/Canary/Dev,
Element, Signal, Telegram desktop, …), IDE/AI-agent credential grabbing
(`.aider`, `.aws`, `.codeium`, `.tabnine`, Git/SSH config, `.env` files),
games (Minecraft incl. Lunar/Badlion/Feather, Roblox, Battle.net, Epic,
Growtopia), FTP/server configs (OpenVPN, FileZilla-class targets, `.ssh`,
`.playit`, `.cloudpub`), system info + branded screenshot.

Corpus dating: all 14 compiled builds are named `*20260710*` (2026-07-10);
their PE `TimeDateStamp` values are forged (2012–2083) and unusable for
dating. The kit case log dates the leak intake 2026-10-31. No public MaaS
branding exists — this is a private-operator tool whose panel backend is
LiberiumRAT.

## 2. Kit provenance (what arrived and what was done with it)

The ZAI extractor ZIP for this family contains
`Aesthetic_Extractor_work/Aesthetic_ResponseKit_v1.0/` (kit authored by an
**earlier GLM version** per its own case log, case
`analysis/aesthetic-stealer`, 2026-10-31) plus the raw `Aesthetic Suite.zip`
(638 entries) — an *older-family* kit: it predates the current integration
wave and, unusually, is built on a full source-code leak rather than on
binaries alone.

| Kit artifact | Size | What it is | What I did with it |
|---|---|---|---|
| `source/main.go` + `go.mod` + `build_windows.bat` | 22 KB | Kit extractor: PE/.NET forensics, `{"delivery":` config recovery, variant classification, `--json` report, stdlib-only Go | **Ported** to `toolsrc/aestheticextractor/main.go` under the KillStealers extractor contract (CLI, JSON shape, `KSEXTRACT:` marker); marker encodings fixed for binaries; loader carve added; offset reporting added |
| `AestheticExtractor.yara` | 5.2 KB | Kit YARA, 8 rules, claims 14/14 validation | **Audited, not reused verbatim**: its variant rules declare ASCII `x-panel-key`/`whm_ws.log`, which exist only as UTF-16 in every compiled build — verified that the kit's variant rules never fire on the binaries (only its generic rule does). New suite `rules/aesthetic_suite.yar` re-derived from source constants and re-verified per-rule on the binaries |
| `writeup.md` | 19.3 KB | Kit family analysis (build matrix, config, protocols, persistence, hashes) | Cross-checked against my own static analysis; build matrix, secretKey table and protocol details all confirmed; corrected its "no obfuscation" claim (8/10 `build_*` carry renamed metadata) |
| `progress.md` | 5.2 KB | Kit case log | Used for provenance/dating; findings consistent with mine |
| `README.md` | — | Kit overview | Read; consistent |
| `iocs/iocs.json` | 2.9 KB | Kit IOC set (endpoints, secretKeys, files, registry, task, network) | Verified each entry against binaries; folded into §6 (one nit: `LiberiumSalt2` is actually the literal `LiberiumSalt2024`) |
| `triage/extractor_report.json` | 180 KB | Kit extractor full run over the leak corpus (567 entries) | Mined: confirmed 16/16 config recovery (14 builds + 2 templates), variant classes, forged stamps, overlay stats |
| `triage/yara_validation.txt` | — | Kit YARA validation evidence | Read; its "20 intended hits" count refers to source+binary targets, not per-rule binary verification (see audit above) |
| `AestheticExtractor.exe` | 2.3 MB | Kit compiled extractor (Windows) | **Not executed** (per safety rules); source ported instead |

Real-sample corpus (from `Aesthetic Suite.zip`, extracted to
`work/samples/aesthetic/Aesthetic Suite/`): 14 compiled builds (§7 TP
matrix), full stealer source `Main/` (Program.cs 1,067 lines, Collectors ×11,
Crypto ×16, Utils ×15, `config.json` + `Config.txt` templates,
`FodyWeavers.xml` = Fody/Costura), loader source `Loader/`, InteliX
collector reference tree `Reference/InteliX` (~200 target classes incl. a
dedicated AI-agent credential set: Cursor, Windsurf, Copilot, Codeium,
Tabnine, Aider, Devin, Cline…), and `Reference2/` — the **LiberiumRAT 3.1
[RECODE]** server (spot-checked: `Server/Program.cs` WinForms panel,
`Server.Forms.FormBulider.cs` uses dnlib + Obfuscator.* to build/rename
clients, `FormAuthorization.cs` HWID auth with `LiberiumSalt2024`,
`DiscordRPC.cs` "Coded by: @liberiumSeller"). Reference trees were read as
protocol/lineage evidence only; nothing was built or executed.

## 3. Technical analysis

### 3.1 Component layout

```
Aesthetic Suite/
├── Main/                    the stealer itself (C# net462 x64, Costura)
│   ├── Program.cs           FULL-C2 RAT entry: Config.Init → Persistence.Install → C2Client.Connect
│   ├── Collectors/          SystemInfo, Chromium, Gecko, Messengers, Crypto,
│   │                        IDE, Games, Servers, Steam, BrowserPaths
│   ├── Crypto/              AesGcmBrowser, AesGcm256, ChaCha20Poly1305, PBKDF2, PBE,
│   │                        CngDecryptor, DpApi, NssDumpMasterKey, BerkeleyDB,
│   │                        Asn1Der, ParseKeyBlob, LocalState, TripleDes, ImpersonationHelper
│   ├── Utils/               Config, PanelSender, TelegramSender, C2Client, Persistence,
│   │                        ScreenStream, CameraStream, InputController, InMemoryZip,
│   │                        SqliteParser, NativeLoader, TelegramBot, Keylogger hooks
│   ├── config.json          11-key builder template (511 B, plaintext, space-padded)
│   ├── Config.txt           placeholder Telegram creds (YOUR_BOT_TOKEN_HERE_…)
│   └── FodyWeavers.xml      <Costura/> → deps compressed as costura.*.dll.compressed
├── Loader/                  dropper source: reads own bytes, XORs overlay
│                            (32-byte key after last section) → Assembly.Load
├── Reference/InteliX/       InteliX collector kit (CvMega helpers) — lineage
└── Reference2/              LiberiumRAT 3.1 [RECODE] server (panel backend)
```

### 3.2 Config format (verified in binaries)

Plaintext UTF-8 JSON, embedded as an **uncompressed managed resource**; no
encryption, no packing. Resource name `config.json` (Liberium-panel builder
generation / FULL-C2) or `Stealer.config.json` (old "Stub" builder). Values
are space-padded to fixed widths; the malware parses with a hand-rolled
`ParseJsonKey` and trims via `Trim().TrimEnd('\0',' ')`. The blob sits at a
**constant file offset per builder generation** (direct evidence the builder
emits a fixed-size resource region): 1941572 in all three `Stealer_*`,
1943400 in all ten `build_*`, 1908824 in `WindowsHostManager.exe`.

Schema (FULL template, decoded from `Main/config.json`):

```json
{"delivery":"PANEL","botToken":"","chatId":"",
 "panelUrl":"http://localhost:5000/api/upload",
 "secretKey":"aesthetic_secret_key_123",
 "persistence":"registry,scheduler,userinit",
 "installFolder":"%ApplicationData%",
 "installName":"WindowsHostManager.exe",
 "debugMode":"false","rootkitEnabled":"false","autoSteal":"never"}
```

Steal-only builds carry only the first five keys. `debugMode` and
`rootkitEnabled` are **dead code** — `Config.Initialize()` assigns `false`
when the value equals `"true"` (inverted-logic bug), and no rootkit component
exists in the shipped source. All 14 builds ship `delivery=PANEL` and the
sanitized panel `http://localhost:5000/api/upload`; Telegram creds are empty
placeholders.

### 3.3 Exfiltration / C2 protocol

- **Panel upload** (`PanelSender.cs`): `POST <panelUrl>`, multipart field
  **`document`** (`application/zip` — deliberately Telegram-compatible),
  auth via HTTP header **`x-panel-key: <secretKey>`** plus body field
  `secret_key` as fallback; 5-minute timeout.
- **Telegram** (`TelegramSender.cs`):
  `https://api.telegram.org/bot<botToken>/sendDocument` + `/sendMessage`.
- **WebSocket C2** (FULL-C2, `C2Client.cs`): endpoint
  `ws(s)://<panelBase>/api/c2/ws` where `<panelBase>` = `panelUrl` minus
  `/api/upload`; infinite reconnect, 5 s backoff; handshake
  `{"type":"auth","client_id":"<MACHINE>_<user>","key":"<secretKey>","hostname":…,"username":…}`
  → predictable `client_id`; then `{"type":"camera_list","devices":[…]}`;
  inbound `{"type":"command","command":"…"}` / `{"type":"ping"}` → `pong`.
  Outbound binary frames: tag `0x53` ('S') screen JPEG, `0x43` ('C') camera
  JPEG.
- **Command set** (`Program.cs HandleCommand`, verified literals in the
  binary): `steal`, `uninstall`, `rdp_start[:fps:quality:mode]`, `rdp_mode:N`,
  `rdp_stop`, `input:<move|click|scroll|kdown|kup|…>`, `camera_start[:…]`,
  `camera_stop`, `camera_list`, `exec_cmd:`, `exec_ps:`, `shell_reset`,
  `tasklist`, `kill:<pid>`, `fm_list:`, `fm_download:`, `fm_delete:`,
  `fm_upload:<path>|<b64>`, `clipboard_get/set/clear`, `keylog_start/stop`,
  `power_shutdown/restart/sleep`, `send_file:<name>|<args>|<b64>` (drops to
  `%TEMP%` and executes). Streaming shells delimit output with
  `==AEST_DONE==` / `==AEST_CWD==`.
- **Log files**: `%APPDATA%\whm_ws.log` (WS lifecycle), `%APPDATA%\whm_crash.log`
  (unhandled exceptions).

### 3.4 Persistence (FULL-C2, `Persistence.cs`)

Copies itself to `<installFolder>\<installName>` (hidden), relaunches from
there, then registers every method listed in `persistence`:

| method | artifact |
|---|---|
| `registry` | `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` → value `WindowsHostManager` |
| `scheduler` | hidden task `Microsoft\Windows\HostManager\Service` (logon trigger, `HighestAvailable`), created via `schtasks /Create /TN … /XML %TEMP%\sht.xml /F` |
| `userinit` | `HKLM\…\Winlogon` `Userinit` append `,<install path>` (needs admin) |

`uninstall` reverses all three and self-deletes via
`cmd /C choice /T 3 /D Y /N & del /F /Q "<path>"`.

### 3.5 Masquerade, tradecraft, packers

- Assembly identities: `Stub` (old builder), `SecurityHealthService`
  (panel-builder generation — the real Windows Defender service name),
  `WindowsHostManager` (FULL-C2). csproj forges Microsoft metadata
  (`Company=Microsoft Corporation`, `Product=Microsoft Windows Security
  Health Service`, version `10.0.22621.1`).
- Forged PE timestamps (2012, 2020, 2056, 2083 observed) and 238–865-byte
  random overlays on 7/10 `build_*` (builder hash/size randomization —
  verified non-payload: no MZ, XOR-loader test negative).
- 8/10 `build_*` carry **renamed metadata** (LiberiumRAT builder's
  Obfuscator.Rename: names like `Pn1XdZrqWTtFyhD`) — but user strings stay
  cleartext UTF-16, which is what the YARA suite anchors on. A full
  obfuscator runtime (Calli/Anti/String-encryption/ConstMelting) ships in
  `Reference2/Obfuscator.*` but was **not applied** to any shipped build.
- Fody/Costura packs dependencies (AForge camera stack, SQLite interop,
  .NET facades) as `costura.*.dll.compressed` resources in FULL-C2 builds;
  steal-only builds embed `SQLite.Interop.dll` + the config resource only.
- Version-info resource of every build carries SQLite.Interop 1.0.118
  ("Hipp, Wyrick & Company") — supporting evidence, not a family anchor.

### 3.6 Encoding fact (why the kit's YARA failed on binaries)

The builds are pure .NET: every *user string literal* (`Aesthetic by
Arsentiy`, `x-panel-key`, `whm_ws.log`, `api/c2/ws`, …) is **UTF-16LE in the
#US heap**; *metadata names* (`Stealer.config.json`, `SecurityHealthService`,
`Stub.exe`, `NssDumpMasterKey`, costura resource names) and the plaintext
config JSON are **ASCII** in the #Strings/ManifestResource area. The kit's
YARA declared the first group as `ascii` for several markers, so its
variant rules could never match the compiled corpus (verified by running the
kit suite against the builds). The integrated suite encodes every anchor
correctly and was verified rule-by-rule on the binaries.

## 4. YARA suite — `rules/aesthetic_suite.yar` (9 rules: 2 private + 7 public)

| Rule | w | detects | validated against |
|---|---|---|---|
| `Aesthetic_Stealer_Build` | 5 | any build: wide banner + plaintext config schema (all generations, renamed-metadata included) | 14/14 builds |
| `Aesthetic_Stub_Resource_Builder` | 4 | old "Stub" builder generation (resource name `Stealer.config.json`, module `Stub.exe`) | 3/3 `Stealer_*` |
| `Aesthetic_Masquerade_Stub` | 4 | Liberium-panel builder generation (identity `SecurityHealthService`) | 10/10 `build_*` |
| `Aesthetic_Full_C2_RAT` | 5 | RAT-mode build: WS C2 + logs + shell markers + Costura/AForge | `WindowsHostManager.exe` |
| `Aesthetic_Panel_Exfil_Protocol` | 3 | exfil pair: `x-panel-key` + Telegram API + secretKey config key (any component/dump) | 14/14 builds |
| `Aesthetic_Builder_Config_Template` | 2 | builder config template / carved config blob (JSON artifact; also tags embedded blobs) | 14 builds + both templates |
| `Aesthetic_Loader_Wrapper` | 3 | `Microsoft.Security.Health` dropper namespace (source-derived; no compiled loader shipped) | 0 in corpus (documented gap) |
| `Aesthetic_Liberium_Panel` | 3 | LiberiumRAT 3.1 [RECODE] panel backend (branding, @liberiumSeller, LiberiumSalt2024) | 0 in corpus (source-only; PE-guarded) |
| `Aesthetic_InteliX_Collectors` | 2 | shared InteliX collector-kit lineage inside PEs (`NssDumpMasterKey` class / Intelix+CvMega namespaces) | 8 Aesthetic builds + 2 Unix-family builds (explained below) |

Private helpers: `Aesthetic_Config_Schema` (4-key JSON schema),
`Aesthetic_Wide_Banner` (UTF-16 banner, hex-verified
`41 00 65 00 73 00 74 00 …` before writing). PE rules carry the
`uint16(0) == 0x5A4D` guard. `meta.family = "Aesthetic"` on every public
rule. Score on TPs: 14–17 (min-score 6 exceeded 2.3×; even a renamed build
with only generic+panel+config evidence scores 14). Zero hits on any `.cs`
source text across all corpora — the suite is binary/artifact-targeted.

## 5. Extractor — `toolsrc/aestheticextractor` (Go, stdlib only)

```
extractors/Aesthetic.exe <sample-path>
  stdout:  [Aesthetic] progress lines
  writes:  Aesthetic_extractor_output.json in the CWD
  prints:  KSEXTRACT:JSONFILE:<abs path>
  exit:    0 (even when identified=false), 3 = operational failure
```

JSON schema (top level): `tool`, `version`, `input{path,size,sha256}`,
`family:"Aesthetic"`, `identified`, `components[]`, `variant`,
`config{…11 keys…}`, `config_extraction{resource_name,offset,length,mode}`,
`forensics{machine,dotnet,pe_timestamp,timestamp_likely_forged,overlay_bytes,…}`,
`assembly_identity`, `markers[]`, `loader_carve{sha256,size,payload_is_pe,…}`,
`iocs{c2[],campaign[],other[]}`, `artifacts[]`,
`secret_key_fingerprint`, `notes`.

Worked example (real run, trimmed — `Stealer_20260710_124125.exe`):

```json
{"tool":"AestheticExtractor","version":"1.0.0","family":"Aesthetic",
 "identified":true,"components":["stealer-build"],
 "variant":"STUB (old builder: steal-only, resource Stealer.config.json)",
 "config":{"delivery":"PANEL","botToken":"","chatId":"",
   "panelUrl":"http://localhost:5000/api/upload",
   "secretKey":"b5bfb31e119a3a9328ef3c30fd5ac604b"},
 "config_extraction":{"resource_name":"Stealer.config.json","offset":1941572,
   "length":265,"mode":"plaintext-managed-resource"},
 "forensics":{"machine":"x64","dotnet":true,"pe_timestamp":"2083-05-27 03:58:54",
   "timestamp_likely_forged":true,"overlay_bytes":0},
 "assembly_identity":"Stub",
 "markers":["utf16_banner_aesthetic_by_arsentiy","utf16_exfil_header_x_panel_key",
   "ascii_resource_steer_config_json","ascii_identity_stub_exe",
   "ascii_intelix_nssdumpmasterkey","note:PE TimeDateStamp … likely forged"],
 "iocs":{"c2":["panel_upload=http://localhost:5000/api/upload",
   "ws_c2=ws://localhost:5000/api/c2/ws"],
   "campaign":["secretKey=b5bfb31e119a3a9328ef3c30fd5ac604b"],
   "other":["delivery=PANEL","panel auth credential: x-panel-key …"]},
 "artifacts":["drop file: %ApplicationData%\\WindowsHostManager.exe (hidden)",
   "HKCU\\…\\Run -> value \"WindowsHostManager\"","scheduled task …",
   "HKLM\\…\\Winlogon Userinit append","debug logs: whm_ws.log, whm_crash.log"],
 "secret_key_fingerprint":"514996f5f1f8... (len 33)",
 "notes":"PE machine=x64 dotnet=true overlay=0 bytes; config: plaintext managed
   resource 'Stealer.config.json' at file offset 1941572 (265 bytes)"}
```

Loader wrappers: when a PE carries `Microsoft.Security.Health` and no
plaintext config, the extractor reproduces `Loader/Program.cs` statically —
32-byte key at the last-section end, payload = rest XOR key[i%32] — and
extracts the config from the carved stealer. Verified by round trip on a
synthetic wrapper: carved payload sha256 equals the wrapped
`Stealer_20260710_124125.exe` exactly (`c59141c9…4d36db2`).

Self-test record: 14/14 real builds `identified=true` with configs
recovered (STUB ×3, STUB-MASQ ×10, FULL-C2 ×1); loose template
`config.json` → `builder-config-template`; non-family inputs (clean Go
fixture, Aura fixture, Raven Stealer, Octalyn build, Phantom SQLite dll) →
`identified=false`, exit 0. Full log: `work/family_briefs/Aesthetic/validation.txt`.

## 6. IOCs

Endpoints in the shipped corpus are **config-supplied** (per-build) and
sanitized (`localhost:5000`); nothing was fetched. Hard-coded literals are
marked ⚙.

- C2 / exfil (config-supplied): `panelUrl` = `http://localhost:5000/api/upload`
  (all 14; fake), derived WS `ws://localhost:5000/api/c2/ws`,
  `https://api.telegram.org/bot<botToken>/sendDocument` (unconfigured).
- Panel auth: `secretKey` per build — `b5bfb31e119a3a9328ef3c30fd5ac604b`
  (33 chars, as shipped), `ac80697514d400372a9a30fb75442449`,
  `8eb174f3d1e9aef4313bd967a8de83be` (one per Stub build);
  **`f1400fc423d8195940cf3a6bfc546111` shared by all ten `build_*`** (single
  campaign credential); `aesthetic_secret_key_123` (FULL-C2 template). The
  key authenticates both panel upload (`x-panel-key`) and WS auth (`key`) —
  capturing it allows campaign impersonation.
- Files (config-derived unless ⚙): `%APPDATA%\WindowsHostManager.exe`
  (hidden drop; name from `installName`), `%APPDATA%\whm_ws.log` ⚙,
  `%APPDATA%\whm_crash.log` ⚙, `%TEMP%\sht.xml` ⚙, loot zips
  `Stealer_<user>_<timestamp>.zip`.
- Registry / task ⚙ (FULL-C2): HKCU Run value `WindowsHostManager`; hidden
  task `Microsoft\Windows\HostManager\Service`; HKLM Winlogon `Userinit`
  second path.
- Network signatures ⚙: multipart `document` POST with `x-panel-key` header;
  WS upgrade to `/api/c2/ws`; JSON frames `{"type":"auth"…`,
  `{"type":"command"…`, `{"type":"camera_list"…`; binary WS frames starting
  `0x53`/`0x43`; shell output lines delimited `==AEST_DONE==`/`==AEST_CWD==`.
- Identities / strings ⚙: UTF-16 `Aesthetic by Arsentiy` (14/14);
  assembly names `Stub`, `SecurityHealthService`, `WindowsHostManager`;
  namespace `Microsoft.Security.Health` (loader); `Stealer.config.json`;
  `SQLite.Interop.dll` (1.0.118 version resource in all builds).
- Tradecraft: forged PE stamps (2012–2083), random 238–865 B overlays,
  Defender/Windows-component name masquerade, hidden scheduled task.

## 7. Validation record

TP matrix (all 14 compiled builds; suite `rules/aesthetic_suite.yar`;
score = Σ weights):

| file | sha256 | rules hit | score |
|---|---|---|---|
| Stealer_20260710_124125.exe | c59141c9e62c2c8539ff1118533231484f0dad71262ab2586b81b5f5a4d36db2 | Stealer_Build, Stub_Resource_Builder, Panel_Exfil, Builder_Config, InteliX | 16 |
| Stealer_20260710_131459.exe | 539e6fd9385f1721136b553c7979a84a57c0a429a8b853d876e73240ace4d11b | same 5 | 16 |
| Stealer_20260710_132418.exe | 59fd1b628edcbaf47de58f7c841a81e6c358fde311fb0b930e3d1565a09118b5 | same 5 | 16 |
| build_20260710_160545.exe | 5bbc0398660bf314a5ba9e435ee07c5837ae9a4313abae5245ac0a55a81b1946 | Stealer_Build, Masq_Stub, Panel_Exfil, Builder_Config | 14 |
| build_20260710_160908.exe | 68bd3971c734820e066589223aee273cb7263b26a504f47f6dbf6eb6fd734a46 | same 4 | 14 |
| build_20260710_161033.exe | b3b6925ea7dc3640f5a720638227a0835e708103d2cc62c3bb0c0214e048d0f2 | same 4 | 14 |
| build_20260710_161339.exe | fce4a71ababb078ca2b88d314386677215c989a0cba6988cb6f1265c7d9e4c68 | same 4 | 14 |
| build_20260710_161348.exe | 3a61e1ced79175bfad3ad789c649e31ed02a0b95d66c4bcab9f886661d084c35 | same 4 | 14 |
| build_20260710_163401.exe | b14fb62095b811a6d9e40ec135827ea12866a981a13947be16f2b25528d9569f | same 4 | 14 |
| build_20260710_170216.exe | a06a4d3189d4928cb96b4e09639ad54751e3a8b0552b2a23168b19b5948905a5 | 4 + InteliX | 16 |
| build_20260710_171323.exe | ba5ca177ef858ade5663ee9a44c5021958d453cb8d431036af2bd78951dbb945 | 4 + InteliX | 16 |
| build_20260710_181236.exe | eda897594d1a3be347582b024e8ee39c7d14d3f7b83150d86a45310053a3cbd1 | 4 + InteliX | 16 |
| build_20260710_181415.exe | 541e1e1f41573c5870a983b14c256d9f992974e5f06891256bded9604da97384 | 4 + InteliX | 16 |
| WindowsHostManager.exe | 7e8c715d0bb55b1ef6d425baa99d6ff0705b067b2c8a4b733fa5d5e94f05b6ad | Stealer_Build, Full_C2_RAT, Panel_Exfil, Builder_Config, InteliX | 17 |

FP scans (`yara -r` over the whole cross-family corpus):
`work/samples/{aesthetic,octalyn,phantom,raven,unix}` (incl. all `.cs`
source), `killstealers/testdata/fixtures/`, Titan analysis artifacts —
**zero hits outside `work/samples/aesthetic`** except two explained lineage
hits: `Aesthetic_InteliX_Collectors` on
`unix/Unix Suite/UnixStealerV2/Stub/stub.exe` and
`unix/Unix Suite/Builds/V2/Unix.exe` (both embed the InteliX
`NssDumpMasterKey` class — shared-kit intel, weight-2-only ⇒ score 2, below
min-score, so no Aesthetic misclassification; same pattern the kit
documented for RatonRAT's `StealAll.dll`). Inside `aesthetic/`, only
intended targets hit (14 builds + the two `config.json` templates under
`Aesthetic_Builder_Config_Template`). **No rule fires on C# source text.**

Extractor self-tests: see §5 and `validation.txt` — 14/14 family builds
identified with full config extraction (both GOOS builds compile clean);
`identified=false` + exit 0 on all non-family probes.

## 8. Limitations & known gaps

1. **Steal-only entry point not in the leak**: `Main/Program.cs` is the
   FULL-C2 flow; the steal-only stubs' `Main` (run collectors → send →
   exit) is inferred from binary strings and kit docs, not from shipped
   source. `autoSteal` scheduling was never traced (value `never` everywhere).
2. **No compiled loader or Liberium server in the corpus**:
   `Aesthetic_Loader_Wrapper` and `Aesthetic_Liberium_Panel` are
   source-derived and binary-unvalidated (0 corpus hits by design). The
   loader carve *is* validated by an exact round-trip against a synthetic
   wrapper (§5), not against a real loader sample.
3. **String-encryption gap**: the leak ships an obfuscator runtime
   (Obfuscator.Strings, ConstMelting, Anti\*). Builds produced with it would
   hide every YARA anchor used here; only metadata renaming (visible in 8/10
   `build_*`) was applied to the shipped corpus.
4. **Sanitized infrastructure**: all configured endpoints are
   `localhost:5000` placeholders; real-campaign panel hosts/IPs remain
   unknown. The per-build `secretKey` is the best campaign pivot.
5. **Kit discrepancies corrected** (documented for provenance): kit YARA
   ASCII/wide encoding bug (variant rules never fired on binaries); kit
   claim "no obfuscation" is imprecise (metadata renaming present); kit
   IOC literal `LiberiumSalt2` is really `LiberiumSalt2024`; kit
   `readModuleName` returns the first #Strings heap entry, which is not the
   module name on these builds (replaced by identity-marker detection).
6. **Lineage overlap**: the InteliX collector kit is shared with at least
   RatonRAT 4.0 (`StealAll.dll`, per kit) and the Unix stealer corpus — the
   lineage rule intentionally flags those; it is not an Aesthetic-brand
   detector.
