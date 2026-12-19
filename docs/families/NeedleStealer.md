# NeedleStealer

## 1. Overview

NeedleStealer is a modular stealer framework in active wild use, written
around a Go core with Go and Rust satellite modules and a rotating cast
of private loaders and crypters. This round's corpus (operator-supplied,
December 2026, five MalwareBazaar-tagged samples in AES archives with the
standard `infected` password) captures a complete December-2026
generation: the Go core build, the Go extension-interceptor build, the
Rust hidden-desktop remote agent, the `aethsync` .NET Native AOT loader
and the "Ruecker and Sons" fake-CA-signed crypter stage. The framework
is publicly documented — Malwarebytes (April 2026, the
tradingclaw.pro campaign: a modular Go infostealer with functions in
the `ext` package, an extension module that controls browsers /
redirects traffic / injects scripts / replaces downloads, malicious
browser extensions that call home with API keys, and Rust wallet
spoofers for Ledger, Trezor and Exodus) and Arctic Wolf Labs (July
2026, the CastleLoader/Noidret chain with the Rust desktop wallet
spoofer and the Go ad-blocker-extension installer). The kit's
branding is consistent across every payload module: `needle_*`
identifiers, `needle-app` / `needle_client` modules, and the
`alk_<64 hex>` panel API key format shared by both Go builds
**including the same live key value in both** — one operator, two C2
endpoints, one campaign.

| sha256 | role |
|---|---|
| `b3b1b40a09c8b7f32ce5e43675500091e300962130d0a881dca34273ce7ac281` | the Go core (`needle-app`, go1.25.0, 10.8 MB) — full offline harvester |
| `7a43461961a2e4aa94b537b083b6ab090532857cbfe5a412efa142c637bc8f3e` | the Go extension interceptor (module `text`, go1.24.0, 10.5 MB) |
| `64d6925c0c945e4867e62a6218ab12415de10354471a99ccf32150b4efb36f8d` | the Rust remote agent `needle_client` (hidden desktop, 7.9 MB) |
| `ba09e7d844575315ac839b80e2e306a9f6dd6de5dad5c10e47074e741899765d` | the `aethsync` Native AOT loader (13.6 MB, encrypted `.gfx` container) |
| `94fc8f2c42dba35799a2d4dff80ffe2f9bead57ae9ae9f2bbdd897b4d381265c` | the Ruecker-and-Sons-signed crypter stage (7.2 MB, wiped imports) |

Everything below was recovered statically; nothing was ever executed,
interpreted or emulated.

## 2. Provenance

- Operator-supplied wild corpus (five SHA256-named MalwareBazaar
  archives, December 2026), extracted with the standard `infected`
  password; the uploader confirmed MalwareBazaar availability at
  collection time.
- Public record: Malwarebytes "Needle Stealer" (April 2026) documents
  the same architecture this corpus carries — Go modular core,
  `ext`-package extension module, wallet spoofers, distribution by
  Amadey / GCleaner / CountLoader/DeepLoad, an iviewers.dll
  DLL-hijacking first stage and process hollowing into RegAsm.exe.
  Arctic Wolf Labs (July 2026) adds the CastleLoader/Noidret delivery
  chain, the Rust desktop wallet spoofer and the Go extension
  installer, with kileant.com C2 and noidret.com / quiantar.com
  payload hosting.
- The `aethsync` loader identity is known from public UnpacMe analyses
  of the same family (random startup executable names such as
  `a0vv8uTBtvVuZGb0.exe`, per the Glarysoft startup catalog).
- The crypter's Authenticode identity ("Ruecker and Sons",
  "Windler - Goldner Worldwide", support@rueckerandsons.io) is
  fronted by a fabricated corporate web presence (LinkedIn persona
  set, job postings in Lebanon) — a private-CA certificate fraud, not
  a legitimately issued code-signing certificate.

## 3. Technical analysis (all findings static-verified)

### 3.1 The Go core (`needle-app`, b3b1b40a)

A 64-bit Go PE (go1.25.0, `-trimpath`, CGO_ENABLED=0, build ID
`b6-eBPki-cGtEPb93nkP/FpCprF0OkT0RcPMrmvcs/CJFB0-xDqF9V5pwWFOVR/DV7cAmOV7okUmEiGyrKF`,
module `needle-app (devel)`, PE timestamp zeroed, imports limited to
kernel32.dll), statically linked with modernc.org/sqlite
(pure-Go SQLite amalgamation — no locking extension) plus
dustin/go-humanize and the bigfft/memory/mathutil support crates.
403 needle function symbols survive in the pclntab; the module map:

- `needle-app/internal/api` — the panel client: `Config.normalize`,
  `DefaultConfig`, `FetchConfig`, `InitHarvestSession`,
  `ReportHarvestProgress` / `ReportHarvestFailed` /
  `ReportHarvestTerminated`, `StartSessionKeepalive` /
  `pingSessionKeepalive` / `touchSessionKeepalive`,
  `StopSessionKeepalive`, `Get` / `PostJSON` / `PostFile` / `Upload` /
  `UploadWithRetry` / `retryDo`, `PatchJSON`, `ZipDir` /
  `registerBestDeflate` / `shouldSkipZipFile` / `zipMethodFor`,
  `NewMeta`, `DebugExit` / `IsDebug`, `WaitForExit`,
  `installPlatformShutdownHandler`, `RegisterHarvestShutdown` /
  `RunHarvestShutdown` (files: client.go config.go debug.go
  keepalive.go session.go shutdown.go shutdown_windows.go upload.go).
- `needle-app/internal/chromium` — the browser harvest:
  `KnownBrowsers`, `Browser.Profiles`, `findDB`, `findExe`,
  `ChromeToUnix`, `ReadLocalState`, `parseAppBoundKeyBlob`,
  `decodeElevationAESKey`, `getV10Key` / `getV20Key`, `DeriveKeys`,
  `RawKeys`, `decryptAESGCM`, `DecryptValue`, `DecryptCookieValue`,
  `decryptVal`, `dpapiDecrypt`, `elevatorDecrypt`, plus per-table
  dumpers `passwords.DumpLogins`, `cookies.Dump`, `cards.Dump`,
  `history.Dump`, `autofill.Dump`, `tokens.Dump` and
  `needle-app/internal/extensions.Dump` (files: browser.go
  browsers_windows.go localstate.go keys_windows.go
  decrypt_windows.go dpapi_windows.go elevator_windows.go
  inject_windows.go asm_windows.go + the dump/ subpackages).
- the runtime-code side of the ABE bypass, unique in this corpus: a
  hand-rolled x64 assembler (`x64asm` with emit/imm32/imm64/lea*/load*/
  mov*/xor*/storeQW/callRAX/callVtable/patchJmp/ret — 38 methods) that
  `buildShellcode` turns into position-independent stubs;
  `resolveAPIAddrs` resolves the COM vtable entry at runtime and
  `tryInjection` / `decryptViaInjection` inject the stub into a live
  browser process so `IElevator::DecryptData: 0x…` runs *inside the
  browser's own trust boundary* (the `v20 decrypt: no elevator config`
  string marks the fallback path). This is the Go-native equivalent
  of the ASK Stealer IElevator battery.
- `needle-app/internal/firefox` — `Profiles`, `profilesRoot`,
  `ExtractMasterKey`, `DecryptField`, `decrypt3DESCBC`,
  `decryptAESCBC`, `decryptPBES2`, `decryptASN1Format`,
  `decryptNewFormat`, `removePKCS7` + logins/cookies/history/autofill
  dumpers (crypto.go paths_windows.go).
- `needle-app/internal/telegram` — `tdataPath`, `copyTdata`, `Dump`
  (Telegram Desktop tdata, config-gated by `json:"telegram"` /
  `json:"telegram_files"`).
- `needle-app/internal/ftps` — `DumpWinSCP` + `decryptWinSCPPass`,
  `DumpFileZilla` + `parseFZServers` / `filezillaPaths` (winscp.txt
  report file).
- `needle-app/internal/wallets` — `Dump` (nine closures),
  `dumpArmory`, `dumpAtomic`, `dumpBitcoinCore`, `dumpCoreWallet`,
  `dumpElectrum`, `dumpExodus`, `dumpMonero`, `gcmOpen`,
  `tryDecryptSeco` (SeCo wallet GCM decrypt attempt),
  `copyDir` / `copyDirRecursive` / `getPaths`, plus the
  `needle-all-wallets` txt-file sweep and `txt_wallet_grab` /
  `txt_wallet_files` config.
- `needle-app/internal/filegrab` — `Dump`, `DumpDocs`, `walkRoot`,
  `desktopRoots` / `usersRoot` / `fixedDriveRoots`, `driveTagFromRoot`,
  `wantDocName` / `wantName`, `skipPathAggressive` / `skipPathLight`,
  `skipDirByName` (the `doc_grab` / `doc_files` config).
- `needle-app/internal/screenshot.Capture`,
  `needle-app/internal/system` (getHWID, getSID, getRAM, getPSInfo,
  getNetworkInfo, getLocaleName, detectLaptop, regString,
  writeGPUInfo, writeDisplayInfo, writeInstalledApps,
  writeProcessList — MachineGuid under
  `SOFTWARE\Microsoft\Cryptography`, ip-api.com geolocation) and
  `needle-app/internal/util` (CopyToTemp, Sanitize).
- `main` — `runChromium` / `runFirefox` / `runTelegram` / `runWallets`
  / `runFTPs` / `runSafe` (with `withMetaLock` serializing the
  harvest log), `packAndUpload` / `UploadWithRetry`, `appendAllPasswords`,
  `copyRawFiles`, `saveKeys`, `dumpToFile` (counter closures
  Total/Decrypted/Skipped and a per-generation variant counting
  V10/V20/Legacy), `hideConsoleWindow`, `killBrowsers`, `logBasePath`,
  `platformComputerName` / `platformUserName`, `printKeyStatus`,
  `recoverPrint`.

The C2 surface is a session-oriented panel API: the build constants
are the panel key `alk_2c0b08f304aa2cf85dbf489485cf4079d323b1117b66a88ee701f5613aabad4b`
and the server `https://dubl2allremriki.com/api/v2`; the runtime
endpoints are `/api/v2/needle-core/data/config` (FetchConfig),
`.../upload` (PostFile, zip with best-deflate, `%05d.zip` part
naming), `.../session/init` and `.../session/progress`, with
keepalive heartbeats, harvest-terminated reporting and HWID/
deviceId/uploadId identity fields. The remote config schema (from the
surviving `json:"..."` tags) gates browsers, chromium
(encryptedPassword/encrypted_key/os_crypt/logins/keys/tokens/cookies/
cards/history/autofill/extensions/info_cache), firefox, telegram,
telegram_files, screenshot, doc_grab/doc_files, txt_wallet_grab/
txt_wallet_files, wallets/walletType and ftps. The binary also carries
`http://localhost:9642` — the interceptor's local API endpoint —
compiled in as the shared session check address.

### 3.2 The Go extension interceptor (module `text`, 7a434619)

A 64-bit Go PE (go1.24.0, `-trimpath`, CGO_ENABLED=0, build ID
`UxEMagr_u97QRCmJckEu/HIcSoFUZJy4XwmZZ-kOE/RW-sNhAhpaq0AhrX3bcf/VjnDEd3okKw-tq6XYkWs`,
module path literally `text`, PE timestamp zeroed, kernel32-only
imports, gopsutil/wmi/go-ole for system inventory). This is the
Malwarebytes-documented `ext` module generation:
`ext/internal/chromium` (with `internal.BrowserType`,
`CreateManifestForPath`), and only seven of its own function symbols
survive `-trimpath` — `main.main` (+func1/func2 closures and a
gowrap), and `main.selfDelete`, the self-destruct routine.

The build embeds its full `cfg.json` (carved as an artifact by the
extractor):

| key | value in this build |
|---|---|
| `api_key` | `alk_2c0b08f304aa2cf85dbf489485cf4079d323b1117b66a88ee701f5613aabad4b` |
| `server_url` | `https://allremdeskriki.com/api/v2` |
| `self_destruct` | `true` |
| `base_extension` | `false` |
| `wait_for_browser_close` | `false` |
| `intercept_original_password` | `false` |
| `intercept_skip_autostart` | `false` |
| `pin_replaced_extensions` | `false` |
| `smart_pin_replaced_extensions` | `true` |
| `harvest_two_factor` | `false` |
| `debug_log` | `false` |
| `ext_manifest` | a full Chromium Secure-Preferences registration blob |

The `ext_manifest` is the pinning primitive: an extension registration
with `creation_flags 38`, `from_webstore: false`, an empty
`first_install_time`, an `active_permissions` block granting
`declarativeNetRequest`, `declarativeNetRequestWithHostAccess`,
`scripting`, `history`, `notifications`, `storage`, `tabs`,
`webNavigation`, `sidePanel` and `<all_urls>` explicit/scriptable host
access, a `dnr_static_ruleset` (id 1, checksum 272151422), and
`webNavigation.onCommitted` service-worker event filtering — a
traffic-redirecting, script-injecting, download-replacing malicious
extension pinned so it cannot be removed by sync repair. The module
serves a local API on `http://localhost:9642/api/v2` (extension↔host
channel), writes the extension profile into `Secure Preferences`,
launches the genuine browser (chrome/msedge/brave/opera paths and
`msedgewebview2.exe`) with `--type="%s" %s` and a `svc.exe` image
name, packs `cfg.json` / `base.zip` / `ctrl.zip` / `meta.zip`
harvest bundles, tracks `pending_process` / `pending_thread` /
`current_index` / `last_update` state, applies the config-driven
`blocked` domain list, uploads with `{HWID}` / `deviceId` /
`uploadId` `%05d.zip` naming, and targets the
metamask/coinbase/phantom/binance/safepal/tronlink/solflare wallet
extension set (`needle-all-wallets`,
`--needle-wallet-dbg-watch`). The `pin_replaced_extensions` /
`smart_pin_replaced_extensions` switches select how aggressively the
fake extension is re-pinned against browser repair.

### 3.3 The Rust remote agent `needle_client` (64d6925c)

A 64-bit Rust PE (PDB `needle_client.pdb`, ~672 cargo registry crates,
rustls for TLS, PE timestamp 2026-08-11, import set includes
d3d11/dxgi (GPU screen capture), pdh (perf counters), ws2_32,
secur32, crypt32, ntdll). Seven sections including two custom ones:
`.cfg` (512 bytes, **all zero in this build** — a builder-patchable
config slot: builds patched there override the embedded config) and
`.meta` (7,168 bytes, entropy 7.23 — a position-independent blob whose
prologue resolves `KERNEL32.DLL` → `VirtualProtect` +
`FlushInstructionCache` and `NTDLL.DLL` → `NtProtectVirtualMemory`
ahead of MSVC-object x64 code with `.text$mn` / `.rdata$voltmd` /
`.rdata$zzzdbg` section markers; the extractor carves it as a
forensic artifact).

The embedded config (carved as an artifact):

```json
{
  "needle_server": "http://136.244.100.54:9643",
  "needle_secret": "180a7d9a7494294841bc2af52b9e9b77c85855ac3e5022c8eaeb37f4a08d0e40",
  "auto_start": true,
  "debug": false
}
```

with an `agent_id` field in the compiled config struct. The agent is
the hidden-desktop module of the framework: it spawns a hidden desktop
and a hidden input thread (`needle-hidden-capture`,
`needle-hidden-input`, `spawn hidden-input thread`), creates the
`Local\NeedleRemoteAgentSingle` named object, and drives the victim's
*real* browsers inside hidden profiles — Chrome/Edge/Brave
(`NeedleHiddenProfile`, `NeedleHiddenEdgeProfile`,
`NeedleHiddenBraveProfile` under a `...\AppData\RoamingNeedleHidden`
tree) and Firefox (`NeedleHiddenProfile` under
`APPDATAMozilla\Firefox\`) — with per-browser path fallbacks and
"chrome.exe not found"-style diagnostics, `taskkill /F /T /PID`
cleanup of competing browser processes, autostart persistence, and
D3D11/DXGI-based screen capture for live remote viewing. Its own
source layout survives in panic locations: `src\main.rs`,
`src\client.rs` (1290/1295/1448), `src\client\legacy\client.rs`
(222/263/292), `src\hidden_desktop.rs` (72), `src\hidden_input.rs`
(84), `src\config\mod.rs`, with module paths
`needle_client::hidden_desktop` / `needle_client::hidden_input` and
an explicit "embedded cfg.json must be valid JSON with needle_server
and needle_secret" validation error.

### 3.4 The `aethsync` loader (ba09e7d8)

A 64-bit .NET **Native AOT** binary (PE timestamp 2026-07-02,
`System.Private.CoreLib` / `System.Private.TypeLoader` /
`System.Private.Reflection.Execution` NativeAOT markers, the
`Moonshine.Core` runtime shim, manifest
`Peridot.DesktopUtility` v3.2.0.0, version resource
CompanyName/FileDescription/ProductName `aethsync`,
OriginalFilename `aethsync.dll`, FileVersion 1.0.0.0, assembly hash
`2559e39b5d704f685b560eb610de665ef2720f158`, asInvoker). It carries a
custom `.gfx` section — 10,514,944 bytes at entropy 8.00 — an
encrypted payload container sized to hold a Needle Go build (the
corpus Go binaries are 10.5–10.8 MB), plus a 2,097,152-byte trailing
overlay of a repeating 4-byte pattern (`-,/.` — 2D 2C 2F 2E × 512K):
pure size-padding / AV-scoring padding. The loader identity is known
from public UnpacMe analyses of the same campaign (random startup
names like `a0vv8uTBtvVuZGb0.exe`).

### 3.5 The Ruecker-and-Sons signed crypter (94fc8f2c)

A 64-bit MSVC-lineage PE (PE timestamp 2026-03-31) whose entire body
from +0x40000 onward runs at entropy 8.0 and whose **import table is
empty** (runtime resolution through `LoadLibraryA`). The stub carries
a German-typo Config-class cluster — `ConfigVerifyer`,
`ConfigGenerator`, `ConfigOpenReader`, `CompressDecodeConfig`,
`EvaluateConfig`, `InterpreterReceiveConfig`,
`SerializerEstimateConfig`, `LockConfig`, `UnlockConfig`,
`ConfigBuilder` — plus `MapVirtualKeyA` (a keylogger hint inside the
stub) and `App.exe`. It is Authenticode-signed with a 9,968-byte
PKCS#7 blob whose chain is an operator-run private CA masquerading as
a code-signing vendor:

- leaf: `CN=Ruecker and Sons, OU=Enterprise Architecture,
  O=Windler - Goldner Worldwide, L=North Wendell, ST=Oregon, C=FR,
  email=support@rueckerandsons.io`, serial
  `0E9B188EF9D02DE7EFDB50E20840185A`, sha384WithRSAEncryption
- intermediate: `CN=Ruecker and Sons Intermediate CA 1`, issued by
  `CN=Ruecker and Sons Autorite de Certification` (the same fake
  company, self-run root)
- the blob also carries genuine DigiCert root and RFC3161
  timestamp-responder certificates — only the *timestamping* is
  real; the signature chain will not validate on stock Windows
  (untrusted root), but scanners and eyeballs that only check
  "signed?" are satisfied. The embedded corporate web presence
  (`www.rueckerandsons.digital`, LinkedIn persona set) is fabricated.

The Authenticode program digest is
`24664c0141b59aa3e6059f2360ca36004ec0de7689a9cf6cd449f06864add11b`
(the extractor recovers it from the SpcIndirectData structure). The
encrypted body carries no needle bytes; its attribution to the
Needle corpus is co-occurrence, documented as such in the rules and
the extractor (advisory weights).

## 4. YARA suite

`rules/needlestealer_suite.yar` — seven component rules:

| rule | weight | target / conjunction |
|---|---|---|
| `NeedleStealer_GoCore_ID` | 3 | `needle-app` + 2 of 4 `/api/v2/needle-core/data/*` paths + 4 of 8 main-package run anchors |
| `NeedleStealer_GoExt_ID` | 3 | 4 of 8 interception config tags + 2 of 3 harvest zips + 2 of 6 supports (alk_/ext pkg/localhost:9642/...) |
| `NeedleStealer_RustAgent_ID` | 3 | `"needle_secret"` + `"needle_server"` JSON keys + 3 of 9 hidden-desktop object anchors |
| `NeedleStealer_GoCore_Support` | 1 | 6 of 15 capability anchors (IElevator fmt, v20 fallback, ABE key, telegram/wallet/winscp battery, x64asm, session reporting) |
| `NeedleStealer_RustAgent_Support` | 1 | 5 of 12 structural anchors + the `.cfg`/`.meta` custom-section shape |
| `NeedleStealer_Loader_Aethsync` | 2 | `.gfx` section + 3 of 6 identity/junk anchors (advisory: encrypted body carries no needle bytes) |
| `NeedleStealer_Crypter_Signed` | 2 | 4 of 9 Config* cluster + `rueckerandsons` + an Authenticode data directory (advisory, same caveat) |

Validation: 5/5 corpus positives (weights 3/3/3/2/2 + both w1
supports on the Go core and the Rust agent), 0 fires on 1,303
negatives (fixtures, sample_tests, all 124 shipped extractor binaries,
both pipeline binaries, system files, and the entire ASK Stealer kit
corpus as off-family material) and 0 self-matches (anchors stored
XOR-hex-encoded in the extractor source).

## 5. Extractor

`toolsrc/needlestealerextractor` → `extractors/NeedleStealer{,.exe}`
(go1.24.5, `-trimpath -ldflags "-s -w"`), five variants:
`go-core`, `go-interceptor`, `rust-remote-agent`, `aethsync-loader`,
`signed-crypter` — plus an honest `identified:false` for everything
else. It parses the PE minimally (sections, security directory,
timestamp with forged/zeroed classification), extracts the embedded
cfg.json fragments (all eleven interceptor keys, the four agent
keys), the `alk_` key set, the `/api/v2` server URLs with a
host-validity filter (Go string-table concatenation artifacts like
`http:///api/v2…` are rejected), Go build metadata (version, build
ID, module, `-trimpath`), the ext-manifest pinning shape, the
`.cfg`/`.meta` custom sections (with the zeroed-slot check) and the
`.gfx`/overlay container metrics, and carves three forensic
artifacts: the interceptor's embedded cfg.json (including the
Secure-Preferences blob), the agent's embedded cfg.json, and the
agent's `.meta` position-independent blob. The signed-crypter
variant additionally recovers the Authenticode program digest and
the fake-CA subject strings from the WIN_CERTIFICATE blob. All 139
anchors are XOR(0x5A)-hex-encoded so the compiled binaries cannot
self-match the suite.

## 6. IOCs (recovered statically from this corpus)

- `https://allremdeskriki.com/api/v2` — interceptor C2 (this build)
- `https://dubl2allremriki.com/api/v2` — core C2 (this build)
- `http://136.244.100.54:9643` — needle_client agent control endpoint
- `http://localhost:9642` — interceptor local extension API (host
  channel, not an exfil endpoint)
- `alk_2c0b08f304aa2cf85dbf489485cf4079d323b1117b66a88ee701f5613aabad4b`
  — the shared panel API key (same value in both Go builds)
- `180a7d9a7494294841bc2af52b9e9b77c85855ac3e5022c8eaeb37f4a08d0e40`
  — the agent needle_secret
- `Local\NeedleRemoteAgentSingle` — agent named object
- `needle_client.pdb` — agent build path
- Go build IDs `b6-eBPki-cGtEPb93nkP/…/DV7cAmOV7okUmEiGyrKF` (core)
  and `UxEMagr_u97QRCmJckEu/…/VjnDEd3okKw-tq6XYkWs` (interceptor)
- `aethsync` / `Peridot.DesktopUtility` 3.2.0.0 / assembly hash
  `2559e39b5d704f685b560eb610de665ef2720f158` — loader identity
- "Ruecker and Sons" fake CA: leaf serial
  `0E9B188EF9D02DE7EFDB50E20840185A`, subject
  `support@rueckerandsons.io`, program digest
  `24664c0141b59aa3e6059f2360ca36004ec0de7689a9cf6cd449f06864add11b`
- Public-record context C2s (not in this corpus; see §2):
  tradingclaw.pro, studypages.com, chrocustumapp.com,
  chrocustomreversal.com, google-services.cc, coretest.digital,
  reisen.work, kileant.com, noidret.com, quiantar.com

## 7. Validation record

Full matrix in `work/validations/needle-stealer.json`: YARA 5/5
positives with the intended weights and 0/1,303 negatives; extractor
5/5 positives with exit 0 and correct variants, 0 identification
fires on 2,175 negatives (every negative exits 0 with
`identified:false`), 0 suite self-matches on the compiled pair;
serial timing 0.09–0.24 s per corpus sample and < 0.03 s off-family.
`nothing_executed: true` throughout.

## 8. Limitations

- The crypter and the aethsync loader bodies are encrypted and carry
  no needle bytes; their rules and extractor variants are advisory
  (weight 2) and their attribution rides on corpus co-occurrence
  plus the public campaign record. If the same crypter ships with
  another family's payload, the rules will fire on the *stage*, not
  the payload — the family scoring tolerates this by design (the
  payload components out-weigh stages 3:2 in any mixed sample).
- Config values (server_url, api_key, needle_secret, the interceptor
  switches) are per-build constants; the extractor reports only what
  is compiled into the analyzed sample.
- The `.meta` blob's inner logic is not decoded (its import prologue
  and MSVC object markers are documented; the body is encrypted
  beyond the prologue in the file image and is mapped/decrypted at
  runtime).
- The `text` module's interceptor function bodies do not survive
  `-trimpath` beyond `main.*`; its behavior map is reconstructed
  from the embedded config, struct tags and string tables, matching
  the public Malwarebytes behavioral description.
- PE timestamps of the Go builds are zeroed (reproducible builds);
  corpus chronology is anchored on the Rust/PE-real timestamps
  (2026-03-31 crypter, 2026-07-02 aethsync, 2026-08-11 agent) and
  the MalwareBazaar upload dates.
