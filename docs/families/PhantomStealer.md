# PhantomStealer (a.k.a. "Phantom" .NET stealer/RAT kit, "Phantom Softwares")

## 1. Family overview

PhantomStealer is a .NET 8 commodity stealer/RAT **builder kit** whose stub
is a fork of the public **Stealerium** codebase, rebranded as "Phantom
Stealer" / "Phantom Softwares" (phantomsoftwares.site). The kit comprises a
WPF **builder** (`Phantom/Builder.exe|dll`) that patches a Costura-packed
WPF **stub template** (`Phantom/Stub/stub.exe`, 7,369,728 bytes) and emits
operator-configured builds exfiltrating via **Telegram bot API, Discord
webhook, or SMTP** (with SSL toggle), with gofile.io as fallback upload.

Capabilities (statically verified in the stub; none executed):

- Browsers: Chromium/Firefox/Edge/Opera — passwords, cookies, credit
  cards, history, autofill, bookmarks, downloads; CDP-based cookie
  grabbing against app-bound encryption (spawns headless Chrome/Edge with
  `--remote-debugging-port` and reads `http://localhost:{port}/json`).
- Wallets: local wallet dirs (Electrum, Exodus, Atomic, Guarda, Coinomi,
  TronLink, TrustWallet) + browser-extension wallets
  (`Local Extension Settings` walk incl. "Phantom Wallet").
- Messengers: Discord token regex + leveldb, Telegram `tdata`, Element,
  Signal, Tox, ICQ, Skype, Pidgin, Outlook.
- VPN configs (NordVPN/OpenVPN/ProtonVPN), gaming (Steam, BattleNet,
  Minecraft incl. screenshots, Uplay), Windows product key, Wi-Fi
  profiles, sysinfo, process list, installed apps, directory tree.
- Keylogger with active-window tracking and a **PornDetection**
  NSFW-screenshot module; webcam + desktop screenshots.
- Anti-analysis: suspicious username/hostname/GPU/process/service/IP/
  machineGuid, emulator, hosting, sandbox checks — any hit triggers
  self-destruct (`Melt`); file-hiding + creation-time forging.
- Persistence: `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
  with a hidden install directory.
- Exfil: password-protected zip (runtime-generated password, announced
  in the report body: `Archive password is: "`) via the configured
  channel; `https://{server}.gofile.io/` fallback (`GofileFileService`).

Lineage/versions: the corpus contains one kit version — stub template
`Version = "v2.0"` placeholder, .NET 8 runtime deps, Wpf.Ui 3.x style
builder. `Stub + Builder.zip` file dates: 2025-06-16 (stub/Builder.exe
apphost), Builder.dll modified 2025-08-13. **Not to be confused with the
"PhantomNet" MaaS brand of the Void family** (rules/void_suite.yar): the
two share nothing technically — Void is native MinGW/Python/bootkit, this
kit is .NET/Cecil-patched. Likewise the "Phantom" Solana wallet is an
attack *target* string ("Phantom Wallet") that appears in several
stealers (incl. the sibling UnixStealerV2) and is deliberately never used
as evidence by this suite.

## 2. Kit provenance

The ZAI extractor ZIP (`Phantom_Extractor_Work`) delivered:

| Artifact | Size | Content | What we did with it |
|---|---|---|---|
| `Phantom_ResponseKit_v1.0_r1/Phantom_ResponseKit_v1.0/source/main.go` | ~24 KB | Kit extractor: minimal BSJB/#US parser, PBKDF2-HMAC-SHA1 (hand-rolled), AES-256-CBC decrypt, format-driven labeling, template detection | **Ported** to `toolsrc/phantomextractor/main.go` under the KillStealers extractor contract (argv[1], `PhantomStealer_extractor_output.json`, `KSEXTRACT:JSONFILE:` marker, always-exit-0-on-completion); added builder detection, sibling-kit discrimination, campaign-IOC scan |
| `.../Phantom.yara` | 3.7 KB | 4 rules (Stub_Built, Stub_Template, Builder, Stealerium_Lin) + `Phantom_stub_base` private helper | **Adapted** into `rules/phantom_suite.yar` (family label `PhantomStealer`, weights/confidences/reference metas, Phantom-unique marker subset, brand + crypto-constant rules added, `pe.is_pe` guards) |
| `.../iocs.json` | 3.7 KB | Kit IOCs: sha256s, config scheme, crypto constants | Verified against the corpus (all hashes match), reused constants, cross-checked |
| `.../writeup.md`, `progress.md`, `README.md` | 7.8 KB + logs | Kit analysis report & case log | Re-derived key claims independently (markers, constants, ciphertext, builder identifiers) — all confirmed |
| `.../PhantomExtractor.exe` | Go PE | Kit-built extractor binary | Not executed; static string check only (contains the salt/key as ASCII Go constants; our rules do not hit it — the wide `ENCRYPTED:` requirement is not met by Go string literals) |
| `.../test/synthetic_built_{smtp,telegram}.NOT-RUNNABLE.testartifact.exe` | 7.4 MB each | Analyst-synthesized built stubs (#US-append emulation of `ReplaceConfigParams`) | Primary extractor TP corpus; also YARA TPs. Not runnable by design; never executed |
| `samples/Stub + Builder.zip` → `work/samples/phantom/Phantom/` | ~60 MB | Real kit distribution: `Builder.exe` (native apphost, 138,752 B), `Builder.dll` (353,280 B, WPF builder), `Builder.pdb`, `Stub/stub.exe` (7,369,728 B template) + full dependency sets (Mono.Cecil, Spectre, Wpf.Ui, BouncyCastle, SQLite, SharpZipLib, Costura) | Statically analyzed; stub.exe and Builder.dll are the YARA TP anchors |

**Authorship/provenance note:** this is an older kit authored by an
**earlier GLM version** (kit writeup dated 2026-11-01, "malware-lab
(static analysis node)"), as opposed to the current GLM-integrated
families. The kit's own validation record (689-file zero-FP run) predates
the current corpus — notably it does not mention the UnixStealerV2
sibling, which we found shares the Stealerium crypto constants and was
designed around explicitly (see §7).

## 3. Technical analysis

### Component layout

```
Builder.exe  (native .NET 8 apphost, 138,752 B — stock bootstrapper for Builder.dll)
Builder.dll  (WPF builder, unobfuscated, PDB shipped)
   Phantom.Builder.{App, Build, Crypt, DiscordBuild, MainWindow, SerialLogin,
                    Smtp, Telegram, Properties.Settings, DarkSideActivator}
Stub/stub.exe (.NET 8 WPF stub template, Costura/Fody-packed)
   Phantom.Stub.*  + residual Stealerium.Stub.Helpers namespace (lineage evidence)
   Costura-compressed deps: BouncyCastle.Cryptography, SQLite (PCLRaw+e_sqlite3),
   Wpf.Ui, SharpZipLib, Newtonsoft.Json, Polly, PasswordGenerator, System.Net.Http.Formatting
```

Builder flow (`Phantom.Builder.Build`): `ReadStub → ReplaceConfigParams →
IterValues → BuildStub → AddStealthResources → WriteStub` — Mono.Cecil
patches the stub's **#US user-string heap**, replacing the 19 template
placeholders with encrypted operator values. `Crypt.EncryptConfig` holds
the constants as FieldRVA static arrays. The builder performs **live
validation** of operator credentials before building
(`TokenIsValidAsync`, `WebhookIsValidAsync`, `SmtpsendEmail`) and has a
serial-number gate (`SerialLogin`: `LicenseMachineGuid`,
`LicenseDuration`) plus a nag helper (`DarkSideActivator`).

`Builder.exe` itself is a stock apphost (embedded target string
`Builder.dll`, apphost.pdb paths, linkid 798306) — it carries no
family-unique managed evidence (documented YARA non-match; the evidence
lives in Builder.dll).

### Config format (`Phantom.Stub.Config`, 20 static fields)

Initialized in `.cctor` from #US literals; template holds
`"--- FieldName ---"` placeholders (Version is plaintext `"v2.0"`):

```
Version, RbTelegram, RbDiscord, RbSmtp, TelegramAPI, TelegramID,
DiscordWebhook, SmtpServer, SmtpSender, SmtpPassword, SmtpPort,
SmtpReceiver, CbEnableSsl, Debug, Mutex, AntiAnalysis, Startup,
StartDelay, WebcamScreenshot, Keylogger
```

Built state: every value stored as `ENCRYPTED:<base64(AES-256-CBC)>`;
runtime `StringsCrypt.DecryptConfig` strips the prefix, base64-decodes
and decrypts (non-prefixed values pass through).

### Crypto (identical in Builder.dll and stub — public Stealerium constants)

- salt  `f3o3K-11=G-N7VJtozOWRr=(tNZBfK+bS7Fy` (36 B)
- key   `;&KF!M!h8^iT:<)a?~mXeN*~o?gN[v@rQ=B` (35 B)
- PBKDF2-HMAC-SHA1, 1000 iterations, one 48-byte stream → 32 B AES key
  + 16 B IV; AES-256-CBC, PKCS7.

Decoded example — kit template code constant (present in every Phantom
stub, template or built):

```
#US: ENCRYPTED:BncRbgTGet4L+mKqD8dz7h8EdEcrI2Pbm5InYO5Ff/I=
  → https://api.telegram.org/bot
```

Decoded example — synthetic SMTP build (kit test artifact, full 5-tuple):

```
SmtpServer=smtp.phantom-test.local  SmtpSender=phantom@test.sender
SmtpPassword=S3cr3tPass!  SmtpReceiver=victim@test.receiver  SmtpPort=587
booleans: 5 true / 4 false (multiplicity preserved: identical ciphertexts repeat)
```

### Anti-analysis / stealth

Username/hostname/GPU/process/service/IP/machineGuid/emulator/hosting/
sandbox checks → self-destruct; hidden install dir + forged creation
time; `Melt` self-delete; per-build `Mutex`.

### Per-version notes

Only one version in corpus. The kit's writeup notes real operator builds
may differ (per-build tweaks); the decrypt constants are template-fixed,
so recovery holds as long as the kit keeps its Stealerium-derived
`StringsCrypt`.

## 4. YARA suite — `rules/phantom_suite.yar`

Compiled clean with `yara --fail-on-warnings` and `yarac` (4.5.2). All
rules guard `uint16(0) == 0x5A4D and pe.is_pe`; every meta.family is
`PhantomStealer`; wide strings were byte-verified against stub.exe
(UTF-16LE, offset-checked).

| Rule | Weight | Detects what | Validated against |
|---|---|---|---|
| `PhantomStealer_Stub_Built` | 5 | Phantom.Stub+StringsCrypt core AND ≥9 wide `ENCRYPTED:` #US values (template has 2, Unix build ≤5) | both synthetic builds (17/14 values) |
| `PhantomStealer_Stub_Template` | 4 | core AND 4 of 12 Phantom-only wide `--- Field ---` placeholders (shared Stealerium marker names deliberately excluded) | stub.exe, both synthetics (retained markers — documented heap-append artifact) |
| `PhantomStealer_Builder` | 5 | `Phantom.Builder` + 3 of 8 kit method identifiers (ReplaceConfigParams, EncryptConfig, DarkSideActivator, TokenIsValidAsync, WebhookIsValidAsync, SmtpsendEmail, AddStealthResources, LicenseMachineGuid) | Builder.dll (8/8 identifiers) |
| `PhantomStealer_Brand_Markers` | 4 | hard-coded `phantomsoftwares` / `Oldphantomoftheopera` wide brand literals (exfil-report footer; obfuscation-tolerant) | stub.exe, Builder.dll, both synthetics |
| `PhantomStealer_Config_Crypto_Constants` | 3 | salt+key FieldRVA arrays AND ≥9 wide `ENCRYPTED:` (obfuscation-tolerant backstop; sibling-risk threshold documented) | both synthetics; verified ≤5 wide hits on the Unix sibling build |
| `PhantomStealer_Stealerium_Lineage` | 2 | residual `Stealerium.Stub.Helpers` namespace | stub.exe, both synthetics |
| `PhantomStealer_Stub_Core` (private) | — | Phantom.Stub + StringsCrypt helper | — |
| `PhantomStealer_Kit_Brand` (private) | — | brand literal helper | — |

Deliberately **not** used as evidence anywhere: the bare string "Phantom"
(the sibling Unix stub carries a wide `Phantom Wallet` wallet-target
string; the Aesthetic suite's C# sources reference `Phantom Wallet` too).

## 5. Extractor — `toolsrc/phantomextractor` (binary: `extractors/PhantomStealer`)

Usage (contract): `PhantomStealer.exe <sample-path>` → progress lines on
stdout, `PhantomStealer_extractor_output.json` written to the CWD,
`KSEXTRACT:JSONFILE:<abs path>` marker, exit 0 on completion (non-zero
only on operational failure). Go stdlib only; cross-compiles for
windows/amd64 and linux/amd64. Static only — the sample is never
executed; runtime < 1 s on the 7.4 MB stub.

JSON schema (top level): `tool`, `version`, `input{path,sha256,size}`,
`family` ("PhantomStealer"), `identified`, `components` ("builder"/"stub"),
`config{state: built|template|builder|stealerium_lineage, channel,
values{TelegramAPI,TelegramID,DiscordWebhook,SmtpServer,SmtpPort,
SmtpSender,SmtpPassword,SmtpReceiver}, booleans_true/false,
template_markers, marker_coverage, decrypted_values[{index,value,label}],
kit_constants_decrypted, decrypt_failures}`,
`iocs{c2[], campaign[], other[]}`, `artifacts[]`, `notes`.

Worked example — real stub template (trimmed from
`PhantomStealer_extractor_output.json`):

```
$ extractors/PhantomStealer.exe work/samples/phantom/Phantom/Stub/stub.exe
[PhantomStealer] sample: stub.exe (7369728 bytes, sha256 97c4fdcb...)
[PhantomStealer] #US heap: 2449 strings, 19 template markers (12 Phantom-unique), 1 ENCRYPTED: values
[PhantomStealer] verdict: TEMPLATE stub — 19/19 marker coverage
KSEXTRACT:JSONFILE:/cwd/PhantomStealer_extractor_output.json

{"identified":true,"components":["stub"],
 "config":{"state":"template","marker_coverage":"19/19",
   "template_markers":["--- RbTelegram ---", ... "--- Keylogger ---"],
   "kit_constants_decrypted":[{"index":"0","value":"https://api.telegram.org/bot","label":"url"}]},
 "iocs":{"c2":[],"campaign":["phantomsoftwares.site ...","https://t.me/Oldphantomoftheopera ...",
   "https://t.me/Phantomsoftwares_bot ...","gofile.io ..."],"other":[...]}}
```

Worked example — synthetic telegram build: `identified:true`,
`state:"built"`, `channel:"telegram"`, values
`TelegramAPI=5829104753:AATestTokenForValidationOnly00000000x`,
`TelegramID=-1008471059263`, `booleans 5 true / 4 false`; C2 list
`api.telegram.org/bot<token>`.

Sibling behavior — Unix.exe (UnixStealerV2 build): its 4 values decrypt
with the shared public Stealerium constants, but with no
`Phantom.Stub`/`StringsCrypt` bytes and no Phantom-unique markers the
extractor returns `identified:false`, `state:"stealerium_lineage"`,
values still surfaced in `config.decrypted_values` with an explanatory
note.

## 6. IOCs

Hard-coded (kit-wide, in every stub regardless of operator config):

- `https://www.phantomsoftwares.site/logo/phantom_discord.png` (embedded
  logo, stub @0x6ee7c2, builder @0x52a98)
- Report footer: `contact https://t.me/Oldphantomoftheopera`,
  `marketplace https://t.me/Phantomsoftwares_bot`,
  `website https://www.phantomsoftwares.site/home`
- `https://{server}.gofile.io/` upload fallback (shared with sibling kits)
- `https://api.telegram.org/bot` (code constant, stored as the fixed
  ciphertext `ENCRYPTED:BncRbgTGet4L+mKqD8dz7h8EdEcrI2Pbm5InYO5Ff/I=`)
- Persistence: `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`; process
  camouflage string `svchost.exe`; anti-analysis process names include
  `Sysmon64.exe`, `VmRemoteGuest.exe`

Per-build (operator-supplied via builder, all encrypted in #US):
TelegramAPI bot token, TelegramID chat id, DiscordWebhook URL, SMTP
Server/Sender/Password/Receiver/Port(587 observed in test build)/SSL
toggle, Mutex, StartDelay, feature booleans (Debug, AntiAnalysis,
Startup, WebcamScreenshot, Keylogger, channel selectors RbTelegram/
RbDiscord/RbSmtp).

Sample SHA-256s (corpus):

```
Builder.exe  b13e22b03423e3aa0ac2dd0ce8acfefdb5da35b5359c3dacc946049e38928acb
Builder.dll  09f308c08edccd62ca6951830a72ea66842b3b9297e0b5c9042d2626e05c272c
Builder.pdb  2a0dfc1b9a30bfe26ee3e5887d8c21bb86162fdc776511936e4b9b2ad6a07e83
Stub/stub.exe 97c4fdcb6f8348a81f437d053313f3c4dbe70604b62bb8b407d157821a3a8d4f
Stub/Costura.dll 41bb464ac7c0d192641077e44a59d7d89860c3c620a59961f2fc4a4be47deae3
synthetic_built_smtp.NOT-RUNNABLE.testartifact.exe      6953ee37ee385f9df13ccb0d4cfe215db230e6e945117f1e84c7eba2ec37f995
synthetic_built_telegram.NOT-RUNNABLE.testartifact.exe  c81221f6b06482b06ef93894b4fcfd07f758447b016f0aa4bca54b41dfe11bb9
```

## 7. Validation record

YARA TP matrix (weights per §4):

| File | sha256 (head) | Rules hit | Score |
|---|---|---|---|
| `Stub/stub.exe` | 97c4fdcb… | Stub_Template(4) + Brand_Markers(4) + Stealerium_Lineage(2) | 10 |
| `Builder.dll` | 09f308c0… | Builder(5) + Brand_Markers(4) | 9 |
| `Builder.exe` | b13e22b0… | none — native apphost, documented non-match | 0 |
| `Builder.pdb` | 2a0dfc1b… | none — not a PE | 0 |
| synthetic smtp | 6953ee37… | Stub_Built(5) + Stub_Template(4) + Brand(4) + Crypto(3) + Lineage(2) | 18 |
| synthetic telegram | c81221f6… | same five rules | 18 |

FP scans (recursive, all file types incl. `.cs` sources) — **zero
cross-family hits**:

- `/home/z/my-project/work/samples/` (665 files: aesthetic, octalyn,
  phantom, raven, unix) — only the phantom-subdir TPs above matched.
- `/home/z/my-project/killstealers/testdata/fixtures/` (16 files) — 0.
- **Void kit overlap check**: `/home/z/my-project/analysis/void/kit/`
  (18 files: Fabric-mod jars, sideloader DLLs, VoidRAT
  MicrosoftEdgeUpdate, bootkit artifacts, zips) — **0 hits**. The
  PhantomNet↔Phantom name adjacency is purely nominal; no rule shares
  evidence with void_suite.yar, and no Void artifact contains .NET
  metadata, the salt/key pair, or any Phantom brand string.
- Titan analysis tree (30 files) — 0.
- Phantom kit dir itself (writeups, kit YARA, PhantomExtractor.exe,
  synth artifacts) — only the two synthetic TPs matched; the kit's own
  extractor binary and all text/YARA files stay clean (PE guard + wide
  encoding requirements hold).

Near-miss analysis (sibling kit): **UnixStealerV2** shares the public
Stealerium salt/key constants and the wide `ENCRYPTED:` storage marker.
Designed-around by (a) `PhantomStealer_Stub_Built` requiring the
Phantom.Stub/StringsCrypt core, (b) `PhantomStealer_Config_Crypto_Constants`
requiring **>8** wide `ENCRYPTED:` occurrences (the observed Unix build
has ≤5; a hypothetical fully-configured Unix build with 15+ encrypted
fields would hit that single weight-3 rule — acceptable corroboration,
but should be revisited if the Unix family lands real built samples),
(c) the template rule using only Phantom-unique placeholder names, and
(d) never matching on bare "Phantom"/"Phantom Wallet" strings. The
extractor goes further: Unix-style values that decrypt without
Phantom-specific evidence yield `identified:false` with a
`stealerium_lineage` note.

Extractor self-test (all JSON outputs preserved in
`work/family_briefs/PhantomStealer/extractor_output_*.json`):

| Sample | identified | state / channel | exit |
|---|---|---|---|
| synthetic_built_smtp | true | built / smtp (full 5-tuple + password + port 587) | 0 |
| synthetic_built_telegram | true | built / telegram (token + chat id) | 0 |
| real `Stub/stub.exe` | true | template, 19/19 markers, kit constant recovered | 0 |
| real `Builder.dll` | true | builder | 0 |
| `Unix.exe` (sibling) | false | stealerium_lineage (values surfaced, family note) | 0 |
| `clean_go.bin` (fixture) | false | — | 0 |
| Aesthetic `Stealer_20260710_124125.exe` (.NET, other family) | false | — | 0 |
| Void `mod.jar` (non-PE) | false | — | 0 |

Build: `go vet` clean, `gofmt` clean, cross-compiled
`GOOS=linux,GOARCH=amd64` and `GOOS=windows,GOARCH=amd64` — both succeed
(stdlib only). Full command log: `work/family_briefs/PhantomStealer/validation.txt`.

## 8. Limitations & known gaps

- **No real operator-built sample exists in the corpus.** Built-stub
  validation rests on the kit's analyst-synthesized artifacts (#US-append
  emulation of the builder), which retain template markers — hence the
  synthetic builds also match `PhantomStealer_Stub_Template` (documented
  artifact, not a rule bug). A genuine builder output (Cecil in-place
  replacement) is expected to carry ≥19 wide `ENCRYPTED:` values and few
  or no markers.
- Identifier-obfuscating packers (ConfuserEx etc.) on a built sample
  would break the namespace-dependent rules and the extractor's
  identification; the obfuscation-tolerant backstops are the salt/key
  constants (`Config_Crypto_Constants`), brand literals
  (`Brand_Markers`) and the extractor's raw-constant decryption path.
- The salt/key are public Stealerium constants: any Stealerium-family
  sibling with >8 encrypted config values would match the weight-3
  crypto-constants rule (corroborating, not sole, evidence — see §7
  near-miss analysis). The extractor avoids the misattribution via
  Phantom-specific corroboration.
- Builder.exe (stock apphost) is a deliberate non-match; the builder
  pair is detected via Builder.dll.
- Costura-compressed dependency assemblies inside the stub are not
  individually carved (not needed for config recovery; listed by name
  from the costura resource manifest).
- Boolean per-field attribution is impossible position-free; counts
  (true/false) are reported instead (kit limitation, inherited).
- First-seen dates: kit corpus file dates (2025-06/08) are the only
  substantiable timeline; no external telemetry was consulted.
