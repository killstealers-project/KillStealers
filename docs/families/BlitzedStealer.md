# Blitzed Grabber (a.k.a. "Blitzed Stealer", KurxxedGrabber, SnowGrabber, Kyanite, "Blitzed Grabber X" V13)

Blitzed Grabber is a long-running, heavily-skidded C#/.NET Discord-token-grabber
*builder kit* that circulated as leaked source and rebranded binaries across at
least eight generations (V1, V2, V7, V9, V10, V11, V12, V13). Every generation
uses the same core mechanism: the WinForms builder carries the stub C# source as
an embedded resource, patches placeholder markers (`//INSERT_WEBHOOK//` and
~20 `//MARKER//` toggles) with the operator's webhook/options, compiles the stub
in memory with `CSharpCodeProvider` (CodeDOM), then post-processes it with the
bundled `UltraEmbeddable` DLL embedder and (V9–V12) `VMProtect_Con`. V13
("Blitzed Grabber X") moves to a shipped .NET 4.8 x64 stub loader (`Entry.exe`)
that patches a UTF-16 `//CONFIG//` marker with an AES-encrypted
`BlitzedConfig.config` JSON and drops an embedded packed native payload as
`Entry.WindowsTelemetry.exe --cfg <config>`. The extractor recovers the stub
config from any of these layers: base64 webhooks (V1–V10), Rijndael-256-CBC
ciphertext layout + derived key (V11/V12), and the V13 config marker/`--cfg`
chain with payload carving.

## 1. Family overview

* **Lineage**: V1/V2 source leak (January 2022) credits Telegram **@notqizq**
  ("Qizq"), leaked via HideakiAtsuyo/Leaked0-List-2022; V1 has free-trial
  logic phoning home to `raw.githubusercontent.com/StvnedEagle1337/Stuff`
  ("$10 buy", Form1.cs:36). The V2 build embeds **"Desire Grabber"** strings in
  `BlitzedWebhook.dll` — i.e. the V2 line is a Desire Grabber rebrand. V7/V9/V10
  are built on the **SnowGrabber** stub namespace (`SussyBaka` base64 helper);
  V9–V12 banner **"A Kyanite Production"** (actor handles `kyanite`,
  `AetheryxW`, `KryptedWARE`, credits `.gg/vape`, `.gg/botnet`). V13 =
  "BlitzedGrabberX", product gate `https://blitzed.cc`.
* **Generations in corpus**: V1.0 and V2.0 full C# source; V2 built
  (`BlitzedGrabber.exe` + `BlitzedWebhook.dll` + `dnlib.dll`); V7
  "KurxxedGrabber"; V9 `CORRUPTNIGGER.exe`; V10 `V10.EXE`; V11 `Kyanite.exe`;
  V12 `BlitzedGrabberV12.exe`; V13 "Blitzed 13" (builder + stub templates +
  PDBs); plus a protected **SnowGrabber** builder and a separate Kurxxed
  rebrand.
* **Language/runtime**: C#/.NET Framework 3.5/4.x WinForms builders; stubs are
  in-memory CodeDOM-compiled C# (`/target:winexe`). V13 stub loader is .NET 4.8
  x64 (`Entry.exe`, async Main) carrying an embedded **packed native x86
  payload** (6 unnamed sections, characteristics `0xe0000040`,
  .NET-Reactor/Themida-style native conversion).
* **Packer**: `UltraEmbeddable` (DLL embedder by `Sir-_-MaGeLanD#7358`, run as
  `cmd.exe /C Bin\UltraEmbeddable.exe` by V7/V9/V10/V11/V12 builders) +
  `VMProtect_Con` (V9–V11). SnowBuilder_protected.exe is packed (empty #US).
* **Kit actor hints**: Qizq (V1/V2), kyanite/kyxnite/kyanite_, AetheryxW,
  KryptedWARE, Kurxxed; V13 PDB paths expose the build machine:
  `D:\backupfinale\AlreadyDOne\repos\repos\BlitzedGrabberX\...`.
* **Components inventory** (sha256 truncated to 16 hex; kit corpus
  `work/x/blitzed-stealer/` + `work/x/source-codes/`):

| gen | component | path | size | sha256[:16] |
|---|---|---|---|---|
| V1 | source | `source-codes/blitzedgrabber-1-0-7z/BlitzedGrabber-1.0/` (Form1.cs 31 KB, BlitzedConfuser obfuscator src; `Stub.rar` Rar5/solid, comment `S1337` — 7zz hangs, not extracted) | — | — |
| V2 | source | `source-codes/blitzedgrabber-2-0-7z/BlitzedGrabber-2.0/` | — | — |
| V2 | builder | `blitzedv2-7z/BlitzedGrabber.exe` | 1 512 448 | `dc34265c4eb91d19` |
| V2 | webhook lib | `blitzedv2-7z/BlitzedWebhook.dll` ("Desire Grabber") | ~17 KB | — |
| V2 | obfuscator | `blitzedv2-7z/dnlib.dll` | 1 154 560 | `b4b536aafb8cc553` |
| V7 | builder | `blitzedv7-7z/KurxxedGrabber.exe` | 450 048 | `723ef3119147260b` |
| V9 | builder | `blitzed-v9-7z/CORRUPTNIGGER.exe` | 282 624 | `aaa3bf4e67000d65` |
| V10 | builder | `blitzed-v10-7z/V10.EXE` | 715 264 | `d0506ad7f6370d3d` |
| V11 | builder | `blitzedv11-7z/Kyanite.exe` | 842 240 | `3b4320d451ef4798` |
| V12 | builder | `blitzedv12-7z/BlitzedGrabberV12.exe` | 2 005 504 | `b0ec85887a9ad751` |
| V13 | builder | `blitzed-13-7z-001/Blitzed 13/lib/Blitzed Grabber.exe` (.NET x86, Metro UI) | 2 633 216 | `a1d72f2914714e06` |
| V13 | builder PDB | `lib/Blitzed Grabber.pdb` | 443 904 | `014726c53e525296` |
| V13 | stub loader | `blitzed-13-7z-001/Blitzed 13/Stub/Entry.exe` (.NET x64 4.8 template) | 8 887 296 | `fb60a01447faa200` |
| V13 | stub PDB | `lib/Stub/Entry.pdb` | 38 400 | — |
| V13 | packed payload | `Stub/Blitzed Grabber.exe` (native x86, 6 unnamed sections) | 3 320 320 | `6d71701321222e05` |
| — | embedder | `Bin/UltraEmbeddable.exe` (all Kyanite gens + V7) | 476 672 | `e5c9880090d75720` |
| — | API lib | `APIFOR.DLL` (Discord embed API, all gens) | small | — |
| — | Snow builder | `snowgrabber-7z/SnowBuilder_protected.exe` (packed) | 867 840 | `72128dff4d07b6d0` |
| — | Kurxxed builder | `kurxxedgrabber-7z/KurxxedGrabber.exe` | 157 184 | `e0af78b9a3c47d06` |

Shared third-party libs across generations: Newtonsoft.Json.dll
(`b624949df8b0e3a6`), BouncyCastle.Crypto.dll (`f42b8609854d80d7`),
Leaf.xNet.dll (`de9aea105f31f354`), Guna/Siticone/Bunifu UI, MetroFramework (V2).

## 2. Kit provenance

Material came from the Ultimate-Stealer-Collection batch (`work/x/`):
`blitzed-stealer/` (built distributions V2, V7, V9–V13, Snow, Kurxxed) and
`work/x/source-codes/` (leaked V1/V2 C# source trees `blitzedgrabber-1-0-7z`,
`blitzedgrabber-2-0-7z`). The V1 README in the corpus carries the
Qizq/@notqizq attribution, the Leaked0-List-2022 leak source and a "$10 buy"
price note; a V9 README is also present. No authored YARA, no writeup, no
extractor source shipped with the kit — all identification logic, anchors and
the extractor were re-derived by fresh static analysis of the corpus
(byte-verified marker offsets in 5 real builder binaries; see §3/§4). V13 PDBs
(`Blitzed Grabber.pdb`, `Entry.pdb`) give the compile-machine paths
`D:\backupfinale\AlreadyDOne\repos\repos\BlitzedGrabberX\...`
(accountmanager/binder/crypterservice/trialservice source files) — kit-author
build infrastructure, not victim infrastructure.

## 3. Technical analysis

### Builder ↔ stub coupling (V1–V12)

The stub C# source is embedded as a builder resource; the builder replaces the
placeholder markers and compiles with `CSharpCodeProvider`
(`CompilerParameters.ReferencedAssemblies` incl. `APIFOR.dll`), optionally pads
(0x00 tail) and injects the icon, then shells out to
`Bin\UltraEmbeddable.exe` (V7/V9/V10/V11/V12) and `Bin\VMProtect_Con.exe`
(V9/V10/V11). No runtime config block exists: config is *compiled into the
stub binary* at build time.

| gen | marker(s) | value encoding | evidence |
|---|---|---|---|
| V1 | `//INSERT_WEBHOOK//` | `Base64.Base64Encode(webhook)` | Form1.cs:111–122 |
| V1 toggles | `//ANTIVM// //ANTIHACKER// //DEBUGMODE// //ANTIDEBUG// //ANTIHTTPDEBUG// //FAKETEXTBOXERROR// //CRASHDISCORDD// //GETPASSWORDS// //PCSTEAlA// //ROBLOXCOOKIESTEAL// //CAPTURESCREEN// //GATHERTOKENS// //STEALMINECRAFT// //TAKEWIFIPASSWORDS// //FORKBOMBER// //RESTARTYESORNO// //SHUTDOWNPC// //DOBSOD//` | `"true;"` / `"false;"` | Form1.cs:123–150 |
| V2 | same + `//FREEZEMOUSE// //FREEZEMOUSELENGTH// //SWAPMOUSE//` | base64 webhook | V2 Form1.cs:116–171 |
| V7/V9/V10 | `WebhookURL = SussyBaka("//INSERT_WEBHOOK//")` (`SussyBaka` = plain `Convert.FromBase64String`) | base64 | stub source @0x18383 in CORRUPTNIGGER.exe (verified 0x186eb/0x186e0); also `URLToOpen = "//URLTOOPEN//"`, `//ERRORMESSAGE//`, `//ERRORTITLE//`, bool markers `//SCREENSHOT// //DISCORDTOKENS// …` |
| V11 | `WebhookURL = Niggerified.Unniggerify("//INSERT_WEBHOOK//", "//PADDING//")` + `//INSERT_WEBHOOK_ALTERNATIVE//` | AES-style ciphertext | Kyanite.exe stub source @0x471a7 (verified) |
| V12 | `WebhookURL = Crypter.Niggerified.Unniggerify("//INSERT_WEBHOOK//", "//PADDING//")` | ciphertext+passphrase | BlitzedGrabberV12.exe @0x1f611/0x1f627 (verified) |
| V12 toggles | `//DISCORDTOKENS// //MELTSTUB// … //ERRORMESSAGE// //ERRORTITLE//` | `"false;//X//"` literal | stub source (verified in builder #US) |

### V13 ("Blitzed Grabber X")

* **Config**: `//CONFIG//` marker inside `Stub\Entry.exe` template #US heap
  (UTF-16, verified @0x23d8). The loader drops `Entry.WindowsTelemetry.exe`
  and runs it with `--cfg <config>`; the config blob is the builder's
  `BlitzedConfig.config` JSON, AES_Crypter-encrypted + base64 (builder
  strings `"[BASE64 ENCODE ERROR]"` / `"[ENCRYPT ERROR]"`, classes
  `BlitzedGrabber.Services.AES_Crypter`, `EncryptConfig`, `GatherConfig`;
  patch messages `"✔ Patched CONFIG in:"` / `"⚠ Could not find //CONFIG// string."`).
* **Config template (full, recovered from builder #US)**:
  `ServerSettings.BaseUrl` (default `http://localhost:5191/api`),
  `DiscordWebhook`, `TelegramBotToken`, `ChatID`, `UseDiscord`, `UseTelegram`,
  `UseCryptoClipper`, `CryptoWallet`, `UseC2`, `ApiKey` (default literal
  `f3a9c2d4e1b57f08a7e6d9c4b1f03e7d8a2c5f1b4e9d3a67c8f2b0e1d4c7a9f0`);
  `ReportingSettings` (IntervalMinutes 5, MaxQueuedItems 10000, BatchSize
  100); `Modules.dcTokens` (Discord/DiscordCanary/DiscordPTB leveldb paths),
  `MessageBox(Type,Title,Message)`, `ProtonVPN/OpenVPN/NordVPN/telegram/
  Screenshot/Pidgin/BattleNET/Minecraft/ComputerInformation/
  ChromiumCredentials/WifiPasswords/ChromiumHistory/RobloxCookie` (Enabled
  bools), `metadata`, `browserScanner`, `performance-monitor`,
  `filesystem-monitor`; `PersistenceSettings` (`SelfCopyPath
  %TEMP%\blitzed.exe`, `StartupRegistryKey HKCU\…\Run`, `MutexName
  Global\BlitzedMutex`).
* **Stub loader chain (byte-verified on the real template)**: CLR resources
  RVA 0x46a0 size 0x876ac0 (8.8 MB) at file 0x28a0; ResourceSet (BEEFCACE)
  with a single 8 868 096-byte entry at blob offset 0xbc containing an
  **embedded native x86 PE** (sha256
  `98daaaef9b6c776b911ae9531a8a438666625ddd359384c66db81c0b77b08f45`, 6
  unnamed sections, entry ts 0x80534578 — packed stealer payload, no CLR).
  Loader methods (PDB/strings): `Dec`, `DeobfuscateXOR`, `get_AES_KEY` /
  `get_AES_IV` (`iv_a`, `iv_b`), `Aes`/`SymmetricAlgorithm` `CreateDecryptor`
  + `CryptoStream`, `GetManifestResourceStream`, `GetTempPath` +
  `WriteAllBytes`, `Process.Start` with `--cfg `, `binded` arg branch.

### Crypto chain

| gen | scheme | exact parameters | verification |
|---|---|---|---|
| V1/V2/V7/V9/V10 | base64 (`SussyBaka` / `Base64.Base64Encode`) | none | roundtrip run (`_w2b/blitzed_crypto_check.py`): base64(webhook) verified |
| V11/V12 ("Niggerified"/"Unniggerify") | **RijndaelManaged** Keysize=256, **BlockSize=256 (Rijndael-256, NOT AES block 128)**, CBC, PKCS7 | ciphertext = base64: bytes[0:32]=salt, [32:64]=IV, [64:]=ct; key = Rfc2898DeriveBytes(passPhrase=`//PADDING//`, salt, 1000 iters, SHA1) → 32 bytes | stub source read from real builder bytes (full `Unniggerify` implementation quoted in analysis log @0x1f5f8 region); PBKDF2-HMAC-SHA1(1000, dklen=32) verified; Rijndael-256 roundtrip not runnable in analysis tooling (no 256-bit-block cipher) — flagged in §8 |
| V13 | AES_Crypter + `DeobfuscateXOR` | AES key/IV are byte-array statics in Entry.exe .text (`get_AES_KEY`/`get_AES_IV`) — exact bytes not extracted | marker + resource layout verified; key extraction pending (§8) |
| browser data (V12 stub) | Chromium `Plugin.Crypto.EasyDecrypt` (v10 AES-GCM/DPAPI), DPAPI | victim-side | stub source |

PBKDF2 reference output from the analysis run: for passphrase
`ExamplePaddingSecret0123456789AB`, salt `00..1f`, 1000 iters →
key[0:8] = `c25175530e47e6e8` (matches Rfc2898DeriveBytes defaults:
HMAC-SHA1, 1000 iterations).

### Notable behaviors

Toggle-driven per generation: anti-VM/anti-debug/anti-httpdebugger,
fake-error message boxes (ftitle/fmsg), Discord token grabbing from leveldb,
Minecraft/Roblox cookie theft, wifi password dump, screenshot capture,
clipboard ("copied text") and hardware-info collection, **fork bomb** and
shutdown/BSOD options (V1), mouse freeze/swap pranks (V2), stub "melt"
self-delete, startup persistence, DisableTaskManager. V13 adds a clipper
(`UseCryptoClipper`/`CryptoWallet`) and an HTTP C2 mode (`UseC2`/`BaseUrl`/
`ApiKey` with 5-minute reporting interval, batching and queuing).

## 4. YARA suite — `rules/blitzedstealer_suite.yar`

Two rules, PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Confidence | Detects what | Validated against (FP matrix) |
|---|---|---|---|---|
| `BlitzedStealer_Suite` | 3 | high | `A Kyanite Production` (wide, #US builder banner) | `V10.EXE`, `CORRUPTNIGGER.exe` |
| `BlitzedStealer_Suite_Support` | 1 | low | 2-of-8 supporting markers: `//INSERT_WEBHOOK//`, `SussyBaka`, `Niggerified`, `Entry.WindowsTelemetry.exe`, `//CONFIG//` (wide), `BlitzedConfuser`, `SnowGrabber`, `BlitzedConfig.config` (wide) | all 16 family corpus files (both rules combined) |

Anchor table (from analysis anchors.json, post-demotion weights):

| anchor | kind | context | weight |
|---|---|---|---|
| `A Kyanite Production` | wide | #US builder banner (V9/V10) | 3 (unique) |
| `//CONFIG//` | wide | V13 config marker in Entry.exe #US (UTF-16) | 2 (template marker) |
| `BlitzedConfuser` | ascii | V1/V2 obfuscator namespace | 2 (builder-side) |
| `SnowGrabber` | ascii | stub source namespace V7/V9/V10 | 2 (lineage provenance) |
| `BlitzedConfig.config` | wide | V13 config file name | 2 (builder #US) |
| `//INSERT_WEBHOOK//` | ascii+wide | webhook injection marker, V1–V12 | 1 — **supporting only** |
| `SussyBaka` | ascii | base64 helper (V7/V9/V10) | 1 — **supporting only** |
| `Niggerified` | ascii | Crypter.Niggerified AES class (V11/V12) | 1 — **supporting only** |
| `Entry.WindowsTelemetry.exe` | ascii | V13 dropped payload name | 1 — **supporting only** |
| `Desire Grabber` | wide | provenance in V2 BlitzedWebhook.dll | 1 (may hit original Desire kits — not scored) |
| `8C793789ACAB036E0C5FA659FAB71C785685C8826B6D83E4EF05BDFD839A7571` | ascii | hex-named obfuscated fields in Entry.exe #Strings | 1 (build-specific tie-breaker) |

**Lineage notes (demotions).** `work/demotion_log.json` records 7 demoted
anchors for this family: `//INSERT_WEBHOOK//`, `SussyBaka`, `Niggerified`,
`Entry.WindowsTelemetry.exe`, plus the wide-encoded `//CONFIG//` variant, a
wide "A Kyanit…" variant and the `8C79…` hex tie-breaker. Reason: these
strings are skid-culture constants that cross-fire across the corpus FP matrix
(the marker/webhook-placeholder scheme and the vulgar helper names recur in
other leaked grabbers), so they were demoted to `…_Suite_Support` (weight 1,
requires a second marker) and are never allowed to identify alone; the suite
header explicitly lists `//INSERT_WEBHOOK//`, `SussyBaka`, `Niggerified`,
`Entry.WindowsTelemetry.exe` as "NOT family-exclusive". After demotion the
final suite has **zero cross-family fires** in `work/fp_matrix.json` (fires
only on the 16 blitzed corpus files). Recorded cross-lineage hits on *our*
samples (other suites, for the orchestrator): `BhStealer_Suite`(+Support)
fires on the V13 `lib/` test builds (`Blitzed Grabber.exe`,
`blitzed grabber.exe.bak`, `sexx.exe`, `testtt.exe`) — shared V13-era builder
code; `Kudeta_Suite_Support` fires on the V2 `BlitzedGrabber.exe`; the
generic `REDMETA_BOUNCYCASTLE_AESGCM_STACK` meta rule fires on the shipped
BouncyCastle DLLs (third-party library, correct-negative context) and
`META_WALLET_EXTENSION_HUNT` on the V12 builder (wallet-module strings).

## 5. Extractor — `toolsrc/blitzedstealerextractor` (binary: `extractors/BlitzedStealer`)

```
Usage:   extractors/BlitzedStealer <sample-path>
Output:  [BlitzedStealer] progress lines on stdout
         BlitzedStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit` (PE/CLI walker, PBKDF2, report emitter).
Sample parsed statically, never executed; no network; no writes outside the
CWD JSON artifact (header provenance: KillStealers extractor contract
EXTRACTOR_SPEC.md §3; all config-storage knowledge from
`work/analysis/blitzed-stealer`).

* **Identification gate** (family-specific markers only, ascii or wide):
  core = `//INSERT_WEBHOOK//` ∨ `SussyBaka` ∨ `Niggerified`/`Unniggerify` ∨
  `A Kyanite Production`; V13 = `Entry.WindowsTelemetry.exe` ∧
  (`//CONFIG//` ∨ `BlitzedConfig.config`). No hit → `identified:false`, exit 0.
* **Generation branch** (switch): `//CONFIG//`/telemetry/`BlitzedConfig.config`
  → V13; `Niggerified` → V11/V12; `SussyBaka` → V7/V9/V10; else `//INSERT_WEBHOOK//`
  → V1/V2.
* **V1–V10 branch** (`extractBase64Gen`): regexes over the embedded ASCII stub
  source for `WebhookURL = SussyBaka("<b64>")` (base64-decoded → webhook),
  `URLToOpen`, `ftitle`/`fmsg` fake-error strings, and `(true|false);//X//`
  toggle markers; distinguishes `unbuilt_builder_template` (markers intact —
  operator values not yet patched) from `built_sample`.
* **V11/V12 branch** (`extractUnniggerify`): parses
  `Unniggerify("<b64 ct>", "<pass>")`; ct = b64decode → salt=ct[:32],
  IV=ct[32:64], body=ct[64:]; key = PBKDF2-HMAC-SHA1(pass, salt, 1000, 32)
  (hex-reported). The 256-bit-block Rijndael decrypt is documented but
  deliberately not run (analysis gap §8); ciphertext + passphrase + derived
  key/IV are emitted.
* **V13 branch** (`extractV13`): stub loader vs builder
  (`BlitzedConfig.config` wide marker distinguishes them). Loader: reports
  `config`=//CONFIG//, `config_arg`=`--cfg`, `drop_name`=
  `Entry.WindowsTelemetry.exe`; parses CLR resources (PE → CLI metadata →
  ResRVA) and **carves the embedded native x86 PE** out of the ResourceSet
  blob (MZ/PE-validity checked, length read from the 4 bytes preceding MZ) as
  a `packed-payload` component with sha256. Builder: recovers template JSON
  fields (`template_baseurl`, `template_discordwebhook`,
  `template_telegrambottoken`, `template_chatid`, `template_cryptowallet`,
  `template_apikey`, `template_mutexname`, `template_selfcopypath`,
  `template_startupregistrykey`) from wide + #US text.
* **Common IOC capture**: gate URLs
  (`raw.githubusercontent.com/StvnedEagle1337/…`, `https://blitzed.cc`) as
  ascii/wide strings containing `://`, and the V13 default ApiKey literal
  `f3a9c2d4e1b57f08a7e6d9c4b1f03e7d8a2c5f1b4e9d3a67c8f2b0e1d4c7a9f0`.

JSON output shape (`grabberkit.Report`):
`tool, version, input{path,size,sha256}, family, identified, variant,
components[{type,version,detail}], config{fields{},placeholder_fields[]},
config_notes, crypto[{scheme,kdf,key_hex,iv_hex,notes}], iocs{…}, artifacts[],
notes`. `variant` ∈ {`unbuilt_builder_template`, `built_sample`,
`unbuilt_stub_template`, `builder`}.

## 6. IOCs

No shipped victim builds exist in the corpus → **no live operator webhook**.
All values below are kit/builder-side:

| value | kind | source file |
|---|---|---|
| `https://raw.githubusercontent.com/StvnedEagle1337/Stuff/main/BlitzedGrabber/FreeTrial.cs` | trial-gate URL | V1 Form1.cs:34, V2 builder #US |
| `https://raw.githubusercontent.com/StvnedEagle1337/Stuff/main/BlitzedGrabber/Discord.txt` | gate/credit URL | V2 builder #US |
| `https://raw.githubusercontent.com/StvnedEagle1337/Stuff/main/BlitzedGrabber/Webhook.cs` | gate URL | V1 Form1.cs:471 |
| `https://blitzed.cc` | product gate | V13 builder #US |
| `http://localhost:5191/api` | C2 BaseUrl default (V13, template) | V13 builder config template |
| `f3a9c2d4e1b57f08a7e6d9c4b1f03e7d8a2c5f1b4e9d3a67c8f2b0e1d4c7a9f0` | default ApiKey (V13 template) | V13 builder #US |
| `https://i.imgur.com/lk79Hlc.jpeg` | Desire Grabber webhook avatar | `BlitzedWebhook.dll` |
| `https://c.tenor.com/nT2wCwvPMdIAAAAd/illusion-polka-dots.gif`, `https://imgur.com/I1HftUj` | V12 embed art | V12 stub src |
| `https://64.media.tumblr.com/2aec450db16f9ca2e5239874e8e6d16c/tumblr_p3oyn7Bifz1rfx24fo1_540.gif` | V13 embed art | V13 builder #US |
| `kyxnite` @ `.gg/botnet` | actor handles | V13 builder #US |
| `%TEMP%\blitzed.exe` / `Global\BlitzedMutex` / HKCU Run | V13 persistence constants | V13 builder config template |
| `Entry.WindowsTelemetry.exe` | V13 dropped payload name | Entry.exe @0x1f35 |

## 7. Validation record

`work/validations/blitzed-stealer.json`:

* **Target**: `work/x/blitzed-stealer/blitzed-13-7z-001/Blitzed 13/Stub/Entry.exe`
* **Exit 0, identified: true**; config keys recovered: `config`
  (`//CONFIG//`), `config_arg` (`--cfg`), `drop_name`
  (`Entry.WindowsTelemetry.exe`); embedded native payload carved
  (8 874 496 bytes, sha256 `98daaaef…` — matches the analysis
  byte-verification).
* Suite validated on the corpus: `BlitzedStealer_Suite` (weight 3) fires on
  `V10.EXE` and `CORRUPTNIGGER.exe`; `BlitzedStealer_Suite_Support` fires on
  all 16 family files (both V2 builders, V7 ×2, V9, V10, V11, V12, all five
  V13 `Entry.exe` templates + `stub.exe`, the V13 builder + `.bak` + `sexx.exe`
  + `testtt.exe`, and `SnowBuilder_protected.exe`); **zero fires on any
  non-family file** in the FP matrix (per §4). Negative controls: the
  BouncyCastle DLLs shipped with the kit score zero on the family rules (they
  only trip the generic third-party-library meta rule) — correct negatives.
* Extractor self-validated on 7 corpus builders (V2, V7, V9, V10, V11, V12 +
  the V13 builder/stub pair) per the validation notes.

## 8. Limitations & known gaps

1. **No operator-built stub in corpus** — every release is a builder
   distribution or a stub *template*; the config-extraction vector is proven
   on builder templates, not on a real operator build. The extractor will
   mark corpus builders as `unbuilt_builder_template`/`builder`.
2. **Rijndael-256-CBC roundtrip not run** (V11/V12): the analysis tooling
   lacks a 256-bit-block Rijndael; the algorithm is fully documented from real
   builder bytes (layout 32B salt ‖ 32B IV ‖ ct; PBKDF2-SHA1/1000 verified)
   but a full decrypt was never executed, and the extractor intentionally
   stops after key/IV derivation (documented, not silent).
3. **V13 AES key/IV bytes not extracted** — `get_AES_KEY`/`get_AES_IV` are
   static byte arrays in .text (InitializeArray); recovering exact bytes
   needs an IL/field-RVA parse (pending). The embedded native payload is fully
   packed (unnamed sections) — its `--cfg` consumption and internal config
   storage are unresolved (low confidence for that layer).
4. **V1 `Stub.rar`** (Rar5, solid, comment `S1337`) hangs 7zz on extraction;
   V1/V2 stub source was instead recovered from the `Resources.Program` blobs
   inside the built builders (partially parsed).
5. **SnowBuilder_protected.exe** is packed (empty #US) — not analyzed; only
   the support rule fires on it.
6. V9/V10 marker list is partial (main markers recovered; full list ~20
   markers enumerable from the stub-source region dump).
7. Family coverage is builder-heavy: identification relies on
   `A Kyanite Production` (V9/V10 only) at weight 3; a stripped V11/V12 build
   keeping only `Niggerified` cannot be identified at weight 3 alone (by
   design, after the demotions — it would score 1 in the support rule).
