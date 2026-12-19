# StormKitty

## 1. Overview

StormKitty is an open-source C#/.NET stealer + clipper + keylogger
(github.com/LimerBoy/StormKitty, author-marked "Author : LimerBoy",
stub project folder "Neko", config version 1.5) that exfiltrates to a
Telegram bot and uploads archives through the AnonFiles API. This
round covers the StormKitty lineage as its own family across three
generations with real wild samples and the public source, while the
already-covered 2025 rebrands stay their own families: **MeltStealer**
(the StormKitty-2025 rebrand, builder PDB leak
`StormKitty-2025-builder\StormKittyBuilder`, report headers
"MeltStealer - Report:"/"MeltStealer Log") and **PryntStealer** (the
fork with the "officialpryntsoftware" channel footer). The round's
successor generation — **AppHelper**, LimerBoy's private-source
follow-up (repository removed; the samples still fetch
`raw.githubusercontent.com/LimerBoy/AppHelper` dependencies at
runtime) — is covered under this family as the lineage continuation.

| sha256 | role |
|---|---|
| `4b25fa167392d8e4365d2f3c787db1c974ccb8fd13d2ad1099b69db1f62c03f7` | classic Neko-era stub build (109 KB) — full config decrypted |
| `167088d803d1296a25225996447a064fb78a7c0779b8876125724ee66ce627de` | AppHelper-generation build (`AppCore.exe`, 185 KB) — full config decrypted |
| `7eef7f970e715511722f09a3af6e503432e376542faa9386da6693ea2fb78f0a` | AppHelper-generation build (same campaign, 185 KB) — full config decrypted |
| `d96d55fb0c096732fda36e0e0273405b5ec62ce998fd956e76bf11aa460b4de0` | tiny .NET dropper (12.8 KB) — corpus non-target (no StormKitty bytes) |
| `2e6bcea6204c452c51828b3c6e1a483902e5044d706921314124fbe634cf1be9` | protector-packed native (7.1 MB, `_RDATA`/`.retplne` Rust artifacts, masquerades as Microsoft Sync Center `mobsync.exe`) — corpus non-target |
| `f7571dba90ce0f8868bc606406bd07b50638706ebd70df7c44fbb103fc44d936` | protector-packed native (4 MB, same campaign) — corpus non-target |

Everything below was recovered statically; nothing was ever executed,
interpreted or emulated.

## 2. Provenance

- Operator-supplied wild corpus (six SHA256-named MalwareBazaar
  archives, December 2026, password `infected`), plus the public
  source mirror github.com/MLX15/StormKitty (byte-identical stub code
  to the LimerBoy original).
- The fork families MeltStealer ("rebrand of LimerBoy's
  StormKitty-2025", per its own builder PDB leak) and PryntStealer
  were already covered by the repo; their suites document the
  lineage-shared constants (the cryptKey URL, the PBKDF2 salt,
  `ENCRYPTED:`) as never-family-decisive. This suite follows the same
  policy in both directions.
- The AppHelper generation's source is gone from GitHub; the samples
  carry its runtime dependency URLs
  (`raw.githubusercontent.com/LimerBoy/AppHelper/...`) and its
  rekeyed StringsCrypt, recovered below.

## 3. Technical analysis (all findings static-verified)

### 3.1 The config primitive — StringsCrypt (all generations)

Config values are compiled into the stub's `Config` class cctor either
as `--- <Field> ---` placeholders (unbuilt) or operator values. Secrets
are stored as `CRYPTED:<base64>` / `ENCRYPTED:<base64>` literals in
the #US heap:

```
ciphertext = AES-256-CBC(PKCS7)(value)
key, iv    = PBKDF2-HMAC-SHA1(password, salt, 1000 iters)[0:32], [32:48]
password   = b"https://github.com/LimerBoy/StormKitty"  (37 bytes; the ASCII URL itself)
salt       = ff 40 bf 6f 17 03 71 77 e7 79 fc 70 4f 20 72 9c
```

The chain is fully static: the extractor decrypts every `CRYPTED:` /
`ENCRYPTED:` literal, classifying each plaintext by shape (Telegram
token / chat id / clipper wallet per cryptocurrency / AnonFiles key /
webhook). The `TelegramBotAPI` constant inside Telegram.cs (the
author's own test token) rides the same chain.

**The classic build (4b25fa16) decrypts to:** Telegram token
`7626494590:AAHbSoErH6_Co3kgkqGmrYLK0yo7gkUfqtE`, chat id
`-4774836968`, and the clipper wallet set — BTC
`bc1qpdlv8aa0gzl2xrkwr08l289yx4zyx2zaqqwlhv`, ETH
`0x2EB69C2b7C2bD915910c78C507c45242fB525f49`, XMR
`48W8czRJJi2H2QYmdg3DNvMddBFgeB41TcHQ62DrLABD53dmzrgSjJxapUyziag1m
Jaxs1wX31KbmhWT3pDZmgUMVSMzNJj`, XRP
`rHFwBZrLBxfZ5Coo2orCdn1xiWfCMxAF2V`, LTC
`Lh2q4158QV6biJwTbxH2Dw9MxemvMwEEzQ` (or an AnonFiles token — both
shapes fit; recorded with the ambiguity), BCH cashaddr
`qzgrmtlm9wnxh8s04az674csl3la6edv0qclzhyej0` — with the XLM slot
left as the unbuilt `--- ClipperXLM ---` placeholder.

### 3.2 The classic stub architecture (Neko-era source, verified on 4b25fa16)

`Program.Main`: mutex check (`Implant.MutexControl.Check`), first-run
hide (`Startup.HideFile`), self-destruct if the Telegram config is
missing (`SelfDestruct.Melt`), optional `StartDelay`, AntiAnalysis
(the github.com/LimerBoy/AntiAnalysis battery: CheckRemoteDebugger
Present, emulator/hosting/sandbox/VirtualBox/process checks) with a
fake-error message on detection, working directory move, **remote
library loading** (`Libs.LoadRemoteLibrary` fetches SharpZipLib and
the AnonFileApi over HTTP at runtime — the shipped URLs point at
`raw.githubusercontent.com/LimerBoy/...`), config decryption,
Telegram token validation, the password harvest (`Passwords.Save`),
archive packaging (`Filemanager.CreateArchive`) and the Telegram
report. If Autorun is set and the victim touched banking/crypto/porn
services, it installs to the registry Run key
(`SOFTWARE\Microsoft\Windows\CurrentVersion\Run`), starts the
keylogger (when KeyloggerModule is set) and the clipper
(ClipperModule), waits, and melts.

Module surface (namespace `Stealer.*`): Chromium
(passwords/cookies/credit cards/history/autofill/bookmarks/downloads
with the BCrypt/AesGcm v10 decryptor), Edge, Firefox (the NSS nss3
PK11SDRDecrypt path plus the key4.db/logins.json recovery chain),
Internet Explorer via vaultcli, wallets (`Wallets.cs`), gaming
(Steam/Uplay/Battle.NET/Minecraft), messengers
(Discord/Pidgin/Skype/Outlook/Telegram), FileZilla, VPNs
(NordVPN/OpenVPN/ProtonVPN), system inventory (installed apps, wifi,
product key, directory tree, process list, screenshots), the
keylogger (`KeyLog` + `EventManager` with `PornDetection` NSFW
triggers and the keylog archive with `MaxKeylogs = 10`),
the clipper (`Swapper`-equivalent Clipboard + EventManager +
RegexPatterns per cryptocurrency), and the report builder with the
keylogger/BankingServices/CryptoServices/PornServices window-title
trigger tables (`facebook`, `банк`, `биткоин`, `porn`, ... — compiled
as UTF-16 arrays). Files land under `%AppData%\<random>\` with
`logs\nsfw\`, `logs\keylog\`, `logs\wallets\` staging and
`msgid.dat`/`history.dat` editable-message archives for Telegram
keylog streaming (`Telegram.Report.SendMessage` / `EditMessage` /
`UploadKeylogs`).

### 3.3 The AppHelper generation (167088d8 / 7eef7f97)

The successor rebuild keeps the architecture but renames every
namespace: `Collector.*` (Banking, SqlReader, cAesGcm, cBCrypt, the
full browser/messenger/gaming/wallet harvest plus new
`KeePassDump`, `CredentialManager`, `Discord`, `FilePicker`,
`SysInfo`, `ActiveWindows`, `WebcamScreenshot`), `KeyLog.*` (KeyLog,
EventManager, NsfwDetection), `Swapper.*` (Clipboard, Logger, Buffer,
EventManager, RegexPatterns), `AppHelper.*` (Config, AnonFiles,
RemoteControl, CommandHelper, Filemanager, Flags, ClipboardManager,
DiscordWebhook, Libs, Logging, WindowManager, SystemInfo, Program)
and `AppHelper.Core` (EnvCheck, MutexControl, Cleanup, StartDelay,
StayAwake, Startup, SecondStage, StringsCrypt), with the report class
at `AppHelper.Telegram.Report`. New capabilities over the classic:
the `IElevator` app-bound-encryption battery, the
`httpdebugger`/`httpdebuggerui` cookie lifters, PowerShell
`Add-MpPreference -ExclusionPath/-ExclusionProcess` drops, a
`stage2.exe` second stage with `RemoteControl` command handling, the
`api.anonfilesnew.com/upload?key=` exfil endpoint (the
anonfiles.com domain moved), and the
`$ErrorActionPreference = 'SilentlyContinue'` PowerShell drop prefix.

**The rekeyed StringsCrypt.** The AppHelper builds change both PBKDF2
inputs. The new material lives as `<PrivateImplementationDetails>`
static arrays mapped through the metadata FieldRVA table (0x1D); the
extractor walks that table, collects the 16-byte salt candidates and
the printable password candidates, and brute-forces the PBKDF2
combinations against the first `CRYPTED:` literal. The corpus pair
recovers to password `AppHelper/3f91261f7b4b4f6a948e` (20 bytes),
salt `8e452674fc6c3d5afb3a1859821fc6db` — and the full configs
decrypt:

| field | value |
|---|---|
| TelegramAPI | `8813953757:AAHbLwK_WJwDWt5jEZATB71y6LCG7lcW2hY` |
| TelegramID | `-5360484904` |
| Webhook | `https://discord.com/api/webhooks/1568282257024614400/nDixFRFIsi4Km2okO7_L_1a64TRdnNhhBoDYUed-_knUfChzlztu7hSfGrKpqt6iHfk9` |
| ClipperAddresses[btc] | `bc1qq60adlr3hgkhtrdtfssyhtc3le2nnzyl0ttsfn` |
| ClipperAddresses[eth] | `0x413c0bD3328D0d0ED060212d67dEa94035d757d7` |
| ClipperAddresses[xlm] | `GAKBKOBKFX3GFPT3RXWHKBACLZPZEHZBV2GX34X7AO3MDUEVPNEOUGFT` |
| ClipperAddresses[ltc] | `LgpHxu9igHZyy2EUrFXSpHgTKakrTLv2se` |
| ClipperAddresses[bch] | `qrlmd760p6weruha00ljypkqkaqly0ndcgv2zdemqt` |
| AnonFileApiKey | `AFuoJboasAXaRNSEPMB2XxHztd80488b` |

Both 185,856-byte builds are byte-distinct but decrypt to the same
operator configuration — one campaign, two builds. The shared
Telegram token with the classic build's separate token marks two
generations of the same operation's infrastructure.

### 3.4 Corpus non-targets (documented, not forced into the suite)

`d96d55fb` is a 12.8 KB .NET stage-1 referencing `qt5bafkg.exe` with
no StormKitty-lineage bytes; `2e6bcea6`/`f7571dba` are
protector-packed natives (kernel32-only imports,
`_RDATA`/`.retplne`/`.gxfg` Rust/linker artifacts, 8.0-entropy bodies,
the 7 MB one masquerading as `mobsync.exe` "Microsoft Sync Center"
with a Windows-10 version block). Their payloads are not recoverable
statically and they carry no family bytes — the same treatment as the
ASK round's genuine-Notion non-targets.

## 4. YARA suite

`rules/stormkitty_suite.yar` — five rules:

| rule | weight | conjunction |
|---|---|---|
| `StormKitty_Stub_NekoGen_ID` | 3 | CLR + salt + cryptKey URL + the wide `Neko` project name + 2 of (StormKitty.Telegram / StormKitty.Implant / nsfw staging / "Clipper replaced to " / CRYPTED: / StartDelay) |
| `StormKitty_Stub2025_ID` | 3 | CLR + salt + URL + both namespaces + msgid.dat/history.dat, **excluding** MeltStealer/PryntStealer branding (their samples stay theirs) |
| `StormKitty_AppHelper_ID` | 3 | CLR + wide AppHelper + 6 of 16 (AppHelper.Core/Telegram, Collector.Banking, Swapper, KeyLog, httpdebugger(ui), stage2.exe, Add-MpPreference pairs, KeePassDump, RemoteControl, SecondStage, StayAwake, msgid.dat, api.anonfilesnew.com) |
| `StormKitty_Stub_Support` | 1 | CLR + 4 of 8 lineage constants (salt, URL, CRYPTED:, msgid/history, nsfw, telegram base, anonfiles) — lineage-shared by design, never identifies alone |
| `StormKitty_Source` | 1 | non-PE source text, 4 of 18 (author header, StringsCrypt constants, placeholder set, namespace battery) |

Validation: 3/3 sample positives at the intended weights,
11/11 source/synthetic positives, 0 fires on 608 negatives
(fixtures, sample_tests, all 128 shipped extractor binaries, both
pipeline binaries, the full NeedleStealer and ASK Stealer corpora,
system files) and 0 self-matches (all anchors XOR-hex-encoded in the
three extractors).

## 5. Extractor

`toolsrc/stormkittyextractor` → `extractors/StormKitty{,.exe}`
(go1.24.5, `-trimpath -ldflags "-s -w"`, grabberkit-based). Variants:
`stub-neko-generation`, `stub-2025-generation`,
`apphelper-generation`, `source`. It parses the CLI metadata, walks
the #US heap in both layouts **and** scans for the UTF-16 prefix
needles at any byte alignment (the classic corpus stores literals at
odd-aligned #US offsets that aligned walkers miss), decodes unpadded
base64 tolerantly, and decrypts every `CRYPTED:`/`ENCRYPTED:` literal
with the classic chain — or, for AppHelper builds, recovers the
rekeyed salt/password from the FieldRVA static arrays by
brute-forcing PBKDF2 combinations against the first ciphertext. Each
plaintext is classified (Telegram token/chat, webhook, per-coin
clipper wallets, AnonFiles key, URLs) into the IOC set; fork branding
(MeltStealer/PryntStealer) is detected and reported as the family
boundary instead of identifying. 11/11 positives, 0 identification
fires on 713 negatives (including the three corpus non-targets and
the compiled MeltStealer/PryntStealer/PhantomStealer extractors),
0.02–0.13 s per sample.

## 6. IOCs (recovered statically from this corpus)

- `7626494590:AAHbSoErH6_Co3kgkqGmrYLK0yo7gkUfqtE` — classic build Telegram bot token
- `-4774836968` — classic build chat id
- `8813953757:AAHbLwK_WJwDWt5jEZATB71y6LCG7lcW2hY` — AppHelper campaign Telegram bot token
- `-5360484904` — AppHelper campaign chat id
- `https://discord.com/api/webhooks/1568282257024614400/nDixFRFIsi4Km2okO7_L_1a64TRdnNhhBoDYUed-_knUfChzlztu7hSfGrKpqt6iHfk9` — AppHelper campaign webhook
- Clipper wallets (classic): `bc1qpdlv8aa0gzl2xrkwr08l289yx4zyx2zaqqwlhv` (BTC), `0x2EB69C2b7C2bD915910c78C507c45242fB525f49` (ETH), `48W8czRJ…SMzNJj` (XMR), `rHFwBZrLBxfZ5Coo2orCdn1xiWfCMxAF2V` (XRP), `Lh2q4158QV6biJwTbxH2Dw9MxemvMwEEzQ` (LTC/Ambiguous), `qzgrmtlm9wnxh8s04az674csl3la6edv0qclzhyej0` (BCH)
- Clipper wallets (AppHelper): `bc1qq60adlr3hgkhtrdtfssyhtc3le2nnzyl0ttsfn` (BTC), `0x413c0bD3328D0d0ED060212d67dEa94035d757d7` (ETH), `GAKBKOBKFX3GFPT3RXWHKBACLZPZEHZBV2GX34X7AO3MDUEVPNEOUGFT` (XLM), `LgpHxu9igHZyy2EUrFXSpHgTKakrTLv2se` (LTC), `qrlmd760p6weruha00ljypkqkaqly0ndcgv2zdemqt` (BCH)
- `AFuoJboasAXaRNSEPMB2XxHztd80488b` — AppHelper AnonFiles API key
- `https://api.anonfilesnew.com/upload?key=` — AppHelper exfil endpoint
- `https://raw.githubusercontent.com/LimerBoy/AppHelper/master/AppHelper/stub/packages/AnonFileApi.1.14.6/lib/net40/AnonFileApi.dll` + the DotNetZip sibling — the remote-library load URLs
- `AppHelper/3f91261f7b4b4f6a948e` / `8e452674fc6c3d5afb3a1859821fc6db` — the AppHelper rekeyed PBKDF2 material
- Stage-1 identity: `AppCore.exe` internal name, `qt5bafkg.exe` companion dropper

## 7. Validation record

Full matrix in `work/validations/storm-kitty.json`.

## 8. Limitations

- The classic PBKDF2 constants (URL password, salt, prefixes) are
  lineage-shared with MeltStealer/PryntStealer/PhantomStealer — they
  decrypt config but never identify; the generation identities
  (`Neko` wide / namespace sets / AppHelper battery) carry the
  family decisions, and fork branding is an explicit exclusion.
- The `Lh2q4158…` classic value matches both the LTC address shape
  and the AnonFiles token shape; recorded with the ambiguity.
- The AppHelper key recovery brute-forces FieldRVA candidates; a
  future build storing the arrays differently (dnlib-recompressed
  blobs) may need the `findKeyMaterial`-style raw scan the Stealerium
  extractor uses — the fallback is documented in the source.
- The three corpus non-targets (`d96d55fb`, the two packed natives)
  are not attributable to this family statically; their bodies are
  not recoverable and they are excluded from both suites and
  extractor identification.
- No upstream StormKitty-2025 build was in the corpus; the
  Stub2025 rule is source-verified and negative-checked but its
  first live sample will confirm the conjunction.
