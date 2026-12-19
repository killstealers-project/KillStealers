# UnixStealer (a.k.a. "Unix Stealer" v1, "UnixStealerV2", cracked "Zalupa Stealer")

## 1. Family overview

UnixStealer is a two-generation .NET credential stealer *builder kit* distributed
under the "Unix" brand (`discord.gg/unix`, `t.me/unix_discord`, developer handle
`@klim0ri` / "From Un1x"). Both generations ship a WinForms/WPF-style builder plus
an unconfigured stub; the operator builds a per-campaign payload by having the
builder patch or append the delivery configuration into the stub.

* **V1 — "Unix Stealer" v1.6.2** (32-bit .NET Framework 4.x, AnyCPU `i386`):
  a compact browser/messenger/game/wallet stealer with Ionic.Zip (DotNetZip)
  exfiltration packaging, Discord-webhook and/or Telegram-Bot-API delivery,
  anti-debug/anti-VM, Defender tampering, event-log clearing and Run-key
  persistence ("WindowsUpdate"). Config is appended **in plaintext** after the
  last PE section between `###CONFIG_START###` / `###CONFIG_END###` markers.
* **V2 — "UnixStealerV2"** (64-bit .NET `AMD64` stub, patched through
  Mono.Cecil by a .NET 6 WPF/Spectre.Console builder): a much larger
  Stealerium-lineage stealer — ~90 crypto-browser extensions, ~60 Chromium
  browsers, VPN/FTP/FTP-client creds, Outlook/Thunderbird profiles, webcam +
  desktop screenshots, keylogger, BTC/ETH/LTC clipper, file grabber, wifi
  export, GoFile fallback exfiltration. Config literals are patched into the
  `Config.Config::.cctor` as `ENCRYPTED:<base64>` (AES-256-CBC, PBKDF2-derived
  key/IV).
* **Lineage (V2):** the V2 stub contains the hard-coded banners
  `'zalupa stealer'` and `'Code by @neverliet cracked by @rbxxw'` plus a
  "ZALUPA" ASCII-art console banner re-signed `Developer @klim0ri / From Un1x`.
  V2 is therefore a cracked/re-branded **Zalupa Stealer** (itself a
  Stealerium fork), carrying the public Stealerium key-derivation constants.
  The V2 stub also embeds the InteliX collector-kit class `NssDumpMasterKey`
  (shared with the Aesthetic family corpus — see §4/§7).
* **First-seen dates:** nothing in the kit is externally dateable; the kit ZIP
  carries no reliable timestamps, so no first-seen claim is made. The V1 stub
  assembly version is `1.6.2.0` and the V1 builder caption is
  `Unix Stealer Builder v1.0.1`.
* **MaaS context:** distributed as a small-time builder kit (no panel, no
  loader infrastructure). Every operator build carries its own delivery
  endpoints; both demo builds in the kit reuse one Telegram bot
  (`6184930275:AAFlk…`, chat `-1002284950361`), i.e. the kit author's own
  demonstration bot.

## 2. Kit provenance

The ZAI extractor-kit batch for this family (`work/samples/unix/Unix Suite/`)
shipped **samples only** — no authored YARA, no writeup, no extractor source,
unlike most other families in the batch:

| File | Size | sha256 | What it is |
|---|---|---|---|
| `UnixStealerV1/Stub/stub.exe` | 303 104 | `502108915cea00aae19e599144e535a0922adc283ccf7755d4fcca99e4f95dc1` | V1 stub, unconfigured (32-bit .NET) |
| `UnixStealerV1/UnixStealerBuilder.exe` | 572 416 | `ec08bd776394d3c125cf3d798d00fa5eab2dbbc0e075687533a27893de5e255b` | V1 WinForms builder (caption "Unix Stealer Builder v1.0.1") |
| `Builds/V1/Build.exe` | 303 556 | `0d15dce4120d78cfb121825a250c0f95dcf85ceb91e177ad46b260fb5c400e91` | V1 stub + 452-byte appended config (Telegram demo) |
| `Builds/V1/TGBot.exe` | 303 553 | `c2e899feca32e6caf6b239503c5008d85b78d6351f2e3556acca77ce8f74ece5` | V1 stub + 449-byte appended config (fake Discord webhook demo) |
| `UnixStealerV2/Stub/stub.exe` | 264 192 | `59b20774e811849ca7a4f333045604e1517b72a0b47373a7328422c84012c03e` | V2 stub, unconfigured (64-bit .NET, `--- Field ---` placeholders) |
| `UnixStealerV2/Builder.dll` | 31 744 | `3ba937c60ebb6a47149f3f17ed26f8d7926f51c4fd665be7af5c1b6bcfbf44a3` | V2 builder managed assembly (WPF/Spectre, Cecil patcher) |
| `UnixStealerV2/Builder.exe` | 151 040 | `8158bbcd71f29aed2855c6ee6f3e48239e4e2c78739bfd10d441a6d18f11fd40` | Native .NET 6 apphost hosting Builder.dll (no family strings) |
| `UnixStealerV2/Mono.Cecil*.dll`, `Spectre.Console.dll` | 24–814 KB | — | Unmodified third-party libraries (Mono.Cecil 0.11.x, Spectre.Console) |
| `UnixStealerV2/Builder.runtimeconfig.json` | 372 | `1eca0f0c70070aa83bb609e4b749b26dcb4409784326032726394722224a098a` | `net6.0` + `Microsoft.WindowsDesktop.App 6.0.0` |
| `us_all.txt` | 60 623 | `f1de8bd73bfda87b556dbb2cbbb50bed2d3cec2994f69c52fa8a2d16bafc8b69` | Captured `#US`-heap strings dump of `Builds/V2/Unix.exe` |

Authorship: the kit binaries themselves are market malware; the kit batch was
assembled by the ZAI extractor-kit project (GLM batch). **Every deliverable
below was re-derived by fresh static analysis of the nine binaries** (strings
dumps, ECMA-335 metadata walks, IL decoding) — nothing was ported because no
kit-authored logic existed for this family. `us_all.txt` was used as a
cross-check only.

## 3. Technical analysis

### Component layout

```
V1: UnixStealerBuilder.exe ──append plaintext config──▶ stub.exe ──▶ Build.exe / TGBot.exe
V2: Builder.exe (apphost) ──hosts──▶ Builder.dll ──Mono.Cecil .cctor patch──▶ Stub/stub.exe ──▶ Builds/V2/Unix.exe
```

* V1 builder embeds a config **template** with `{0}` substitution slots
  (`GrabPasswords={0}`, `BlockAVSites={0}`, …) and appends the rendered block
  to a copy of `Stub/stub.exe`. Verified byte-exactly:
  `Build.exe == stub.exe || 452-byte ASCII tail`; the tail is
  `###CONFIG_START###` + 19 CRLF `key=value` pairs + `###CONFIG_END###`.
* V2 `Builder.dll` (WPF, tabs Home / Delivery / Settings / Build, default
  save name `Unix.exe`) validates the operator's Telegram credentials at
  build time (`api.telegram.org/bot<token>/getMe`, `/getChat?chat_id=`),
  then rewrites the stub through Mono.Cecil: every `Config.Config` static
  string field holding `"--- Field ---"` in the `.cctor` is replaced by the
  operator value, sealed as `ENCRYPTED:<base64>` for secrets.

### Config format — V1 (appended plaintext block)

```
###CONFIG_START###discordWebhook=<url>\r\ntelegramBotToken=<token>\r\ntelegramChatId=<id>\r\n
zipPass=<pass>\r\nGrabPasswords=True\r\nGrabCookies=True\r\nGrabHistory=True\r\nGrabAutofills=True\r\n
GrabDiscordTokens=True\r\nGrabTelegram=True\r\nGrabWallets=True\r\nGrabGames=True\r\n
GrabSystemInfo=True\r\nGrabScreenshot=True\r\nGrabWifiPasswords=True\r\nGrabCommonFiles=True\r\n
FakeError=True\r\nPutOnStartup=True\r\nBlockAVSites=True\r\n###CONFIG_END###
```

The stub locates the block in **its own file** (`UnixStealer.Config::
LoadConfigFromStub` reads the module path, scans for the wide markers, and
splits on CRLF). Decoded example from `Builds/V1/Build.exe` (real bytes):
`telegramBotToken=6184930275:AAFlk_9xXyZ4vM2wP1qR7tBsK3zG5dEf9hA`,
`telegramChatId=-1002284950361`, all `Grab*` switches `True`,
`FakeError=True`, `PutOnStartup=True`, `BlockAVSites=True`.
`TGBot.exe` carries the kit author's placeholder webhook
`https://discord.com/apI/fakewebhookURLforstaticdecryption` (note the `apI`).

### Config format — V2 (`Config.Config::.cctor` literals)

22 fields: `DeliveryMethod, Webhook, TelegramToken, TelegramChatId,
AntiAnalysis, Startup, StartDelay, WebcamScreenshot, Keylogger, Clipper,
Grabber, Debug, ClipperBTC, ClipperETH, ClipperLTC, EnableBrowsers,
EnableMessengers, EnableGames, EnableWallets, EnableVPN, EnableSystem, Mutex`.
Unconfigured stub: `"--- DeliveryMethod ---"`, … `"--- Mutex ---"`
(UTF-16 literals in the `#US` heap). Built sample: secrets become
`"ENCRYPTED:<base64>"` (5 literals in `Builds/V2/Unix.exe`); flags and the
mutex stay plaintext (`"1"`, `"KUM4PVJS6K5UNK52I01F"`).

### Crypto (V2)

`Config.Config::DecryptConfig`: AES (`AesManaged`) CBC/PKCS7;
`dk = Rfc2898DeriveBytes(CryptKey, SaltBytes, 1000)` (PBKDF2-HMAC-SHA1);
`Key = dk.GetBytes(32)`, `IV = dk.GetBytes(16)` — one 48-byte stream.
The two `<PrivateImplementationDetails>` static arrays are **public
Stealerium-lineage constants** (byte-identical in the Phantom kit corpus):
`CryptKey` (35 B) = `;&KF!M!h8^iT:)<a?~mXeN*~o?gN[v@rQ=B`,
`SaltBytes` (36 B) = `f3o3K-11=G-N7VJtozOWRr=(tNZBfK+bS7Fy`.
Cecil names the array fields by hex-SHA256 of their content
(`A17CAD31…`, `9C6A61BD…`), which the extractor uses as verification.
Recovered plaintexts from `Unix.exe`: Telegram token
`6184930275:AAFlk_9xXyZ4vM2wP1qR7tBsK3zG5dEf9hA`, chat `-1002284950361`,
clipper `bc1q9x7v3z8w2k5p4n1r6t0s3g5d9e2f4hA8jKlMn0` /
`0x71C7656EC7ab88b098defB751B7401B5f6d1476B` /
`ltc1q4v9z2x3w5k8p1n7r0t6s2g4d8e5f3hA7jKlMn0`.

### C2 / delivery protocol

* **V1:** Telegram Bot API `https://api.telegram.org/bot<token>/…` and/or
  Discord webhook (`discordWebhook=`); log shipped as a (optionally
  password-protected, `zipPass`) Ionic.Zip archive; HTML-ish bold report
  (`**Unix Stealer**`, "Unix Stealer Log"); geo via
  `http://ip-api.com/line/?fields=status,country,countryCode,query`.
* **V2:** Telegram Bot API `bot<token>/sendMessage` (HTML parse mode,
  `<b>✨ New Log Received ✨</b>` report) and `/sendDocument`
  (`application/zip`); **fallback**: on failure uploads to GoFile
  (`api.gofile.io/servers`, default server `store1`,
  `<server>.gofile.io/contents/uploadfile`, link `https://gofile.io/d/…`)
  and posts "`📎 GoFile Link:`" into the chat. Geo via
  `http://ip-api.com/line/?fields=countryCode`. HWID from WMI.
* No panel/second-stage protocol exists in either generation.

### Persistence, anti-analysis, stealth

* V1: Run key `SOFTWARE\Microsoft\Windows\CurrentVersion\Run` value
  **"WindowsUpdate"**; self-delete via dropped `cleanup.bat`
  (`@echo off`, `timeout /t 3 /nobreak`, `del "`); `FakeError` config flag
  (decoy message box); `DisableTaskMgr` under
  `…\Policies\System`; anti-debug flag + process kill-list
  (`httpdebugger`, `processhacker`); anti-VM via VMware/VirtualBox OUI
  prefixes (`00:1C:14`, `00:50:56`, `08:00:27`, `0A:00:27`); event-log
  clearing (`wevtutil.exe cl System|Application|Security`); Defender
  tampering (`Set-MpPreference -DisableRealtimeMonitoring/-DisableCloudProtection $true`).
* V2: config-gated `AntiAnalysis`, `Startup`, `StartDelay`, `Debug` flags;
  20-char random mutex `KUM4PVJS6K5UNK52I01F` (config-supplied). The exact
  V2 persistence write was not byte-verified (see §8).

### Per-generation differences (summary table)

| | V1 | V2 |
|---|---|---|
| Architecture | i386 PE32, .NET Framework 4.x | AMD64 PE32+, .NET x64 |
| Builder | WinForms v1.0.1, string-append | .NET 6 WPF + Spectre, Mono.Cecil patch |
| Config | plaintext overlay block | `.cctor` literals, AES-256-CBC sealed |
| Exfil | Telegram / Discord webhook, zip (Ionic.Zip) | Telegram / Discord webhook + GoFile fallback, zip |
| Modules | browsers, wallets, Discord, TG tdata, VimeWorld, Steam, wifi, screenshot, file grabber | + VPN/FTP/RDP tools, Outlook/Thunderbird, ~90 extension wallets, keylogger, webcam, clipper, anti-VM |

## 4. YARA suite — `rules/unix_suite.yar`

8 public rules + 1 private helper, every scorer rule `meta.family =
"UnixStealer"`, every rule PE-guarded (`uint16(0) == 0x5A4D`). Weights sum
to ≥ 7 on every managed kit component.

| Rule | Weight | Detects what | Validated against |
|---|---|---|---|
| `UnixStealer_V1_Builder_Panel` | 4 | V1 WinForms builder: caption, `GrabX={0}` templates, `###CONFIG_START###`, `discord.gg/unix`/`t.me/unix_discord`, stub-not-found error | V1 builder `ec08bd77…` |
| `UnixStealer_V1_Built_Config_Append` | 5 | V1 built sample: ASCII config markers + ≥3 fixed-True keys **inside the PE overlay** (`@start >= pe.overlay.offset`) | Build.exe `0d15dce4…`, TGBot.exe `c2e899fe…` |
| `UnixStealer_V1_Stub_Behavior` | 4 | V1 stub/built: `LoadConfigFromStub` + "Unix Stealer" banner + kill-list/`DisableTaskMgr`/VimeWorld/OriginalFilename | stub `50210891…`, Build.exe, TGBot.exe |
| `UnixStealer_V2_Stub_Placeholder_Cctor` | 4 | V2 stub: `--- DeliveryMethod ---`-family placeholders + `ENCRYPTED:` + `AesManaged` + KDF constants (helper) | V2 stub `59b20774…` |
| `UnixStealer_V2_Telegram_Reporting` | 3 | V2 TG/GoFile report chain signed `@klim0ri`/`Un1x`, `api.gofile.io/servers` | V2 stub, Unix.exe `b4edb979…` |
| `UnixStealer_V2_Built_Encrypted_Cctor` | 4 | V2 built sample: ≥3 wide `ENCRYPTED:` literals + `AesManaged` + `GetTelegramToken`/`GetClipperBTC`/`ClipperLTC` identifiers + KDF constants | Unix.exe `b4edb979…` |
| `UnixStealer_V2_Builder_DLL` | 4 | V2 builder assembly: "Configure Telegram Bot in Delivery tab!", "Build Stealer", `ENCRYPTED:`/`AesManaged`, Russian "Файл стаба" diagnostic | Builder.dll `3ba937c6…` |
| `UnixStealer_Generic_Cluster` | 3 | Family-wide anchor: `UnixStealer` namespace + V1 loader / V2 decryptor / banner | all 7 managed components |
| `UnixStealer_V2_KDF_Constants` *(private)* | — | CryptKey/SaltBytes hex — used only as an *AND* ingredient, never standalone | — |

Design note (shared lineage): the CryptKey/SaltBytes arrays and the
`--- Field ---` patch scheme are **shared with the Phantom kit** (byte-verified
in `samples/phantom/Phantom/Stub/stub.exe`), and the V2 stub carries the
InteliX collector class `NssDumpMasterKey`. The shared constants are therefore
never scored alone — every rule that consumes them also requires
Unix-specific strings. Consequently the suite has **zero hits** on the whole
phantom corpus (75 files) and the whole aesthetic corpus (567 files).

## 5. Extractor — `toolsrc/unixextractor` (binary: `extractors/UnixStealer`)

```
Usage:   extractors/UnixStealer <sample-path>
Output:  [UnixStealer] progress lines on stdout
         UnixStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false), 1 = operational failure
```

Go **stdlib only**; cross-compiles clean for `windows/amd64` and
`linux/amd64` (`go vet` clean on both). Parses: (a) the V1 appended
`###CONFIG_START###` overlay block; (b) the V2 `Config.Config::.cctor` via a
minimal ECMA-335 metadata walker (PE headers → CLI root → `#~`/`#Strings`/
`#US` heaps → TypeDef/MethodDef/Field tables → IL decode of `.cctor`
`ldstr`/`ldtoken`+`newarr`/`stsfld`), locating the KDF arrays by their
SHA-256-named Cecil fields; (c) AES-256-CBC decryption with an in-tree
PBKDF2-HMAC-SHA1 (Rfc2898 semantics, 1000 iterations). No kit source existed;
all logic re-derived from the six kit binaries. Hostile/truncated PEs are
treated as "not family" (recoverable walker); 50 MB padded inputs complete in
< 1 s; array scans bounded at 64 MB.

JSON schema (top level): `tool, version, input{path,size,sha256}, family,
identified, components[{type,version,detail}], config{variant,version,storage,
fields{},encrypted_values[],crypto{},placeholder_fields[]},
iocs{c2[],campaign[],other[]}, artifacts[], notes`.

Worked example — `Builds/V2/Unix.exe` (trimmed; full output in
`work/family_briefs/UnixStealer/extractor_output_Unix_V2.json`):

```json
{
  "tool": "UnixStealerExtractor", "version": "1.0.0",
  "input": {"sha256": "b4edb97989656a186d499cc04821497c3cebe36927f56460bb80d18694b7605f"},
  "family": "UnixStealer", "identified": true,
  "components": [{"type": "built_sample", "version": "V2",
    "detail": "UnixStealerV2 stub with ENCRYPTED: config literals patched into Config.Config::.cctor"}],
  "config": {
    "variant": "built_sample", "version": "V2",
    "fields": {"TelegramToken": "6184930275:AAFlk_9xXyZ4vM2wP1qR7tBsK3zG5dEf9hA",
               "TelegramChatId": "-1002284950361",
               "ClipperBTC": "bc1q9x7v3z8w2k5p4n1r6t0s3g5d9e2f4hA8jKlMn0",
               "Mutex": "KUM4PVJS6K5UNK52I01F", "...": "19 more fields"},
    "encrypted_values": [{"field": "TelegramToken",
      "raw": "ENCRYPTED:zRBpue7n8+mXc6Wx2lfCowBAPe6oPTrHrNx3PDWW18mDmNELroLSRn0UbGodB3wh",
      "plaintext": "6184930275:AAFlk_9xXyZ4vM2wP1qR7tBsK3zG5dEf9hA"}, "... 4 more"],
    "crypto": {"scheme": "AES-256-CBC (PKCS7)", "kdf": "PBKDF2-HMAC-SHA1 (Rfc2898DeriveBytes)",
      "iterations": 1000, "derived_from_sample_arrays": true, "array_sha256_verified": true}
  },
  "iocs": {"c2": [], "campaign": ["developer credit: @klim0ri (Telegram)", "brand string: Un1x"],
    "other": ["telegram_bot_token: 6184930275:AAFlk_…", "telegram_chat_id: -1002284950361",
              "clipperbtc: bc1q…", "clippereth: 0x71C7…", "clipperltc: ltc1q…",
              "mutex: KUM4PVJS6K5UNK52I01F"]},
  "notes": "static extraction; sample never executed. …"
}
```

V1 built-sample output additionally carries an
`appended_config_block` artifact (offset 303104, size 452,
sha256 `b295d7bf…` for Build.exe / 449 B `654d3f31…` for TGBot.exe).

## 6. IOCs

**Config-supplied per build (operator-controlled — do not block-list
blanks):** V1 `discordWebhook`, `telegramBotToken`, `telegramChatId`,
`zipPass`; V2 `Webhook`, `TelegramToken`, `TelegramChatId`, `ClipperBTC/ETH/LTC`,
`Mutex`, plus all module toggles. Kit-demo values (observed in *both* shipped
builds, clearly the author's test endpoints): Telegram bot
`6184930275:AAFlk_9xXyZ4vM2wP1qR7tBsK3zG5dEf9hA`, chat `-1002284950361`,
fake webhook `https://discord.com/apI/fakewebhookURLforstaticdecryption`.

**Hard-coded (every build of the generation):**

* V1 builder: `discord.gg/unix`, `t.me/unix_discord` (advertising channels)
* V2 stub: `@klim0ri` (Telegram), `Un1x`, `zalupa stealer`,
  `Code by @neverliet cracked by @rbxxw`, "ZALUPA" ASCII-art banner,
  `[UnixStealer]  [--{0}--]` console tag, `UnixStealer.txt` log name,
  `UnixStealerWifiExport_` wifi dump prefix, `UnixStealer.exe` (V1
  OriginalFilename), V1 assembly version `1.6.2.0`
* Infrastructure URLs (delivery, not C2 panels): `api.telegram.org`,
  `discord.com/api/webhooks` (V1 code path), `api.gofile.io/servers`,
  `<server>.gofile.io/contents/uploadfile`, `gofile.io/d/`, `ip-api.com`
* V1 persistence artefacts: Run-key value `WindowsUpdate`, dropped
  `cleanup.bat`, `stealer_error.txt`; V2 mutex in this kit:
  `KUM4PVJS6K5UNK52I01F`
* Game-target API (V1): `api.vimeworld.ru/user/name/`

## 7. Validation record

TP matrix (`yara --fail-on-warnings rules/unix_suite.yar <file>`; score =
sum of matched weights):

| File | sha256 | Rules hit | Score |
|---|---|---|---|
| V1 `Stub/stub.exe` | `50210891…` | Stub_Behavior, Generic_Cluster | 7 |
| V1 `UnixStealerBuilder.exe` | `ec08bd77…` | Builder_Panel, Generic_Cluster | 7 |
| `Builds/V1/Build.exe` | `0d15dce4…` | Built_Config_Append, Stub_Behavior, Generic_Cluster | 12 |
| `Builds/V1/TGBot.exe` | `c2e899fe…` | Built_Config_Append, Stub_Behavior, Generic_Cluster | 12 |
| V2 `Stub/stub.exe` | `59b20774…` | Stub_Placeholder_Cctor, Telegram_Reporting, Generic_Cluster | 10 |
| `Builds/V2/Unix.exe` | `b4edb979…` | Built_Encrypted_Cctor, Telegram_Reporting, Generic_Cluster | 10 |
| V2 `Builder.dll` | `3ba937c6…` | Builder_DLL, Generic_Cluster | 7 |
| V2 `Builder.exe` (native apphost) | `8158bbcd…` | — (documented non-match, §8) | 0 |
| V2 support DLLs (Mono.Cecil, Spectre.Console) | — | — (correct negative: third-party libs) | 0 |

FP scans (`yara -r --fail-on-warnings`, all file types incl. `.cs` sources) —
**zero hits** on 697 non-family files: `work/samples/aesthetic` (567),
`octalyn` (4), `phantom` (75), `raven` (4), the kit's own `us_all.txt`
strings dump (1 text file — guards hold), `testdata/fixtures` (16), Titan
analysis artifacts (30).

Explained cross-family hits (other suites firing on *my* samples — recorded
for the orchestrator, not FPs of this suite): `aesthetic_suite.yar →
Aesthetic_InteliX_Collectors` (weight 2) fires on V2 `stub.exe` and
`Unix.exe` — both embed the InteliX collector class `NssDumpMasterKey`
(shared InteliX lineage, weight-2 rule, expected). `phantom_suite.yar`
fires on none of my samples (that suite deliberately tolerates the shared
Stealerium constants). Mirror image: my suite fires on **nothing** in the
phantom corpus despite Phantom's stub carrying byte-identical
CryptKey/SaltBytes + `ENCRYPTED:` — verified by design and by scan.

Compile checks: `yara --fail-on-warnings rules/unix_suite.yar <file>` exit 0
(no warnings; also no self-match on the suite's own source text), `yarac`
exit 0. Extractor: `go vet` clean for both GOOS; `go build` clean for
linux/amd64 + windows/amd64; self-tests: identified:true on V1 Build.exe,
TGBot.exe, V1 stub, V1 builder, V2 stub, V2 Builder.dll, V2 Unix.exe
(config fully recovered — §5); identified:false + exit 0 on V2 Builder.exe
(native apphost), octalyn `Build.exe`, fixtures `not_a_pe.bin`, and hostile
inputs (100 KB random, 300 KB zeros, 2-byte `MZ`, MZ-magic garbage ×2);
exit 1 on unreadable path; 50 MB padded variants complete < 1 s. Raw JSONs:
`work/family_briefs/UnixStealer/extractor_output_*.json` (9 files) +
`hostile/` inputs.

## 8. Limitations & known gaps

1. **V2 `Builder.exe` scores 0** in the suite and `identified:false` in the
   extractor: it is a native .NET 6 apphost with zero managed metadata of
   its own. Family evidence lives in the adjacent `Builder.dll`. Pipeline
   triage of a lone apphost will call it unclassified (correct but blind);
   mapping apphost+DLL pairs is out of scope for the scorer.
2. **V1 first-generation bounds:** only the builder, stub and two demo
   builds of this exact generation were available; V1 variants with a
   different key set would still hit `UnixStealer_V1_Built_Config_Append`
   (3-of-6 keys required) but the extractor's 4-of-Grab corroboration
   could miss heavily customized key sets.
3. **V2 persistence mechanism not byte-verified:** the `Startup`/`StartDelay`
   toggles were confirmed in config and builder UI, but no Run-key/registry
   constant pair was found in the V2 binaries; the exact autorun write was
   not reconstructed (V1's Run/"WindowsUpdate" path *is* verified).
4. **Shared-lineage ceiling:** because the V2 crypto constants are public
   Stealerium/Phantom-family constants, this suite cannot *prove* family on
   a hypothetical V2 build that strips all Unix branding (@klim0ri, Un1x,
   placeholder names, `ENCRYPTED:` accessor names) — such a build would be
   scored Stealerium-lineage, not UnixStealer.
5. **Kit-author demo endpoints:** the Telegram bot token / chat id / clipper
   addresses in the shipped builds are static demo values; they must not be
   treated as live campaign infrastructure.
6. `us_all.txt` covers only `Builds/V2/Unix.exe`; all other components were
   re-dumped from the binaries directly during this analysis.
