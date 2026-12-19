# PryntStealer ("PryntStealer Loser") — family reference

PryntStealer is a .NET credential-stealer *builder kit* distributed as the
decompiled source of a StormKitty fork, rebranded with Prynt actor credits
(`@FlatLineStealerUpdated`, `@youhacker55`, Telegram channel
`t.me/officialpryntsoftware`) and Telegram-bot exfiltration. The shipped stub
is a C#/.NET Framework StormKitty tree (namespaces left intact) whose
configuration lives in `StormKitty.Config` static string fields — compiled
into `#US` heap literals in a built binary, optionally sealed as
`ENCRYPTED:<base64>` AES-256-CBC blobs under upstream StormKitty PBKDF2
constants. The extractor recovers the full ~25-field config, decrypts the
sealed values, and reports the actor/marketing IOCs (Telegram channel,
remote DotNetZip.dll CDN URL, fixed upload token).

## 1. Family overview

* **Lineage:** a fork/rebrand of the open-source **StormKitty** stealer
  (`github.com/LimerBoy/StormKitty`). The decompiled stub keeps the whole
  `StormKitty.*` namespace set (Program, Config, Implant/StringsCrypt,
  Filemanager, Telegram/Report, `stub/Stealer/**` module tree) and adds
  PryntStealer branding strings plus Telegram exfil. In the corpus the kit
  is labelled **"PryntStealer Loser"**.
* **Language / runtime:** C#/.NET Framework. The corpus ships the stub as
  *decompiled source* — a `.sln` project with dnSpy-style
  `// Token: 0x…` annotations, i.e. dnSpy output of the compiled template
  stub (so the literal set is faithful to a shipped binary).
* **Packer:** none at source level. Notable "remote-lib" style: the stub
  downloads `DotNetZip.dll` (Ionic.Zip) at runtime from a fixed Discord-CDN
  attachment URL instead of embedding it.
* **Components:** stub only — no builder and no panel ship with this kit
  (the builder side is implied by the `ENCRYPTED:` convention but was not
  part of the corpus). A compiled sample `exefile/1.exe` (232 448 B) is
  present but locked inside an AES-encrypted zip (see §8).
* **Versions covered:** one generation; no version banner beyond the actor
  credits. Nothing in the kit is externally dateable; no first-seen claim
  is made.
* **Actor hints (strong):** `Prynt Stealer Developed By @FlatLineStealerUpdated
  And @youhacker55` (Filemanager.cs:67) and `Coded And Developed By
  @FlatLineStealerOffical And @youhacker55` (Telegram/Report.cs:223);
  marketing channel `http://t.me/officialpryntsoftware`.

Components inventory (under `PryntStealer Loser/`):

| component | path | size | sha256 |
|---|---|---|---|
| stub solution (decompiled) | `stub.sln` | 1 776 | `24441739ded5a3dc328527ed4be98a519caede08a2bc5b1d97e6029844b1cf66` |
| config class | `stub/StormKitty/Config.cs` | 5 009 | `619a3b90e77bfdeabb179a57c2ffaa03f208719ba855e4e764e60791cd841a4a` |
| string crypto | `stub/StormKitty/Implant/StringsCrypt.cs` | 3 460 | `6161d115fc2099fd693b9824000d18cdae0000ac40b5b7dabb2ff05a2033fb5e` |
| main | `stub/StormKitty/Program.cs` | 2 277 | `95a75f83ac251919e7a28f7535cea4e6c477c16ab42019114533580dc63a36b8` |
| remote-lib loader | `stub/StormKitty/Libs.cs` | 943 | `f75e9204dfdc0c10901029c43668833b00718f7edaf33df46bad5a7f16b862f7` |
| archive/report | `stub/StormKitty/Filemanager.cs` | 3 174 | `44fe4aef5ede2a1e489d132fad24bfa3a68171c631912ef2073df26993886236` |
| TG exfil | `stub/StormKitty/Telegram/Report.cs` | 8 797 | `9481473015f18084dc1989da5f682b41e6d03860c26e5b60926a5dccfdb3decb` |
| 40+ stealer modules | `stub/Stealer/**` (chromium/edge/firefox/IE browsers, Wallets, Steam, Telegram, NordVPN, ProductKey, Keylogger, Clipper …) | — | see analysis inventory |
| compiled sample (AES-zip) | `exefile.zip` → `exefile/1.exe` (232 448 B) | 129 004 (zip) | `5b7cd8794cc11fe0565416a9577d1ba80fb96d4f6c037e15a3b07a88d222d90c` |

## 2. Kit provenance

The family material arrived in the Ultimate-Stealer-Collection batch under
`source-codes/pryntstealer-zip/` ("PryntStealer Loser") — a *source-code*
drop, not a compiled kit: the stub is the decompiled (dnSpy) source of an
unconfigured template, plus one AES-encrypted `exefile.zip` holding the
compiled `1.exe`. `exefile.zip` uses zip crypto `compress_type 99`
(AES); no password exists anywhere in the corpus text, so it was never
opened (static-only constraint, §8).

Authorship of the kit binaries is market malware (actor credits above).
All KillStealers deliverables — YARA suite, extractor, this document —
were re-derived by fresh static analysis of the decompiled tree; the
config crypto was re-verified in Python with the real constants
(`work/analysis/_w5b/prynt_crypto_check.py`, round-trip OK).

## 3. Technical analysis

### Config storage and format

Config lives in the static class **`StormKitty.Config`** as static string
fields set in the type initializer. In a built .NET stub these compile to
`ldstr` literals in the **`#US` metadata heap** (cctor of `<Module>` /
Config) — that is where a scanner/extractor reads them.

* **Placeholder convention:** the unconfigured template ships `"---"`-bearing
  values (`usbspread = "--- USB ---"`, `"--- ClipperXLM ---"`, …).
  `Program.Main` checks
  `Config.TelegramAPI.Contains("---") || Config.TelegramID.Contains("---")`
  and calls `SelfDestruct.Melt()` (Program.cs:26-29) — a built stub with no
  Telegram credentials melts instead of running.
* **Sealing convention:** built values may be stored as
  `ENCRYPTED:<base64(AES-256-CBC ciphertext)>`; `Config.Init()` decrypts via
  `StringsCrypt.DecryptConfig` (Config.cs:13-23), which passes plaintext
  values through unchanged.

Fields (exact, Config.cs:44-227):

```
TelegramAPI (bot token)      TelegramID (chat id)          Mutex ("YIVWWG5VTRE6P5VEJHLF" in template)
AntiAnalysis "0"/"1"         Autorun                        StartDelay
Sleeptime                    usbspread ("--- USB ---")      WebcamScreenshot
KeyloggerModule              ClipperModule                  OppToMissDef (int 2)
walletsbtc[] walletseth[] walletsltc[] walletsxmr[]
ClipperAddresses dict{btc,eth,xmr,xlm,xrp,ltc,bch}
KeyloggerServices[] (26 words incl. RU)   BankingServices[] (12)   CryptoServices[] (23)
PornServices[] (5)           GrabberSizeLimit (5120 KB)     GrabberFileTypes (Document/DataBase{dat,wallet}/SourceCode/Image)
```

### Crypto chain (verified)

`StringsCrypt.Decrypt` (StringsCrypt.cs:51-73): **AES-256-CBC**
(`RijndaelManaged`, KeySize 256, BlockSize 128), PKCS7 padding. KDF:
`Rfc2898DeriveBytes` — PBKDF2-HMAC-SHA1, **1000 iterations**,
password = ASCII bytes of the cryptKey, salt = saltBytes; key = first 32 B
of the 48-byte stream, IV = next 16 B.

Key material parsed from the real source bytes (StringsCrypt.cs:93-154):

* saltBytes (16 B): `ff 40 bf 6f 17 03 71 77 e7 79 fc 70 4f 20 72 9c`
* cryptKey (38 B ASCII): `https://github.com/LimerBoy/StormKitty` —
  **upstream StormKitty constant (lineage marker, not Prynt-exclusive)**
* derived AES key: `e91c411779ad6a028bcf7a2c7c5bf0e69e7edb2cb228aa6b6b453852ba27f1ad`
* derived IV: `ab2413f493b9564066ea4b35e36d56d0`

Round-trip verified in Python on the exact chain
(`_w5b/prynt_crypto_check.py`: `DecryptConfig("ENCRYPTED:…") == original`).
Victim-side browser decryption is standard cAesGcm/cBCrypt.

### Exfiltration and behavior

* **Delivery:** Telegram Bot API
  `https://api.telegram.org/bot<token>/sendMessage?chat_id=<id>…`
  (Telegram/Report.cs:243). Log archive password is
  `MD5(rand0-username-compname-culture-cpu-gpu)` generated per victim
  (`StringsCrypt.GenerateRandomData`) and reported in the message.
* **Remote lib:** `Libs.cs:35` fetches
  `https://cdn.discordapp.com/attachments/976450031387283498/977205432772857926/DotNetZip.dll`
  at runtime for zip packaging.
* **Modules:** 40+ stealer modules under `stub/Stealer/**` — Chromium/Edge/
  Firefox/IE browsers, wallets, Steam, Telegram, NordVPN, ProductKey,
  keylogger (with RU keyword list), clipper (7-coin address map), file
  grabber (size-limited by type).
* No C2/panel protocol; no injection observed in this tree.

## 4. YARA suite — `rules/pryntstealer_suite.yar`

Two rules, both PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Detects what |
|---|---|---|
| `Pryntstealer_Suite` | 3 | Prynt-exclusive branding: `officialpryntsoftware` (t.me channel) **or** the full developer-credit string — either alone identifies |
| `Pryntstealer_Suite_Support` | 1 | Corroborating markers, `2 of them` required: template mutex, DotNetZip CDN URL, StormKitty cryptKey URL, salt hex, `ENCRYPTED:`, anon token, `StormKitty` namespace |

Anchor table (anchor → context → weight):

| anchor | context | weight | family-exclusive? |
|---|---|---|---|
| `officialpryntsoftware` | t.me actor channel in report footer (Filemanager.cs:67, Telegram/Report.cs:223) | 3 | yes |
| `Prynt Stealer Developed By @FlatLineStealerUpdated And @youhacker55` | report header Filemanager.cs:67 | 3 | yes |
| `YIVWWG5VTRE6P5VEJHLF` | Config.Mutex template value Config.cs:50 | 2 (support) | yes (may vary per build) |
| `https://cdn.discordapp.com/attachments/976450031387283498/977205432772857926/DotNetZip.dll` | remote zip library URL, Libs.cs:35 | 2 (support) | yes |
| `https://github.com/LimerBoy/StormKitty` | PBKDF2 password bytes, StringsCrypt.cs:114-154 | 2 (support) | **no — StormKitty lineage-wide** |
| `ff 40 bf 6f 17 03 71 77 e7 79 fc 70 4f 20 72 9c` | PBKDF2 salt, StringsCrypt.cs:93-111 | 2 (support) | **no — StormKitty lineage-wide** |
| `ENCRYPTED:` | sealed-config value prefix StringsCrypt.cs:82 | 1 (support) | no — generic builder convention |
| `?token=0429cbf2316b8e33` | AnonApiToken constant, StringsCrypt.cs:160 | 2 (support) | yes (unreferenced, likely dead code) |
| `StormKitty` | `#Strings` namespace of all modules | 1 (support) | no — lineage marker |

**Lineage notes (why the StormKitty constants are support-only).** The
`#US`-heap archetype (cryptKey URL + 16-byte salt + `ENCRYPTED:` prefix +
`StormKitty` namespaces) is shared by a whole cluster of StormKitty forks
in this corpus. The FP matrix records `Pryntstealer_Suite_Support` firing
on **destiny-stealer** stubs (`DestinyClientTelegram.exe`,
`DestinyClientWebHook.exe`), **melt-stealer** (`MeltStealerBuilder.exe`,
`stub.exe`), **nullpoint-stealer** (`ZeroStub.exe`), **worldwind-stealer**
(`Stub.exe`, `stub.dll`) and **zero-trace** (`ZeroStub.exe`) — every one a
StormKitty-lineage .NET stealer. Mirror-image: the nullpoint suite's own
demotion log (`work/demotion_log.json`) shows the *same* constants
(`StormKitty`, `https://github.com/LimerBoy/StormKitty`, the
`FF 40 BF 6F…` salt) being demoted for cross-family fires. Therefore no
lineage-shared constant may identify PryntStealer alone; identification is
exclusively the two Prynt actor strings. A stub carrying the StormKitty
constants **without** Prynt branding is classified StormKitty-lineage, not
PryntStealer.

Cross-family hits on *our* corpus (other suites firing on our samples,
recorded for the orchestrator): the generic wallet-name meta rule
`REDLINE_WALLET_PARSER_CONFIG` fires on
`stub/Stealer/Wallets.cs` — wallet target lists are cross-family by nature
and deliberately never used by this suite.

## 5. Extractor — `toolsrc/pryntstealerextractor` (binary: `extractors/PryntStealer`)

```
Usage:   extractors/PryntStealer <sample-path>
Output:  [PryntStealer] progress lines on stdout
         PryntStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false), 1 = operational failure, 2 = usage
```

Go, stdlib + shared `grabberkit` (PE/CLI walker, PBKDF2, report envelope).
Because the corpus is source-only, the extractor handles **both input
forms**:

* **`.NET PE` branch:** identification gate = the Prynt-exclusive markers
  (`officialpryntsoftware`, both FlatLineStealer credit strings, template
  mutex `YIVWWG5VTRE6P5VEJHLF`, the DotNetZip.dll CDN URL,
  `?token=0429cbf2316b8e33`), ASCII or UTF-16LE. On identification it
  walks PE → CLI root → `#US` heap (dual ASCII/wide decode), classifies
  each literal into config fields / `ENCRYPTED:` values / `---`
  placeholders, and decrypts sealed values with the StormKitty chain
  (prefers the sample's own embedded key material when present). Variant:
  `built_sample` (≥1 encrypted value) vs `unbuilt_stub` (placeholders
  intact).
* **Source-text branch:** parses `Config.cs` / `StringsCrypt.cs` style
  sources — extracts the field map, the cryptKey/saltBytes arrays (and
  verifies the derived key/IV match the analysis constants), and the IOC
  strings.

JSON output shape (shared grabberkit envelope):
`tool, version, input{path,size,sha256}, family, identified, variant,
components[], config{fields{}, encrypted_values[{field,base64,plaintext,decrypted}],
placeholder_fields[]}, crypto[{scheme,kdf,key_hex,iv_hex,notes}],
iocs{gates[],other[],…}, notes`.

IOCs captured: the t.me actor channel, the DotNetZip CDN URL, the anon
token, and any `api.telegram.org` strings lifted from the `#US` heap.

## 6. IOCs

| IOC | value | source file |
|---|---|---|
| Telegram actor channel | `http://t.me/officialpryntsoftware` | `stub/StormKitty/Filemanager.cs:67`, `stub/StormKitty/Telegram/Report.cs:223` |
| remote library (fetched at runtime) | `https://cdn.discordapp.com/attachments/976450031387283498/977205432772857926/DotNetZip.dll` | `stub/StormKitty/Libs.cs:35` |
| exfil API | `https://api.telegram.org/bot<token>` (sendMessage, chat_id=`TelegramID`) | `stub/StormKitty/Telegram/Report.cs:243` |
| fixed token constant | `?token=0429cbf2316b8e33` (AnonApiToken; unreferenced in the tree — likely dead/upstream code) | `stub/StormKitty/Implant/StringsCrypt.cs:160` |
| kit distribution archive | `exefile.zip` sha256 `5b7cd8794cc11fe0565416a9577d1ba80fb96d4f6c037e15a3b07a88d222d90c` (contains AES-encrypted `exefile/1.exe`, 232 448 B) | `PryntStealer Loser/exefile.zip` |
| template mutex | `YIVWWG5VTRE6P5VEJHLF` | `stub/StormKitty/Config.cs:50` |

No live bot token or chat id exists anywhere in the kit (the template ships
empty `TelegramAPI`/`TelegramID`) — per-build values are operator-supplied.

## 7. Validation record

`work/validations/pryntstealer.json`:

* **Target:** the decompiled stub source
  (`source-codes/pryntstealer-zip/PryntStealer Loser/stub/StormKitty/Config.cs`);
  exit 0, `identified: true`.
* **Recovered config keys (20):** `telegramapi, telegramid, mutex,
  antianalysis, autorun, startdelay, sleeptime, usbspread,
  webcamscreenshot, keyloggermodule, clippermodule, opptomissdef,
  walletsbtc, walletseth, walletsltc, walletsxmr, clipperaddresses.xlm,
  grabbersizelimit, placeholder_fields` — plus the `---` placeholders
  (unbuilt template).
* **IOC gates:** `http://t.me/officialpryntsoftware`,
  `https://api.telegram.org/bot<token>` (exfil API); other:
  `?token=0429cbf2316b8e33`.
* **Crypto verification:** on `StringsCrypt.cs` the cryptKey/saltBytes
  arrays parsed from the sample derive key `e91c4117…ba27f1ad` / IV
  `ab2413f4…36d56d0`, matching the analysis-verified constants.
* **End-to-end test:** the PE `#US`/`ENCRYPTED:` path was validated on a
  synthetic .NET fixture — a built `ENCRYPTED:` token decrypted back to the
  `telegramapi` value, marker set matched, IOC captured.
* **Negative control:** unrelated file → exit 0, `identified: false`.

## 8. Limitations & known gaps

1. **`exefile/1.exe` never opened:** the likely real shipped stub sits in
   `exefile.zip` (AES, `compress_type 99`) whose password is nowhere in the
   corpus. Binary-level verification of the `#US` extraction was not
   possible; the extraction vector is derived from the decompiled source
   (which is itself dnSpy output of a compiled stub, so the literal set is
   faithful).
2. **No builder in corpus:** the builder side exists only by implication
   (the `ENCRYPTED:` convention); builder-UI anchors, per-build mutex
   randomization and per-build field selection are unverified.
3. **Mutex may vary per build:** the template shows the fixed
   `YIVWWG5VTRE6P5VEJHLF`; whether the Prynt builder randomizes it is
   unknown, hence mutex is corroborating (weight 2/support), never sole ID.
4. **`AnonApiToken` unreferenced:** `?token=0429cbf2316b8e33` appears only
   in StringsCrypt.cs:160 — dead upstream code or reflection use; treated as
   a soft IOC, not proof of an anonfiles channel.
5. **Shared-lineage ceiling:** a hypothetical Prynt build stripped of all
   Prynt branding (only StormKitty constants left) is scored
   StormKitty-lineage, not PryntStealer — by design (§4).
6. **Source-only corpus:** all anchors were verified in decompiled source;
   wide-string (`#US`) forms were validated only via the synthetic fixture,
   not against a real shipped binary (§7).
