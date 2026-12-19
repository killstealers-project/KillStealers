# CyberStealer (SentinelLinks-sold .NET stealer) — family reference

CyberStealer is a commercial .NET stealer sold via Telegram
**t.me/SentinelLinks** — every ~26 lines of the source carry a
`// https://t.me/SentinelLinks` watermark (101 occurrences in Program.cs
alone), plus a "SELLING SOFTWARE" ASCII-art banner. The stub is built on
the public **chrome_v20_decryption_CSharp** project (Chrome v10/v20/v20_2
app-bound decryption) with an embedded SQLite reader and Firefox module;
it is C# 12 / .NET Framework 4.8, masquerades as **`ChromeSetup`**, and
embeds BouncyCastle.Cryptography 2.0.0.0 via Fody/Costura. The kit is
**licensed**: a license-expiry date is compiled into the stub, and
builder-patched config values (panel URL, Telegram token/ids, webhook,
build/user ids) are written as **fixed-width 64-char null-padded `#US`
literals, patched in place** so offsets never shift. There is no config
crypto. The corpus ships the decompiled stub source of one built dev
sample (license `2099-12-31T23:59:59`, panel `http://127.0.0.1:5555/upload`,
empty TG/webhook); the extractor recovers the patched config from a
compiled stub's `#US` heap or from source text.

## 1. Family overview

* **Lineage**: commercial kit sold via t.me/SentinelLinks; stub code derived
  from the public chrome_v20_decryption_CSharp research project (lineage
  note, not actor attribution). License system with expiry; build IDs/user
  IDs for panel tracking of buyers.
* **Versions covered**: one decompiled built stub (dev/test configuration);
  toolchain markers: C# 12, VS 2022 (17.14), Costura 6.0.0 / Fody 6.9.3.
* **Language/runtime**: C# 12 / .NET Framework 4.8 (net48), WinExe,
  Prefer32Bit. Assembly masquerades as `ChromeSetup`.
* **Packer**: Costura (Fody) resource embedding of
  BouncyCastle.Cryptography 2.0.0.0 (SHA1 `753612F4CCCBA05994E5C3EEE576179B2CC68E81`,
  4.69 MB compressed blob); no executable packer.
* **Components inventory** (source tree + costura blobs only; under
  `work/x/source-codes/cyberstealer-stub-zip/CyberStealer_stub/`):

| component | path | size | sha256 |
|---|---|---|---|
| stub main (config + exfil) | `chrome_v20_decryption_CSharp/Program.cs` | 73 479 | `cdb5fad5c5fa960734c128ffb203a1b545fcf158c6b6c7de66cefd717de9804e` |
| Chromium decryption | `chrome_v20_decryption_CSharp/Chromium.cs` | 50 927 | `46441587b30a106afeb9d3456af65b4e93b30a75779fffca60418f68c050aa7b` |
| wallets module | `chrome_v20_decryption_CSharp/CryptoWallets.cs` | 39 634 | `584cc94a982eaf65…` |
| Firefox module | `chrome_v20_decryption_CSharp/Firefox.cs` | 20 090 | `8634899927bf65b2…` |
| SQLite reader | `SQLiteReader/SQLiteReader.cs` | 13 507 | `1a5a59445c28ae95…` |
| costura loader | `Costura/AssemblyLoader.cs` | 5 433 | `c62785295da834c2b13f8f52d9247229de8e5cf78ff83e3a4f630d9c41632adc` |
| fody marker | `ChromeSetup_ProcessedByFody.cs` | 413 | `f6829d737d2d59f5466d01a2cc676b5f15d707aed7b23f350e08d24667fd71ed` |
| embedded bouncycastle | `costura.bouncycastle.cryptography.dll.compressed` | 2 477 889 | `ddd182ee0d79bf75…` |
| project | `stub.csproj` (AssemblyName ChromeSetup, net48) | 1 836 | `faccb3784001f2b89bfea1dca19accf68119c025a3de4583ead82d79b31aa24e` |

No compiled stub binary and no builder in corpus (decompiled source of a
built sample + costura blobs).

## 2. Kit provenance

Ultimate-Stealer-Collection source-codes entry: the decompiled stub source
of a **built** sample (that is why the declaration/usage literal duality
below is observable at all). Provenance evidence: the
`t.me/SentinelLinks` watermark saturation (101×), the "SELLING SOFTWARE"
ASCII banner, the license-expiry field, and the build/user IDs. The
Fody/Costura manifest (ChromeSetup_ProcessedByFody.cs:4-6) pins the
third-party versions. No authored YARA/writeup/extractor shipped —
anchors, the fixed-width patch mechanism and both extractor paths were
re-derived by fresh static analysis of the source tree, FP-checked
against the sentinel-stealer / sentinelstealer-release / luna-grabber /
hazard-v2 corpora (0 hits).

## 3. Technical analysis

### Config storage — proven from decompiled-source duality

Constants in `Program.cs:173-193`:

```csharp
TELEGRAM_BOT_TOKEN = ""            // patched by builder
TELEGRAM_CHAT_IDS = ""             // comma-separated
LICENSE_EXPIRES_DATE = "AAALICENSE_DATE_PLACEHOLDER_64_CHARS_AAAA…"
WEBHOOK_URL = ""                   // patched by builder
BUILD_ID = "0"; USER_ID = "0"
BUILD_TAG_RAW = "AAABUILD_TAG_PLACEHOLDER_64_CHARS_AAAA…"
PANEL_SERVER_URL_RAW = "AAAPANEL_URL_PLACEHOLDER_64_CHARS_AAAA…"
PANEL_SERVER_URL = "http://127.0.0.1:5555/upload\0…\0"   (64B null-padded, .TrimEnd('\0',' '))
USE_PANEL_SERVER = true
```

In a built .NET binary these are `#US` heap string literals,
**fixed-width 64-char null-padded, patched in place by the builder**
(padding exists so offsets don't shift). Proof of mechanism: the decompiled
source shows the const *declarations* still carrying the raw
`AAA…PLACEHOLDER_64_CHARS…` templates (const default values live in
`#Blob`, which is not patched), while *method bodies* show the
builder-patched values — `IsLicenseValid()` (Program.cs:364) inlines
`"2099-12-31T23:59:59\0\0…"` (64B) and `SendData` inlines `""` for the TG
token/chat id. This corpus build's patched panel URL is the test value
`http://127.0.0.1:5555/upload`.

### Exfil priority and protocol (Program.cs:2403-2419)

If `PANEL_SERVER_URL` is non-empty and not PLACEHOLDER → panel upload;
else if TG token + ids set → Telegram. Panel upload: **POST
`<PANEL_SERVER_URL>` multipart file `<machine>_<user>_<ts>.zip`** with
the header tuple (Program.cs:2456-2471):

```
X-Computer-Name, X-Username, X-Country, X-Country-Code, X-OS, X-HWID,
X-Seen-Before, X-Password-Count, X-Cookie-Count, X-CC-Count,
X-History-Count, X-Has-Discord, X-Has-Telegram, X-Has-Steam,
X-Has-Wallets, X-Build-Tag
```

TG fallback posts to `https://<149.154.167.220|198|199>/bot/sendDocument`
(**direct Telegram DC IPs**, Program.cs:224,2579). Re-infection marker:
`%TEMP%\.~msvc_cache.dat` (hidden+system counter, Program.cs:195,
250-252).

### Crypto

* **Config crypto: NONE** — panel URL / TG token / license date are
  plaintext (null-padded) strings in `#US`; `USE_PANEL_SERVER` is a const
  bool.
* **Victim credential crypto** (standard, from the public
  chrome_v20_decryption project): Chrome v10 = AES-256-GCM via
  BouncyCastle `GcmBlockCipher(new AesEngine())`, 128-bit tag
  (Chromium.cs:1561-1563, 1623-1625, 1747-1749); v20 = DPAPI app-bound
  key path with
  `NCryptOpenStorageProvider("Microsoft Software Key Storage Provider")` +
  `NCryptDecrypt` (Chromium.cs:186-238) and `os_crypt.app_bound_encrypted_key`
  parsing; Firefox = `Rfc2898DeriveBytes` PBKDF2 (SHA256 & SHA1 variants,
  Firefox.cs:226,254).
* Verified: the config plaintext claim (placeholder + patched literals
  both found in the real Program.cs bytes); the BouncyCastle blob hash
  matches the costura.metadata manifest.

## 4. YARA suite — `rules/cyberstealer_suite.yar`

Two rules, PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `Cyberstealer_Suite` | 3 | high | `https://t.me/SentinelLinks` ∨ `AAAPANEL_URL_PLACEHOLDER_64_CHARS…` ∨ `AAABUILD_TAG_PLACEHOLDER_64_CHARS…` ∨ `AAALICENSE_DATE_PLACEHOLDER_64_CHARS…` |
| `Cyberstealer_Suite_Support` | 1 | low | 2-of-4: `X-Build-Tag`, `.~msvc_cache.dat`, `chrome_v20_decryption_CSharp`, `149.154.167.220` |

Anchor table (analysis anchors.json):

| anchor | kind | context | weight |
|---|---|---|---|
| `https://t.me/SentinelLinks` | string | sale-channel watermark (101× in Program.cs) | 3 — caveat: comment-only in source; survives in a compiled build only if embedded as a string, so the placeholder tokens are the strongest *binary* anchors |
| `AAAPANEL_URL_PLACEHOLDER_64_CHARS_AAAA…` | string | Program.cs:189 const declaration; replaced in #US by the null-patched real URL | 3 — template marker |
| `AAABUILD_TAG_PLACEHOLDER_64_CHARS_AAAA…` | string | Program.cs:185 | 3 — template marker |
| `AAALICENSE_DATE_PLACEHOLDER_64_CHARS_AAAA…` | string | Program.cs:177 — licensed kit | 3 — template marker |
| `X-Build-Tag` (+15 sibling X- headers) | string | panel upload header tuple, Program.cs:2471 | 2 |
| `.~msvc_cache.dat` | string | seen-before marker file, Program.cs:195 | 2 |
| `chrome_v20_decryption_CSharp` | string | namespace of all modules (public project lineage) | 2 — **supporting only** |
| `149.154.167.220` | string | TELEGRAM_API_IPS, Program.cs:224 | 1 — public Telegram DC IPs, **supporting only** |

**Lineage notes.** `work/demotion_log.json` has **no cyberstealer entry**
— no anchors were demoted — but the shipped suite header quarantines two
anchors as NOT family-exclusive (supporting-only):
`chrome_v20_decryption_CSharp` (the stub is derived from a **public**
decryption-research project — any other kit built on that project carries
the same namespace) and `149.154.167.220` (public Telegram DC IPs). FP
matrix: the family corpus is source-only, and the only recorded fire on it
is the generic `REDLINE_WALLET_PARSER_CONFIG` meta rule hitting
`CryptoWallets.cs` (wallet-extension list — expected for any Chromium
wallet stealer); the Cyberstealer rules themselves record **zero
cross-family fires** in either direction.

## 5. Extractor — `toolsrc/cyberstealerextractor` (binary: `extractors/Cyberstealer`)

```
Usage:   extractors/Cyberstealer <sample-path>
Output:  [CyberStealer] progress lines on stdout
         CyberStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static parse only, never executed, no
network, no writes outside the CWD JSON artifact. Dispatch: PE (`MZ`) →
`runPE` (compiled stub); otherwise source text → `runSource` (decompiled
source form, C# escapes tolerated).

* **Identification gate (PE)**: placeholder tokens (ascii) — const
  defaults survive in `#Blob` — OR the X-header tuple (`X-Build-Tag` +
  one of `X-Has-Wallets`/`X-Seen-Before`) OR the SentinelLinks watermark
  (ascii/wide). Miss → `identified:false`, exit 0.
* **PE config extraction**: dumps `#US`; any `AAA*PLACEHOLDER…` prefix →
  placeholder (→ variant `unbuilt_stub_template`); every other literal is
  classified per the analysis pseudocode (`classifyPEValue`):
  `http(s)://` URL → `panelserverurl` + IOC; ISO-8601 date
  (`\d{4}-\d{2}-\d{2}T…`) → `licenseexpiresdate`; bot-token shape →
  `telegrambottoken`; chat-id list → `telegramchatids`; Discord webhook →
  `webhookurl`; digits → `buildid`/`userid`; leftover → `buildtag`.
  Variant `built_sample`. Watermark and the
  `%TEMP%\.~msvc_cache.dat` marker are emitted as IOCs.
* **Source config extraction** (`runSource`): regexes for the const
  declarations (`TELEGRAM_BOT_TOKEN|TELEGRAM_CHAT_IDS|
  LICENSE_EXPIRES_DATE|WEBHOOK_URL|BUILD_ID|USER_ID|BUILD_TAG_RAW|
  PANEL_SERVER_URL_RAW|USE_PANEL_SERVER`) and the `.TrimEnd`-patched
  usages; placeholders intact → `unbuilt_stub_template_source`, otherwise
  `built_sample_source`.
* Crypto block: `none for config (plaintext null-padded literals)`;
  notes list the victim-side crypto (Chrome v10 AES-GCM / v20 DPAPI
  app-bound NCrypt / Firefox PBKDF2 — public project code).

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}],
config{fields{…9 documented fields},placeholder_fields[]}, config_notes,
crypto[], iocs{gates[],other[]}`.

Worked example (validation target, `Program.cs`): `licenseexpiresdate =
2099-12-31T23:59:59`, `panelserverurl = http://127.0.0.1:5555/upload`,
empty TG token/chat ids and webhook (dev build), `usepanelserver = true`,
`buildid`/`userid` digits; gates incl. t.me/SentinelLinks, ipify,
ip-api.com.

## 6. IOCs

Recovered from the decompiled built stub in the corpus (dev/test
configuration — no live operator endpoints):

| value | kind | source |
|---|---|---|
| `https://t.me/SentinelLinks` | sale channel (101 watermarks) | Program.cs |
| `http://127.0.0.1:5555/upload` | panel URL — **test/dev value, not live** | Program.cs:191 |
| `2099-12-31T23:59:59` | license expiry (perpetual, this build) | Program.cs:364-376 |
| `https://api.ipify.org`, `http://ip-api.com/json/` | IP/geo lookups | Program.cs:746-747 |
| `149.154.167.220/198/199` | Telegram DC IPs (direct fallback) | Program.cs:224 |
| `%TEMP%\.~msvc_cache.dat` | re-infection marker file (hidden+system) | Program.cs:195 |
| `ChromeSetup` | assembly masquerade name | stub.csproj, Fody marker |

No live operator TG token/webhook in the corpus build (empty strings).

## 7. Validation record

`work/validations/cyberstealer.json`:

* **Target**:
  `work/x/source-codes/cyberstealer-stub-zip/CyberStealer_stub/chrome_v20_decryption_CSharp/Program.cs`
* **Exit 0, identified: true**; config keys recovered: `buildid`,
  `licenseexpiresdate`, `panelserverurl`, `telegrambottoken`,
  `telegramchatids`, `usepanelserver`, `userid`, `webhookurl`; IOCs:
  gates `http://127.0.0.1:5555/upload`, `https://t.me/SentinelLinks`,
  `https://api.ipify.org`, `http://ip-api.com/json/`; other
  `license:2099-12-31T23:59:59`.
* Notes from the record: source-only corpus (decompiled built stub);
  identified via the `AAA*PLACEHOLDER_64_CHARS` anchors + SentinelLinks
  watermarks; the builder-patched values were recovered per the
  declaration/usage duality; the **PE `#US` 64-char null-padded path is
  implemented but no compiled stub exists in corpus** to exercise it.
* Negative controls from the analysis: anchors FP-checked with 0 hits
  against the sentinel-stealer, sentinelstealer-release, luna-grabber and
  hazard-v2 corpora; the FP matrix records no Cyberstealer-rule fires on
  any non-family file.

## 8. Limitations & known gaps

1. **No compiled stub and no builder in corpus** — the patch order and
   the exact builder tool are unknown; the fixed-width mechanism is
   proven only from the decompiled-source duality, and the PE `#US`
   extraction path is unexercised.
2. **Watermark persistence unknown** — the `t.me/SentinelLinks` strings
   are comments in source and do not survive compilation; shipped builds
   retain them only if the builder keeps file credits as strings. A
   compiled build with no string-embedded watermark is identified by the
   placeholder tokens (present while unpatched — but a *fully patched*
   build has none of the three `AAA…` markers left in `#Blob` if the
   builder also rewrites const defaults) or the X-header tuple
   (support-level). The analysis recommends accepting `AAA…PLACEHOLDER`
   OR the X-header set for patched builds — reflected in the extractor
   gate.
3. **v20_2 app-bound path is public code** — attribution to the public
   chrome_v20_decryption project is a lineage note, not actor
   attribution; other kits built on the same project share the namespace
   (hence supporting-only).
4. BouncyCastle usage appears limited to AES-GCM blob decryption; no
   kit-specific crypto exists to break.
5. The corpus build is a dev/test configuration (localhost panel,
   perpetual license, empty TG/webhook) — its values must not be treated
   as live operator infrastructure.
