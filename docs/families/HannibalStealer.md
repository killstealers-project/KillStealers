# Hannibal Stealer — family reference

Hannibal Stealer is a **paid .NET credential stealer whose full stub
source leaked** into the corpus: the folder is a
decompilation-to-project export of the shipped `hannibal1.exe`
(namespace `SHARP`, .NET Framework 4.8 WinExe) masquerading as
`CefSharp.BrowsersSubprocess`. The stub grabs browsers (Chromium
AES-GCM + Gecko NSS), ~20 wallets, Discord tokens, Telegram tdata,
FileZilla/TotalCommander/Steam/VPN credentials — including a
**Chromium v20+ DevTools/CDP cookie bypass** (remote debugging port 9222)
— and runs a **crypto clipper** (10–11 address-regex patterns) that stays
resident after exfiltration. Exfil is a `<IP>.zip` to Telegram
`sendDocument` or a private HTTP server. The extractor recovers the
buyer's Telegram token, chat id, clipper wallets and private server from
the `#US` heap of a compiled build, keyed by the kit's 106-character
license constant.

## 1. Family overview

* **Identity:** "hannibal-Stealer" paid source (desktop.ini
  `LocalizedResourceName=hannibal-Stealer-Paid-Source`), namespace
  `SHARP`, seller/support contact **t.me/CoderSharp** (subscription
  strings in `SenderAPI.cs:59`, RU/EN bilingual).
* **Provenance:** `hannibal1.csproj` line 1: `<!--Project was exported
  from assembly: C:\Users\pitsc\hannibal1.exe-->` — the corpus is the
  decompiled project export of the shipped stub, i.e. **the full paid
  stub source**.
* **Masquerade:** AssemblyName/Title/Description =
  **CefSharp.BrowsersSubprocess** (v1.0.1.1, `AssemblyInfo.cs:4-5`,
  `csproj:9`) — same masquerade trick as the Mars/Gremlin lineage.
* **Language/runtime:** C# .NET Framework 4.8 AnyCPU WinExe; no packer
  in source (buyer builds may pass through obfuscators — see §8).
* **Capability set** (`Program.cs` orchestration): system info, file
  grabber (9 extensions, Desktop/Downloads/TG downloads, 11.5 MB cap),
  process list, Telegram tdata, FileZilla, TotalCommander, Steam, VPN
  creds (Nord/CyberGhost/Express/PIA/OpenVPN/Proton — NordVPN via DPAPI
  `ProtectedData.Unprotect(LocalMachine)`), Discord tokens (`dst.cs`),
  ~20 wallet targets (BitcoinCore, Electrum, Exodus, Atomic, Jaxx,
  Monero, Zcash, Dash, LTC, …), Chromium (v80+ AES-GCM
  passwords/cookies/autofill/credit cards) + Gecko (NSS) browsers,
  **Chromium v20+ cookies via DevTools**: relaunches the browser with
  remote debugging port 9222 and harvests cookies over the CDP WebSocket
  (`V20Collect.cs: DEBUG_PORT=9222`, `http://localhost:9222/json`) —
  the "v20 bypass". Screenshot. **Crypto clipper** (`Monitor.cs`):
  10–11 address regexes (`Patterns.cs`) replace clipboard contents with
  attacker wallets from `Config.addresses`; stays resident after exfil.
* **Staging dirs:** `%LOCALAPPDATA%\SCef.WindowsAdapter` (collected
  data) and `%LOCALAPPDATA%\CefSharp.BrowsersSubprocess` (zip)
  (`Help.cs:25-26`).
* **Components inventory** — 67 `.cs` files total (key files below;
  under `work/x/source-codes/hannibal-stealer-paid-source-zip/
  hannibal-Stealer-Paid-Source/`), plus System.IO.Compression NuGet
  packages. No builder (buyers compile themselves), no panel (the
  Telegram/server channel is the panel):

| role | file | size | sha256 |
|---|---|---|---|
| config | `Config.cs` | 2.0 KB | `3b456507587a145bab3d90934ed8017ffd6a4a8d193970e9ce4af9e73c7181b8` |
| exfil (TG/HTTP) | `SenderAPI.cs` | 6.0 KB | `ef9101e350a1002bcd4042f8d02a0ea706ed19c8713339e586f060bc1cba0d67` |
| zip+send | `Otstuk.cs` | 4.5 KB | `5d97a0e21ae5d4c82e62f2217ddfbb5f08ac1c298cd879d86be6ef8801d8d371` |
| main | `Program.cs` | 2.2 KB | `1587d60a99a64b89a04f59431bee1e726b31309f33849a5e11de775d63a7b94a` |
| chromium decrypt | `BRWSR.cs` | 11 KB | `27577bbf2abdf14e0272519177c4a6ec70ef42b8f6b7cb6833fe5b25d6d51f58` |
| clipper loop | `Monitor.cs` | 2.2 KB | `4cd01a3a83d4adab584f042dc56f980adbc74c1451842f3b3f685938e359f38b` |
| clipper regexes | `Patterns.cs` | 2.2 KB | `a9190642ecf1efe9448412dc5a557e7d2efac42f2ada227ac8a784eb5f7d1cba` |
| helpers/staging | `Help.cs` | ~8 KB | `731c639980b7cb46b8e41ab1eab02c5069e5a259ddaccdbf58aba68437c8aaf4` |
| project (masquerade) | `hannibal1.csproj` | 8 KB | `b6a9bfb25d815b4d8e5cd565ca00da46de37ba3222204841f7df271a4a2c041d` |

## 2. Kit provenance

The kit arrived under
`work/x/source-codes/hannibal-stealer-paid-source-zip/hannibal-Stealer-Paid-Source/`
(Ultimate-Stealer-Collection provenance per the YARA suite header). The
desktop.ini marks it as the paid source leak, and the csproj export
comment (`C:\Users\pitsc\hannibal1.exe`) ties the leak to a specific
seller machine ("pitsc"). The seller contact `t.me/CoderSharp` appears
in `SenderAPI.cs` subscription strings. This is a paid-source kit: no
sale thread text is in the corpus, but the subscription/support strings
plus "Paid-Source" naming make the commercial intent explicit; the
shipped config fields are empty (clean source for buyers) — no live
token, no live wallets.

## 3. Technical analysis

### Config storage + format (exact)

`Config.cs` static string fields — in a compiled shipped `hannibal1.exe`
they are **.NET string literals in the `#US` heap** (`ldstr`):

```
language   = "en"                  // "ru" switches SubError message
token      = ""                    // Telegram bot token
id         = ""                    // Telegram chat id
antiSNG    = false                 // anti-sandbox check switch (Help.checkSNG)
cclipper   = false                 // enable clipper residency
clipboard_check_delay = 1
addresses  = {btc1,btc2,usdtTRC20,eth,xmr,xlm,xrp,ltc,nec,bch: ""}  // clipper wallets
extensions = .txt .png .jpg .svc .rar .zip .pdf .doc xlsx
dirsToCollect = Desktop, Downloads, TGdownload
sizefile   = 11500000              // 11.5 MB grab cap
ApiUrl     = "https://api.telegram.org/bot"
myPrivateServer = "http://127.0.0.1/uploads"
method     = TelegramBot | MyPrivateServer
```

No serialization — plain static fields. In the leaked source the
operator fields are empty; a shipped buyer build carries the TG token
in `#US`.

### Crypto

* **No family crypto of its own** — standard victim-data decryption
  only:
  * Chromium v10/v11 blobs (`BRWSR.DecryptData`, `BRWSR.cs:60-79`):
    `iv=b[3:15]`, `payload=b[15:]`, `tag=payload[-16:]`,
    `ct=payload[:-16]`, AES-256-GCM via **BCrypt P/Invoke**
    (`AesGcm.cs`/`BCrypt.cs`), aad=null; pre-v10 → DPAPI CurrentUser.
  * Gecko: NSS `PK11SDR_Decrypt` (`GDecryptor.cs`).
  * NordVPN: DPAPI **LocalMachine** scope (`NordVPN.cs:15`).
* **License/anti-tamper constant:** `SenderAPI.TGotstuk` checks
  `apiKey ==
  "gggf980fd98f98fd980fd890f98f09f08fd980fd909uitu94U098089U4TJ908ERGJ098R089GAR09G90ADRG098AR089GR908GAD90RG"`
  (106 chars; `SenderAPI.cs:17-18`, duplicated in `Otstuk.cs:46`) else
  `Environment.Exit(0)`.
* **Verified** (`work/analysis/_w2c/hannibal_check.py`): (a) the v10
  blob slicing + AES-GCM round-trip reproduces the kit's field
  extraction incl. password recovery (test blob decrypts to
  `https://accounts.google.com|victim@gmail.com|Sup3rSecret!`); (b)
  all 5 spot-checked `Patterns.cs` clipper regexes behave exactly as
  written on real-format addresses; (c) the apiKey constant and Config
  URL constants are byte-verified in the real sources.

### Builder ↔ stub coupling

There is no builder: buyers edit `Config.cs` and compile the exported
project themselves. The exfil chain is
`Program.cs → Help.cs staging (SCef.WindowsAdapter) → zip (<IP>.zip) →
Otstuk/SenderAPI → Telegram sendDocument (HTML caption) or private
server POST {file} multipart`.

### Notable behaviors

* The **v20 CDP cookie bypass** (`V20Collect.cs` /
  `PathsCV20.cs: PathsCV20/commandT` launcher names): relaunches
  Chromium with `--remote-debugging-port=9222`, harvests cookies from
  `http://localhost:9222/json` over the CDP WebSocket.
* Clipper stays resident after exfil (`Program.Finish` leaves the
  `Monitor.cs` loop alive).
* RU-market victim profiling: `Help.cs GetDomainDetect` keyword list
  (lolz.guru, xss.is, zelenka.guru, sberbank.com/sber.ru, …).

## 4. YARA suite — `rules/hannibalstealer_suite.yar`

Two rules, both `meta.family = "Hannibal Stealer (paid source)"`, dated
2026-12-15, TLP AMBER, both PE-guarded (`uint16(0) == 0x5A4D`).

| Rule | Weight | Detects what |
|---|---|---|
| `HannibalStealer_Suite` | 3 | MZ + any family-unique anchor |
| `HannibalStealer_Suite_Support` | 1 | MZ + 2 of 5 supporting markers |

Anchor table (anchor → context → weight):

| anchor | context | weight |
|---|---|---|
| `gggf980fd98f98fd980fd890f98f09f08fd980fd909uitu94U098089U4TJ908ERGJ098R089GAR09G90ADRG098AR089GR908GAD90RG` (106-char apiKey) | `SenderAPI.cs:17` + `Otstuk.cs:46` license check | 3 |
| `SCef.WindowsAdapter` | `Help.cs:25` staging dir under `%LOCALAPPDATA%` | 3 |
| `t.me/CoderSharp` | `SenderAPI.cs:59` subscription contact | 3 |
| `hannibal-Stealer-Paid-Source` | desktop.ini LocalizedResourceName (source leaks only) | 2 |
| `http://127.0.0.1/uploads` | `Config.cs` myPrivateServer default | 2 |
| `PathsCV20` (v20 launcher class) | `V20Collect.cs` / `PathsCV20.cs` CDP technique | 2 |
| `hannibal1.exe` | `hannibal1.csproj:1` export provenance comment | 2 |
| `CefSharp.BrowsersSubprocess` | AssemblyInfo/csproj masquerade + `Help.cs:26` staging dir | 1 |

**Lineage notes:** the `CefSharp.BrowsersSubprocess` masquerade is
**shared with the Mars/Gremlin lineage** and is the only non-exclusive
anchor — confined to the weight-1 support rule, to be combined with the
apiKey or an `LLC 'Windows'`-style company string for disambiguation
(the suite header states it "never identifies alone"). All other anchors
scored zero external hits across the whole corpus (spot-checks against
dedsec, dracula, fleshstealer: zero hits; whole-corpus `rg -F`
confirmed). No Hannibal anchors were demoted in
`work/demotion_log.json`, and the FP matrix records **no cross-family
fires in either direction** — the PE guard keeps the kit's `.cs` source
files out of YARA scope, and no foreign binary in the matrix carries
Hannibal's unique constants.

## 5. Extractor — `toolsrc/hannibalstealerextractor/`

Go, stdlib + the shared `grabberkit` envelope. Contract: `argv[1]` =
sample path; `[HannibalStealer]` progress lines;
`HannibalStealer_extractor_output.json` in the CWD announced with
`KSEXTRACT:JSONFILE:<path>`; exit 0 unless operationally broken; static
byte-level parsing only, never executed.

* **Identification gates:** family-specific markers only — the 106-char
  apiKey license constant, `SCef.WindowsAdapter` staging dir,
  `t.me/CoderSharp`, `PathsCV20`/`commandT` v20-launcher names,
  `http://127.0.0.1/uploads` default server, plus the Telegram Bot API
  constant. The `CefSharp.BrowsersSubprocess` masquerade is weight-1 and
  never identifies alone.
* **What it extracts** (from the `#US` heap of a compiled build, using
  the documented shapes):
  * TG token — `\d{8,10}:[A-Za-z0-9_-]{35}`
  * chat id — all-digit string within ±0x100 heap bytes of the token
  * clipper wallets — the `Patterns.cs` regex set (btc/btc-bech32/
    usdtTRC20/eth/xmr/xlm/xrp/ltc/nec/bch/dash)
  * private server — `https?://.*/uploads`
  * constants — `https://api.telegram.org/bot`, `language` en/ru
* **Variant branches:** compiled-stub leg (identified + config); source
  `.cs` files are handled as text with the same constant set.
* **JSON output shape:** shared `grabberkit.Report` envelope — `tool,
  version, input{path,size,sha256}, family, identified, variant,
  components[], config{}, config_notes, crypto[], iocs{
  telegram_tokens[], telegram_chats[], btc_wallets[], eth_wallets[],
  gates[], other[]…}, artifacts[], notes`.

## 6. IOCs

Hard-coded kit indicators (present in every faithful buyer build):

| value | kind | source |
|---|---|---|
| `https://api.ipify.org/` | IP lookup | `Help.cs:27` |
| `http://127.0.0.1/uploads` | default private exfil server | `Config.cs` |
| `t.me/CoderSharp` | seller/support contact | `SenderAPI.cs:59` |
| 106-char apiKey constant (§3) | license/anti-tamper constant | `SenderAPI.cs:17`, `Otstuk.cs:46` |
| `%LOCALAPPDATA%\SCef.WindowsAdapter`, `%LOCALAPPDATA%\CefSharp.BrowsersSubprocess` | staging dirs | `Help.cs:25-26` |
| RU-market domain-detect list (lolz.guru, xss.is, zelenka.guru, sberbank.com/sber.ru, …) | victim-profiling keyword list | `Help.cs GetDomainDetect` |
| CDP port 9222, `http://localhost:9222/json` | v20 DevTools cookie-theft channel | `V20Collect.cs` |

**No live TG token ships with the paid source** (config fields empty);
token/chat/wallets recovered from a wild build are the buyer's campaign
infrastructure.

## 7. Validation record

From `work/validations/hannibal-stealer.json` (the corpus is
source-only — only NuGet support DLLs ship — so the vector was validated
per analysis on a synthetic fixture):

* **Target:** a synthetic `.NET` stub fixture
  (`/tmp/ksval/hannibal_stub_sim.exe`) — an inert PE32+ with
  `#Strings`/`#US` heaps built from the exact analysis constants
  (apiKey, `SCef.WindowsAdapter`, `t.me/CoderSharp`,
  `127.0.0.1/uploads`, `PathsCV20`/`commandT`), populated with a
  built token/chat-id/3 wallets: exit 0, `identified: true` (score 16),
  fully extracted — token, chat id near token, private server, clipper
  wallets (btc/eth/…), language, ApiUrl.
* **Negative controls:** `DestinyClientWebHook.exe`, grabberbuilder
  `BinTrue.bin`, intelix `stub.exe`, intersel `Intersel Client.exe`,
  `System.IO.dll` — all score 0, `identified:false`, exit 0.
* **Build checks:** `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No compiled shipped binary in the corpus:** the `#US`-heap
   extraction is metadata-format-based, not byte-verified against a
   real hannibal binary (flagged assumption in the analysis; validated
   via the synthetic fixture).
2. **Obfuscated buyer builds:** real deployments likely pass through
   ConfuserEx-style obfuscators — string constants would then live in
   encrypted resources and both the YARA suite and the `#US` walk would
   miss them. Anchors were not checked against obfuscated variants.
3. **Unturned stones in the source:** `Help.checkSNG()` (antiSNG) was
   not inspected in detail; `BSSID.cs`/`LocationInfo` (geo by BSSID)
   files exist but were not deeply reviewed.
4. **Clipper wallet coverage:** the extractor implements the full
   documented `Patterns.cs` regex set (11 shapes incl. dash), but a
   buyer build that trims or extends the pattern list changes what the
   `#US` walk can recover.
5. **Masquerade-only hits are by design non-identifying:** a sample
   carrying only `CefSharp.BrowsersSubprocess` (any legit CefSharp
   helper, or a Mars/Gremlin stub) is correctly *not* Hannibal —
   identification requires the apiKey/staging/seller constants.
