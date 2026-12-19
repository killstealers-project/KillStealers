# ToxSteal (Standalone) — family reference

ToxSteal is a **batch-file builder kit** — "Toxi stealer Payload Builder",
developer **@tcixt** (banner in the 723-line `build_payload.bat` menu) —
wrapping the `CvMega`/`Intelix` C# payload source. The payload is an
**Intelix-stealer-lineage / "Stealerv37" kit**: the `Intelix.*` namespace
set, `CvMega` program, `Stealerv37` markers and the `crashreport.txt`
run-once guard all also appear in the corpus's `x/intelix-stealer` stub —
shared lineage, weights lowered accordingly. The builder reads a
placeholder-driven `builder_config.json`, patches `CvMega/Plugin.cs` with
the operator's Telegram token/chat (or a Discord webhook), compiles via
dotnet/msbuild and applies "FUD" tweaks. A **shipped built payload**
(`Builds/Stealerv37.exe`, .NET 4.6.2 x64, Costura-compressed deps) carries
the live operator Telegram token + chat id as plaintext `#US` literals —
byte-located and recovered by the extractor. Config has **no crypto**.

## 1. Family overview

* **Lineage**: Intelix/Stealerv37 fork (parent kit in corpus:
  `work/x/intelix-stealer/Intelix Builder/stub/stub.exe`). The lineage
  markers `CvMega`, `Stealerv37`, `crashreport.txt`+`--run-once` are shared
  with the parent — weight 1, never identifying alone. Cross-family tagging
  with the intelix family is recommended (analysis §9).
* **Versions covered**: the single ToxSteal-Standalone snapshot.
* **Language/runtime**: .NET C# payload (CvMega/Intelix source, .NET 4.6.2
  x64, **Costura.Fody** dependency compression) + Windows batch builder;
  no packer on the builder.
* **Wide target set** (source CvMega/Plugin.cs): Chromium+Gecko browsers,
  ~15 messengers (Telegram, Discord, Element, ICQ, MicroSIP, Jabber,
  Outlook, Pidgin, Signal, Skype, Tox, Viber), games (Steam, Minecraft,
  Roblox, Riot…), VPNs, FTP/remote tools, wallets (CryptoDesktop,
  CryptoChromium, CryptoGecko, Grabber), system info, WiFi keys,
  screenshot, process dump, product key.
* **Exfil**: `https://api.telegram.org/bot{botToken}/sendDocument`
  (`{user}@{machine}.zip` in %TEMP%, caption) — or Discord webhook (the
  builder **injects a `SendToDiscordWebhook` method into Plugin.cs** at
  build time for that variant).
* **Components inventory** (corpus
  `work/x/source-codes/toxsteal-standalone-zip/ToxSteal-Standalone/`):

| file | size | sha256 |
|---|---|---|
| `build_payload.bat` (BAT builder, 723 lines, menu UI) | 31 312 | `ec4f105071459c56a02fc339be63563e77462df458e942d9760d16ff1eb1133c` |
| `builder_config.json` (placeholder state) | 455 | — (tiny) |
| `Builds/Stealerv37.exe` (**shipped built payload**, .NET 4.6.2 x64, Costura) | 1 022 976 | `c2f01ef3fb976733fbf59c96000b2d89d54cf835598fae308b78c19ee0c8b33b` |
| `New/` (C# source: CvMega + Intelix.* projects, `aoStealerv35_c6.sln`) | ~206 files | — |

## 2. Kit provenance

Ultimate-Stealer-Collection kit entry: the standalone ToxSteal tree —
BAT builder + placeholder config + full C# source + a **shipped built
binary** with real operator values (verified byte offsets). Provenance
evidence: the `build_payload.bat` banner "Toxi stealer Payload Builder —
Developer: @tcixt" and the same handle embedded wide in the payload
(@959091/959576/999254); the payload source is a fork of the Intelix /
"Stealerv37" codebase (solution name `aoStealerv35_c6.sln`). Nothing
kit-authored (YARA/writeup/extractor) shipped — all deliverables re-derived
by fresh static analysis; the shipped binary's `#US` heap was decoded at
exact offsets (§3) and re-verified by the extractor run (§7).

## 3. Technical analysis

### Config storage — exact

* **Source form**: compile-time C# string constants in
  `New/CvMega/Plugin.cs` `Main()`:
  `string botToken = "ur token"; string chatId = "1781548144";` (source
  defaults).
* **Builder flow**: `build_payload.bat` reads `builder_config.json`
  (placeholders `BOT_TOKEN_PLACEHOLDER_DO_NOT_CHANGE_THIS_STRING_12345`,
  `CHAT_ID_PLACEHOLDER_DO_NOT_CHANGE_THIS_STRING_67890`,
  `WEBHOOK_URL_PLACEHOLDER_DO_NOT_CHANGE_THIS_STRING_ABCDE`), replaces the
  placeholders in Plugin.cs with the chosen Telegram token/chat **or**
  `DISCORD_WEBHOOK`+URL, compiles via dotnet/msbuild
  (`New\aoStealerv35_c6.sln`), copies to `Builds\toxsteal_<timestamp>.exe`,
  and applies "FUD" tweaks (timestamp back-dating, metadata-strip claims).
* **In the shipped built exe** the literals sit in the **#US heap
  (UTF-16LE)**: `cSRqToYxDDt5P5KK0` @999458 (botToken tail) and
  `-5071476266` @999494 (chatId), immediately before `--run-once` @999518
  / `crashreport.txt` @999540 — verified. **No crypto on config**;
  the full token recovered by the extractor is
  `7728889707:AAHgmVbWFMu_N-8Q4acSRqToYxDDt5P5KK0` (§7).
* **Run-once guard**: presence of `crashreport.txt` next to the exe.

### Crypto

Config: **none** (plaintext literals). Module-level credential decryption
inside the payload (library-level, no embedded keys to verify):
`AesGcm256.cs`, `Blowfish.cs`, `ChaCha20Poly1305.cs`, `DpApi.cs`,
`NSSDecryptor.cs`, `RC4Crypt.cs`, `TripleDes.cs`, `Xor.cs`,
`Navicat11Cipher.cs`.

## 4. YARA suite — `rules/toxsteal_suite.yar`

Two rules, both PE-guarded:

| Rule | Weight | Confidence | Condition |
|---|---|---|---|
| `Toxsteal_Suite` | 3 | high | `tcixt` *(wide)* ∨ `BOT_TOKEN_PLACEHOLDER…12345` ∨ `cSRqToYxDDt5P5KK0` *(wide)* |
| `Toxsteal_Suite_Support` | 1 | low | 2 of 4 lineage/builder markers |

Anchor table (anchors.json):

| anchor | context | weight |
|---|---|---|
| `tcixt` *(wide)* | developer handle in Stealerv37.exe @959091/959576/999254 + bat title — author brand; 0 hits in 8 family dirs incl. intelix | 3 |
| `BOT_TOKEN_PLACEHOLDER_DO_NOT_CHANGE_THIS_STRING_12345` (+ the CHAT_ID/WEBHOOK_URL siblings) | builder_config.json + build_payload.bat placeholder set | 3 |
| `cSRqToYxDDt5P5KK0` *(wide)* | as-shipped botToken literal @999458 — IOC-grade config value | 3 |
| `aoStealerv35_c6` | solution/project name of the payload source | 2 (builder-side) |
| `CvMega` | payload program namespace | 1 — **SHARED with intelix stub.exe** (Intelix lineage marker) |
| `crashreport.txt` + `--run-once` *(wide)* | run-once marker | 1 — shared with intelix |
| `Stealerv37` | build name markers | 1 — shared with intelix |

**Lineage notes.** `work/demotion_log.json` has **no toxsteal entry** — no
anchor was demoted post hoc; instead the analysis **pre-lowered** the
Intelix-shared markers (`CvMega`, `crashreport.txt`, `Stealerv37`) to
weight 1 and quarantined them in the Support rule (2-of-4, never
identifying alone), per the anchors.json notes. FP matrix
(`work/fp_matrix.json`): `Toxsteal_Suite` fires on the 3 family builds
(`Builds/Stealerv37.exe` + `New/bin/Release/net462/Stealerv37.exe` +
`New/obj/Release/net462/Stealerv37.exe`) — zero cross-family fires of the
identify rule; `Toxsteal_Suite_Support` fires on the **Intelix parent
stub.exe** and on 6 **xorium** builds (`obj/Release/*/Stealerv37.exe`,
`stub.exe`) — expected lineage hits (all also matched by
`IntelixStealer_Suite_Support` in agreement; xorium is another
Stealerv37-derived kit). Incoming fires on our corpus:
`Aesthetic_InteliX_Collectors` + `IntelixStealer_Suite_Support` +
`META_WALLET_EXTENSION_HUNT` on the builds (shared InteliX collector
lineage, documented in `docs/families/UnixStealer.md` §4 for the same
class), and `REDLINE_WALLET_PARSER_CONFIG` on
`New/Intelix.Targets.Crypto/CryptoDesktop.cs` (generic wallet-list
heuristic).

## 5. Extractor — `toolsrc/toxstealextractor` (binary: `extractors/ToxSteal`)

```
Usage:   extractors/ToxSteal <sample-path>
Output:  [ToxSteal] progress lines on stdout
         ToxSteal_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit` (CLI metadata walker). Static parse only
— never executed, no network, no writes outside the CWD JSON artifact.

**Identification gate** (family-specific only, per anchors.json): the wide
`tcixt` developer handle **or** any of the three builder placeholder
strings. The shared lineage markers (`CvMega`/`Stealerv37`/
`crashreport.txt`/`--run-once`) are reported as *lineage components* but
never identify — documented lineage overlap with Intelix.

* **Builder leg** (variant `builder_state`): `builder_config.json` /
  `build_payload.bat` inputs with the intact 3-placeholder set; component
  description of the BAT builder flow (placeholder replace →
  dotnet/msbuild compile of `New/aoStealerv35_c6.sln` →
  `Builds/toxsteal_<timestamp>.exe`); config note: operator values not yet
  baked.
* **.NET payload leg** (variant `built_sample`): CLI metadata → `#US`
  heap → UTF-16LE dual-walk. **Token/chat recovery by adjacency**: the two
  literals immediately before the `--run-once`/`crashreport.txt` cluster
  (`[token, chat, --run-once, crashreport.txt]`), with token/chat regex
  fallbacks over all entries for shifted layouts (`\d{8,10}:[A-Za-z0-9_-]{30,}`,
  `-100\d{6,10}`, `^-?\d{8,12}$`) and `IsTelegramToken`/`IsTelegramChatID`
  validation. Discord builds: webhook URL scan of the `#US` literals.
  Wide `api.telegram.org/bot` → Telegram sendDocument exfil component;
  lineage-markers component for the shared Intelix set.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{}
(bottoken, chatid, webhook, builder placeholders)}, config_notes,
iocs{telegram_tokens, telegram_chats, discord_webhooks, other}, notes`.
Variants ∈ {`builder_state`, `built_sample`}.

## 6. IOCs

Recovered from the shipped build + kit sources:

| kind | value | source |
|---|---|---|
| **telegram-bot-token** | `7728889707:AAHgmVbWFMu_N-8Q4acSRqToYxDDt5P5KK0` (full literal recovered by the extractor's #US adjacency; the analysis's 17-char `cSRqToYxDDt5P5KK0` was a truncated raw-offset read of the same literal) | `Builds/Stealerv37.exe` #US @999458 |
| **telegram-chat-id** | `-5071476266` | `Builds/Stealerv37.exe` #US @999494 |
| actor-handle | `@tcixt` (developer) | build_payload.bat + Stealerv37.exe |
| source-default-chat-id | `1781548144` (Plugin.cs default — pre-build state) | `New/CvMega/Plugin.cs` |
| api | `https://api.telegram.org/bot{0}/sendDocument` | payload source |
| builder artifacts | `builder_config.json` 3-placeholder set; `Builds/toxsteal_<timestamp>.exe` output naming | builder |
| run-once marker | `crashreport.txt` (dropped beside the exe) | payload |

## 7. Validation record

From `work/validations/toxsteal.json`:

* **Target**: the real shipped binary
  `…/ToxSteal-Standalone/Builds/Stealerv37.exe` — **exit 0, identified:
  true** (gate = wide `tcixt` only). The **#US adjacency** (token + chat
  immediately before the `--run-once`/`crashreport.txt` cluster) recovered
  the **full bot token `7728889707:AAHgmVbWFMu_N-8Q4acSRqToYxDDt5P5KK0`**
  — resolving the analysis's 17-char truncation as a raw-offset read
  artifact of the same literal — and chat id `-5071476266`.
* **Builder artifacts validated**: `builder_config.json` and
  `build_payload.bat` identified as `builder_state` with the intact
  3-placeholder set.
* **Lineage handling per spec**: the Intelix parent
  `Intelix Builder/stub/stub.exe` (carries `CvMega`/`Stealerv37`/
  `crashreport` but no `tcixt`) → **identified:false, exit 0** — the
  extractor correctly routes it to the intelix family instead.
* `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **Discord-webhook build path unanalyzed at IL level** — the builder
   *appends* a `SendToDiscordWebhook` method to Plugin.cs at build time;
   the distinctive IL of that variant was not analyzed (the extractor
   scans for a webhook literal, which covers the practical case).
2. **The shipped token initially looked truncated** (17 chars vs normal
   35+) — resolved by the extractor run as a full well-formed token; if
   other builds genuinely carry truncated tokens, they are broken builds
   by the kit owner (treated as-shipped IOCs regardless).
3. **Lineage ceiling**: the identify rule depends on `tcixt` or the
   placeholder set — a ToxSteal build with the handle stripped and
   placeholders consumed would score only the Support tier and be scored
   as generic Intelix/Stealerv37 lineage (correct lineage behavior).
4. **Intelix cross-family tagging recommended** (analysis §9): the parent
   kit and other Stealerv37 derivatives (xorium corpus) share the w1
   marker set; distinguishing them requires family-specific anchors.
5. No panel/loader infrastructure exists in this kit — nothing else to
   recover beyond builder state and the baked config pair.
