# Octalyn — family documentation (KillStealers)

- **Family label** (pipeline): `Octalyn`
- **Suite**: `rules/octalyn_suite.yar` — 8 public rules + 2 private helpers
- **Extractor**: `toolsrc/octalynextractor/` (Go, stdlib only, package main)
- **Analysis mode**: 100% static. No sample was ever executed; kit-provided
  Windows binaries were read as data, never run.
- **Primary analyst materials**: ZAI extractor kit
  `Octalyn_ResponseKit_v1.0_r1` (authored by an **earlier GLM version**,
  2026-11-01 — see §2), re-verified byte-for-byte against the live samples
  by the KillStealers family implementation agent (2026-12-15).

## 1. Family overview

Octalyn is a small stealer/RAT **builder kit** with a two-sided architecture:

- **Native stubs** (the payload actually distributed to victims): MSVC x64
  PEs built from fixed per-channel templates. Observed capabilities:
  - Chromium-family browser cookie theft — `CryptUnprotectData` (CRYPT32)
    + statically linked SQLite amalgamation (cookie query below), export to
    `%APPDATA%\Octalyn\all_browsers_cookies.txt` in Netscape format
    (`# Netscape HTTP Cookie File`).
  - Steam session-token memory dumper ("Steam Token Dumper", wide string;
    `steam.exe`; `No tokens found in process memory.`).
  - `IsDebuggerPresent` import; heavy runtime API resolution
    (`GetProcAddress`; static import tables are minimal — 160/158 KERNEL32
    entries, 1–3 per auxiliary DLL).
- **C2-side kit** (FreePascal/Lazarus, x86): a Panel (Indy/OpenSSL listener,
  `ServerPort`, `localhost`) that also *builds* panel-channel stubs, and
  `OctalynTelegram.exe`, a Telegram bot handler that also builds
  telegram-channel stubs. Both embed the pristine stub template PE and
  patch the operator's config into it via the Win32 resource-update API
  (`BeginUpdateResource`/`UpdateResource`), staging the result as
  `\OctalynStub_temp.exe`.

Exfiltration channel is **per template, not runtime-parsed**: the panel
template statically imports `WINHTTP.dll` (a single `WinHttpCloseHandle`
entry; the rest is resolved at runtime); the Telegram template does not
(both import WS2_32/CRYPT32).

Dating: the template watermark string (present in every artifact) reads
`2025-02-18 13:38:58 873d4e274b4988d260ba8354a9718324a1c26187a4ab4c1cc0227c03d0f10e70`
(template build date + 32-byte template id). PE timestamps cluster on
2025-04-16 (single builder session) — treat as untrusted. No MaaS
branding/price pages are in evidence inside the binaries; the kit is
operated builder-style.

## 2. Kit provenance (ZAI extractor ZIP)

What arrived for this family (path
`ZAI_Extractors - Stealers_only/Octalyn_Extractor_Work/`):

| Artifact | Size | What it contains | What we did with it |
|---|---|---|---|
| `Octalyn_ResponseKit_v1.0_r1.zip` → `Octalyn_ResponseKit_v1.0/` | — | the response kit below | read; never executed any shipped exe |
| `source/extractor/{main.go,octype.go,go.mod}` | ~13 KB | stdlib-only Go: PE+RCDATA slot reader, channel classifier | **ported** (octype.go nearly verbatim; walker de-globalized) into `toolsrc/octalynextractor/octype.go` |
| `source/detector/{main.go,octype.go,go.mod}` | ~7 KB | evidence-scoring classifier (stub vs kit-component) | **ported** as the `analyze()` tier logic in `toolsrc/octalynextractor/main.go` |
| `source/tg_extractor/{main.go,octype.go,go.mod}` | ~7 KB | TG token/chat-id strict validation + optional `--validate` getMe probe | **ported** the validation only; the network probe is **not** ported (KillStealers forbids network) |
| `Octalyn.yara` | 5 KB | 4 rules / 2 tiers, zero-FP claim on 688 negatives | **adapted** into `rules/octalyn_suite.yar` (house style: weights, PE guards, meta; TG regex re-anchored, see §4) |
| `writeup.md` (6.9 KB), `iocs.json` (2.6 KB), `progress.md` (2.8 KB), `README.md` | — | family analysis, IOC sheet, case log | mined for this doc; all claims re-verified against the samples |
| `triage/detector_negcorpus.txt` (62 KB, 689 lines) | — | the kit's own 688-file negative-corpus run | mined; re-run of our suite on the *current* 794-file corpus confirms zero-FP |
| `triage/yara_validation.txt` | — | kit YARA validation (4 TP / 688 neg, zero FP) | used as the starting validation baseline |
| `Detector.exe`, `OctalynExtractor.exe`, `OctalynTGExtractor.exe` | 2.2–5.7 MB | prebuilt kit tools | **not executed**; superseded by our merged extractor |
| `samples/Build.exe`, `samples/TelegramBuild.exe`, `samples/Suite.zip` | 3.0/2.8 MB + zip | the live corpus (identical sha256 to `work/samples/octalyn/`) | TP corpus for YARA + self-test corpus for the extractor |

Provenance note: the kit's own `progress.md`/`writeup.md` are dated
2026-11-01 and authored by an earlier GLM version (pre-GLM-5.x tooling
era). The kit's `iocs.json` configs were re-derived independently here and
match exactly.

## 3. Technical analysis

### 3.1 Component layout (verified)

| Component | File | SHA-256 | Toolchain | Role |
|---|---|---|---|---|
| Panel build | `Build.exe` (3,018,752 B) | `cc6a2cd4588ab6b9f7295d30ef0e109001de324cc1228174196989dc5d4ec950` | MSVC x64, 7 sections | configured stub, **panel** channel |
| Telegram build | `TelegramBuild.exe` (2,786,304 B) | `fd39dc74317be176b2b6247665365551c710d60ad078cf8b490657ad913c6c67` | MSVC x64, 7 sections | configured stub, **telegram** channel |
| C2 panel | `Suite/Panel/Octalyn.exe` (7,451,136 B) | `d61806d1a950940b21014131532fc0b99e6b090f40dabbe5cc5dc30018f29af2` | FreePascal/Lazarus x86, 11 sections | C2 listener (Indy+OpenSSL) + panel-channel stub builder |
| TG handler | `Suite/Telegram/OctalynTelegram.exe` (6,023,680 B) | `e2faacb59b8fc74ddaa773a3c2c591cd1f8cc83c9e1076cad37328dee8e70cff` | FreePascal/Lazarus x86, 11 sections | TG bot handler + telegram-channel stub builder |

Stub section set: `.text .rdata .data .pdata .fptable .rsrc .reloc`. The
custom **`.fptable`** section is a 512-byte, all-zero function-pointer
table (verified all-zero at raw offset 0x2df000 / 0x2a6400) — an extremely
rare structural marker, absent from the Lazarus components' own headers.

### 3.2 Configuration scheme (ground truth, re-verified)

Config lives in the stub as **RT_RCDATA resources, decimal IDs 101…110**,
contents **UTF-16LE strings**, patched at build time. The stub reads them
through a single `FindResourceW` wrapper
(`GetModuleHandleW(0)` → `FindResourceW(h, id, RT_RCDATA)`), at
`.text:0x1400b69e0` (Build.exe) / `0x1400aea50` (TelegramBuild.exe); call
sites load exactly slot ids `0x65`/`0x66` (101/102).

The *pristine templates* embedded in the kit components carry **no**
config slots — the builder *adds* the RCDATA pair to the template
(stub-build `.rsrc` grows 0x200 → 0x400 bytes). Verified layouts:

| Template | Slot 101 | Slot 102 | Channel |
|---|---|---|---|
| panel | host or address | port | panel (WINHTTP beacon) |
| telegram | bot token `<id>:<secret>` | chat id | telegram |
| discord (inferred) | webhook URL | — | no build in corpus |
| smtp (inferred) | host/sender/password/receiver/port/ssl across 101..106 | — | no build in corpus |

Decoded examples (recovered statically by the KillStealers extractor):

```jsonc
// Build.exe  (panel channel — host is a dotted-numeric placeholder/sanitized)
"config": { "channel": "panel", "confident": true,
  "fields": { "host": "157.273.835", "port": "5689" },
  "slots": { "101": "157.273.835", "102": "5689" } }

// TelegramBuild.exe  (telegram channel)
"config": { "channel": "telegram", "confident": true,
  "fields": { "bot_token": "5829104753:92847105362947105826481037592047153",
              "bot_user_id": "5829104753", "chat_id": "-1008471059263" },
  "slots": { "101": "5829104753:92847105362947105826481037592047153",
             "102": "-1008471059263" } }
// chat id -100… => Telegram supergroup/channel
```

### 3.3 Kit components embed the stub template

Both Lazarus binaries carry the full pristine template PE as a contiguous
embedded image (verified by carving, never executing):

| Host | Embedded at | Size | Carved SHA-256 | Template |
|---|---|---|---|---|
| `Suite/Panel/Octalyn.exe` | `0x3f6bd4` | 3,018,240 | `641e1ad00a8094a73d535ece579d5291afa47374ff59b9a6486798a3eb3b6124` | panel (ts 1744816269 = 2025-04-16T15:11:09Z, imports WINHTTP) |
| `OctalynTelegram.exe` | `0x2e0044` | 2,785,792 | `775d36065b6ac9653875e8e57881819b7a12f87d2f1cf66d2c820e14b730153e` | telegram (ts 1744821030 = 2025-04-16T16:30:30Z, no WINHTTP) |

I.e. `Build.exe`/`TelegramBuild.exe` are exactly "embedded template +
patched RCDATA slots" (same PE timestamps as their templates).

Builder strings inside the kit components (ASCII unless noted):
`TelegramBuild.exe` (wide), `\OctalynStub_temp.exe` (wide), `Telegram
Token`, `Chat ID`, `OctalynTelegram.exe`, `BeginUpdateResource`,
`UpdateResource`, `Host`, `Port`, `Build`.

### 3.4 Crypto / anti-analysis / other internals (strings + imports)

- ChaCha20/Salsa20 constant `expand 32-byte k` (ASCII) — present in both
  stubs and embedded templates.
- Statically linked SQLite amalgamation; cookie query: `SELECT host_key,
  is_httponly, path, is_secure, expires_utc, name, value FROM cookies`.
- nlohmann/json parse strings; MSVC RTTI names (`.?AV?$_Func_impl_no_alloc@…`),
  `std::filesystem`, `std::regex` — MSVC x64 toolchain fingerprint.
- Chromium data-directory mutex names reused to gate browser-data access:
  `Local\BraveSoftware\Brave-Browser\User`, `Local\Google\Chrome\User`,
  `Local\Microsoft\Edge\User` (all ASCII, all four artifacts).
- `IsDebuggerPresent` import; minimal static imports + runtime resolution.
- No packer detected: sections have sane sizes/entropy; `.fptable` is a
  distinctive-but-benign 512-byte zero block.
- The stub's C2 protocol strings are **not** in plaintext (runtime API
  resolution); config recovery is unaffected (resources are plaintext
  UTF-16LE).

### 3.5 Per-version differences

Only channel templates differ within the observed corpus (panel vs
telegram). Discord/SMTP template layouts are *inferred* from the kit's
own labels (webhook URL in 101; SMTP fields across 101..106) — the
extractor classifies by **content format, not position**, and reports raw
slots for anything unrecognized.

## 4. YARA suite (`rules/octalyn_suite.yar`)

| Rule | Weight | Detects | Validated against |
|---|---|---|---|
| `Octalyn_Stub_Build` | 5 | configured stub build, channel-agnostic (.fptable + RCDATA 101..110 + anchors) | Build.exe, TelegramBuild.exe |
| `Octalyn_Stub_Panel_Channel` | 4 | panel-channel stub (core + static WINHTTP import) | Build.exe |
| `Octalyn_Stub_Telegram_Channel` | 4 | telegram-channel stub (core + wide bot-token in slots) | TelegramBuild.exe |
| `Octalyn_Stub_Discord_Channel` | 3 | inferred Discord webhook schema (requires full stub core) | schema-inferred; no corpus build (honest gap) |
| `Octalyn_Stub_Template` | 3 | pristine/unconfigured template image (core, slots absent) | both carved embedded templates |
| `Octalyn_Kit_Component` | 4 | Lazarus tool embedding template bytes (watermark + cookie path, no own .fptable) | Panel/Octalyn.exe, OctalynTelegram.exe |
| `Octalyn_Kit_Builder` | 3 | stub-patching machinery (`\OctalynStub_temp.exe` wide + resource-update API + anchors) | Panel/Octalyn.exe, OctalynTelegram.exe |
| `Octalyn_Kit_Telegram_Handler` | 2 | TG handler naming (`OctalynTelegram.exe`, `Telegram Token`, `TelegramBuild.exe` wide) | OctalynTelegram.exe |

Private helpers: `Octalyn_Stub_Image` (`.fptable` + 2-of-4 template anchors,
x64 guard) and `Octalyn_Configured_Slots` (RT_RCDATA id 101..110, verified
against the real resource tree). All PE rules carry the
`uint16(0) == 0x5A4D` guard.

Deviation from the kit YARA (documented): the kit's telegram anchor
`/[0-9]:[0-9A-Za-z_\-]{35}/ wide` triggers YARA 4.5.2's "may slow down
scanning" warning, which `--fail-on-warnings` turns fatal. Re-anchored as
the byte-interleave regex `/[0-9]\x00:\x00([0-9A-Za-z_\-]\x00){35}/`
(same match set on the real token bytes — a wide-encoded digit, colon, and
the exactly-35-char secret; YARA keeps a fast 3-byte atom). Verified:
matches TelegramBuild.exe, does not match Build.exe, no warnings.

Scoring: total weight on true positives is 9 (Build), 9 (TelegramBuild),
7 (Panel), 9 (TGHandler) — comfortably above `--min-score` 6. The kit
components are x86 Lazarus binaries; the AMD64 guard lives only in the
stub-image helper, so kit rules are machine-agnostic.

## 5. Extractor (`toolsrc/octalynextractor`)

```
extractors/Octalyn.exe <working-sample-path>     # argv[1] only
```

- Merged sub-analyzers: **detector** (tier + evidence score, kit weights:
  `.fptable` +2, slot pair +2, each family anchor +3, channel schema +2;
  identified at score ≥ 6), **extractor** (slots 101..110 → channel
  classification), **tg validation** (bot-token/chat-id formats, `-100`
  supergroup note — no network liveness probe, which the kit offered via
  `--validate` and the KillStealers contract forbids).
- Kit-component support (added for KillStealers): locates the embedded
  stub template PE, reports offset/size/sha256/channel hint (WINHTTP
  presence) — descriptive JSON only, nothing carved to disk.
- Output: `Octalyn_extractor_output.json` in the CWD, then
  `KSEXTRACT:JSONFILE:<path>`; exit 0 on any completed analysis
  (including non-family input), non-zero only on operational failure.
- Top-level JSON: `tool`, `version`, `input{path,size,md5,sha256}`,
  `family:"Octalyn"`, `identified`, `components[]`, `config{}`,
  `iocs{c2,campaign,other}`, `artifacts[]`, `notes`.
- `config` fields: `channel` (telegram|discord|smtp|panel|unknown|none),
  `confident`, `fields` (channel-specific labels, kit field names),
  `slots` (raw 101..110 values), `telegram_validation{}` for TG builds,
  `notes[]`.

Worked example — `TelegramBuild.exe` (trimmed real output; full files in
`work/family_briefs/Octalyn/extractor_output_*.json`):

```
[octalyn] component: stub-build role=stealer stub score=18 channel=telegram
KSEXTRACT:JSONFILE:.../Octalyn_extractor_output.json
```
```jsonc
{ "identified": true,
  "components": [ { "type": "stub-build", "role": "stealer stub", "score": 18,
      "channel": "telegram",
      "evidence": [ "structural: .fptable section present",
        "structural: RT_RCDATA config pair present (slots [101 102])",
        "family: template_watermark string present",
        "family: cookies_output_path string present",
        "family: steam_module string present (UTF-16LE)",
        "channel: telegram config schema matched" ],
      "machine": "x64", "pe_timestamp": "1744821030 (2025-04-16T16:30:30Z)" } ],
  "config": { "channel": "telegram", "confident": true,
    "fields": { "bot_token": "5829104753:92847105362947105826481037592047153",
      "bot_user_id": "5829104753", "chat_id": "-1008471059263" },
    "telegram_validation": { "bot_token_format_valid": true,
      "chat_id_format_valid": true,
      "chat_id_kind": "supergroup or channel (prefix -100)" } },
  "iocs": { "campaign": [
      { "type": "telegram_bot_token", "value": "5829104753:928471..." },
      { "type": "telegram_chat_id",  "value": "-1008471059263" } ],
    "c2": [], "other": [ /* paths, mutexes, watermark, capability marker */ ] } }
```

Non-family input (`clean_go.bin` fixture): `identified:false`, exit 0,
`config.channel:"none"`, explanatory notes — the contract's negative-path
behavior.

## 6. IOCs

**Config-supplied, per build** (recovered by the extractor; the two in the
corpus are laboratory/placeholder values):

- Panel build: `host 157.273.835`, `port 5689` — the host is dotted-numeric
  but not a valid IPv4 literal (octets out of range / wrong component
  count) → sanitized or placeholder default.
- Telegram build: bot token `5829104753:92847105362947105826481037592047153`,
  chat id `-1008471059263` (supergroup/channel).

**Hard-coded / template-level (every artifact of the kit):**

- Template watermark: `2025-02-18 13:38:58 873d4e274b4988d260ba8354a9718324a1c26187a4ab4c1cc0227c03d0f10e70`
- Output path: `%APPDATA%\Octalyn\all_browsers_cookies.txt`; brand dir `\Octalyn`
- Mutexes: `Local\BraveSoftware\Brave-Browser\User`, `Local\Google\Chrome\User`, `Local\Microsoft\Edge\User`
- Builder staging path: `\OctalynStub_temp.exe`; builder outputs `TelegramBuild.exe` (TG handler)
- Custom section: `.fptable` (512-byte zeroed function-pointer table)
- Resource scheme: RT_RCDATA ids 101..110, UTF-16LE
- PE timestamps: 2025-04-16 cluster (15:11:09Z / 16:30:30Z stubs; 15:22:55Z
  panel; 16:37:10Z TG handler) — untrusted, builder-controlled

No C2 hostnames/URLs beyond the per-build config above; the stubs contain
no plaintext C2 protocol strings.

## 7. Validation record

Full command log: `work/family_briefs/Octalyn/validation.txt`.

**True positives** (suite: 8 public rules; score = Σ matched weights):

| File | SHA-256 | Rules hit | Score |
|---|---|---|---|
| `Build.exe` | `cc6a2cd4…4ec950` | Stub_Build(5) + Stub_Panel_Channel(4) | 9 |
| `TelegramBuild.exe` | `fd39dc74…6c67` | Stub_Build(5) + Stub_Telegram_Channel(4) | 9 |
| `Suite/Panel/Octalyn.exe` | `d61806d1…29af2` | Kit_Component(4) + Kit_Builder(3) | 7 |
| `Suite/Telegram/OctalynTelegram.exe` | `e2faacb5…0cff` | Kit_Component(4) + Kit_Builder(3) + Kit_Telegram_Handler(2) | 9 |
| carved panel template | `641e1ad0…b6124` | Stub_Template(3) | 3 (aux class) |
| carved telegram template | `775d3606…153e` | Stub_Template(3) | 3 (aux class) |

Compile: `yara --fail-on-warnings` exit 0; `yarac` → compiled rules OK.

**False positives: 0 hits on 794 files** —

| Corpus | Files | Hits |
|---|---|---|
| `work/samples/aesthetic` (incl. .cs sources) | 567 | 0 |
| `work/samples/phantom` | 75 | 0 |
| `work/samples/raven` | 4 | 0 |
| `work/samples/unix` | 15 | 0 |
| `killstealers/testdata/fixtures` | 16 | 0 |
| Titan analysis artifacts (`Titan_Extractor_Work`) | 30 | 0 |
| other ZAI kit dirs (excl. Octalyn kit) | 87 | 0 |

(The kit's own historical run: 688 negatives, 0 hits — consistent.)

**Extractor self-tests** (Linux build; Windows PE build compiles clean):

| Input | Result | Exit |
|---|---|---|
| `Build.exe` | identified, stub-build, channel=panel, host/port recovered (+placeholder note) | 0 |
| `TelegramBuild.exe` | identified, stub-build, channel=telegram, token+chat id format-validated | 0 |
| `Suite/Panel/Octalyn.exe` | identified, kit-component (c2 panel + builder), embedded template @0x3f6bd4 sha256 641e1ad0… | 0 |
| `OctalynTelegram.exe` | identified, kit-component (TG handler + builder), embedded template @0x2e0044 sha256 775d3606… | 0 |
| `clean_go.bin` (fixture) | `identified:false` | 0 |
| `not_a_pe.bin`, `truncated_pe.bin`, `meta_stub.bin` (fixtures) | `identified:false` | 0 |

Timing: 7.4 MB kit component ≈ 0.04 s (budget 120 s @ 50 MB). Both
`GOOS=linux` and `GOOS=windows` builds succeed (`go vet` clean, gofmt
clean, stdlib only).

## 8. Limitations & known gaps

1. **Corpus size**: 2 configured stubs + 2 kit components from one builder
   session (2025-04-16 timestamps, watermark dated 2025-02-18). No
   in-the-wild population available; rules are anchored to template
   constants, so builder reuse keeps them valid, but variant templates
   (new watermark, renamed section) would be missed.
2. **Discord/SMTP channels inferred** — `Octalyn_Stub_Discord_Channel`
   (weight 3, confidence medium) has no TP sample; it requires the full
   stub core, so its FP risk is nil, but its TP behavior is unproven.
   SMTP has no dedicated rule (the extractor still classifies slot
   content by format).
3. **x64-only stub rules**: `Octalyn_Stub_Image` keeps the kit's
   `MACHINE_AMD64` requirement (validated zero-FP with it). An x86 or
   ARM64 Octalyn stub would not hit the stub rules (kit rules are
   machine-agnostic and would still catch the wrappers).
4. **Bot-token regex**: telegram channel detection keys on the observed
   `<id>:<exactly-35-char-secret>` shape. Telegram secrets are normally
   35 chars, but a shorter/longer secret would slip the channel rule
   (family rules and the extractor — which uses a 30+ range — would
   still fire).
5. **Sanitized config values**: the corpus host `157.273.835` is not a
   valid IPv4 literal; live panel-build hosts/ports will differ. TG token
  /chat id look like placeholders too. Config-supplied IOCs from this
   corpus must not be treated as live infrastructure indicators.
6. **No liveness validation**: the kit's `--validate` getMe probe is
   intentionally not ported (KillStealers extractors run fully offline);
   token/chat-id checks are format-only.
7. **Stub C2 protocol**: panel-side traffic format is not recoverable
   statically from this corpus (runtime API resolution); nothing is
   documented beyond the WINHTTP/WS2_32/Indy-OpenSSL evidence.
8. Kit-provided binaries (`Detector.exe`, `OctalynExtractor.exe`,
   `OctalynTGExtractor.exe`) were never executed (contract + safety);
   their behavior is taken from source, which we ported.
