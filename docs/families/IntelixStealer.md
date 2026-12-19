# Intelix Stealer — family reference

Intelix Stealer is a **.NET credential stealer sold/branded via Telegram
`t.me/junk_code`** ("intelix builder by t.me/junk_code" WinForms title).
The kit is a Costura/Fody-woven x86 builder (dnlib patcher, Guna.UI2 UI,
built by a RU-speaking actor from a leaked `builder.pdb`) plus an x64
IL-only stub whose entire operator config is **two UTF-16LE placeholder
strings in the `#US` heap** — `TOKENNNNNNNNNNNN` (Telegram bot token)
and `IDDDDDDDDDDD` (chat id) — patched in place by dnlib. The stub
carries `Intelix.Targets.*`/`CvMega` namespaces and the legacy
`Stealerv37` token: a Stealerv37-derived codebase whose collector
machinery also surfaces inside the Aesthetic, ToxSteal and Xorium
corpora. The extractor recovers token + chat id from patched builds and
flags unpatched template stubs.

## 1. Family overview

* **Lineage:** "Intelix" stealer sold/branded via Telegram `t.me/junk_code`.
  The stub binary internally carries namespaces `Intelix.Targets.*` /
  `Intelix.Helper.*` and the legacy token `Stealerv37` in its `#Strings`
  heap ⇒ derived from / borrowing the **Stealerv37** codebase — a known
  shared lineage marker (see §4 for where that lineage surfaces).
* **Language/runtime:** C#/.NET compiled against .NET Framework
  v4.0.30319 — AnyCPU stub (x64 PE32+, ILONLY flag=1), builder PE32 x86.
* **Packer:** none. The builder is Costura/Fody-woven (embedded dnlib,
  Guna.UI2, WindowsInput as `costura.*.compressed` resources); the stub
  is a plain IL image.
* **Actor hints (from `builder.pdb`):** built by user **rudik** from
  `C:\Users\rudik\source\repos\autoclicker\autoclicker\` with form file
  `sanya_pivo_pidoras.cs` (Russian vulgarity) ⇒ RU-speaking actor;
  seller handle `t.me/junk_code`. Builder method names show 1-char
  suffix scrambling (`Disposex`, `LoadStreamy`, `.cctore`) — lightly
  obfuscated.
* **Exfil:** Telegram bot API (`/sendDocument` with a zip, HTML
  parse_mode).
* **Components inventory** (under
  `work/x/intelix-stealer/intelix-builder-zip/Intelix Builder/`):

| component | path | size | sha256 |
|---|---|---|---|
| builder (PE32 .NET, Costura+Fody, dnlib embedded) | `builder.exe` | 1 372 672 | `41416e36428cdd7ac6e26ab8944848facd74b9922b198aef5a49e9f49f850175` |
| builder PDB (MSF 7.0, source paths + locals) | `builder.pdb` | 30 208 | `177cc7849ff30555a3c0e26254ed6b56ffc52f1ff4582118d448463175e43d3c` |
| stub (PE32+ .NET, x64, ILONLY) | `stub/stub.exe` | 252 416 | `bfe488f8a6f598c000094fff86cc876ee0e1208fdab37133f44413a0f8f6771d` |
| dnlib docs | `dnlib.xml` | 1 873 654 | (doc file) |

Stub PE: sections `.text` (`0x3d1a4`), `.rsrc`; no overlay; CLR v2.5
header, entry token `0x06000355`, metadata at RVA `0x1e848` (file
`0x1ca48`), `#US` heap `0xe164` bytes. Builder PE: 3 sections, CLR
flags `0x20003` (32BITREQUIRED+ILONLY), metadata at file `0x1458c8`.

## 2. Kit provenance

The kit arrived under
`work/x/intelix-stealer/intelix-builder-zip/Intelix Builder/`
(Ultimate-Stealer-Collection provenance per the YARA suite header). It
is a commercial small-time kit: the builder title string
`intelix builder by t.me/junk_code` is the seller attribution, and the
leaked PDB is unusually rich provenance — the author's build path
(`C:\Users\rudik\source\repos\autoclicker\autoclicker\` — the project
started as an "autoclicker" repo) and the abusive Russian form-file name
`sanya_pivo_pidoras.cs`. The kit ships the unpatched **template stub**
(placeholders intact ⇒ no live token in the corpus, §6), the builder,
its PDB, and the dnlib documentation file — no README, no sale-thread
text, no panel.

## 3. Technical analysis

### Builder ↔ stub coupling (proven by three artifacts)

1. **Builder PDB locals** for `guna2Button1_Click`: `token`,
   `stubPath`, `outputPath`, `module` (dnlib `ModuleDefMD`),
   `foundToken`, `foundId`, `method`, `instrs`, `instr` ⇒ iterate IL
   instructions, locate the token/id `ldstr` operands, patch, write.
2. **Builder `#US` UI strings:** `enter token and id`, `token -->`,
   `id -->`, `stub.exe`, output name `plikan.exe`, `stub not found`,
   `save as..`.
3. **Stub bytes:** exactly the two placeholder strings (python-verified,
   below).

### Config storage + format (exact)

* **Two UTF-16LE placeholder `ldstr` strings in the stub's `#US` heap:**
  * `TOKENNNNNNNNNNNN` (16 chars) — the **telegram bot token**, stub
    file offset **0x3991c** (compressed-len prefix `0x21`=33)
  * `IDDDDDDDDDDD` (I+13×D, 14 chars) — the **chat id**, stub file
    offset **0x3993e**
* The builder's own `#US` heap contains the identical placeholders
  (`TOKENNNNNNNNNNNN` @`0x14759c`, `IDDDDDDDDDDD` @`0x1475be`) as its
  dnlib search strings.
* Everything else (exfil URL `https://api.telegram.org/bot`,
  `/sendDocument`, `chat_id`, caption, HTML parse_mode,
  `application/zip`) is hardcoded in the stub. Token format
  `\d{8,10}:[A-Za-z0-9_-]{33,40}`; chat id numeric (may be negative for
  groups).
* Plain UTF-16LE string replacement — **no struct, no crypto, no
  marker**. Verified with python on the real stub.exe: placeholder
  bytes found at `0x3991c`/`0x3993e`; a simulated patch (replace the
  wide token with an 11-char token + the id with a 10-digit id) leaves
  all other bytes untouched — byte-for-byte replacement is what the
  dnlib builder does.

### Crypto

* **Config crypto: none** — the builder patches the two `ldstr`
  operands in place.
* Victim-data crypto (inside the stub, from `#Strings`/`#US` heaps):
  AES-GCM (v10/v20 master-key decrypt,
  `CryptUnprotectData`/`_masterKeyCacheV10`/`ComputeMasterKeyV10`),
  ChaCha20Poly1305, PBKDF2 (+HMACSHA1/HMACSHA256), DES-CBC
  (`DecryptByteDesCbc`/`DecryptStringDesCbc`), `AesGcm256` helper —
  all victim-host browser-credential decryption, not config.

## 4. YARA suite — `rules/intelixstealer_suite.yar`

Two rules, both `meta.family = "Intelix Stealer (by t.me/junk_code)"`,
dated 2026-12-15, TLP AMBER, both PE-guarded (`uint16(0) == 0x5A4D`).

| Rule | Weight | Detects what |
|---|---|---|
| `IntelixStealer_Suite` | 3 | MZ + any of the three family-unique wide anchors |
| `IntelixStealer_Suite_Support` | 1 | MZ + 2 of 5 supporting/lineage markers — the shipped-build detector |

Anchor table (anchor → context → post-demotion weight):

| anchor | context | weight |
|---|---|---|
| `TOKENNNNNNNNNNNN` (wide) | stub `#US` @`0x3991c`; builder search string @`0x14759c` | 3 |
| `IDDDDDDDDDDD` (wide) | stub `#US` @`0x3993e`; builder search string @`0x1475be` | 3 |
| `intelix builder by t.me/junk_code` (wide) | builder WinForms title @`0x147710` | 3 |
| `t.me/junk_code` (wide) | stub `#US` @`0x2ee6d` + builder @`0x147736` | 2 |
| `CvMega` | stub `#Strings` @`0x274ec` (namespace token; survives into builds) | 1 (demoted from 3) |
| `Intelix.Targets` | stub `#Strings` @`0x28083` (Targets.{Vpn,Crypto,Games,Messangers,Browsers,Applications,Device}) | 1 (demoted from 3) |
| `Stealerv37` | stub `#Strings` @`0x270b4` (lineage token) | 1 |
| `telegram_error.log` (wide) | stub `#US` @`0x3a1cb` | 1 |

**Lineage notes (the heaviest demotion story of this family):** per
`work/demotion_log.json`, twelve Intelix anchors were demoted after
cross-family fires — `CvMega`, `CvMega.Helper`, `Intelix`,
`Intelix.Targets`, `Stealerv37`, `NssDumpMasterKey`, and wide forms of
`Coinbase`, `telegram `, `tcixt`, `crashrep`, `dQw4w9WgXcQ`. The FP
matrix shows exactly why:

* **Outbound fires:** `IntelixStealer_Suite_Support` fires on the
  **ToxSteal-Standalone** `Stealerv37.exe` builds (3 copies incl.
  obj/bin variants) and on five **Xorium** `obj/Release/…/Stealerv37.exe`
  / `stub.exe` binaries — those kits embed the Stealerv37/Intelix-lineage
  stub wholesale, so every namespace token (`CvMega`,
  `Intelix.Targets`, `Stealerv37`) is a *lineage* marker, not an
  Intelix-exclusive one.
* **Inbound fires** on the Intelix stub itself: `Aesthetic_InteliX_Collectors`
  (the shared `NssDumpMasterKey` collector class — the same cross-family
  echo the UnixStealer V2 stub produces), the generic
  `META_WALLET_EXTENSION_HUNT`, and `Toxsteal_Suite_Support`
  (reverse-direction Stealerv37 echo).

Identification therefore rests on the three unique wide anchors (the two
`#US` placeholders + the builder title). Note the division of labor: an
**unpatched template** stub trips the weight-3 placeholders rule
(`IntelixStealer_Suite`); a **shipped victim build** no longer has the
placeholders (they were patched to the real token) but keeps the
namespaces and the wide `t.me/junk_code` — so it is the support rule
(2-of-5) that detects real builds, at weight 1 by design.

## 5. Extractor — `toolsrc/intelixstealerextractor/`

Go, stdlib + the shared `grabberkit` envelope (`grabberkit.NewPEFile` for
the PE/CLR gate). Contract: `argv[1]` = sample path;
`[IntelixStealer]` progress lines;
`IntelixStealer_extractor_output.json` in the CWD announced with
`KSEXTRACT:JSONFILE:<path>`; exit 0 unless operationally broken; static
byte-level parsing only, never executed.

* **Identification gates:** PE + .NET required, then family-specific
  markers only — the wide placeholders, the builder title, the full
  `t.me/junk_code` form (the bare `junk_code` is a kayzo variable name —
  only the full form is used); the `Stealerv37` lineage token and the
  generic `api.telegram.org` constant are weight-1 supporting markers
  only. A dispatch-line mention of a `LOLREPLACEMETOO` chat-id
  placeholder is recorded in the extractor header as **absent from both
  the corpus and the analysis** — the byte-verified placeholder is
  `IDDDDDDDDDDD`.
* **What it extracts:** wide-string scan of the file (no full metadata
  walk needed):
  * UTF-16LE `TOKENNNNNNNNNNNN` found ⇒ **unpatched template stub** —
    report the placeholders, no live IOC.
  * Else UTF-16LE bot-token regex `\d{8,10}:[A-Za-z0-9_-]{33,40}` ⇒ live
    token IOC.
  * Chat id: UTF-16LE digit string (regex `^-?\d{8,13}$`) within ~0x100
    bytes of the token entry in the `#US` region.
  * Context corroboration: wide `https://api.telegram.org/bot` +
    `chat_id` in the file; the `t.me/junk_code` attribution marker.
* **Variant branches:** `unbuilt_stub` (both placeholders intact),
  `built_sample` (patched token + chat id recovered), `builder` (dnlib
  patcher carrying the placeholders as search strings).
* **JSON output shape:** shared `grabberkit.Report` envelope — `tool,
  version, input{path,size,sha256}, family, identified, variant,
  components[], config{telegram_bot_token, telegram_chat_id},
  config_notes, crypto[], iocs{telegram_tokens[], telegram_chats[],
  other[]…}, artifacts[], notes`.

## 6. IOCs

The corpus stub is the unpatched template — **no live token / chat id /
webhook ships with the kit**. Hard-coded attribution and behaviour
markers:

| value | kind | source |
|---|---|---|
| `t.me/junk_code` | seller Telegram handle (builder title + stub `#US` @`0x2ee6d`) | `builder.exe`, `stub.exe` |
| `C:\Users\rudik\source\repos\autoclicker\autoclicker\` (`sanya_pivo_pidoras.cs`) | builder author path (PDB leak) | `builder.pdb` |
| `plikan.exe` | default builder output name (RU slang) | builder `#US` |
| `crashreport.txt` / `telegram_error.log` | stub crash/exfil-error artifacts | stub heaps |
| `--run-once`, `[TARGET: `, `[BROWSER: ` | loot/behaviour markers | stub `#US` |
| `http://icanhazip.com`, `http://ip-api.com/line/?fields=countryCode` | IP/geo lookups | stub `#US` |
| `https://api.telegram.org/bot` + `/sendDocument` (zip, HTML parse mode) | exfil channel (hardcoded) | stub |

Any token/chat-id recovered from a wild build is the buyer's campaign
infrastructure.

## 7. Validation record

From `work/validations/intelix-stealer.json`:

* **Target:** the real corpus stub
  `work/x/intelix-stealer/intelix-builder-zip/Intelix Builder/stub/
  stub.exe` — exit 0, `identified: true`, `unbuilt_stub` (both UTF-16
  placeholders `TOKENNNNNNNNNNNN` + `IDDDDDDDDDDD` intact; the
  dispatch-line literal `LOLREPLACEMETOO` is not present in the corpus or
  the analysis).
* **Positive controls:** real `builder.exe` identified (variant
  `builder` — dnlib patcher + the placeholders as search strings, IOC
  `t.me/junk_code`); the **built-sample path validated on a synthetic
  fixture** — live token + chat id near token recovered, IOCs emitted.
* **Negative controls:** Destiny WebHook stub, grabberbuilder
  `BinTrue.bin`, Intersel builder, the hannibal synthetic fixture —
  score 0, `identified:false`, exit 0.
* **Build checks:** `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **IL bodies were not disassembled** (no decompiler used): the builder
   patch mechanism is inferred from PDB locals + string heaps — a very
   strong circumstantial chain, but not instruction-level proof. The
   *stub-side* placeholder offsets are byte-verified.
2. **No shipped build in the corpus:** a real victim build (patched
   placeholders) is detected only by the weight-1 support rule
   (namespaces + `t.me/junk_code`); the placeholders rule catches
   template copies only.
3. **Stealerv37 lineage ceiling:** any Stealerv37-derived kit (ToxSteal,
   Xorium embed the same stub lineage) shares the namespace anchors —
   they are demoted to support by design; a de-branded Intelix build
   (namespaces renamed, handle stripped) would be scored
   Stealerv37-lineage, not Intelix.
4. **Chat-id format edge:** the post-patch chat id is numeric and may be
   negative for groups — the extractor regex allows the leading `-`, but
   the ±0x100-byte proximity window is heuristic, not `#US`-layout-exact.
5. **Unverified hex constants:** the 11 SHA-256-looking hex constants in
   the stub `#Strings` heap (e.g.
   `2E69DC77B5DCCCF57DD14F7E8BC6846C81B48D65C372C8970A25FA856421FE0`)
   are obfuscator-generated hash names — not verified for uniqueness,
   excluded from anchors.
6. **`plikan.exe` attribution:** the RU-slang default output name is
   verified only in the builder `#US`, not observed on a real build.
