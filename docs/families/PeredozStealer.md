# PeredozStealer — family reference

PeredozStealer ("Peredoz Stealer" **v1.5**, version string at
`Program.cs:2`) is a small **.NET 8 Telegram-tdata stealer kit** with a
Russian-language disclaimer header ("МЫ НЕ НЕСЁМ ОТВЕТСТВЕННОСТЬ…"),
authored by **@kryyaasoft** (actor channel `t.me/kryyaasoft`, GitHub
`kryyyaaaa/peredoz-stealer`). It steals **only Telegram-desktop
sessions** across 5 clients (no browser/wallet theft) and exfiltrates as
`tiktok.zip` to a Telegram bot (`BotToken` + admin `AdminId`). The
builder is an unobfuscated .NET Framework 4.x WinForms app that does a
plain **text-replace** of the two placeholder fields in the stub source
and compiles it via `config.bat` (`dotnet publish -c Release -r win-x64
-p:PublishSingleFile=true -p:PublishTrimmed=true`). There is **no crypto
anywhere in the kit**; the extractor recovers the token/chat-id pair
from a shipped stub's `#US` heap (design-verified), or the replace
patterns and placeholders from the builder/stub source.

## 1. Family overview

* **Lineage**: standalone small kit; the tdata grab logic
  (`key_datas`/`usertag`/`settingss` + the client list) is the classic
  tdata-stealer pattern shared with 8+ families in the corpus
  (titanstealer, visage, kayzo, blank-grabber, amnesiastealer, tonyac2,
  tornado, sentinel/shadowsniff) — weight-1 commons only.
* **Versions covered**: v1.5 exactly (single shipped snapshot).
* **Language/runtime**: stub = C# / .NET 8.0 WinExe x64,
  `PublishSingleFile` + `PublishTrimmed` per `config.bat`; builder =
  .NET Framework 4.x WinForms, x64, unobfuscated.
* **Packer**: none.
* **Steal scope**: Telegram tdata across 5 clients — the stub's client
  list includes `Unigram`, `AyuGram`, `Kotatogram`, `iMe` (+ Telegram
  Desktop itself); loot zipped with plain `ZipFile.Open` as
  `tiktok.zip`; IP via `wtfismyip.com/text`.
* **Components inventory** (corpus `x/peredoz-stealer/peredoz-stealer-zip/
  peredoz stealer/`):

| path | size | sha256 | role |
|---|---|---|---|
| `peredoz-builder.exe` | 343 552 B | `db12bb55b0a097e4f71928966531ba03006ccbb5d414a3d8e5524fb4e7e6b899` | builder (.NET WinForms, unobfuscated; PDB path `C:\Users\user\source\repos\peredoz-builder\obj\Release\peredoz-builder.pdb`) |
| `stub/Program.cs` | 7 030 B | `e8d7c3bdfa6aa27ff3958bb24dff18d85b056cd57d4ef9591fa2648d1ebd25e6` | stub source (189 lines) |
| `stub/peredoz.sln` | 998 B | — | solution |
| `stub/peredoz.csproj` | 297 B | — | net8.0 WinExe x64 project |
| `config.bat` | 1 771 B | `8fa82d5363278a2139ab375785fe7f7f97b463d0577c977aefa7b9b7dfb07908` | build script (installs .NET 8 SDK via winget if missing; dotnet publish single-file/trimmed) |

No panel; no prebuilt stub binaries.

## 2. Kit provenance

Ultimate-Stealer-Collection entry: the builder binary + the stub source
drop (sln/csproj/Program.cs) + `config.bat`. Kit header comment carries
a Russian disclaimer + ASCII banner "peredoz" + the channel link
(`Program.cs:1-12`); builder UI labels "Build!", "bot token", "id",
"Created by @kryyaasoft", helper links to @botfather / @getmyid_bot /
`t.me/kryyaasoft` / GitHub `kryyyaaaa/peredoz-stealer`. No authored
YARA/writeup/extractor — all anchors re-derived by fresh static analysis
(whole-corpus FP scans; `#US` replace-pattern verification on real
builder bytes).

## 3. Technical analysis

### Builder ↔ stub coupling (plain text replace + recompile)

* Stub source placeholders (`Program.cs:24-25`):

```csharp
private static readonly string BotToken = "token";   // placeholder
private static readonly string AdminId  = "id";      // placeholder
```

* The builder text-replaces those two lines with the operator values and
  shells out to `cmd.exe /c config.bat`, which runs
  `dotnet publish -c Release -r win-x64 -p:PublishSingleFile=true
  -p:PublishTrimmed=true`. **Verified on real bytes**: the builder `#US`
  heap contains the exact replace patterns
  (`private static readonly string BotToken = "token";`,
  `= "id";`) plus `cmd.exe`/`/c config.bat`
  (`_w3c/peredoz_check.py`, all `true`), and an injection simulation on
  the real `Program.cs` (placeholder → fake token) succeeded
  (`injection_simulation_works: true`).
* In a shipped stub the two values are `ldstr` operands in the .NET
  `#US` heap (inside the .NET 8 single-file bundle). No resource, no
  overlay, no crypto.
* Cosmetic builder bug (documented): post-build the builder replaces the
  injected token line back with `BotToken = "id";` (string present in
  builder `#US`) — no impact on extraction.

### Config fields

`BotToken` (Telegram bot token, `\d+:AA…` shape), `AdminId` (admin
chat id, digits). Two plain strings; no serialization.

### Crypto

**None.** No encryption anywhere in stub or builder (loot zipped with
plain `ZipFile.Open`); no key material; verified by reading the full
189-line stub — no crypto API usage, nothing to test by decryption.

### Exfil protocol

Telegram Bot API: `https://api.telegram.org/bot{BotToken}/sendDocument`
(format string `…/bot{0}/sendDocument` in `#US`) with caption
`[NEW TDATA] @kryyaasoft work` (Program.cs:135); archive named
`tiktok.zip` (Program.cs:128). IP geolocation via
`wtfismyip.com/text` (Program.cs:52).

## 4. YARA suite — `rules/peredozstealer_suite.yar`

Two rules, PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `PeredozStealer_Suite` | 3 | high | any-of: `kryyaasoft` (ascii), `[NEW TDATA]` (wide), `tiktok.zip` |
| `PeredozStealer_Suite_Support` | 1 | low | 2-of-4: `https://t.me/kryyaasoft`, wide `https://github.com/kryyyaaaa/peredoz-stealer`, `wtfismyip.com/text`, `key_datas` |

Anchor table (analysis anchors.json):

| anchor | kind | context | weight |
|---|---|---|---|
| `kryyaasoft` | string | actor handle in stub comments, builder `#US`/`#Strings`, caption `[NEW TDATA] @kryyaasoft work` | 3 |
| `[NEW TDATA]` | wide | Telegram upload caption, Program.cs:135 | 3 |
| `tiktok.zip` | string | loot archive filename, Program.cs:128 | 3 |
| `https://t.me/kryyaasoft` | string | actor channel, stub header comment + builder | 2 |
| `https://github.com/kryyyaaaa/peredoz-stealer` | wide | kit source repo, builder `#US` | 2 |
| `wtfismyip.com/text` | string | IP lookup — unique in corpus, public API common in the wild | 1 |
| `key_datas` | string | tdata file pick list — shared with 8+ corpus families | 1 |
| `AyuGram`, `Kotatogram` (client list) | string | shared with visage/sentinel/shadowsniff/tonyac2/kematianc2 | 1 (never shipped as anchors) |

**Lineage notes.** `work/demotion_log.json` has **no peredoz-stealer
entry** — no anchor was demoted; the tdata-stealer commons
(`key_datas`, `usertag`, `settingss`, the `Unigram/AyuGram/Kotatogram/
iMe` client list, `wtfismyip.com/text`) were placed at weight-1
support by design and never identify alone (verified shared with
titanstealer/visage/kayzo/blank-grabber/amnesiastealer/tonyac2/tornado
corpora in the analysis FP scans). `work/fp_matrix.json` records **no
entry for this family** — no fires in either direction were observed in
the matrix sweep (the peredoz corpus is not in the matrix's positive
scan set; zero outgoing fires).

## 5. Extractor — `toolsrc/peredozstealerextractor` (binary: `extractors/Peredoz`)

```
Usage:   extractors/Peredoz <sample-path>
Output:  [Peredoz] progress lines on stdout
         Peredoz_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static byte-level parsing only; the
sample is never executed.

* **Identification gate**: weight-3 anchors (`kryyaasoft`, `[NEW
  TDATA]`, `tiktok.zip`); weight-2 corroborators (`t.me/kryyaasoft`,
  the GitHub repo). The tdata-stealer commons (`key_datas`, `AyuGram`,
  `Kotatogram`, `wtfismyip.com/text`) are supporting only and never
  identify.
* **Builder branch** (variant `builder`): recovers the replace patterns
  (`BotToken="token"` / `AdminId="id"`) + the `cmd /c config.bat`
  pipeline from the builder `#US` heap; reports the build chain.
* **Stub-source branch** (variant `unbuilt_stub`): parses the two
  placeholder fields via `BotToken\s*=\s*"…"` / `AdminId\s*=\s*"…"`
  regexes; built source (real token shape `^\d{5,12}:AA[\w-]{30,45}$`,
  chat id `^-?\d{6,15}$`) distinguishes an operator-patched source copy.
* **Built-stub branch** (variant `built_sample`, design-verified): dump
  `#US` heap (extracting embedded assemblies from a .NET 8 single-file
  bundle manifest first); BotToken = `#US` string matching the token
  regex; AdminId = pure-digit string; **cross-check literals** in the
  same heap: `https://api.telegram.org/bot{0}/sendDocument`,
  `[NEW TDATA] @kryyaasoft work`, `tiktok.zip`.
* **Crypto**: none in the kit; nothing to decrypt.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{BotToken,
AdminId}, replace_patterns[], cross_checks[]}, iocs{gates[]}, notes`.

## 6. IOCs

No live token/chat id in the kit (placeholders `"token"`/`"id"` only —
do not block-list blanks). Kit-side marketing/actor IOCs:

| kind | value | source |
|---|---|---|
| actor channel | `https://t.me/kryyaasoft` | stub header comment + builder |
| source repo | `https://github.com/kryyyaaaa/peredoz-stealer` | builder `#US` |
| exfil API | `https://api.telegram.org/bot{0}/sendDocument` | stub `#US` (built form) |
| IP lookup | `wtfismyip.com/text` | `Program.cs:52` |
| loot artifact | `tiktok.zip` | `Program.cs:128` |

## 7. Validation record

`work/validations/peredoz-stealer.json`:

* **Target**: `…/peredoz-stealer-zip/peredoz stealer/peredoz-builder.exe`
  — **exit 0, identified: true**, variant `builder`: replace patterns
  `BotToken="token"` / `AdminId="id"` + the `cmd /c config.bat`
  pipeline recovered from `#US`; gates `https://t.me/kryyaasoft` +
  `https://github.com/kryyyaaaa/peredoz-stealer`.
* **Stub source drop** validated as `unbuilt_stub` with the placeholder
  fields.
* **Negative control**: `System.Net.Http.dll` from the titan corpus —
  correctly `identified:false` (exit 0).
* No compiled stub ships in the corpus — the built-stub `#US` `ldstr`
  vector is design-verified per the analysis (token regex
  `^\d+:AA[\w-]{30,}$` + pure-digit chat id + the three cross-check
  literals).

## 8. Limitations & known gaps

1. **No compiled stub in the corpus** — the .NET 8
   `PublishSingleFile`-bundle `#US` extraction vector is
   design-verified against stub-source semantics, not run on a real
   built binary. The bundle format is standard .NET 8; no surprises
   expected, but unproven here.
2. **Two-field config ceiling** — only `BotToken`/`AdminId` exist; a
   repurposed variant (different caption/archive name) keeps only
   `kryyaasoft`-free anchors… i.e. a rebrand that strips the actor
   handle, `[NEW TDATA]` and `tiktok.zip` would be indistinguishable
   from a generic tdata stealer (shared commons only, weight 1).
3. **tdata-commons are lineage-wide**: `key_datas`/`usertag`/`settingss`
   and the 5-client list appear in 8+ corpus families — they identify
   the *tdata stealer class*, not Peredoz.
4. **Builder cleanup bug** (token line replaced back with
   `BotToken = "id";` post-build) is cosmetic; noted so triage does not
   misread a leaked builder's `#US` as a real operator token.
5. `config.bat` installs the .NET 8 SDK via winget when missing — the
   builder machine is assumed to be a normal Windows dev box; no
   packer/obfuscation stage exists in the kit at all.
