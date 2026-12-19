# KnightStealer — family reference

KnightStealer ("Win32.KnightStealer.Builder / stealer_cli_v2") is a
**garble-obfuscated Go file-grabber CLI** shipped as x64 PE and x64 ELF twins
of one codebase. It walks a configured `PathList`, collects files matching
`FileNameList` / `FileExtensionList` under `FileMaxSize`, splits them into
`FileSplitSize` chunks, packs them into a zip with a `PackPrefixName` prefix
(default "knight"), writes `ResultFile`, and uploads through a GoFile-style
HTTP file-host API (the GoFile response struct tags are embedded in the Go
type metadata). There is no embedded config and no crypto: the operator
configuration is an **external sibling `config.json`** in plaintext JSON, read
at runtime. No panel or builder executable ships in this corpus — it is the
CLI component of a builder kit whose upstream builder is absent. The
extractor identifies the binaries through garble-proof type-metadata anchors
and parses `config.json` directly when present; live exfil URLs/keys are
garble-encrypted and not statically recoverable.

## 1. Family overview

* **Lineage:** named from the corpus directory
  `knightstealer-7z/Win32.KnightStealer.Builder/`; the shipped artifacts are
  `stealer_cli_v2` (+ `.exe`) — a v2 CLI of a builder kit that is not present.
  No sale threads, channels or credits are recorded in the binaries (module
  strings stripped), so none is claimed.
* **Language/runtime:** Go, heavily **garble-obfuscated** — random package
  names (`AmmkzNKTs`, `CrDDLUNALj`, `t5YE16yJxz`) and 222 `decFunc` symbol
  references (garble literal-obfuscation runtime). Go build/module strings are
  stripped (`\xff Go buildinf:` present, module = `unknown`). Shipped as:
  * `stealer_cli_v2.exe` — PE32+ x64, Go, no CLR, 6 sections, 360-byte
    trailing-zero overlay (no payload),
  * `stealer_cli_v2` — `\x7fELF` x86-64, same build (cross-compiled twin).
* **Packer:** garble (name + literal obfuscation).
* **Components inventory:**

| file | size | sha256 |
|---|---|---|
| `Win32.KnightStealer.Builder/config.json` | 200 | `7f1ae0589af2b618902efd953fec71eea0c357da6cab4719a3041de93b9afda4` |
| `Win32.KnightStealer.Builder/stealer_cli_v2` (ELF x64, Go) | 9 768 960 | `8136ec13a8581308f8f51ddc7817e8150db5bdb61cf25ac5c8a42bc21cbca440` |
| `Win32.KnightStealer.Builder/stealer_cli_v2.exe` (PE32+ x64, Go) | 10 358 784 | `85864b3f6b6c1207911ba0ee1a5c7b57ad1f3f022c90582dede7d0e7aeebf224` |

* **PE detail:** `stealer_cli_v2.exe` — PE32+ x64, Go, no CLR directory,
  6 sections, 360-byte trailing-zero overlay (no payload); the ELF twin is
  the same Go build cross-compiled for Linux (9 768 960 vs 10 358 784 B).
* **No version/date evidence:** Go build/module strings are stripped
  (`\xff Go buildinf:` present, module = `unknown`) — nothing in the kit is
  externally dateable, so no version or first-seen claim is made.
* **Functionality (per struct/json evidence):** walk `PathList`, collect
  files matching `FileNameList` / `FileExtensionList` under `FileMaxSize`,
  split into `FileSplitSize` chunks, pack into a zip (prefix from
  `PackPrefixName`), write `ResultFile`, then upload via an HTTP file-host
  API. The Go structs carry GoFile-compatible json tags: `fileId`, `server`,
  `status`, `fileName`, `mimeType`, `modified`, `downloads`, `autoDelete`,
  `directLink`, `downloadPage`, `maxDownloads`, `parentFolder`, `created`,
  `expires`, `private`, `success` — matching **gofile.io** API responses —
  plus `id`/`key`/`code`/`data`/`info`/`link`/`name`/`size` tags (i.e. at
  least one more upload backend).
* No panel, no builder UI in this corpus — a CLI component only.

## 2. Kit provenance

The material arrived in the Ultimate-Stealer-Collection batch under
`x/knight-stealer/knightstealer-7z/` as three files (CLI PE + ELF twin +
config.json) — **samples only**, no authored YARA, no writeup, no extractor
source. All deliverables below were re-derived by fresh static analysis
(raw-string dumps, Go type-metadata walks) of the binaries. The directory
name "Win32.KnightStealer.Builder" implies an upstream builder that generates
per-user configs; that builder is absent from the corpus (documented gap, §8).

## 3. Technical analysis

### Config storage — external sibling file

* **Storage:** external sibling file `config.json`, **plaintext,
  unencrypted JSON** — not embedded in the binary. The CLI reads it at
  runtime; the config struct field names appear verbatim in the Go type
  metadata of both binaries (type metadata survives garble *name*
  obfuscation because these are struct field names, not symbol names).
* **Format** (7 fields, exact):

```json
{"PathList":["/"], "PackPrefixName":"knight", "FileMaxSize":500,
 "FileSplitSize":20, "FileNameList":["key.txt","password.txt"],
 "FileExtensionList":[".txt",".jpg",".sql"],
 "ResultFile":"knight_result.txt"}
```

  (values above are the shipped defaults; `FileMaxSize`/`FileSplitSize` are
  MB-scale integers per the analysis.)
* **Crypto: none for config.** No AES/RC4 blobs exist. Verified by dumping
  all json tags and observing no key/IV material. The upload host URL and any
  API key are hidden inside **garble-encrypted literals** (`decFunc` runtime)
  — not statically recoverable without byte-level emulation of the decFunc
  closures.

### Identification anchors (why they survive garble)

Garble renames packages/symbols and encrypts string literals, but **Go
reflect/type metadata embeds struct field names and json tags verbatim**. The
7 field names occur exactly once each in both shipped binaries in the
type-metadata region (~6.15–6.21 MB in the PE; e.g. `FileMaxSize` @
6182993, `PackPrefixName` @ 6203938). The GoFile tag set
(`json:"autoDelete"`, `json:"directLink"`, `json:"downloadPage"`,
`json:"maxDownloads"`, `json:"parentFolder"`) is the exfil-channel
signature.

### Behavior summary

```
read config.json → walk PathList → filter by FileNameList/FileExtensionList
→ cap at FileMaxSize → chunk at FileSplitSize → zip with PackPrefixName
→ write ResultFile → upload via GoFile-compatible API (URL garble-hidden)
```

## 4. YARA suite — `rules/knightstealer_suite.yar`

2 public rules, PE-guarded (`uint16(0) == 0x5A4D`), `meta.family =
"KnightStealer"`.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `KnightStealer_Suite` | 3 (high conf.) | ascii `PackPrefixName` OR ascii `FileSplitSize` (family-unique config vocabulary surviving garble) | MZ and 1-of-2 |
| `KnightStealer_Suite_Support` | 1 (low conf.) | 2-of-4 supporting: `FileExtensionList`, `json:"downloadPage"`, `json:"autoDelete"` (GoFile-API tags), `knight_result.txt` (config default) | MZ and 2-of-4 |

Anchor table:

| anchor | context | weight | rule placement |
|---|---|---|---|
| `PackPrefixName` | Go type metadata / config.json field — survives garble | 3 | Suite |
| `FileSplitSize` | Go type metadata / config.json field — survives garble | 3 | Suite |
| `FileExtensionList` | Go type metadata / config.json field (plausibly generic name) | 2 | Support only |
| `json:"downloadPage"` (+ set with autoDelete/directLink/maxDownloads/parentFolder) | GoFile-API struct tags — exfil-channel indicator | 2 | Support only |
| `json:"autoDelete"` | GoFile-API struct tag | 2 | Support only |
| `knight_result.txt` | config.json `ResultFile` default — user-editable | 1 | Support only |
| `\xff Go buildinf:` + `decFunc` | generic Go/garble markers | 1 (context only) | **excluded from scoring** |

Lineage notes (demotions / FP matrix):

* **No entries for KnightStealer in `work/demotion_log.json`** — the two
  weight-3 anchors were FP-checked across 11 family dirs (incl.
  gremlin/krysa/unix) with 0 hits outside knight; nothing had to be demoted.
* The FP matrix (`work/fp_matrix.json`) records only self-hits for this
  corpus: `stealer_cli_v2.exe` → `KnightStealer_Suite` +
  `KnightStealer_Suite_Support`. No cross-family fires in either direction.
* The generic garble/Go markers (`decFunc`, buildinf) are deliberately
  excluded from scoring — they identify the *obfuscator*, not the family.
* Design gap inherited from the PE guard: the shipped rules cannot fire on
  the ELF twin (`stealer_cli_v2`), even though it is the same build (see §8).

## 5. Extractor — `toolsrc/knightstealerextractor` (binary: `extractors/KnightStealer`)

```
Usage:   knightstealerextractor <sample-path>
Output:  [KnightStealer] progress lines on stdout
         KnightStealer_extractor_output.json written to the CWD and
         announced with KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also when not family); non-zero only for
         operational failures
```

Go; parsed statically — never executed, no network, no writes outside the
CWD JSON artifact. Handles three input shapes:

1. **PE/ELF binary with sibling `config.json`** — identify via the
   garble-proof type-metadata anchors (`PackPrefixName` AND
   `FileSplitSize`), then read + `json.Unmarshal` the sibling `config.json`
   into the 7-field struct (`PathList, PackPrefixName, FileMaxSize,
   FileSplitSize, FileNameList, FileExtensionList, ResultFile`) — variant
   `config_file`.
2. **Isolated binary without sibling** — identified with an external-config
   note (config values not recoverable from the binary itself).
3. **`config.json` handed directly** — parsed as the config vector; the
   5/5 GoFile-API json tags (`downloadPage`/`autoDelete`/`directLink`/
   `maxDownloads`/`parentFolder`) are reported as the exfil channel.

JSON output shape: `tool, version, input, family, identified,
components[], config{fields{…7 config keys…}}, iocs{}` — validation confirms
`config_keys = [FileExtensionList, FileMaxSize, FileNameList, FileSplitSize,
PackPrefixName, PathList, ResultFile]`. Trimmed example (shape only, keys
from the validation record):

```json
{
  "tool": "KnightStealerExtractor", "version": "1.0.0",
  "family": "KnightStealer", "identified": true,
  "components": [{"type": "built_sample",
    "detail": "garble-obfuscated Go CLI with sibling config.json"}],
  "config": {
    "fields": {"PathList": ["/"], "PackPrefixName": "knight",
               "FileMaxSize": 500, "FileSplitSize": 20,
               "FileNameList": ["key.txt", "password.txt"],
               "FileExtensionList": [".txt", ".jpg", ".sql"],
               "ResultFile": "knight_result.txt"}},
  "iocs": {}
}
```

Extracted binaries also report the garble `decFunc` runtime and the 5/5
GoFile-API json tags as the exfil-channel evidence.

## 6. IOCs

**None live.** No webhook / Telegram token / gate URL in plaintext anywhere
in the corpus — the upload URL and any API key are hidden behind garble
literal encryption (`decFunc` runtime) and are not statically recoverable
(documented in §8). The only config-recovered value approaching an
infrastructure indicator is the shipped default `ResultFile =
"knight_result.txt"` (operator-editable, weight 1). Attribution IOCs: none —
the Go module string is stripped (`unknown`), no author/channel/credit
strings exist in either binary.

## 7. Validation record

From `work/validations/knight-stealer.json` (extractor validation, real
corpus target):

* **Target:** `…/Win32.KnightStealer.Builder/stealer_cli_v2.exe` (the
  shipped garble-obfuscated Go PE twin, 10.36 MB) — `identified: true`,
  `exit 0`, built: true. Identification via the garble-proof type-metadata
  anchors `PackPrefixName` + `FileSplitSize`.
* The **ELF twin was also validated** (same identification path).
* External sibling `config.json` parsed as the 7-field config vector with
  the shipped defaults recovered verbatim (`PathList=/`,
  `PackPrefixName=knight`, `FileMaxSize=500`, `FileSplitSize=20`,
  `FileNameList`, `FileExtensionList`, `ResultFile=knight_result.txt`);
  garble `decFunc` runtime and the 5/5 GoFile-API json tags reported as the
  exfil channel; upload URL/key noted as garble-hidden.
* **Negative controls:** a Go toolchain binary and `hazard.py` → not
  identified, `exit 0` (correct rejections).
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **Upload backend not definitively identified** — the json tags match
   gofile.io strongly, and the `link`/`success`/`data`-style tags hint at a
   possible file.io-style secondary backend; this is a marked assumption,
   not a byte-proven URL (the actual URL is garble-encrypted).
2. **Garble-hidden config values:** the upload host URL and any API key are
   encrypted inside `decFunc` closures; recovery would require byte-level
   emulation of the garble runtime, which the extractor does not do. No
   live IOC is therefore recoverable from the binaries alone.
3. **No builder present** — the "Builder" directory name implies an upstream
   builder generating per-user configs; it is absent from the corpus, so
   the kit's full builder↔stub coupling is unverified.
4. **ELF twin not YARA-covered** — the shipped suite is PE-guarded
   (`uint16(0) == 0x5A4D`); the Linux ELF twin is identified only by the
   extractor. A Linux-first deployment would be invisible to the YARA
   suite.
5. **Pack format inferred** — that `PackPrefixName` refers to a zip archive
   is inferred (pack = zip from the Go stdlib usage), not proven.
6. **Single-version corpus** — only `stealer_cli_v2` exists; a v1 or v3 with
   different config vocabulary would evade the type-metadata anchors.
