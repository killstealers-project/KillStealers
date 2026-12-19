# StealC — family reference

StealC is a long-running MaaS infostealer (advertised since early 2023,
operationally hit in the May 2025 Operation Endgame wave and the 2026
Microsoft/Europol/Bitsight disruption actions). This round's material is the
complete v3.6.0 kit as operated today: the builder template pair
(x86 + x64), the readable builder patcher, the full PHP panel, and two
operator test builds produced from the templates without a real config.
The v3.x stub keeps NO config string in plaintext — the build name is a
27-byte space-padded anchor and everything else (gate URL, expiry,
bot<->panel traffic key, the whole API table and C2 protocol vocabulary)
is a base64(RC4(token, value)) NUL-padded slot keyed by an embedded
per-template token. The KillStealers extractor recovers all of it
statically: build name, token, expiry quad, gate URL, the traffic RC4 key
and the decrypted string-table inventory. Nothing was ever executed.

## 1. Family overview

| | |
|---|---|
| Lineage | StealC MaaS stealer (2023–2026; Operation Endgame May 2025 disruption wave; 2026 Microsoft/Europol/Bitsight-linked actions) |
| Versions covered | v3.x builder-template generation (this round: v3.6.0 kit, templates PE-stamped 2026-10-30) |
| Language / runtime | native MSVC C++ x86/x64 (Rich-header verified; the 2023 v1 "Petshop" generation was MSVC 8 — not covered here) |
| Packer | none (plain PE; anti-analysis is the encrypted string table + dynamic API resolution, not packing) |
| Config storage | encrypted, non-plaintext: RC4 + base64 slots in `.rdata`, keyed by the embedded per-template token; build name is the only plaintext anchor |
| Components | native stub + PHP panel (gate opcodes `create`/`upload_file`/`done`/`loader`) + optional loader chains (PowerShell `download-string`, `msiexec /passive`) |
| Exfil | HTTP(S) POST, JSON body wrapped as `base64(RC4(RC4_KEY, json))`; chunked file upload (`part_index`/`total_parts`); gate answers `opcode: blocked` / HTTP 403 on any rejection |

Corpus (this round's material; sha256 prefixes):

| sample | size | arch | role |
|---|---|---|---|
| `3919cddf…c53362a` | 497152 | x86, imphash `ddda880c99c9e7c6df152cc9632d53d0` | builder template `build_x32.exe` (PE-stamp 2026-10-30 20:46:58 UTC) |
| `ebc7e83f…bfb55126` | 637952 | x64, imphash `a1fa2d08960884e06f2dc59bd5f7a43c` | builder template `build_x64.exe` (PE-stamp 2026-10-30 20:47:02 UTC) |
| `0a18d25e…d9ddcb8e61` | 497152 | x86 | operator test build (no real config: placeholder gate `https://127.0.0.1`, expiry patched to 2099) |
| `2a30ad4a…169e2211228` | 637952 | x64 | operator test build (same, x64) |

Plus the non-sample kit material used for analysis only: the readable
`patcher1.py` builder, the PHP panel source (`v3-web-3.6.0/_app_src`,
`Managers/APIManager.php` carrying the opcode dispatcher and the
`APIManager::rc4(RC4_KEY, json_encode($message))` envelope) and the
panel `license.json` (ships the panel-side `RC4_KEY`).

## 2. Kit provenance

The corpus is an operator-supplied copy of the cracked StealC v3.6.0 kit
(cracker credit line in the patcher: `xss.ac: Twizzy … Cracked
08.11.2026`), the generation the majority of operators run today. The kit
contains: builder templates for both architectures, a Nuitka-frozen
`patcher1.exe` with its readable Python source, the complete dockerized
PHP panel, and an install script. The patcher source documents the exact
builder contract this round's extractor mirrors:

* `NAME_MAX = 27` — the build name is written space-padded to exactly 27
  bytes with a NUL at +27; this padded field is the anchor `find_cfg`
  greps for.
* `read_token()` — an 8..32-char alnum per-template RC4 token in the
  window right after the name (x86 builds place it at cfg+28, x64 builds
  align it to cfg+32); the patcher never rewrites it.
* `EXPIRY = ('15', '11', '2099')` — the cracked kit stamps 15/11/2099;
  the vendor template shipped 15/11/2026.
* `URL_MAX = 28` — an operator gate URL that fits is patched in place;
  a longer one is written into a `.rdata` NUL cave and the `.text`
  cross-reference is re-targeted (`lea` displacement / `push` / `mov`
  imm32 rewrite). The extractor's whole-file slot scan covers this
  relocation case.

The two test builds in the corpus were produced with the patcher (build
name `stealcbuild`, placeholder gate `https://127.0.0.1`, expiry
2099) and exist to validate extraction against patched-but-real
operator output — the recovered values differ from the templates in
exactly the three fields the patcher touches and nowhere else.

## 3. Technical analysis

**Config layout (`.rdata`, static, byte-verified in all four binaries).**
At the config anchor: a 1..27-byte printable build name space-padded to
27 bytes, NUL; a 1..6-byte NUL alignment gap (arch-dependent); the
18-char alnum token `Tk0alMrJECJQRvhMor` in this template; NUL; then the
slot table — NUL-separated base64 strings, each `base64(RC4(token,
value))`, NUL-padded to 8-byte slot boundaries:

| cfg offset (x86 / x64) | slot | plaintext |
|---|---|---|
| +0x30 / +0x38 | traffic key | `xOd4wMqTVDQ4EvHfTWUkEI` — the bot<->panel envelope RC4 key (panel `RC4_KEY` in `license.json`) |
| +0x4C / +0x54 | preamble | 1-byte value `0x06` (slot renders `xx==' in base64) |
| +0x54 / +0x5C | expiry quad | `15` / `11` / `20` / `26` (templates) or `…` / `99` (test builds) — dd/mm/yyyy |
| +0x78 / +0x88 | expiry format | `%d/%m/%Y` |
| +0x9C / +0xB0 | gate URL | `http://85.193.68.167` (templates) / `https://127.0.0.1` (test builds) |
| +0xA00… | ~400 more slots | the full string table (below) |

**The decrypted string table.** ~400 slots (x86 window; the x64 layout is
sparser) hold the entire dynamic-resolution inventory, all RC4-encrypted:

* API table: kernel32/advapi32/gdiplus/winhttp/ntdll/bcrypt names —
  `CryptUnprotectData` (DPAPI browser secret decryption),
  `WriteProcessMemory`/`QueueUserAPC`/`VirtualAllocEx`/`CreateProcessA`
  (hollowing / APC injection), `RmStartSession` (Restart Manager —
  unlock in-use browser files), `BCrypt…ChainingModeGCM` (the AES-GCM
  loader crypto).
* C2 protocol vocabulary: `opcode`, `create`, `upload_file`, `done`,
  `loader`, `part_index`, `total_parts`, `access_token`, `hwid`,
  `build`, `success`, `blocked` — matching the panel dispatcher one to
  one (`APIManager.php` answers `error1`…`error15`, `waiting`, or
  `blocked`).
* Browser-grabber schema: `Local State` / `Login Data` / `Web Data` /
  `os_crypt` / `v10.txt` / `use_v20` / `parse_cookies` / `parse_logins`
  (Chromium) and the Firefox NSS suite (`PK11SDR_Decrypt`,
  `cookies.sqlite`, `logins.json`, `key4.db`).
* Marker strings: the Discord token marker `dQw4w9WgXcQ`, the Steam
  `ssfn*`/`config.vdf` set, the PowerShell
  `iex(New-Object Net.WebClient).DownloadString('…')` loader chain,
  `msiexec /passive`, the `%d/%m/%Y` expiry format, and
  `GetUserDefaultLangID` (the geo gate — the 2023 v1 lineage checked
  LCIDs; the v3.x string persists).
* The per-operator `create`-response flag keys the stub understands:
  `self_delete`, `take_screenshot`, `run_as_admin`, `loader`,
  `steal_steam`, `steal_discord`, `steal_outlook`, `steal_foxmail`,
  `steal_winscp`.

**Honest boundary.** The per-operator target config (which browsers,
plugins, file-grab rules, and which of the `steal_*`/`self_delete`/
`take_screenshot` flags are on) is NOT in the binary: the stub requests
it at runtime with the `create` opcode and the panel answers inside the
RC4 envelope. The static config recovered by the extractor — gate URL,
traffic key, token, expiry, build name — is exactly what the runtime
exchange uses, so captured bot<->panel traffic is decryptable with the
recovered key and the build attributable by its name.

**PE anatomy.** Plain MSVC PEs, Rich headers intact, sections
`.text`/`.rdata`/`.data`/`.fptable`/`.reloc`; the 128-byte virtual
`.fptable` (fingerprint table) is zero-filled on disk in this corpus.
The import table is small CRT boilerplate (82 kernel32 entries incl.
`LoadLibraryA`/`GetProcAddress` for the dynamic resolution); zero
plaintext URLs, zero plaintext API names beyond CRT — the C2 never
appears in cleartext in any encoding.

## 4. YARA suite (rules/stealc_suite.yar)

Two anchor classes, mirroring the kit's own constants:

* **Template-constant literals** — the patcher only rewrites
  name/expiry/gate, so the token and all other slot bytes are identical
  in every build from this template (verified across templates + test
  builds): the token, the traffic-key slot, the expiry-format slot, the
  Discord-marker slot and the Chrome `Local State` slot.
* **Token-agnostic structural shape** — the 56-byte expiry block: a
  1-byte value slot (always `xx=='` in base64), the four 2-digit
  expiry slots, and the 12-char `%d/%m/%Y` slot, all 8-byte
  NUL-padded. This branch survives a template-token rotation.

FP validation hardened the structural shape once: the naive 4-slot
`'='`-padded shape cross-fired on `tools/Qt6Gui.dll` (a Qt enum-label
table `'ype=' ' 11=' ' 12='…` reproduces the 8-byte slot geometry); the
`xx=='` lead-slot requirement (bytes 2 AND 3 are `'='` — forced by
base64 for any 1-byte value) separates the StealC block from that
class. After the fix: 4/4 identification fires, zero false positives on
the repo's own corpus (220 extractor binaries, 2802 `tools/` files, 14
testdata fixtures, 3 sample_tests), zero on the honeypot payload corpus
(31), zero on the Lumma/RisePro round corpora.

Documented cross-family observation (all-suites scan): the pre-existing
weight-1 `RiseProStealer_Suite_Support` fires on the two x86 builds
(`pxor xmm,xmm` SSE zeroing idioms + the embedded `SQLite format 3`
magic — both generic). Scoring is 3-vs-1 (StealC_Suite weight 3 fires
on all four), no tie, no demotion — same treatment as the v0.3.2
Lumma/AuraStealer note.

## 5. Extractor (toolsrc/stealcextractor)

Identification is cryptographic, not cosmetic: a 27-byte padded-name
anchor is only a candidate when the following window yields an alnum
token AND the walk after the token decrypts BOTH the expiry quad
(four 2-digit slots) AND an http(s) gate URL under that token — the
false-positive odds of an arbitrary token RC4-decrypting structured
values are the point. The walk starts strictly after the token's NUL
(the token itself is padding-tolerant base64-shaped and would otherwise
fake a slot — caught and fixed in validation). Outputs in
`StealC_extractor_output.json`:

* `config`: `build_name`, `rc4_token`, `config_off`, `arch`, `expiry`,
  `gate_url`, `traffic_rc4_key`, `decoded_slots`, `decoded_stats`
  (bucketed: api_like / dll_names / protocol_keys / registry_paths /
  fs_paths), `markers` (18 semantic fingerprints), a bounded
  `strings_sample`, `sections`, `has_fptable`.
* `iocs.gates` carries the gate URL; `iocs.other` carries
  `build_name=`, `expiry=`, `traffic_rc4_key=`; `crypto` records the
  scheme and token bytes.
* Gate URLs that outgrew their slot (the patcher's `.rdata`-cave
  relocation) are recovered by a whole-file RC4 slot scan keyed on the
  token; the report then marks `gate_url_source: relocated slot`.

## 6. IOCs

Recovered per build (this corpus):

| field | templates | operator test builds |
|---|---|---|
| build_name | `premierepro` | `stealcbuild` |
| rc4_token | `Tk0alMrJECJQRvhMor` | same (patcher-invariant) |
| expiry | `15/11/2026` | `15/11/2099` (cracked-kit stamp) |
| gate_url | `http://85.193.68.167` | `https://127.0.0.1` (placeholder) |
| traffic_rc4_key | `xOd4wMqTVDQ4EvHfTWUkEI` | same (patcher-invariant) |

The template gate `85.193.68.167` is the cracked-kit vendor ship state,
not an operator C2. The traffic key equals the panel `license.json`
`RC4_KEY` — with it, captured bot<->panel POST bodies
(`base64(RC4(RC4_KEY, JSON))`) decrypt offline.

## 7. Validation record

Extractor (v1.0.0, linux-amd64 + .exe, go1.24.5 `-trimpath -ldflags -s -w`):

| set | n | identified | exit | max time |
|---|---|---|---|---|
| builder templates + operator test builds | 4 | 4 (full recovery, values above) | 0 | <0.01 s |
| repo fixtures (`testdata/fixtures/*.bin`) | 14 | 0 | 0 | 0.25 s |
| repo `sample_tests` | 3 | 0 | 0 | 0.03 s |
| honeypot payload corpus (unsorted exes) | 31 | 0 | 0 | 0.09 s |
| Lumma round corpus (R00-K stages + crypter form) | 6 | 0 | 0 | 0.04 s |
| RisePro round build | 1 | 0 | 0 | 0.01 s |

YARA: `stealc_suite.yar` compiles clean with the bundled `tools/yarac
--fail-on-warnings`; fires 4/4 on the corpus (identification + support),
0 on everything else in the matrix above plus the repo's own corpus
(220 extractors + 2802 tools + fixtures + sample_tests). The 17k
Ultimate-Stealer-Collection matrix was not re-run for this addition
(same documented deviation as v0.3.1/v0.3.2 — the anchors are
RC4-slot literals and structural slot shapes that cannot appear in the
other families' plaintext material by construction).

## 8. Limitations & known gaps

* The per-operator runtime config (`create` opcode response: browser
  targets, file rules, `steal_*` flags) is served by the panel, not
  embedded — statically out of reach by design; the recovered gate URL
  + traffic key are the exact artifacts needed to work on the live
  exchange instead.
* Coverage is the v3.x builder-template generation. The 2023 v1
  "Petshop" lineage (MSVC 8, packed stage-1, numeric RC4 key
  `5329514621441247975720749009`, plaintext PHP-gate C2) is a
  different config format and is not claimed.
* Template-constant anchors (token + slot literals) rotate when the
  vendor ships a new template token; the structural expiry-block branch
  is the rotation-tolerant path, verified against this kit's builds
  only.
* Corpus is one kit version (v3.6.0) in two architectures; the
  relocated-URL branch (URL_MAX exceeded) is implemented per the
  patcher's documented relocation algorithm but no live over-long-URL
  build was available to test against.
