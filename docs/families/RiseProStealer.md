# RisePro Stealer — family reference

RisePro is a MaaS infostealer that surfaced 2023-01 (Sekoia/FlashPoint),
distributed through the PrivateLoader pay-per-install chain, originally
.NET and rewritten to native MSVC C++ mid-2023 — the generation this
round covers. This round's material is a honeypot sample corpus: two
distinct native builds of the same campaign filename `MaxLoonaFest131.exe`
(November 2023 PE timestamps) plus one VMProtect-packed delivery form.
The native rewrite stores its operator config NOT in plaintext but in the
xorstr archetype: a bulk-decrypted string table whose ciphertext/key
pairs sit as neighbouring `.rdata` blobs, a plain-text bare-IPv4 C2,
UTF-16 geolocation endpoints and the PrivateLoader-lineage user agent.
The KillStealers extractor identifies the family from the xorstr density
plus its embedded SQLite/minizip toolchain, recovers the C2, the geo
endpoints, the UA and every locally-paired string of the table with a
phase-free pairwise XOR scan. Nothing was ever executed.

## 1. Family overview

| | |
|---|---|
| Lineage | RisePro (Sekoia 2023-01 "New RisePro Stealer distributed by the prominent PrivateLoader"; FlashPoint: functionality similar to Vidar); native rewrite mid-2023 |
| Versions covered | native MSVC x86 builds, PE timestamps 2023-11-25 (build 1) and 2023-11-13 (build 2) |
| Language / runtime | native C++ (MSVC x86); embedded SQLite amalgamation + Gilles Vollant minizip; no .NET |
| Packer | none on the two native builds; one VMProtect delivery form in corpus |
| Components | standalone native stub |
| Exfil | HTTP POST (WinHTTP/WS2_32), PrivateLoader-lineage UA, plain-text bare-IPv4 C2, ipinfo.io/maxmind.com geolocation |

Corpus (this round's material):

| sample | size | arch | imphash | role |
|---|---|---|---|---|
| `80b247b5…93033b` | 1539687 | x86 | `078471ac5a76189ffe465abe0c89c6b7` | native build 1 (Trojan.RiseProStealer zoo entry) |
| `05ae19ae…5ce77b` | 1322494 | x86 | `7482a1595744a3c77ac9461f3f27a729` | native build 2 (same campaign filename, distinct build) |
| `156c5ddb…675cbd0` | 4930560 | x86 | `f02e2ed6dd0446a675987edb746d2999` | VMProtect-packed delivery form (`.vmp0/.vmp1`; no surviving markers) |

## 2. Kit provenance

Pulled 2026-12-17 from `github.com/BaptistSec/malware-zoo` ("collection
of modern malware exe samples from a honeypot" — password-protected
zips, password `infected`): the tagged `Trojan.RiseProStealer` archive
plus an unsorted honeypot archive containing a second build of the same
campaign artifact, and from the msmacu/stealer_risepro research repo the
VMProtect form (sha256 = file name, 4.9 MB). Public research trail used
for context (never for identification): openanalysis.net's 2023-06-15
RisePro triage (the native-era analysis that documents the
PrivateLoader YARA overlap, the plain-text C2 choice — their sample
carried 194.169.175.128 — and the xorstr-family string obfuscation with
the `66 0F EF` pxor decryptor); Sekoia's 2023-01 distribution analysis;
FlashPoint's original writeup. Cross-check: both builds share the same
C2 (194.49.94.152), the same geolocation endpoints and the same 831-egg
pxor density while differing in `.text` size, imphash and sha256 — two
genuinely distinct builds of one operator campaign, which is exactly
what the extractor validates against.

## 3. Technical analysis

**String obfuscation — the xorstr archetype at density.** Both builds
carry exactly 831 `pxor xmm,xmm` eggs (`66 0F EF`) in the first section.
The runtime decryptor is a bulk XOR — `xor_decrypt(dst, key)` loops
`dst[i] ^= key[i]` over up-to-0x400-byte blocks (the fast path bounds
`|dst-key| <= 0x3f8` is visible at VA 0x4eaac6, the dword tail at
0x4eaad5, the unrolled xmm path with `mov eax,0x10`/64-byte stride at
0x4eab00+) — and MSVC inlines copies of it at use sites. The ciphertext
and key sit as neighbouring `.rdata` blobs: a phase-free pairwise scan
(XOR every byte position against +1..+0x400, keep printable/NUL-
terminated text with a strict text gate) recovers every locally-paired
string — 250 per build in this corpus. Strings whose key materializes
only on the decrypt call stack (the bulk 0x400-byte blocks fed through
the `.data` pointer tables: the 51-pointer cluster at `.data`
0x16de34-0x16e418 pointing into the `.rdata` 0x1D7C0-0x1EAxx region)
are honestly reported unrecovered.

**Config storage — plain where it counts.** The C2 is a bare IPv4 in
plain text: `194.49.94.152` at `.rdata+0x1b870` in build 1
(`.rdata+0x1a340`-region in build 2), following the openanalysis.net
observation that native RisePro stores the C2 plaintext. The
geolocation endpoints are plain UTF-16LE wide strings: `https://ipinfo.io/`
(`.rdata+0x1b1fc`) and `https://www.maxmind.com/en/locate-my-ip-address`
(`.rdata+0x1b228`). The request UA is plain ASCII and is the documented
PrivateLoader lineage marker: `Mozilla/5.0 (Windows NT 10.0; Win64; x64)
AppleWebKit/537.36 (KHTML, like Gecko) Chrome/117.0.0.0 Safari/537.36
Edg/117.0.2045.36` (the PrivateLoader corpus carried Chrome/74 and
Chrome/93 variants of the same prefix — openanalysis.net's triage
documents the Malpedia `win_privateloader_w0` rule firing on RisePro
with 100% overlap).

**Toolchain fingerprints.** The builds compile in the SQLite
amalgamation (browser-credential DB reader: `SQLite format 3`,
`CREATE TABLE sqlite_master(`, the 56-entry function-name table
`like`/`glob`/`ltrim`/… at `.rdata+0x1e930+` referenced from the
`.data` pointer arrays) and the Gilles Vollant minizip
(`unzip 1.01 Copyright 1998-2004 Gilles Vollant - http://www.winimage.com/zLibDll`,
the log-archive builder). Imports: KERNEL32/USER32/GDI32/ADVAPI32/
SHELL32/ole32/WS2_32/CRYPT32/SHLWAPI/gdiplus/SETUPAPI/ntdll — the
native stealer set; no `.NET` COM descriptor, no TLS callbacks.

**VMProtect delivery form.** `156c5ddb…` is `.vmp0/.vmp1`-sectioned
(VMP 17.9 MB of the 4.9 MB raw image packed); it carries no surviving
RisePro markers (pxor count 0, no UA, no SQLite/minizip strings) and is
honestly reported `identified:false` by the extractor — the commercial
protector is visibility-only per the repo's scope, like every other
VMP form in the corpus.

## 4. YARA suite (rules/riseprostealer_suite.yar)

| rule | weight | anchors |
|---|---|---|
| `RiseProStealer_Suite` | 3 (high) | `#pxor >= 200` (both builds: 831) · `$sqlite` "SQLite format 3" · `$vollant` minizip copyright · 1-of-3 context: wide `ipinfo.io` / wide maxmind locate / UA prefix |
| `RiseProStealer_Suite_Support` | 1 (low) | low-density `$pxor` alone (generic xorstr marker) · `$sqlite` alone · `$vollant` alone · the full PrivateLoader-lineage UA · wide ipinfo alone |

Lineage notes: the UA is the documented PrivateLoader overlap
(openanalysis.net 2023-06: the Malpedia PrivateLoader rule matched
RisePro with 100% overlap — same UA, same `Content-Type:
application/x-www-form-urlencoded`, same xorstr-family decryption); it
lives in the supporting rule and in the weight-3 condition only as ONE
of three context anchors, never alone. SQLite/minizip ship with any
binary embedding those libraries; only the full combination identifies.
Cross-family: zero fires of this suite on the Lumma corpus of this
round, on the honeypot payload corpus, and on the repo's own
237-file extractor/tools/fixture corpus; the full 17k Ultimate-Stealer-
Collection matrix was not re-run for this addition (scope documented,
as with the v0.3.1 round).

## 5. Extractor (toolsrc/riseproextractor)

**Identifies** a PE as native RisePro when the pxor density is ≥200 AND
the embedded SQLite AND minizip markers are present AND one of the three
context anchors (geo wide URLs / UA) survives; a `.vmp0/.vmp1` PE with
surviving markers is reported as the packed delivery form (the corpus's
own VMP form carries none and is honestly not identified).

**Extracts, 100% statically:** the plain-text bare-IPv4 C2 census with
artifact filters (boundary checks drop hex/version neighbors like
`117.0.0.0`, the Chrome/Edg version string in these builds); the
UTF-16 geolocation endpoints and wide-URL census; the full
PrivateLoader-lineage user agent; and the xorstr string table via the
phase-free pairwise XOR scan over `.rdata` (delta 1..0x400, strict
text gates: printable/NUL-terminated, ≥6 letters, a 3-lowercase run,
doubled/interleaved-artifact rejection). The recovered set is counted
honestly in `decoded_stats` (250 recovered / URLs / extension-IDs /
text-clean classes) with the compiler-string-table share documented.

**JSON output shape** (per the EXTRACTOR_SPEC envelope):
`config.primary_c2`, `config.c2_hosts[]`, `config.geo_apis[]`,
`config.wide_urls[]`, `config.user_agent`, `config.pxor_density`,
`config.embedded_sqlite`, `config.embedded_minizip`,
`config.decoded_strings`, `config.decoded_stats`,
`config.decoded_urls[]`, `config.crypto_extension_ids[]`,
`config.sections[]`; `iocs.c2[]` carries the bare-IP C2; `variant`
distinguishes `native stub (MSVC x86, xorstr string table)` and
`vmp-packed delivery form`.

## 6. IOCs

| value | source | notes |
|---|---|---|
| `194.49.94.152` | both native builds, plain text (`.rdata+0x1b870` build 1) | C2 — the single operator endpoint shared by both builds |
| `https://ipinfo.io/` | both builds, UTF-16 | geolocation endpoint |
| `https://www.maxmind.com/en/locate-my-ip-address` | both builds, UTF-16 | geolocation endpoint |
| `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/117.0.0.0 Safari/537.36 Edg/117.2045.36` | both builds, ASCII | PrivateLoader-lineage request UA (shared marker, never identifies alone) |
| `MaxLoonaFest131.exe` | campaign artifact name | distribution filename of both builds |

## 7. Validation record

From `work/validations/risepro-stealer.json` (full detail): the shipped
`extractors/RiseProStealer` Linux binary was run against the corpus —
2/2 native builds identified with the identical config recovered
(C2 `194.49.94.152`, both geo endpoints, the Chrome/117 UA, pxor
density 831, 250 pairwise-recovered strings each); the VMP form exits
0 with `identified:false` (no surviving markers — documented, not
glossed). Negative controls: the 14-fixture synthetic corpus, the
24-file honeypot payload corpus, the Lumma corpus of this round (all
five PE stages) — all exit 0, `identified:false`. YARA: the suite
compiles clean with the bundled yarac; identification fires on 2/2
native builds, the support rule additionally on both, and both fire
zero times on the repo's own 237-file corpus (216 extractor binaries +
tools + fixtures + sample_tests), zero times on the Lumma corpus and
zero times on the honeypot payload corpus.

## 8. Limitations & known gaps

- The bulk 0x400-byte xorstr blocks whose keys materialize only on the
  decrypt call stack (fed through the `.data` pointer tables) are not
  statically decryptable without emulating the loader — the extractor
  recovers every locally-paired string (250/build) and documents the
  rest as out of scope, a scope note rather than a detection gap.
- The .NET RisePro generation (pre-mid-2023) is a different animal
  entirely and is not covered by this suite (documented; no .NET
  corpus was available this round).
- The VMP-packed delivery form in corpus carries no surviving markers
  and is honestly not identified; commercial protectors stay
  visibility-only per the repo's scope.
- The C2 census is a plain-text bare-IPv4 hunt: builds routing through
  domain-name C2s with DNS would need the wide/ASCII URL census
  (implemented) rather than the IP bucket.
- The corpus is one operator campaign (two builds sharing one C2);
  cross-operator build variance of the anchor triad is validated only
  against the repo corpus (§7).
