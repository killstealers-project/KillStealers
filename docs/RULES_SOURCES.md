# Rule provenance, licensing and QA

## Family suites (rules/*.yar)

These are the researcher's own validated rule files, shipped as-is under
the project's per-suite convention (ACRStealer, AuraStealer,
RedLine/Meta, SalatStealer - including the standalone ACRStealer_c2.yar
IOC file). Authorship headers inside each file are preserved.

## Family suites added in v0.2.0 (ZAI extractor-kit batch)

Eight new suites derived from the operator's stealer extractor kit
(`ZAI_Extractors - Stealers_only.zip`, see docs/families/<Family>.md
per-suite provenance). Kit materials were authored by GLM 5.x for the
newer families (Vidar, TitanStealer) and by an earlier GLM version for
the older ones (Aesthetic, Octalyn, Penumbra, PhantomStealer, Raven,
UnixStealer); Raven and UnixStealer shipped no authored materials at
all and were derived by fresh static analysis of their sample suites.
Every suite is fresh house-style work: kit YARA files were adapted, not
copied verbatim, and every literal was byte-verified against real
samples where samples exist.

| Suite | Family | Kit source | Real-sample TP | Notes |
|---|---|---|---|---|
| `aesthetic_suite.yar` (9 rules) | Aesthetic | ResponseKit v1.0 (Go extractor + yara + writeup) + full C# source leak | 14/14 builder outputs, scores 14-17 | kit YARA had wrong ASCII/UTF-16 encodings and never fired on binaries - fixed in the port; InteliX collector lineage rule (w2) intentionally fires on Unix V2 (shared kit class) |
| `octalyn_suite.yar` (8+2 priv) | Octalyn | ResponseKit v1.0 r1 (3 Go tools + octype.go + yara) | 4/4 builds, scores 7-9 | kit wide-string TG-token regex re-anchored for yara 4.5.2 slow-scan warning |
| `penumbra_suite.yar` (6+1 priv) | Penumbra | binaries only (no source, no samples): re-derived from kit writeup + run transcripts | synthetic 18/18 (documented) | core conditions kept verbatim from the kit author's real-bundle-validated rules |
| `phantom_suite.yar` (6+2 priv) | PhantomStealer | ResponseKit v1.0 r1 (Go source + yara) + .NET8 builder/stub distribution | stub 10, builder 9, synthetics 18 | Stealerium crypto constants shared with Unix V2 - guarded, zero Void/PhantomNet overlap |
| `raven_suite.yar` (11 rules) | Raven | sample suite only (no kit docs/yara/source) | NORMAL 21, builder 13, UPX form 9, decrypted payload 5 | fresh static analysis; UPX_PACKED.exe is a RE-KEYED build (key not derivable until after real unpacking); stock upx.exe is a deliberate 0-hit negative control |
| `titan_suite.yar` (9+2 priv) | TitanStealer | deep-analysis stage transcripts + kit YARA + Python extractor | 3 artifacts, score 26 each | wide-only markers (ASCII variants occur in sqlite3 libs); builder-only rules grounded in kit transcripts |
| `unix_suite.yar` (9+1 priv) | UnixStealer | sample suite only (no kit docs/yara/source) | 7/7 managed components, scores 7-12 | V2 = cracked "Zalupa Stealer" re-signed Un1x; native .NET6 apphost Builder.exe is a documented 0-score non-match |
| `vidar_suite.yar` (8+2 priv) | Vidar | cracked-kit analysis (Python tools + vm_tables.json + kit yara + PDF) | synthetic 5 (kit shipped no binaries) | VM keygen tables embedded in the extractor; kit-internal constants are 1.9.4-lineage only |

### v0.2.0 QA record

- All 15 family suites + 6 generic files compile clean with
  `yara --fail-on-warnings` and `yarac` (verified centrally and per-suite).
- Cross-family matrix: **771 corpus files** (all sample suites incl. `.cs`
  source text, all fixtures, Void kit artifacts, Titan artifacts, Vidar/
  Penumbra synthetics) scanned against **all 15 suites + 6 generic files**.
  Every real sample classifies to its own family (winner scores 7-22);
  18 cross-hits, all weight 1-2 and all explained:
  - `Aesthetic_InteliX_Collectors` (w2) on Unix V2 stub/build (shared
    InteliX NssDumpMasterKey class) - Unix wins 10 vs 2;
  - `META_WALLET_EXTENSION_HUNT` (w1) on text artifacts and the Void
    kit client - never a winner;
  - `AuraStealer_Mutex_Prng` (w1) heuristic on Octalyn/Void - never a
    winner;
  - `SalatStealer_UPX_Loader_Candidate` (w1) on Raven's UPX-packed form.
- **Known weak-positive**: stock `upx.exe` (verified UPX 5.0.1 tool, not
  malware) scores SalatStealer 1 via `SalatStealer_UPX_Imphash_Cluster`
  (the shared 4-function UPX import set documented for the Salat/Lumma/
  ACR overlap). At the default `--min-score 1` a UPX-packed *clean*
  binary therefore reaches the extractor-dispatch step; raise
  `--min-score 2` when triaging possibly-clean corpora.
- Old-suite notes below (v0.1.0 QA) still apply to the six original
  suites.

### QA performed on the shipped suites (YARA 4.5.2)

- All six files compile clean with `--fail-on-warnings`.
- Defect found and fixed in place (documented, minimal diff):

  **META_HOMOGLYPH_MARKER_DIR** (redmeta_suite.yar) - two byte-level
  defects made the rule unable to ever fire on a real sample:
  1. `$m_wide = "Microsoft\\Wind\xd0\xbes" wide` - YARA widens each
     source *character* to 2 bytes, so `\xd0` and `\xbe` become
     `D0 00 BE 00` (the string "Microsoft\WindÐ¾s"), not the UTF-16LE
     encoding of Cyrillic o U+043E (`3E 04`). Replaced with an explicit
     hex string.
  2. `$m_utf8` encoded "Microsoft\Wind**оx**s" (x instead of w) -
     corrected to "Microsoft\Wind**оw**s" (`\xd0\xbews`).

  The fix note is embedded as a comment at the rule. The meta_stub
  fixture carries the corrected UTF-16LE + UTF-8 marker bytes, and both
  engines verify the fixed rule fires.

- Known duplication (kept per the per-suite mapping decision):
  ACRSTEALER_C2_IOCs appears in both ACRStealer_c2.yar and
  ACRStealer_suite.yar. Because scoring runs per suite file, a single
  C2 hit adds +2 to the ACRStealer family score. Delete the standalone
  file (or remove its duplicate rule) to count C2 hits once.
- Rule 4 of the ACR suite (`ACRSTEALER_TpPool_Execution`) requires
  `DD 8F 8B 56` (TpReleaseWork 0x568B8FDD little-endian) while rule 3
  hashes the same API as `DD 8F 68 56`. One of the two byte orders is
  wrong for the same constant - worth re-deriving against the sample.

## Generic rules (rules/generic/)

Curated + adapted, per the sourcing decision:

| File | Content | Sources |
|---|---|---|
| packers_native_classic.yar | UPX, PECompact, ASPack, MPRESS, Enigma, MEW, RLPack | UPX/PECompact curated from the packers' own artifacts; ASPack/MPRESS/Enigma/MEW/RLPack adapted from ditekshen/detection (BSD-2-Clause) |
| dotnet_protectors.yar | ConfuserEx, ConfuserEx2, DotNetReactor, Dotfuscator, BabelObfuscator, KoiVM, SpicesDotNet, DotNetPacked heuristic | marker sets adapted from ditekshen/detection indicator_packed.yar (BSD-2-Clause) + ConfuserEx fork documentation |
| protectors_commercial.yar | VMProtect, Themida | section-name markers per ditekshen/detection (BSD-2-Clause); flag-only by design |
| protector_198.yar | "198 Protector V2" decoy signatures (v0.2.0, new) | ported from the Titan kit's 198_protector_v2.yar; detector-only: the "198 protector" is a ConfuserEx2 *decoy watermark* planted by the TitanStealer builder - hits are Titan-builder-adjacent, never map an unpacker to these rules |
| golang_garble.yar | Garble (curated heuristic), Gobfuscate | Gobfuscate byte patterns adapted from Neo23x0/signature-base gen_gobfuscate.yar (Detection Rule License 1.1, original authors James Quinn, Paul Hager); Garble heuristic curated from garble's documented behavior |
| installers_and_joiners.yar | PyInstaller, NSIS, InnoSetup | curated from the installers' own artifacts |

### License obligations for adapted rules

- **ditekshen/detection** - BSD-2-Clause. Redistribution with
  modification is permitted provided the copyright notice is retained.
  Each adapted rule carries a `source` meta pointing at the original
  rule name and author. The notice: "Copyright 2021 by ditekSHen
  (https://github.com/ditekshen/detection). The 2-Clause BSD License."
- **Neo23x0/signature-base** - Detection Rule License 1.1. Sharing
  modified rules requires retaining author identification, a link to
  the rule set, and the DRL notice. The adapted Gobfuscate rule keeps
  the original authors in its `source` meta; the link:
  https://github.com/Neo23x0/signature-base (DRL 1.1,
  https://raw.githubusercontent.com/Neo23x0/signature-base/master/LICENSE).
- Rules that were *not* copied but written fresh from public packer
  behavior (UPX, PECompact, PyInstaller, NSIS, InnoSetup, Garble,
  ConfuserEx2 lineage framing) are marked "curated" and carry no
  upstream obligation beyond their reference links.
- No rules from GPL-licensed collections (e.g. yara-rules.org) were
  adapted, to keep the repo's licensing unambiguous.

## Fixture coverage matrix (testdata/fixtures/)

Inert synthetic PEs - headers + marker bytes only; no executable code.

| Fixture | Exercises |
|---|---|
| clean_msvc_hello.bin | stage 1 formatting, MSVC rich-header language, debug dir, FP corpus (must match nothing) |
| clean_go.bin | Go language detection (high), garble FP check (runtime symbols present -> no match) |
| salat_upx_loader.bin | UPX generic + 6 Salat suite rules + FakeUPX stage rule; layered unpack demo (score 7 packed vs 4 unpacked) |
| salat_molax.bin | MOLAX rebuild lineage, browser-DB + persistence private rules, family cluster, module-salat buildinfo rule |
| salat_stageA_pyinstaller.bin | PyInstaller generic + stage-A dropper rule |
| salat_stageB_join.bin | JOIN joiner EOF trailer check + TgWsProxy masquerade rule |
| redline_confuserex2.bin | ConfuserEx2 generic -> CE2 unpacker -> RedLine suite + shared RedMeta cluster rules |
| meta_stub.bin | six Meta rules incl. the QA-fixed homoglyph rule |
| acr_amatera.dll.bin | 7 ACR rules: loader, mutation engine, API hashing, TpPool, ciphers, stack-string junk, cluster |
| acr_crypter2025.exe.bin | crypter lineage rule; SIGNED + TLS callbacks + overlay + PACKED? + 264 ordinal exports + empty import table |
| aura_stealer.bin | all 5 Aura rules incl. movaps-density morphed-code heuristic |
| tie_c2_ioc.bin | engineered 3-way tie at score 2 (ACR 2 / Aura 2 / Salat 2) for the tie-break contract |
| not_a_pe.bin, truncated_pe.bin | stage-1 fail-fast |

Coverage deliberately left open (no validated wild data in hand):
Raton family rules (PDFs only, no ruleset yet), SalatStealer stage C
minimal-crypter fixture, Lumma overlap fixtures for the shared-imphash
stress test from the spec (Salat/Lumma/ACR shared the UPX import set in
your MalwareBazaar research - the same 4-function import table is
exercised by salat_upx_loader, which produces exactly that canonical
imphash f1b3a5d24e6ded783e7adfedccfd6dea).

---

## v0.3.0 validation record (Ultimate-Stealer-Collection round)

**Source.** All 98 new suites under `rules/` were derived by fresh static
analysis of the Ultimate-Stealer-Collection material (password `infected`,
1.8 GB, 141 archives). No public third-party YARA was adapted for these
families; every anchor originates from the kit's own bytes. Per-family
provenance and anchor tables: `docs/families/*.md` §4, generated from
`work/analysis/<family>/anchors.json`.

**Generation.** `scripts/gen_yara.py` renders one `<family>_suite.yar`
per family from the anchor sets: a weight-3 identification rule over the
family-unique anchors and a weight-1 `_Support` rule for lineage-shared
constants ("combine with context", never identifies alone). Rule names
derive from the unique analysis key (deduplicated: the two kudeta
analysis dirs share one rule family).

**Compile.** All 113 rule files compile individually with the bundled
`tools/yarac` (4.5.2) and as one combined ruleset (317 rules).

**FP matrix.** The combined compiled ruleset was scanned against the full
extracted corpus — 16,983 files, 617 rule-fires across 343 files.
Classification:

- *Same-family hits* — every family's own suite fires on its corpus
  binaries (regression proof; the v0.2.0 suites likewise re-detected the
  collection's own Penumbra/Phantom/Raven/Octalyn/UnixStealer/Titan/Meta
  kits).
- *Demoted anchors* — 21 families had weight-3 anchors that cross-fired
  on other families' files; each was demoted to the supporting rule
  (weight 1, `unique:false`), e.g. Intelix's `CvMega`/`Stealerv37`
  markers on ToxSteal/Xorium (the documented Stealerv37 lineage), the
  shared `%BotToken%` builder placeholders (Sentinel↔Antarctida), the
  shared `__CONFIG__` dict markers (Berserk/Luna/Viro), Kry↔BLX
  report-template constants, Oxil↔Skuld Go fork markers. Log:
  `work/demotion_log.json`; rationale per family: docs §4.
- *Genuine embedded-lineage fires (kept, documented)* — the
  Blank-Grabber component files shipped *inside* the Amnesia kit and
  Kayzo builder fire BlankGrabber/Viro/Tornado suites (the code is
  genuinely present); the PatcherGUI crypter DLL shared by
  crip/kiev/rahid fires CripStealer; the shared BHStealer crypter inside
  Blitzed-13 fires BhStealer; Stealerium constants inside the Phantom
  stub fire the Stealerium suites (v0.2.0-documented lineage); the
  ZeroStub shared by Nullpoint/ZeroTrace fires NullpointStealer. These
  are true positives of shared code, recorded in each doc §4; the
  correct family always out-scores (3 vs 1).
- *Pre-existing v0.2.0 context rules* — generic wallet-hunt, UPX
  cluster, morphed-code heuristic and the RedMeta shared-crypto rules
  keep their documented "combine with context" behavior.

**Fixes shipped from matrix findings.**

1. `META_DECOY_QEMU_STAGE` over-matched: any .NET binary with `qemu-ga`
   in its anti-VM process list (the Antarctida stub) tripped the decoy
   rule. The genuine decoy stage carries BOTH markers; the rule now
   requires `all of them`.
2. `ACRSTEALER_C2_IOCs` was defined in two v0.2.0 files (only harmless
   because yarac compiles per file); renamed in `ACRStealer_suite.yar`.

**Re-verification.** After the demotions and fixes the matrix re-run
shows no unexplained weight-3 cross-family fires; remaining
cross-fires are the embedded-lineage and pre-existing cases above.

---

## v0.3.1 validation record (Meduza Stealer round)

**Source.** The single new suite `rules/meduzastealer_suite.yar` was
derived by fresh static analysis of the Th3Tr1ckst3r/MeduzaResearch real
sample suite (10 samples; see docs/families/MeduzaStealer.md). No public
third-party YARA was adapted; the repo's Malpedia `win_meduza_auto.yar`
(yara-signator, CC BY-SA 4.0) was kept as reference material only. Every
identification anchor is byte-verified against the family corpus: the
"Meduza" build tag, the port-store instruction pattern
`{B8 32 3D 00 00 66 89 05}`, and the two JSON-report schema string-pool
clusters.

**Compile.** The suite compiles clean with the bundled `tools/yarac`
(2 rules).

**FP scope.** The identification rule fires on 6/6 native Meduza builds
and zero times on the repo's own corpus (216 extractor binaries, `tools/`
DIE/unpacker binaries, testdata fixtures). The supporting rule (weight 1)
fires on the UPX-packed delivery form by design (`[UTC` + `RstrtMgr`
survive compression). **The full 17k-file Ultimate-Stealer-Collection
matrix was NOT re-run for this single-family addition** — the identification
anchors are instruction-byte patterns and schema-pool clusters that cannot
appear in the other families' material by construction; this narrower FP
scope is an explicit, documented deviation from the v0.3.0 matrix practice.

---

## v0.3.2 validation record (Lumma + RisePro round)

**Sources.** The two new suites (`rules/lummastealer_suite.yar`,
`rules/riseprostealer_suite.yar`) are fresh house-style work derived by
static analysis of this round's corpora: the R00-K Lumma recovery corpus
(5 PE stages + 1 shellcode stage) and the BaptistSec/malware-zoo RisePro
material (2 native builds of one campaign + 1 VMProtect form). No
third-party YARA was adapted. Public research was used as CONTEXT and
for attribution notes only: openanalysis.net's 2023-06 RisePro triage
(the documented Malpedia `win_privateloader_w0` overlap — the
PrivateLoader-lineage UA — and the plain-text C2 observation),
Sekoia/FlashPoint RisePro coverage, Microsoft's Lumma takedown coverage,
esentire's ChaCha20 config research and tan2pow16's AGPLv3 Lumma C2
extractor (both for the EARLIER self-contained Lumma generations, not
this corpus). Every identification anchor is byte-verified against this
round's samples, with file offsets recorded in the family docs.

**Compile.** Both suites compile clean with the bundled `tools/yarac`
(4 rules).

**FP scope.** Identification fires: Lumma on 5/5 corpus PE files (3 core
forms + 2 crypter forms), RisePro on 2/2 native builds; zero fires on the
repo's own 237-file corpus (216 extractor binaries, `tools/` binaries,
14 testdata fixtures, 3 sample_tests). Cross-family: the two new suites
fire zero times against each other's corpora and the 24-file honeypot
payload corpus; the full 17k Ultimate-Stealer-Collection matrix was NOT
re-run for this addition (same documented deviation as v0.3.1 — the
anchor combinations are structural). One documented cross-family
observation from the all-suites × new-samples scan: the pre-existing
weight-1 `AuraStealer_Mutex_Prng` rule (Mersenne Twister constants — the
MSVC CRT `rand()` tables) fires on the Lumma core; 3-vs-1 family scoring,
no tie, no demotion — recorded in docs/families/LummaStealer.md §4.

**Honest-boundary notes.** The Lumma 2026-generation C2 is
runtime-delivered and provably absent from the core bytes (plain,
UTF-16 and repeating-key-XOR crib hunts all negative); the extractor
surfaces the static part of the exfil exchange (request uid + campaign
id). The RisePro bulk-xorstr blocks whose keys materialize only on the
decrypt call stack are documented unrecovered — 250 locally-paired
strings per build are recovered instead. The RisePro UA is handled
exactly like the documented PrivateLoader overlap: supporting rule only,
never alone.

---

## v0.3.3 validation record (StealC + Rhadamanthys round)

**Sources.** The two new suites (`rules/stealc_suite.yar`,
`rules/rhadamanthys_suite.yar`) are fresh house-style work derived by
static analysis of this round's corpora: the operator-supplied cracked
StealC v3.6.0 kit (builder templates x86/x64, the readable patcher, the
PHP panel, two operator test builds without a real config) and the
`unisira/rhadamanthys` public analysis corpus (the AutoIt wrapper, the
RC4+LZNT1-decompressed Stage-1 "FlashDevelop" impostor build, the raw
XS-format module dump, the in-memory Stage-2 core reconstruction, the
core shellcode dump, the mapped-image dump). No third-party YARA was
adapted. Public research was used as CONTEXT and for attribution notes
only: for StealC — the 2023 "Petshop" v1 analyses (excluded generation,
documented as such) and the Operation Endgame / 2026 disruption
coverage; for Rhadamanthys — Zscaler's 2023 loader analysis (the
Q3VM/Base32/LZSS chain, the RC4 loader config, the JPEG-wrapped
delivery, the ECDH srand flaw), Check Point Research's Hidden
Bee-to-Rhadamanthys format lineage and 0.9.x walkthrough (XS1_B/XS2_B,
the package decoder, the XRHY mutex scheme, !RHY→0xBEEF), ACCE's
config-crypto evolution, GDATA's loader deobfuscator, Walmart's v0.6
config automation, Recorded Future's v0.7 analysis and CyStack's log
fingerprints. Every identification anchor is byte-verified against
this round's samples, with file offsets recorded in the family docs.

**Compile.** Both suites compile clean with the bundled `tools/yarac
--fail-on-warnings` (4 rules).

**FP scope.** Identification fires: StealC on 4/4 kit binaries (both
templates + both operator test builds), Rhadamanthys on 5/5 corpus
forms (Stage-1 PE, XS dump, core .pe, core shellcode, mapped-image
dump); zero fires on the repo's own corpus (222 extractor binaries,
2802 `tools/` files, 14 testdata fixtures, 3 sample_tests), the
31-file honeypot payload corpus, and the Lumma/RisePro round corpora.
The full 17k Ultimate-Stealer-Collection matrix was NOT re-run for
this addition (same documented deviation as v0.3.1/v0.3.2 — the
anchor combinations are RC4-slot literals, code-site cmp immediates,
custom-format magics and multi-KB string-table shapes that cannot
appear in the other families' material by construction). Two
documented cross-family observations from the all-suites scans: the
pre-existing weight-1 `RiseProStealer_Suite_Support` fires on the two
x86 StealC builds (pxor xmm SSE zeroing idioms + the embedded
`SQLite format 3` magic — both generic), and zero fires from the 117
pre-existing suites on the five new Rhadamanthys samples; 3-vs-1
family scoring in every case, no tie, no demotion — recorded in
docs/families/StealC.md §4 and docs/families/Rhadamanthys.md §4.
One FP hardened during validation: the naive StealC expiry-quad shape
cross-fired on `tools/Qt6Gui.dll` (a Qt enum-label table reproducing
the 8-byte `'='`-padded slot geometry); the `xx=='` lead-slot
requirement (forced by base64 for any 1-byte value) separates the
shapes and the re-scan is clean.

**Honest-boundary notes.** StealC ships its operator config encrypted
but statically decryptable: the extractor recovers the build name, the
per-template RC4 token, the dd/mm/yyyy expiry, the gate URL (including
the patcher's `.rdata`-cave relocation case) and the bot↔panel traffic
RC4 key (verified equal to the panel's `license.json` RC4_KEY) —
everything except the per-operator runtime flags the panel serves in
the create-opcode response, which are documented as out of static
reach. Rhadamanthys of this generation is the opposite boundary: the
`!RHY` config is runtime-assembled (FS block scatter → XOR-LFSR
package → XS modules → core RC4) and provably absent as data from
every corpus artifact (the magic appears only as a parser cmp
immediate); the 0.9.x static config format (custom-alphabet base64 →
ChaCha20 → CBC-XOR → LZO, `!RHY`→`0xBEEF`) is documented as future
work pending a current-generation corpus (no Rhadamanthys in the
Ultimate-Stealer-Collection; MalwareBazaar access is credential-gated).

## v0.3.4 additions (AgentTesla, FormBook/XLoader)

Both suites are derived from this round's fresh static analysis of the
corpus material (the theZoo AgentTesla build; the jstrosch/darama22
FormBook/XLoader chain) — every identification anchor is byte-verified
against that corpus and cross-checked against the repo's own corpus
(extractors + tools + fixtures: 0 identification fires from both suites).

**Adapted public anchors, with attribution.** The FormBook/XLoader suite
adapts the unpacked-core config-location patterns from
**JPCERTCC/MalConfScan** (`utils/formbookscan.py`, MIT license — the
`83 C4 0C 6A 14 E8 …` config pattern, the `6A 00 50 C6 85 …` strings
pattern and the `68 ?? ?? 00 00 8D …` hashes pattern) and follows the
public unpacked-core decryption chain documented by **JPCERTCC
MalConfScan** and **tildedennis/malware** (the formbook_decryption.py
stack-VM decoder, referenced as the follow-on for dumped cores). The
8.x-generation protocol constants (`XLNG`, `PKT2`) in the supporting rule
are from **Zscaler ThreatLabz** ("Latest Xloader Obfuscation Methods and
Network Protocol", 2026-03-31). All three sources are credited in the
suite header and docs/families/FormBookXLoader.md §2.

**Honest-boundary notes.** AgentTesla's crypter layer is fully recovered
statically (the per-build RC4 master key, every call-site ciphertext and
plaintext, the resource naming, the Object[] resource and its PNG carrier
image as artifacts) — the operator config itself lives in the
reflection-loaded inner payload and is documented as the proven runtime
boundary. FormBook/XLoader's two corpus forms are identified structurally
(the envelope's six-trait conjunction with the config-pattern absence
proven; the installer's Delphi + chunk-train conjunction); the envelope
self-decrypts at runtime and the public VM+RC4 chain is the documented
follow-on for a dumped core. No MalwareBazaar-sourced bytes were used
(access is credential-gated); all material comes from the public research
corpora named in the family docs.
