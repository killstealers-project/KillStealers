# KillStealers

A static triage pipeline for stealer-family PE samples: it takes a
suspicious sample, triages it, identifies packing/obfuscation, optionally
unpacks it through mapped external tools, scores it against family YARA
suites, and dispatches the matching family-specific IOC extractor.

KillStealers is a **pipeline orchestrator and static-analysis front-end
only**. It never executes, interprets, or emulates the untrusted sample.
Every stage either reads the sample's bytes directly or passes the
sample's *path* to a separate, operator-controlled tool.

```
$ ./dist/killstealers-linux-amd64 testdata/fixtures/salat_upx_loader.bin
killstealers 0.3.8 - static pipeline (the sample will not be executed)
[i] YARA engine: yara-cli (yara)

--------------------
-- File PE Triage --
Hash        : 9cd9846997d432c69582b5917d1bfba80ae20f32bd6e7213c1f603f7aff8fde8
Imphash     : f1b3a5d24e6ded783e7adfedccfd6dea
Language    : Unknown / native (low: no language markers)
Entropy     : 5.42
Flags       : x64 PACKED? UNSIGNED ASLR DEP STRIPPED-DEBUG ANOM-SECTIONS
--------------------

Checking for generic obfuscation/packing rules :

UPX detected!
--------------------
running UPX-Unpacker (tools/UPX-Unpacker.exe)
...
[i] working sample is now /tmp/killstealers-unpack-01-.../salat_upx_loader_unpacked.bin
...
Family YARA scoring :
  SalatStealer     :   4  (rules: SalatStealer_C2_Infrastructure, ...)
running extractors/SalatStealer_Extractor.exe
...
```

## Pipeline stages

| Stage | What it does | Output |
|---|---|---|
| 1. PE triage | MD5/SHA1/SHA256/imphash, language heuristic (.NET > Go > Delphi > MSVC > unknown), whole-file + per-section Shannon entropy, flags (`PACKED?`, `SIGNED`/`UNSIGNED`, `ASLR`/`NO-ASLR`, `DEP`/`NO-DEP`, `TLS-CALLBACKS`, `OVERLAY`, `HAS-DEBUG-DIR`, `ANOM-SECTIONS`, arch) | `-- File PE Triage --` |
| 2. Detect-It-Easy | shells out to `diec` (JSON mode preferred, text fallback), verbatim display, 30 s timeout, graceful `[DIE: ...]` note when missing | `Detect-It-Easy Output :` |
| 3. Generic packer rules | every `rules/generic/*.yar` against the sample | `<Packer> detected!` lines |
| 4. Conditional unpacking | mapped rule -> external unpacker; output becomes the working sample; re-scan for layered packing; depth cap + content-hash cycle detection | `running <Packer>-Unpacker (...)` |
| 5. Family scoring | all `rules/*.yar` scanned per suite file; weighted scores grouped by family (`meta.weight`, else confidence map high/medium/low = 3/2/1, else 1); `meta.priority` breaks ties; real ties are reported, never auto-picked | `Family YARA scoring :` |
| 6. Extractor dispatch | `extractors/<Family>.exe <working-sample>`, live-streamed output, `KSEXTRACT:JSONFILE:` artifacts surfaced | `running extractors/<Family>.exe` |

A final summary block is printed and a structured JSON report can be
written with `--json-out` (see EXTRACTOR_SPEC.md for the schema).

## Families covered

Every family ships a curated YARA suite (`rules/`), a real static
extractor (`extractors/`, sources in `toolsrc/`) and a family reference
(`docs/families/`). v0.3.0 adds the Ultimate-Stealer-Collection round:
**98 new families** (full inventory: `docs/COLLECTION_COVERAGE.md`); v0.3.1
adds **Meduza Stealer** (real wild family: Th3Tr1ckst3r/MeduzaResearch
sample suite, movabs-XOR config statically reversed); v0.3.2 adds **Lumma
Stealer** (2026 crypter-chain corpus: API-hash loader anchors, request
uid/campaign-id recovery, the runtime-C2 boundary proven) and **RisePro
Stealer** (native rewrite: xorstr string table recovered with a phase-free
pairwise XOR scan, plain-text bare-IPv4 C2, UTF-16 geo endpoints); v0.3.3
adds **StealC** (the operator-supplied cracked v3.6.0 kit — the full
RC4+base64 config-slot table statically decrypted: gate URL, dd/mm/yyyy
expiry, the bot↔panel traffic RC4 key and the 400-slot string inventory;
template-constant YARA anchors + a token-agnostic expiry-block shape)
and **Rhadamanthys** (2023-generation chain corpus: five-form
identification — Stage-1 impostor build via the 272 KB ASCII-safe
encoded string table, core dumps via the !RHY config-parser cmp sites,
the raw XS custom-executable module form — with the runtime-assembled
config boundary proven and the 0.9.x static config format documented
as future work); v0.3.4 adds **Agent Tesla** (the classic VB.NET crypter
delivery form of the theZoo corpus build: the late-bound RC4 string chain
fully reversed — per-build master-key table, every call-site ciphertext
and its decrypted reflection-bootstrap name, the System.Object[] resource
and its PNG carrier image surfaced as artifacts, with the
reflection-loaded inner payload documented as the proven runtime boundary)
and **FormBook/XLoader** (a 2020-2023 delivery-chain corpus: the native
core envelope identified by its 6-point structural signature with the
config-pattern absence proven, and the Delphi installer's 35-chunk
fake-bitmap payload train inventoried — the public unpacked-core VM+RC4
chain referenced as the follow-on); v0.3.5 adds **Mystic Stealer** (the
morpher-built MaaS: the modified-XTEA C2 blob statically reversed —
four per-build constants parsed straight from the round code, C2
"http://138.201.200.124" recovered — plus the ADVobfuscator-style
stack-string decoder, the MinGW x64 loader generation and the
shared-packager IExpress boundary), **Oksi Stealer** (a from-scratch
reverse — no public research exists: the whole 312-string base64+RC4
config corpus decrypted with a brute-force-recovered key, gate
"de4mon-p4nel.site/oski/" and build token surfaced, the Getrix-VM and
YoutubeDesktop .NET forms identified) and **Raccoon Stealer v2 /
Record Breaker** (the MSG_NET .NET crypter cryptographically unpacked —
FieldRVA static arrays + RC4 + MZ gate — to an 82 KB Nov-2023 native
build whose configId key and 443-entry named-object table are
recovered; the 2022-generation base64+RC4 keys attempted and the
C2-storage boundary proven); v0.3.6 adds **Remus Stealer** (the
64-bit Lumma successor with EtherHiding C2, per Gen Threat Labs: the
leaked Remus-log-format kit reversed — the whole build config rides
a [json][u32 len][STELCFG1] tail with the AES-256-GCM log key, the
"Backup Helper" CTF1 crypter unpacked end-to-end — a five-stage
ChaCha20-Poly1305 chain with a raw-permutation KDF, both key check
blocks and the Poly1305 tag verified on the sample's own bytes — the
Dec-2026 native core generation identified by its Mersenne-Twister
marker table + cpuid anti-VM census with the per-build key blob and
build id carved, and the obfuscated self-signed Go campaign tools
catalogued); v0.3.7 adds **RustyStealer** (the Ymir-ransomware
  initial-access vector per Kaspersky GERT: a full 10-component Rust
  toolchain — LLM/Groq+Telegram dropper, workers.dev pool agent,
  Sectigo-EV-signed panel RAT, reverse shell, GitHub-as-C2 agent,
  AES-GCM crypter, DWrite memory loader, RDP-capable RAT core, egui
  operator console, UPX delivery forms — the Rust &str slot table
  rebuilt as the config primitive, every component's config model
  decoded, extractor anchors stored XOR-hex-encoded); v0.3.8 adds
  **Warden Stealer** (the Rust MaaS infostealer with the in-house
  loader and built-in clipper, per Gen Threat Labs Oct 2026: a
  10-build corpus spanning injection-mode loaders with rotated fake
  corporate identities, a self-signed Exodus-masquerading standalone
  round, fully-morphed .fptable rounds and a UPX form — the key-0x63
  Chromium target strings recovered, the encoded pools and payload
  containers inventoried and carved with the morphed-alphabet boundary
  proven); v0.3.9 adds **Mops Stealer** (the Rust modular botnet kit
  tracked as RedHive: a PS1 dropper, a CMSTPLUA UAC-bypass loader,
  junk-spray packed carriers and decoy-MZ overlay carriers, a
  kawpow/RVN miner module and a Detours rootkit hook DLL that hides
  C:\Windows from Task Manager - the spray pools de-interleaved per
  region, the packed stage-2 loaders decrypted in place from their own
  [key][section-name] tables, the golden-ratio string layer recovered to
  expose the three-way Defender-exclusion chain, and the embedded
  rootkit carved out of the miner's RCDATA), and v0.4.0 adds
  **FunStealer** (the crypter/stealer pair with per-build randomized
  constants: three junk-spray packed builds with hardware/audio-vendor
  masquerade identities unpacked end-to-end through xorshift32-derived
  AES-256-CBC and LZXPRESS-Huffman into a custom pre-PE container, the
  entry-stub LCG .text decryptor replayed in both observed encodings,
  and the 57+ per-string splitmix64 config decoders reversed and
  replayed to recover the ambervalley.fun / localhost8000.fun C2s,
  the X-Campaign-ID exfil header and the __CFGLD_PTR runtime handoff),
  and v0.4.1 adds **RevStealer** (the Elastic-documented commercial
  infostealer behind the resightloader crypter: three MalwareBazaar
  builds plus a kit packed build all identified through the retained
  virtual-only core headers, the one-benign-function decoy import
  battery, the EFLAGS-preserving trampoline ocean and the 12K-230K
  stage-2 chunk tables; the anti-emulation divergence proven with a
  purpose-built interpreter; full unpacked-core config recovery with
  the AES-256 known-plaintext key brute-force),
including Antarctida, Azorult, Pony 1.9/2.2, Mars v3/v6/v8, Stealerium
V1/V2, Blankgrabber (+ the Viro/Kayzo/Tornado/Amnesia lineage),
WhiteSnake, ZeroTrace/Nullpoint, Skuld, Visage, Kematian, Knight,
Krysa-mini, Pony, Raven-class native kits and ~80 more, plus Meduza
Stealer in v0.3.1, Lumma + RisePro in v0.3.2, StealC + Rhadamanthys in
v0.3.3, Agent Tesla + FormBook/XLoader in v0.3.4 and Mystic + Oksi +
Raccoon v2 in v0.3.5, Remus in v0.3.6, RustyStealer in v0.3.7,
Warden Stealer in v0.3.8, Mops Stealer in v0.3.9, FunStealer in
v0.4.0, RevStealer in v0.4.1, ASK Stealer in v0.4.3, NeedleStealer
in v0.4.4 and StormKitty + ThunderKitty + SryxenGo in v0.4.5,
ScarFace Stealer in v0.4.6, and PureLogs Stealer in v0.5.0 — 136
rule files, 130 extractor binaries per platform, 125 family docs,
all
validated
against the kits'/samples' own artifacts
(static analysis only, nothing ever executed).
v0.4.2 is the **double-check round**: no new family — the whole
extractor fleet re-verified against a fresh re-pull of the
Ultimate-Stealer-Collection corpus (123 binaries x 1035 corpus PEs,
127,305 runs before and after, plus a non-PE artifact matrix for the
41 source-only kits): two crashes fixed, 42 false-positive
identification fires eliminated, four quadratic/brute-force hot paths
fixed (off-family runs that cost 10–90s now cost <2.5s), the last
four v0.2.0 stub extractors (RedMetaSuite, ACRStealer, AuraStealer,
SalatStealer_Extractor) replaced with real static extractors, and a
shipping bug that left every Linux extractor non-executable since
v0.3.0 corrected (see CHANGELOG v0.4.2 and
`work/validations/collection-doublecheck-v042.json`), and v0.4.3 adds
**ASK Stealer** (the thread-community.net cracked-kit round: a
five-component Chromium-credential stack — the mingw C++17 payload
with the IElevator COM ABE-bypass seven-IID battery and the NT
handle-duplication locked-file read, the public sRDI 0.1.0 wrapper,
the Rust DWrite.dll sideloading loader APC-injecting into genuine
browser processes with the live operator webhook compiled in, the
Next.js/Prisma/Postgres panel with its Discord dead-drop relay, and
the genuine-signed-Notion.exe delivery package — the embedded payload
carved byte-exact from both the shellcode and the loader, plus two
cross-family QA gate fixes the round surfaced), and v0.4.4 adds
**NeedleStealer** (the wild five-sample corpus round of the modular
Go/Rust stealer framework behind the Malwarebytes-documented Needle
Stealer: the needle-app Go core with the runtime x64asm shellcode
chain that calls IElevator::DecryptData inside a live browser
process, the extension interceptor that pins a traffic-redirecting
malicious extension through the Secure Preferences shape, the
undocumented Rust needle_client hidden-desktop remote agent with its
builder-patchable .cfg config slot and .meta position-independent
blob, the aethsync .NET Native AOT loader with the encrypted .gfx
container, and the Ruecker-and-Sons fake-CA-signed crypter stage —
the alk_ panel key shared by both Go builds, the needle_secret and
both /api/v2 C2s recovered, the embedded cfg.json contracts carved),
and v0.4.5 adds **StormKitty** (the open-source LimerBoy lineage as
its own family: the classic Neko-era and 2025 upstream stubs plus the
private-source AppHelper successor — the StringsCrypt PBKDF2/AES
config chain with the LimerBoy URL as the password itself, and the
rekeyed AppHelper generation whose salt/password pair is recovered
from the metadata FieldRVA static arrays — full live Telegram/clipper/
webhook/AnonFiles configs decrypted from all three wild samples, the
fork families MeltStealer/PryntStealer kept disjoint by generation
identity), **ThunderKitty** (the TaxMachine/EvilBytecode open-source
Go grabber: the Fyne builder with its embedded stub template, the
GoDefender anti-VM battery, the AMSI+ETW PowerShell patcher, the fake
VCRUNTIME140_1 error and the live EvilBytecode defender-script
delivery URL; source-only round, PE forms validated against inert
synthetic PEs) and **SryxenGo** (the original Go generation of Sryxen
— the SryxenStealerC2 panel with its /logAgent collector and
SRYXEN_ scrypt keys, the DevTools --remote-debugging-port=9222
cookie lift, the Microsoft-Display-Driver-Manager Run-key and
Defender-Threat-Intelligence-Handler scheduled-task persistence;
disjoint byte-clean from the already-covered C++ rewrite), and
v0.4.6 adds **ScarFace** (the Go stealer's December 2026 campaign
generation: a garble-obfuscated payload — per-build random names,
encrypted literals, no plaintext C2 — delivered as a full
SQLite.Interop.dll side-loading masquerade whose second export is a
runtime-filled virtual-tail pointer, four stage-1 builds of the
shared flow-walking crypter service wearing synthetic corporate
identities with ten-minute self-signed certificates countersigned by
the real DigiCert/Sectigo TSAs, and the statically recoverable C2
infrastructure in the payload's genuine Sectigo DV certificate for
cloud38828d.stackpathdns.com with its *.stackpathdns.com SAN —
campaign-scoped stage-1 identification with meta.priority resolving
the shared-crypter tie against RevStealer, plus the Whitesnake WSR$
four-byte-collision QA guard), and v0.5.0 adds **PureLogs** (the PureCoder
multi-format kit round: one build delivered as js / bat / ps1 / msi
/ exe carriers that all converge on an in-memory per-build .NET
loader hollowing a signed Framework host — the BAT crypter chain
fully reversed stage-by-stage, its four-pass cascade reproduced with
a byte-exact .NET Framework System.Random port behind a verified
SHA-256 self-integrity gate; the PS1 chain decrypted through its
inline AES-256-CBC key pair down to the MACHINEE.WHORE.LAUNCHER
loader and an 818,176-byte plaintext payload sibling; the EXE stubs'
corrupted-metadata #US walked for per-build AES key-string
candidates with encrypted payload and config resources carved and
hashed; the decoy binder's .text entropy-cliff payload region
carved; the 14 MB joiner's plaintext Axion.Saw loader and
wsddprm.sys sidecar inventoried — the user's .NET Reactor hypothesis
refuted on the outer stubs, and the same round re-validates Warden
Stealer against five fresh builds wearing four newly rotated
masquerade identities, which fire the existing structural disjuncts
out of the box before their identities join the anchor set)

The v0.2.0 families:

| Family | Suite | Components | Validation corpus |
|---|---|---|---|
| ACRStealer / Amatera | `ACRStealer_suite.yar`, `ACRStealer_c2.yar` | 2025 crypter + 2026 Amatera loader (stub extractor ships per the v0.1.0 disclosure) | fixture |
| Aesthetic | `aesthetic_suite.yar` | .NET stealer (source-leak lineage): steal-only STUB, masquerade build, FULL-C2 RAT | 14 real builder outputs |
| AuraStealer | `AuraStealer_suite.yar` | morphed-code heuristic lineage | fixture |
| Octalyn | `octalyn_suite.yar` | builder + panel/TG builds, kit components | 4 real builds |
| Penumbra | `penumbra_suite.yar` | bound-package chain: loader/payload/template/host/LNK/VBS/ClickOnce | synthetic (kit shipped no samples) |
| PhantomStealer | `phantom_suite.yar` | .NET8 stub (Stealerium lineage) + builder + brand | real stub/builder + 2 inert synthetics |
| Raven | `raven_suite.yar` | MSVC x64 stub+ChaCha20 payload DLL, Delphi builder, UPX delivery form | 3 real samples + decrypted payload |
| RedLine / Meta | `redmeta_suite.yar` | shared RedMeta cluster | fixture |
| SalatStealer | `SalatStealer_Suite.yar`, `SalatStealer_Stage_Rules.yar` | MOLAX/UPX/stage rules (stub extractor ships per the v0.1.0 disclosure) | fixture |
| TitanStealer | `titan_suite.yar` + `rules/generic/protector_198.yar` | .NET stub with C2/clipper config slots, 198-protector decoy | 3 real artifacts |
| UnixStealer | `unix_suite.yar` | V1 (plaintext config append) + V2 ("ENCRYPTED:" AES-PBKDF2 cctor) | 7 real components |
| Vidar | `vidar_suite.yar` | 1.9.4 kit lineage: VD01 overlay, VM keygen tables, gate bundle | synthetic (kit shipped no binaries) |
| Void / PhantomNet | `void_suite.yar` | fabric-mod jars, sideloaders, VoidRAT, bootkit trio | 8 kit artifacts |

Cross-family QA: the full 16,983-file extracted collection corpus was
scanned with all 113 v0.3.0 rule files (combined ruleset; see
docs/RULES_SOURCES.md for the v0.3 validation record). Every weight-3
cross-family fire was demoted or is a documented genuine embedded-lineage
detection (shared components shipped inside other kits). v0.3.7
(RustyStealer), v0.3.8 (Warden Stealer) and v0.3.9 (Mops Stealer) keep
the bar: zero fires on their negative controls (mysticstealer,
oksistealer, raccoonstealerv2 builds; the other-family extractor
binaries) and on the compiled extractor binaries themselves (anchor
literals are stored XOR-hex-encoded in the extractor source). The
v0.3.9 round also re-QA'd the Warden suite against the Mops corpus and
added two guards (the $pool clause now requires an empty overlay; the
.fptable clause now requires the Warden morphed-generation shape
because .fptable is a generic modern-Rust CFI artifact) - the Warden
regression stays 12/12 and both suites are at zero cross-family fires
in either direction.

## Install

Build from source (Go 1.24+):

```
# default build: pure Go, YARA via the yara CLI (like diec), cross-compiles anywhere
go build -trimpath -ldflags "-s -w" -o killstealers .
GOOS=windows GOARCH=amd64 go build -o killstealers.exe .

# libyara build: in-process YARA via CGo (needs libyara headers + pkg-config)
go build -tags libyara .
```

Prebuilt binaries for Windows (x64) and Linux (amd64) live in `dist/`.

Requirements at run time (Windows or Linux):

- **YARA is bundled**: `tools/yara.exe` (Windows) / `tools/yara` (Linux)
  ship with the kit (4.5.2, static). No install, no PATH setup, no
  `--yara-bin` flag needed - v0.2.0 finds them automatically. The full
  story and alternatives: `docs/INSTALL_YARA.md`.
- `diec` (Detect-It-Easy console) is **optional**: drop `diec(.exe)` +
  its `db/` folder into `tools/` and stage 2 lights up (see
  `tools/README.md`). The pipeline continues gracefully without it.
- Unpackers/extractors are optional: missing tools degrade gracefully.
- Run `killstealers doctor` once after unzipping to verify everything.

## Usage

```
killstealers <path>       non-interactive (scripting/CI)
killstealers              interactive prompt: "Enter Exe :"
killstealers doctor       environment self-diagnosis: engines, versions,
                          rule-file compile check, extractor/unpacker mapping
                          resolution. Exit 1 when no YARA engine is available.
```

| Flag | Meaning |
|---|---|
| `--verbose` | per-section entropy, MD5/SHA1, extra detail |
| `--no-unpack` | skip stage 4 entirely |
| `--dry-run` | stages 1-3+5 live; stages 4/6 print what they *would* run |
| `--json-out <path>` | write the structured report |
| `--rules-dir`, `--generic-rules-dir`, `--tools-dir`, `--extractors-dir`, `--config-dir` | override default dirs (`rules`, `rules/generic`, `tools`, `extractors`, `config`) |
| `--timeout <sec>` | global override for every subprocess timeout |
| `--min-score <n>` | minimum family score to act on (default 1) |
| `--max-unpack-depth <n>` | layered unpacking cap (default 3) |
| `--yara-engine auto\|libyara\|cli` | engine selection (default auto) |
| `--yara-bin`, `--die-bin` | explicit engine/DIE paths |
| `--family <name>` | operator tie-break: pick one of the tied families |
| `--yes` | non-interactive confirmation for `.exe` inputs |

Exit codes: `0` ok, `1` error (bad input, engine failure),
`2` unclassified, `3` family tie (no auto-pick), `4` extractor missing.

### Extension policy

`.exe`, `.scr`, `.com`, `.dll`, `.cpl` inputs print the safety warning
and require confirmation (`--yes` in non-interactive mode):

```
[!] Warning: input has an executable extension (.exe).
    Rename to .bin for safety before handling this file outside KillStealers.
    Continuing analysis (read-only; the sample itself will not be executed)...
```

`.bin` and other non-executable extensions proceed directly. Non-PE
input fails fast at stage 1.

## Repo layout

```
rules/                    family YARA suites (one family per file; 135 shipped)
rules/generic/            packer/obfuscator layer (stage 3; 6 files incl. protector_198.yar)
config/families.json      rule suite -> family scoring group + extractor binary
config/unpackers.json     generic rule name -> unpacker tool + args template
config/cert_blocklist.json known-bad Authenticode thumbprints/serials
tools/                    bundled yara/yarac (both platforms), unpacker stubs,
                          diec drop-in slot (see tools/README.md)
extractors/               family extractors (real static extractors for all
                          families; 129 per platform, windows+linux each)
toolsrc/                  Go sources for every extractor + stub tools + fixture
                          generator + grabberkit (the shared v0.3 framework)
docs/families/            per-family reference documents (124 shipped)
docs/RULES_SOURCES.md      rule provenance, licensing and QA records
docs/INSTALL_YARA.md      YARA engine setup (bundled + alternatives)
CHANGELOG.md              release history
internal/pe               PE parser + triage (no third-party deps)
internal/proc             hardened subprocess runner (timeout, tree kill, no shell)
internal/yara             engine interface, yara-CLI backend, libyara backend (-tags libyara), scoring
internal/pipeline         the 6-stage orchestration + JSON report
internal/doctor           the doctor self-diagnosis subcommand
testdata/fixtures/        inert synthetic PE corpus (strings/headers only, nothing executes)
```

## Rule conventions

- One family per file under `rules/`: `rules/<family>_suite.yar` ->
  `extractors/<family>.exe`. Mapping is data-driven in
  `config/families.json` (per-suite map), with `meta.family` and
  file-name fallbacks.
- Scoring metas: `weight = <int>` overrides the default; otherwise
  `confidence = "high|medium|low..."` maps to 3/2/1; default 1.
  `priority = <int>` breaks score ties.
- Generic rules under `rules/generic/` may carry
  `dispatch = "none-by-design: ..."` (commercial protectors are flagged
  for visibility only - KillStealers deliberately does not unpack
  VMProtect/Themida).
- Attribution/licensing for adapted rules: see RULES_SOURCES.md.

## Adding a new unpacker mapping

1. Add a generic rule whose name is the packer (e.g. `rule FooPacker`).
2. Drop the tool into `tools/`.
3. Map it in `config/unpackers.json`:

```json
"FooPacker": {
  "tool": "tools/Foo-Unpacker.exe",
  "args": ["{input}", "--out", "{output_dir}"],
  "timeout_seconds": 120
}
```

`{input}` and `{output_dir}` are substituted with the current working
sample and a pipeline-created directory. Output detection honors the
`KSUNPACK:OUTPUT:<path>` marker line, falling back to the newest PE in
the output directory. See EXTRACTOR_SPEC.md for the full contract.

## Safety model

- The sample is never executed, interpreted, or emulated; no
  LoadLibrary, no process spawn of the sample, no shellcode emulation.
- All external tools run with argument vectors (never a shell string),
  captured output, and hard timeouts; on timeout the whole process tree
  is killed (process group on Unix, `taskkill /T /F` on Windows).
- Input symlinks/junctions are resolved to their real path and
  re-validated before use.
- Family names are sanitized to `[A-Za-z0-9_-]` before building
  extractor paths - a malformed `meta.family` cannot traverse paths.
- Assume an isolated analysis VM per the project workflow; KillStealers
  adds no sandboxing of its own but adds no new code path that runs the
  sample either.

## Development

```
go test ./...                        # unit + integration (yara CLI on PATH is auto-detected)
go test -tags libyara ./...          # same suite against the in-process engine
go run ./toolsrc/fixturegen -out testdata/fixtures   # regenerate the corpus
```

The fixtures are byte-level fakes: valid PE structure plus the exact
string/marker patterns the suites key on - no real malware, no
executable code. `testdata/fixtures/MANIFEST.csv` pins their SHA-256s.

## License

KillStealers code: MIT (see LICENSE). YARA rules in `rules/` keep their
original authorship headers; adapted public rules are attributed in
RULES_SOURCES.md under their upstream licenses (DRL 1.1 / BSD-2).
