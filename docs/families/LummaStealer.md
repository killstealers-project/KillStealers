# Lumma Stealer — family reference

Lumma Stealer (LummaC2) is the flagship MaaS infostealer of the "Lumma"
developer-tracked actor: advertised 2022, dominant through 2024–2026,
C2 infrastructure seized in the Microsoft-led May 2025 action and further
disrupted through 2026. This round's material is the R00-K
recovery corpus of a 2026 crypter-packed delivery chain: the shipped
18.4 MB crypter form, the memory-recovered native core (344 KB), two
debugger-patched core copies, a patched crypter and a 4 KB shellcode
loader stage. The KillStealers extractor identifies both forms — the core
via its runtime-hash string store, the crypter via the API-hash loader
constants and the 245-name decoy export-name table — and recovers the
core's static request identifiers (the per-build request uid and campaign
id that every exfil POST carries). The 2026 generation hands the C2 to the
core at runtime through the crypter's config/key buffer; that boundary is
documented, not guessed around. Nothing was ever executed.

## 1. Family overview

| | |
|---|---|
| Lineage | Lumma Stealer / LummaC2 (MaaS; Microsoft Threat Intelligence actor attribution, May 2025 C2 seizure; 2026 disruption coverage) |
| Versions covered | 2026-generation crypter chain (core compiled 2026-04-30, crypter 2026-05-03 by PE timestamp) |
| Language / runtime | native C/C++ x86; memory-resident reflective stages; no .NET |
| Packer | custom crypter (17.2 MB ent>7.9 `.rsrc` blob + 362 KB ent>7.9 `.data`); earlier generations also seen in UPX/NSIS/crypter chains per public reporting |
| Components | crypter-packed delivery form + native core (recovered stage) + 4 KB shellcode loader stage (non-PE) |
| Exfil | WinHTTP POST to `<c2>/main`, `uid=<request_uid>&cid=<campaign_id>` (runtime C2; source-research captured `genusgq.best:80`) |

Corpus (this round's material; sha256 prefixes):

| sample | size | arch | role |
|---|---|---|---|
| `e7fb2837…84cbe` | 18435584 | x86 | crypter-packed delivery form (as shipped) |
| `7837bd78…b329a` | 18435584 | x86 | same, anti-debug-patched by the source research |
| `1ec23927…a9b8` | 344064 | x86 imphash `723e777b1dee1682594ed1ce566ddb93` | native core (recovered stage) |
| `16c3d7ab…7816` | 344064 | x86 | core, patched copy 2 |
| `27605d75…8d76` | 344064 | x86 | core, anti-debug-patched copy |
| `5e9c0e0e…4d13` | 4096 | shellcode | loader stage (non-PE; excluded from PE analysis) |

## 2. Kit provenance

Pulled 2026-12-17 from `github.com/R00-K/Lumma-MultiStage-Malware-Analysis`
("comprehensive reverse engineering and dynamic analysis of a protected
multi-stage Windows malware sample associated with the Lumma malware
family") — a research corpus that ships the original crypter sample, the
stages recovered from memory under debugging, and the writeups (`ReadMe.md`,
`docs/`, the PDF report). Public research trail used for context (never
for identification): Microsoft Threat Intelligence's May 2025 Lumma
takedown coverage; esentire's ChaCha20 config-decryption research (earlier
self-contained generations); tan2pow16's AGPLv3 Lumma C2 extractor
(documenting the earlier generations' v1 XOR-base64 / v2 ChaCha20 C2
arrays); Trellix's 2024 deep dive (runtime string decryption, API hashing,
hardcoded sandbox-DLL hash checks in `.rdata`). Cross-check: the corpus's
recovered `uid`/`cid` pair (224a02cd…, 0d5b0d6e…) matches the request
parameters the source research captured leaving the analysis host — the
extractor's static recovery and the dynamic record agree.

## 3. Technical analysis

**Core form — the runtime-hash string store (the family signature).**
The 2026 core keeps its strings in cleartext for runtime hashing: a
byte-pair hex table `000102…1F` (file+0x4c9e1), the base-36 alphabet
`0123456789ABC…` (file+0x4cc58, the uid/HWIID construction), a 32-name
dynamic-resolution API cluster (file+0x4ceea+: GDI screenshot set
`BitBlt`/`CreateCompatibleBitmap`/`CreateCompatibleDC`/`CreateDIBSection`/
`GetObjectW`/`SelectObject`, clipboard set `OpenClipboard`/
`GetClipboardData`, COM set `CoCreateInstance`/`CoInitializeSecurity`/
`CoSetProxyBlanket`, disk set `GetDiskFreeSpaceA/ExA`, plus
`SHGetFileInfoW`, `CreateThread`, `ExitProcess` …) and the two 32-hex
literals: request uid `224a02cd4db4c27f37230f0a4080fcb3` (file+0x4cc7d)
and campaign id `0d5b0d6e95037f7d0d4d809554f3b6d0` (file+0x4ccce) —
exactly the `uid=`/`cid=` values of the captured exfil request.

**The C2 boundary — proven, not assumed.** `genusgq.best` is absent from
the core in every recoverable encoding: plain, UTF-16LE and
repeating-key-XOR (key length ≤15) crib hunts over the core all return
zero hits. The C2 travels the other path the source research documents:
the crypter decrypts its config/key buffer at runtime and the reflective
loader hands it to the core, which then `WinHttpConnect`s
`L"genusgq.best":80` and POSTs `/main` with `uid`/`cid` forms. The
statically extractable part of that exchange is the uid/cid pair — which
is what the extractor recovers.

**Crypter form anatomy.** The shipped sample is a 18.4 MB x86 PE
(`.text` 104 KB, `.rdata` 10.5 KB, `.data` 362 KB @ entropy 7.98,
`.rsrc` 17.2 MB @ entropy 8.0) named `App.exe` internally. It carries
the API-hash loader constants as dwords — `0x1BC2C88A` (VirtualAlloc,
file+0x19c10/0x1a196/0x1a2d2), `0x5337DD3C` (VirtualProtect,
file+0x19c56/…), `0xFD08D565` (VirtualFree, file+0x1a1b2/…) — and a
245-name decoy export-name table (`_AcceptDispatcher@12` at file+0x1b3ca,
`CacheBindConfig`, `ArchiveCorrectSetting`, `AcceptVerifier`,
`_CertificateInitialize@0`, …): plausible-but-fake stdcall-style names
generated around the real loader code. The 4 KB shellcode stage builds
`ntdll.dll` as a stack string from word immediates (`55 8B EC 81 EC 3C
01 00 00 B8 6E 00 00 00 66 89 85 70 FF FF FF B9 74 00 00 00 …`) — the
hash-resolution bootstrap.

**Anti-analysis** (source research, requires the runtime we don't have):
locale filtering (Russian/Belarusian environments), timing-based sandbox
checks, anti-debugging — the corpus ships anti-debug-patched binaries
because the originals would not survive the researchers' own analysis.

## 4. YARA suite (rules/lummastealer_suite.yar)

| rule | weight | anchors |
|---|---|---|
| `LummaStealer_Suite` | 3 (high) | core: `$hex` byte-pair hex table · `$b36` base-36 alphabet · 8-of-10 `$api*` cluster. crypter: 2-of-3 `$ha/$hb/$hc` API-hash dwords · 2-of-3 `$dec*` decoy names |
| `LummaStealer_Suite_Support` | 1 (low) | single API-hash dword · single decoy names · bare base-36 alphabet · `App.exe` |

Lineage notes: the single API-hash dwords, the base-36 alphabet and the
decoy-name style are shared-primitive markers and identify nothing alone
(the hex/base-36 tables ship with any encoder of that class — they only
count inside the weight-3 combination). One documented cross-family
observation: the pre-existing weight-1 `AuraStealer_Mutex_Prng` rule
(Mersenne Twister constants — the MSVC CRT `rand()` tables) fires on the
core; Lumma's identification anchor is weight 3 vs that rule's 1, so the
family score is unambiguous (3 vs 1) and no demotion is required — the
fire is recorded here per the FP-record convention. The full 17k-file
Ultimate-Stealer-Collection matrix was not re-run for this addition; the
FP scope is the repo's own corpus (0 fires — see §7) plus the
by-construction uniqueness of the anchor combinations.

## 5. Extractor (toolsrc/lummaextractor)

**Identifies** a PE as Lumma via the core anchor triad (hex-pair table +
base-36 alphabet + ≥14 of the 32-name API cluster) or the crypter anchor
pair (≥2 of 3 API-hash dwords + decoy table).

**Extracts, 100% statically:** from the core — the two 32-hex request
literals in `.rdata` order (first = request uid, second = campaign id;
order verified against the captured request pair), the API-name
inventory, the alphabets, the section census and the full short-string
inventory of the core's tiny `.rdata`. From the crypter form — the
identification anchors themselves (hash-dword hits, decoy-name count,
module name) plus the section census; its payload/config is runtime-
decrypted and honestly reported as not statically recoverable.

**JSON output shape** (per the EXTRACTOR_SPEC envelope):
`config.request_uid`, `config.campaign_id`, `config.hex32_literals`,
`config.api_cluster_hits`, `config.api_inventory`,
`config.decoy_export_names`, `config.sections`, `config.strings_sample`,
`iocs.other[]` (`uid=…`, `cid=…`); `variant` distinguishes
`native core (recovered stage; 2026 generation)` and
`crypter-packed delivery form`.

## 6. IOCs

| value | source | notes |
|---|---|---|
| `uid=224a02cd4db4c27f37230f0a40f0fcb3` → `224a02cd4db4c27f37230f0a4080fcb3` | all three core copies (static) | per-build request uid of the exfil POST |
| `cid=0d5b0d6e95037f7d0d4d809554f3b6d0` | all three core copies (static) | campaign id — the operator-side tracking identifier |
| `genusgq.best:80` POST `/main` | source research (dynamic; attributed) | the runtime-delivered C2 — NOT present in the sample bytes; see §3 |
| `App.exe` | crypter form | internal module name |
| 245 decoy export names | crypter form, file+0x1b3ca+ | loader decoy table (e.g. `_AcceptDispatcher@12`, `CacheBindConfig`) |

## 7. Validation record

From `work/validations/lumma-stealer.json` (full detail): the shipped
`extractors/LummaStealer` Linux binary was run against the whole corpus —
3/3 core forms identified with the identical uid/cid pair recovered from
each (`224a02cd…` + `0d5b0d6e…`); 2/2 crypter forms identified as the
crypter-packed delivery form (config honestly absent); the 4 KB shellcode
loader is not a PE — exit 0, `identified:false`. Negative controls: the
14-fixture synthetic corpus, the 24-file honeypot payload corpus and both
RisePro builds of this round — all exit 0, `identified:false`. YARA: the
suite compiles clean with the bundled yarac; identification fires on 5/5
PE corpus files, the support rule additionally on the crypter forms, and
both fire zero times on the repo's own 237-file corpus (216 extractor
binaries + tools + fixtures + sample_tests) and zero times cross-family
on the RisePro builds and the honeypot corpus. Cross-family scan of all
existing family suites against this corpus: one documented weight-1 fire
(AuraStealer_Mutex_Prng, §4).

## 8. Limitations & known gaps

- The 2026-generation C2 is runtime-delivered (crypter config/key buffer
  → reflective loader → core): the C2 is provably absent from the core
  bytes (§3) and the crypter's blobs are custom-encrypted — no static
  C2 extraction for this generation. The extractor surfaces the static
  part of the exchange (uid/cid) and documents the boundary.
- Earlier self-contained generations (XOR-base64 v1 / ChaCha20 v2 C2
  arrays — tan2pow16's documented scheme) are NOT part of this corpus;
  the suite was not validated against them (documented, not claimed).
- The bulk config keys of other crypter builds will differ per operator;
  only the loader hash-dword trio and decoy-table style are claimed as
  crypter-form anchors, at identification weight.
- The core corpus is one build (three patched copies share all config
  bytes); the anchor triad is by-construction structural, but per-build
  variance of later cores is untested.
- The VMP form of the RisePro round's corpus and the zoo loaders do not
  fire the Lumma suite (checked); commercial-protector Lumma forms were
  not available and are unclaimed.
