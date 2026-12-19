# FormBook / XLoader — family reference

FormBook is the form-grabbing infostealer MaaS sold since 2016, rebranded
XLoader in 2020, under continuous development ever since (the current 8.x
generation — Zscaler ThreatLabz documents v8.7 with egg-based function
obfuscation since 8.1 and a 65-decoy-C2 network scheme). This round's
material is a complete 2020–2023 Windows delivery chain from public research
corpora: the Delphi installer generation (the core split across a run of
fake bitmap resources), and the 2022-12 ConfuserEx .NET dropper chain whose
dropped artifact is the classic **native core envelope** — the one-section,
zero-import, uniformly-encrypted self-decrypting payload. The extractor
identifies both forms, inventories the installer's chunk train, and proves
the envelope boundary on the bytes; the unpacked-core config path (the
publicly documented stack-VM + double-SHA1-key RC4 chain) is referenced as
the follow-on. Nothing was ever executed.

## 1. Family overview

| | |
|---|---|
| Lineage | FormBook (2016–2020) → XLoader (2020–2026, same codebase; macOS sibling out of scope for this PE pipeline); current generation 8.x |
| Versions covered | the classic native core envelope generation (2022-12 corpus core) + the Delphi installer delivery form (2020 corpus sample) |
| Language / runtime | native C/ASM core; Delphi installer; .NET (ConfuserEx) dropper stage |
| Packer | own envelope: single .text section, whole-section encryption, runtime self-decrypt; installer carries the core as 35 fake bitmap resources |
| Config storage | encrypted, non-plaintext: behind the envelope — per the public unpacked-core analyses (JPCERTCC MalConfScan, tildedennis): RC4 keys and config/string buffers located by in-binary code patterns, strings VM-decoded (stack "autocode" machine), C2 URIs double-RC4'd with SHA1-derived keys |
| Components | native core (stealer: browser/FTP/mail credential theft, form grabbing, keylogging) + delivery wrappers (installer/dropper) + PHP gate panels (not in this corpus) |
| Exfil | HTTP POST to gate URLs with per-campaign paths (8.x: RC4 layered, SHA1-of-C2-URL keyed, `XLNG` magic, `PKT2` beacons, decoy C2 rotation — Zscaler ThreatLabz 8.7 analysis) |

Corpus (this round's material; sha256):

| sample | size | role |
|---|---|---|
| `b721bab0bd5320bc77d0ffc8a747f342cfe8ab1654a69816b3efd0fe021ffe99` | 734 720 | 2020-03 Delphi installer (jstrosch corpus, Cuckoo-documented Formbook activity) |
| `1e76071fd87642e4070b75b2f542d65d304dcbb8482e795610bd53b34c54bcb8` | 266 752 | 2022-12 .NET (ConfuserEx) dropper — the chain's first stage |
| `f328956f7b216d4a61c8f0a71ff930f498bc5aedbeb3d4542d779e42df810d1f` | 250 880 | cleaned .NET stage (chain intermediate) |
| `d0b843d438fa30a32980d2a153c93a99461476e07562a215fd8e44426f5f2f58` | 189 440 | **the dropped native core envelope** (this round's extractor target) |
| `535d92c4a194c64723fdf9b7279f033085c0861d93b9f43747320759fd172afc` | 376 832 | VB6 loader form (darama22/Cybersight corpus; identification-weak, documented in §8) |
| `d5558cd4…` | 413 869 | Android XLoader APK (same corpus folder; out of scope for the PE pipeline, documented for completeness) |

## 2. Kit provenance

All samples come from public research corpora with permissive access and
are referenced by hash only — nothing is redistributed in this repo: the
2020 installer and the 2022-12 triad (`formbook.bin` → `formbook.cleaned.bin`
→ `formbook_dropped.bin`, the MalwareBazaar-anchored dnSpyEx tutorial
corpus) from `jstrosch/malware-samples` (password-protected archives,
password `infected`), and the VB6 loader + the Android APK from the
`darama22/Malware-Research-Hub` / `Cybersight-Security/Malware-Samples`
mirror. The unpacked-core algorithm references are the public JPCERTCC
MalConfScan and tildedennis/malware implementations (attribution in
`docs/RULES_SOURCES.md`), and the 8.x-generation protocol facts are from the
Zscaler ThreatLabz v8.7 write-up.

## 3. Technical analysis

**The native core envelope** (byte-verified on `d0b843d4…`):

- PE32 i386 native, **single `.text` section** (v 0x2d138 / r 0x2d200),
  entry point inside the section (rva 0x12b0);
- **zero imports** (no import directory at all — dynamic resolution after
  self-decrypt);
- the whole section is encrypted: entropy 8.00 overall and **≥ 7.2 in every
  8 KB block** (uniform, no plaintext stub island);
- a **512-byte all-zero overlay** rounds the file (0x2e200..0x2e400);
- the JPCERTCC MalConfScan config-location patterns (`83 C4 0C 6A 14 E8 …`,
  `6A 00 50 C6 85 …`, `68 ?? ?? 00 00 8D ?? ?? ?? 00 00 E8`) are **absent
  from the bytes** — the config only exists in the runtime-decrypted image.

**The envelope boundary, proven.** The six structural traits above are
checked as a 6-point score in the extractor (this corpus core scores 6/6).
The stub self-decrypts at runtime; statically the bytes carry no config, no
C2, no strings — only the encrypted image. The follow-on for an
unpacked/memory-dumped core is the public chain: the config/strings/hashes
buffers located by the MalConfScan patterns, layer-1 VM decoding (the
function-prologue-aware stack machine), then the SHA1-derived-key RC4
layers (C2 URIs: `RC4(rc4_key2, RC4(rc4_key1, x))` with byte-reverted SHA1
key derivations). This round deliberately stops at the proven boundary and
references that path.

**The Delphi installer form** (byte-verified on `b721bab0…`):

- Delphi RTL dropper (8 sections; `SOFTWARE\Borland\Delphi\RTL`,
  `Software\Borland\Locales`, `This program must be run under Win32`);
- resource-API import cluster: `FindResourceA`, `LoadResource`,
  `LockResource`, `SizeofResource`, `EnumResourceNamesA`, `EndUpdateResourceA`;
- the payload container: a contiguous run of **35 fake bitmap resources of
  constant 5 660-byte size, IDs 264–298** (resource-tree walk, spacing
  0x161C, chunk entropies ≈ 7.3, total 198 100 bytes ≈ a FormBook core);
  the chunks are not valid `BITMAPINFOHEADER` data (biSize fields are
  ciphertext) — they are the encrypted, split core. No trivial decode
  (single-byte XOR/ADD for MZ, embedded-PE scan) recovers them; the
  installer assembles and decrypts the train at runtime.

**The 2022-12 chain.** `formbook.bin` (x64 .NET, ConfuserEx —
`ConfusedByAttribute`, invisible-Unicode type names, .text entropy 7.88) →
writes the native core envelope. The ConfuserEx stage is the repo's generic
layer's business (rules/generic + the CE2 unpacker mapping), not this
family suite's.

## 4. YARA suite (rules/formbookxloader_suite.yar)

- `FormBookXLoader_Suite` (weight 3), two disjuncts:
  - `FormBookEnvelope` — PE32 i386, 1 section, 0 imports,
    `math.entropy(section) >= 7.3`, overlay 128..2048 B starting with zeros,
    and the unpacked-core anchors ABSENT (the negative proof);
  - `FormBookInstaller` — 2-of-3 Delphi markers + 4-of-5 resource-API
    cluster + the corpus build's chunk-train signature (`1C 16 00 00`
    size-field ≥ 30 occurrences across the resource data entries).
- `FormBookXLoader_Suite_Support` (weight 1): the public unpacked-core
  anchors (`83 C4 0C 6A 14 E8`, `6A 00 50 C6 85`), the 8.x-generation
  magics (`XLNG`, `PKT2` — Zscaler-documented), and the generic
  `ConfusedByAttribute` chain marker (context only).
- Validation: identification fires 2/2 on the corpus forms (dropped core,
  installer); **0 fires on the repo's own corpus** (extractors + tools +
  fixtures) and on the negative corpus (AgentTesla theZoo build, the .NET
  chain stages, the VB6 loader). FP scope documented: the full 17k
  collection matrix was not re-run for this single addition; the envelope
  disjunct's trait set (zero imports + single section + uniform entropy +
  zero overlay) was additionally checked against the repo's native corpus.

## 5. Extractor (toolsrc/formbookxloaderextractor)

Ships as `extractors/FormBookXLoader` + `.exe`. Two identification paths:
the envelope (6-point structural score, ≥5 required, with the config-pattern
absence as one of the points) and the installer (≥20-member
constant-size contiguous-ID resource-chunk train + Delphi cluster). Output:
envelope metrics (section/entropy/uniformity/import/overlay traits, pattern
absence) or the full chunk inventory (IDs, offsets, sizes, per-chunk
entropy) with the concatenated container dumped as an artifact for
follow-on analysis. Exit 0 with `identified:false` on everything else.

## 6. IOCs

From this corpus (per-campaign values, not family constants):

- 2022-12 core envelope sha256 `d0b843d4…426f5f2a` (dropped by dropper
  `1e76071f…`, MalwareBazaar-anchored)
- 2020 installer chunk train: 35 resources × 5 660 B, IDs 264–298 (the
  container artifact's hash is recorded per-run in the JSON output)
- no C2/gate values are statically present in either form (see §3 boundary)

## 7. Validation record

`work/validations/formbookxloader-chain.json` (committed this round):

- positive: dropped core — `identified:true`, envelope score 6/6; installer
  — `identified:true`, 35 chunks × 5 660 B inventoried, container artifact
  written (198 100 B);
- negative: 10 repo fixtures, the AgentTesla theZoo build, the .NET chain
  stages (dropper + cleaned), the VB6 loader, clean binaries — all exit 0,
  `identified:false`;
- YARA: `FormBookXLoader_Suite` 2/2 positives, 0 on the repo corpus and the
  negative set.

## 8. Limitations & known gaps

- The envelope's self-decryption is not emulated (that is the pipeline's
  stated safety boundary: no execution/emulation of the sample); the config
  extraction path documented in §3 applies to an unpacked or memory-dumped
  core and is referenced, not reimplemented, this round.
- The installer's chunk-train decryption (Delphi runtime) is not statically
  recovered; the container is dumped as the artifact for follow-on work.
- The VB6 loader form is corpus-documented but carries no
  family-unique static anchor (VB6 + resource APIs is generic); it is not
  an identification gate.
- The 8.x generation (2024–2026 chains: egg/marker-region crypters, the
  stego-loader chains analyzed publicly by zv9uvr and Weirdlogic) is not
  part of this corpus; its published constants live in the supporting rule
  and the doc references for context.
- One Android XLoader sample shares the corpus folder; out of scope for
  this PE pipeline (documented for completeness).
