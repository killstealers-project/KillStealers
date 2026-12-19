# Rhadamanthys — family reference

Rhadamanthys is the longest-running top-tier MaaS infostealer: sold
since September 2022, professionally branded ("RHAD security" /
"Mythical Origin Labs", $299–$499/month tiers), built on the
Hidden Bee lineage of custom executable formats, and still current with
the 0.9.x generation (2025). Its ecosystem was disrupted in the May 2025
Operation Endgame wave. This round's material is a complete
2023-generation campaign chain from the public analysis corpus: the
AutoIt-compiled wrapper, the decompressed Stage-1 impostor build (a
"FlashDevelop 5.6.3.2" executable), and four in-memory artifacts of the
Stage-2 core. The whole C2 configuration lives behind a runtime-assembled
chain (FS block scatter -> XOR-LFSR package -> XS modules -> core RC4
decrypt) — the '!RHY' config magic appears in the shipped bytes only as a
parser cmp immediate, never as data, proven across every artifact. The
KillStealers extractor identifies all five statically verifiable forms and
documents that boundary honestly instead of guessing around it. Nothing
was ever executed.

## 1. Family overview

| | |
|---|---|
| Lineage | Rhadamanthys MaaS stealer (2022–2026; kingcrete2022 first advert; "RHAD security"/"Mythical Origin Labs" branding; May 2025 Operation Endgame disruption; SpyCloud Dec 2025 ecosystem analysis) |
| Versions covered | the 2023-generation chain (this corpus); the 0.9.x generation's static config format documented as future work |
| Language / runtime | native C++ x86/x64 (Stage-1 impostor PE + custom-format XS modules); AutoIt/.NET/native loader variants observed in the wild per public research |
| Packer | none on the core forms; delivery layer varies (this corpus: an AutoIt wrapper carrying an RC4+LZNT1 blob) |
| Config storage | fully runtime-assembled, non-plaintext: '!RHY'-keyed config decrypted by the core at startup; Stage-1 string table ASCII-encoded with per-call-site keys |
| Components | Stage-1 impostor PE -> FS package -> XS-format modules (LZSS + TEA/Camellia-CBC) -> Stage-2 core; embedded VFS (prepare.bin / dfdll.dll / unhook.bin / phexec.bin; KeePassHax + PowerShell Runtime C# modules; /extension/%08x.lua scripts; /etc/puk.key NIST P-256 public key) |
| Exfil | ECDH NIST P-256 channel (srand(time(0))-seeded keypair — the publicly documented brute-forceable flaw); early-gen C2 replies with a JPEG-wrapped payload (!Rex layer, '!HADES'-marked main module); stealer-log shape: flat systeminfo.txt opening IP:/Country: with the Rhadamanthys-only Wallpaper Hash: + MachineID: field pair |

Corpus (this round's material; sha256 prefixes):

| sample | size | form |
|---|---|---|
| `34b129b8…592a579` | 1422286 | AutoIt-compiled wrapper (the wild delivery form; 2010-era AutoIt stub) |
| `c75e2333…402602` | 506368 | Stage-1 native PE — the "FlashDevelop 5.6.3.2 (master#4366fc7add)" impostor, x86, PE-stamp 2023-05-13, imphash `ddda880c99c9e7c6df152cc9632d53d0` |
| `a65df859…9d24ed` | 432228 | the a3x bytecode blob (the compressed+encrypted payload inside the wrapper) |
| `324f8dff…4a5272` | 432228 | the RC4-decrypted, still-LZNT1 blob (the chain's intermediate) |
| `9ffe353d…684f1d` | 65536 | raw XS-format module dump (Stage-2, file+0 'XS' magic + PE32 nt_magic) |
| `5e52e460…439d7a` | 63488 | in-memory Stage-2 core reconstruction (.pe form) |
| `5502c0fe…22c1dbc` | 262144 | unpacked Stage-2 core shellcode (junk-mixed dump) |
| `f11eb84b…c56ed0b` | 516096 | Stage-1 mapped-image memory dump (the Organizations region) |
| `363ac886…e909df2` | 4128768 | process-region dump (no static anchors of this round's forms — an honest miss, see §8) |

Plus the analysis-only material: the corpus's AutoIt script chain
(obfuscated, string-decrypted and deobfuscated versions), the RC4 payload
decryptor sources (key `847461425732`, RC4 -> LZNT1), the 261-byte RC4
shellcode blobs extracted from the script, the Organizations database
dump, and the panel-side context of the leaked 2023 server build
(`alex14324/Rhadamanthys-Stealer`: the CentOS8 RPM panel, the
1.36 MB `blackips.xml` anti-analysis IP blocklist, the public_suffix
list).

## 2. Kit provenance

The corpus is a public research repo's full analysis set of one 2023
campaign (`unisira/rhadamanthys`), cross-referenced against the family's
public research record: Zscaler ThreatLabz (Feb 2023 — the loader chain:
Base32 `A-Z4-9=` init block, Q3VM virtualization, ROR-13 hashing, LZSS,
the RC4-decrypted loader config `struct { Magic; Flag; Key_Salt[0x10]; C2[] }`,
the 'RS' loader header, the JPEG-wrapped C2 delivery, the ECDH
srand flaw), Check Point Research / hasherezade (the "From Hidden Bee to
Rhadamanthys" custom-format lineage, the v0.5.0 deep dive, the 0.9.x
walkthrough with the XS1_B/XS2_B formats, the decode_name_B bit-field
import deobfuscator, the package decoder with the XOR-LFSR stream, the
mutex-seed/`XRHY` scheme, the `!RHY` -> `0xBEEF` magic change in 0.9.2),
ACCE/CipherTech (config crypto evolution: 2023 = custom `\*$` base64 +
RC4 + Rhadamanthys-XOR; 2024 = custom-alphabet base64 + ChaCha20 +
CBC-XOR; the TEA-CBC vs Camellia-CBC module split), GDATA (the native
loader's control-flow deobfuscation), Walmart Global Tech (the v0.6.0
automated config decryption), Recorded Future (the v0.7.0 AI/OCR
feature), CyStack (the 0.9.x log fingerprint shape), and the corpus's
own decryptor sources (the `847461425732` RC4 key and the LZNT1 stage).

The chain this corpus documents, end to end: the AutoIt wrapper extracts
and runs its a3x bytecode; the script carries the 261-byte RC4 shellcode
(x86 and x64 variants) and the compressed payload blob
(`$LHLNC = 0x901C742B…`, the a3x-compressed form); the payload is
RC4-decrypted with `847461425732` and LZNT1-decompressed
(`RtlDecompressBuffer`) into the Stage-1 "FlashDevelop" executable; the
Stage-1 assembles its FS package at runtime, unpacks the XS-format
Stage-2 modules, and the core decrypts the '!RHY' config in memory —
the dumps in this corpus are exactly the points where analysts froze
those stages.

## 3. Technical analysis

**Stage-1 encoded string table (the identification anchor).** The
impostor build keeps its entire string inventory as an ASCII-safe
encoded table: a contiguous 272 KB region at file+0x1000 (68 qualifying
4 KB blocks, 4130 NUL-separated runs, average run 64 bytes) in which
every byte is < 0x80 and ~41% of the content bytes are separators
(`.` ` ` `_` `-` `#` `&` `@`). Sample encoded runs:
`a l k_t9Yry.f vs_S3_P_Z.QgS_U_W_c d.W.2_J\.X.A.W.T: w vrn S u l.i W_LWR>_d`.
The per-run content is obfuscated with per-string key material at the
call sites (the public v0.5-era decoder: a 16-byte key, four
mix-key-rounds with the constant `0x3779E9B`, then XOR) — decoding
requires call-site key emulation, which is exactly what the public
flare-emu tooling does; it is not attempted by the static extractor.
The same table appears at a −0x400 shift in the mapped-image dump,
confirming it is the shipped .text content, not a runtime artifact.

**Stage-2 core anchors.** The in-memory core (.pe reconstruction and
the unpacked shellcode) carries the config-parser code as plaintext
byte patterns: `81 BD E4 FE FF FF 21 52 48 59` at core+0x6c5c and
`81 BD FC FE FF FF 21 52 48 59` at core+0x762b — two
`cmp dword [ebp−0x11C], '!RHY'` validation sites — plus the
`0x3779E9B` string-crypt constant at core+0x4019. The junk-mixed
shellcode dump carries a shifted `81 BD` window before the same magic.
The '!RHY' magic (0x59485221) has keyed the config since the family's
beginning; 0.9.2 (2025) replaced it with `0xBEEF`.

**XS custom-executable format.** The raw Stage-2 module dump begins
`58 53 0B 01` — the 'XS' magic with the PE optional-header magic
(0x10B) as the nt_magic field: the Hidden Bee lineage's reinvented PE
(relocations, custom import tables with bit-field-encoded DLL names and
checksum-resolved functions, sections with access rights — per the
public converter tooling). The 0.9.x generation (XS1_B) moved the
imp_key field and extended the XS2 import structures — the public
Check Point converter tracks both.

**Package layer.** The Stage-2 package layout (public 0.9-era decoder):
`{total_size, reserved, xor_key, dir_offset, data_offset, file_count,
blk_shift}` with chunk-scattered modules, checksum-keyed directory
entries, and a 16-bit XOR-LFSR stream (poly `0xB400`, byte-wise XOR with
the key LSB feeding the shift) — the "Rhadamanthys-XOR". The extractor
implements this scan for cross-generation dump artifacts; this
corpus's on-disk Stage-1 predates the contiguous-package layout (the
2023 loader builds its FS package from scattered stack blocks per the
ACCE research), so no package fires here — an honest null result.

**Honest boundary.** The '!RHY' config (C2 list, AES salt, flags, and
since 0.9 the 16-byte mutex seed hashed with `XRHY` into the
`MSCTF.Asm.{GUID}` mutex names) never appears as data in any shipped
artifact of this corpus: the magic exists only as the parser cmp
immediate. The chain that produces it (FS block scatter -> package ->
XS modules -> core RC4) is runtime-only. The 0.9.x generation DID move
the config to a static layered blob (custom-alphabet base64 ->
ChaCha20 with key+IV at the blob head -> CBC-XOR -> LZO; the expanded
struct: flags, aes_iv[16], mutex_seed[16], urls[256]) — recoverable
statically in principle, but validating that path needs a
current-generation corpus and is recorded as future work.

## 4. YARA suite (rules/rhadamanthys_suite.yar)

Three anchor classes, all byte-verified against this corpus:

* **Config-parser code** — `{81 BD [2-4] 21 52 48 59}` and the `81 3D`
  mem form: the '!RHY' cmp sites (the [2-4] window covers both the
  strict core sites and the junk-mixed shellcode dump's shifted copy).
* **XS module header** — `{58 53 (0B 01|0B 02)}` at file offset 0: the
  raw XS module form.
* **Stage-1 impostor build** — three 74–82-byte encoded-string-table
  literals (at build+0x1018/+0x10a0/+0x4a0; identical at −0x400 in the
  mapped-image dump) plus the `0x3779E9B` string-crypt constant.

Validation: 5/5 identification fires on the corpus forms; zero fires on
the repo's own corpus (222 extractors + 2802 tools files + 14
testdata fixtures + 3 sample_tests), the 31-file honeypot payload
corpus, and the Lumma/RisePro/StealC round corpora. The all-suites scan
(117 pre-existing rule files x the 5 new samples) fires only the
Rhadamanthys suite — zero cross-family hits. Scope note: the
encoded-string literals are expected to be template-stable per kit
generation (the Stage-1 build ships compiled from the vendor kit), but
this round's corpus contains one Stage-1 build, so cross-build
verification is pending further samples — the config-parser and XS
anchors are generation-spanning by construction.

## 5. Extractor (toolsrc/rhadamanthysextractor)

Identification is structural and form-based; the five forms map to
the artifacts analysts actually hold:

| form | gate |
|---|---|
| `stage1-native` | PE + the block-density encoded string table (68-block region: per 4 KB block — zero high bytes, <= 32 control bytes, separator-ratio 0.30..0.65, >= 24 runs of average length >= 6; a fingerprint that rejects x86/x64 code, UTF-16 text (average run 1) and plain English string pools (separator-ratio < 0.2)) |
| `stage1-image-dump` | the same cluster in a non-PE memory dump (the mapped impostor image) |
| `core-dump-pe` | PE + >= 1 '!RHY' cmp site |
| `core-shellcode` | non-PE + >= 1 '!RHY' cmp site |
| `xs-module-raw` | file+0 'XS' magic + PE nt_magic |

Outputs in `Rhadamanthys_extractor_output.json`: the form list; the
string-table measurement (blocks, runs, bytes, separator ratio,
average run, bounded encoded samples — not decoded); the '!RHY'
parser sites and `0x3779E9B` constant offsets; the XS header fields;
the Stage-2 package scan result (strictly validated, cross-generation);
and the impostor version-block identity (this corpus:
`FileDescription: FlashDevelop`, `ProductName: FlashDevelop 5.6.3.2
(master#4366fc7add)`) — reported as campaign context, never as
identification, since the impostor identity is operator-chosen.

## 6. IOCs

This round's corpus carries no statically recoverable C2 (see §3
boundary). The campaign context recovered per build: the impostor
identity (`impostor_file_description=FlashDevelop` in `iocs.other`)
and the encoded-table fingerprint. The family's public early-gen
network indicators (Zscaler research, shape
`hxxp://<ip>/blob/<name>.png` JPEG-wrapped payload paths) and the
`catalog.s download.windowsupdate.com` Host-header masquerade are
documented for triage context; no live C2 is claimed from this corpus.

## 7. Validation record

Extractor (v1.0.0, linux-amd64 + .exe, go1.24.5 `-trimpath -ldflags -s -w`):

| set | n | identified | exit | max time |
|---|---|---|---|---|
| corpus forms (Stage-1 PE, XS dump, core .pe, core shellcode, mapped-image dump) | 5 | 5 (correct form attribution, values above) | 0 | 0.02 s |
| repo fixtures (`testdata/fixtures/*.bin`) | 14 | 0 | 0 | 0.06 s |
| repo `sample_tests` | 3 | 0 | 0 | 0.03 s |
| repo `extractors/` | 222 | 0 | 0 | 0.09 s |
| honeypot payload corpus (unsorted exes) | 31 | 0 | 0 | 0.41 s |
| Lumma round corpus | 7 | 0 | 0 | 0.50 s |
| RisePro round build | 1 | 0 | 0 | 0.17 s |
| StealC round (templates + operator test builds) | 4 | 0 | 0 | 0.02 s |

YARA: `rhadamanthys_suite.yar` compiles clean with the bundled
`tools/yarac --fail-on-warnings`; fires 5/5 on the corpus, 0 on the
full matrix above plus the repo's own corpus. The 17k
Ultimate-Stealer-Collection matrix was not re-run for this addition
(same documented deviation as v0.3.1/v0.3.2 — the anchors are code-site
immediates, format magics and multi-KB string-table literals that
cannot appear in the other families' material by construction).

## 8. Limitations & known gaps

* The C2 configuration of this generation is runtime-assembled and not
  statically recoverable — documented, not worked around. The public
  tooling boundary (Check Point's format converter, hasherezade's
  decoders, GDATA's deobfuscator, the flare-emu string decryptors)
  targets memory dumps and emulation; that is the same boundary hit
  here.
* The 0.9.x (2025) static config format (custom base64 -> ChaCha20 ->
  CBC-XOR -> LZO, `!RHY`/`0xBEEF` magic) is fully documented from public
  research but not implemented: no current-generation corpus was
  available to validate against (the Ultimate-Stealer-Collection and
  the public zoos carry no Rhadamanthys; MalwareBazaar access is
  credential-gated). This is the family's highest-value future work.
* The AutoIt-compiled delivery wrapper (the wild form) is not
  identified: the Rhadamanthys material inside it is compressed inside
  a3x bytecode (RC4 key `847461425732` + LZNT1 per this corpus's
  decryptor sources — reproduced only with the corpus's own
  extracted artifacts). Unpacking AutoIt bytecode is out of this
  extractor's scope; the decompressed Stage-1 it produces is the
  identified form.
* The 4 MB process-region dump carries none of the five forms' anchors
  (an honest miss, recorded); the a3x and still-compressed blobs are
  intermediates, not identification targets.
* The Stage-1 encoded-string literals are verified against one build;
  cross-build stability is inferred from kit-generation behavior, not
  yet proven on a second sample.
