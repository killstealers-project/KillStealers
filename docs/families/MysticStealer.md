# Mystic Stealer

## 1. Family overview

Mystic Stealer is an info-stealer-as-a-service that surfaced in March 2023
and was first advertised on underground forums in late April 2023 (WWH-Club
and BHF as "MysticStealer", later XSS), rented at $150/month with a Telegram
presence (@mysticstealer). The client is written in C and the Django-based
control panel in Python. It steals credentials, cookies, autofill and
history from nearly 40 browsers, targets 70+ browser extensions (including
2FA helpers) plus cryptocurrency wallets, Steam and Telegram, and — unlike
most stealers — parses none of it locally: harvested blobs are exfiltrated
raw and parsed server-side, keeping the client small. A May 2023 v1.2
update added loader functionality (downloading and executing additional
payloads) and persistence.

Anti-analysis is a selling point: the seller advertises a "morpher" that
regenerates each build (per Zscaler/InQuest ThreatLabz research of June
2023, polymorphic ADVobfuscator-style string obfuscation, hash-based
import resolution with runtime-computed constants, binary expiry epochs
and Pafish-derived CPUID anti-VM). The client speaks a custom binary
protocol over TCP: a constant hello (0x946F19B5), a 256-byte RC4 session
key from the server, then RC4-encrypted packets, with the feature
configuration delivered by the C2 at run time. Observed C2 ports cluster
at 15555, 15556 and 13219/tcp.

## 2. Kit provenance

v0.3.5 corpus (6 samples, delivered as sha256-named AES zips, password
`infected`):

| sha256 (prefix) | form | notes |
|---|---|---|
| `47439044…` | morphed MSVC x86 C build (2023-03-18) | PDB `G:\Projects\stealer\oGnSUE7arNOZser\tmp_compiler\output.pdb`; zlib 1.2.13 + SQLite embedded |
| `224cb722…` | morphed MSVC x86 C build (2023-09-09) | modified-XTEA C2 blob; C2 recovered |
| `9bdb5190…` | MSVC debug build (2023-09-09, same day) | PDB `C:\Users\scammymamont\source\repos\Project7\Debug\Project7.pdb` |
| `07b63c04…` / `16861f79…` | MinGW-w64 GCC 13.2 x64 builds (2023-11) | DWARF sections intact, `project.cpp`, encrypted `.data` table |
| `b21e7466…` | IExpress SFX delivery wrapper (2022-05 stub) | payloads `1Sd13MT2.exe` / `7Sf8iL96.exe` |

The morpher's per-build random project directories (`oGnSUE7arNOZser`,
`tmp_compiler`) and the same-day release/debug build pair corroborate the
compile-per-order model. The IExpress packager that produced the SFX
deliberately corrupts the CAB header (cFolders/cFiles fields mutated) and
is shared with the Oksi campaign corpus — the same packager signature
appears in both families' SFX samples.

## 3. Technical analysis (100% static, byte-verified)

**Morphed-build string protection.** Every build embeds its strings as
inline-built byte tables decrypted by tight per-string loops:
`mov al,[base+idx+disp] ; add|xor|sub al,imm8 ; mov [base+idx+disp2],al ;
inc ecx ; cmp ecx,LEN ; jl`. The operation and key rotate per string and
per build (corpus examples: +0x76, xor 0x1f, add 0x3b, sub 0x0a, xor 0xa1).
Replaying the loops over the preceding `mov [ebp+disp],imm32` stores
recovers the plaintext; corpus recoveries include `encrypted_key`,
`SQLite format 3`, zlib `1.2.13`, `..\stealer\chromiumbrowsers.cpp`,
`HandleChromiumBrowsers`, `Gonna grab telegrab` and
`There's shellcode to launch. Gonna load it` — the loader-era strings of
the v1.2+ generation.

**The C2 endpoint storage (Sept-2023 generation).** The C2 URL is stored
as a 3–4 XTEA-block blob (24/32 bytes, NUL-terminated ASCII) encrypted
with a **modified XTEA**: 32 rounds, `sum` seeded `0xC6EF3720` and stepped
by `0x9E3779B9` (encoded in the code as `lea reg,[reg+0x61C88647]`), with
four per-build 32-bit constants replacing the key schedule and no `+v0`
term:

```
v1 -= ((v0<<4)+K0) ^ ((v0>>5)+K1) ^ (sum+v0)
v0 -= ((v1<<4)+K2) ^ ((v1>>5)+K3) ^ (sum+v1)     // K3 subtracted in this build
```

The round code leaves the constants as immediates next to the shift pair
(`shl r32,4 / shr r32,5`), so both the key material and the blob are
statically recoverable. Byte-verified on `224cb722…`: constants
`{0x3d7965ba, 0x38dbbd97, 0x45c6f3ac, -0x065f1070}` decrypt the 24-byte
blob at `.rdata` VA `0x420eb0` to `http://138.201.200.124` (Hetzner range
— consistent with the Zscaler/InQuest infrastructure census). The wrapper
writes the plaintext into a 0x18/0x20-byte buffer and NUL-terminates it,
i.e. the decrypted value is a plain C-string URL, not an IP/port array.

**Protocol.** Per the Zscaler/InQuest research ( corroborated by the
corpus): hello magic `0x946F19B5`, 256-byte RC4 session key from the C2,
RC4-encrypted `SOFTWARE\Microsoft\Cryptography\MachineGuid` check-in,
big-endian length-prefixed packets, on-the-fly exfiltration without disk
writes, and a binary feature-configuration response. The configuration is
therefore **not present in the binary**. Binary-expiry epoch comparisons
and Pafish-derived CPUID vendor checks (`VMwareVMware`, `VBoxVBoxVBox`,
`XenVMMXenVMM`, `KVMKVMKVM`, `Microsoft Hv`, `prl hyperv`) are compiled in
some builds (the March corpus build carries the vendor strings literally).

**The MinGW x64 generation (Nov 2023).** Two x64 builds compiled with
MinGW-w64 GCC 13.2 (MSYS2 UCRT64) keep their DWARF debug sections
(`/4`…`/113` long-name COFF sections, `.file`/`crtexe.c` COFF overlay)
with `project.cpp` as the sole user translation unit. `.data` begins with
an offset/length table followed by a ~190 KB high-entropy blob (uniformly
>7.5 entropy) — the loader-generation payload container. Not decrypted
this round (see §8).

## 4. YARA suite (rules/mysticstealer_suite.yar)

- `MysticStealer_Suite` (weight 3, high): the morpher PDB path regex
  (`G:\Projects\stealer\<rand>\…`), the modified-XTEA round signature
  (`C1 E1 04 C1 E8 05 81 C1 …` plus the `0x61C88647` delta update), the
  stack-string loop census (three op-code variants together), the corpus
  debug-companion anchors (`scammymamont` + `source\repos\`) and the
  MinGW generation markers (GCC/MSYS2 producer + `project.cpp`).
- `MysticStealer_Suite_Support` (weight 1, low): the hello magic
  `0x946F19B5`, the Pafish-derived VM vendor strings, zlib/SQLite
  embeddings and the `..\stealer\*.cpp` source-path regex — context
  markers that never identify alone.

Validation: identification fires on 5/6 corpus builds; 0 fires on the
repo's own 3046-file corpus (extractors + tools + fixtures) and on all
cross-family negatives. The IExpress SFX wrapper fires nothing — by
design, since the packager is shared campaign tooling (see §8).

## 5. Extractor (toolsrc/mysticextractor)

Contract per EXTRACTOR_SPEC.md §3 (`MysticStealer_extractor_output.json`,
`KSEXTRACT:JSONFILE:` marker, exit 0 on completion). Pipeline:

1. **Anchors**: PDB regex, XTEA round scan, stack-string census (≥3),
   debug-build anchors, MinGW+DWARF generation, hello magic.
2. **C2 recovery (cryptographic)**: the XTEA constants are parsed
   straight from the round code (short-form `05/2D` and modrm `81 /0 /5`
   immediates, shift instructions skipped so displacement bytes are not
   misread); every file offset is then tried as a candidate blob — the
   first block must decrypt to `http` — and up to 4 blocks are decrypted
   to the NUL-terminated URL. A wrong constant assignment simply fails
   the gate.
3. **Stack strings**: the loops are located and replayed over the
   preceding immediate stores; printable results are surfaced (corpus:
   10+ per build incl. source paths and loader strings).
4. Forms and boundaries are reported (MinGW generation, SFX delivery
   names, VM string census, section census).

## 6. IOCs

- `http://138.201.200.124` — C2 recovered from the Sept-2023 build's
  XTEA blob (corpus).
- `G:\Projects\stealer\<random>\tmp_compiler\output.pdb` — morpher build
  provenance.
- `C:\Users\scammymamont\source\repos\Project7\Debug\Project7.pdb` — the
  corpus operator's debug companion build.
- `..\stealer\chromiumbrowsers.cpp`, `..\stealer\geckobrowsers.cpp` —
  source-tree paths (per-build).
- Observed wild C2 ports (research): 15555, 15556, 13219/tcp; hello magic
  `0x946F19B5`.

## 7. Validation record

`work/validations/mystic-stealer.json` — positives: 5/6 corpus builds
identified (C2 `http://138.201.200.124` + XTEA constant set on the
Sept-2023 build; stack strings on the March build; anchors on the debug
and MinGW builds). Negatives: the IExpress SFX wrapper (exit 0,
`identified:false`, documented boundary), the Oksi native core, the
Raccoon v2 .NET crypter, and the repo fixtures (ACR/Meta/RedLine) — all
exit 0, `identified:false`. YARA: suite fires as documented in §4; corpus
FP scan clean.

## 8. Limitations & known gaps

- The IExpress SFX wrapper carries no Mystic-specific static anchor (the
  packager is shared with the Oksi campaign); it is deliberately not
  claimed by the extractor or the weight-3 rule. The embedded CAB's
  header fields are deliberately corrupted (cFolders/cFiles mutated) and
  the wextract stub extracts via its own directive table; payload carve
  is out of scope this round.
- The March-2023 build's C2 is protected by the polymorphic stack-string
  system with a loop shape the current decoder does not cover; its
  config strings (zlib/SQLite markers) are recovered but the C2 itself
  was not. Documented, not worked around.
- The MinGW x64 generation's `.data` payload table (~190 KB,
  high-entropy) is surfaced but not decrypted.
- The full feature configuration is C2-delivered at run time by design
  (RC4 key exchange after the `0x946F19B5` hello) and is not present in
  any build's bytes.
