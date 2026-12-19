# Agent Tesla — family reference

Agent Tesla is the longest-running .NET infostealer/keylogger family (in
operation since 2014, consistently among the most-submitted families on
public repositories). This round's material is the canonical theZoo corpus
build of the classic **VB.NET crypter delivery form**: a `My.*`-namespace
stub whose entire string surface — including the reflection bootstrap that
loads the real payload — is protected by a late-bound RC4 chain. The
KillStealers extractor statically recovers the whole crypter layer: the
per-build RC4 master-key table (built element-by-element from 185 inline IL
constants), every call-site ciphertext with its decrypted plaintext (the
bootstrap type/method names and the resource naming), and the managed
resource the bootstrap loads (including its embedded carrier image). The
operator configuration itself lives inside the reflection-loaded inner
payload — that boundary is proven on the bytes and documented, not worked
around. Nothing was ever executed.

## 1. Family overview

| | |
|---|---|
| Lineage | Agent Tesla keylogger/infostealer (2014–2026; keylogging + credential theft from browsers/FTP/mail clients, SMTP/FTP/Telegram exfiltration) |
| Versions covered | the classic VB.NET crypter delivery form (the 2016–2019 builder generation this corpus build ships; the family's many .NET crypter wrappers share the pattern) |
| Language / runtime | VB.NET (My.* namespace, `StandardModuleAttribute`, late binding via `Microsoft.VisualBasic.CompilerServices`) |
| Packer | own string crypter: late-bound RC4 + opaque predicates + method-body/`#US` encryption (no commercial packer) |
| Config storage | encrypted, non-plaintext: per-build 185-byte RC4 master key table in the key-builder method; ~12 inline 2..32-byte ciphertext arrays at the decryptor call sites; `System.Object[]` managed resource (241 618 B) carrying the inner payload |
| Components | crypter stub + reflection-loaded inner payload (in the resource) + operator PHP WebPanel (the original-source kit's panel, `tripledes-class.php`/`class-phpass.php` log crypto) |
| Exfil | inner payload: SMTP/FTP/Telegram per builder settings (not statically present in the stub bytes — see §3) |

Corpus (this round's material; sha256):

| sample | size | role |
|---|---|---|
| `699ec052ecc898bdbdafea0027c4ab44c3d01ae011c17745dd2b7fbddaa077f3` | 460 800 | theZoo `Win32.AgentTesla.exe` — the crypter stub (this round's extractor target) |
| `AgentTesla Botnet.zip` (inner) | 61 MB | theZoo original-source kit: WebPanel PHP (extracted, static analysis only); the premium builder kit is a differently-passworded inner archive, not needed for this round |

Plus the kit-provenance material used for analysis only: the extracted
`WebPanel/` PHP source (log decryption via `tripledes-class.php`,
`class-phpass.php` password hashing — the panel side of the exfil protocol).

## 2. Kit provenance

The corpus sample is the theZoo archive's `malware/Binaries/Win32.AgentTesla`
entry (password `infected`), the canonical public specimen of the classic
AgentTesla+VB-crypter generation. theZoo also ships the family's
original-source kit next to it (`malware/Source/Original/Win32.AgentTesla`,
outer password `infected`): the `WebPanel/` PHP panel extracted cleanly and
was analyzed statically; the inner `Agent Tesla [Premium]` builder archive
(`Agent_Tesla.exe` + ConfuserEx/DeepSea protectors + `settings.ini`) uses a
separate unknown password and was not needed — the sample itself is the
byte-level truth for the crypter layer.

## 3. Technical analysis

**Stub anatomy (byte-verified).** PE32 .NET i386, VB.NET. Types:
`My.MyApplication/MyComputer/MyProject/MyWebServices` (the VB skeleton) plus
the obfuscated main type `LUh.ncYB` carrying exactly three methods with
bodies: `.ctor`, the key-builder/decryptor `fYz` (rva 0x21c0, 7 841 B of IL,
3 015 instructions) and `Main` (rva 0x42b4, 4 981 instructions). The `#US`
heap holds 328 strings, 326 of them base64-shaped 200–300-char blobs (the
concatenation ladders that feed the payload), built and joined inside
opaque-predicate `String::Concat` ladders whose decoy int64 locals are
initialized to constants (13541, 17510, 302, 12494, 717 …).

**The crypter chain.**

1. *The key builder* (`fYz` head): `newarr Byte(185)` followed by 185
   explicit `[ldloc][ldc idx][ldc val][stelem.i1]` stores — the per-build
   RC4 master key, here the ASCII table
   `GEMR2VF4LN4UCIN9OSUJI7OGFM5MY1OOF80OG1UPMKTLRRO8FNDJ7LOJZFKL34EV9LNFJ9328D78LD1Z98GHVFT5PZ3AMIZUG8MECIYGYMM3OS9TPYM5U8A44U1UG2LZOJ2N2TU1J0TI33M91GT266AI8ULRSBA8A1LF3S57CZSUL2AAG360GV4TJ`
   (185 bytes, file offset 0x3cc).
2. *The decryptor* (`fYz` body): a late-bound RC4 — S-box
   `newarr UInt32(256)` initialized `S[i]=i`; KSA
   `j = (j + S[i] + key[i mod 185]) & 255` (via
   `NewLateBinding.LateGet(key,"Length")`, `Operators.ModObject`,
   `LateIndexGet`, `AddObject`, `AndObject(255)`, `Conversions.ToUInteger`),
   swap via `ldelem.u4/stelem.i4`; PRGA
   `out[k] = arg0[k] XOR S[(S[i]+S[j]) & 255]` (via `LateIndexGet(arg0,{k})`,
   `XorObject`, `ToByte`, `stelem.i1`). The arithmetic is textbook RC4; the
   late binding is cosmetic obfuscation.
3. *The call sites* (`Main`): ~12 blocks, each `newarr Byte(len)` + `len`
   inline stores + `call fYz`, where `len` equals the plaintext string's
   length; the result is `Encoding.Default.GetString`'d. Byte-verified
   recoveries (RC4 roundtrip on the sample's own bytes):

| len | ciphertext (hex) | plaintext |
|---|---|---|
| 26 | `…` | `System.Reflection.Assembly` |
| 16 | `54bc08caaa84652db5485adb4cb0b425` | `GetEntryAssembly` |
| 16 | `40a00ffba19d3915974f40c840a6b72e` | `System.Activator` |
| 13 | … | `CreateInstance` |
| 32 | … | `System.Resources.ResourceManager` |
| 13 | … | `Bmf.Resources` |
| 8 | … | `GetObject` |
| 2/3/4/7 | … | `61`, `Bmf`, `Load`, `GetType` (short-name blocks use exception-region codegen; recovered in analysis, 7 of 12 by the motif scanner) |

4. *The bootstrap*: `Type.GetType("System.Reflection.Assembly")` →
   `LateGet(…, "GetEntryAssembly")` →
   `Activator.CreateInstance(typeof(ResourceManager), "Bmf.Resources", <assembly>)`
   → `ResourceManager.GetObject("61")` → the `System.Object[]` resource →
   `Assembly.Load(…)`. Proven by a purpose-built CIL emulator executing only
   the arithmetic (never the sample).

**The resource.** Manifest resource `Bmf.Resources.resources` (CLR Resources
rva 0x8058, 241 622 B): a `System.Object[]` entry (name `61`) whose
serialization holds ~22 KB of object records and — at resource offset
0x57dc — a 219 125-byte 270×270 RGB **PNG carrier image** (entropy 8.00),
the stego/payload container of this crypter lineage. The extractor dumps
both as artifacts.

**Honest boundary.** The operator configuration (C2/SMTP/FTP/Telegram
credentials, keylog settings) lives inside the reflection-loaded inner
payload assembled from the Object[] resource at runtime; it is not present
in the stub's bytes in any recoverable form (the `#US` blobs and the PNG are
the container, the decryption happens on the reflection path). Documented,
not guessed around.

## 4. YARA suite (rules/agenttesla_suite.yar)

- `AgentTesla_Suite` (weight 3): the IL store-motif density —
  `{ FE 0C ?? ?? 1F ?? 1F ?? 9C }` (145 hits) and
  `{ FE 0C ?? ?? 1F ?? 20 ?? ?? ?? ?? 9C }` (37 hits) — combined with the
  full #Strings operator cluster (`XorObject`, `ModObject`, `AddObject`,
  `AndObject`, `LateIndexGet`, `ToByte`), or the store motif plus the
  call-site block shape `{ 1F ?? 8D ?? ?? ?? ?? FE 0E ?? ?? FE 0C ?? ?? 1? 1F ?? 9C }`
  plus the VB `MyProject`/`StandardModuleAttribute` lineage. All anchors
  rotate per build (the key table and ciphertexts are per-build) — the rule
  keys on the crypter STRUCTURE, which the lineage keeps.
- `AgentTesla_Suite_Support` (weight 1): per-build literals of the corpus
  build (the master-key ASCII, `Bmf.Resources.resources`), the decoy
  constants, and the public .NET reflection names (context only).
- Validation: identification fires 1/1 on the corpus build; **0 fires on the
  repo's own corpus** (extractors + tools + fixtures, 3 000+ files) and on
  the negative corpus (the FormBook/XLoader chain samples, clean .NET
  assemblies). FP scope documented: the full 17k collection matrix was not
  re-run for this single addition.

## 5. Extractor (toolsrc/agentteslaextractor)

Ships as `extractors/AgentTesla` + `.exe`. Identification is cryptographic,
not cosmetic: the master-key table and the call-site ciphertext arrays are
parsed out of the raw IL (motif scanner over `[ldloc][ldc][ldc][stelem]`
runs), and a candidate is this family only when `RC4(master_key, block)`
yields printable ASCII for the call-site blocks (the StealC-round gate
style). Output: master key (hex/ASCII/offset), every call-site record
(ciphertext hex, IL offset, plaintext, recognized role), the derived
resource base name/key, the `#US` census (326/328 base64-shaped), section
census, and two artifacts — the managed resource blob and the extracted
carrier PNG. Exit 0 with `identified:false` on everything else.

## 6. IOCs

From this corpus build (per-build values, not family constants):

- RC4 master key (185 B ASCII): `GEMR2VF4LN4UCIN9…360GV4TJ` (full hex in the
  extractor output)
- resource base name `Bmf` / resource key `61` (manifest
  `Bmf.Resources.resources`)
- carrier image: 270×270 RGB PNG, sha256 of the extracted artifact is
  recorded in the run JSON
- no C2/SMTP values are statically present in the stub (see §3 boundary)

## 7. Validation record

`work/validations/agenttesla-thezoo.json` (committed this round):

- positive: the theZoo stub — `identified:true`, seed 185 B, 7/12 call-site
  blocks recovered by the motif scanner with correct RC4 plaintexts
  (the remaining 5 short-name blocks use exception-region codegen variants
  and are documented in §3/§8), resource + carrier PNG extracted;
- negative: 8 repo fixtures (incl. two .NET stealer fixtures and a clean
  MSVC/Go pair), the FormBook/XLoader chain samples (dropper, cleaned stage,
  dropped core, Delphi installer, VB6 loader), a clean .NET assembly —
  all exit 0, `identified:false`;
- YARA: `AgentTesla_Suite` 1/1 positive, 0 on the repo corpus; the weight-1
  support rule fires only on the corpus build within the scanned set.

## 8. Limitations & known gaps

- The inner payload (reflection-loaded from the Object[] resource, carried
  by the PNG) is not statically decoded; recovering it needs the runtime
  reflection path (or a follow-on stego analysis of the carrier image — the
  22 KB of serialized object records ahead of the PNG are likewise
  runtime-consumed).
- 5 of the 12 decryptor call sites (the short-name blocks `61`, `Bmf`,
  `Load`, `GetType` and one 32-byte block) use exception-region codegen the
  motif scanner does not parse; they were recovered in the analysis phase
  via full IL emulation and documented here, and the scanner covers their
  long-name siblings.
- The premium builder kit in the theZoo original-source archive is
  password-locked with an unknown inner password; the WebPanel PHP was
  analyzed instead (static read).
- One corpus build of one crypter generation: other AgentTesla crypter
  generations (C#/different string engines, commercial protectors) are
  documented in public research but are out of this round's material.
