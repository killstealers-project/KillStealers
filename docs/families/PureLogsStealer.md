# PureLogsStealer

## 1. Overview

PureLogs is a .NET infostealer sold by the developer "PureCoder" since
late 2022 (HackForums sales threads, ~35 USD/month pricing tier per the
seller's own marketing; the family is also tracked under the misleading
"zgRAT" label, which Netresec recommends against). The vendor operates a
whole ecosystem - PureRAT, PureMiner, BlueLoader and the **PureCrypter**
packer ("Advanced Injection Technology Since 2021") - and the 2026-12
corpus analyzed here shows the stealer being delivered through that
crypter's multi-format output: one build distributed as **.js, .bat,
.ps1, .msi and .exe** carriers, every chain converging on the same final
stage: a tiny in-memory .NET loader that hollows a signed .NET Framework
host binary and runs the packed payload inside it.

The 10-sample corpus (operator upload, 2026-12) covers five carrier
shapes and two payload generations:

| Sample (sha256-12) | Format | Chain shape |
|---|---|---|
| `018cff2c` | EXE 369 KB | AES-resource stub, 4 encrypted managed resources (payload 97,930 B + config-sized 280/256 B blobs) |
| `7eaf5812` | EXE 432 KB | AES-resource stub, 4 encrypted managed resources (payload 98,007 B + 270 B config) |
| `b31b65e2` | EXE 818 KB | AES-resource stub, 4 encrypted managed resources (payload 482,814 B + 316 B config) |
| `c1438ed9` | EXE 1.35 MB | decoy binder: real Tagalog "Binchotan kiln log" app (BinchotanPugonTalaan / BinchotanSchema) + ~1.17 MB encrypted payload region inside .text |
| `c8b9ad44` | EXE 14.3 MB | joiner carrier: hash-renamed WPF app (NodeNetwork lib), plaintext embedded PEs (87,552 B "Axion.Saw" loader + 38,816 B "Topaz OFD - PM" sidecar), encrypted resource blobs + 12.6 MB high-entropy overlay |
| `82648f44` | BAT 1.6 MB | 790 `set "_bgaNNN=<hex>"` chunks -> b64 PS stage-2 -> XOR chain -> SHA256 self-gate -> 4-pass cascade -> gzip stage-4 -> `::CodeNotion::` stage-5 module |
| `5911fd63` | PS1 3.8 MB | "PS Secure Loader v2" AES-CBC (inline key/iv) -> Base64+XOR stage-2 -> MACHINEE.WHORE.LAUNCHER loader + payload byte array |
| `7ba174c4` | JS 3.1 MB | decoy-comment obfuscator (fake "Ivanov A.S." author, per-build "viGkejr" tokens, emoji banner spam) + giant 3.03 MB JSON line + expand.exe extraction idiom |
| `c5292cf1` | JS 2.0 MB | "VY067ZMHF v4.90.9" variant: labeled hex blob (`/*QTtbiwab:...*/`, 1.89 MB hex) + hundreds of `Math.random() ^ Date.now()` junk functions + XOR-decoded ProgID ActiveX objects |
| `29f8fc3a` | MSI 400 KB | OLE compound with CJK-mangled table names + corrupted MSCF cabinet carrying "AppModule" |

All EXE carriers are x86 .NET with a single `mscoree!_CorExeMain`
import and forged or implausible timestamps (2050-09-23, 2065-04-27,
2089-01-17 on the stubs; 2023-10-15 on the joiner).

## 2. Provenance

- Samples: 10 sha256-named files in AES zips (password `infected`),
  operator-uploaded 2026-12; format spread exactly matches the
  submitter's description (js, bat, ps1, msi, exe).
- Public family references: Malpedia `win.purelogs` (attribution:
  PureCoder, PureRAT/PureMiner/BlueLoader ecosystem); ANY.RUN, "A
  Full Analysis of the Pure Malware Family" (2024-01-16, the PureCrypter
  relationship); Netresec (2025-07-02 "PureLogs Forensics", 2026-07-27
  "PureLogs, PureRAT and misleading zgRAT"); Swiss Post Cybersecurity
  (2026-01-19, "Don't Judge a PNG by Its Header: PURELOGS Infostealer
  Analysis"); Flashpoint ("PureLogs: The Low-Cost Infostealer");
  Broadcom malspam bulletin; Cyble (2022-12-27, darkweb sales). The
  HackForums "PURE CRYPTER | ADVANCED INJECTION" thread lists PureLogs
  among the crypter's supported payloads.
- The user-reported ".NET Reactor packed" hypothesis is **refuted by
  the corpus**: the EXE carriers are the crypter's own AES-resource
  stub shape (no Eziriz banners, no .NET Reactor structural markers),
  and the metadata corruption differs from Reactor's. A .NET Reactor
  layer may exist inside the still-encrypted payload blobs, which is
  consistent with PureCrypter's advertised per-output protector
  choices, but nothing in the outer stubs requires it.

## 3. Technical analysis (all findings static-verified)

### 3.1 The AES-resource .NET stub (all EXE carriers except the binder)

The three compact stubs (`018cff2c`, `7eaf5812`, `b31b65e2`) share one
build shape: x86 PE, `.text/.rsrc/.reloc` only, empty-ish `.rsrc` (just
RT_VERSION + RT_MANIFEST), one import (`mscoree.dll!_CorExeMain`),
and a **deliberately corrupted metadata table area** - the `#~` Valid
mask claims impossible tables (a 506-row DeclSecurity, an EventPtr
table with no Event table, no Assembly row), which breaks every
table-walking parser but is tolerated by the runtime. The heap-based
streams are intact, which is what this round's tooling relies on.

The `#Strings` heap carries hash-renamed symbols (64-hex names, ~1,800
per build) and stock crypto API names (`RijndaelManaged`,
`MD5CryptoServiceProvider`, `CryptoConfig`, `CreateDecryptor`,
`set_IV`, `set_Key`, `GetManifestResourceStream`); the `#US` heap
carries the build's behavioral fingerprint:

- the split-string injection API battery, each fragment a separate
  literal: `"Find "`, `"ResourceA"`, `"Virtual "`, `"Alloc"`,
  `"Write "`, `"Process "`, `"Memory"`, `"Protect"`, `"Open "`,
  `"Close "`, `"Handle"`, `"kernel "`, `"32.dll"`,
  `"GetDelegateForFunctionPointer"`, `"file:///"`, `"Location"` -
  the fragments reassemble to `VirtualAlloc`/`WriteProcessMemory`/
  `OpenProcess`/`CloseHandle`/`kernel32.dll` at runtime;
- `"System.Security.Cryptography.AesCryptoServiceProvider"` loaded
  via `Type.GetType("..., System.Core, Version=...")` reflection;
- a resources namespace with a per-build random assembly name
  (`Wovuumm.Properties.Resources`, `Tsynjnrgy...`, `Elvwgbhffb...`);
- 8-13 per-build random base62 strings (13-40 chars, dot-separated
  pairs) - **the AES key material candidates**.

The managed resources directory carries the encrypted cargo: one
large payload blob (97,930 / 98,007 / 482,814 B, entropy 7.9+), one or
two small config-sized blobs (256-316 B), and per-build decoy tables
(2,072 B + 10-11 KB). Everything is hashed and inventoried by the
extractor; the AES key derivation lives in the obfuscated stub IL,
which uses overlapping-instruction streams and junk `nop`/`break`
sleds - the standard single-string derivations (MD5/SHA1/SHA256/UTF-8,
CBC/ECB, PBKDF2 families) were all tried and do not match, so the
derivation is a multi-string or IL-computed transform. This is the
round's documented static boundary for this format.

### 3.2 The BAT carrier - a fully verified crypter chain

`82648f44` is the purest PureCrypter specimen and was reversed
end-to-end this round:

1. **Hex-chunk carrier**: 790 `set "_bgaNNN=<2048 hex chars>"` lines
   (808,672 bytes), plus ~20 junk subroutines that set decoy
   variables, compute dead arithmetic and re-launch the carrier
   itself with a magic argument.
2. **Stage-2**: `powershell -wi 1 -nop -e <base64>` where the base64
   is self-concatenated from `set "_X=!_X!<chunk>"` lines; the decoded
   UTF-16 script is an index-shuffled API builder (`ToByte`,
   `Substring`, `GetBytes`, `IEX` all rebuilt from a 29-52 char pool
   via `@(i,j,k...)|%{$pool[$_]}`) plus a XOR-hex chain decoder.
3. **Stage-3** (4,908 B, XOR key from the carrier's `_ee203618`
   variable): a SHA-256 self-integrity gate over the carrier's first
   256 bytes (verified: expected hash matches the file exactly), then
   the key schedule - `adsag = SHA256(env-part1+part2+part3)`,
   `dno = SHA256(adsag)`, `rgn = dno[0:16]`, `fst = dno[16:32]` -
   and the payload cascade over the hex-chunk blob.
4. **The 4-pass payload cascade** (all four passes statically
   reproduced by the extractor):
   - pass 1: a custom rolling-XOR keystream
     (`rgn[(i+5)&15] ^ adsag[(i+3)&31] ^ ((i&255)*17) ^ zfbu` with a
     `zfbu = zfbu*53 + original_byte + ...` feedback);
   - pass 2: an RC4 variant (KSA mixes `adsag[i&31] + rgn[i&15]`
     into j; PRGA index is `S[i]+S[j]+i`, not the standard `S[i]+S[j]`);
   - pass 3: ROR by `adsag[(i+13)&31]%5+2`, XOR `rgn[i&15] ^
     ((i&255)*29)`, then subtract `adsag[i&31] + ((i&255)*31)`;
   - pass 4: a byte substitution through a Fisher-Yates permutation
     seeded from `BitConverter.ToInt32(fst,0)` via .NET Framework
     `System.Random` (Knuth subtractive generator, `MSEED =
     161803398`, seed-array write-back in `InternalSample` - the
     extractor ships a faithful port, verified against the corpus
     down to the byte).
   The output is a gzip stream whose header (`1f 8b 08 00 00 00 00
   00 04 00`) is .NET `GZipStream`-shaped - both correctness seals of
   the cascade.
5. **Stage-4** (995,673 B decompressed): another batch module that
   tail-carves everything after a `::CodeNotion::` marker in itself
   into `%PUBLIC%\<random>.ps1` and launches it through
   SysWOW64 `cmd.exe`.
6. **Stage-5** (993,612 B): the "edge-telemetry-consolidator
   revision 4.7.1" PowerShell module - one `Resolve-FreeStation`/
   `Start-WatchLoop` shell around: an **AMSI-bypass token set**
   (`System.Management.Automation.AmsUtils`, `amsiInitFailed`,
   `amsiSession`, `amsiContext`), scheduled-task persistence
   (`KernelDataServices` / `UserRuntimeBroker` tasks launching
   `%LOCALAPPDATA%\System Core\ServiceHostManager.bat` on logon +
   15-minute repetition), two **Radix93-encoded blobs** (an 81,738-char
   asset and an 885,740-char frame over a 52-char custom alphabet),
   and an 8-function keyed vault cascade (`Resolve-RoutePinSet`,
   `New-DialBox`, `Undo-DualBox`, `Undo-StrandBlocks`,
   `Undo-RailWeave`, `Undo-RollingWhitening`,
   `Invoke-TristreamDither`, `Undo-WordArx`) keyed by a 31-bit
   pin-hash of the route + key/vector material. The vault decodes the
   asset (a .NET loader assembly) and the frame (the payload), then
   reflects `JyAv.IgVhW.molI(frame, host)` with
   `host = C:\Windows\Microsoft.NET\Framework\v4.0.30319\MSBuild.exe`
   - i.e. process hollowing into MSBuild.

### 3.3 The PS1 carrier - same chain, weaker packing

`5911fd63` ("PS Secure Loader - Advanced Decryption Engine v2") is the
same delivery with the outer layers left plainly readable: an AES-256-CBC
blob (2,773,248 B) with inline base64 key (32 B) and IV (16 B), a
standard PKCS7 decrypt, then `Invoke-Expression`. The decrypted stage-2
(2,773,237 B, "Layer Reversal Engine - Variant 24B (Alt-D)") applies a
Base64 + repeating-XOR layer (13-char key) and yields:

- a **53,760-byte .NET loader DLL** (`MACHINEE.dll`, PDB path leak
  `MACHINEE.pdb`), whose entry is the type `MACHINEE.WHORE`, method
  `LAUNCHER(byte[] rawAssembly, string typeName, string methodName,
  ...)` - a process-hollowing helper built on
  `GetDelegateForFunctionPointer` delegates with
  `processHandle/threadHandle/contextData` signature fields;
- an **818,176-byte plaintext MZ payload** embedded as a PowerShell
  byte array (`sha256 fae3731f125aa1a98eee6aae3c643cf4ccd8873b2a3e1
  76772f3c9bf3b782445`) - the same 818,176-byte size as the uploaded
  `b31b65e2` stub, i.e. a sibling build of the same stub template
  with different per-build key strings;
- the hollowing host
  `C:\Windows\Microsoft.NET\Framework\v4.0.30319\aspnet_compiler.exe`.

The JS/MSI carriers reach the same place through the file system
instead: both embed a cabinet that is deliberately malformed for
standard CAB parsers but decodes fine with the Windows `expand.exe`
LOLBIN (`cmd.exe /c expand.exe "<cab>" -F:* "<dst>"` - decoded
statically from the JScript `String.fromCharCode` array), and the MSI's
compound document hides its table names behind CJK-mangled stream
labels (streams like `䄧䄷䞁䄦䠥`).

### 3.4 The binder and the joiner

`c1438ed9` is a **decoy binder**: a working, unobfuscated Tagalog
"Binchotan kiln log" application (assembly
`BinchotanPugonTalaaln`-family strings, Kishu-charcoal production
vocabulary, ~273 user strings) whose `.text` section turns from
normal IL (entropy 5.1-6.6) to a sustained 7.99-8.00 at file offset
~0x2a200 - a 1.17 MB encrypted payload region with no boundary
marker. `c8b9ad44` is a **14 MB joiner**: a hash-renamed WPF
application (NodeNetwork node-editor library in #Strings, 3,371
renamed symbols) carrying plaintext managed-resource PEs - the
87,552 B `Axion.Saw.dll` loader (per-build sibling of `MACHINEE.dll`,
with a `CreateSBox`/`CreateDecryptor` custom cipher) and a 38,816 B
"Topaz OFD - PM" (wsddprm.sys) sidecar - plus 606 KB and 107 KB
encrypted blobs, a "See layout_cfg.dat for the default series
configuration." string, and a 12.6 MB high-entropy overlay.

## 4. YARA suite

`rules/purelogsstealer_suite.yar` (136 rule files total in the repo):

- `PureLogsStealer_Kit_ID` (weight 3): any single decisive anchor - the
  .NET stub split-injection cluster (the UTF-16 `#US` fragment battery:
  `"kernel "+"32.dll"`, `"Virtual "+"Alloc"+"Write "+"Process "`,
  `"ResourceA"+AesCryptoServiceProvider`, `file:///`+`GetDelegateForFunctionPointer`+`Location`,
  or 10-of the full battery, all gated on the CLR directory being
  present), the per-build loader identities (`MACHINEE`, `WHORE`,
  `LAUNCHER`, `MACHINEE.pdb`), the PS1 loader chain (`PS Secure Loader
  - Advanced Decryption Engine v2`, `ConvertFrom-MaskedBlob`,
  `Invoke-InMemoryAssembly`), the stage-5 module markers
  (`Get-Radix93Bytes`, `Undo-VaultFrame`, `New-DialBox`,
  `::CodeNotion::`), the `System.Management.Automation.AmsUtils`
  AMSI-bypass token, the stage-5 persistence identities
  (`KernelDataServices`, `UserRuntimeBroker`, `ServiceHostManager.bat`),
  the MSI shape (OLE magic + MSCF + AppModule), the BAT hex-chunk
  family (20+ `set "_<per-build-prefix>NNN=<512+ hex>"` lines, a count
  no benign batch file reaches), and the two JScript templates
  (`WScript.ScriptName` + the `expand.exe` fromCharCode array, or the
  labeled hex-blob comment + a 40+ `Date.now()` junk-generator count).
- `PureLogsStealer_Binder_Hunt` (weight 2, medium): the decoy-binder
  entropy shape - .NET, .text > 1 MB, head window at +0x10000 below
  6.7 bits and tail window above 7.5 bits (the `c1438ed9` form).
- `PureLogsStealer_Joiner_Hunt` (weight 2, medium): the joiner shape -
  .NET, `_CorExeMain`+`_CorDllMain` in the stub string image, 50+
  64-hex renamed symbols, >1 MB overlay (the `c8b9ad44` form).
- `PureLogsStealer_Kit_Support` (weight 1): hollowing hosts, stage-5
  vault vocabulary, JS/PS1 idiom constants; 3-of, never scores alone.

Detection scope, honestly stated: 10/10 corpus samples fire the suite
(8 through Kit_ID, one per hunt rule); zero fires across the
130-binary extractor corpus, the pipeline binary, the 5 new Warden
builds and the extended 4,104-file negative corpus; the compiled
extractors are anchor-veiled (hex+XOR-0xA7) and fire nothing. The
only residual is a known AgentTesla support-rule (weight 1) lineage
match on one stub, below any family-winning threshold on its own.
Anchors that exist only in decoded layers (stage-2/stage-5 strings,
the loader identities) fire on the artifacts the pipeline's unpacking
and extractor stages surface, not on the raw encrypted carriers.

## 5. Extractor

`toolsrc/purelogsextractor` ships as `extractors/PureLogsStealer` and
`.exe` (130 extractor binaries per platform in the repo). Standalone
Go, stdlib-only, implements the full EXTRACTOR_SPEC contract
(`KSEXTRACT:JSONFILE:` + `PureLogsStealer_extractor_output.json`).

Pipeline per format: PE/CLR triage (sections, imports, overlay,
corruption-tolerant stream walking, #US key-candidate + marker
classification, managed-resource carve+hash, entropy-cliff binder
carve, AES standard-derivation probe with strict magic checks) ->
BAT chain (chunk-family discovery, stage-2 reassembly and env-var key
discovery, stage-3 XOR-chain decode, SHA-256 gate verification, the
verified 4-pass cascade with the .NET-Random port, gzip stage-4, the
tail-carve, stage-5 inventory: rad-93 blobs, alphabet, hollowing
host, entry tokens, persistence identities) -> PS1 chain (here-string
discovery, AES-CBC stage-2 decode, masked-blob loader extraction +
sha256, payload byte-array carve, entry type/method, hollowing host)
-> MSI inventory (OLE + mangled table names + cabinet carve + sha256)
-> JS inventory (decoy-line/giant-line metrics, both obfuscator
templates, labeled hex-blob extraction, fromCharCode command decode).
Identification threshold: score >= 3 with per-format component
scoring; nothing is ever executed.

## 6. IOCs (recovered statically from this corpus)

| Kind | Value | Sample(s) |
|---|---|---|
| Hollowing host | `C:\Windows\Microsoft.NET\Framework\v4.0.30319\MSBuild.exe` (stage-5) | 82648f44 |
| Hollowing host | `C:\Windows\Microsoft.NET\Framework\v4.0.30319\aspnet_compiler.exe` (stage-2) | 5911fd63 |
| Loader DLL | `MACHINEE.dll`, type `MACHINEE.WHORE`, method `LAUNCHER`, 53,760 B, sha256 `e63082337607f97a68281399a792c2b6b6a9118b5cf9967dbb568d3e8cbd8271`, PDB `MACHINEE.pdb` | 5911fd63 |
| Loader sibling | `Axion.Saw.dll`, 87,552 B (CreateSBox custom cipher) | c8b9ad44 |
| Embedded payload PE | 818,176 B, sha256 `fae3731f125aa1a98eee6aae3c643cf4ccd8873b2a3e176772f3c9bf3b782445` (sibling of the b31b65e2 stub template) | 5911fd63 |
| Stage-3 cascade | SHA-256 self-gate over the carrier's first 256 bytes; key parts from three env strings; 4-pass cascade + gzip (stage-4 995,673 B, sha256 `e8916e7a9690c4d9...`) | 82648f44 |
| Stage-5 module | 993,612 B tail-carve, sha256 `f841b240000c4218...`; 2 Radix93 blobs (81,738 + 885,740 chars); 52-char per-build alphabet; entry `JyAv.IgVhW.molI` | 82648f44 |
| AMSI bypass | `System.Management.Automation.AmsUtils` + `amsiInitFailed` token set | 82648f44 |
| Persistence | scheduled tasks `KernelDataServices` (admin) / `UserRuntimeBroker` (user); `%LOCALAPPDATA%\System Core\ServiceHostManager.bat`; logon trigger + PT15M repetition | 82648f44 |
| Extraction idiom | `cmd.exe /c expand.exe "<cabinet>" -F:* "<dst>"` (decoded from the fromCharCode array) | 7ba174c4 |
| MSI carrier | corrupted MSCF cabinet, 387,312 B, CJK-mangled OLE stream names, declares `AppModule` | 29f8fc3a |
| Stub key strings | per-build base62 strings in `#US` (e.g. `wu9vb622P6WtO442vH.lCMOeQKD5P8sLVIqT6`, `H6RMQk4JSqW4vwn`, ... 8-13 per build) - AES key material candidates | 018cff2c, 7eaf5812, b31b65e2 |
| Encrypted config blobs | 280 B / 256 B / 270 B / 316 B managed resources (config-sized, sha256 recorded per run) | all three stubs |
| Decoy identity | "Binchotan kiln log" app (BinchotanSchema, Tagalog), .text entropy cliff at ~0x2a200 | c1438ed9 |
| Decoy sidecar | "Topaz OFD - PM" (wsddprm.sys) 38,816 B plaintext PE | c8b9ad44 |
| Forged timestamps | 2050-09-23, 2065-04-27, 2089-01-17 | stubs |

## 7. Validation record

`work/validations/purelogs-stealer.json`:

- Extractor positives: 10/10 corpus samples identified with the
  expected per-format component sets (stub components + resource
  inventories; BAT 6-component chain with the verified integrity gate
  and cascade; PS1 3-component chain with loader + payload + host;
  MSI 3-component inventory; JS 1-component shapes; binder cliff
  carve; joiner resource inventory).
- Extractor negatives: 133/133 clean (130 extractor binaries, the
  pipeline binary, sample_tests RedLine/Meta) - all exit 0 with
  `identified:false`; the 5 new Warden builds also clean; the
  compiled PureLogsStealer extractor itself fires nothing (all
  anchors hex-XOR-0xA7 veiled, per the FP-matrix standard).
- YARA: 10/10 corpus fires (8 Kit_ID + 1 Binder_Hunt + 1 Joiner_Hunt);
  0 fires on the 130-binary corpus, the pipeline binary, sample_tests,
  the 5 Warden builds and the extended 4,104-file negative corpus
  (which includes the older ASK/Needle/ScarFace/StormKitty rounds'
  file sets); 0/136 suites cross-fire on the corpus except one
  documented AgentTesla weight-1 support residual; the updated
  WardenStealer suite does not fire on any PureLogs sample.
- Timing: max 43 ms per sample on the corpus (14 MB joiner included).

## 8. Limitations

- **The stub AES key derivation is not reversed**: the managed
  resource blobs (payload + config) are carved and hashed, but the
  per-build key derivation lives in the stub's obfuscated IL
  (overlapping-instruction anti-disassembly on top of the corrupted
  metadata), and none of the standard single-string derivations
  match. The #US key-string candidates are extracted so an operator
  can complete the decrypt with the actual stub binary if needed.
- **The stage-5 vault cascade is inventory-only**: the Radix93 blobs
  and the 8-function keyed cascade are hashed, not decoded; the BAT
  chain up to and including the stage-4/stage-5 boundary is fully
  reversed, and the stage-5 module is carved as an artifact.
- **The JScript object-graph assembly is inventory-only**: the
  per-build tokenized JSON graph makes a general static decoder
  impractical this round; both obfuscator templates, the extraction
  idiom and the labeled hex blobs are recorded and matched.
- **The binder and joiner payloads are carved, not decrypted**: the
  entropy-cliff region (1.17 MB) and the joiner's encrypted resource
  blobs/overlay are hashed and reported.
- The per-build identities (`MACHINEE.WHORE.LAUNCHER`, `Axion.Saw`,
  `JyAv.IgVhW.molI`, `viGkejr`, `QTtbiwab`, `_bga`) are corpus
  anchors only; future builds rotate them, and the suite's
  structural disjuncts (split-string cluster, hex-chunk family, hex
  blob + junk-generator, hunt rules) carry the coverage there.
- C2/configuration values live inside the encrypted resources and the
  vault blobs and are therefore not recovered this round; per the
  public references the stealer itself exfiltrates over TLS with a
  custom binary protocol.
