# FunStealer

## 1. Overview

FunStealer is a Windows x64 credential stealer that ships as a
heavily-engineered crypter/stealer pair: an MSVC stub whose only job is
to carry a ~5 MB low-entropy payload section through static triage, and
a 2.8 MB C++17 payload (statically linked SQLite/JSON1) that does the
actual collecting. The family name follows the kit/campaign naming
("Fun_stealer_kit" artifacts; the corpus's own decoded strings carry no
self-identification). The campaign identified statically from this
corpus exfiltrates over WinHTTP to `ambervalley.fun` and
`localhost8000.fun` under an `X-Campaign-ID:` header, reporting each
victim as a JSON document (`petition_id`, `build_id`, `hwid`, `module`)
with a `_meta.json` sidecar, protected by a BCrypt ECDH-P256 session
layer.

What makes the lineage distinctive is how much per-build randomization
the crypter applies while keeping a byte-identical stub core, and how
deep the stacking is: seven static layers separate the packed sample
from the C2 domains, and every layer's key material is regenerated per
build — magic constants, xorshift seeds, LCG constants, the hash
finalizer (`seed ^ 0xDEADC0DE`) and even the XOR keys of the encoded
WinAPI strings all rotate between builds.

The 3-sample MalwareBazaar corpus (2026-12) plus the kit artifacts
analyze the whole chain:

| Build | Masquerade identity | xorshift seed | sha256 (first 12) |
|---|---|---|---|
| `4228d582` | "EKConnect.exe" / EKWB d.o.o. (liquid-cooling vendor) | `0x4c601b80` | 4228d58215ad |
| `ceea239c` | "Sound Blaster Command" / Creative Technology Ltd. | `0x3bcf8777` | ceea239c723e |
| `d46d56b4` | "iZotopePortal.exe" / iZotope Inc. (audio software) | `0x17a2a375` | d46d56b45450 |

All builds are x64 PE32+ executables with section names drawn from a
plausible-name pool (`.CRT .edata .gfids .00cfg .sxdata .textbss
.pdata .tls .bss .text .reloc .xdata .debug prkspn .rsrc`) reshuffled
per build — the tell is that the *executable* section (the one with
`0x60000020` characteristics) is the first one and carries the stub,
not `.text`.

## 2. Provenance

- Samples: 3 sha256-named MalwareBazaar pulls (2026-12), each an
  AES zip (password `infected`) containing one PE.
- Kit artifacts (independently shared, "unpacked version found"):
  a fourth crypter build's fully unpacked chain — the raw container
  (`payload_image.bin`), the memory-mapped payload (`payload.exe`,
  file layout with `.text` still encrypted, plus `live_dump.bin` /
  `live_13.bin` runtime dumps), the decrypted `.text`
  (`text_dec.bin`) and the de-interleaved AES stage (`stage1.bin`).
  These anchored the reverse: every constant recovered from the
  corpus could be cross-verified against the kit's known-good
  plaintext.
- Everything below was reversed 100% statically (pefile/capstone/
  yara-python and a Go re-implementation; the payload's own decode
  routines were replayed instruction-exactly with unicorn to validate
  the re-implemented keystream generators byte-for-byte). Nothing was
  executed.

## 3. The crypter shell (layer 0)

The stub is a small MSVC static-CRT binary (~108 KB of code) whose
import table is deliberately boring: KERNEL32/USER32/GDI32/ADVAPI32/
SHLWAPI/ole32/VERSION, all file/system enumeration APIs, no crypto, no
network, no LoadLibrary. Everything interesting is resolved at runtime
from the PEB by hash:

- module hash: `h = 0x1505; for each UTF-16LE char: h = h*0x21 ^ (c|0x20)`
  (case-insensitive DJB2 variant), finalized with
  `h ^= seed ^ 0xDEADC0DE`;
- export hash: `h = 0x1505; for each ASCII byte: h = h*0x21 ^ c` (case
  sensitive), same finalizer.

Because the finalizer is derived from the per-build xorshift seed, the
same API has a different hash in every build (e.g. BCryptDecrypt is
`0x49222318` in build `4228d582` but `0x03059150`-transformed in the
siblings). A handful of API names (`VirtualAlloc`, `CreateThread`,
`CloseHandle`, `WaitForSingleObject`, `GetModuleHandleW`,
`SetEnvironmentVariableW`) are resolved by hashing the *plaintext
name* from the stub's string table with a per-string seed — the only
plaintext API names in the binary.

### 3.1 Locating the payload

`main` parses its own PE headers with a deliberate off-by-0x18 in the
section-table base (NT + SizeOfOptionalHeader instead of
NT + 0x18 + SizeOfOptionalHeader), which turns `[entry+0x24]` into
VirtualAddress and `[entry+0x20]` into VirtualSize. It then walks its
sections looking for one whose VirtualSize is at least 0x50 and whose
*mapped start* equals a per-build 64-bit magic (the magic is a
`movabs` constant in the stub; `0x0f1484454a1399e5` in `4228d582`,
`0x59b7be99912e18a6` in `ceea239c`, `0xf0543da80c71ccfc` in
`d46d56b4`).

The payload descriptor at that section's start:

```
+0x00  magic        u64   per build
+0x08  key material 32B   xorshift-veiled AES-256 key
+0x28  iv material  16B   xorshift-veiled AES-CBC IV
+0x38  comp size    u32   XPRESS stream length
+0x3C  decomp size  u32   container length
+0x40  stage size   u32   de-interleaved AES input length
+0x44  flags        u32   0x600 in this corpus (bits 0x200/0x400
                          consumed by the loader; bit 0x20 selects a
                          direct-decrypt stage; bit 0 TLS processing)
+0x48  chunk        u16   data bytes per interleave cycle
+0x4A  stride       u16   zero padding per interleave cycle
+0x50  data         ...   the interleaved stage
```

The stage is stored as a junk-spray interleave: `chunk` data bytes
followed by `stride` zero bytes, repeating. Build `4228d582` uses
96/128 (57% of the 6.0 MB section is literal zeros); the later builds
use 192/192. The section's flat ~5.0 entropy is the geometry, not
compression.

### 3.2 AES stage (layers 1-2)

The per-build xorshift32 seed is read from the paired
`mov edx,SEED; mov rcx,rax|rbx; call` sites in the loader. The AES-256
key is the 32-byte material XORed with a straight xorshift32 keystream
(seed, 8 steps, one state per 4 output bytes); the IV is the 16-byte
material XORed with the same generator after 8 warmup steps. The
AES-256-CBC decryption itself is genuine BCrypt, resolved at runtime
(`BCryptOpenAlgorithmProvider(L"AES")`, `ChainingMode` set to `CBC`,
`BCryptGenerateSymmetricKey` with cbSecret 0x20, `BCryptDecrypt` with
BCRYPT_BLOCK_PADDING, in-place, zeroed keys after use). The L"AES",
L"ChainingMode", L"CBC" and L"bcrypt.dll" strings are stored as
UTF-16LE XOR-masked words (`0xAD`, `0x29` in `4228d582`; `0x5F`,
`0x0F` in `ceea239c`; `0xFB`, `0x53` in `d46d56b4`) — even the string
obfuscation rotates per build.

### 3.3 LZXPRESS stage (layer 3)

The decrypted stage decompresses with
`RtlGetCompressionWorkSpaceSize`/`RtlDecompressBufferEx2` resolved
from ntdll by hash, format 4 — which is **XPRESS with Huffman**
(MS-XCA 2.2), not plain XPRESS: a 256-byte canonical Huffman table
per 64 KiB output block, 15-bit code lookups, 12-bit match offsets
plus run-extension bytes. The plaintext container is ~2.81 MB from a
~2.60 MB compressed stage.

### 3.4 The container (layer 4)

The decompressed stage is not a PE yet but a custom pre-PE container
with a second per-build magic (`0x3e8f4a71c62b9d05` in the kit build
and in all corpus payloads) followed by:

```
+0x08  ImageBase        u64   0x140000000
+0x10  SizeOfImage      u32
+0x14  entry RVA        u32   (the .init stub)
+0x18  flags            u32   (0x81600002 across the corpus)
+0x1C  headers size     u32   (0x400)
+0x20  section count    u32
+0x24.. directories     import/reloc/TLS/exception/IAT RVAs+sizes
+0x54  section entries count * 28 bytes:
       name[8], VirtualSize, VirtualAddress, characteristics,
       data offset (from container start), data size
then   headers blob (the payload's own PE headers),
then   the section blobs in the order of the entries.
```

The loader allocates `SizeOfImage` at the preferred base with
`NtAllocateVirtualMemory`, copies headers and section blobs, applies
relocations, resolves the import table with hash-resolved
`LoadLibraryA`/`GetProcAddress` (ordinals handled, hint bytes
skipped), then **wipes the import descriptors** in the mapped image
(up to 256 × 20 bytes zeroed) and sets per-section protections via
`NtProtectVirtualMemory` derived from the section characteristics.

### 3.5 EDR-unhook launch (layer 5)

Before handing over control, the crypter builds a launch path that
bypasses API-hooking products:

- it scans the first 0x60 bytes of two runtime-resolved APIs for
  `E8` (call rel32) or `FF D0-DF` (call reg) — an EDR inline hook —
  and resolves *through* the hook to the true target;
- it allocates a 2 MB RW shadow stack and builds a synthetic frame;
- it forges a 0x4D0-byte CONTEXT and transfers with
  **`NtContinue`** (`RtlCaptureContext` is resolved alongside), so
  the payload starts on a stack the product cannot walk back to the
  crypter;
- a watchdog thread `Sleep(6000)`-delays and then zeroes the
  payload's *PE headers* in memory (SizeOfHeaders bytes);
- after the payload is running, the crypter also
  `VirtualProtect`s its own payload section RW, memsets it to zero
  and restores RO — the on-disk evidence is the only surviving copy.

## 4. The payload (layer 6)

The container's entry is a 0x140-byte `.init` stub, identical in shape
across builds: self MZ/PE checks, a key byte read rip-relatively from
`.data` (0x298338 in this corpus), a 5-byte section name stored
XOR-masked in `.rdata` (resolving to `.text`), and a per-build LCG
that decrypts the encrypted `.text` in place before jumping to the
real entry:

```
form A (corpus builds):  x = (mul*x - sub) & 0xFFFFFFFF
form B (kit build):      x = (sub - mul*x) & 0xFFFFFFFF
keystream byte[i] = (x >> 24) & 0xFF
```

with per-build constants (`4228d582`: seed 0x88e2657b, mul 0x14691f15,
sub 0x0c73c94d, form A; kit: seed 0x75f1c9bd, mul 0x16854c2f,
sub 0x0e9f9a75, form B — both recovered statically and verified
byte-exact against the kit's known plaintext).

The payload itself is a statically-linked C++17 MSVC binary (~2.4 MB
`.text`, SQLite with the JSON1 extension, std::filesystem) whose
remaining import table is 205 functions over 7 DLLs — file/process
enumeration, registry (incl. `ImpersonateSelf`), a hidden-window
clipboard monitor (`AddClipboardFormatListener` +
`CreateWindowExW`/`GetMessageW` loop), and 19 bcrypt functions:
`BCryptSecretAgreement`/`BCryptDeriveKey`/`BCryptGenerateKeyPair`
reveal an ECDH session-key agreement with the panel. The WinHTTP
transport, `crypt32.dll` and `shell32.dll` are loaded at runtime;
`NtCreateSection`, `NtMapViewOfSection` and
`NtQueryInformationProcess` appear as plaintext strings resolved by
name.

### 4.1 The splitmix64 config layer (layer 7)

No target string sits in the binary in the clear: each of the 57+
interesting strings gets its own decoder function. The decoder
signature is constant across builds and strings — a 28-byte shared
prologue, then the splitmix64 constants
(`0xbf58476d1ce4e5b9`, `0x3c6ef372fe94f82a`, `0x9e3779b97f4a7c15`,
`0x94d049bb133111eb`, `movabs r9, 0xdaa66d2c7ddf743f`) — and a
7-characters-per-iteration unrolled loop. Per character w
(iteration k = w/7, slot j = w%7, i = 7k):

```
lo = fmix64((i*phi2 + slotLo[j]) ^ seed)   // 3-step finalizer
hi = fmix64((i*phi2 + slotHi[j]) ^ seed)   // final >>31 folded into
word = (hiByte << 8) | loByte              //   the byte extraction
plain[w] = word ^ blob16[w]
```

The slot constant table is toolkit-wide (identical across all 57
functions and all three builds) and the 32-bit seed is a single
`.data` dword shared by every decoder of a build (`0xd37b2d7f` in
all corpus builds). The decoded stream is UTF-16LE. The recovered
generator was validated byte-exact against unicorn emulation of the
original loops before being re-implemented in the extractor.

### 4.2 Decoded config (corpus builds, all three identical here)

- C2: `ambervalley.fun` (build `4228d582` and the kit chain),
  `localhost8000.fun` (all builds) — WinHTTP transport
- exfil header: `X-Campaign-ID: `
- config handoff: `__CFGLD_PTR` environment variable (the crypter
  publishes the config lander pointer; the payload reads it at
  startup — the per-victim `petition_id`/`build_id` arrive this way
  and are not present statically)
- Chromium-lineage targets: Chrome, Chrome Beta, Edge Dev, Edge SxS,
  Opera GX, Yandex, Vivaldi, Brave, Comodo IceDragon, LibreWolf,
  CentBrowser, plus generic `browser.exe`/`msedge.exe` handling and
  `chrome-extension_` / `_0.indexeddb.leveldb` scraping
- MetaMask: `\browser-extension-data\webextension@metamask.io\storage.js`
- Firefox/Gecko: `\cookies.sqlite`, `\formautofill.sqlite`,
  `\ls\data.sqlite`, `^userContextId=4294967295\idb`
- Telegram: `\Telegram Desktop\tdata`, `\LocalState\tdata`
- Steam: `Software\Valve\Steam`, `InstallPath`, `\config.vdf`,
  `\loginusers.vdf`
- browser spawning: ` --no-first-run --no-default-browser-check
  --no-startup-window`, `--browser=brave` against the Brave install
  directory (a spawned-instance technique for reaching locked
  profile data)
- impersonation UAs: Chrome 134/135/136 and Opera 120 user agents
- exfil report template: `{\n  "file_count":`, `"timestamp":`,
  `"petition_id":`, `"build_id":`, `"hwid":`, `"module":` +
  `_meta.json` sidecar
- ECDH blob types: `ECDH_P256`, `ECCPUBLICBLOB`, `HASH` (wide)
- runtime modules: `winhttp.dll`, `crypt32.dll`, `shell32.dll`

The `d46d56b4` build is a later generation (adds a `.fptable` section
and slightly different code layout); its config decodes to the same
strings.

## 5. Anti-analysis

- per-build randomization of every key constant, magic and hash value
- junk-spray interleave geometry sized to bloat the file (5-6 MB
  sections that are mostly zeros)
- masquerade VERSIONINFO identities from hardware/audio vendors
- runtime hash resolution with a per-build finalizer
- EDR-unhook launch path (hook-walking, shadow stack, NtContinue
  with a forged CONTEXT)
- delayed in-memory wipes: payload headers at +6 s, the crypter's
  payload section right after launch
- `.text` shipped encrypted and decrypted by the entry stub
- all strings in the splitmix64 config layer
- system-fingerprint gate in the crypter (GetVersionEx, GetOEMCP,
  GetKeyboardType, `PATH` env var, GetTickCount, MulDiv, GetACP
  chained through multiplicative mixes — a VM/analysis environment
  check feeding the launch decision)

## 6. Per-build constant table

| | `4228d582` | `ceea239c` | `d46d56b4` | kit |
|---|---|---|---|---|
| section magic | 0x0f1484454a1399e5 | 0x59b7be99912e18a6 | 0xf0543da80c71ccfc | — |
| xorshift seed | 0x4c601b80 | 0x3bcf8777 | 0x17a2a375 | — |
| hash finalizer | 0x92cddb5e | 0xe56247a9 | 0xc90f63ab | — |
| chunk/stride | 96/128 | 192/192 | 192/192 | 96/128* |
| string XOR keys | 0xAD/0x29 | 0x5F/0x0F | 0xFB/0x53 | — |
| LCG seed | 0x88e2657b | 0xb3146611 | 0x8f174603 | 0x75f1c9bd |
| LCG mul | 0x14691f15 | 0x2f9f1c7d | 0x139c3c6d | 0x16854c2f |
| LCG sub | 0x0c73c94d | 0x3785ca27 | 0x0b86ea35 | 0x0e9f9a75 |
| LCG form | mul-sub | mul-sub | mul-sub | sub-mul |
| config seed | 0xd37b2d7f | 0xd37b2d7f | 0xd37b2d7f | — |

## 7. Detection

- `rules/funstealer_suite.yar`:
  `FunStealer_Crypter_ID` (weight 3) — the byte-identical stub entry
  or the payload-section scan loop or a masquerade identity;
  `FunStealer_Payload_ID` (weight 3) — container/mapped/dumped
  shapes: the ImageBase-anchored container header at offset 0, the
  `.init` stub shape with the report template and ECDH types, or the
  splitmix64 decoder signature density (movabs r9,
  0xdaa66d2c7ddf743f appears 112+ times per build);
  `FunStealer_Crypter_Support` (weight 1) — all-of: the Sleep(6000)
  wipe thread, MZ/PE self-check opcode shape, the 0x4D0 CONTEXT
  allocation and the `[rsp+0x50]` decode-loop key slot.
  Validated: 10/10 corpus shapes fire, 0 hits on the 18-sample
  Mops/Warden cross-corpus matrix, no cross-family hits from the
  repo's other 124 suites on the corpus.
- `toolsrc/funstealerextractor` (ships as `extractors/FunStealer` +
  `.exe`): reverses all seven layers statically — payload-section
  descriptor discovery, junk-spray de-interleave, xorshift seed
  recovery from the derive-pair, AES-256-CBC, LZXPRESS-Huffman,
  container parse, mapped-PE rebuild, `.init` LCG decrypt (both
  forms, auto-detected), and full splitmix64 config replay with the
  slot-constant table. Accepts packed crypter builds, raw containers,
  file-layout payloads and decrypted dumps. Emits
  `FunStealer_extractor_output.json` (KSEXTRACT contract) plus
  carves (container, mapped/full payload, decrypted `.text`,
  config strings). Validated: 7/7 positive shapes identified with
  43-44 IOCs each, 18/18 negatives clean.

## 8. Limitations

- The per-victim `petition_id`/`build_id` values travel via the
  `__CFGLD_PTR` environment-variable handoff at runtime; they are
  not recoverable from static files.
- The three corpus payloads decode to the same config; whether the
  kit's ECDH session layer wraps a richer remote tasking protocol
  is a runtime question outside static scope.
- A headers-wiped memory dump (kit `live_13.bin` shape) cannot be
  PE-parsed; the extractor documents this shape but does not
  reconstruct it.
