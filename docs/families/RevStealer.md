# RevStealer

## 1. Overview

RevStealer is a commercially distributed, feature-rich Windows infostealer
targeting browser credentials, cryptocurrency wallets and gaming-platform
accounts, first observed on VirusTotal in February 2026 and documented
end-to-end by Elastic Security Labs in *"REVSTEALER ramps up"* (Dec 2026,
based on the unpacked 328 KB reference sample
`adc4aa652965396b52e79435ca54987ae9eb21bf5e67de5e9461b09655165ee4`).
The malware ships as packed builds through a heavy "flow-walking" crypter
tracked under the loader name `resightloader.exe`; this round's corpus is
three MalwareBazaar crypter builds plus a kit-carried packed build:

| sha256 | role |
|---|---|
| `2d90f98edbc4aed3df3c45d2811cdd14c7721cbb01c5452d4b18f15d3088e67f` | packed crypter build (14.6 MB, decoys: lstrlenA / CheckDlgButton / ShellAboutW / GetTextAlign) |
| `4708b3d4c515b94c9cf24319a198d0967481c5b6f118bba7dc85dfe240dc028a` | packed crypter build (13.1 MB, decoys: CompareStringA / KillTimer / CreateFontW) |
| `9b8edb575f95c0959333bd7c889da99969d37d800601a0fe0a33c1413fbad37e` | packed crypter build (15.0 MB, same decoy set, 7 PNG icons) |
| `a798e2a181a6f5f1f894ee1170dee706f6dcd21a92e1ff14d21f70841cb79c8f` | kit-carried `revStealer_likelypacked.exe.bin` (3.0 MB) |

Everything below was recovered statically; nothing was ever executed,
interpreted or emulated.

## 2. Provenance

- Elastic Security Labs, *REVSTEALER ramps up* white paper (the four
  auxiliary modules, the C2 bootstrap, the anti-analysis battery and the
  six family YARA sequences come from this research; the reference sample
  `adc4aa65...` anchors the unpacked-core knowledge).
- MalwareBazaar corpus 2026-12 — the three sha256-named packed builds
  (AES-encrypted zips, password `infected`).
- The operator kit carried alongside this round: the white paper PDF, a
  Go 1.24 reference config scanner (`revstealer-cfg`, whose extraction
  logic this round ports and extends), and the packed
  `revStealer_likelypacked.exe.bin` used as a fourth validation build.
- The crypter reverse-engineering (section geometry, trampoline flow,
  chunk table, decoy import battery) is original static analysis of this
  corpus.

## 3. Technical analysis (all findings static-verified)

### 3.1 The crypter shell (packed builds)

The packed builds share a distinctive PE geometry that is stable across
the corpus:

- The first sections are the **retained core section headers**
  `.text` / `.rdata` / `.data` with **raw size 0 but nonzero virtual
  size** (e.g. `0x2bfff` / `0x28c0` / `0x8805` — matching the ~330 KB
  unpacked reference build). The loader fills them at runtime; the
  packed file needs no payload headers at all.
- One additional virtual-only staging section (8–9 MB, junk name) plus
  a tiny 512-byte raw section carrying the IAT, then **the payload
  section**: a junk 3–4-character-dot name (`.&S4`, `.|02`, `.Pc.`,
  `.(]4`) of 3–15 MB at entropy 7.8–7.95.
- `.rsrc` holds only a **PNG icon masquerade battery** (6–7 icons per
  build); the VERSIONINFO layer is scrubbed.
- The import directory points *inside the payload section* and imports
  **exactly one benign function per DLL** — a decoy battery
  (`KERNEL32!lstrlenA`, `USER32!CheckDlgButton`, `SHELL32!ShellAboutW`,
  `GDI32!GetTextAlign` on one build; `CompareStringA` / `KillTimer` /
  `CreateFontW` on the others). Every real API is resolved from the PEB
  at runtime.
- No Rich header; the TimeDateStamps are stale 2021 values.

#### 3.1.1 Stage-1: the flow-walking trampoline ocean

The entry point lands inside the payload section on a chain of
**EFLAGS-preserving write trampolines**. Each stub:

1. pushes one live register (`50-57` / `41 50-57`),
2. `pushfq`, scatters 1–3 opaque `movabs reg, imm64` / `lea` /
   arithmetic no-ops on a scratch register,
3. restores the saved register from its stack slot
   (`mov reg, qword [rsp+8]`),
4. **overwrites that stack slot** with `mov qword [rsp+d8], imm32`
   — the stub's 4-byte data payload,
5. restores EFLAGS (`push qword [rsp]` / `popfq`), re-aligns rsp with
   `lea rsp, [rsp+d8]`, and
6. `call rel32` / `jmp rel32` to the next stub, hundreds of kilobytes
   away.

The net effect of each hop is one zero-extended imm32 parked on the
stack below the return address; the chain is a distributed,
JIT-less data writer. Corpus counts per build: 44–56 full write
trampolines (`48 C7 44 24 ?? ?? ?? ?? ?? FF 74 24 00 9D 48 8D 64 24 ??
E8`), 52–80 `pushfq; movabs` heads and 61–86 `popfq; lea rsp; call`
tails. Mid-chain the flow grows teeth:

- register arithmetic (`and r11, ~0xF` / `sub r11, rcx` / `mov rsp, r11`)
  pivots the stack inside itself;
- `lea r9, [rip+0x1aefc]`-style loads point at **RIP-relative jump
  tables**; `movsxd rdx, dword [r9 + r8*4]` + `add rdx, r9` + `jmp rdx`
  dispatch through r9-relative offset tables;
- `movzx r8d, byte [rsi]` reads a table index from a computed pointer,
  and `mov esi, dword [rsp + r9*2 - 0xa788]` **reads its own earlier
  stack frames**.

That last step is the anti-emulation core: the computed pointers derive
from stack contents that include live **ntdll return addresses** and
process-initialization values, so the true walk order is only
decidable on a running system. A static re-trace of the chain (mini
x86-64 interpreter over the trampoline subset, capstone-decoded,
faithful EFLAGS) diverges exactly at the first environment read —
by design.

#### 3.1.2 Stage-2: the sprayed chunk table

The bulk of the payload section is **a sprayed stage-2 code image**:
8–0x98-byte aligned code chunks scattered through a 2.6–5.5 MB span,
each described by a 6-byte `(u16 aligned size, u32 source RVA)`
descriptor in a contiguous **chunk table**:

| build | table extent (section offset) | entries | chunk bytes |
|---|---|---|---|
| 2d90f98e | `0x767690–0x8aa9b2` | 220,635 | 3,671,400 |
| 4708b3d4 | `0x69edf5–0x7b5267` | 189,971 | 3,148,568 |
| 9b8edb57 | `0x77d866–0x8cdb30` | 229,495 | 3,841,840 |
| likelypacked | `0x9ed04–0xb1316` | 12,547 | 261,184 |

The chunk bytes are plaintext x64 (no encryption at rest — per-chunk
entropy tops out at 6.0): stage-2 is a heavily junk-padded image whose
basic blocks live in the chunks and whose control flow the stage-1 walk
supplies. Cross-checking the chunk tails: ~20% of `E8` stubs target the
next table entry, the rest jump — table order approximates but does not
equal execution order. The chunk stream is saturated with anti-emulation
idioms (`rdtsc` 207–258×, `cpuid` 77–103×, `syscall` 15–33× per build)
and copy primitives (`rep movsb` 41–53×). Between the chunks and the
trampoline ocean sits the high-entropy random-fill region that hides
the encrypted core; no AES S-box, ChaCha, RC4 or AES-NI constants exist
anywhere in the files, so the core cipher is resolved or constructed at
runtime.

#### 3.1.3 What the crypter round delivers statically

Because the stage-1 walk is environment-dependent, the extractor
reports the crypter structurally (trampoline geometry, section layout,
decoy import battery, PNG icon battery), auto-discovers the chunk
table, and carves both orderings of the chunk stream plus the collected
imm32 write payloads as forensic artifacts — everything short of the
core decrypt, which is documented as a limitation (§8).

### 3.2 The unpacked core (per the Elastic reference analysis)

- **Control-flow flattening**: the main loop is a state machine whose
  dispatch index is `0x1869E45F * (state ^ 0x2007490B)`, with a
  hard-coded successor constant assigned after each capability.
- **String encryption**: six lightweight one-shot decryptors, each
  guarded by a global so concurrent threads decrypt exactly once.
- **API hashing**: PEB walk + custom djb2 (`h = c + 0x21*h` from seed
  `0x1BFDDFB8`, final `^ 0xC5E13039`); unknown modules fall back to
  `LdrLoadDll`.
- **Watermark/PIN gate**: a 16-byte trailer validated via
  `(trailer[i] XOR key[i]) == expected[i]`; unpacked launches that
  retain it pop a 6-character verification prompt drawn from
  `ABCDEFGHJKLMNPQRSTUVWXYZ23456789` (Lumma/AuraStealer-style sandbox
  deterrence). Packed builds never see the check (the trailer is not at
  EOF).
- **CIS exclusion**: default UI language, system UI language and
  keyboard layout are hashed (FNV-1a) against ten embedded locale
  hashes — Russian, Ukrainian, Belarusian, Tajik, Armenian,
  Azerbaijani, Kazakh, Kyrgyz, Turkmen, Uzbek; any hit terminates the
  process before the sandbox scoring even starts.
- **Sandbox scoring**: ten checks shuffled by a hardcoded order table
  with irregular pre-sleeps (`38, 113, 292, 130, 262, 107, 268, 362,
  162, 428` ms; check order `1,6,9,0,5,2,7,3,4,8`); ≥7 points exits.
  The running score is hidden in memory as `score ^ 0x488AFA87`.
  - Type 0: a 74-entry process blocklist (debuggers, RE tools, network
    capture, VM guest agents, PE/.NET tooling, sandbox agents,
    forensics) hashed with the multiplicative FNV
    (`h = 0x100027D * (0x100027D * (0x5F52653A ^ c))`); any hit adds 99
    points, and the total process count feeds the score.
  - Type 1: physical/logical core count via
    `GetLogicalProcessorInformation`.
  - Type 2: RAM ≤1.5 GB (+7) / ≤3.5 GB (+2) / ≤5.5 GB (+1).
  - Type 3: sliding-window GPU vendor hash over `EnumDisplayDevicesW`
    against nvidia/radeon/intel/qualcomm; no hit +5.
  - Type 4: an 18-value username/hostname blocklist (johnson, miller,
    malware, maltest, johndoe, sandbox, virus, john doe, N/A, sand box,
    WDAGUtilityAccount, harry johnson, test, sample, analysis, cuckoo,
    vmware, lichao) — an instant exit.
  - Type 5: uptime (<2 min +3, 2–10 min +1).
  - Type 6: a 1000 ms `Sleep` timed with `GetTickCount64`; <400 ms
    elapsed +7 (hooked-sleep detection).
  - Type 7: hardware H.264 encoder probe via Media Foundation
    (`MFTEnumEx`, sink-writer H.264/NV12 1280x720@30 test into
    `%TEMP%\hp_<PID>.mp4`); failure +5.
  - Type 8: CPUID vendor vs brand-string consistency.
  - Type 9: `PCI\VEN_` matches against six XOR-encoded (`0x101EC6C7`)
    VM vendor IDs (Bochs/QEMU, VMware, VirtualBox, Red Hat PCIe,
    VirtIO, Google); any hit +5.
- **Mutex**: single-instance `Global\<8 hex>` (reference build
  `Global\57B239C4`), per build.
- **Indirect syscalls**: ntdll is found by PEB module-hash
  (`0x3CFA685D`); `Zw*` exports are scanned for in-ntdll `0F 05 C3`
  gates (jump-over-hook aware), the gate pool (up to 512) is
  pseudo-randomly sampled, and services are numbered by export-address
  order. Persistent 16-byte descriptors store the gate pointer
  XOR `0x4ADA3F9E64784AD7`, the argument count, and the service index
  XOR `0x9BF9`; fourteen `wrap_Zw*` consumers ride a common dispatcher.
- **Crash handling**: a VEH setjmp/longjmp over `TEB
  .ArbitraryUserPointer` (272-byte `RtlCaptureContext` snapshot) lets
  DPAPI/ABE attempts fail safely.
- **C2 bootstrap**: candidate 1 is a hex ASCII, IV-prefixed
  AES-256-CBC blob decrypting to `host[:port]` (reference:
  `monitor5.roast-core85[.]click:443`; reference key
  `3decf11e...04320d58`); a candidate is accepted only after
  `GET /ext/status` answers `active`. On failure an `eth_call`
  (selector `0x4965e13f`) against the Polygon contract
  `0xa612754454c845FFB0258dC2EF57E3529e80E37D` is issued over a
  once-shuffled list of five public RPCs; the returned hex blob is
  decrypted with the same scheme. No active candidate → sleep 60 s and
  retry.
- **Transport**: WinINet, 120 s timeouts, Chrome-145 user agent; the
  per-build route set is `/ext/status`, `/ext/sync/<suffix>?h=<id>`,
  `/ext/push/<suffix>`, `/ext/events/<suffix>`, `/ext/ping/<suffix>`
  (suffixes like `ucluv.wkku` rotate per build). Outbound packets are
  `base64(AES-128-CBC(40-byte header + payload))` in the JSON `ss`
  field (per-build key/IV; reference key
  `758bcbb225008523dc38850cf9704b7d`, IV
  `777d094086a06696a98700495ce756a7`). The 40-byte header: magic
  `0x20CAD179`, sequence, source tag, 16-byte machine id, payload
  size, data type, data handle.
- **Task dispatcher**: the sync route returns a `{"tasks":[...]}`
  document parsed by a brace-depth scanner; actions `dl` (download,
  expand, run) and `ex` (run), with `hidden` (default true) and
  `elevate` (`runas` via `ShellExecuteExW`) flags.
- **Self-deletion**: `NtSetInformationFile` with
  `FileDispositionInformationEx` value 7, falling back to the
  `:e`-ADS rename + `FileDispositionInformation` pair, then
  `ExitProcess(0)`. No persistence in the core.
- **Collection battery** (per-source tags in the packet headers):
  system info, environment strings, process list, installed programs,
  clipboard, screenshot (GDI JPG encoder
  `557cf401-1a04-11d3-9a73-0000f81ef32e`), browser discovery over all
  user profiles, Chromium DPAPI master keys plus a debugger-based
  Chrome/Edge **Application-Bound Encryption** bypass (hidden desktop
  `D+8 random`, hardware breakpoint on the
  `OSCrypt.AppBoundProvider.Decrypt.ResultCode` landmark, key read
  from R15/R14/RBX), 225 Chrome + Firefox extension-ID FNV tables,
  51 wallet descriptors with per-engine filters (engine 1 = Monero
  `.keys`, engine 256 = Bitcoin `.dat/.keys/.wallet`), Electrum-family
  JSON wallet-config passes, Telegram `tdata`, seven messaging apps,
  six gaming platforms, OBS, VPN configs, Windows Credential Manager,
  FTP-client stores, 11 password managers, Sticky Notes, and a generic
  file grabber (Desktop/Documents/Downloads/Pictures/Videos/OneDrive/
  Dropbox/Google Drive, ≤1 MB, `.txt .md .csv .json .doc .docx .xls
  .xlsx .pdf .cfg .kdbx`) — files LZ77-compressed into
  `0x47275A4E`-magicked frames containing `0x3A217E46` bundles; wallet
  records use magics `0x29432E21` (raw) / `0x47275A4E` (compressed)
  under tag `0x34282D3B`; browser credential bundles under tag
  `0x447B5257`.
- **Auxiliary modules** (separate executables, shared design): the
  **ProManager** wallet/extension thief with wallet-window phishing
  overlays and password-aware keylogging (UI Automation + WH_KEYBOARD_LL);
  **WinUpdate**, the 20-format crypto clipper + mnemonic-shaped
  clipboard stealer (mutex `Global\9AEF4BBA82ED37FF`, Google-Analytics-
  shaped `/collect` traffic); **SoftManager**, the XChaCha20-Poly1305
  encrypted reverse SOCKS5 proxy (WSS `/feed`, mutex
  `Global\85B6839F7FF0A23D`); and **LockAppHost**, the UAC-elevating
  XMRig miner (process hollowing into `nslookup.exe`/`svchost.exe`,
  `NtManageHotPatch` patching, Defender exclusions, BSOD-marked
  critical processes, mutex `Global\FC3BCD0CBCB0505A`, mining config
  via Polygon contract `0xC4eC...CA5df53` selector `0x11582022`).

## 4. YARA suite

`rules/revstealer_suite.yar`:

- **`RevStealer_Crypter_ID`** (weight 3) — the three trampoline anchors
  together: the full imm32 write-trampoline
  (`48 C7 44 24 ?? ?? ?? ?? ?? FF 74 24 00 9D 48 8D 64 24 ?? E8`,
  12+), the `pushfq; movabs` heads (20+) and the `popfq; lea; call`
  tails (20+), inside a ≥1 MB ≥6.5-entropy raw section. The anchors
  individually occur in benign compiler output; jointly they are
  family-decisive (corpus: 44–56 / 52–80 / 61–86 hits per build).
- **`RevStealer_Crypter_Support`** (weight 1, all-of) — the retained
  virtual-only `.text/.rdata/.data` header trio, a junk-named ≥1 MB
  ≥7.0-entropy payload section, and the 2–4-DLL decoy import battery.
- **`RevStealer_Core_Elastic`** (weight 3) — the six published Elastic
  sequences for the unpacked core (one-shot string decryptor,
  credential-manager walkers, module-name parser, C2 parser, VEH
  handler), 3 of 6 required.
- **`RevStealer_Core_Constants`** (weight 2) — packet magic
  `0x20CAD179`, dispatcher pair, sandbox-score XOR key, the sleep and
  check-order tables, the ntdll module hash, the Polygon selector, the
  wallet/LZ77 magics; 4 of 10, files <4 MB, and never on Go-built
  binaries (analyst tooling embeds the same constants by design).

## 5. Extractor

`toolsrc/revstealerextractor` ships as `extractors/RevStealer` +
`.exe` (stdlib-only Go, per the EXTRACTOR_SPEC contract). Both shapes:

- **Packed crypter builds**: trampoline counts + imm32 evidence
  collection, section-layout verdict, decoy import battery, PNG icon
  battery, chunk-table auto-discovery (table bounds, entries, chunk
  bytes) and carves: `RevStealer_imm32_evidence.txt`,
  `RevStealer_stage2_tableorder.bin`, `RevStealer_stage2_rvaorder.bin`.
- **Unpacked cores**: the six Elastic sequences; the dword constant
  battery; CIS/username/GPU/VM-PCI blocklists; the sleep/check tables;
  exfil source tags; mutex; Polygon contracts + RPCs; C2 routes; user
  agents; verification charset; AES-128 comms key/IV presence;
  watermark trailer; and **C2 recovery** — IV-prefixed AES-256-CBC
  blobs tried with the five documented keys, with in-file hex-string
  keys, and with a known-plaintext brute-force of the key itself
  (first decrypted block XOR IV must be printable; files ≤8 MB),
  followed by a raw IV-prefixed blob sweep. A synthesized unknown-key
  build was decrypted through the brute-force path during validation.

## 6. IOCs (recovered statically from this corpus)

- Crypter lineage (this round, structural): the three trampoline
  anchors; the virtual-only retained core headers; the
  one-benign-function decoy import battery; the PNG icon battery; the
  6-byte chunk-table descriptor format at 12K–230K entries per build.
- Core lineage (documented values, per-build rotatable): C2
  `monitor5.roast-core85[.]click:443`; Polygon contract
  `0xa612754454c845FFB0258dC2EF57E3529e80E37D` (selector
  `0x4965e13f`) + the five public RPCs
  (`polygon-bor-rpc.publicnode.com`, `poly.api.pocket.network`,
  `polygon.lava.build`, `polygon-public.nodies.app`,
  `polygon.drpc.org`); AES-256 bootstrap key
  `3decf11ed3e4c9fc675b886bec02609c65e019c24a30bacd2a1924cb04320d58`;
  AES-128 key `758bcbb225008523dc38850cf9704b7d` / IV
  `777d094086a06696a98700495ce756a7`; mutex `Global\57B239C4`
  (reference); packet magic `0x20CAD179`; the full tag/magic table in
  the extractor source; module C2s config.hubdisplay[.]lol,
  health.journal-metric[.]lol, metric.gardenpark[.]click and the four
  module contracts (0x98FF8e7c..., 0x0cF1Ec8B..., 0x0E04c59f...,
  0xC4eC9B7b...).

## 7. Validation record

See `work/validations/rev-stealer.json`. Positives: 3 MalwareBazaar
crypter builds + the kit's likelypacked build — all four identified by
the extractor (crypter score 7–8) and by `RevStealer_Crypter_ID` +
`_Support`; synthesized unpacked cores identified by
`RevStealer_Core_Elastic` + `_Constants` with the C2 recovered via the
documented key and via the known-plaintext brute-force. Negatives: 10
Warden Stealer builds + 13 repo fixtures (0 hits, extractor
`identified:false` on all), the Go-built reference scanner and this
round's own extractor binary (constants rule correctly silent via the
Go-marker exclusion).

## 8. Limitations

- The packed builds keep the core encrypted inside the sprayed ocean;
  stage-1's walk order depends on live stack/ntdll values
  (anti-emulation by design), so static extraction stops at the chunk
  table and trampoline evidence instead of the core decrypt. Full
  config recovery requires an unpacked core (the pipeline's unpacker
  stage or a sandbox dump).
- The chunk-table order approximates the stage-2 execution order
  (~20% of chunk calls chain to the next entry); both orderings are
  carved as evidence, and the definitive assembly needs the runtime
  flow.
- C2 hostnames, comms keys, mutexes, routes and JSON field names
  rotate per build; documented values are hints, and the AES-256
  known-plaintext brute-force covers unknown builds (files ≤8 MB).
- The core rule set derives from the published Elastic sequences; new
  core generations may rotate the sequence bytes like the crypter
  rotates its trampoline constants.
