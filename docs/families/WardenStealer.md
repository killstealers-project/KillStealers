# WardenStealer

## 1. Overview

Warden Stealer is a Rust-based infostealer-as-a-service promoted on
underground forums since August 2026 (first builds tracked from early
May 2026; public from July 21, 2026; Gen Threat Labs previously tracked
it as **CallbackBeaver** before the attribution). Unlike most MaaS
stealers it ships with its own **in-house loader** (three execution
modes: injection, sideload, standalone) and a **built-in
cryptocurrency clipper** (BTC, ETH, TRX, XMR, SOL, TON by default;
LTC, XRP, ADA, BCH appended from v1.7). Version 1.9 (2026-09-29)
added collection of tokens from **AI coding agents** (Claude, Codex,
Grok, Cursor) — one of the first families doing so, though the corpus
build analyzed here predates that feature set. Gen's October 2026
research ranks Warden among the most prevalent infostealers in their
user base, on par with Vidar, Amatera and Remus.

The 10-sample corpus analyzed here (MalwareBazaar pulls, 2026-12)
spans three build shapes:

| Build | Role | Masquerade identity | sha256 (first 12) |
|---|---|---|---|
| `4cb8f7a1` | standalone stealer EXE, weakly-obfuscated round | Exodus wallet updater ("ExodusUpdate.exe" 26.11.20, self-signed Exodus Movement cert) | 4cb8f7a1d096 |
| `265771fe`, `da451486` | standalone stealer EXEs, fully-morphed rounds (.fptable) | none | 265771fe76b6, da45148667ae |
| `96134b2d`, `b5296280` | injection-mode loaders (giant contiguous encoded pools + payload blobs) | none / "Spostant" | 96134b2d40d9, b52962808d8a |
| `a1b811f0` | injection-mode loader | "Idrumex Service" / idrumex-client.exe (Hustu Group) | a1b811f02628 |
| `2e25ddd9` | the same loader generation as `a1b811f0`, UPX-packed | "Idrumex Service" | 2e25ddd915be |
| `732d141b`, `e15df2d7` | loaders (chunked encoded pools) | "Enidrind for Windows" / "Kaclakadara Client" | 732d141b3083, e15df2d70256 |
| `e7db56c3` | loader (chunked pool, no version info) | none | e7db56c3c517 |

The **v0.5.0 wave** (operator-uploaded, 2026-12) added five fresh
2026-11/24 - 2026-12/18 builds: four standalone pool-carriers with
**newly rotated masquerade identities** - `0b5cbd82` ("Dusnial
Application" / Dusnial-app.exe v3.8.7.1439, "Trobru Interactive"),
`7476a54e` ("Zifimio Console" / Zifimio.exe v6.11.0.89), `86bd1fe1`
("Kisniekotex Updater" / KisniekotexApp.exe v2.1.6.27844,
"Kisniekotex Inc."), `f47cf0e5` ("Ufoleo" / ufoleo.exe v2.0.1.18142,
"Ofloark Interactive") - plus one more fully-morphed standalone
`611ec179` (664 KB, the `.fptable`+`_RDATA` shape, no version info).
All five carry TLS and the Rust lazy-binding import pattern, pools
of 144-158 entries / 419,434-434,389 encoded chars (inside the
documented corpus range) and the `bc1` clipper prefix.

All ten are x64 PEs with an empty effective import table (APIs are
resolved dynamically via LoadLibraryA/GetProcAddress, with the Rust
lazy-binding API-name tables left in the clear), TLS in every build,
and everything operator-relevant hidden inside the per-build encoded
string pool.

## 2. Provenance

- Samples: 10 sha256-named MalwareBazaar pulls (AES zips, password
  `infected`), tag `Warden Stealer`, collected 2026-12; the UPX form
  unpacks cleanly with upx 4.2.4 (unpacking reproduced the pipeline's
  stage-4 behavior; the unpacked image is a validation artifact only).
- The standalone weakly-obfuscated build keeps its Rust toolchain
  identity in the clear: rustc `20ddd01716a87c0fcf06ae4752d85a4abc15bcdf`,
  cargo crates `chacha20poly1305-0.10.1`, `cipher-0.4.4`,
  `universal-hash-0.5.1`, `ctr-0.9.2`, `aes`, `base64`, `der` — the
  C2 crypto is ChaCha20-Poly1305 over a custom binary format, and
  the binary carries its own deflate diagnostics ("incomplete deflate
  stream", "corrupt deflate stream").
- Internal source paths leak in the weakly-obfuscated build:
  `src/steal.rs`, `src/persist.rs`, the debug log `orca-dbg.log`, and
  the report envelope `{"v":1,"ts":...}` with fields host/user/os/
  arch/pid/exe/wallet/locked/seed_ok/vm/notes.
- Code-signing: the standalone build carries an Authenticode
  signature whose only chain certificate is **self-signed, claiming
  subject C=US, ST=New York, O=Exodus Movement, Inc.** — serial
  `64205A85CE1F1348AA929B14B4620A6CA3C8BBD4`, certificate SHA-256
  `93f3bf8b6d24fd5e95d09f53cc65dc2565a7e2f02d135f57f541fc905828be06`,
  valid 2026-12-07 to 2036-12-04. The certificate is now registered
  in `config/cert_blocklist.json`.
- Public references: Gen Digital, "Warden Stealer: The Rapid Rise of
  an Infostealer with an Appetite for AI Agent Data" (Vojtěch Krejsa,
  Jan Rubín, October 8, 2026); Gen's published (non-exhaustive) C2
  domain list; underground-forum announcements and the author
  interview cited therein.

## 3. Technical analysis (all findings static-verified)

**String obfuscation (the general scheme).** All sensitive strings —
API names, C2 domains, target paths — live in an encoded string pool:
the binary carries a (VA, length) header table whose entries point at
printable custom-base64-like blobs (corpus pools: 133-205 entries,
400-658 K encoded chars per build). Per the Gen research each build's
alphabet differs in both character order and character set; each blob
carries a shift subtracted modulo 64; the decoded stream is then
decompressed with a custom LZSS-style format. Consistent with the
sibling builds' own deflate diagnostics and the pools' uniform symbol
distribution (measured: 64-87 distinct printable symbols across
builds, all near-uniform), the compressed layer is entropy-coded.
**The per-build alphabet is materialized by morphed code, not stored
as data**: no contiguous 64-symbol table, no reverse-mapping table
and no immediate-store cluster exists anywhere in the corpus
(verified exhaustively — contiguous-window, stride-2, stride-4,
128-byte-map and immediate-cluster scans all came up empty), and the
pools' uniform statistics leave no crib for a data-only recovery.
This is the round's documented static boundary: pools are
inventoried, hashed and carved, not decoded.

**The weakly-obfuscated round's string layer.** The `4cb8f7a1`
generation leaves its config strings in the clear and protects only
a subset with a single-byte XOR: the Chromium target file names
("Login Data", "Login Data For Account", "Preferences", "Secure
Preferences", "History") are stored XOR key 0x63 — the raw stored
bytes of "Login Data For Account" are
`2F 0C 04 0A 0D 43 27 02 17 02 43 25 0C 11 43 22 00 00 0C 16 0D 17`,
decodable by the extractor's per-entry key brute force.

**Target battery (plaintext, `4cb8f7a1` generation).** Wallets:
atomic, Guarda, Coinomi, Wasabi/WalletWasabi, Sparrow, trezor-suite,
Ledger Live, BitBoxApp, ZecWallet, plus litecoin/dogecoin/dash/zcash
directory grabs. Messengers: Telegram Desktop (tdata, plus the
AyuGram/64Gram/Kotatogram forks), Discord (leveldb, tokens.txt,
canary/ptb/Lightcord variants). Steam: ssfn. Developer/infra
credentials: id_rsa, id_ed25519, id_ecdsa, id_dsa, known_hosts,
config, aws, docker, npm, git, kube, ftp, ssh. Browser data includes
the Chromium files above; per the Gen research the family performs
an Application-Bound Encryption bypass by scanning browser memory
for the `v20\0` KeyRing tag and validating the std::vector layout at
+32/+40/+48, complemented by DPAPI handling ("dpapi: rc=", "dpapi:
no sym", "dpapi: no lib") and wallet seed extraction
(`seed.mnemonicstorage.key`, "seed decrypt:", "wallet locked: no
passphrase.json").

**Persistence (`src/persist.rs` plaintext in `4cb8f7a1`).** A
scheduled task `schtasks /create /sc onlogon /rl highest /tn "Exodus
Update" /tr ...` plus a Run-key write
(`HKCU\Software\Microsoft\Windows\CurrentVersion\Run` /v
ExodusUpdate /t REG_SZ), a copy into the Startup folder with
hidden/system attributes (`reg attrib +h +s`), and a UAC hijack via
`HKCU\Software\Classes\ms-settings\shell\open\command` with the
computer-defaults CLSID
`{3E5FC7F9-9A51-4367-9063-A120244FBEC7}`.

**Anti-VM battery.** Tokens in the clear: `vmware`, `vbox`, `qemu`,
`sandbox`, `cuckoo`, `win-`, `analysis`, plus `Virtio` (per the Gen
research the full battery walks the SMBIOS firmware table for
type-7 Cache Information records, reads cpuid hypervisor leaves
0x40000000/0x40000100, checks Uninstall DisplayName entries with
the "Virtio" prefix and scans EnumDisplayDevices adapter
descriptions). The Gen-documented anti-VM failure path displays a
Russian message box ("Моня, и шо разве мы виноваты, что вокруг
Одессы Украину построили?!", title DEBUG) before aborting the
reporting worker — in the corpus builds this string sits inside
the encoded pool.

**Loader (injection mode).** The loader builds carry the encoded
stealer payload: two contiguous printable blobs per loader (measured:
266-357 KB, 50-64 distinct symbols, sha256-recorded by the extractor),
which the loader reconstructs in memory via its three-blob scheme
(section data + PE header template + bootstrap stub), then injects
into the Shell_TrayWnd-owning process via VirtualAllocEx/
WriteProcessMemory/CreateRemoteThread (per the Gen research). The
morphed rounds hide even these API names in the pool; only the Rust
std lazy-binding name tables (kernel32/user32/ntdll) remain in the
clear.

**Morphing shape.** The fully-morphed standalone rounds are
distinguishable by the unusual `.fptable` CFI section + `_RDATA`
combination with a 600 KB .text and no version info; the loader
generations rotate fake corporate identities (Idrumex/Enidrind/
Spostant/Kaclakadara) through the version-info block; the corpus
shows both contiguous and chunked pool layouts (512-char chunks in
three builds) — the morpher randomizes the storage granularity.

## 4. YARA suite

`rules/wardenstealer_suite.yar` (126 rule files total in the repo):

- `WardenStealer_Kit_ID` (weight 3): any single decisive anchor —
  the corpus masquerade identities (Idrumex, idrumex-client, Hustu
  Group, Enidrind, EnidrindClient, Spostant, spostant-app,
  Kaclakadara, kaclakadara-app, ExodusUpdate — all UTF-16), the
  internal markers (orca-dbg.log, src/steal.rs, src/persist.rs,
  seed.mnemonicstorage.key, the `{"v":1,"ts":` envelope, "wallet
  locked"), the fake Exodus signer serial
  `64 20 5A 85 CE 1F 13 48 AA 92 9B 14 B4 62 0A 6C A3 C8 BB D4`,
  the XOR-0x63 raw forms of "Login Data For Account" and "Secure
  Preferences", the encoded-pool signature (200+ printable runs of
  400+ chars in a TLS-bearing 700KB+ PE — corpus: 529-1645 runs,
  negative controls: 0-1), or the `.fptable` section shape.
- `WardenStealer_Kit_Support` (weight 1): 3-of the lineage constants
  (wallet/messenger/dev-target names, persistence fragments, anti-VM
  tokens, the bc1 clipper prefix, the `"vm":` log field); never
  scores alone.

Detection scope, honestly stated: 10/10 corpus samples fire the ID
rule as shipped; the UPX form fires post-stage-4 (verified on the
upx-4.2.4-unpacked image). Zero fires on the negative controls
(mysticstealer, oksistealer, remusstealer, rustystealer, stealc
extractors), on the compiled WardenStealer extractor itself (all
anchor literals stored hex-XOR-0xA7-veiled per the FP-matrix
standard), on the pipeline binary, and on all 16 fixtures. The full
17k-collection FP matrix was not re-run for this single addition
(same scope note as the Meduza and RustyStealer rounds).

## 5. Extractor

`toolsrc/wardenextractor` ships as `extractors/WardenStealer` and
`.exe` (120 extractor binaries per platform in the repo). Standalone
Go, stdlib-only, implements the full EXTRACTOR_SPEC contract
(`KSEXTRACT:JSONFILE:` + `WardenStealer_extractor_output.json`).

Pipeline: minimal PE reader (sections, TLS, import dir, Authenticode
WIN_CERTIFICATE, UPX) → masquerade-identity scan (UTF-16) →
internal-marker and target-battery scan (all anchors decoded at
init from the hex+XOR-0xA7 veil) → per-entry single-byte-XOR brute
force over the string table with keyword-anchored plausibility
scoring (recovers the "Login Data" family on the weakly-obfuscated
round) → encoded-pool inventory (16-byte-stride (VA,len) table walk:
runs, entries, chars, charset) → payload-blob carving (>=100KB
printable runs; carved and sha256'd for identified samples) →
component scoring (identified at score >= 3) with the undecodable
pool/alphabet boundary emitted as limitations.

## 6. IOCs (recovered statically from this corpus)

| Kind | Value | Build(s) |
|---|---|---|
| Masquerade identity | "Exodus Update" / "ExodusUpdate.exe" v26.11.20, CompanyName "Exodus Movement, Inc." | 4cb8f7a1 |
| Signer certificate | self-signed "Exodus Movement, Inc." (C=US, ST=New York), serial `64205A85CE1F1348AA929B14B4620A6CA3C8BBD4`, cert sha256 `93f3bf8b6d24fd5e95d09f53cc65dc2565a7e2f02d135f57f541fc905828be06`, 2026-12-07 → 2036-12-04 (blocklisted) | 4cb8f7a1 |
| Masquerade identity | "Idrumex Service" / idrumex-client.exe v10.19.13.0, "Hustu Group" | a1b811f0, 2e25ddd9 (packed) |
| Masquerade identity | "Enidrind for Windows" / EnidrindClient.exe v6.5.5.11915, "Enidrind LLC" | 732d141b |
| Masquerade identity | "Spostant Application" / spostant-app.exe v6.1.4.23784 | b5296280 |
| Masquerade identity | "Kaclakadara Client" / kaclakadara-app.exe v6.4.6.70 | e15df2d7 |
| Masquerade identity (v0.5.0 wave) | "Dusnial Application" / Dusnial-app.exe v3.8.7.1439, CompanyName "Trobru Interactive" | 0b5cbd82 |
| Masquerade identity (v0.5.0 wave) | "Zifimio Console" / Zifimio.exe v6.11.0.89, (c) 2026 Zifimio | 7476a54e |
| Masquerade identity (v0.5.0 wave) | "Kisniekotex Updater" / KisniekotexApp.exe v2.1.6.27844, "Kisniekotex Inc." (full trademark block) | 86bd1fe1 |
| Masquerade identity (v0.5.0 wave) | "Ufoleo" / ufoleo.exe v2.0.1.18142, "Ofloark Interactive", "Ufoleo for Windows" | f47cf0e5 |
| Morphed shape (v0.5.0 wave) | 664 KB `.fptable` + `_RDATA` + `.tls` standalone, no version info, empty resources | 611ec179 |
| Scheduled task | `schtasks /create /sc onlogon /rl highest /tn "Exodus Update"` | 4cb8f7a1 |
| Run key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` /v ExodusUpdate | 4cb8f7a1 |
| UAC hijack | `HKCU\Software\Classes\ms-settings\shell\open\command` + CLSID `{3E5FC7F9-9A51-4367-9063-A120244FBEC7}` | 4cb8f7a1 |
| Chromium targets | "Login Data", "Login Data For Account", "Secure Preferences", "Preferences", "History" (stored XOR 0x63) | 4cb8f7a1 |
| Wallet targets | atomic, Guarda, Coinomi, WalletWasabi, Sparrow, trezor-suite, ledger-live, BitBoxApp, ZecWallet | 4cb8f7a1 |
| Messenger targets | Telegram Desktop tdata, AyuGram, 64Gram, Kotatogram, Discord leveldb/tokens.txt, Lightcord | 4cb8f7a1 |
| Dev/infra targets | id_rsa, id_ed25519, id_ecdsa, id_dsa, known_hosts, aws, docker, npm, git, kube, ftp | 4cb8f7a1 |
| Anti-VM tokens | vmware, vbox, qemu, sandbox, cuckoo, win-, analysis, Virtio | 4cb8f7a1 (+corpus-wide per Gen) |
| Clipper | `bc1` bech32 substitution prefix | 4cb8f7a1, 96134b2d, a1b811f0, b5296280, e7db56c3, 732d141b |
| Internal markers | orca-dbg.log, src/steal.rs, src/persist.rs, seed.mnemonicstorage.key, `{"v":1,"ts":` | 4cb8f7a1 |
| Rust toolchain | rustc `20ddd01716a87c0fcf06ae4752d85a4abc15bcdf`; chacha20poly1305-0.10.1, cipher-0.4.4, universal-hash-0.5.1, ctr-0.9.2 | 4cb8f7a1 |
| Encoded payload blobs | 96134b2d: 357015 B @0x18e00 + 266186 B @0x72000; b5296280: 347026 B @0x4200 + 310733 B @0x84c00 (sha256 recorded per run) | 96134b2d, b5296280 |
| Delivery form | UPX (upx -d clean; unpacked sha256 2bbcda8215eeea8310f699d50fded3c015269c809efe6657d10612c899417df8) | 2e25ddd9 |

## 7. Validation record

**v1.1.0 (v0.4.2 double-check):** two fixes. (1) The `.fptable` score-3
item is a generic MSVC toolchain section - 13 corpus binaries carry it
(ucrtbase.dll, WebView2Loader.dll, PyInstaller loaders, native builders)
and all mis-identified; the finding now requires the Rust-flavored
`_RDATA` section AND the absence of `.rsrc` (verified: 2/2 real morphed
builds match, 13/13 FPs rejected). (2) scanPool's printable-ratio probes
burned ~10s of CPU per 10MB off-family file; ratio verification now
early-exits exactly and is charged against a 64x-file-size budget, with
all 10/10 real builds still identified.

`work/validations/warden-stealer.json`:

- Extractor positives: 11/11 (the 10 shipped samples + the
  upx-4.2.4-unpacked image of the UPX form) — every sample identified
  with its expected component set (masquerade identity, fake signer
  certificate, encoded pool, payload blobs, .fptable shape, target
  battery, clipper).
- Extractor negatives: 5/5 clean (mysticstealer, oksistealer,
  remusstealer, rustystealer, stealc extractor binaries), the
  pipeline binary, the compiled WardenStealer extractor itself, and
  14/14 synthetic fixtures — all exit 0 with `identified:false`.
- YARA: ID rule fires on 11/11 corpus builds (the UPX form
  post-unpack); 0 fires on every negative control and on the
  compiled extractors; the support rule adds the target-battery
  context on the weakly-obfuscated round.

**v1.2.0 (v0.5.0 wave):** re-validation against five fresh
2026-11/24 - 2026-12/18 builds — extractor 5/5 identified (four
pool-carriers with 144-158 pool entries / 419,434-434,389 encoded
chars / `bc1` clipper prefix, one morphed `.fptable` build), YARA ID
rule 5/5 via the existing pool and `.fptable` disjuncts before any
anchor update; the round adds the rotated identities (Dusnial,
Dusnial-app, Trobru Interactive, Zifimio, Kisniekotex,
KisniekotexApp, Ufoleo, ufoleo.exe, Ofloark Interactive) to the
YARA `$m_` set and the extractor's veiled anchors, so the four
version-info builds now also fire the decisive identity disjunct.
No other family suite fires on the new builds; the updated suite
still fires on none of the 10 PureLogs corpus samples.

## 8. Limitations

- The encoded string pool and the loader payload blobs are not
  decoded: the per-build base64-like alphabet (order AND charset
  morph per build), the per-blob shift and the entropy-coded stream
  are materialized by morphed code, so no data-only recovery was
  possible in this round. The pools and blobs are inventoried,
  hashed and carved instead.
- **Hardcoded C2 domains live inside the encoded pool** and are
  therefore not recovered statically by this extractor version;
  Gen's published domain list (39+ non-exhaustive entries) remains
  the C2 reference for hunting, alongside the per-operator dynamic
  configuration fetched at runtime.
- The UPX delivery form fires only post-stage-4 (verified on the
  manually unpacked image; the pipeline reproduces the unpack at
  runtime).
- The sideload-mode loader (signed EXE + DLL pair) is documented
  from the Gen research but not represented in this corpus; its
  anchors would follow the same masquerade-identity and pool
  signatures.
