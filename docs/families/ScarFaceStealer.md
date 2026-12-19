# ScarFace Stealer

## 1. Overview

ScarFace Stealer is a Go information stealer. The public generation was
documented by SonicWall in March 2026: a Go build padded with
space/rocket-themed junk strings, function names like `main.Microphone`
(audio capture) and `main.Thumbnails` (screenshot capture), the
configuration embedded through Go's `embed` package, and PE timestamps
tampered to a 1969 compile time.

This corpus (v0.4.6, five wild samples collected December 2026) is a
newer campaign generation that departs from the public record in three
statically verifiable ways:

1. **garble obfuscation instead of junk strings** — the payload is a
   garble build: per-build random package and function names
   (`uC1fqQKkV5t.*`, `itvNxLP28OWa.*`, `main.ow4SsGL`,
   `main.v1YyoLwK`), synthesized pseudo build paths
   (`F:\Zlqgrzv\Vbvwhp32\sod.go` — random per build, not author
   paths), the Go build ID stripped, and the string literals
   encrypted (there is no plaintext C2 anywhere in the payload; the
   SonicWall-generation rocket strings and `embed` config are both
   gone).
2. **DLL side-loading delivery instead of a plain EXE** — the payload
   masquerades as System.Data.SQLite's native
   `SQLite.Interop.dll` (the full Robert Simpson version-info
   masquerade, System.Data.SQLite 1.0.114.0, SQLite 3.35.4) and
   exports an `EtwValidatePropertiesAsync` side-load hook plus a
   second export whose RVA points into a virtual-only section tail
   (a runtime-filled pointer — see 3.1).
3. **a certificate-based infrastructure leak** — the operators signed
   the payload with a *genuine* Sectigo domain-validation
   certificate for `cloud38828d.stackpathdns.com` carrying a
   `*.stackpathdns.com` SAN. The certificate identity — not any
   payload string — is the statically recoverable C2 infrastructure
   of this generation.

The four stage-1 builds in the corpus are packed crypter builds of the
**shared flow-walking crypter service** already documented in
`docs/families/RevStealer.md` (the same trampoline engine, layout and
decoy-import conventions): the crypter is a commercial service whose
other customers include RevStealer. Attribution of the packed builds to
the ScarFace campaign therefore rides on the campaign-scoped identity
battery (synthetic corporate version-info identities and self-signed
certificate identities) layered on top of the crypter geometry, with
`meta.priority` resolving the score tie against the crypter service's
other customers.

Everything below was recovered statically; nothing was ever executed,
interpreted or emulated.

## 2. Provenance

- **Public record**: SonicWall, "An In-Depth Look at Scarface Stealer",
  2026-03-16 — the Go stealer generation with rocket-themed junk
  strings, `main.Microphone`/`main.Thumbnails` capture functions,
  `embed`-packaged config and 1969-tampered timestamps. Browser
  credential harvesting, system inventory, HTTP/TLS C2.
- **This corpus**: five MalwareBazaar-tagged wild samples collected
  December 2026 (AES archives with the standard `infected` password).
  The payload's PE timestamp (2025-07-14), the stage-1 certificate
  pack times (2026-06-28 .. 2026-07-23) and the payload certificate
  signing time (2026-04-19) place this campaign generation across
  2025-2026.
- **Relation to the public generation**: same family concept (Go
  stealer, capability set, capture modules), different build
  generation — the corpus builds are garble-processed where the
  public generation used junk-string padding, and they deliver through
  side-loading where the public generation shipped plain executables.
  The capability API battery (3.1) and Go transport stack match the
  documented behavior.

## 3. Technical analysis (all findings static-verified)

### 3.1 The payload DLL (`f37250d8e371c7e5ed61d095203e38cc539121137517632fec3ff6158032a97b`)

4,339,248 bytes, x64 DLL (image base `0x180000000`, console subsystem,
ASLR+DEP, TLS callbacks at `0x1803f0d58`), PE timestamp
2025-07-14 17:57:49Z — a plausible build time, in contrast to the
deliberately falsified stage-1 timestamps.

- **Build**: go1.21.5, MinGW GCC 15.2.0 (MSYS2 Rev8) — the
  `api-ms-win-crt-*` import set is the MinGW runtime battery; the
  build ID is stripped and the pclntab carries per-build random
  identifiers (garble). The `\xff Go buildinf:` / `\xff Go fipsinfo`
  markers survive.
- **Masquerade resource**: the complete System.Data.SQLite identity —
  `ProductName=System.Data.SQLite`, `CompanyName=Robert Simpson, et al.`,
  `FileDescription=System.Data.SQLite Interop Assembly`,
  `OriginalFilename=SQLite.Interop.dll`, `InternalName=SQLite.Interop`,
  `LegalCopyright=Public Domain`, plus the SQLite-specific keys
  (`SQLiteVersion=3.35.4`, `SQLiteSourceId=2021-04-02 15:20:15
  5d4c65779dab868b285519b19e4cf9d451d50c6048f06f653aa701ec212df45e`,
  `SQLiteCompanyName=D. Richard Hipp, et al.`,
  `SQLiteDescription=SQLite Database Engine`,
  `SQLiteCopyright=https://www.sqlite.org/copyright.html`).
  This is the native DLL a .NET application using System.Data.SQLite
  1.0.114.0 side-loads — the deployment trick is dropping this file
  next to a legitimate host that loads `SQLite.Interop.dll`.
- **Exports** (2):
  - `EtwValidatePropertiesAsync` -> RVA `0x21ef80` (`.text`, valid code)
    — the side-load bait the host calls into.
  - `TVpiwnCwOXJhXRaWU` -> RVA `0x468e90` — this lands in `.data`'s
    **virtual-only tail**, `0x5ca90` bytes past the section's raw
    data. The export points into memory that is zero-filled at load
    and filled in at runtime: statically the pointer resolves to
    nothing. A deliberate anti-analysis trait.
- **Capability API battery** (all resolved dynamically — the import
  table stays clean; the names sit in `.rdata` for
  LoadLibrary/GetProcAddress):
  `CryptUnprotectData`, `PFXImportCertStore`,
  `CertEnumCertificatesInStore`, `CertOpenSystemStoreW`,
  `CreatePseudoConsole`, `CreateNamedPipeW`, `CreateServiceW`,
  `WTSQueryUserToken`, `GetForegroundWindow`, `GetKeyboardLayout`.
  This is the DPAPI credential + certificate store + PFX theft +
  pseudo-console command execution + named-pipe/service/WTS
  elevation surface of a full stealer/RAT hybrid, and it matches the
  SonicWall-documented microphone/screenshot capture generation's
  capability class.
- **Transport**: Go `crypto/tls`, `crypto/x509`, `net/http` and
  `http2client` markers are present — HTTP/TLS C2 as documented
  publicly; the garble-encrypted literals hide the endpoint values.
- **Authenticode**: signed with a genuine **Sectigo RSA Domain
  Validation** chain. Leaf `CN=cloud38828d.stackpathdns.com` (serial
  `4BB527DFC7F3B0492B29DA18FE699A6F`, valid 2026-04-18 ..
  2026-07-18), issuer `Sectigo RSA Domain Validation Secure Server CA`
  (serial `00B1CDD23BEEEDD78F58E6B224F4487847`), RFC3161 signing time
  **2026-04-19 13:51:27Z**, 2,608-byte PKCS#7 overlay carrying the
  spcComment `<<<Obsolete>>>` habit. The certificate's SAN is
  `cloud38828d.stackpathdns.com` **and** `*.stackpathdns.com`.
  Domain-validation issuance requires control of the validated
  namespace — the certificate identity is operator infrastructure,
  and it is the only C2-bearing artifact a garble build cannot hide.

### 3.2 Stage-1 crypter build: ValleyPoint (`36bc9c03a537a306fa644f607600c2827a77449ba152564f8d33bfbc034d2948`)

13,865,200 bytes, x64 EXE, PE timestamp 2018-03-25 (stale-by-design —
the crypter service census ships deliberately old timestamps; the
SonicWall generation used 1969).

- **Synthetic identity**: `ProductName=TCP Port Window Snap`,
  `CompanyName=ValleyPoint Peak Software Group`,
  `OriginalFilename=TCPPortWindowSnap.exe`, v10.0.1208.80, FileDescription
  "Compares or validates tcp port window snap side by side on the local
  machine".
- **Self-signed certificate**: leaf `CN=TCP Port Window Snap`
  (serial `63EE0D95BCE2AB874D0DE8B7DDDBFDB1`), subject == issuer,
  validity 2026-07-10 13:02:33 .. 2028-07-10 13:12:33 — a
  **ten-minute** issuance window marking the pack time; RFC3161
  countersigned by the genuine DigiCert chain (DigiCert Trusted Root
  G4 -> G4 TimeStamping RSA4096 SHA256 2025 CA1 -> SHA256 RSA4096
  Timestamp Responder 2025 1), signingTime 2026-07-10 13:02:33Z.
  The pack time, not the PE timestamp, is the real build time.
- **Layout**: hollowed virtual-only `.text/.rdata/.data` (RawSize=0)
  + junk-named `.2J$` (virtual-only, 8.2 MB) + `.* J` (raw
  13,565,440 bytes, entropy 7.80 — the encrypted payload ocean) +
  `.n&F` (512-byte low-entropy stub) + `.rsrc` PNG icon masquerade
  battery (280,576 bytes, entropy 1.63). Imports exactly
  KERNEL32/USER32/GDI32 with one innocent function each — the decoy
  import convention of the crypter service.
- **Crypter geometry**: 55 write trampolines / 83 popfq-lea-call
  tails (corpus band 47-62 / 61-83 — see 3.6).

### 3.3 Stage-1 crypter build: MapleWood (`46af02bed6fe06ce0ca7640eb4ae67837cc96c53c60f5e6c67159a33023fb48e`)

11,809,104 bytes, PE timestamp 2021-03-17 (stale-by-design).

- **Synthetic identity**: `ProductName=Temp File Mode Toggle`,
  `CompanyName=MapleWood Field Software Inc.`,
  `OriginalFilename=TempFileModeToggle.exe`, v5.3.2353.125,
  `SpecialBuild=RTM` — note the *product* identity here is reused by
  a second company in 3.5: the crypter service's identity generator
  pairs one product identity with multiple synthetic companies.
- **Self-signed certificate**: leaf serial
  `3CB94A7E67E0AFB34C99D091BB072BB6` (subject == issuer, ten-minute
  validity 2026-06-28 23:47:53 .. 23:57:53), RFC3161 countersigned by
  the genuine Sectigo timestamp chain (Public Time Stamping Root
  R46 -> CA R41 -> Signer R37), signingTime 2026-06-28 23:47:53Z.
- **Layout**: hollowed `.text/.rdata/.data` + `.icH` (virtual-only,
  6.9 MB) + `.w}p` (raw 11,491,328, entropy 7.83) + `.M&F` stub +
  `.rsrc` PNG icons (300,032 bytes, entropy 2.98); three decoy
  import DLLs.
- **Crypter geometry**: 47 write trampolines / 61 tails.

### 3.4 Stage-1 crypter build: Lwjl dropper variant (`b48def41c659eb047f0ed0b4ce29831a28704028be9b4d923d1d4d3d116c9154`)

15,253,504 bytes, PE timestamp **2103-12-29** (future-tampered — the
same falsification habit in the other direction).

- **Synthetic identity**: `ProductName=Imsjkrnud Wocbgxqebkq
  Dohhfdfaxctw Mouaorhp Framework` (a random-syllable mashup),
  `CompanyName=Lwjl`, `InternalName=iurylwlt`,
  `OriginalFilename=ozwiwbmct.exe`, v10.36.1830.1633,
  FileDescription "High Performance Gcghcj Framework",
  `LegalTrademarks="Lwjl is a registered trademark."` — the identity
  generator's degenerate output when it runs out of plausible names.
- **Unsigned** — the only corpus stage-1 without an Authenticode
  identity.
- **Dropper variant**: imports a full 11-DLL battery including
  `WININET.dll`, `CRYPT32.dll`, `bcrypt.dll` and `Cabinet.dll` —
  download/decrypt capability, not a decoy table.
- **Kit-internal section names retained**: `_RDATA` and `.fptable`
  (the kit-internal section names already documented in this repo
  across stealer-kit builds) survive in the section table.
- **Payload-bearing resources**: `.rsrc` is 549,888 bytes at entropy
  **7.99** — a high-entropy resource section (payload container),
  not an icon battery.
- **Crypter geometry**: 62 write trampolines / 81 tails — the densest
  trampoline build of the corpus.

### 3.5 Stage-1 crypter build: GoldGrove (`d33fe738471c6f21f7f9c2c56893c5e286f110bb0eb242ec1b3f9145fccdaf79`)

12,696,176 bytes, PE timestamp 2021-04-15 (stale-by-design).

- **Synthetic identity**: `ProductName=Temp File Mode Toggle` (the
  product identity shared with 3.3), `CompanyName=GoldGrove Cloud
  Works, LLC`, `OriginalFilename=TempFileModeToggle.exe`, v2.12.10.0.
- **Self-signed certificate**: leaf serial
  `1B593864D8800E8248D4E9890AAE5F3C` (subject == issuer, ten-minute
  validity 2026-07-23 15:28:21 .. 15:38:21), RFC3161 countersigned
  by the genuine Sectigo timestamp chain, signingTime 2026-07-23
  15:28:21Z.
- **Layout**: hollowed `.text/.rdata/.data` + `.n{Q` (virtual-only,
  7.4 MB) + `.B'#` (raw 12,384,256, entropy 7.83) + `.3KC` stub +
  `.rsrc` PNG icons (293,376 bytes, entropy 2.73); three decoy import
  DLLs.
- **Crypter geometry**: 57 write trampolines / 81 tails.

### 3.6 The shared flow-walking crypter service

All four stage-1 builds carry the same engine documented in
`docs/families/RevStealer.md`:

- the write trampoline `mov qword [rsp+d8],imm32; push qword [rsp];
  popfq; lea rsp,[rsp+d8]; call rel32`
  (`48 C7 44 24 ?? ?? ?? ?? ?? FF 74 24 00 9D 48 8D 64 24 ?? E8`),
  its `pushfq; movabs r64,imm64` heads
  (`9C 4? B? ...`) and `popfq; lea rsp,[rsp+d8]; call` tails
  (`9D 48 8D 64 24 ?? E8`);
- 47-62 write trampolines and 61-83 tails per build (the same bands
  as the RevStealer corpus);
- hollowed virtual-only `.text/.rdata/.data` section headers retained
  in front of the packed payload;
- multi-MB junk-named raw payload sections at entropy 7.8+;
- one-function decoy import DLLs (or the full dropper battery on the
  variant-B build);
- deliberately falsified PE timestamps.

`RevStealer_Crypter_ID` (w3) therefore legitimately fires on these
builds — the crypter is a shared commercial service, not a family
trait. The ScarFace suite does not try to out-muscle it on geometry;
instead `ScarFace_Stage1_ID` requires the campaign identity battery
(2 corporate-identity anchors, at least one company name) *on top of*
the same geometry and carries `meta.priority = 10`, so the 4-4 score
tie on ScarFace campaign builds resolves to ScarFace while genuine
RevStealer builds (which carry none of the campaign identities and so
never satisfy `ScarFace_Stage1_ID`) stay RevStealer.

### 3.7 The campaign certificate infrastructure (timeline)

| Time (UTC) | Event |
|---|---|
| 2025-07-14 17:57:49 | payload DLL PE timestamp (real build time) |
| 2026-04-18 13:51:27 | Sectigo DV cert for cloud38828d.stackpathdns.com issued (leaf serial 4BB527DFC7F3B0492B29DA18FE699A6F, SAN cloud38828d.stackpathdns.com + *.stackpathdns.com, valid to 2026-07-18) |
| 2026-04-19 13:51:27 | payload DLL Authenticode signing time |
| 2026-06-28 23:47:53 | MapleWood stage-1 packed (self-signed leaf serial 3CB94A7E..., Sectigo TSA) |
| 2026-07-10 13:02:33 | ValleyPoint stage-1 packed (self-signed leaf serial 63EE0D95..., DigiCert TSA) |
| 2026-07-23 15:28:21 | GoldGrove stage-1 packed (self-signed leaf serial 1B593864..., Sectigo TSA) |
| (undated) | Lwjl dropper variant packed (unsigned, future-tampered timestamp) |

The stage-1 self-signed leaves are issued with ten-minute validity
windows whose notBefore equals the RFC3161 signing time — each leaf
was generated seconds before signing and abandoned afterwards. The
certificate serials are per-build IOCs; the `cloud38828d.stackpathdns.com`
/ `*.stackpathdns.com` identity is the campaign's infrastructure
anchor.

## 4. YARA suite

`rules/scarface_suite.yar` — five rules, weights summing to 6 on the
payload and 4 on each stage-1 build:

| Rule | Weight | Fires on | Logic |
|---|---|---|---|
| `ScarFace_Payload_ID` | 3 | payload DLL | wide SQLite masquerade battery (UTF-16 VS_VERSION_INFO forms only) + Go buildinf marker + 6 of 10 capability APIs |
| `ScarFace_Payload_Signing` | 2 | payload DLL | the campaign certificate identity (cloud38828d.stackpathdns.com / *.stackpathdns.com) with the Sectigo DV issuer or the `<<<Obsolete>>>` spcComment, and a SECURITY directory present |
| `ScarFace_Payload_Support` | 1 | payload DLL | 3 of: masqueraded SQLite source id (wide), go1.21.5, MSYS2 MinGW, CreatePseudoConsole, WTSQueryUserToken, CreateNamedPipeW |
| `ScarFace_Stage1_ID` | 3 (priority 10) | all 4 stage-1 | crypter geometry bands (>=40 trampolines, >=55 tails, hollow battery, >=4 MB entropy>=7.0 junk raw) + 2 identity anchors with >=1 company name |
| `ScarFace_Stage1_Crypter` | 1 | all 4 stage-1 | the campaign-agnostic crypter service layout (hollow battery + junk raw section); weight 1 by design — it also fires on the service's other customers and never outvotes their w3 identification |

The wide-form masquerade strings in `ScarFace_Payload_ID` are a
deliberate construction: only a real masquerade resource carries the
UTF-16 forms, so no compiled Go tooling (including this repo's own
extractors, which store anchors XOR-hex-encoded) can ever satisfy the
battery from plaintext ASCII component strings — the negative-corpus
self-match that motivated the guard is impossible by construction.

## 5. Extractor

`toolsrc/scarfaceextractor` (+ `extractors/ScarFace{,.exe}`, linux and
windows amd64, go1.24.5, `-trimpath -ldflags "-s -w"`, grabberkit
shared framework). Static analysis only.

Two identification paths, mirroring the suite:

- **`go-payload-dll`**: >=8 of 13 wide masquerade anchors + a Go
  build-info marker + >=6 of 10 capability APIs (the same
  wide-form-only construction as the YARA rule). Emits the full
  masquerade version-info map, the Go build settings (version,
  MinGW toolchain, stripped build ID), the garble pseudo build paths
  (labeled as synthetic, not author paths), the export table with
  the virtual-only-tail anomaly decoded, the capability battery, the
  Go transport markers, the parsed Authenticode chain (subjects,
  serials, validity, RFC3161 signing time in DER order) and the
  certificate identity as **C2 infrastructure IOCs**
  (`cloud38828d.stackpathdns.com`, `SAN:*.stackpathdns.com`).
- **`stage1-crypter`** (with the matched campaign template as a
  suffix: `valleypoint-tcpportwindowsnap`, `maplewood-...`,
  `goldgrove-...`, `lwjl-imsjkrnud-framework+dropper`): requires the
  crypter shape AND >=2 campaign identity anchors AND the
  trampoline geometry bands. Emits the synthetic identity map, the
  crypter metrics (write-trampoline / tail counts at the corpus
  bands), the kit-internal section names when retained, the dropper
  import battery when present, the .rsrc classification (PNG icon
  masquerade vs high-entropy payload container), the parsed
  self-signed certificate identity (serial, ten-minute validity
  shape, TSA authority) or the unsigned note, and the timestamp
  classification (stale-by-design / future-tampered / plausible
  against the campaign window).

The packed stage-1 body is not decrypted (the encrypted payload
ocean carries no ScarFace bytes; the RevStealer extractor documents
the same boundary for the same service).

## 6. IOCs (recovered statically from this corpus)

Infrastructure:

- `cloud38828d.stackpathdns.com` — payload certificate leaf CN
  (Sectigo DV, serial `4BB527DFC7F3B0492B29DA18FE699A6F`)
- `*.stackpathdns.com` — certificate SAN (wildcard)
- Sectigo RSA Domain Validation Secure Server CA, serial
  `00B1CDD23BEEEDD78F58E6B224F4487847` — issuing CA of the payload cert

Campaign identity certificates (self-signed, per-build serials):

- `63EE0D95BCE2AB874D0DE8B7DDDBFDB1` (TCP Port Window Snap / ValleyPoint, DigiCert TSA)
- `3CB94A7E67E0AFB34C99D091BB072BB6` (Temp File Mode Toggle / MapleWood, Sectigo TSA)
- `1B593864D8800E8248D4E9890AAE5F3C` (Temp File Mode Toggle / GoldGrove, Sectigo TSA)

Capability surface (dynamic resolution, payload): DPAPI
(`CryptUnprotectData`), certificate stores (`CertEnumCertificatesInStore`,
`CertOpenSystemStoreW`), PFX import, `CreatePseudoConsole`,
`CreateNamedPipeW`, `CreateServiceW`, `WTSQueryUserToken`.

SHA-256s (see the validation record for md5/sha1/sizes):

```
36bc9c03a537a306fa644f607600c2827a77449ba152564f8d33bfbc034d2948
46af02bed6fe06ce0ca7640eb4ae67837cc96c53c60f5e6c67159a33023fb48e
b48def41c659eb047f0ed0b4ce29831a28704028be9b4d923d1d4d3d116c9154
d33fe738471c6f21f7f9c2c56893c5e286f110bb0eb242ec1b3f9145fccdaf79
f37250d8e371c7e5ed61d095203e38cc539121137517632fec3ff6158032a97b
```

## 7. Validation record

`work/validations/scarface-stealer.json` — 5/5 corpus positives
(payload: score 6, three rules; each stage-1: score 4, two rules),
678-file negative matrix at zero extractor identifications (repo
fixtures, sample_tests, all shipped extractor binaries including both
ScarFace builds, both pipeline binaries, 400 system ELF files;
slowest run 0.07 s), zero YARA fires on the same negative set, zero
self-matches, cross-family matrix documented in the record, pipeline
end-to-end at v0.4.6 verified on the payload (Garble generic layer +
ScarFace 6, C2 infra recovered) and on the stage-1 tie scenario
(ScarFace 4 vs RevStealer 4 resolved by priority to ScarFace, RevStealer
reported as runner-up).

## 8. Limitations

- The garble-literal config of this generation is not statically
  decryptable: the operator C2 endpoint lives in encrypted literals
  and the certificate identity is the recoverable infrastructure
  anchor. Runtime config recovery would require the operator key
  (out of scope — nothing is ever executed).
- The stage-1 encrypted payload ocean is not unpacked by this repo
  (the crypter service has no mapped static unpacker; the RevStealer
  round documents the same boundary). Attribution of stage-1 rests
  on the campaign identity battery plus the shared crypter geometry.
- The campaign identity templates are generation-scoped: future
  ScarFace campaigns using the same crypter service with *new*
  synthetic companies will hit the campaign-agnostic
  `ScarFace_Stage1_Crypter` support rule (w1) but not
  `ScarFace_Stage1_ID`. New template names extend the anchor
  battery (see the extractor's `sc_id_*` set).
- The Whitesnake WSR$ QA guard shipped with this round trades a
  theoretical lone-WSR$ positive (no other anchor in the same file)
  for eliminating a demonstrated 4-byte random collision FP class;
  every corpus form documented in the Whitesnake suite carries a
  second anchor by construction.
