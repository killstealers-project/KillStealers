# Changelog

## v0.5.0 — 2026-12-19

**PureLogs Stealer** family support (new family, the PureCoder
multi-format kit round) plus a **Warden Stealer corpus wave 2**
re-validation. The 15-sample operator upload splits into ten PureLogs
carriers in five formats — js, bat, ps1, msi and exe — and five fresh
2026-11/12 Warden builds. PureLogs is the .NET infostealer sold by
"PureCoder" since late 2022 (Malpedia `win.purelogs`, the
zgRAT-mislabel documented by Netresec), delivered here through the
vendor's own crypter ecosystem: every chain converges on a tiny
in-memory .NET loader (per-build `MACHINEE.WHORE.LAUNCHER` /
`Axion.Saw` siblings) hollowing a signed .NET Framework host
(`MSBuild.exe` / `aspnet_compiler.exe`). The submitter's ".NET
Reactor" hypothesis is refuted by the outer stubs — the carriers are
the crypter's own AES-resource stub shape with deliberately corrupted
metadata tables. Everything below was recovered statically; nothing
was ever executed, interpreted or emulated.

### Added — PureLogs Stealer

- `rules/purelogsstealer_suite.yar` — four rules. `Kit_ID` (weight 3)
  anchors: the .NET stub split-injection cluster (the `#US` UTF-16
  fragment battery reassembling VirtualAlloc / WriteProcessMemory /
  kernel32.dll, gated on the CLR directory), the per-build loader
  identities, the `PS Secure Loader - Advanced Decryption Engine v2`
  chain, the stage-5 module markers (`::CodeNotion::`,
  `Get-Radix93Bytes`, `Undo-VaultFrame`, `New-DialBox`), the
  `System.Management.Automation.AmsUtils` AMSI-bypass token, the
  stage-5 persistence identities (KernelDataServices /
  UserRuntimeBroker / ServiceHostManager.bat), the MSI shape (OLE +
  MSCF + AppModule), the BAT hex-chunk family (20+ `set
  "_<prefix>NNN=<hex512+>"` lines — a count no benign batch file
  reaches) and both JScript obfuscator templates (the `expand.exe`
  fromCharCode array / the labeled hex-blob + junk-generator count).
  Two hunt rules (weight 2) cover the joiner forms: the decoy-binder
  entropy cliff (`math.entropy` head/tail windows inside a >1 MB
  .text) and the 14 MB joiner shape (hash-renamer + dual `_Cor*Main`
  strings + >1 MB overlay). `Kit_Support` (weight 1) carries the
  hollowing hosts and vault vocabulary, 3-of gated.
- `toolsrc/purelogsextractor` → `extractors/PureLogsStealer{,.exe}`
  (v1.0.0) — a per-format chain extractor. The **BAT cascade is
  reversed end-to-end**: hex-chunk family discovery → stage-2 base64
  reassembly with env-var key discovery → stage-3 XOR-chain decode →
  the SHA-256 self-integrity gate **verified against the carrier**
  (expected hash matches the first 256 bytes exactly) → the verified
  four-pass payload cascade — custom rolling-XOR, RC4-variant with
  the `S[i]+S[j]+i` PRGA index, ROR+subtract, and a Fisher-Yates
  substitution seeded from `BitConverter.ToInt32(fst,0)` through a
  faithful port of .NET Framework `System.Random` (Knuth
  subtractive, `MSEED = 161803398`, seed-array write-back; the port
  is byte-exact against the corpus) — producing a gzip stream whose
  .NET `GZipStream`-shaped header is the correctness seal; then the
  995,673-byte stage-4 batch module, the `::CodeNotion::` tail-carve
  and the 993,612-byte stage-5 module inventory (rad-93 blobs,
  per-build alphabet, hollowing host, `JyAv.IgVhW.molI` entry
  tokens, AMSI-bypass set, scheduled-task persistence). The **PS1
  chain is reversed end-to-end**: inline AES-256-CBC key/iv → the
  "Layer Reversal Engine Variant 24B (Alt-D)" stage-2 →
  masked-blob loader extraction (the 53,760-byte `MACHINEE.dll`,
  sha256 recorded, PDB-path leak) + the 818,176-byte plaintext
  payload PE (a sibling build of the uploaded `b31b65e2` stub
  template) + the `aspnet_compiler.exe` hollowing host. The EXE
  format: corruption-tolerant `#US` walking (13 per-build key-string
  candidates + the 17-hit split-marker battery extracted), encrypted
  managed-resource carve+hash (payload + config-sized blobs), the
  AES standard-derivation probe with strict magic checks, the
  entropy-cliff binder carve and the joiner resource inventory. MSI
  and JS inventories complete the set. All anchors hex-XOR-0xA7
  veiled; the compiled extractor fires nothing on any suite.
- `docs/families/PureLogsStealer.md` — the full family reference
  (chain diagrams per format, the AES-stub anatomy, the BAT cascade
  math, the loader/hollowing chain, the IOC table, honest
  limitations).
- `work/validations/purelogs-stealer.json` — extractor 10/10
  positives with per-format component sets, 133/133 clean negatives
  (130 extractor binaries + pipeline + sample_tests), the 5 Warden
  builds clean, 43 ms max timing; YARA 10/10 corpus fires (8 ID + 1
  Binder_Hunt + 1 Joiner_Hunt), zero fires across the extended
  4,104-file negative corpus, one documented AgentTesla weight-1
  support residual (below family-winning threshold alone), zero
  cross-family fires from the 136-suite matrix in the other
  direction.

### Changed — Warden Stealer corpus wave 2

- The five fresh 2026-11/24 - 2026-12/18 builds (four pool-carriers
  with newly rotated masquerade identities — **Dusnial** /
  **Trobru Interactive**, **Zifimio**, **Kisniekotex Inc.**,
  **Ufoleo** / **Ofloark Interactive** — plus one more morphed
  `.fptable` standalone) **fire the existing suite out of the box**:
  5/5 via the encoded-pool and `.fptable` disjuncts before any anchor
  change, and the shipped extractor identifies 5/5 with pool stats
  (144-158 entries, 419,434-434,389 encoded chars) and the `bc1`
  clipper prefix.
- `rules/wardenstealer_suite.yar` + `toolsrc/wardenextractor` →
  v1.2.0: the nine rotated identity strings added to the `$m_` set
  and the veiled extractor anchors, so the four version-info builds
  now also fire the decisive identity disjunct. No other disjunct
  changed; `work/validations/warden-stealer.json` gains the wave-2
  section (0/135 other-suite fires on the new builds; the updated
  suite fires on none of the PureLogs corpus).

### Validation summary (v0.5.0)

- Extractor fleet: 131 binaries per platform (130 + the new
  PureLogsStealer), all anchor-veiled, zero self/corpus fires.
- YARA: 136 rule files; the full 4,104-file extended negative corpus
  (all repo binaries + the older ASK/Needle/ScarFace/StormKitty
  rounds' file sets) is clean against every new or changed rule.
- Pipeline version 0.5.0; `config/families.json` gains the
  `purelogsstealer_suite.yar` → `PureLogsStealer` mapping; repo
  tests green.

## v0.4.6 — 2026-12-19

**ScarFace Stealer** family support — the five-sample wild corpus round
(four packed stage-1 crypter builds plus the garble Go payload DLL,
December 2026 generation). ScarFace is the Go information stealer
publicly documented by SonicWall (March 2026: the rocket-junk-string
generation with `main.Microphone`/`main.Thumbnails` capture, `embed`
config, 1969-tampered timestamps). This corpus is a newer campaign
generation: garble name/literal obfuscation replaces the junk strings
(no plaintext C2 anywhere), delivery moves to a full
`SQLite.Interop.dll` side-loading masquerade (System.Data.SQLite
1.0.114.0 / SQLite 3.35.4, `EtwValidatePropertiesAsync` export plus a
runtime-filled virtual-tail export), and the statically recoverable C2
infrastructure is the payload's **genuine Sectigo DV certificate for
`cloud38828d.stackpathdns.com` with a `*.stackpathdns.com` SAN** — the
operators signed their malware with a real CA-issued certificate for
their own infrastructure hostname. Everything below was recovered
statically; nothing was ever executed, interpreted or emulated.

### Added — ScarFace Stealer

- `rules/scarface_suite.yar` — five rules in two forms. The payload
  form is identified through the WIDE (VS_VERSION_INFO) SQLite
  masquerade battery — the UTF-16 forms exist only in a real
  masquerade resource, so no compiled Go tooling can ever satisfy
  them — plus the Go build-inf marker and 6-of-10 dynamic-resolution
  capability APIs (DPAPI, cert stores, PFX import, pseudo-console,
  named pipes, services, WTS tokens); the signing rule pins the
  campaign certificate identity (cloud38828d / *.stackpathdns.com
  with the Sectigo DV issuer or the `<<<Obsolete>>>` spcComment); the
  support rule carries the masqueraded SQLite source id, go1.21.5,
  the MSYS2 MinGW toolchain and the capability fringe (payload score
  6). The stage-1 form is **campaign-scoped**:
  `ScarFace_Stage1_ID` (w3, `meta.priority=10`) requires the observed
  synthetic corporate identity templates (ValleyPoint / MapleWood /
  GoldGrove / Lwjl — 2 identity anchors with at least one company
  name) on top of the shared flow-walking crypter geometry at the
  corpus bands (47-62 write trampolines, 61-83 tails, hollowed
  virtual-only `.text/.rdata/.data`, multi-MB junk-named raw
  sections); the campaign-agnostic `ScarFace_Stage1_Crypter` (w1)
  documents the shared service layout without ever outvoting another
  family's w3 identification. 5/5 corpus positives (11/11 expected
  fires), 0 fires on 678 negatives, 0 self-matches.
- `toolsrc/scarfaceextractor` + `extractors/ScarFace{,.exe}` — two
  identification paths mirroring the suite. The payload path emits
  the full masquerade version-info map, Go build settings (go1.21.5,
  MinGW GCC 15.2.0 MSYS2 Rev8, stripped build ID), the garble
  pseudo build paths (labeled synthetic — not author paths), the
  export table with the virtual-only-tail anomaly decoded
  (`TVpiwnCwOXJhXRaWU` -> RVA 0x468e90, 0x5ca90 bytes past the
  `.data` raw data: a runtime-filled pointer), the capability
  battery, the Go transport markers and the parsed Authenticode
  chain (subjects, serials, validity, RFC3161 signing time in DER
  order: 2026-04-19 13:51:27Z) with the certificate identity
  reported as **C2 infrastructure IOCs**. The stage-1 path emits the
  synthetic identity map, crypter metrics at the corpus bands, the
  kit-internal `_RDATA`/`.fptable` sections and the dropper import
  battery (WININET/CRYPT32/bcrypt/Cabinet) on the variant-B build,
  the .rsrc classification (PNG icon masquerade vs 549,888-byte
  entropy-7.99 payload container), the self-signed certificate
  identities (serials, ten-minute validity shape, DigiCert/Sectigo
  TSA) and the timestamp census (stale-2018/2021 and future-2103
  falsifications). 678-file negative matrix at zero identifications,
  slowest run 0.07 s.
- `docs/families/ScarFaceStealer.md` — the family reference: the
  public-vs-corpus generation gap, the side-loading masquerade, the
  runtime-filled export, the campaign certificate timeline
  (2025-07-14 payload build .. 2026-07-23 stage-1 packs), the shared
  crypter service census and the campaign-scoped attribution policy.
- `work/validations/scarface-stealer.json`.
- `config/families.json` — `scarface_suite.yar` → ScarFace.

### Fixed — cross-family QA surfaced by the round

- **RevStealer crypter tie** (by-design resolution, documented):
  `RevStealer_Crypter_ID` (w3) legitimately fires on three of the
  ScarFace stage-1 builds — the flow-walking crypter is a shared
  commercial service (already documented as such in the RevStealer
  reference; the ScarFace trampoline band 47-62 sits inside the
  RevStealer corpus band 40-86, so no count threshold can separate
  the customers). Resolution: the ScarFace stage-1 ID carries
  `meta.priority=10`, so the 4-4 score tie on ScarFace campaign
  builds resolves to ScarFace with RevStealer as runner-up, while
  genuine RevStealer builds carry none of the campaign identities
  and never satisfy the ScarFace ID — both sides keep their true
  family. Pipeline end-to-end verified.
- **Whitesnake `Whitesnake_Suite`** (w3): the 4-byte `WSR$` anchor
  fired on a ScarFace stage-1 build through a single random
  collision inside the 13.5 MB mutated payload section. QA guard
  (the v0.4.3 Mops / v0.4.4 Warden / v0.4.5 RedMeta gate lineage):
  the condition is now `($a1 or $a3 or $a4) or 2 of them` — the
  three long anchors still identify alone, a lone `WSR$` hit
  requires one corroborating anchor, and every documented Whitesnake
  form carries a second anchor by construction. The AgentTesla w1
  decoy-dword residual on the payload is tolerated per the repo bar
  (runner-up at 1 in the pipeline scoring).

### Housekeeping

- families.json now maps 132 suites; 135 rule files, 129 extractor
  binaries per platform, 124 family docs.
- pipeline version bumped to 0.4.6; `go vet` clean; prebuilt
  `killstealers-linux-amd64` and `killstealers.exe` rebuilt
  (go1.24.5, `-trimpath -ldflags "-s -w"`); pipeline end-to-end
  smoke verified with the bundled yara 4.5.2 CLI (payload: Garble
  generic layer + ScarFace 6, C2 infra recovered from the
  certificate; stage-1 tie scenario: ScarFace 4 vs RevStealer 4
  resolved by priority, RevStealer runner-up, no tie() report).

## v0.4.5 — 2026-12-19

The **three-family round**: StormKitty, ThunderKitty and SryxenGo.
Everything below was recovered statically; nothing was ever executed,
interpreted or emulated.

### Added — StormKitty (the LimerBoy lineage as its own family)

- `rules/stormkitty_suite.yar` — five rules across three generations.
  The classic Neko-era stub is family-decisive through the StringsCrypt
  PBKDF2 chain (salt + the ASCII URL password
  `https://github.com/LimerBoy/StormKitty` itself) **plus** the wide
  `Neko` project name and the namespace/report battery; the 2025
  upstream generation requires both StormKitty namespaces with the
  msgid.dat/history.dat keylog archives and explicitly excludes the
  already-covered rebrand families' branding; the AppHelper successor
  requires the wide AppHelper identity + 6-of-16 (Collector/Swapper/
  KeyLog namespaces, httpdebugger lifters, Add-MpPreference drops,
  stage2.exe, KeePassDump, RemoteControl, SecondStage, StayAwake,
  api.anonfilesnew.com). 3/3 wild-sample positives, 11/11 source
  positives, 0 fires on 608 negatives and 0 self-matches.
- `toolsrc/stormkittyextractor` + `extractors/StormKitty{,.exe}` —
  full static config decryption for both chains: the classic
  PBKDF2 constants, and for the rekeyed AppHelper builds a key
  recovery that walks the metadata FieldRVA table (0x1D), collects
  the 16-byte salt candidates and printable password candidates from
  the static arrays, and brute-forces the PBKDF2 combinations against
  the first ciphertext (corpus recovery: password
  `AppHelper/3f91261f7b4b4f6a948e`). Every `CRYPTED:`/`ENCRYPTED:`
  literal is decrypted from both #US heap walks **and** an
  alignment-independent UTF-16 needle scan (the classic corpus stores
  literals at odd-aligned heap offsets that aligned walkers miss),
  with tolerant unpadded-base64 handling; each plaintext is
  classified (Telegram token/chat, webhook, per-coin clipper wallets,
  AnonFiles key). Live IOCs recovered from all three samples: two
  Telegram bot tokens, chat ids, a Discord webhook, eleven clipper
  wallet addresses, the AnonFiles key and the anonfilesnew.com
  endpoint. Fork branding (MeltStealer/PryntStealer) is detected and
  reported as the family boundary instead of identifying; source
  variants are guarded by a printable-body check so compiled binaries
  (including the compiled fork-family extractors) can never identify
  as source.
- `docs/families/StormKitty.md` — the lineage reference (the config
  primitive, the classic module surface, the AppHelper generation
  with the recovered key material, the corpus non-targets).
- `work/validations/storm-kitty.json`.
- `config/families.json` — `stormkitty_suite.yar` → StormKitty.

### Added — ThunderKitty (source-only round)

- `rules/thunderkitty_suite.yar` — three rules: the compiled stub
  identified through the `ThunderKitty-Grabber` module path (survives
  in pclntab function names) + the ThunderKittyGrab/anti-VM wrapper +
  3-of-10 kit literals (the telebottoken/telechatid constants, the
  live EvilBytecode defender-script delivery URL, the fake-error
  MessageBoxW pair, localhost:6969/yoink, PatchAmsi/PatchEtwEventWrite,
  DisableTaskMgr, reagentc.exe); a garble-tolerant support rule; and
  the builder/source rule (Fyne widget labels, the embedded stub
  template). The shared telegramsend boilerplate is an honest
  non-identifying file. PE forms validated against an inert synthetic
  PE built with the repo's own fixturegen PE-builder skeleton
  (marker strings only, no code; not shipped in the fixture corpus).
- `toolsrc/thunderkittyextractor` + `extractors/ThunderKitty{,.exe}`
  — variants stub / stub-strings-only / builder / source: recovers
  the stamped Telegram credentials from the Go string tables, the
  delivery/dev endpoints as IOCs, the AMSI/ETW/trollware battery and
  Go build metadata; discriminates builder binaries from stubs.
- `docs/families/ThunderKitty.md` (the builder anatomy, the stub
  flow, the 37+10 browser maps, the AMSI+ETW patcher),
  `work/validations/thunder-kitty.json`,
  `config/families.json` — `thunderkitty_suite.yar` → ThunderKitty.

### Added — SryxenGo (the original Go generation of Sryxen)

- `rules/sryxengo_suite.yar` — four rules: the Go harvester through
  the `sryxen/` module-path function names + the DevTools
  cookie-lift battery (--remote-debugging-port=9222,
  localhost:9222/json), the hardcoded
  `Global\3575659c-…` mutex, the Microsoft-Display-Driver-Manager
  Run key and the Defender-Threat-Intelligence-Handler scheduled
  task; the dropper through /logAgent + the EvilBytecode
  sryxen_loader.ps1 delivery URL + the %…% template placeholders; the
  panel and harvester source rules (SryxenStealerC2,
  /generate-payload, api_key.json, the SRYXEN_ key prefix, the
  dQw4w9WgXcQ Discord regex). Byte-clean disjoint from the
  already-covered C++ rewrite (EndSED/SED-xor_key suite).
- `toolsrc/sryxengoextractor` + `extractors/SryxenGo{,.exe}` —
  variants harvester / dropper / panel-source / dropper-template-
  source / harvester-source: surfaces the persistence identities as
  IOCs, the /logAgent endpoint, the loader delivery URL, the SRYXEN_
  panel key and the unbuilt-vs-built template state.
- `docs/families/SryxenGo.md` (the panel architecture, the dropper
  flow, the DevTools technique, the module maps),
  `work/validations/sryxengo.json`,
  `config/families.json` — `sryxengo_suite.yar` → SryxenGo.

### Fixed — cross-family QA surfaced by the round

- **RedMeta `META_WALLET_EXTENSION_HUNT`** (confidence=high, 3
  pipeline points) fired on the AppHelper-generation builds: the
  AppHelper stub is a wallet+Discord hunter and satisfied the 2-of
  conjunction through the generic `dQw4w9WgXcQ`/`Coinbase` pair
  alone. Three StormKitty-lineage identity anchors (AppHelper wide,
  Collector.Banking, Swapper) are now negative guards on the rule —
  the same shape as the v0.4.3 Warden sqlite fix; RedLine/Meta builds
  carry no AppHelper identity, so their coverage is unchanged (the
  rule's only repo-material reference, `sample_tests/RedLine.exe.bin`,
  was and remains a non-fire). The AppHelper pipeline scoring is now
  StormKitty 4 with only tolerated weight-1 residuals.

### Housekeeping

- families.json now maps 131 suites; 134 rule files, 128 extractor
  binaries per platform, 123 family docs.
- pipeline version bumped to 0.4.5; `go vet` clean; `go test ./...`
  green; prebuilt `killstealers-linux-amd64` and `killstealers.exe`
  rebuilt (go1.24.5, `-trimpath -ldflags "-s -w"`); pipeline
  end-to-end smoke verified (StormKitty dispatches through the full
  stage 5→6 path on both generations).
- corpus non-targets documented and excluded: the tiny .NET stage-1
  `d96d55fb` and the two protector-packed mobsync.exe-masquerading
  natives (payloads not recoverable statically) — no forced
  identification.

## v0.4.4 — 2026-12-19

**NeedleStealer** family support — the wild five-sample corpus round
(four MalwareBazaar-tagged payloads plus one delivery stage, December
2026 generation). NeedleStealer is a modular stealer framework publicly
documented by Malwarebytes (April 2026: the modular Go infostealer
with functions in the `ext` package, the browser-controlling extension
module, API-key-calling malicious extensions, Rust Ledger/Trezor/Exodus
wallet spoofers, iviewers.dll hijacking and Amadey/GCleaner/
CountLoader distribution) and Arctic Wolf Labs (July 2026: the
CastleLoader/Noidret chain with the Rust desktop wallet spoofer and
the Go ad-blocker-extension installer). This corpus adds the
undocumented third payload module — the Rust `needle_client`
hidden-desktop remote agent — plus the `aethsync` .NET Native AOT
loader and the "Ruecker and Sons" fake-CA-signed crypter stage. The
three payload modules are needle-branded end to end and the two Go
builds share one live panel key (`alk_2c0b08f3…`, the `alk_` panel
API-key format) across two operator domains (allremdeskriki.com /
dubl2allremriki.com). Nothing was ever executed.

### Added

- `rules/needlestealer_suite.yar` — seven component rules across the
  five corpus shapes. The Go core (`needle-app`, go1.25.0, 403
  recovered function symbols, modernc.org/sqlite) is family-decisive
  through the `/api/v2/needle-core/data/{config,upload,session/init,
  session/progress}` session-API battery plus the main-package run
  battery (runChromium/runFirefox/runTelegram/runWallets/runFTPs/
  packAndUpload/killBrowsers/withMetaLock); the Go extension
  interceptor (module `text`, go1.24.0 — the Malwarebytes `ext`
  package) through the Secure-Preferences interception config tags
  (harvest_two_factor, intercept_original_password, pin/smart_pin_
  replaced_extensions, ext_manifest…) with the base.zip/ctrl.zip/
  meta.zip harvest bundles and the localhost:9642 extension↔host
  API; the Rust remote agent through the needle_secret/needle_server
  embedded-cfg.json JSON keys with the hidden-desktop object battery
  (NeedleRemoteAgent, `Local\NeedleRemoteAgentSingle`,
  needle-hidden-capture/-input, NeedleHidden* profiles,
  needle_client.pdb). The aethsync Native AOT loader (.gfx encrypted
  container + Moonshine.Core/Peridot identity) and the
  German-typo Config* crypter with its operator-run fake CA
  ("Ruecker and Sons Autorite de Certification", leaf serial
  0E9B188E…, genuine DigiCert RFC3161 timestamping only) carry
  advisory weight-2 rules with the co-occurrence attribution
  documented. 5/5 corpus positives at the intended weights, 0 fires
  on 1,303 negatives (fixtures, sample_tests, all 124 shipped
  extractor binaries, both pipeline binaries, system files, and the
  entire ASK Stealer kit as off-family material) and 0 self-matches.
- `toolsrc/needlestealerextractor` + `extractors/NeedleStealer{,.exe}`
  — real static extractor for five variants (go-core,
  go-interceptor, rust-remote-agent, aethsync-loader, signed-crypter)
  built on the operator's draft extractor concept (the JSON fragment
  scan) and rewritten to the repo contract. It recovers the embedded
  cfg.json contracts verbatim (the interceptor's eleven config keys
  including smart_pin_replaced_extensions=true and the ext_manifest
  pinning shape; the agent's needle_server/needle_secret/auto_start/
  debug), the `alk_` panel key set, the `/api/v2` server URLs with a
  Go string-table artifact filter, Go build metadata (version, build
  ID, module, `-trimpath`), the `.cfg` builder-patchable zeroed
  config slot and the `.meta` position-independent blob — both
  carved as forensic artifacts alongside the embedded JSON blocks —
  the aethsync `.gfx`/junk-overlay container metrics, and the
  crypter's Authenticode program digest
  (24664c01…D11B) and fake-CA subject strings parsed out of the
  WIN_CERTIFICATE blob. 5/5 positives, 0 identification fires on
  2,175 negatives, off-family hot path 0.03 s; all 139 anchors
  XOR-hex-encoded so the compiled binaries cannot self-match.
- `docs/families/NeedleStealer.md` — the full family reference: the
  403-function needle-app module map (including the hand-rolled
  `x64asm` runtime assembler → `buildShellcode` → `decryptViaInjection`
  chain that runs `IElevator::DecryptData` inside a live browser
  process, the ABE v10/v20/dpapi decrypt ladder, the Firefox
  key4.db/PBES2 chain, the SeCo/Exodus/Electrum/Monero/Armory wallet
  set, the doc grabber, the session keepalive/upload API), the
  interceptor's Secure-Preferences pinning anatomy, the Rust agent's
  hidden-desktop/profile-jacking design, the two delivery stages,
  IOCs, public-record cross-references, limitations.
- `work/validations/needle-stealer.json` — the round's validation
  record.
- `config/families.json` — `needlestealer_suite.yar` → NeedleStealer /
  NeedleStealer (128 suites).

### Fixed — cross-family QA surfaced by the round

- **WardenStealer_Kit_ID** fired on the Needle Rust remote agent: the
  encoded-pool gate counts overlapping `[\x21-\x7e]{400}` regex
  starts, and the agent's dense windows-crate string tables produce
  18,666 starts from stock Rust text — an order of magnitude *above*
  the entire Warden corpus range (529–1645), so no count threshold
  can separate them (and the v0.4.3 sqlite guard does not apply: the
  agent carries no SQLite). Four needle-agent identity anchors
  (needle-hidden-capture, needle-hidden-input, NeedleRemoteAgent,
  needle_client.pdb) are now negative guards on the pool disjunct
  only, mirroring the v0.4.3 sqlite-guard pattern; Warden builds are
  Rust without any needle bytes, so their coverage is unchanged. 0
  fires on all five Needle samples and on the re-run negative
  battery after the fix; the agent's final scoring is NeedleStealer
  4 with only tolerated weight-1 residuals (AgentTesla/Aura/Salat/
  StealC informational).

### Housekeeping

- pipeline version bumped to 0.4.4; `go vet` clean; prebuilt
  `killstealers-linux-amd64` and `killstealers.exe` rebuilt
  (go1.24.5, `-trimpath -ldflags "-s -w"`); pipeline end-to-end smoke
  verified (the Go core scores NeedleStealer 4 and dispatches the new
  extractor through the full stage 5→6 path).

## v0.4.3 — 2026-12-19

**ASK Stealer** family support — the thread-community.net cracked-kit
round. The operator-supplied 620 MB archive (thirteen 48 MB split-zip
parts) is a five-component Chromium-credential stealer stack: a
mingw-w64 C++17 payload DLL (the IElevator COM ABE-bypass battery with
seven CLSID/IID wide anchors including the Edge-144+ `IElevator2`,
browser-process self-gating via `GetModuleFileNameA`, the Local State
`app_bound_encrypted_key` unwrap, six-table SQLite collection over
`?nolock=1` URIs, bcrypt AES-256-GCM `v20` envelope decryption, the
NT handle-duplication locked-file fallback, MetaMask/Phantom extension
harvest and the `%TEMP%\browser_data` staging tree), the public sRDI
0.1.0 shellcode wrapper (payload embedded byte-exact at +0x364f), the
Rust `DWrite.dll` sideloading loader (APC injection into genuine
chrome/msedge/brave processes, MachineGuid+ip-api.com fingerprint,
Discord webhook exfil with 7 MB split parts — the shipped build carries
a live operator webhook, recovered and recorded as an IOC), the
Next.js/Prisma/Postgres panel with its Discord dead-drop relay
(per-token discord.py bots reassemble the split parts, forward them to
the `/api/gate` collector and delete the channel evidence), and the
delivery package built around the genuine signed `Notion.exe`
Electron host. Nothing was ever executed.

### Added

- `rules/askstealer_suite.yar` — eleven rules across the binary,
  shellcode, package, log-artifact and source shapes; the payload is
  decisive through the GUID battery + ABE-key + SQL conjunction, the
  loader through the dual-export shape (`DWriteCreateFactory` +
  `bz_internal_error`), the sRDI form requires the ASK payload marker
  inside so generic sRDI use cannot fire. 23/23 kit positives, 0
  fires on 146 negatives (fixtures, sample_tests, all 124 shipped
  extractor binaries including this round's, both pipeline binaries,
  system files) and 0 self-matches.
- `toolsrc/askstealerextractor` + `extractors/AskStealer{,.exe}` —
  real static extractor for nine input shapes (payload DLL, loader
  with embedded payload, sRDI shellcode, sideloading package, log
  artifact, builder-manager ELF, and the payload/loader/relay/panel/
  builder source forms). The embedded payload DLL and shellcode are
  **carved byte-exact** out of both `shellcode.bin` and `DWrite.dll`
  (carve round-trip proven: the carved payload hashes to the
  standalone `9492e6f1…` build), the victim log artifact surfaces only
  structure + `systeminfo.json` metadata + object counts (credential
  values never read), and all anchors are XOR-hex-encoded in source so
  the compiled binaries cannot self-match. 26/26 positives, 0
  identification fires on 148 negatives, off-family hot path 0.06 s on
  the 13.6 MB loader / 0.22 s on the 214 MB masquerade host.
- `docs/families/AskStealer.md` — the full family reference (chain
  anatomy, the ABE battery table, the NT fallback, the exfil flow, the
  panel/relay/builder architecture, IOCs, limitations).
- `work/validations/ask-stealer.json` — the round's validation record.
- `config/families.json` — `askstealer_suite.yar` → ASK Stealer /
  AskStealer (127 suites).

### Fixed — cross-family QA surfaced by the round

- **WardenStealer_Kit_ID** fired on the ASK payload DLLs: YARA
  reports overlapping regex start offsets, so a single ~600-char
  SQLite amalgamation string satisfied `#pool >= 200` (the mingw
  `.tls` section supplied the required TLS directory). The pool
  disjunct now excludes SQLite-carrying binaries (three sqlite
  negative guards); Warden builds are Rust without the amalgamation,
  so their coverage is unchanged.
- **MopsStealer_Kit_ID** fired on the ASK loader (2,539 overlapping
  junk-spray matches from stock Rust std error text) and, pre-existing,
  on `sample_tests/ACR.dll.bin` (21,478 matches from an embedded
  Unicode test-sentence table in 1.2 MB). The spray gate is now
  `#spray >= 20000 and filesize > 6MB` — the Mops corpus spray
  regions are 11–13 MB dedicated filler sections, so both gates hold
  with orders of magnitude to spare; 150 negatives + the ASK binaries
  re-run clean.

### Housekeeping

- pipeline version bumped to 0.4.3; `go vet` clean; prebuilt
  `killstealers-linux-amd64` and `killstealers.exe` rebuilt
  (go1.24.5, `-trimpath -ldflags "-s -w"`); pipeline end-to-end smoke
  verified (ASK Stealer scores 4 on the payload / 10 on the loader and
  dispatches the new extractor through the full stage 5→6 path).

## v0.4.2 — 2026-12-18

The **double-check round**: no new family — instead the whole extractor
fleet was re-verified against a fresh re-pull of the
Ultimate-Stealer-Collection corpus (`worobe58-bot/Ultimate-Stealer-
Collection`, tarball `4f63917c…`, 141/141 top-level archives + 17 nested
re-extracted with password `infected`, plus the Mars v3 LLCPPC zips
under `LLCPPC`), and everything that did not actually work was fixed.
Full matrix: **123 shipped binaries x 1035 corpus PEs (127,305 runs)**
before and after, plus a non-PE artifact matrix for the 41 source-only
kits, serial timing for every hot case and YARA-parity checks for every
residual cross-family fire. Nothing from the corpus was ever executed.

### Fixed — crashes

- **MarsStealer**: the v8 exact-size gate (0x27E00) collided with two
  unrelated MSVC `.pyd` builds; one crashed the empty-key XOR path
  (divide-by-zero). v8 now also requires four byte-verified
  template-image anchors (unique across the corpus; operator builds are
  patched copies of the fixed image), the unbuilt all-NUL record reports
  honestly, and a synthesized configured build round-trips.
- **Stealerium**: `b64[:8]` slice panic on a #US user-string equal to the
  bare `ENCRYPTED:` prefix (Phantom's derivative stub now completes and
  identifies).

### Fixed — false positives (42 identification fires eliminated)

- **RustyStealer**: the advisory upx-delivery-form finding flipped
  `identified:true`, so *any* UPX-packed PE identified (11 corpus FPs,
  incl. three stock upx.exe copies). Now advisory-only.
- **WardenStealer**: `.fptable` is a generic MSVC section (13 FPs incl.
  ucrtbase.dll/WebView2Loader.dll/PyInstaller loaders) — the morphed gate
  now requires `.fptable`+`_RDATA`+no-`.rsrc` (2/2 real builds, 13/13
  FPs); weak shape anchors can no longer accumulate to an identification
  alone (a 4MB libcrypto-3.dll had reached 2+1 via chance XOR decodes
  and the 3-byte bech32 magic); the XOR-keyed finding requires decoded
  target keywords. 10/10 real builds still identify.
- **OksiStealer**: the native-core gate accepted generic browser-chain
  tokens every stealer carries — the Mars v3 table passed it. The
  Oksi-unique campaign tokens (`oski`/`de4mon`) are now required.
- **44caliber**: the `api.vimeworld.ru` anchor demoted to lineage (the
  UnixStealer V1 stub ships the identical endpoint).
- **Bloodystealer**: `VimeWorld` demoted to corroboration-only.
- **RaccoonStealerV2**: the MSG_NET unpack path bypassed the marker
  quorum (four Destiny builds claimed); the quorum is now always
  required.
- **BlxStealer**: the shared LLCPPC crypter section alone identified as
  BLX (10 FPs across Mars/Gremlin/SVC); the real packed stub is a
  single-section image and that shape (or content anchors) now gates.
- **RemusStealer**: the Go-campaign-tool form claimed any obfuscated
  self-signed Go binary (the Titan Win32 agent matched); the documented
  signer identities now gate, other Go builds stay informational.
- **RedMetaSuite/SalatStealer_Extractor** (new): their first-cut
  wallet-battery and payload gates were tightened after the corpus
  caught three binary FPs and a recipe FP (Crip og.exe, Astral.dll,
  ZeroStub.exe, DarkStealer) — the RedMeta panel-data gates are non-PE
  only and Salat restores the suite's exact (sa1at AND DoH/TON)
  conjunction.

### Fixed — performance (off-family runs that cost 10–90s now cost <2.5s)

- **grabberkit/pyi.go `MarshalStringsFast`** (shared by 21 extractors):
  4-byte-length marshal candidates advanced one byte per failed
  verification while each verification scanned up to 4MB — 82.7s for a
  116MB inflate (Cstealer/Kayzo/KryStealer/Luna/Muck/Pentagon/Rose all
  >45s per run). `printableASCII` now early-exits exactly and a per-call
  budget bounds adversarial blobs; equivalence verified on all 8 real
  kit stubs the affected extractors identify.
- **Predator**: the 142-pass whole-file XorString brute (428 matrix
  timeouts, 27s per 1MB .NET build) replaced by an exact
  delta-signature scan — one `bytes.Index` per anchor covers all keys,
  proven equivalent on a 12-branch synthetic matrix (both key-range
  boundaries included); off-family PEs cost ~30ms.
- **DedsecStealer**: the shape-fallback AES envelope ran a
  100k-iteration PBKDF2 per ct×key×salt×iv combo (14s on
  Mono.Cecil-class DLLs, 98 matrix timeouts); derived keys are cached
  per (masterkey,salt) with an 8-derivation budget, inflate candidates
  bounded and the raw candidate tail-bounded. Worst off-family run:
  2.5s on a 102MB build.
- **WardenStealer scanPool**: exact early-exit + scan budget (~10s per
  10MB off-family file → milliseconds).

### Fixed — coverage

- **TitanStealer**: the ConfuserEx2-wrapped TITAN Stealer (Free)
  v1.5.0.0 builder parses a degenerate 64-byte #US heap, so the
  config-layout gate never fired while the YARA suite identifies it —
  the extractor gained the same branding/decoy reach.

### Added — the last four v0.2.0 stand-in stubs are gone

`ACRStealer`, `AuraStealer`, `RedMetaSuite` and `SalatStealer_Extractor`
shipped as canned stand-ins since v0.2.0 (no sample parsing, fixed JSON
from the rule suites). They are now **real static extractors** built
from their own suites' byte-verified anchor sets:
- **`toolsrc/redmetaextractor`** (RedLine/Meta): WCF auth keys,
  module/renamed classes, marker-interleave deobfuscation (type-name and
  `as21` campaign markers), net.tcp C2 extraction, proxy-hijack and
  campaign Telegram IOCs, Meta vault documentation, unbuilt-template
  detection and the B64-XOR-B64 built-config chain — verified on both
  fixtures (C2 recovered from the ConfuserEx2 layer), the Kurome v20.2
  template, the v30 builder and the MetaBuilder template.
- **`toolsrc/acrextractor`** (ACR/Amatera): the 13 documented
  API-name-hash dwords, Tp* thread-pool quartet (2KB-window verified),
  renamed guard sections, fake kernel export surface, 4-S-box tables,
  junk-call census, campaign C2 IOCs — both fixtures identify with
  their correct lineage variants.
- **`toolsrc/auraextractor`** (AuraCorp): MurmurHash3(0xDEADBEEF)
  constants, AES S-box, movaps morphed-code density and the documented
  `[KEY][IV][LEN^MASK][MASK][CT]` config-record AES-256-CBC recovery.
- **`toolsrc/salatextractor`** (Salat lineages): documented
  ChaCha20-Poly1305 master key, CBOR containers, sa1at payload battery
  with the suite's exact conjunction, MOLAX TON anchors, full C2-infra
  IOC list, stage-A PyInstaller dropper, stage-B JOIN v4 trailer
  verification, UPX delivery form — all four fixtures identify with
  the correct stage variants.

### Fixed — packaging

- **exec bits**: all 123 Linux extractor binaries plus
  `tools/UPX-Unpacker`, `tools/CE2-Unpacker`, `tools/yara`, `tools/yarac`
  shipped with git mode 100644 since the v0.3.0 push — Linux dispatch
  could not run them. Now mode 100755.
- Every extractor rebuilt from `toolsrc` (go1.24.5, both platforms);
  pipeline binaries rebuilt at 0.4.2; `go vet` clean, all internal
  tests pass, all rule suites compile clean with the bundled yarac.

### Verified

- Matrix after fixes: **62 families identify their own kit's PEs**
  (incl. the new RedMetaSuite on the RedLine corpus material and
  TitanStealer on the TITAN v1.5.0.0 builder), zero real crashes, zero
  off-family generic-anchor fires; all 35 remaining cross-family fires
  are documented lineage/cluster overlaps or YARA-suite-parity (checked
  per case — see `work/validations/collection-doublecheck-v042.json`).
- Matrix B: 36 of the 41 source-only kits identify their own
  source/template/builder artifacts; the rest are documented (Kit B
  picker artifacts + Stealerium's compiled-build-only design).
- Full record: `work/validations/collection-doublecheck-v042.json`.

## v0.4.1 — 2026-12-18

One family round: **RevStealer** added end-to-end — the commercially
distributed infostealer documented by Elastic Security Labs
("REVSTEALER ramps up", Dec 2026) as delivered by its flow-walking
crypter builds (loader lineage: resightloader.exe). The packed shell
was reversed structurally: the retained virtual-only core section
headers, the one-benign-function decoy import battery, the PNG icon
masquerade battery, the EFLAGS-preserving trampoline ocean whose every
stub parks an imm32 on the stack, the environment-read jump-table
dispatch (deliberate anti-emulation - a purpose-built mini x86-64
interpreter traced the chain and diverged exactly at the first live
stack/ntdll read), and the stage-2 chunk tables (12K-230K six-byte
(u16 aligned size, u32 source RVA) descriptors per build) whose sprayed
code chunks were carved in both orderings. The unpacked-core path
carries the full config battery: the six Elastic sequences, the
constant/blocklist dword sets, and C2 recovery via IV-prefixed
AES-256-CBC blobs - documented keys, in-file hex keys and a
known-plaintext brute-force of the key itself.

### Added — RevStealer (new family)

- Material: 3 sha256-named MalwareBazaar crypter builds (AES zips,
  password `infected`) - 2d90f98e (14.6 MB, decoys
  lstrlenA/CheckDlgButton/ShellAboutW/GetTextAlign, 220635-entry chunk
  table), 4708b3d4 (13.1 MB, CompareStringA/KillTimer/CreateFontW,
  189971 entries), 9b8edb57 (15.0 MB, 229495 entries, 7 PNG icons) -
  plus the operator kit's revStealer_likelypacked.exe.bin (3.0 MB,
  12547 entries), the Elastic white paper and its Go reference config
  scanner (ported and extended into this round's extractor).
- **`toolsrc/revstealerextractor`** (ships as `extractors/RevStealer`
  + `.exe`): standalone stdlib-only Go, nothing ever executed. Packed
  builds: trampoline geometry (44-56 imm32 write-trampolines, 52-80
  pushfq+movabs heads, 61-86 popfq+lea+call tails per build), section
  verdict, decoy import battery, PNG icon battery, chunk-table
  auto-discovery with bounds/entry/byte stats, and carves (imm32
  evidence, both chunk-stream orderings). Unpacked cores: the six
  Elastic sequences, the constant battery (dispatcher pair
  0x1869E45F/0x2007490B, API-hash pair 0x1BFDDFB8/0xC5E13039, packet
  magic 0x20CAD179, gate XOR 0x4ADA3F9E64784AD7, ntdll hash
  0x3CFA685D, Polygon selectors), the CIS locale/username/GPU/VM-PCI
  blocklists, the sandbox sleep/check tables, the exfil source-tag
  dwords, mutexes, Polygon contracts + RPCs, routes, user agents, the
  verification charset, and AES-256-CBC C2 recovery - five documented
  keys, in-file hex keys, a known-plaintext key brute-force (≤8 MB
  files) and a raw IV-prefixed blob sweep; validated by round-trip on
  the documented key (monitor5.roast-core85.click:443) and by
  brute-forcing a random unknown key.
- **`rules/revstealer_suite.yar`**: `RevStealer_Crypter_ID` (weight 3)
  on the three trampoline anchors co-occurring at scale inside a
  large high-entropy payload section; `RevStealer_Crypter_Support`
  (weight 1, all-of) on the retained virtual-only core headers + junk
  payload section + 2-4-DLL decoy import battery;
  `RevStealer_Core_Elastic` (weight 3) on 3-of-6 published core
  sequences; `RevStealer_Core_Constants` (weight 2) on 4-of-10
  constants with a Go-build exclusion (analyst tooling embeds the
  same signatures by design).
- Corpus QA: 4/4 crypter builds identified (extractor crypter score
  7-8, both crypter rules firing); synthesized unpacked cores
  identified with the C2 recovered twice over; 23 cross-corpus
  negatives clean (10 Warden builds, 13 repo fixtures) and the
  constants rule correctly silent on the Go-built reference scanner
  and on this round's own extractor binary.
- Family documentation: `docs/families/RevStealer.md` (crypter
  geometry, trampoline semantics with the divergence proof, chunk
  tables, the full unpacked-core behavior battery from the C2
  bootstrap through the ABE debugger bypass to the four auxiliary
  modules, IOCs, limitations).

## v0.4.0 — 2026-12-18

One family round: **FunStealer** added end-to-end — the crypter/stealer
pair whose packed builds carry a junk-sprayed, AES-256-CBC +
LZXPRESS-Huffman encrypted payload behind hardware/audio-vendor
masquerade identities, and whose C++17 payload keeps every target
string behind per-string splitmix64 decoders. Reversed 100%
statically, including the per-build constant rotation (magics,
xorshift/LCG seeds, the seed^0xDEADC0DE hash finalizer and even the
encoded-string XOR keys all change between builds).

### Added — FunStealer (new family)

- Material: 3 sha256-named MalwareBazaar samples (AES zips, password
  `infected`), collected 2026-12 — packed crypter builds masquerading
  as EKWB's "EKConnect.exe", Creative's "Sound Blaster Command" and
  iZotope's "iZotopePortal.exe" — plus the independently shared
  "Fun_stealer_kit" unpacked chain (raw container, file-layout payload
  with encrypted .text, runtime dumps, decrypted .text) that anchored
  the reverse engineering byte-for-byte.
- **`toolsrc/funstealerextractor`** (ships as `extractors/FunStealer`
  + `.exe`): standalone stdlib-only Go that reverses all seven
  storage layers without executing anything — payload-section
  descriptor discovery reproducing the crypter's own scan
  (VirtualSize>=0x50 + per-build magic), junk-spray de-interleaving
  (96/128 and 192/192 geometries), per-build xorshift32 seed recovery
  from the derive-pair call sites, AES-256-CBC with BCrypt padding
  semantics, LZXPRESS-Huffman decompression (Rtl format 4, MS-XCA 2.2:
  256-byte canonical tables per 64 KiB block, 15-bit lookups), custom
  pre-PE container parsing (per-build magic, ImageBase 0x140000000,
  28-byte section entries) with mapped-PE rebuild, the entry-stub
  `.init` LCG `.text` decryptor in both observed encodings
  (x = mul*x - sub and x = sub - mul*x, constants auto-extracted,
  key byte and XOR-encoded ".text" name resolved rip-relatively),
  and full replay of the 57+ per-string splitmix64 config decoders
  (shared 28-byte prologue, movabs r9 0xdaa66d2c7ddf743f signature,
  3-step finalizer with the >>31 folded into byte extraction,
  toolkit-wide 7-slot constant table, 7 chars per iteration —
  validated byte-exact against unicorn emulation of the original
  loops). Accepts packed crypter builds, raw containers, file-layout
  payloads and decrypted dumps; emits the KSEXTRACT JSON report plus
  carves (container, mapped/full payload, decrypted .text, config
  strings). 6/6 positive shapes identified with 43-44 IOCs each
  (c2_domain ambervalley.fun / localhost8000.fun, campaign_header
  X-Campaign-ID, config_lander __CFGLD_PTR, the 15-browser target
  battery, Telegram tdata, Steam config.vdf/loginusers.vdf, MetaMask
  extension storage.js, Firefox SQLite stores, the spawned-browser
  flags and the Chrome 134/135/136 + Opera 120 UA set);
  18/18 cross-corpus negatives clean (Mops + Warden sets).
- **`rules/funstealer_suite.yar`**: `FunStealer_Crypter_ID` (weight 3)
  on the byte-identical stub entry and self-section scan loop plus
  the masquerade identity battery; `FunStealer_Payload_ID` (weight 3)
  on the container ImageBase header at offset 0, the `.init` stub
  shape with the JSON exfil template (petition_id/build_id/hwid/
  module/_meta.json) and the ECDH_P256/ECCPUBLICBLOB session types,
  or >=50 splitmix64 decoder signatures; `FunStealer_Crypter_Support`
  (weight 1, all-of) on the Sleep(6000) payload-header wipe thread,
  the MZ/PE self-check opcodes, the 0x4D0 forged-CONTEXT allocation
  and the [rsp+0x50] decode-loop key slot. 10/10 corpus shapes fire
  (3 packed crypters, container, mapped, decrypted, kit
  payload/dump/image), 0/19 false positives on the cross-corpus
  matrix, no cross-family hits from the repo's other 124 suites.
- **`docs/families/FunStealer.md`**: full seven-layer reverse — the
  EDR-unhook launch path (hook-walking to true call targets, 2 MB
  shadow stack, NtContinue on a forged CONTEXT), the delayed
  in-memory wipes (payload headers at +6 s, the crypter's payload
  section right after launch), the runtime handoff via the
  `__CFGLD_PTR` environment variable, the per-build constant table
  across all four builds, and the system-fingerprint gate chaining
  GetVersionEx/GetOEMCP/GetKeyboardType/PATH/GetTickCount/MulDiv.
- Registered in `config/families.json` (125th suite); pipeline
  version bumped to 0.4.0; validation record
  `work/validations/fun-stealer.json`.

## v0.3.9 — 2026-12-18

One family round: **Mops Stealer** added end-to-end — the Rust
modular botnet/stealer toolkit MalwareBazaar tags MopsStealer ("Mops
Stealer V3" per its own log header; STEALINT tracks it as RedHive
Stealer), active since July 2026 through trojanized coding-agent
skills, a libcurl.dll side-load and 3,500+ malicious GitHub
repositories. The 9-sample corpus spans the whole toolchain, from
dropper to rootkit — analyzed and reversed 100% statically.

### Added — MopsStealer (new family)

- Material: 9 sha256-named MalwareBazaar samples (AES zips, password
  `infected`), collected 2026-12: the repeating-key XOR-veiled PS1
  dropper (decodes to the 1egrbt.com/storage1.zip → vlc.exe
  downloader with its cache_log_816.log beacon), the CMSTPLUA
  UAC-bypass loader (Elevation:Administrator!new: + the
  {3E5FC7F9-...} auto-elevate CLSID, .strenc section, WinRAR\Libs
  chunk-staging formats), three junk-spray packed delivery builds
  (fake Microsoft-sample VERSIONINFO identities: cliphist.exe/
  "Credential Vault Proxy"/Litware Devices, splhost.exe/"Sync Engine
  Client"/Lucerne Publishing, and a broken-import generation), two
  decoy-MZ overlay carriers (SessionHost.exe/Northwind Host Tools),
  the kawpow/RVN miner module manager and its embedded Detours
  rootkit hook DLL (MalwareBazaar tag `rootkit`).
- **`toolsrc/mopsstealerextractor`** (ships as `extractors/MopsStealer`
  + `.exe`): standalone stdlib-only Go. Masquerade-identity scan,
  miner-anchor scan (RVN wallet RPHLMPuJVxrvyfH9JVQg6stvGsdvMbppxL,
  AzureBotNet worker, rvn.2miners.com, /task/miner/ paths,
  196.251.122.57, WinRing0x64.sys, wd-helper drop dir), rootkit
  hook-DLL shape (.detourc/.detourd + the Nt* hook set), decoy-MZ
  spray census (24,811 and 32,439 records), junk-spray pool
  de-interleaving (dominant-filler discovery, period detection,
  variance-based data-byte extraction, per-region carve+sha256),
  **packed stage-2 recovery** (the bootstrap's [16-byte XOR key]
  [8-byte own-section-name] tables hunted file-wide, record period
  brute-forced 60..146, x64 code-likeness scored — all three packed
  builds' stage-2 loaders decrypted in place: 76/106/144-byte
  records), the golden-ratio wide-string layer brute-scanned to
  recover the stubs' whole command surface (runas elevation, the
  RuntimeBroker.exe install path, and all three Defender-exclusion
  mechanisms: Add-MpPreference, the Exclusions\Paths registry keys
  and MpCmdRun -AddExclusion), murmur3-keystream detection,
  embedded-PE resource carving (the miner's RCDATA 101 IS the
  rootkit DLL — sha256-equal to the corpus sample), shift-hex pool
  inventory and generic PS1 dropper decoding. All anchor literals
  are stored hex+XOR-0xA7-veiled (including the 0x9E3779B9 constant
  itself) so the compiled binaries are invisible to the suite.
- **`rules/mopsstealer_suite.yar`** (127 rule files total):
  `MopsStealer_Kit_ID` (weight 3, any single decisive anchor - the
  mining credentials/paths/C2, the Detours+Nt-hook shape, the
  CMSTPLUA pair, the masquerade identity pairs, the decoy-MZ spray
  or the junk-spray pool with a 3-orders-of-magnitude margin),
  `MopsStealer_Dropper_ID` (weight 3, non-PE companion for the PS1
  generation) + `MopsStealer_Kit_Support` (weight 1, 4-of lineage
  constants). 9/9 corpus builds fire as shipped; 0 fires on the
  137-file negative set.
- **`docs/families/MopsStealer.md`** (116 family docs total): the
  8-section reference incl. the per-build corpus table, the dropper
  chain, the packed-build key/period matrix, the overlay-carrier
  anatomy, the miner/rootkit coordination (RCDATA embedding verified
  by hash), the recovered wide-string command surface and the honest
  per-build-cipher boundaries.
- Validation record: `work/validations/mops-stealer.json` (extractor
  positives 9/9 with expected components; negatives 38/38 clean,
  exit 0, `identified:false`).

### Changed

- `config/families.json` registers the suite (123 -> 124 suites).
- Pipeline version bumped to 0.3.9; both prebuilt binaries rebuilt.
- **Cross-family QA guards in `rules/wardenstealer_suite.yar`**: the
  `$pool` clause now requires `pe.overlay.size == 0` (the Mops
  overlay stubs' 866KB shift-hex pools would otherwise score as
  Warden pools), and the `.fptable` clause now requires the Warden
  morphed-generation shape (.fptable + .tls + no .rsrc) because
  .fptable is a generic modern-Rust CFI artifact also carried by
  the Mops miner/rootkit. Warden regression stays 12/12; both
  suites at zero cross-family fires in either direction.

### Documented limitations

- The packed builds' spray data streams and the overlay pools'
  second layer are encrypted with per-build ciphers (public
  reporting: FNV-1a-64-seeded xorshift keystream + tweaked
  AES-256-CTR); stage-2 loaders are decrypted in place, the spray
  streams are de-interleaved, carved and hashed - not decrypted.
- The murmur3-keystream string layer (sibling SessionHost build) is
  detected by its code constants but not decoded (per-build seed).
- The dropper rule keys this generation's literal XOR key +
  decoder tail; future generations need their keys recovered (the
  extractor decodes any repeating-key hex veil generically).

## v0.3.8 — 2026-12-18

One family round: **Warden Stealer** added end-to-end — the Rust MaaS
infostealer with the in-house loader and built-in clipper (Gen Threat
Labs, Oct 2026; previously tracked as CallbackBeaver; promoted since
Aug 2026 and already ranked with Vidar, Amatera and Remus). The
10-sample MalwareBazaar corpus spans all three build shapes:
injection-mode loaders, standalone stealer EXEs (including a
weakly-obfuscated round and fully-morphed .fptable rounds) and a UPX
delivery form - analyzed and reversed 100% statically.

### Added — WardenStealer (new family)

- Material: 10 sha256-named MalwareBazaar samples (AES zips, password
  `infected`), collected 2026-12: the "Exodus Update" standalone build
  (v26.11.20, masquerading as the Exodus wallet updater and signed
  with a self-signed certificate claiming Exodus Movement, Inc. -
  serial 64205A85CE1F1348AA929B14B4620A6CA3C8BBD4, now blocklisted),
  two fully-morphed standalone rounds (.fptable CFI section), six
  injection-mode loaders rotating fake corporate identities
  (Idrumex/Enidrind/Spostant/Kaclakadara) and one UPX-packed loader
  (unpacked with upx 4.2.4 in-session to validate post-stage-4
  detection).
- **`toolsrc/wardenextractor`** (ships as `extractors/WardenStealer`
  + `.exe`): standalone stdlib-only Go. Masquerade-identity scan
  (UTF-16), the fake-signer certificate check, the internal-marker
  and target-battery scan (wallets atomic/Guarda/Coinomi/Wasabi/
  Sparrow/trezor-suite/Ledger Live/BitBoxApp/ZecWallet; Telegram
  Desktop tdata + AyuGram/64Gram/Kotatogram forks; Discord
  leveldb/canary/ptb/Lightcord; Steam ssfn; id_rsa/known_hosts/
  aws/docker/npm/git/kube/ftp credential hunting), the per-entry
  single-byte-XOR brute force that recovers the key-0x63 Chromium
  target strings ("Login Data For Account", "Secure Preferences"),
  the encoded-string-pool inventory (the morphed builds' (VA,len)
  tables: 133-205 entries, 400-658K encoded chars per build) and
  payload-blob carving (266-357 KB printable containers, carved +
  sha256'd). All anchor literals are stored hex+XOR-0xA7-veiled so
  the compiled binaries are invisible to the suite (repo FP-matrix
  standard).
- **`rules/wardenstealer_suite.yar`** (126 rule files total):
  `WardenStealer_Kit_ID` (weight 3, any single decisive anchor -
  masquerade identities, internal markers, the fake-Exodus signer
  serial, the XOR-0x63 target bytes, the encoded-pool signature of
  200+ printable 400-char runs, or the .fptable section shape) +
  `WardenStealer_Kit_Support` (weight 1, 3-of lineage constants).
  10/10 corpus builds fire as shipped; the UPX form fires
  post-stage-4 (verified on the unpacked image); 0 fires on the
  negative controls (mysticstealer, oksistealer, remusstealer,
  rustystealer, stealc extractors), on the compiled WardenStealer
  extractor, on the pipeline binary and on all 16 fixtures.
- **`docs/families/WardenStealer.md`** (115 family docs total): the
  8-section reference incl. the build matrix, the masquerade-identity
  and signer-certificate IOCs, the full plaintext target battery,
  the persistence/UAC-hijack chain, the encoded-pool measurements and
  the honest alphabet/LZSS boundary.
- Validation record: `work/validations/warden-stealer.json`
  (extractor positives 11/11 with expected components; negatives
  21/21 clean, exit 0, `identified:false`).

### Changed

- `config/families.json` registers the suite (122 -> 123 suites).
- `config/cert_blocklist.json`: the fake self-signed "Exodus
  Movement, Inc." signer (thumbprint + serial) added to the
  known-bad list.
- Pipeline version bumped to 0.3.8; both prebuilt binaries rebuilt.

### Documented limitations

- The per-build custom base64-like alphabet (order AND charset morph
  per build), the per-blob shift and the entropy-coded stream are
  materialized by morphed code, not data; the pools and payload
  blobs are inventoried, hashed and carved, not decoded.
- Hardcoded C2 domains live inside the encoded pool and are not
  recovered statically by this extractor version (Gen's published
  non-exhaustive domain list remains the hunting reference).


## v0.3.7 — 2026-12-18

Integration-repair round for the RustyStealer addition. The
RustyStealer payload (extractor source + binaries, YARA suite, family
doc, validation record) landed on main in f3fd930, but that push was
built from a stale v0.3.1-era checkout: it replaced README.md and
CHANGELOG.md with pre-v0.3.2 copies (losing the v0.3.2-v0.3.6 release
history), skipped the config/families.json registration and re-used
the v0.3.2 version label (colliding with the real v0.3.2). This round
completes the integration and repairs the collateral damage.

### Added — RustyStealer (new family; payload shipped in f3fd930)

- Material: 10 MalwareBazaar samples (tag `RustyStealer`, AES zips,
  password `infected`), the family known as Ymir ransomware's
  initial-access vector (Kaspersky GERT, 2024-11): a full toolchain of
  independent Rust components — LLM-driven Telegram dropper (Groq API),
  Cloudflare-Worker pool agent, HTTP panel RAT (Sectigo-EV-signed),
  cmd.exe reverse shell, GitHub-as-C2 agent, AES-GCM crypter with
  self-hollowing, DWrite-sideloading memory loader, RDP-capable RAT
  core, egui operator console, two UPX delivery forms (one with a
  stripped trailer).
- **`toolsrc/rustystealerextractor`** (ships as `extractors/RustyStealer`
  + `.exe`): standalone stdlib-only Go. Rebuilds the Rust &str slot
  table as the general config primitive and decodes each component's
  config model: the `@@TDBOOT@@` fixed-width pool slot, the
  `/Q1fc8a9OCb7AsC6f/` gate paths + `ChangeMe_GateToken_9f3K`, the
  panel C2 triple (`209.222.251.44:443`, `/reg|/tasks/|/results/`,
  base64 AES-256 key), the shell agent's adjacent u16 port slot (8443),
  the GitHub agent's repo pair (`archii-thakur22/ferangiiA`) and
  `ghp_` token, the crypter's XOR-0xA7 string layer, the loader's
  hex-embedded payload (carved + sha256'd) and the RDP core's
  capability map. Anchor literals are stored hex+XOR-encoded in the
  extractor source so the compiled binaries are invisible to the suite
  (repo FP-matrix standard).
- **`rules/rustystealer_suite.yar`**: `RustyStealer_Kit_ID` (weight 3,
  any single component-unique anchor) + `RustyStealer_Kit_Support`
  (weight 1, 3-of lineage constants). Fires on 8/10 as shipped; the
  standard-UPX form fires post-stage-4 (verified on the unpacked
  core); the tampered-UPX x86 form is a documented limitation. Zero
  fires on the negative controls (mysticstealer, oksistealer,
  raccoonstealerv2) and on the compiled extractors.
- **`docs/families/RustyStealer.md`**: the 8-section reference
  including the component matrix, the Sectigo EV code-signing IOC
  ("Fishing Mapp Oy", Keski-Suomi, FI), the full IOC table and the
  per-component config offsets.
- Validation record: `work/validations/rusty-stealer.json` (positives
  10/10 with expected roles; negatives 5/5 clean, exit 0,
  `identified:false`).

### Fixed

- **CHANGELOG.md restored** from the v0.3.6 merge state (10b1da0): the
  lost v0.3.2 (Lumma + RisePro), v0.3.3 (StealC + Rhadamanthys),
  v0.3.4 (Agent Tesla + FormBook/XLoader), v0.3.5 (Mystic + Oksi +
  Raccoon v2) and v0.3.6 (Remus) entries are back; the RustyStealer
  round is documented by this v0.3.7 entry instead of the bogus
  v0.3.2 label the stale push used.
- **README.md restored** from 10b1da0 and refreshed for v0.3.7,
  with the Rusty round's stale-checkout counts corrected against the
  real tree: 125 rule files under `rules/` (plus 6 generic), 119
  extractor binaries per platform (238 total), 114 family docs, 122
  registered suites. The internally inconsistent 123/117/112 counts
  in the repo-layout section are aligned with these.
- **`config/families.json`**: the rustystealer snippet is merged the
  way INTEGRATION.md prescribed — `"rustystealer_suite.yar"` now maps
  to family/extractor `RustyStealer` (121 -> 122 suites) — and the
  now-merged `config/families.json.rustystealer-snippet` file is
  removed.
- **INTEGRATION.md** rewritten as the completed integration record
  (the remaining-steps list is done; the v0.3.2 numbering corrected
  to v0.3.7).
- Pipeline version bumped 0.3.6 -> 0.3.7; both prebuilt binaries
  rebuilt.


## v0.3.6 — 2026-12-18

One family round built on a double corpus: 7 collected real-world
samples *and* the complete leaked third-party "Remus log-format" kit
(remus-source-2026-11-13: Node.js panel + MinGW stub/loader/patcher +
a Chrome v20 App-Bound cookie extension) — every config claim below
proven by running the decryption on the samples' own bytes, 100%
statically. Family background per Gen Threat Labs (Apr 2026): Remus
is the 64-bit Lumma Stealer successor (EtherHiding C2 via Ethereum
smart contracts, Lumma stack-string obfuscation, direct syscalls, the
shared App-Bound Encryption shellcode bypass); Hudson Rock counts
8,056 infected hosts Jul-Nov 2026.

### Added — Remus Stealer (new family)

- Material: the 7-sample corpus (two byte-identical Dec-2026 native
  core builds differing only in the per-build key blob and build id,
  the appended-section crypter variant sharing their .text, the
  "Backup Helper" CTF1 crypter, two 17-18 MB obfuscated go1.21.9
  campaign tools with fake-corporate self-signed Authenticode, and an
  injector/watchdog DLL) plus the kit (stel.exe 3,537,245 B,
  loader.exe, patcher.exe, panel source and the mirrored real-panel
  SPA constants: statswarcraft.com, cdn/lt.remusdownloads.to,
  apisumer.net).
- **`toolsrc/remusextractor`** (ships as `extractors/RemusStealer` +
  `.exe`): five delivery forms. (1) The kit stub — the whole build
  config rides a plaintext JSON tail `[json][u32 len][STELCFG1]`
  (panel/lib/build.js): upload_url, the per-build 32-byte AES-256-GCM
  log key, tag, collectors, clipper BTC/XMR addresses, reverse-proxy
  URL, antivm/screen/persist/email flags — every field decoded, plus
  a 19-anchor census of the Remus log format (browser SQL, Steam/
  Discord/Telegram collection, multipart build_id upload,
  /api/rp/control?build_id=). (2) The kit loader tail
  `[json][u32 len][LOADER1\0]` with the download URL. (3) The CTF1
  crypter **unpacked end-to-end**: the static master key is located
  in .rdata between the third "expand 32-byte k" and the doubled hex
  alphabet; the per-build key is derived (ChaCha20), proven by the
  two embedded check blocks, fed through the custom raw-ChaCha
  permutation KDF (words 0-3+12-15, no feed-forward — reversed from
  0x140002698), and the payload decrypted as RFC 8439
  ChaCha20-Poly1305 with the tag verified
  (`9ecf68e2de31cad64a6706be4cc5e444`) before dumping the 135,490-B
  header-mangled inner image (sha256 a27f6f0b703e899b5ac807f827debb
  19779efa4580d639a1c3e289250b3b578). (4) The native core builds —
  the per-build 240-byte key-material blob carved from directly
  behind the Mersenne Twister `0x9908B0DF` marker table, the 32-hex
  build id, the cpuid 0x40000000 anti-VM offset, the (address,flag)
  overlay table census and the appended-crypter delivery-form
  classification. (5) The Go campaign tools — build metadata, the
  obfuscated-symbol census and the self-signed certificate identity
  (CN + validity window) extracted from the Authenticode overlay.
- **`rules/remusstealer_suite.yar`**: weight-3 identification (kit
  tail magics + log-format quorum, the CTF1 signature, the MT19937
  marker table `{7fffffff x4}{9908b0df x4}`, the cpuid census shape),
  a weight-2 Go-tool rule (go1.21.9 + trimpath + campaign identities)
  and a weight-1 support rule (fake-corporate cert identities,
  remusdownloads.to/apisumer.net/statswarcraft.com infrastructure).
  Fires on every statics-bearing corpus form; 0 fires across the
  repo corpus (3,052 files) and cross-family negatives.
- **`docs/families/RemusStealer.md`**: the 8-section reference incl.
  the disassembly-verified CTF1 key schedule, the kit's build/ingest
  protocol, the native-build marker map and the boundaries (runtime
  ChaCha20 config + per-string stack loops; mangled-PE inner image;
  non-deobfuscated Go tools; the anchorless injector DLL).
- `config/families.json` (121 suites), `work/validations/
  remus-stealer.json`, README refreshed, version 0.3.6, all binaries
  rebuilt for both platforms.

## v0.3.5 — 2026-12-17

The v0.3.4 pattern extended to three more real-world families in one
round: Mystic Stealer, Oksi Stealer and Raccoon Stealer v2 — every
config claim below proven by running the decryption on the samples' own
bytes, 100% statically.

### Added — Mystic Stealer (new family)

- Material: a 6-sample corpus (morphed MSVC builds of the Mar-2023 and
  Sept-2023 generations incl. the seller-morpher PDB
  `G:\Projects\stealer\oGnSUE7arNOZser\tmp_compiler\output.pdb`, the
  same-day MSVC debug companion
  `C:\Users\scammymamont\source\repos\Project7\Debug\Project7.pdb`, two
  Nov-2023 MinGW-w64 GCC 13.2 x64 builds with DWARF intact, and an
  IExpress SFX delivery wrapper).
- **`toolsrc/mysticextractor`** (ships as `extractors/MysticStealer` +
  `.exe`): statically reverses Mystic's C2 storage — a 3-4 block
  modified-XTEA blob (32 rounds, sum `0xC6EF3720`, delta `0x9E3779B9`,
  four per-build constants replacing the key schedule, no `+v0` term).
  The constants are parsed straight from the round code (short-form
  `05/2D` and modrm `81 /0 /5` immediates), then every file offset is
  brute-forced as a candidate blob gated on an `http` first block.
  Byte-verified: constants `3d7965ba/38dbbd97/45c6f3ac/065f1070-sub`
  recover **`http://138.201.200.124`** from the Sept-2023 build. The
  ADVobfuscator-style stack-string loops (per-string add/xor/sub imm8)
  are replayed over their immediate tables (corpus: `encrypted_key`,
  `SQLite format 3`, `..\stealer\chromiumbrowsers.cpp`, the v1.2-era
  "Gonna grab telegrab" / "There's shellcode to launch" loader strings).
- **`rules/mysticstealer_suite.yar`**: weight-3 identification (morpher
  PDB regex, the XTEA round signature, the stack-string loop census,
  the debug-companion anchors, the MinGW generation markers) + a
  weight-1 support rule (hello magic `0x946F19B5`, Pafish-derived VM
  vendor strings). Fires 5/6 corpus builds, 0 on the repo corpus and
  cross-family negatives.
- **`docs/families/MysticStealer.md`**: the 8-section reference incl.
  the disassembly-verified XTEA chain, the recovered C2 and the
  boundaries (C2-delivered feature config, March-build loop shape,
  MinGW `.data` payload table, shared-packager SFX).

### Added — Oksi Stealer (new family)

- Material: a 5-unique-sample corpus (native MSVC C++ core of the
  July-2020 generation, VB6 crypter, IExpress SFX, a Getrix-virtualizer
  .NET form and an obfuscated "YoutubeDesktop"/RangeManag .NET
  application). No public research exists for this family — the round
  is a from-scratch static reverse.
- **`toolsrc/oksiextractor`** (ships as `extractors/OksiStealer` +
  `.exe`): the whole configuration is a base64+RC4 string corpus (312
  strings) decrypted at startup into a global pointer table. The
  extractor recovers the RC4 key generically — brute force over every
  embedded C-string, gated on a printable quorum and then on Oksi
  semantics (`os_crypt`/`Local State`/`PK11SDR_Decrypt`) — and surfaces
  the classified config: **gate `de4mon-p4nel.site/oski/`**, upload
  `%s/main.php`, build token `1BEF0A57BE110FD467A`, the 28-browser
  target list, the NSS/vault/sqlite chains, 40+ wallet paths, the
  Outlook `9375CFF0…` profile keys and the self-delete command. The
  gate is additionally recovered from the plaintext global compiled
  next to the RC4 key. Honest quirk documented: a handful of the
  operator's panel-encrypted strings carry embedded NULs (the stealer
  truncates them at runtime); the extractor reports them byte-faithfully.
- **`rules/oksistealer_suite.yar`**: weight-3 identification (the
  100+-occurrence `push str; call decrypt; add esp,4; mov [slot],eax`
  config-table motif + the byte-verified RC4 KSA signed-modulo idiom)
  + a weight-1 support rule (Getrix VM form, YoutubeDesktop lineage,
  shared wrapper lineage). Fires on the core; 0 on the repo corpus and
  negatives.
- **`docs/families/OksiStealer.md`**: the full 8-section reference,
  from-scratch.

### Added — Raccoon Stealer v2 / Record Breaker (new family)

- Material: a 4-sample corpus (MSG_NET .NET crypter, two native
  crypters, a VB6 crypter `mscdxqwsdcs.exe`).
- **`toolsrc/raccoonv2extractor`** (ships as
  `extractors/RaccoonStealerV2` + `.exe`): performs a cryptographic
  static unpack of the .NET crypter — the FieldRVA-mapped static arrays
  are walked and every `[blob][16-byte key]` adjacency is tried as an
  RC4 combination gated on the MZ signature. Recovered inner payload:
  sha256 `56e5bf81da8dcea83b9b34352d67428e602ee199feaa58162de3e2eef22
  188c1` (82 432 bytes, an unpacked Nov-2023 native build), dumped as an
  artifact. On it: the full marker census (feature flags `sgnl_`
  `tlgrm_` `ews_` `grbr_` `dscrd_` `wlts_` `scrnsht_` `sstmnfo_`
  `xtntns_`, `machineId=`/`&configId=` beacon, `application/x-object`),
  the per-build **configId key `8401e21bbb0060afb24ce21fda90f5cb`** and
  the 443-entry per-build named-object table (MTX*/SMPHR_*/WTMR_*).
  The classic 2022 base64+RC4 storage is attempted with the documented
  keys (`edinayarossiya`, configId); in this generation the initial C2
  is not stored that way — documented as a boundary, not worked around.
- **`rules/raccoonstealerv2_suite.yar`**: weight-3 identification
  (marker quorum on unpacked builds + the MSG_NET crypter shape) + a
  weight-1 support rule (2022-generation RC4/deobfuscation opcodes
  adapted from SEKOIA.IO's public rule with attribution, the
  named-object table census). Fires on the .NET crypter and the
  unpacked payload; 0 on the repo corpus and negatives.
- **`docs/families/RaccoonStealerV2.md`**: the 8-section reference
  incl. the unpack chain and the C2-storage boundary.

### Fixed — grabberkit .NET metadata walker (latent ECMA-335 table-size bugs)

Three table-size bugs that had never been exercised (the v0.3 corpus
assemblies carried no rows in the affected tables) misaligned the `#~`
table walk on assemblies with P/Invoke or layout rows, breaking the
FieldRVA parse needed by the Raccoon unpack:

- `ClassLayout` (0x0F): was `4+I(0x04)`, correct is `2+4+I(0x02)`.
- `ImplMap` (0x1C): was `4+I(0x04)`, correct is
  `2+memfw+sidx+I(0x1A)` (the corpus MSG_NET loader carries 7 ImplMap
  rows; the old size shifted every later table by 14 bytes).
- The Event/Property block (0x12-0x18) was systematically shifted by
  one table id; `FieldLayout`, `StandAloneSig`, `ModuleRef`, `TypeSpec`
  and `MethodSpec` sizes corrected per ECMA-335. `FieldRva` (0x1D) is
  now `4+I(0x04)` (6-byte rows on assemblies with <64K fields).
- New exported `Tables.RowData`/`Tables.Rows` accessors for extractors.

Verified: the MSG_NET loader's FieldRVA rows now decode exactly
(`0x32f0/4`, `0x37a0/5`, `0x179a0/6` — cross-checked against dnfile);
`go test ./...` stays green; the v0.3.4 extractors using
`ManifestResources()` are unaffected (their size computations were
already correct).

### Changed

- `config/families.json` registers the three suites (120 suites).
- README coverage/counts refreshed for v0.3.5.
- Version bumped to 0.3.5; pipeline binaries rebuilt for both platforms.


## v0.3.4 — 2026-12-17

The fourth post-collection family round: two more real-world infostealer
families added end-to-end (extractor + YARA + docs + validation record,
with the validation records now committed under `work/validations/`),
analyzed 100% statically. AgentTesla's crypter layer is fully reversed and
cryptographically verified; FormBook/XLoader's delivery forms are identified
across a real 2020-2023 chain with the envelope boundary proven on the bytes.

### Added — Agent Tesla (new family)

- Material: the theZoo corpus build of the classic VB.NET crypter delivery
  form (sha256 699ec052…aa077f3) plus the shipped original-source WebPanel
  PHP (static read; the inner premium builder kit is differently-passworded
  and not needed). The canonical public specimen of the 2016-2019 AT+VB
  crypter generation.
- **`toolsrc/agentteslaextractor`** (ships as `extractors/AgentTesla` +
  `.exe`, 114 extractor binaries per platform total): statically reverses
  the whole crypter layer — the key-builder method (newarr Byte(185) + 185
  inline stelem stores = the per-build RC4 master key, here ASCII
  `GEMR2VF4L…360GV4TJ`), the late-bound RC4 decryptor (KSA/PRGA via
  NewLateBinding.LateGet/LateIndexGet + Operators.XorObject/ModObject/
  AddObject/AndObject + Conversions), and the ~12 inline call-site
  ciphertext arrays (newarr Byte(len) + len stores, len = plaintext length).
  Identification is cryptographic: a candidate is this family only when
  RC4(master_key, block) yields printable ASCII (StealC-round gate style).
  Recovered bootstrap names: System.Reflection.Assembly, GetEntryAssembly,
  System.Activator, CreateInstance, System.Resources.ResourceManager,
  Bmf.Resources, GetObject (+ the short-name blocks 61/Bmf/Load/GetType
  recovered via full IL emulation in the analysis and documented; 7 of 12
  by the shipped motif scanner). Surfaces the `System.Object[]` resource
  (241 618 B) and its embedded 270x270 RGB **PNG carrier image** (219 125 B,
  resource+0x57dc) as artifacts. Honest boundary: the operator config
  (C2/SMTP/FTP/Telegram) lives in the reflection-loaded inner payload and
  is not statically present in the stub bytes — documented, not guessed
  around.
- **`rules/agenttesla_suite.yar`** (120 rule files total): weight-3
  identification from the IL store-motif density ({ FE 0C ?? ?? 1F ?? 1F ??
  9C } x145 + the imm32 variant x37 in the corpus build) combined with the
  full #Strings operator cluster, or the store motif + the call-site block
  shape + the VB My-namespace lineage — all per-build-rotating constants are
  deliberately NOT gates. Supporting rule (weight 1) hosts the per-build
  literals (master key, Bmf.Resources.resources), the opaque-predicate decoy
  constants and the generic .NET reflection names. Compiles clean with the
  bundled `yarac --fail-on-warnings`; fires 1/1 on the corpus build and
  0 times on the repo's own corpus (extractors + tools + fixtures) and the
  negative set (FormBook/XLoader chain, clean .NET assemblies).
- **`docs/families/AgentTesla.md`** (109 family docs total): the 8-section
  reference incl. the full crypter chain disassembly (key builder / decryptor
  / call sites with byte-verified RC4 roundtrips), the resource/carrier
  analysis and the proven runtime boundary.

### Added — FormBook / XLoader (new family)

- Material: a complete 2020-2023 Windows delivery chain from public research
  corpora (hash-referenced, nothing redistributed): the 2020-03 Delphi
  installer (b721bab0…, jstrosch corpus, Cuckoo-documented Formbook
  activity), the 2022-12 ConfuserEx .NET dropper chain (1e76071f… dropper →
  f328956f… cleaned stage → d0b843d4… dropped native core), the VB6 loader
  form (535d92c4…, corpus-documented only) and a same-folder Android XLoader
  APK (out of scope, documented). Follow-on algorithm references: JPCERTCC
  MalConfScan + tildedennis (unpacked-core config chain) and Zscaler
  ThreatLabz (the 8.x generation).
- **`toolsrc/formbookxloaderextractor`**: identifies two corpus forms.
  (1) The **native core envelope** — the classic self-decrypting payload:
  single .text section with uniform 8.00 entropy across every block, zero
  imports, 512-byte all-zero overlay, and the MalConfScan config patterns
  provably absent from the bytes (6-point structural score; the corpus core
  scores 6/6). (2) The **Delphi installer** — Delphi RTL + resource-API
  cluster + the payload chunk train: 35 fake bitmap resources of constant
  5 660-byte size, IDs 264-298, contiguous (198 100 B ≈ one FormBook core),
  inventoried chunk-by-chunk and dumped as a container artifact. Honest
  boundary: the envelope self-decrypts at runtime and the installer decrypts
  its train at runtime — both proven on the bytes, the public unpacked-core
  chain (stack-VM + double-SHA1-key RC4) referenced as the follow-on.
- **`rules/formbookxloader_suite.yar`**: weight-3 identification via the
  envelope trait conjunction (PE32 i386 + 1 section + 0 imports +
  math.entropy >= 7.3 + zero-starting 128-2048B overlay + config-pattern
  absence) or the installer conjunction (Delphi cluster + resource-API
  cluster + the chunk-train size-field signature). Supporting rule (weight
  1) hosts the public unpacked-core anchors (adapted from JPCERTCC
  MalConfScan, attributed in RULES_SOURCES.md), the 8.x-generation magics
  (XLNG/PKT2) and the generic ConfuserEx chain marker. Compiles clean;
  fires 2/2 on the corpus forms, 0 on the repo corpus and the negative set.
- **`docs/families/FormBookXLoader.md`**: the 8-section reference incl. the
  corpus hash table, the envelope trait proof, the installer chunk-train
  inventory, the chain anatomy and the documented follow-on path.

### Changed

- `config/families.json` registers both suites (117 suites).
- Version bumped to 0.3.4; README coverage/counts refreshed.
- Validation records for this round are committed under `work/validations/`
  (`agenttesla-thezoo.json`, `formbookxloader-chain.json`) — the path the
  changelog has referenced since v0.3.1 now ships in the repo.

## v0.3.3 — 2026-12-17

The third post-collection family round: two more real-world infostealer
families added end-to-end (extractor + YARA + docs + validation record),
analyzed 100% statically. StealC's operator config is fully recovered
(it ships encrypted but statically decryptable — the round's showcase);
Rhadamanthys's config is runtime-assembled and that boundary is proven
per artifact and documented rather than worked around. Both suites
compile clean with the bundled `yarac --fail-on-warnings`.

### Added — StealC (new family)

- Material: the operator-supplied cracked StealC v3.6.0 kit — the
  builder template pair (3919cddf… x86 / ebc7e83f… x64, both PE-stamped
  2026-10-30), the readable builder patcher (`patcher1.py`), the
  complete PHP panel, and two operator test builds produced from the
  templates without a real config (0a18d25e… / 2a30ad4a…). The
  v3.x generation the majority of operators run today.
- **`toolsrc/stealcextractor`** (ships as `extractors/StealC` +
  `.exe`, 112 extractor binaries total): cryptographic identification —
  a 27-byte space-padded build-name anchor qualifies only when the
  following token RC4-decrypts BOTH the dd/mm/yyyy expiry quad AND an
  http(s) gate URL — then recovers the full config statically: build
  name, the per-template RC4 token, the expiry quad, the gate URL
  (including the patcher's `.rdata`-cave relocation case via a
  whole-file slot scan), the bot↔panel traffic RC4 key
  (`xOd4wMqTVDQ4EvHfTWUkEI` = the panel's `RC4_KEY` envelope const,
  base64(RC4(token, ·)) slot) and the ~400-slot encrypted string
  inventory (dynamic-resolution API table, C2 protocol vocabulary,
  browser-grabber schema — all decrypted and bucketed). The slot walk
  starts strictly after the token (the token itself is
  padding-tolerant base64-shaped and would fake a slot — caught and
  fixed in validation). Honest boundary: the per-operator runtime
  config (create-opcode response flags) is panel-served, not embedded.
- **`rules/stealc_suite.yar`** (118 rule files total): weight-3
  identification from the template-constant literals (the config token
  `Tk0alMrJECJQRvhMor`, the traffic-key/expiry-format/Discord-marker/
  Local-State slots — identical in every build from this template since
  the patcher only rewrites name/expiry/gate) or the token-agnostic
  56-byte expiry-block shape (a 1-byte value slot always rendering
  `xx=='`, the four 2-digit expiry slots, the 12-char `%d/%m/%Y`
  format slot). FP hardening during validation: the naive `'='`-padded
  slot shape cross-fired on `tools/Qt6Gui.dll` (a Qt enum-label table);
  the `xx=='` lead-slot requirement (forced by base64 for any 1-byte
  value) separates the shapes. Fires 4/4 corpus files, 0 on the repo's
  own corpus (222 extractors + 2802 tools + fixtures + sample_tests)
  and all negative corpora. One documented cross-family observation:
  the weight-1 `RiseProStealer_Suite_Support` fires on the two x86
  builds (`pxor xmm` SSE zeroing + the embedded `SQLite format 3`
  magic — both generic) — 3 vs 1 scoring, no tie.
- **`docs/families/StealC.md`** (107 family docs total): the 8-section
  reference incl. the corpus hash table, the kit-provenance section
  (the patcher contract: NAME_MAX 27, URL_MAX 28 + the `.rdata`-cave
  relocation, EXPIRY 15/11/2099), the full config-slot map with exact
  offsets, the C2 protocol (`base64(RC4(RC4_KEY, JSON))` envelopes,
  opcodes create/upload_file/done/loader, the 403/blocked rejection
  behavior verified against the panel source), IOCs and limitations.
- Validation record: `work/validations/stealc-stealer.json` (positive:
  4/4 — templates + operator test builds with full config recovery,
  the test builds correctly showing the placeholder gate
  `https://127.0.0.1` and the 2099 expiry; negative: fixtures, the
  31-file honeypot corpus, the Lumma/RisePro round corpora — all exit
  0, `identified:false`).

### Added — Rhadamanthys (new family)

- Material: the `unisira/rhadamanthys` public analysis corpus of one
  2023 campaign — the AutoIt-compiled wrapper (34b129b8…), the
  RC4+LZNT1-decompressed Stage-1 impostor build (`c75e2333…`, a
  "FlashDevelop 5.6.3.2 (master#4366fc7add)" executable, PE-stamp
  2023-05-13), the raw XS-format module dump (9ffe353d…), the
  in-memory Stage-2 core reconstruction (.pe, 5e52e460…), the unpacked
  core shellcode (5502c0fe…) and the Stage-1 mapped-image dump
  (f11eb84b…) — cross-referenced against the family's public research
  record (Zscaler 2023 loader analysis, Check Point/hasherezade Hidden
  Bee-to-Rhadamanthys format lineage + the 0.9.x walkthrough, ACCE
  config-crypto evolution, GDATA loader deobfuscation, Walmart v0.6
  config automation, Recorded Future v0.7, CyStack log fingerprints,
  the leaked 2023 panel build).
- **`toolsrc/rhadamanthysextractor`** (ships as
  `extractors/Rhadamanthys` + `.exe`): five-form structural
  identification — `stage1-native` (PE + the ASCII-safe encoded string
  table: a contiguous run of qualifying 4 KB blocks — zero high bytes,
  ≤ 32 control bytes, separator-ratio 0.30–0.65, ≥ 24 runs of average
  length ≥ 6; byte-verified as 68 blocks / 272 KB / 4130 runs at
  +0x1000, zero qualifying clusters in the 297-file FP sweep),
  `stage1-image-dump` (the same cluster in a non-PE memory dump),
  `core-dump-pe` / `core-shellcode` (the `!RHY` config-parser cmp
  sites), `xs-module-raw` (the 'XS' custom-executable magic + PE
  nt_magic at file+0). Also extracts the impostor version-block
  identity (campaign context), the `0x3779E9B` string-crypt constant
  sites, and runs a strictly-validated Stage-2 package scan (the
  0.9-era chunked/XOR-LFSR layout, poly 0xB400 — cross-generation
  artifact coverage). Honest boundary: the `!RHY` config (C2 list,
  AES salt, flags, the `XRHY`-hashed mutex seed) is runtime-assembled
  (FS block scatter → package → XS modules → core RC4) and provably
  absent as data from every corpus artifact — the magic appears only
  as the parser cmp immediate; recorded as such, with the 0.9.x static
  config format (custom-alphabet base64 → ChaCha20 → CBC-XOR → LZO,
  `!RHY`→`0xBEEF`) documented as future work pending a
  current-generation corpus.
- **`rules/rhadamanthys_suite.yar`**: weight-3 identification from the
  `!RHY` cmp code (`81 BD [2-4] 21 52 48 59` — the window covers both
  the strict core sites and the junk-mixed shellcode dump's shifted
  copy), the XS header at file offset 0, or the Stage-1 impostor
  build's encoded string-table literals + the `0x3779E9B` constant.
  Fires 5/5 corpus forms; 0 on the repo's own corpus and all negative
  corpora; the all-suites scan (117 pre-existing rules × the 5 new
  samples) fires only Rhadamanthys — zero cross-family hits.
- **`docs/families/Rhadamanthys.md`**: the 8-section reference incl.
  the nine-artifact corpus hash table, the chain reconstruction
  (AutoIt → RC4 `847461425732` + LZNT1 → Stage-1 impostor → FS → XS →
  core), the config-boundary proof, the XS/package/format research
  record with citations, IOCs and limitations (incl. the honest misses:
  the AutoIt wrapper itself, the 4 MB process-region dump).
- Validation record: `work/validations/rhadamanthys-stealer.json`
  (positive: 5/5 forms with correct form attribution; negative:
  fixtures, sample_tests, 222 extractors, the 31-file honeypot corpus,
  the Lumma/RisePro/StealC round corpora — all exit 0,
  `identified:false`; known misses recorded with reasons).

### Changed

- `config/families.json` registers both suites (115 suites).
- README coverage/counts refreshed for v0.3.3.
- Version bumped to 0.3.3; both shipped pipeline binaries rebuilt
  (`killstealers-linux-amd64`, `killstealers.exe`).

## v0.3.2 — 2026-12-17

The second post-collection family round: two more real-world infostealer
families added end-to-end (extractor + YARA + docs + validation), pulled
and analyzed 100% statically. Both families store their operator config
NOT in plaintext — and where the current generation moved a value out of
static reach, that boundary is proven and documented rather than worked
around.

### Added — Lumma Stealer (new family)

- Material: the `R00-K/Lumma-MultiStage-Malware-Analysis` recovery corpus
  of a 2026 crypter-packed delivery chain — the shipped 18.4 MB crypter
  form (sha256 e7fb2837…), the memory-recovered 344 KB native core
  (1ec23927…) with two debugger-patched copies, an anti-debug-patched
  crypter, and a 4 KB shellcode loader stage (non-PE, excluded). 5 PE
  files, every anchor byte-verified.
- **`toolsrc/lummaextractor`** (ships as `extractors/LummaStealer` +
  `.exe`, 110 extractor binaries total): identifies the 2026-generation
  native core via its runtime-hash string store (byte-pair hex table,
  base-36 alphabet, 32-name API cluster) and recovers the two static
  request literals — the per-build request uid and campaign id that
  every exfil POST carries (uid 224a02cd…, cid 0d5b0d6e…, the exact
  pair the source research captured leaving the host). Identifies the
  crypter-packed delivery form via the API-hash loader constants
  (VirtualAlloc 0x1BC2C88A / VirtualProtect 0x5337DD3C / VirtualFree
  0xFD08D565) plus the 245-name decoy export-name table. Honest
  boundary: this generation hands the C2 to the core at runtime through
  the crypter's config/key buffer (R00-K: WinHttpConnect
  L"genusgq.best", POST /main) — the C2 is provably absent from the
  core bytes (plain / UTF-16 / repeating-XOR crib hunts: zero hits) and
  documented as such.
- **`rules/lummastealer_suite.yar`** (116 rule files total): weight-3
  identification from the core anchor triad (hex-pair table + base-36
  alphabet + 8-of-10 API cluster) or the crypter anchor pair (2-of-3
  API-hash dwords + 2-of-3 decoy names); supporting rule (weight 1)
  hosts the single-constant lineage markers. Compiles clean with the
  bundled yarac; identification fires 5/5 corpus files, 0 fires on the
  repo's own 237-file extractor/tools/fixture corpus (FP scope
  documented: the full 17k collection matrix was not re-run for this
  addition). One documented cross-family observation: the pre-existing
  weight-1 `AuraStealer_Mutex_Prng` rule (Mersenne Twister CRT
  constants) fires on the core — 3 vs 1 scoring, no tie, no demotion
  needed.
- **`docs/families/LummaStealer.md`** (105 family docs total): the
  8-section reference incl. the corpus hash table, the runtime-hash
  string-store analysis with exact offsets, the crypter anatomy (decoy
  export-name table, API-hash dwords), IOCs and limitations.
- Validation record: `work/validations/lumma-stealer.json` (positive:
  3/3 core forms with the identical uid/cid pair; 2/2 crypter forms as
  packed delivery form; negative: shellcode stage (non-PE), fixtures,
  the 24-file honeypot payload corpus, both RisePro builds — all exit
  0, `identified:false`).

### Added — RisePro Stealer (new family)

- Material: two distinct native builds of one campaign from the
  `BaptistSec/malware-zoo` honeypot corpus (password `infected` zips) —
  `Trojan.RiseProStealer` (80b247b5…, 1.54 MB, PE ts 2023-11-25) and an
  unsorted archive's second `MaxLoonaFest131.exe` build (05ae19ae…,
  1.32 MB, PE ts 2023-11-13) — plus the `msmacu/stealer_risepro`
  VMProtect-packed form (156c5ddb…, 4.9 MB). The native mid-2023
  rewrite generation (FlashPoint lineage: RisePro via the PrivateLoader
  PPI chain, functionality akin to Vidar).
- **`toolsrc/riseproextractor`** (ships as `extractors/RiseProStealer` +
  `.exe`): identifies native RisePro from the xorstr density
  (`#pxor >= 200`; both builds carry 831) + the embedded SQLite
  amalgamation + the Gilles Vollant minizip copyright + geo/UA context;
  extracts the plain-text bare-IPv4 C2 (194.49.94.152, artifact-filtered
  IPv4 census), the UTF-16 geolocation endpoints (ipinfo.io, maxmind
  locate-my-ip-address), the PrivateLoader-lineage UA (Chrome/117
  Edg/117.0.2045.36 variant) and the xorstr string table via a
  phase-free pairwise XOR scan over `.rdata` (delta <= 0x400): 250
  locally-paired strings per build, honestly bucketed in
  `decoded_stats` — the bulk 0x400-byte blocks whose keys materialize
  only on the decrypt call stack are documented unrecovered. The VMP
  form carries no surviving markers and is honestly `identified:false`.
- **`rules/riseprostealer_suite.yar`**: weight-3 identification as
  above; supporting rule (weight 1) hosts the documented
  PrivateLoader-lineage UA (the Malpedia `win_privateloader_w0` rule
  fires on both families — openanalysis.net 2023-06) plus the single
  shared markers. Fires 2/2 native builds, 0 on the 237-file repo
  corpus, 0 cross-family on the Lumma corpus.
- **`docs/families/RiseProStealer.md`**: the 8-section reference incl.
  the two-build corpus table, the xorstr-at-density analysis with the
  decryptor disassembly (bulk `dst ^= key` fast path at VA 0x4eaac6,
  dword tail at 0x4eaad5), the config-storage map with exact offsets,
  IOCs and limitations.
- Validation record: `work/validations/risepro-stealer.json` (positive:
  2/2 native builds, identical config on both; negative: VMP form,
  fixtures, honeypot corpus, the Lumma corpus — all exit 0,
  `identified:false`).

### Changed

- `config/families.json` registers both suites (113 suites).
- README coverage/counts refreshed for v0.3.2.
- Version bumped to 0.3.2; both shipped pipeline binaries rebuilt
  (`killstealers-linux-amd64`, `killstealers.exe`).

## v0.3.1 — 2026-12-16

The first post-collection family round: one new real-world infostealer
added end-to-end (extractor + YARA + docs + validation), pulled and
analyzed 100% statically.

### Added — Meduza Stealer (new family)

- Material: the `Th3Tr1ckst3r/MeduzaResearch` sample suite (10 sha256-named
  real samples in AES zips, password `infected`) + its IOC blocklists
  (75+ C2/gate URLs). 6 native builds (5x MSVC x64 + 1 x86 variant), one
  UPX delivery form, one NSIS-3 stager with PowerShell droppers, one
  VB.NET crypter wrapper; one off-family .NET7 apphost excluded (documented).
- **`toolsrc/meduzaextractor`** (ships as `extractors/MeduzaStealer` +
  `.exe`, 108 extractor binaries total): statically reverses Meduza's
  signature movabs-XOR string obfuscation (every config string = a 16-byte
  block built from two consecutive `movabs r64, imm64` instructions,
  XOR-decoded at runtime; build-wide 16-byte master key + per-string keys).
  Recovers per build: the C2 (host + port 15666 from the
  `mov eax,0x3d32; mov word [rip],ax` store), the fixed-slot C2-init quad
  at `.text+0x1f781..0x1f7d7` (small builds), the geo API (api.ipify.org),
  the build_name tag, and the whole 300-530-string config table (wallet
  dirs, browser profiles, crypto-extension IDs, report schema).
  Recovered live C2s: 5.42.77.239 / 193.34.212.163 / 89.185.85.34 /
  79.137.207.35 (all :15666) — cross-checked against the repo's own IOC
  blocklist (same operator ranges). Honest limitations: x86 variant C2,
  UPX form, NSIS/PS deeper layers and the VB.NET crypter payload are
  documented as not statically recoverable.
- **`rules/meduzastealer_suite.yar`** (114 rule files total):
  weight-3 identification from the "Meduza" build tag, the port-store
  instruction pattern `{B8 32 3D 00 00 66 89 05}` and the two JSON-schema
  string-pool clusters; supporting rule (weight 1) hosts the
  lineage-shared constants (json_abi_v3_11_2, RtlGetVersion, `[UTC`,
  RstrtMgr, the bare port immediate). Compiles clean with the bundled
  yarac; identification fires 6/6 native builds and 0 times on the repo's
  own 216-binary extractor corpus + tools + fixtures (FP scope documented:
  the full 17k collection matrix was not re-run for this single addition).
- **`docs/families/MeduzaStealer.md`** (103 family docs total): the
  8-section reference incl. the disassembly-verified movabs-XOR chain,
  per-build C2 map, IOCs and limitations.
- Validation record: `work/validations/meduza-stealer.json` (positive:
  6/6 native builds; negative: off-family apphost, crypter, NSIS stager,
  two other-family binaries — all exit 0, `identified:false`).

### Changed

- `config/families.json` registers the suite (111 suites).
- README coverage/counts refreshed for v0.3.1.


## v0.3.0 — 2026-12-15

The Ultimate-Stealer-Collection drop: 98 new families analyzed, built and
validated end-to-end. This is the largest single update in the project's
history — the family count goes from 13 to 107 extractor binaries.

### The pull

`https://github.com/worobe58-bot/Ultimate-Stealer-Collection` (1.8 GB,
141 password-protected archives, password `infected`) was cloned and fully
extracted: 17k files — ~800 PE binaries (builders, stubs, panels,
patchers) and ~7.5k source files. Every family was analyzed **100%
statically**: byte-verified config-storage reports (exact offsets, key
material in hex, decrypt pseudocode proven by running the decryption on
the kit's own bytes) plus machine-readable anchor sets, each anchor
cross-checked across the corpus (see `docs/COLLECTION_COVERAGE.md`).

### Added

- **grabberkit** (`toolsrc/grabberkit/`) — the shared static-analysis
  framework all v0.3 extractors build on: PE/CLR parsing (sections,
  data dirs, overlay, resource tree), .NET metadata (the `#~` tables,
  `#Strings`/`#US`/`#Blob` heaps — including the dnlib-processed no-flag
  `#US` layout, handled by a dual-walk that scores both interpretations),
  managed-resource extraction, a PyInstaller reader (CArchive cookie/TOC,
  PYZ archives, a layout-independent marshal string scanner for pyc
  constants), the crypto toolbox (RC4, XOR, AES-CBC/GCM/ECB, 3DES,
  hand-rolled PBKDF2-SHA1/256/512 and ChaCha20 — the kit stays
  stdlib-only), custom base64 alphabets, and the extractor output
  contract glue (`KSEXTRACT:JSONFILE:` + the JSON report envelope).
- **94 new family extractors** (windows + linux binaries each, 107
  extractor binaries total in `extractors/`), every one implemented from
  the per-family analysis and validated against the kit's real artifacts
  (or, for source-only kits, against synthetic fixtures built from the
  analysis-verified constants — stated honestly in each validation
  record under `work/validations/`, see the per-family docs §7).
  Highlights: Antarctida's `%Token%` placeholder heap; Stealerium's
  `ENCRYPTED:` PBKDF2/AES chain (derivation triple-verified); all three
  Mars generations (439-string table via whole-file base64+RC4,
  default C2 recovered); Blank/Viro/Kayzo's layered
  `reverse→zlib→AES-GCM→zip→pyc` stub chains; Pony 1.9/2.2 RC4 report
  slots; Krysa-mini's implanted-Settings base64 JSON slot; WhiteSnake's
  `WSR$`+RC4 resource chain; Vare's javascript-obfuscator string-array
  rotation solved in-extractor; Necro's custom `-_`/`.` base64; Vulturi's
  RC4 key slot; Skuld's per-coin clipper regex recovery; Tonya's rotated
  0x37 XOR. Live operator IOCs recovered by several extractors (TG bot
  tokens, webhooks, gate URLs) are surfaced in each family doc §6.
- **98 new YARA suites** (113 rule files in `rules/`, all compiling with
  the bundled `yarac`), generated from the per-family anchor sets:
  one identification rule per family (family-unique anchors, weight 3)
  plus a supporting rule (weight 1, "combine with context") that hosts the
  lineage-shared constants *by design*. The generator, the corpus-wide FP
  matrix runner and the anchor-demotion driver live in `scripts/`
  (`gen_yara.py`, `fp_matrix.py`, `demote_fp.py`).
- **102 family reference docs** (`docs/families/*.md`, house 8-section
  template: overview / provenance / technical analysis / YARA suite with
  lineage notes / extractor / IOCs / validation record / limitations).
- **Families without extractors (documented by design):** DraculaStealer
  (RAT plugin — its C2 socket/TLS cert come from the absent parent
  client), FleshStealer (confirmed mislabeled BIBORAN-Cryptor prankware
  locker, no exfil channel at all), PrysmaxStealer (ad-only repo, no
  code). All three keep YARA coverage; extractor dispatch degrades
  gracefully per the EXTRACTOR_SPEC contract.
- `docs/COLLECTION_COVERAGE.md` — the full collection inventory: what
  was pulled, what each family shipped, the queued/no-material kits, and
  the no-extractor exceptions above.

### QA

- **Cross-family FP matrix**: all 113 rule files compiled into one
  combined ruleset and scanned against the full extracted 17k-file
  corpus. 617 rule-fires across 343 files. Every weight-3
  cross-family fire was either demoted (21 families' shared anchors
  moved to the supporting rule, `work/demotion_log.json`) or is a
  genuine embedded-lineage detection — e.g. the Blank-Grabber components
  shipped *inside* the Amnesia kit and Kayzo builder, the shared
  PatcherGUI crypter in the crip/kiev/rahid kits, the documented
  Stealerium↔PhantomStealer constants, the Tonya↔Kematian sister kits —
  each documented in the family docs §4.
- **Two quality fixes shipped from matrix findings:** the pre-existing
  `META_DECOY_QEMU_STAGE` rule over-matched on any .NET binary whose
  anti-VM process list mentions `qemu-ga` (the Antarctida stub) — now
  requires both decoy markers; the `ACRSTEALER_C2_IOCs` rule name was
  duplicated across two v0.2.0 files — renamed. A duplicate
  `KudetaTokenGrabber_Suite` rule name from the two kudeta analysis
  dirs was also deduplicated.
- **Extractor-level negative controls:** each implementation agent ran
  cross-family binaries through its extractor (exit 0,
  `identified:false`) — recorded per doc §7.
- Full `go build ./...` + `go vet ./...` clean; `go test ./...` green;
  end-to-end pipeline verified on three archetypes (Antarctida .NET
  placeholder stub, Soran PyInstaller builder, Mars native stub):
  scoring → dispatch → extractor → JSON artifact.
- v0.2.0 regression: the old suites still detect the collection's own
  Penumbra/Phantom/Raven/Octalyn/UnixStealer/Titan/Meta kits — the
  already-implemented families from the repo round out as independent
  positives in the matrix.

### Changed

- `config/families.json` now registers 110 suites (was 15).
- README coverage table and repo layout refreshed for v0.3.0.
- Version bumped to 0.3.0.

### Fixed (packaging re-issue)

- Removed 92 unstripped intermediate debug builds of the
  extractors (the root-level `*extractor` files, 326 MB). Each was
  verified byte-level against its shipped pair in `extractors/`:
  identical Go build info (go1.24.5, same module path, same git
  revision `c32f0ae7815d`, same .text size and function set) —
  they are the same code prior to `-trimpath -ldflags "-s -w"`,
  not newer versions. The smaller release pair (Linux + .exe) for
  every family stays untouched.
- Removed the stale v0.2.0 `killstealers-linux-amd64` binary that
  was never rebuilt for v0.3.0; the current stripped Linux
  pipeline build now ships under that name, alongside the
  unchanged `killstealers.exe`.

## v0.2.0 — 2026-12-15

### Fixed

- **Windows tool discovery (the "--yara-bin/--die-bin required" bug).**
  `internal/proc` rejected every discovered candidate that lacked a Unix
  executable bit. Windows filesystems have no exec bit, so `yara.exe`
  and `diec.exe` sitting in `tools\` were invisible to the v0.1.0
  discovery, and operators had to pass `--yara-bin tools/yara.exe
  --die-bin tools/diec.exe` on every run. Discovery is now
  platform-aware: on Windows every regular file in the tools dir is a
  candidate; on Unix the exec bit is still required for *discovered*
  candidates. Explicit `--yara-bin`/`--die-bin` paths are trusted on
  existence so a genuine launch failure produces a precise error.
  Regression tests added (`TestLookPathDiscoversNonExecLiteral`,
  `TestLookPathBareNameNeedsExecBitOnUnix`).
- **Run-from-anywhere directories.** The default directories (`rules/`,
  `tools/`, `extractors/`, `config/`) resolve next to the executable
  first and in the working directory second, so invoking the kit from
  another shell/directory works without flags.
- Cosmetic: stage-6 display paths were hard-coded to `extractors/X.exe`
  on every platform; they now show the real per-platform path.
