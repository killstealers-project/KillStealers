# TitanStealer

*TITAN Stealer (.NET builder/stub/clipper kit) — KillStealers family integration, 2026-12-15*

---

## 1. Family overview

TITAN Stealer is a commercially-sold **.NET information stealer with an
optional clipboard-hijack ("clipper") module**, distributed as a
builder MaaS ("TITAN Stealer (Free)" v1.5.0.0, author Telegram
`t.me/titanadminsecure`, builder compile timestamp 2025-03-02). It is a
two-component system:

1. **The builder** — a Visual Basic.NET Windows Forms application
   (Guna.UI2 flat-design UI, acrylic "blur-behind" via the undocumented
   `SetWindowCompositionAttribute` API). It doubles as the **C2 server**:
   it listens on the operator-configured TCP port and receives exfil
   ZIP archives from victims (`ReceiveZipFile` over `NetworkStream`).
   The builder is itself wrapped in **ConfuserEx2** and carries a decoy
   `198-Protector-V2` TypeDef watermark to mislead attribution. HWID
   licensing (`PerformHWIDCheckAsync`, WMI
   `SELECT * FROM Win32_ComputerSystemProduct`) gates builder use.

2. **The stub** — a pre-compiled C# (.NET Framework 4.x) assembly the
   builder embeds as the ManifestResource
   `TITAN_Stealer.Resources.resources` (221,922-byte .NET resource:
   226-byte `ResourceManager` header with the `0xBEEFCACE` magic +
   221,696-byte raw PE). It is named **`IClrStrongName.exe`** to
   impersonate the legitimate undocumented
   `System.Runtime.InteropServices.IClrStrongName` interface of
   `mscoree.dll` — casual anti-forensics for process lists. The stub is
   also ConfuserEx2-obfuscated (name obfuscation with 25-char printable
   + zero-width/bidi-override names, anti-debug `.cctor`, 830 RefProxy
   calls, control-flow obfuscation on 6 methods, constants encryption,
   watermark).

The build flow: the builder loads the stub via **Mono.Cecil**
(`ReadAssembly` → `set_Method`/`TargetMethod`), substitutes the
per-victim config into the stub's `#US` heap string literals
(C2 IP/port, client tag, persistence, clipper addresses, toggle
constants), optionally injects a custom icon via Win32 `UpdateResource`
(`InjectIcon`, `deleteExistingResources`), and re-emits the assembly
(`SaveMetadata`). The output is a ~219,648-byte copy of the stub with
new config strings; all ConfuserEx2 layers are preserved.

**Capabilities** (stub `#US`/`#Strings` evidence):

- Chromium browsers: `Local State` → `encrypted_key` → base64 → strip
  the `dQw4w9WgXcQ:` DPAPI prefix → `BCryptDecrypt` (AES-GCM) → decrypt
  `Login Data` / `Cookies` / `Web Data` / `credit_cards` SQLite rows;
  crypto-wallet browser extensions walked from `Extensions`.
- Mozilla: `key4.db`/`key3.db`/`logins.json`/`signons.sqlite`/
  `cookies.sqlite`/`formhistory.sqlite`, `CryptUnprotectData` and the
  `2A864886F70D010C050103` / `2A864886F70D01050D` ASN.1 OIDs.
- Wallets: `wallet.dat`, Armory, Atomic (`atomic\Local Storage\leveldb`),
  Bytecoin, Coinomi, Jaxx (`com.liberty.jaxx\IndexedDB\...leveldb`),
  Electrum, Exodus (`Exodus\exodus.wallet`), Guarda.
- Messengers: Telegram `tdata` session dirs; Discord tokens
  (`Messengers/Discord Tokens.txt`).
- Steam: `*ssfn*` machine-auth tokens, `SteamPath` registry.
- System profile: WMI UUID/GPU/CPU/RAM, `ProductName`, screen caps via
  `GetDeviceCaps`, AV products via `root\SecurityCenter2`.
- Geolocation beacon: `https://ipinfo.io/json` before exfil.
- Exfil: `Screenshot.png` + `Information.txt` (TITAN report template
  with date, tag, geolocation, hardware, contents) + category files
  (`Password.txt`, `CreditCards.txt`, `Browser Data/*`, `Wallets/`,
  `Messengers/…`) zipped as **`[<hostname>].zip`** (string literal
  `].zip`) and pushed over TCP.
- Anti-analysis: 60+-entry process-name blocklist (dnspy, ILSpy, x64dbg,
  wireshark, fiddler, mitmproxy, … including typo'd entries `disk pluse`,
  `httpdebbugerui`, `simpleassembly`, `james`, `/snd`, `ida -`), plus
  `Debugger` checks in a `.cctor`; self-delete via
  `/c timeout /t {0} && DEL /f {1}`; persistence via
  `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`.

**Clipper module**: 9 bundled crypto-address regex literals
(BTC/ETH/XMR/XLM/XRP/LTC/NEC/BCH/DASH) monitor the clipboard; only
**BTC, ETH, DASH have substitution slots** in this builder version.

---

## 2. Kit provenance

The ZAI extractor ZIP shipped this family under
`ZAI_Extractors - Stealers_only/Titan_Extractor_Work/Titan Stealer Analysis/`.
The kit materials were authored by **GLM-5.x** ("mid new" kit family).
Contents and what was done with each artifact:

| Kit artifact | Size | What it is | What we did |
|---|---|---|---|
| `TitanStealer_analysis.md` | 43 KB | Combined deep analysis (builder, stub, ConfuserEx2 layers, extractor, YARA); supersedes the earlier report | Read fully; primary source for docs, suite lineage notes, builder rules |
| `analysis_report (1).md` | 44 KB | Earlier per-sample analysis (Sample A PE/CLR deep-dive, decrypt reconstruction, addenda for Samples B/C) | Read fully; primary source for decoy-watermark bytes, constants, config-region layout |
| `01_pe_recon.txt` … `18_stub_in_builder.txt` (19 files) | — | Manual static-analysis stage transcripts (dnfile, IL disasm, blob extraction, clipper slot discovery, builder recon) | Mined for concrete strings/offsets/hashes; all YARA literals byte-verified against the real artifacts |
| `titan_stealer.yar` | 11 KB | Kit family YARA (`TITAN_Stealer_Built_Payload`, `TITAN_Stealer_Authorship_Only`) | Ported/adapted into `rules/titan_suite.yar` (house style, wide-only markers, weight metadata) |
| `198_protector_v2.yar` | 7.4 KB | Kit protector rules for the decoy watermark (with the kit's own correction that the real protector is ConfuserEx2) | Ported to `rules/generic/protector_198.yar` (new generic file) with correction notes |
| `titan_config_extractor.py` | 24.6 KB | Kit config extractor v3 (pefile + struct + re): #US-heap walk, C2 IP/port, toggles, clipper slots, abuse-report URLs | **Ported to Go stdlib** as `toolsrc/titanextractor/main.go` (see §5); recognisers kept 1:1, one documented fix |
| `builder_embedded_stub.bin` | 221,696 B | Real stub extracted from the builder's `TITAN_Stealer.Resources.resources` (sha256 `5b2875f1…c364`, byte-identical to `stub/IClrStrongName`) | TP corpus + extractor self-test target |
| `stub/IClrStrongName` | 221,696 B | Real raw stub (ConfuserEx2-protected, strings visible) — sha256 `5b2875f1cb248ea66d1f6362c88c21a2855eed562c2ce59622cb7427e741c364` | Primary TP corpus; all YARA strings byte-verified here |
| `stub/IClrStrongName_Unpacked` | 108,544 B | Real stub after ConfuserEx2Unpacker — sha256 `21232cce79d33d6c8948fa382e6c6be1fcadc8aadf8b29b45fbf29325332b59f` | TP corpus (deobfuscated variant) |
| `encrypted_blob.bin` | 785,436 B | The builder's FieldRva constants-encryption blob (entropy 7.9998) — sha256 `ee625dca…2f2b` | FP-scan target (must NOT fire any rule) |
| `decrypted_v2.bin` / `decrypted_pre_lzma.bin` | 785,436 B | Best-effort decryptions of the blob (still high-entropy; full recovery needs dynamic analysis) | FP-scan targets |
| `desktop.ini` | 68 B | Folder marker (`LocalizedResourceName=@Titan Stealer Analysis`) | Hashed; irrelevant to detection |

The kit's *reference samples* (builder `TITAN Stealer.exe`
`e97823736f203d635a044b6e14a727f35f87969e693621387b680acaddf696b9`,
unpacked builder `T-unpacked.exe`
`46f8aed18dc9d7c660cd29cc5a4053eddb73f458544471ad4e4dba917ead2c4f`,
built payloads
`e0aec7cff6ad2bdacfe1c395b17a251570d6133a95df4154610a5473718a652f` /
`66c0964b77e33645728970c36372795f180b27a553f956ba588388e67ff68fa7`)
were **not** shipped as binaries in the work tree — only the extracted
components above are on disk. Kit-verified scan results for those
samples are quoted in §7 with that caveat.

---

## 3. Technical analysis

### 3.1 Component layout

```
TITAN Stealer.exe (builder, ConfuserEx2 + 198-Protector-V2 decoy)
 └── TITAN_Stealer.Resources.resources  (ManifestResource, 0xBEEFCACE header)
      └── IClrStrongName.exe stub (ConfuserEx2: names/anti-debug/RefProxy/
                                    control-flow/constants/watermark)
           └── (Mono.Cecil rewrite with config) -> built payload (~219 KB)
```

- Builder: PE32 i386 Mono/.NET, 3 sections (`.text` 7.9976 entropy
  wrapped / 0.29 unpacked, `.rsrc` 218 KB, `.reloc` 12 B), runtime
  v4.0.30319, imphash `f34d5f2d4577ed6d9ceec516c1f5a744`
  (`_CorExeMain` only), VB.NET (`My.MyApplication` pattern), 10 forms
  (`Form1`, `FormHome`, `FormSettings`, `FormClient`, `FormDones`,
  `FormNews`, `FormPort`, `FormSet`, `BlurForm`, `BlurBehind`).
- Stub: PE32 i386 Mono/.NET, `#Strings` 123,796 B (1,460 obfuscated
  names) raw / 15,300 B (657) unpacked, `#US` 16,128 B (465 strings
  raw / 491 in builds), `#Blob` 8,640 B, entry token `0x6000027`.

### 3.2 Config format (the format the extractor parses)

The builder writes per-victim config as C# string literals; the compiler
emits them into the **`#US` metadata heap** as UTF-16LE blobs with
ECMA-335 II.23.2 compressed-uint length prefixes (length includes one
trailing 1-byte terminator). Raw-stub template `#US` order
(byte-verified on the real artifact):

```
[22] 'ONCLIP' [23] 'ONAUTO'                       (toggle constants)
[27..] anti-analysis blocklist ... clipper regexes ('btc','eth','xmr','xlm','xrp','ltc','nec','bch','dash' + 9 regex literals)
[142] 'OFFCLIP'  [143] '[ CLIENT TAG ]'  [144] '[ CLIENT PORT ]'  [145] '[ CLIENT IP ]'
[146] '*.txt' [147] '*seed*' [148] '*.dat' [149] '*.mafile'
[150] 'OFFAUTO'  [151] '[ STARTUP NAME ]'  [152] 'false'          (persistence flag)
[153..161] 9 clipper slots: '[ BTC ADDRESS ]','[ ETH ADDRESS ]','[ XMR ADDRESS ]',
     '[ XLM ADDRESS ]','[ XRP ADDRESS ]','[ LTC ADDRESS ]','[ NEC ADDRESS ]',
     '[ BCH ADDRESS ]','[ DASH ADDRESS ]'                        (template labels)
[162] 'c77c106b-0e2c-4bbb-a8ba-20aaf9751567'                      (builder run GUID)
[163+] 'Password.txt','Messengers/Discord Tokens.txt','wallet.dat','Wallets/', …
```

At build time the builder substitutes: `[ CLIENT TAG ]` ← tag,
`[ CLIENT PORT ]` ← port, `[ CLIENT IP ]` ← IP, one toggle of each
pair, `false`/`true` ← persistence, and for the 3 substitutable clipper
slots the default label (`BTC Address` / `Eth Address` / `Dash Address`
when clipper OFF) or the attacker's wallet address (clipper ON).
Slots 4–9 keep their bracketed labels.

**Decoded example** (Sample B, kit-verified on the dead-config build
`e0aec7cf…18a652f`): C2 `127.0.0.1:6666`, OFFCLIP/OFFAUTO,
persistence `false`, all three substitutable slots = default labels →
clipper disabled. **Sample C** (`66c0964b…7ff68fa7`): same C2, clipper
ON with junk addresses `1231231231231231212BTC` (BTC, regex-invalid),
`Eth1236261314123312`, `DASH123123123123123123`.

### 3.3 Crypto

- Constants encryption (builder, ConfuserEx2 "normal" mode): 785,436-byte
  FieldRva blob = 196,359 uint32 entries; seed `0x82098CDA`
  (= 2181663962); key derived by squaring the seed byte mod 339722377 /
  1145919227 with IEEE-754 float32 bit storage (`conv.r.un` +
  `stelem.r4` obfuscator trick), 16 per-index transforms with constants
  `1768525267`/`3006145773`/`106665315`/`1037772825`, XOR stream with
  key mutation, then LZMA (bundled 7-Zip SDK: `LzmaDecoder`,
  `BitTreeDecoder`, `OutWindow`, …), plus a second XOR pass mod 9067703.
  **Not fully recovered statically** — the `Decrypt` IL is junk-opcode
  padded; `decrypted_v2.bin` (entropy 7.9998) is the kit's best effort.
- Plain string literals are NOT covered by this layer — hence the
  plaintext config in built payloads.
- Chromium AES-GCM key recovery via `BCryptDecrypt`; Mozilla via DPAPI
  + ASN.1 OIDs; stub also references `AesManaged`, `SHA1CryptoServiceProvider`,
  `TripleDESCryptoServiceProvider`.

### 3.4 C2 / panel protocol

Builder-as-C2: TCP listener on the same port the payload is configured
with (default observed 6666); victims connect and stream
`[<hostname>].zip` (`NetworkStream`, `ReceiveZipFile`). Victim-side
beacon: HTTP GET `https://ipinfo.io/json` for geolocation, included in
`Information.txt`:

```
      TITAN Stealer
      {0:dd/MM/yyyy HH:mm:ss}
      Developed by https://t.me/titanadminsecure
      Tag: {1}
    ----- Geolocation Data ----- …
```

### 3.5 Anti-analysis & attribution tricks

- Stub module named `IClrStrongName.exe` (impersonates the CLR
  strong-name interface).
- Decoy `198-Protector-V2` TypeDef + `01 00 10 "198 Protector V2" 00 00`
  CustomAttribute blob **in the builder only** (deliberate
  misattribution; the real protector is ConfuserEx2 — confirmed by
  ConfuserEx2Unpacker on both builder and stub; built payloads carry
  neither).
- `What_A_Fucking_Joke_Am_I_Right` File-table decoy name for the
  encrypted payload "assembly" (ConfuserEx-derivative troll string).
- Unicode bidi/zero-width method names after unpacking render invisibly
  or RTL in naive decompilers.

### 3.6 Per-component detection semantics

| Component | Visible markers | Rules that fire |
|---|---|---|
| Built payload (plain) | wide config markers, categories, blocklist, clipper regexes, `IClrStrongName.exe` module | all except `Stub_Template` + builder rules |
| Raw/embedded stub | additionally wide `[ CLIENT IP ]` + `[ CLIENT PORT ]` (builder-replaced placeholders) | all except builder rules |
| Unpacked builder | stub rules (embeds stub) + VB.NET builder identifiers (`PerformHWIDCheck`, `ReceiveZipFile`, `InjectIcon`, `get_IClrStrongName`, `TITAN_Stealer.Resources.resources`, `Guna.UI2.WinForms`, RT_VERSION `TITAN Stealer (Free)`) + decoy watermark | everything incl. `Builder_Panel` + `Builder_Decoy_Watermark` + generic `Protector_198_*` |
| Wrapped builder (Sample A) | only RT_VERSION wide `TITAN Stealer` (+ decoy watermark + LZMA classes in the tiny visible metadata) | `Authorship_Marker` (4) + `Builder_Decoy_Watermark` (3) + generic `Protector_198_*`; `#US`/`#Strings` encrypted |

---

## 4. YARA suite — `rules/titan_suite.yar`

House style per the integration contract: `meta.family = "TitanStealer"`
on every rule, PE guard `uint16(0) == 0x5A4D` via the private
`TITANSTEALER_Is_Managed_PE` helper (MZ + `pe.is_pe` + CLR directory +
`dotnet.is_dotnet`), weights summed by the scorer, wide-only markers
(ASCII `ONAUTO` bytes occur coincidentally in sqlite3/e_sqlite3 native
libraries — see the FP scan notes in §7).

| Rule | Weight | Detects what | Validated against |
|---|---|---|---|
| `TITANSTEALER_Built_Payload` | 5 | builder-output payload / stub: branding + ≥2 of 6 config markers + ≥3 of 8 categories + ≥1 theft indicator + ≥1 blocklist entry (kit rule ported) | stub, embedded stub, unpacked stub (7/7 kit transcript markers) |
| `TITANSTEALER_Stub_Template` | 5 | pre-compiled stub: builder-replaced placeholders `[ CLIENT IP ]`/`[ CLIENT PORT ]` + config labels + theft support | stub, embedded stub, unpacked stub |
| `TITANSTEALER_Clipper_Regex_Pack` | 4 | the exact 9-literal crypto-regex pack (≥5 of 9, wide) | stub, embedded stub, unpacked stub |
| `TITANSTEALER_Stub_Module_Name` | 4 | module named `IClrStrongName.exe` + stealer support literals | stub, embedded stub, unpacked stub |
| `TITANSTEALER_Builder_Panel` | 5 | VB.NET builder: HWID check / stub loader / icon injector / TCP receiver / Guna2 UI + RT_VERSION strings | kit transcripts (builder binaries not on disk) |
| `TITANSTEALER_Builder_Decoy_Watermark` | 3 | `198-Protector-V2` TypeDef or CA blob + protector/branding support (builder-only decoy) | kit transcripts (Sample A / T-unpacked verified by kit: 14 / 3 hits) |
| `TITANSTEALER_Authorship_Marker` | 4 | any TITAN-branded string in a managed PE (catches the wrapped builder via RT_VERSION) | stub, embedded stub, unpacked stub; kit-verified on Sample A (8 hits) |
| `TITANSTEALER_AntiAnalysis_Blocklist` | 2 | ≥8 of 14 blocklist wide literals incl. the typo'd `disk pluse`/`httpdebbugerui` | stub, embedded stub, unpacked stub |
| `TITANSTEALER_Exfil_Report_Pack` | 2 | `].zip`/`]-[` exfil naming + report file names (≥4 of 6) | stub, embedded stub, unpacked stub |
| (private) `TITANSTEALER_Is_Managed_PE`, `TITANSTEALER_Has_Branding` | — | shared helpers | n/a (not reported) |

TP scores on the on-disk artifacts: **26** per stub artifact
(5+5+4+4+4+2+2) — far above the `--min-score` bar.

Generic extra (this family's assigned extra deliverable):
`rules/generic/protector_198.yar` ports the kit's 198-protector rules as
packer-level signatures (`Protector_198_Watermark_Strong` weight 4,
`Protector_198_Watermark_Loose` weight 2, no `meta.family`) with the
decoy correction documented in the header.

---

## 5. Extractor — `toolsrc/titanextractor/` (package main, Go stdlib)

- **CLI**: `TitanStealer <sample-path>` (deployed as
  `extractors/TitanStealer.exe` per `config/families.json` convention).
- **stdout**: `[TitanStealer] ` progress + human-readable config summary.
- **Artifact**: `TitanStealer_extractor_output.json` in the CWD,
  announced via `KSEXTRACT:JSONFILE:<path>`; exit 0 = completed
  (even when `identified:false`), non-zero = operational failure.
  Parses ~50 MB in well under a second (single linear pass).
- **What it parses**: PE headers (MZ/PE32/PE32+), CLR directory entry
  14, `IMAGE_COR20_HEADER`, `BSJB` metadata + stream table, and the
  `#US` heap (ECMA-335 compressed-uint lengths, UTF-16LE blobs). No
  execution, no network, no writes outside the JSON artifact.
- **Provenance**: ported from the kit's `titan_config_extractor.py`
  (GLM-5.x). Recognisers kept 1:1 (toggles, IP/port heuristics with
  version-string filtering, 9 clipper slots with per-crypto regex
  verification, explorer + abuse-report URLs, categories, wallet
  labels, grab patterns, beacons, config-region dump). The
  pefile-based PE/CLR parsing was re-implemented on `encoding/binary`.
- **Documented port-time fix**: the raw stub template ships bracketed
  placeholders `[ BTC ADDRESS ]` / `[ ETH ADDRESS ]` / `[ DASH ADDRESS ]`
  in the three substitutable clipper slots; the Python original
  mis-reports those as clipper-ON attacker addresses when run on the
  raw stub. The Go port classifies them (and the built-payload default
  labels) as clipper-OFF template values.

**JSON schema** (top level):

```jsonc
{"tool":"TitanStealerExtractor","version":"1.0.0",
 "input":{"path":…,"sha256":…,"size":…},
 "family":"TitanStealer","identified":true,
 "components":["stub_template","clipper_module","iclrstrongname_module_name",
               "clipper_regex_pack","anti_analysis_blocklist"],
 "config":{"c2_ip":null,"c2_port":null,"c2_endpoint":null,
   "extra_ips":[],"extra_ports":[],
   "clipboard_monitoring":false,"auto_start":false,"persistence_flag":false,
   "clipper":[{"crypto":"btc","enabled":false,"address":null,
               "default_label":"BTC Address","matches_regex":null,
               "explorer_url":null,"abuse_urls":[]}, …],
   "beacon_urls":["https://ipinfo.io/json"],
   "analysis_tools_seen":["dnspy",…],"stealer_categories":[…],
   "wallet_labels":[…],"data_patterns":[…],"config_region_strings":[…]},
 "iocs":{"c2":[],"campaign":["builder_run_guid:c77c106b-0e2c-4bbb-a8ba-20aaf9751567"],
   "other":["author_telegram:https://t.me/titanadminsecure",
            "geolocation_beacon:https://ipinfo.io/json"]},
 "artifacts":[{"kind":"dotnet_us_heap","description":"…","offset":194724,"size":16128}],
 "notes":"pre-compiled TITAN stub template …"}
```

**Worked example (real artifact, trimmed)** — `stub/IClrStrongName`
(sha256 `5b2875f1…c364`):

```
$ extractors/TitanStealer.exe "…/Titan Stealer Analysis/stub/IClrStrongName"
[TitanStealer] analyzing: …/stub/IClrStrongName
[TitanStealer] file size: 221696 bytes
[TitanStealer] .NET metadata at file offset 0x9f28, size 178764
[TitanStealer] #US heap at file offset 0x2f8a4, size 16128
[TitanStealer] parsed 491 user strings from #US heap
================================================================
 TITAN Stealer - extracted configuration
================================================================
-- C2 / network --
  C2 IP        : <not found>          ← template: [ CLIENT IP ] placeholder
  C2 port      : <not found>
  C2 endpoint  : <not found>
-- Builder toggles --
  Clipboard monitoring : false
  Auto-start           : false
  Persistence flag     : false
-- Clipper config (attacker wallet addresses) --
  Clipper: DISABLED for all supported cryptos (BTC/ETH/DASH)
-- Geolocation beacons --
  https://ipinfo.io/json
-- Stealer categories targeted (8) --  …
-- Anti-analysis blocklist entries seen (25) --  …
================================================================
[TitanStealer] wrote TitanStealer_extractor_output.json (7383 bytes)
KSEXTRACT:JSONFILE:…/TitanStealer_extractor_output.json
```

`identified:false` cases (all exit 0): non-.NET PE, no `#US` stream, or
ConfuserEx2-wrapped input ("no parsable .NET #US heap … bad metadata
signature" — run the ConfuserEx2 unpacker and re-run the extractor);
on wrapped builders it still surfaces the `198-Protector-V2` decoy and
RT_VERSION branding as components with a hint to unpack first.

---

## 6. IOCs

**Config-supplied per build** (recovered by the extractor, NOT
hard-coded): C2 IP/port (TCP; the builder's own address), client tag,
startup/persistence name, clipper wallet addresses (BTC/ETH/DASH).
Kit-verified example values from the analyst's own test builds:
`127.0.0.1:6666` (dead config), junk clipper addresses
`1231231231231231212BTC`, `Eth1236261314123312`, `DASH123123123123123123`.

**Hard-coded / structural:**

- Author handle: `https://t.me/titanadminsecure` (report template,
  survives every build)
- Report template header: `TITAN Stealer` / `Developed by https://t.me/…`
- Builder strings: `TITAN Stealer (Free)` v1.5.0.0,
  `Copyright Titan Admin © 2025` (RT_VERSION), MVID
  `45b149c5-ffef-4602-8e16-48a095c80f6c` (builder)
- Builder run GUID baked after clipper slot 9:
  `c77c106b-0e2c-4bbb-a8ba-20aaf9751567` (observed value; per-build)
- Stub module name: `IClrStrongName.exe`
- Decoy watermark (builder only): TypeDef `198-Protector-V2`;
  CustomAttribute blob `01 00 10 31 39 38 20 50 72 6f 74 65 63 74 6f 72 20 56 32 00 00`;
  File-table decoy `What_A_Fucking_Joke_Am_I_Right`
- Builder-only protector constants: seed `0x82098CDA`,
  196,359-entry (785,436-byte) encrypted blob at FieldRva `0x2050`
- Geolocation beacon: `https://ipinfo.io/json`
- Persistence key: `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- Self-delete command: `/c timeout /t {0} && DEL /f {1}`
- Exfil naming: `[<hostname>].zip` (literal `].zip`), `]-[`
- Blocklist sample: `dnspy`, `x96dbg`, `httpdebbugerui`, `disk pluse`,
  `simpleassembly`, `james`, `/snd`, `ida -`, `exeinfope`, `codecracker`

---

## 7. Validation record

**TP matrix (real on-disk artifacts, `yara` 4.5.2):**

| File | sha256 | Rules hit | Score |
|---|---|---|---|
| `stub/IClrStrongName` (raw stub) | `5b2875f1cb248ea66d1f6362c88c21a2855eed562c2ce59622cb7427e741c364` | Built_Payload, Stub_Template, Clipper_Regex_Pack, Stub_Module_Name, Authorship_Marker, AntiAnalysis_Blocklist, Exfil_Report_Pack (7) | 26 |
| `builder_embedded_stub.bin` (stub as embedded in builder) | `5b2875f1cb248ea66d1f6362c88c21a2855eed562c2ce59622cb7427e741c364` (byte-identical) | same 7 | 26 |
| `stub/IClrStrongName_Unpacked` | `21232cce79d33d6c8948fa382e6c6be1fcadc8aadf8b29b45fbf29325332b59f` | same 7 | 26 |

Kit-verified (binaries not on disk; from the kit's own runs):
Sample B/C built payloads — 35-string hits on the kit's predecessor of
`TITANSTEALER_Built_Payload`; wrapped builder Sample A — authorship via
RT_VERSION (8 hits) + `_198_Protector_V2_Strong` (14 hits); unpacked
builder `T-unpacked.exe` — stub strings (53) + watermark (3).

**FP scans (zero unexplained hits):**

- `yara -r rules/titan_suite.yar /home/z/my-project/work/samples/`
  (aesthetic — incl. all `.cs` sources — octalyn, phantom, raven, unix):
  **0 hits**
- `yara -r rules/titan_suite.yar testdata/fixtures/` (14 fixtures incl.
  `redline_confuserex2.bin`, `clean_go.bin`, `clean_msvc_hello.bin`):
  **0 hits**
- Titan analysis dir (transcripts, blobs, `desktop.ini`): only the 3
  real artifacts above fire; text transcripts with the literal strings
  do not (managed-PE guard) — 0 hits
- `rules/generic/protector_198.yar`: 0 hits on all corpora and all
  kit artifacts (the decoy watermark is builder-only and no builder
  binary is on disk — expected)
- Deliberate FP-hardening evidence: bare ASCII `ONAUTO` occurs in
  Phantom/Unix/Aesthetic/Octalyn corpus binaries (sqlite3/e_sqlite3
  native code) and wide `encrypted_key`/`wallet.dat`/`dnspy`/`dQw4w9WgXcQ:`
  occur in other .NET stealers — none of these are sufficient in any
  rule (support-only or wide-gated multi-of conditions).

**Extractor self-tests** (logs: `work/family_briefs/TitanStealer/validation.txt`,
JSON: `extractor_output_*.json`):

- `extractor_linux` on stub / embedded stub / unpacked stub:
  `identified:true`, correct components, exit 0. Builder run GUID and
  author-telegram IOC recovered; clipper correctly reported disabled
  (template).
- Cross-check vs the kit's Python on the same stub: identical C2
  (none), toggles, beacon, blocklist, and identical heap geometry
  (metadata 0x9f28/178764, #US 0x2f8a4/16128, 491 strings).
- Non-family: Aesthetic build (.NET stealer) → `identified:false`
  exit 0; `clean_msvc_hello.bin` → not .NET; `redline_confuserex2.bin`
  → graceful "no parsable .NET #US heap"; `not_a_pe.bin`,
  `encrypted_blob.bin` → handled.
- Builds: `GOOS=linux` and `GOOS=windows` (amd64) both compile clean;
  `go vet` clean.

---

## 8. Limitations & known gaps

1. **No builder / built-payload binaries on disk.** The kit ships only
   extracted components; the builder-only rules
   (`Builder_Panel`, `Builder_Decoy_Watermark`, generic
   `Protector_198_*`) are grounded in the kit's transcripts and its
   own verified runs, but were not TP-executed locally. First live
   builder/payload sample should be re-validated against them.
2. **ConfuserEx2 constants blob not decrypted.** The
   `Decrypt(uint[], int)` IL is junk-opcode padded; the kit's
   re-implementation (and `decrypted_v2.bin`) yields high-entropy
   output with an invalid LZMA props byte (0xE6). Full recovery needs
   a stack-aware decompiler or a memory dump of
   `Assembly.Load(byte[])`. KillStealers handles this via the
   ConfuserEx2 unpacker chain (the generic `ConfuserEx2` rule fires on
   the raw stub artifacts) rather than a custom decryptor.
3. **Wrapped-builder score is marginal by design**: on a
   ConfuserEx2-wrapped builder only the authorship rule (4) plus the
   decoy rule (3) can fire from the family suite (total 7 with the
   loose rule off the generic file, which is not family-scored). The
   intended pipeline path is generic ConfuserEx2 detection → CE2
   unpack → full builder/stub rule set.
4. **Clipper regex pack is shared-imitable**: the 9-literal pack is
   builder-generated; a competitor reusing the same pack would trip
   `Clipper_Regex_Pack` alone at weight 4 (below the default min-score
   of 6 when nothing else matches — acceptable; the pack alone never
   classifies).
5. **The anti-analysis blocklist is family-shared** across "free" .NET
   stealer builders (TITAN/RedLine/Lumma-class); it is weighted 2 and
   requires 8 of 14 wide literals, including the typo'd entries, and
   is not sufficient on its own.
6. **NEC (NeoCoin) addresses have no major block explorer** — the
   extractor emits no explorer URL for that crypto (abuse-report URLs
   also empty).
7. **PE32+ / AnyCPU variants** of the stub were never observed; the
   extractor supports the PE32+ optional-header layout but the
   `#US` walk has only been exercised on PE32 Titan builds and the
   fixtures.
