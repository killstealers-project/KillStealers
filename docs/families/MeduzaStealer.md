# Meduza Stealer — family reference

Meduza Stealer is a native C++ infostealer first advertised on underground
forums in 2023 and actively deployed in the wild (Pikabot-delivered
campaigns, later adopted alongside Lumma affiliate tooling; the
Th3Tr1ckst3r/MeduzaResearch repo documents 75+ distribution/C2 servers
taken offline). This round's material is that repo's real sample suite: 10
sha256-named samples (6 native builds, a UPX form, an NSIS stager, a
VB.NET crypter, one off-family artifact) plus its IOC blocklists. The
KillStealers extractor recovers the build's C2 address, port, geo API and
the whole obfuscated config string table — including the wallet/browser
target lists — by statically reversing Meduza's signature movabs-XOR
string obfuscation; nothing was ever executed.

## 1. Family overview

| | |
|---|---|
| Lineage | Meduza Stealer (russianpanda links it to the Aurora Stealer lineage); underground-forum commodity stealer, 2023–2024 |
| Versions covered | the six native builds in the MeduzaResearch sample suite (5× MSVC x64 + 1× x86 variant), Feb–Apr 2024 timestamps |
| Language / runtime | C++17 (MSVC; nlohmann::json v3.11.2, std::filesystem, ATL `CImage`, gdiplus) |
| Packer | none on the core builds; one UPX delivery form, one NSIS-3 stager, one VB.NET crypter wrapper |
| Components | stub only in this material (no builder/panel shipped) |
| Exfil | raw TCP socket to the C2 (port 15666 in every build), newline-delimited nlohmann JSON system report; geolocation via api.ipify.org over WININET |

Main binaries (sha256 = sample names, full hashes in §7):

| sample | size | arch | imphash | role |
|---|---|---|---|---|
| `417f12d6…4c76576` | 747520 | x64 | `108e18be559cec71db1f519ae1ab24ab` | core build, C2 5.42.77.239, build_name "Meduza" |
| `e5fd0cd5…938d1b9` | 747520 | x64 | `108e18be559cec71db1f519ae1ab24ab` | core build, C2 5.42.77.239 |
| `54220a99…b42732096` | 747520 | x64 | `108e18be559cec71db1f519ae1ab24ab` | core build, C2 list 193.34.212.163 + 5.42.77.239 |
| `db0671a8…38397815` | 750592 | x64 | `108e18be559cec71db1f519ae1ab24ab` | core build, C2 89.185.85.34 |
| `2ab767ed…a2b5acef` | 1597440 | x64 | `9d444da8b49ab1101a8445f51b82b024` | large build, C2 79.137.207.35, full 183-string target set |
| `e79a164d…b80bc48db` | 745984 | x86 | `bc83c223f2c017c16cb1250195ced1bc` | x86 variant (schema plaintext, different obfuscation) |
| `b0345737…0f34976` | 551424 | x64 UPX | `80b9ecd2ddc4046fb4339e231b2bfe19` | UPX-packed delivery form |
| `90770694…60acabfc` | 1209148 | x86 NSIS-3 | `f4639a0b3116c2cfc71144b88a929cfd` | NSIS stager (12 PS droppers in `$INTERNET_CACHE`) |
| `43b9b71b…25de30e4` | 1216112 | x64 .NET 4 | — | VB.NET crypter/loader (AMSI + AES; `**++//**` overlay) |
| `0f8b8e29…b80a119d` | 4305522 | x64 MinGW | `0e9dc1b983880b10378bec9074da3f57` | **off-family** .NET 7.0.16 apphost — excluded |

## 2. Kit provenance

Pulled 2026-12-16 from `github.com/Th3Tr1ckst3r/MeduzaResearch` ("threat
intelligence research around the nefarious Meduza Stealer & surrounding
malware families"), which ships the `Samples/Meduza` corpus as AES zips
(password `infected`), `Blocklists/` (75+ C2 URLs incl. `/auth/login`
panel gates, sample hashes) and the auto-generated Malpedia reference rule
`win.meduza_auto.yar` (yara-signator, CC BY-SA 4.0 — kept for reference
only; this suite is fresh house-style work from the samples' own bytes).
Public research trail: Splunk's 2023 Meduza analysis; AlienVault OTX
pulse 65f12070a078f83266ee3fd4 (Pikabot distributing Meduza); Recorded
Future (Meduza used by Lumma affiliates); russianpanda 2023-06-28
(Meduza ↔ Aurora Stealer lineage); gbhackers coverage of the takedown of
75+ servers. The sample suite matches: our recovered C2s (79.137.207.35,
89.185.85.34) sit in the same operator ranges the blocklist documents
(79.137.207.{132,226,240}, 89.185.85.{132,245}).

## 3. Technical analysis

**Config storage — the movabs-XOR chain (the family signature).** Every
config string is a 16-byte block built at runtime from two consecutive
`movabs r64, imm64` instructions and XOR-decoded against another 16-byte
movabs pair. Disassembly-verified in `417f12d6` (static initializer at
VA 0x140020360):

```
movabs rax, 0x2195b881b9c4afe8   ; CT half 1  -> [rsp+0x20]
movabs rax, 0xc20a250e13c4d7c4   ; CT half 2  -> [rsp+0x28]
movabs rsi, 0x0fa28faf8bf081dd   ; KEY half 1 -> [rbp-0x30]
movabs rdi, 0xc20a250e13fde4f6   ; KEY half 2 -> [rbp-0x28]
movdqa xmm0, [rsp+0x20]; pxor xmm0, [rbp-0x30]; movdqa [rsp+0x20], xmm0
        -> strlen -> std::string::assign(global C2 host at .data)
mov    eax, 0x3d32; mov word ptr [rip+X], ax   ; C2 port 15666 global
```

A build-wide 16-byte master-key pair is reused dozens of times per
binary (417f12d6: `dd81f08baf8fa20f` + `f6e4fd130e250ac2`, seen 37×);
several strings (including some C2s) use per-string keys instead. The
C2-init movabs quad sits at a **fixed .text file offset** in the small
x64 builds — imms at `0x1f781/0x1f79e` (CT) and `0x1f7bb/0x1f7d7`
(KEY) — which is the extractor's fixed-slot shortcut.

**C2 & protocol.** Raw TCP (WS2_32: `socket/inet_pton/htons/connect/
send/recv`) to `<c2>:15666` (0x3d32 in every build; the sockaddr port
global is filled by the `mov eax, 0x3d32; mov word [rip], ax` pair), a
global newline delimiter, and a nlohmann JSON report:
`user_name, computer_name, cpu, gpu, ram, os, time, timezone, ip,
screen_resolution, screenshot, execute_path, build_name`. Geolocation
via `api.ipify.org` (WININET `InternetOpenUrlA` + `HttpQueryInfoW`;
stored scheme-less as one block in some builds, as
"https://api.ipif"+"y.org" two blocks in others).

**Data theft.** Chromium/gecko browser profiles (os_crypt +
encrypted_key in Local State, DPAPI via CryptUnprotectData), Telegram
tdata, 40+ wallet directories (Coinomi, LitecoinCore, BitcoinCore,
Armory, Jaxx Liberty, Exodus, Ethereum keystore, atomic, Guarda, PPCoin,
Mincoin, DevCoin, Franko, InfiniteCoin, GoldCoin, Binance, MyMonero …),
IM clients (Pidgin, Psi, Discord variants, Lightcord), Outlook
SMTP/POP3/IMAP/NNTP/HTTPMail credential stores, 1Password /
Authenticator (GAuth/EOS/Trezor) password managers, crypto browser
extensions (16-char extension-ID list in the large build), screenshots
via gdiplus.

**Anti-analysis.** `IsDebuggerPresent`; a `ping 1.1.1.1 -n 1 -w <ms>`
latency check; process enumeration through the Restart Manager
(`RstrtMgr.DLL` `RmStartSession`); `RtlGetVersion` resolved dynamically
from ntdll for the OS report field.

**Report schema anchors (the string pool).** The .rdata string table
carries the JSON keys verbatim in two layouts — cluster A
`user_name\0\0\0cpu\0gpu\0ram\0os\0\0time` (small builds) and cluster B
`user_name\0\0\0gpu\0cpu\0os\0\0ram\0` (large build + x86 variant) —
plus the build tag `Meduza` between `computer_name` and `timezone` in
the builds whose build_name is the default.

## 4. YARA suite (rules/meduzastealer_suite.yar)

| rule | weight | anchors |
|---|---|---|
| `MeduzaStealer_Suite` | 3 (high) | `$a1` "Meduza" (build tag) · `$a2` `{B8 32 3D 00 00 66 89 05}` (port-store instruction pattern) · `$a3` schema cluster A · `$a4` schema cluster B |
| `MeduzaStealer_Suite_Support` | 1 (low) | `json_abi_v3_11_2` (nlohmann shared-lib constant) · `RtlGetVersion` · `%d-%m-%Y, %H:%M:%S` · `[UTC` · `RstrtMgr` · bare `{B8 32 3D 00 00}` (x86 port immediate) |

Lineage notes: the supporting anchors are deliberately NOT
family-exclusive — any nlohmann-json C++ malware trips `json_abi`,
`RtlGetVersion` is a common dynamic-resolution marker, `[UTC`/`RstrtMgr`
survive UPX and fire on the packed delivery form together with context.
The identification anchors are instruction-byte patterns and
schema-pool clusters that do not exist in the other families' corpora by
construction; the FP cross-check (repo's own 216 extractor binaries +
tools + fixtures) fired the identification rule zero times. The full
17k-file Ultimate-Stealer-Collection matrix was not re-run for this
single-family addition — scope documented in RULES_SOURCES.md.

## 5. Extractor (toolsrc/meduzaextractor)

**Identifies** a PE as Meduza via the tag / port-store pattern / schema
clusters; a UPX0/UPX1 PE with surviving support markers is reported as
the packed delivery form.

**Extracts, 100% statically:** all movabs immediates in `.text`
(REX.W `B8+r`, stride 10) → master-key discovery (frequency-scored
candidates, printable-decode count) → adjacent-pair decode (steps 1–6,
both key orders) + per-string-key brute (consecutive-pair block XOR,
window 60) + block joins for multi-block strings → the full config string
table (300–530 strings per build). The C2 comes from the fixed-slot
quad at `.text+0x1f781…0x1f7d7` (small builds) or the per-string-key IP
hunt; the port from the `B8 <u32> 66 89 05` store (u32 = 15666
preferred); the geo API from the URL/domain classification
(`api.ipify.org` / `https://api.ipify.org`); census fields count wallet
dirs, browser profiles and crypto-extension IDs.

**JSON output shape** (per the EXTRACTOR_SPEC envelope):
`config.primary_c2`, `config.c2_hosts`, `config.c2_port`,
`config.geo_api`, `config.build_name`, `config.master_key_hex`,
`config.decoded_strings*`, `config.wallet_targets/browser_targets/
crypto_extension_ids`, `iocs.c2[]` ("ip:15666"), `iocs.gates[]`; variant
field distinguishes `stub (native x64 build)`, `stub (x86 variant
build)`, `upx-packed delivery form`.

## 6. IOCs

| value | source | notes |
|---|---|---|
| `5.42.77.239:15666` | 417f12d6, e5fd0cd5 (fixed-slot quad); 54220a99 (backup) | primary C2 of three builds |
| `193.34.212.163:15666` | 54220a99 (fixed-slot quad) | primary C2 |
| `89.185.85.34:15666` | db0671a8 | blocklist documents 89.185.85.{132,245} |
| `79.137.207.35:15666` | 2ab767ed (per-string-key hunt) | blocklist documents 79.137.207.{132,226,240} |
| `api.ipify.org` / `https://api.ipify.org` | decoded config | geolocation endpoint |
| 75+ C2/gate URLs | repo `Blocklists/URLs` | incl. `http://193.233.232.6/auth/login`, `http://89.208.106.112/auth/login`, `http://45.120.177.167/auth/login`, `http://91.103.253.190/auth/login` panel gates |

## 7. Validation record

From `work/validations/meduza-stealer.json` (full detail): the shipped
`extractors/MeduzaStealer` Linux binary was run against all 10 samples —
6/6 native builds identified with C2+port+geo recovered (417f12d6:
`5.42.77.239:15666`, geo `api.ipify.org`, build_name Meduza, 308 decoded
strings; 54220a99: `193.34.212.163:15666`; db0671a8: `89.185.85.34:15666`;
2ab767ed: `79.137.207.35:15666` + 529 strings); the x86 variant
identified with port 15666 and an honestly-documented unrecoverable C2;
the UPX form identified as packed delivery form. Negative controls: the
off-family apphost, the VB.NET crypter and the NSIS stager exit 0 with
`identified:false`; two other-family extractor binaries show no Meduza
markers. YARA: suite compiles clean with the bundled yarac;
identification rule fires on 6/6 native builds, support rule on the UPX
form, identification fires 0 times on the repo's 216-binary extractor
corpus, tools/ and fixtures.

## 8. Limitations & known gaps

- The x86 variant's own obfuscation (no movabs chain) is unsolved — its
  C2 is not statically recovered; port + schema are.
- The UPX form's config requires real unpacking first (stage 4); it is
  identified, not extracted.
- The NSIS stager's deeper layer (PowerShell droppers with
  hex-concatenated, further-encrypted payloads) and the VB.NET crypter's
  `**++//**` AES overlay would need runtime keys — out of static scope.
- One sample in the source repo (`0f8b8e29…`, a .NET 7 apphost) carries
  no Meduza markers; excluded from the family corpus as off-family
  ("surrounding malware families" per the repo README) — attribution
  unknown.
- The full v0.3 FP matrix corpus was not re-scanned for this addition;
  the FP scope is the repo's own binaries/tools/fixtures plus the
  by-construction uniqueness of the identification anchors.
