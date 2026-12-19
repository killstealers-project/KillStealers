# NecroStealer — family reference

NecroStealer ("Necro Stealer") is a **Russian-market native-C++ stealer kit
with a PHP/MySQL admin panel**, sold on underground forums around 2018–2019
(stub advertised at 36 864 bytes); this leak is the full kit — stub C++
source, panel, and a C# SQLite test helper — but **no built stub binary**.
The stub is native x86 C++ (MSVC, Win32 API only, custom stripped CRT libs
`msvcrt.lib`/`wcrt.lib`), linked into a single writable+executable `.text`
section (`/MERGE:.data=.text`, `/MERGE:.rdata=.text`, `/SECTION:.text,EWR`,
~36 KB). There is no builder and no runtime config: operators edit
`Source.cpp` and recompile. The C2 host is the only xorstr-obfuscated
string; transport is a custom base64 (alphabet `…-_`, padding `.`) over
plaintext HTTP POST (`logs=`) to `admin/api.php`. The extractor recovers
the C2 host (including the XOR'd form, by brute force), POST path/param,
UA, report template and the transport encoding from shipped binaries or
the kit source.

## 1. Family overview

* **Lineage**: RU-market kit (2018–2019 sale era); comments in Russian;
  demo C2 `xmr.news` (XMR-themed domain); source comment `//ave anime 2 :D`.
  No family-unique shared-code lineage was established with other kits in
  the corpus; the `-_.` custom-base64 alphabet style is "shared style with
  some RU kits" (hence support-tier, see §4).
* **Versions covered**: the single leaked source revision (stub advertised
  at 36 864 bytes per the kit's own RU feature comment, `Source.cpp:46-68`).
* **Language/toolchain**: native x86 C++ (MSVC `.vcxproj`), Win32 API only,
  VFW for webcam, custom stripped CRT libs. Panel: PHP + MySQL with SxGeo
  geolocation.
* **Packer**: none. Obfuscation: **xorstr** compile-time XOR
  (`obfuscator.hpp`, key = one char from an `__TIME__`-seeded LCG) — applied
  to exactly ONE string, the C2 host.
* **Steal scope** (kit's own RU feature list): Chromium
  passwords/cookies/autofill/cards, Steam, crypto wallets, jabber
  (pidgin/psi/psi+), docs, Battle.net, FileZilla, Windows Credentials, IE
  Credential-vault (vaultcli), screenshot + webcam; in-memory zip.
  "Софт написан на C++ && ASM".
* **Components inventory** (corpus `work/x/source-codes/
  necro-stealer-web-panel-zip/Necro Stealer Web Panel/`):

| component | path | size | sha256 |
|---|---|---|---|
| stub source (main) | `NecroStealer/NecroSteal/Source.cpp` | 6 177 | `e19b9a95d9c4a1b240b58ce94d72ecad8fcaf83d297aacbb0280cf48dc49e875` |
| stub: base64+webcam+screenshot | `NecroSteal/DevApi.cpp` | 5 559 | — |
| stub: SQLite parser | `NecroSteal/SqlHandler.cpp` | 12 226 | — |
| stub: file grabber | `NecroSteal/FileStealer.cpp` | 8 129 | — |
| stub: Chromium finder | `NecroSteal/Parsers.cpp` | 1 493 | — |
| stub: IE creds (vaultcli) | `NecroSteal/IEImpl.cpp` | 5 854 | — |
| stub: Win Credential mgr | `NecroSteal/WinCred.cpp` | 1 393 | — |
| stub: zip writer | `NecroSteal/zip.cpp` / `zip.h` | 112 324 / 10 044 | — |
| xorstr header | `NecroSteal/obfuscator.hpp` | 2 126 | — |
| panel api | `AdminPanel/api.php` | 2 472 | `bf00e710b73bc6885285e521ebe30c01737d78b5d302a8f6073c8165abc13961` |
| panel db schema | `AdminPanel/DATABASE.sql` | 2 337 | — |
| panel creds | `AdminPanel/config.php` | 134 | defaults `db root/root`, `$panel_password='admin'` |
| C# test parser (compiled) | `NecroStealer/test/bin/Release/test.exe` | 11 264 | `d7db210a66b28852727c933f977c76926f310e0263b5d187bb315f5c8dc67d16` |
| screenshot check util | `NecroStealer/check/Source.cpp` | 3 308 | — |

No builder and no shipped stub binary in the corpus — config is
**compiled in** at build time by the operator editing `Source.cpp`.

## 2. Kit provenance

Ultimate-Stealer-Collection source-codes entry ("Necro Stealer Web Panel"
zip): the full leaked kit — C++ stub source tree (`.sln`/`.vcxproj`),
PHP admin panel (api.php, DATABASE.sql, config.php, SxGeo geo DB, w3.css/
bootstrap credits), a compiled C# SQLite parser test project and a
screenshot check utility. No authored YARA, writeup or extractor shipped;
all anchors and both extractor paths (PE string/xorstr recovery +
source-form parsing) were re-derived by fresh static analysis. The panel's
`functions.php` contains a dead `TRAFFIC_DECRYPT($bytes,$key)` (XOR with
256-byte key) unused by this panel — evidence the panel codebase is shared
with another kit.

## 3. Technical analysis

### Config storage (compile-time constants, `Source.cpp`)

No runtime config, no placeholder scheme, no builder — operators recompile.
Everything lands as plaintext literals in the merged `.text` except the C2
host:

| field | value | form in binary |
|---|---|---|
| C2 host | `xorstr("xmr.news")` (`Source.cpp:31`) | 1-byte-XOR blob (8 bytes = plain ^ k) |
| port | literal `80` (`Source.cpp:31`) | immediate |
| POST path | `necroSend("admin/api.php", …)` (`Source.cpp:127`) | plaintext ASCII |
| POST param | `"logs=%s"` (`Source.cpp:28`) | plaintext |
| User-Agent | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/65.0.3325.181 Safari/537.36` | plaintext |
| report template | `coForm` JSON (`Source.cpp:73`) | plaintext |

`coForm` (exact, `wnsprintfA` format string):

```
{ "log":"%s", "screenshot":"%s", "passwords":"%ld", "autofill":"%ld", "cookies":"%ld", "crypto":"%ld", "steam":"%ld", "ftp":"%ld", "battlenet":"%ld", "jabber":"%ld", "cc":"%ld" }
```

### Crypto chain

| purpose | algorithm | key material |
|---|---|---|
| C2-host obfuscation | xorstr compile-time XOR (each char ^ ONE key byte) | key byte from LCG seeded by build `__TIME__` (`obfuscator.hpp:52-72`) — not precomputable, brute force 1..255 |
| transport encoding | custom base64 `custom_base64Encode` (`DevApi.cpp:59-97`) | alphabet `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_` (62 = `-`, 63 = `_`), padding `.` instead of `=` |
| panel-side decode | `AdminPanel/functions.php:265 base64decrypt` | maps `-`→`+`, `_`→`/`, `.`→`=`, then standard `base64_decode` |

No AES/RC4 anywhere; traffic is plaintext HTTP POST (port 80). The
custom-base64 round-trip was **verified on real corpus bytes** with
`_w5b/necro_crypto_check.py`:
`AdminPanel/api.php` (2 472 B → 3 296 chars → decode == original ✔),
`AdminPanel/geo/SxGeo.dat[:1024]` (→ 1 368 chars ✔, output contains
literal `-` and `.` proving alphabet+padding), padding cases n=1..5 ✔
(`AA..`, `AAE.`, `AAEC`, `AAECAw..`, `AAECAwQ.`).

### Exfil / C2 protocol

`http://xmr.news/admin/api.php` — POST body `logs=<custom-b64>` where the
decoded JSON carries `log` (zip, base64), `screenshot` (bmp, base64) and
the ten `%ld` counters. Stub imports expected in a shipped build: WININET
(`InternetOpenA`/`InternetConnectA`/`HttpOpenRequestA`/`HttpSendRequestW`),
AVIFIL32 (`capGetDriverDescriptionA`), ADVAPI32 (CredEnumerateW…vaultcli),
GDI32; no CRT import (custom `msvcrt`/`wcrt` libs). Exfiltration archive
entry naming scheme (family-exclusive, wide strings in the stub):
`PHOTO.WebCam.bmp`, `PHOTO.Screen.bmp`, `S.IExplore.txt`,
`PIDGIN.Jabber\pidgin.txt`, `GAME.Steam\loginusers.vdf`, `BTC.Wallet\`,
`GRABBER.Files\`.

## 4. YARA suite — `rules/necrostealer_suite.yar`

Two rules, both PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `NecroStealer_Suite` | 3 | high | the exact `coForm` report-JSON template string |
| `NecroStealer_Suite_Support` | 1 | low | 2-of-7: custom b64 alphabet, wide `PHOTO.WebCam.bmp` / `PHOTO.Screen.bmp` / `S.IExplore.txt` / `PIDGIN.Jabber\pidgin.txt` / `GAME.Steam\loginusers.vdf`, `xmr.news` |

Anchor table (analysis anchors.json):

| anchor | kind | context | weight |
|---|---|---|---|
| `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_` | ascii | custom_base64Encode alphabet, `DevApi.cpp:61` | 1 (demoted — see below) |
| coForm JSON `{ "log":"%s", "screenshot":"%s" … }` | ascii | report template, `Source.cpp:73` | 3 |
| `PHOTO.WebCam.bmp` | wide | webcam zip entry, `Source.cpp:105` | 2 |
| `PHOTO.Screen.bmp` | wide | screenshot zip entry, `Source.cpp:111` | 2 |
| `S.IExplore.txt` | wide | IE vault dump, `IEImpl.cpp` | 2 |
| `PIDGIN.Jabber\pidgin.txt` | wide | jabber grab entry, `FileStealer.cpp` | 2 |
| `GAME.Steam\loginusers.vdf` | wide | steam grab entry, `FileStealer.cpp` | 1 (prefix unique, file generic) |
| `xmr.news` | ascii | demo C2 host, `Source.cpp:31` | 2 |

**Lineage notes / demotions** (`work/demotion_log.json`, family
`necro-stealer`): 15 anchors were demoted while drafting the suite. The
**custom-base64 alphabet prefix** (`ABCDEFGHIJKLMNOPQRSTUVWXYZ…klm`) was
demoted from weight-3 to the supporting tier — it is shared style with
some RU kits and cross-fires in the corpus FP matrix; the shipped rule
therefore requires it ANDed with a second anchor (2-of-7) rather than
alone. Also demoted (dropped outright, cross-family fires):
Octalyn-corpus material (`Telegram Token`, `Chat ID`,
`OctalynTelegram.exe`, `\Octalyn`,
`\Octalyn\all_browsers_cookies.txt`, wide `Telegram` prefixes), Win32 API
names (`BeginUpdateResource`, `UpdateResource`), native hex fragments
(`00 00 C6 EF`, `80 56 2C 9D`, `DF B0 08 99` — also demoted for the Ork
suite, i.e. shared MSVC/native kit bytes), the wide `Steam T…` hex prefix
and one SHA-1-style constant `873d4e274b4988d260ba8354a9718324a1c2618`.
FP matrix (`work/fp_matrix.json`): the NecroStealer suite fires on **no**
cross-family file — zero outgoing fires; incoming fires on the necro
corpus: none recorded (the necro corpus itself is not in the matrix's
positive scan set).

## 5. Extractor — `toolsrc/necrostealerextractor` (binary: `extractors/NecroStealer`)

```
Usage:   extractors/NecroStealer <sample-path>
Output:  [NecroStealer] progress lines on stdout
         NecroStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static parse only; never executed; no
network; no writes outside the CWD JSON artifact. Dispatch: PE →
`handleBinary`; other binary → not-this-family; text/source →
`handleSource`.

* **Identification gate** (per analysis §8, `-_.` alphabet shared RU
  style): a **weight-3 exclusive anchor PLUS at least one more anchor**, or
  **three weight-2 exclusives**. The alphabet alone never identifies
  (correctly returns false on `DevApi.cpp`).
* **Binary path** (`handleBinary`, variant `built_sample`): ASCII-scans
  for `admin/api.php` (or any `*.php` POST path), `logs=%s`, the
  `Mozilla/5.0 (Windows NT…` UA, the coForm template (or any
  `{"log":"%s"…}` JSON), and a plaintext-domain fallback for
  operator-edited unobfuscated builds. **xorstr C2 host recovery**: brute
  all 255 single-byte keys over the file, keep domain-shaped decodes
  (`^[a-z0-9]([a-z0-9-]*\.)+[a-z0-9-][a-z0-9-]+$` with a TLD), ranked by
  proximity to the anchor offsets; records the key byte (e.g. `0x2a` for
  `xmr.news` on the fixture) and whether the key byte precedes the blob
  (xorstr struct layout); top alternate candidates exported as
  `config.xorstr_candidates`. Port defaults to 80 (documented literal).
  Transport noted as custom base64; custom-b64 blobs decoded via
  `grabberkit.B64Custom`.
* **Source path** (`handleSource`, variant `stub_source`): parses the
  operator's edit sites directly — `xorstr\("([^"]+)"\)` (C2 host),
  `necroSend("…\.php")` (POST path), `"<name>=%s"` (param), the Mozilla
  UA literal, and the `/MERGE:.data=.text` / `/SECTION:.text,EWR` linker
  pragmas as structural corroboration.
* **Crypto**: none applied to config in the shipped form; xorstr = 255-key
  brute force; custom base64 = reversible alphabet mapping.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{
c2_host, c2_host_form, c2_port, post_path, post_param, user_agent,
report_json_template, transport}, custom_b64_blobs[], xorstr_candidates[]},
iocs{gates[]}, notes`.

## 6. IOCs

Recovered from the kit source (demo config, not a live shipped build):

| value | kind | source |
|---|---|---|
| `http://xmr.news/admin/api.php` (POST, `logs=`) | C2 gate | `Source.cpp:31,127` |
| db `root/root`, `$panel_password='admin'` | panel default creds (kit defaults, not live) | `AdminPanel/config.php` |

No webhooks, Telegram tokens or BTC wallets exist anywhere in this corpus.
The UA `Chrome/65.0.3325.181` is a dated kit constant. In a shipped
sample the real IOC set is: C2 host (recovered from the xorstr blob),
`admin/api.php`-style POST path, `logs=` param, the custom-b64 transport
and the zip-entry naming scheme (§3).

## 7. Validation record

`work/validations/necro-stealer.json`:

* **Target**: `…/necro-stealer-web-panel-zip/Necro Stealer Web Panel/
  NecroStealer/NecroSteal/Source.cpp` — **exit 0, identified: true**,
  variant `stub_source`, score 10 (coForm, wide `PHOTO.WebCam`/
  `PHOTO.Screen`, `admin/api.php`, `logs=%s`, `Chrome/65.0.3325.181`,
  `xmr.news`); fields: `c2_host = xmr.news` (from `xorstr("xmr.news")`),
  `post_path = admin/api.php`, `param = logs`, port 80, custom-b64
  transport + crypto notes; gate IOC `http://xmr.news/admin/api.php`.
* **Compiled-binary vector** revalidated on the regenerated synthetic
  merged-EWR-`.text` fixture `work/fix/necro-stealer/necro_built_fixture.exe`
  (anchor score 19 → `built_sample`): xorstr 1-byte-XOR brute recovered
  host `xmr.news`, key `0x2a`, with key-byte-precedes-blob struct
  corroboration; POST path/param/UA/coForm as plaintext literals;
  custom-b64 blob decoded; gate IOC emitted.
* **Negative controls** (exit 0, identified:false): ork `ORK.exe` (PE,
  different native family), the corpus C# `test.exe` (family-internal
  helper — documented non-match), and `DevApi.cpp` (custom-b64 alphabet
  alone, below the gate).
* Build hygiene: `go build` + `go vet` clean (RETRY revalidated fresh).

## 8. Limitations & known gaps

1. **No compiled Necro stub in the corpus** — anchors were verified at
   source level; every listed string compiles into the binary as a plain
   literal, but a real shipped binary could differ where the operator
   edited strings. The structural anchors (coForm template, `logs=`) are
   expected to survive any edit.
2. **xorstr key is build-time** (`__TIME__`-seeded LCG) — the encrypted
   domain bytes cannot be precomputed; extraction must brute-force all
   255 single-byte keys and rank by proximity. Ambiguous short domains
   remain possible; alternates are exported for manual review.
3. **Port-80 assumption**: the documented literal is 80; whether shipped
   builds kept it or moved behind proxies is unknown.
4. **Panel dead code**: `TRAFFIC_DECRYPT` (XOR, 256-byte key) is unused —
   the panel codebase is shared with another kit, but the counterpart
   family was not identified.
5. The C# `test.exe` SQLite parser is family-internal but scores 0
   (no family strings) — a lone copy of it in the wild would be
   unclassified by design.
6. Shipped-binary-era gaps: no webcam/VFW import set or merged-section
   hex rule was shipped in the suite (the analysis's hex-rule idea —
   EWR `.text` < 64 KB + wininet + no CRT — was not encoded); such a
   build with all string anchors edited out would be missed.
