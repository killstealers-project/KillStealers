# OrkStealer — family reference

OrkStealer (**"ORK – OffensiveWare Remote Keylogger"**) is a
**Delphi/Lazarus (Free Pascal + Synapse) keylogger + password-stealer kit**
whose builder authenticates to a remote vendor server and **downloads the
stub at build time** (`stub1.dat` from `http://offensivereports.xyz/ork/
stub.php`). The kit corpus contains the native x86 GUI builder (`ORK.exe`,
Lazarus, `.gnu_debuglink` overlay), an "ORK Remover" (`UninstallORK.exe`),
OOXML report templates shipped as fake DLLs, the license key file and
runtime/icon decoys — but **not the stub itself** (the vendor server is
historical/dead), so the stub-side config vector is inferred only. Reports
go over **SMTP e-mail** (user-supplied account + delivery address) with
xlsx/docx reports built from the template DLLs; the analysis recovered the
full vendor URL set, default report account and license key as IOCs. The
extractor identifies builder / remover / license / template artifacts and
lifts the vendor IOC set.

## 1. Family overview

* **Lineage**: standalone commercial kit by "OffensiveWare"
  (self-branded title string, vendor site `offensiveware.com`); the
  Lazarus/FPC toolchain constants are shared with the Octalyn corpus
  (hence dropped hex anchors — §4).
* **Versions covered**: the single shipped builder generation; version
  strings other than the brand title were not observed. Old kit
  (`sqlite3.7.11.dll`, OpenSSL 0.9.x, msvcr71.dll runtime deps suggest a
  ~2012–2013 era build; no explicit date in-binary — this is an inference
  from bundled library versions, marked uncertain).
* **Language/runtime**: native x86 Pascal/Lazarus GUI builder (machine
  `0x14c`, PE32, 7 sections, Synapse `TSMTPSend`, TLazLogger classes,
  "X-mailer: Synapse … by Lukas Gebauer").
* **Packer**: none.
* **Report channel**: SMTP (SSL/TLS via bundled OpenSSL libs);
  xlsx/docx/SpreadsheetML reports from OOXML templates.
* **Components inventory** (corpus `x/ork-stealer/ork-password-stealer-7z/
  Ork Password Stealer Builder/`):

| file | size | sha256 |
|---|---|---|
| `ORK.exe` (Lazarus GUI builder) | 3 709 459 | `eedd89be18587e09a9f713f366755d3b02d7e91cf3c8feb6668a35d4471b7d97` |
| `UninstallORK.exe` (ORK Remover) | 3 185 171 | `6c7d6c26b7cb1e275c2cde5e6b51a53ac1b801fe0339d82d0d7fdbbeefe17fba` |
| `as.dll` (xlsx report template, ZIP/OOXML `xl/worksheets/sheet*.xml`) | 8 736 | `65db0ebd77abba9db0406765fded0ea13ebf49e9a3ceb7b4fa6069b46df3d370` |
| `exp.dll` (Word 2003 WordprocessingML template) | 8 235 | `6872e4e681d61ca53f3a09e7341db545edf3cc49e93929c2f7c34ac056f53f90` |
| `fg.dll` (marker file `%%HAXX%%`) | 8 | `989713ba5d8c72eb57c38ee9a939fb45fef21b6c259328197f59a7a59f11ce4b` |
| `fl.dll` (docx report template, `word/document.xml`) | 41 912 | `8826c97ba1f1783fc8c98b298e84142c2c23d9bf38d6958935a522facc578681` |
| `ss.dll` (SpreadsheetML sheet template, `A1:H2541`) | 6 017 | `6fe821cadbc1debea8dc107c9b85d1d52b3c86769fb24dc6f6dc3d9bfa6db3c4` |
| `userinfo.dat` (license key `L78FO3FECR98EF2404E6K237A7X10B33A`) | 35 | `d08db46348c53f90b262aaa2f4ff416c9addc32bfe8d800b25864a1bbc0048f1` |
| OpenSSL 0.9.x (`libeay32/ssleay32`), `sqlite3.7.11.dll`, `msvcr71.dll` | — | runtime deps |
| ~250 AhaSoft icon library files | — | decoy icons (`excel.ico`, `pdf.ico`, `rest.ico`, …) |

## 2. Kit provenance

Ultimate-Stealer-Collection entry: the "Ork Password Stealer Builder"
archive (builder + remover + report templates + license + decoy icon
library). No README; vendor references in-binary: title
`ORK - OffensiveWare Remote Keylogger`, site `http://offensiveware.com`,
default sending account `report@offensiveware.com`, license key file
`userinfo.dat`, "Free ride" (no-license) trial mode text. No authored
YARA/writeup/extractor — all anchors re-derived by fresh static analysis
(byte-verified with zero cross-family string hits across 8 checked family
dirs). The stub is downloaded at build time from the vendor server
(`offensivereports.xyz`) — **not present in the corpus**; the server is
historical/dead, so shipped builds remain unknown.

## 3. Technical analysis

### Builder ↔ stub coupling (remote stub download)

* Builder-side config (UI-entered): SMTP server/account (username +
  password + SSL/TLS), delivery e-mail, report interval (hours / MB
  threshold), screenshot interval & mouse-click trigger, license key,
  "Free ride" (no-license) mode.
* Build time: the builder **authenticates** to the vendor
  (`http://offensivereports.xyz/ork/initAuth.php?`) and **downloads the
  stub** as `stub1.dat` (`…/ork/stub.php`); "Stub must be an executable"
  validation string present. The stub config injection mechanism and
  stub-side storage are **unknown** (stub absent — §8).
* Installed stub filename: `stub1.dat`.
* `userinfo.dat` = ASCII license key + CRLF (verified).

### Config fields

`smtp_server, smtp_username, smtp_password, delivery_email,
report_interval_hours, report_size_mb, screenshot_interval_minutes,
screenshot_on_click, license_key, free_ride` — all builder-UI; the
shipped-stub form is unverified.

### Crypto

None observed for config. SMTP SSL/TLS via the bundled OpenSSL 0.9.x
libs; the license key is a 34-char alphanumeric string with **no
identified checksum algorithm**. No encrypted config blobs exist in the
corpus — nothing to verify by decryption (N/A).

### Report channel / vendor protocol

* SMTP e-mail (Synapse `TSMTPSend`, `X-mailer: Synapse … by Lukas
  Gebauer`), multipart upload boundary; reports built from the OOXML
  templates (`as.dll`/`fl.dll`/`exp.dll`/`ss.dll`), with `%%HAXX%%` as
  the template placeholder marker (`fg.dll` is the 8-byte marker file).
* Vendor endpoints (all `ORK.exe`): `initAuth.php?` (auth), `install.zip`,
  `stub.php` (stub download), `xls.php`, `doc.php`, `left.php?key=`
  (gates), plus AV self-check `http://refud.me/scan.php`.
* `"Ancalog cant connect to server"` (@ `0x2aca8b0`-area) — typo'd
  unique auth-failure string; the "Ancalog" token's purpose is unknown
  (likely a component/brand of the auth dialog).

## 4. YARA suite — `rules/orkstealer_suite.yar`

Two rules, PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `OrkStealer_Suite` | 3 | high | `ORK - OffensiveWare Remote Keylogger` or `offensivereports.xyz/ork/` |
| `OrkStealer_Suite_Support` | 1 | low | 2-of-5: `stub1.dat`, `Ancalog cant connect to server`, `%%HAXX%%`, `ORK Routines successfully removed`, `report@offensiveware.com` |

Anchor table (analysis anchors.json):

| anchor | context | weight (analysis → shipped) |
|---|---|---|
| `ORK - OffensiveWare Remote Keylogger` | ORK.exe @ 2803112, vendor brand title | 3 → Suite w3 |
| `offensivereports.xyz/ork/` | ORK.exe @ 2800863 (initAuth/install/stub/xls/doc/left.php) | 3 → Suite w3 |
| `stub1.dat` | ORK.exe @ 2802549/2803329, installed stub filename | 2 → Support w1 |
| `Ancalog cant connect to server` | ORK.exe @ 2800704, typo'd unique error | 2 → Support w1 |
| `%%HAXX%%` | whole `fg.dll` + ORK.exe @ 2802796, template marker | 2 → Support w1 |
| `report@offensiveware.com` | ORK.exe, vendor default report account | 2 → Support w1 |
| `ORK Routines successfully removed` | UninstallORK.exe @ 2462932, remover component | 1 → Support w1 |

**Lineage notes / demotions** (`work/demotion_log.json`, family
`ork-stealer` — 9 recorded demotions): the FPC/Lazarus compile-time **hex
constants** `00 00 C6 EF`, `80 56 2C 9D`, `DF B0 08 99` were dropped
outright — they cross-fire on the Octalyn corpus (the sibling
Lazarus/FPC kit: `Octalyn.exe`, `OctalynTelegram.exe` + `.dres`), the
RedLine `IpDb/Ipv6Db.BIN` files, doofi/whitesnake Python DLLs
(`python312.dll`, `python39.dll`, `.pyd`s), the BLX `Stub.exe` and the
Penumbra payload (verified by direct corpus byte-scan). The four
corroborating string anchors above were demoted to the weight-1 support
rule along with the hex constants' removal; the two vendor anchors
(brand + infra) remained the Suite identifiers. FP matrix
(`work/fp_matrix.json`): `OrkStealer_Suite` + `_Support` fire only on
the family's own `ORK.exe` — zero outgoing cross-family fires. **Incoming**
cross-family hits on the ork corpus (recorded for the orchestrator):
`AuraStealer_Mutex_Prng` fires on both `ORK.exe` and `UninstallORK.exe`
(PRNG-derived mutex shape coincidence in the Lazarus binaries).

## 5. Extractor — `toolsrc/orkstealerextractor` (binary: `extractors/OrkStealer`)

```
Usage:   extractors/OrkStealer <sample-path>
Output:  [OrkStealer] progress lines on stdout
         OrkStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static parse only; never executed; no
network; no writes outside the CWD JSON artifact. Dispatch: PE →
`handlePE` (builder/remover branches); non-PE artifact →
`handleArtifact` (license key / report template). Generic Lazarus/Synapse
runtime strings are never used for family identification.

* **Identification gate**: anchor scoring; either weight-3 anchor alone
  identifies (per analysis §8).
* **PE branches**:
  * `variant = remover` — "ORK Remover"/"ORK Routines successfully
    removed" anchors; no operator config in this artifact (config note
    emitted).
  * `variant = builder` — builder anchors; recovers the 12 config
    fields: all 8 vendor URLs (incl. the `stub1.dat` download site),
    default report account `report@offensiveware.com`, Synapse
    X-mailer, SMTP report channel note; `stub_or_builder` fallback when
    the component split is ambiguous. URL/e-mail IOC lifting via
    vendor-domain filtering (`offensivereports.xyz`,
    `offensiveware.com`, `refud.me`); `report_template_url` /
    `report_template_url_2` fields for the xls/doc template endpoints.
* **Artifact branches**:
  * `variant = license_key_artifact` — `userinfo.dat` shape (34-char
    key + CRLF; exact shipped key or generic `^[A-Z0-9]{32,40}$` shape)
    → `license_key` field + IOC.
  * `variant = report_template` — `%%HAXX%%` marker / OOXML template
    shape.
* Stub-side config is documented as **absent** (stub downloaded remotely,
  not in corpus).

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{},
config_notes}, iocs{gates[], other[]}, notes`.

## 6. IOCs

| kind | value | source |
|---|---|---|
| gate (auth) | `http://offensivereports.xyz/ork/initAuth.php?` | `ORK.exe` |
| download | `http://offensivereports.xyz/ork/install.zip` | `ORK.exe` |
| download (stub) | `http://offensivereports.xyz/ork/stub.php` | `ORK.exe` |
| gate | `http://offensivereports.xyz/ork/xls.php`, `…/doc.php`, `…/left.php?key=` | `ORK.exe` |
| av-check | `http://refud.me/scan.php` | `ORK.exe` |
| vendor site | `http://offensiveware.com` | `ORK.exe` |
| default sender | `report@offensiveware.com` | `ORK.exe` |
| license key | `L78FO3FECR98EF2404E6K237A7X10B33A` | `userinfo.dat` |
| installed stub name | `stub1.dat` | `ORK.exe` |

No live operator SMTP credentials/webhooks in the corpus (builder-UI
values only).

## 7. Validation record

`work/validations/ork-stealer.json`:

* **Target**: `…/ork-password-stealer-7z/Ork Password Stealer Builder/
  ORK.exe` — **exit 0, identified: true**, variant `builder`, score 14
  (w3 `ORK - OffensiveWare Remote Keylogger` + `offensivereports.xyz/
  ork/` + `stub1.dat` + `Ancalog` + `%%HAXX%%` +
  `report@offensiveware.com`); 12 config fields recovered (all 8 vendor
  URLs incl. the stub1.dat download site, default report account,
  Synapse X-mailer, SMTP report-channel note); 8 gate IOCs +
  `report@offensiveware.com`.
* `UninstallORK.exe` → variant `remover` (ORK-branded unique anchors);
  `userinfo.dat` → `license_key_artifact` (shipped kit key
  `L78FO3FECR98EF2404E6K237A7X10B33A`); `fg.dll` → `report_template`
  via `%%HAXX%%`.
* **Negative control**: necro fixture PE — not this family, exit 0
  (`identified:false`).
* Build hygiene: `go build` + `go vet` clean (RETRY revalidated fresh).

## 8. Limitations & known gaps

1. **Stub absent from corpus** — downloaded from the vendor server at
   build time (server historical/dead); stub-side config storage/format
   is **unknown**. Whether the stub config is plaintext Lazarus strings
   or encoded is unverified; extractor guidance for a found stub is
   heuristic (SMTP config strings + `offensivereports.xyz` references +
   `stub1.dat` cross-check).
2. **No crypto verification possible** — no encrypted config blobs in
   the corpus; the license key's checksum algorithm is unidentified.
3. **"Ancalog" purpose unknown** — likely a component/brand of the auth
   dialog; kept only as an anchor, not interpreted.
4. **Kit era inferred, not dated** — bundled library versions
   (sqlite 3.7.11, OpenSSL 0.9.x, msvcr71) suggest ~2012–2013; no
   in-binary timestamp confirms it.
5. **Remover-only detection**: `UninstallORK.exe` scores only support
   anchors in YARA (no w3 hit) — it is extractor-identifiable but
   YARA-silent except via 2-of-5 support; a lone remover in the wild
   would not reach a family verdict from YARA alone.
6. **AuraStealer_Mutex_Prng cross-fire** on both ork binaries — recorded
   in the FP matrix for the orchestrator; not an FP of this suite.
