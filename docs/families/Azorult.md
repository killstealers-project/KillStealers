# Azorult 3.3 (cracked) — family reference

This corpus piece is the classic RU-market **Azorult 3.3** stealer
generation — native x86 stub + PHP/MySQL gate/panel — as circulated by the
cracked copy of `skales007` (XakFor.Net): an obfuscated .NET builder
carrying the cracker's identity strings, plus the full `AU331` PHP panel
(gate `index.php`, admin UI, `modules/bin/bin.bin` module blob, DB dump).
The **stub is absent** from the corpus and the builder's strings are
ConfuserEx-class protected, so no live C2 or stub config is recoverable;
what *is* fully documented from the panel source is the stub↔panel **GetWork
protocol** and its transport crypto — a rolling XOR (`CB_XORm`) with key
`03 55 AE`. The KillStealers extractor identifies the builder (cracked-copy
anchors), the panel PHP (`CB_XORm` + `PANELVERSION 3.3.1` + DB `azorult`),
extracts panel config/DB/admin constants, and decodes captured work-request /
work-response wire bodies.

## 1. Family overview

* **Lineage:** Azorult 3.3 — the well-known native-stealer + PHP-panel
  family; **this copy is the cracked distribution** by `skales007`
  (XakFor.Net).
* **Components:** obfuscated .NET **builder** (PE32, 5 sections, mangled
  section names, **no `#US` heap** → ConfuserEx-class string protection);
  native x86 **stub — NOT present in the corpus**; **PHP + MySQL panel**
  (`PANELVERSION 3.3.1`).
* **Actor hints:** cracker namespace
  `Azorult_3._3_Cracked_skales007__XakFor.Net_.Properties`; panel default
  admin password `123`; DB `azorult` (user `root`).
* **Config model:** stub behavior is downloaded at runtime via the GetWork
  protocol (the stub is config-fetching, not config-carrying); module flags
  live in `panel/config.json`.
* **Confidence:** MEDIUM overall — panel protocol and crypto fully
  documented from PHP source; stub-side layout unverifiable (stub absent,
  builder obfuscated).

Components (corpus root `work/x/azorult/azorult-3-3-7z/Azorult 3.3 Cracked/`):

| Role | Path | Size | sha256 |
|---|---|---|---|
| Builder PE (.NET, obfuscated) | `Azorult 3.3 Cracked.exe` | 1 394 688 | `a8add4815bce2e26df3cd492c5686e22ab842bfa52c68af3f33c23adb820d06f` |
| Panel PHP (gate + admin) | `AU331/` (index.php gate, panel/ admin UI) | 346 files | — |
| bin.bin module blob | `AU331/panel/modules/bin/bin.bin` | 4 473 463 | `b37ae0a949ea4ae539a0d8a7ac6bdda1189c534574c9ef6db3297324ff80ac67` |
| DB dump | `AU331/panel/info/dump.sql` | 3 102 | — |
| Panel module config | `AU331/panel/config.json` | — | — |

No stub in corpus; no embedded plain PE inside the builder (only its own MZ
at 0x0; resource data RVAs zeroed by the obfuscator).

## 2. Kit provenance

Ultimate-Stealer-Collection batch: one 7z (`azorult-3-3-7z`) containing the
cracked builder (title/namespace credit skales007 @ XakFor.Net) and the full
`AU331` panel tree. The panel ships with DB schema (`dump.sql`: cookies /
passwords / reports tables), `links.txt` placeholder `%mail%`, and default
credentials. This is a *cracked copy* — the anchors that identify it are
cracker-specific; a clean (non-cracked) 3.3 builder would carry the family
name only. No kit-authored YARA/writeup/extractor existed; all deliverables
re-derived by fresh static analysis (PE walks, PHP source reading, Python
replication of the transport crypto). TLP:AMBER per the suite header.

## 3. Technical analysis

### Config storage

* **Stub-side: unknown from this corpus** (stub absent; builder obfuscated).
  Publicly, Azorult stubs carry the panel URL + XOR key at fixed offsets in
  `.data` — an **ASSUMPTION, flagged as such, not verifiable here**; the
  builder writes it, and the panel protocol below is what the stub must
  implement.
* **Panel-side (verified from `AU331/index.php`):** the stub's behavior is
  downloaded at runtime via **GetWork**; module flags live in
  `panel/config.json`: `isDouble, isSavedPasswords, isBrowserData,
  isBrowserHistory, isWallets, isSkype, isTelegram, isSteam, isScreenshot,
  isDelete, files{}, loader{}`.

### GetWork wire format (`index.php:122-208`)

* **Work response** = `<c>` + base64(config_text) + `</c>` + the contents of
  `modules/bin/bin.bin`.
* **config_text** = 10 flag chars (`+`/`-`) + CRLF, then
  `F<TAB>name<TAB>path<TAB>mask<TAB>maxsize<TAB>subfolders(+/-)<TAB>
  shortcuts(+/-)<TAB>exceptions|…` file-grabber lines, `L<TAB>link<TAB>
  hide(+/-)<TAB>tags` loader lines, and an `I<TAB>ip:country` line. (Gate
  flag order per the implementation: isDouble, isSavedPasswords,
  isBrowserData, isWallets, isSkype, isTelegram, isSteam, isScreenshot,
  isDelete, isBrowserHistory.)
* **Report upload:** POST body = `CB_XORm(report, key)` (no prefix).
* **Work request:** POST body = key bytes + urlencoded XOR'd machine id;
  first 3 bytes of the decrypted body == key.

### Crypto (panel ↔ stub, verified from source)

* **`CB_XORm`** (`index.php:69-87`): rolling repeating-key XOR, key =
  **`03 55 AE`** (`chr(03).chr(85).chr(174)`, `index.php:355`), max length
  1024×512. The work response is also CB_XORm-encrypted with the same key
  (`index.php:357-362`).
* Verification: Python replication of `CB_XORm` with key `03 55 AE`
  round-trips (function copied verbatim from `index.php:69-87`); real-traffic
  decryption is not possible from this corpus (no stub, no captured POST).
  Key bytes verified present in the real file `AU331/index.php:355`.
* **bin.bin** (4.4 MB appended to every work response): header `3c 6e 3e` =
  `<n>` + unknown encryption — **not** CB_XORm (XOR with `03 55 AE` yields
  no structure). Likely the embedded wallet-grabber module in a proprietary
  format — unverified; hashed only.

### Notable kit quality

Panel default admin password `123`; DB `azorult`/`root`; `links.txt`
placeholder `%mail%`; 346-file PHP panel with admin UI and reporting
modules — the classic Azorult server stack.

## 4. YARA suite — `rules/azorult_suite.yar`

Two rules (v1.0, 2026-12-15, TLP:AMBER), both PE-guarded:

| Rule | Weight | Anchors | Condition |
|---|---|---|---|
| `Azorult_Suite` | 3 | `$a1 "Azorult 3.3 Cracked skales007 [XakFor.Net]"`, `$a2 "Azorult_3._3_Cracked_skales007__XakFor.Net_.Properties"` (namespace, `#Strings` @ 0x13b78) | either |
| `Azorult_Suite_Support` | 1 | `CB_XORm`, `{03 55 ae}`, `PANELVERSION` | 2 of 3 |

Anchor table (from `work/analysis/azorult/anchors.json`; FP scan set:
redline, mars-stealer, pony, lunar-stealer, knight-stealer, itroublvetsc,
phantom, raven, sircookie, zerotrace, octalyn — **no hits**):

| Anchor | Context | Weight |
|---|---|---|
| `Azorult 3.3 Cracked skales007 [XakFor.Net]` | builder .rsrc / `#Strings` title | 3 — unique to this cracked copy |
| `Azorult_3._3_Cracked_skales007__XakFor.Net_.Properties` | builder `#Strings` namespace @ 0x13b78 | 3 |
| `CB_XORm` | gate XOR function name, `AU331/index.php` | 2 — every Azorult 3.3 panel copy |
| `03 55 AE` | CB_XORm transport key bytes | 2 — weak alone (3 bytes), combine |
| `PANELVERSION` + `3.3.1` | `index.php:44` | 1 |

**Lineage notes:** the two w3 anchors are *cracked-copy-specific* — a clean
(non-cracked) Azorult 3.3 builder carries none of them (generic `azorult`
alone would also match clean copies but is too weak to score). The panel
markers (`CB_XORm`, key bytes, `PANELVERSION`) are PE-guarded in the support
rule, so YARA catches them only when they appear inside a PE; panel-PHP
identification is the extractor's job (§5). There is no azorult entry in
`work/demotion_log.json`, and the v0.3 FP matrix records the suite firing
only on the family's own builder exe — zero cross-family fires either way.

## 5. Extractor — `toolsrc/azorultextractor`

KillStealers extractor contract: `argv[1]` = sample path; `[Azorult]`
progress lines; `Azorult_extractor_output.json` in the CWD announced via
`KSEXTRACT:JSONFILE:<path>`; exit 0 = ran to completion (even when
`identified:false`), non-zero only for operational failures. The
CB_XORm key `03 55 AE` is embedded as a documented protocol constant.

Input classes:

1. **Builder PE (.NET):** identified via both w3 skales007 anchors; no
   static config is recoverable without deobfuscation (out of scope) —
   reported as such.
2. **Panel PHP sources + config.json:** `index.php` identified via
   `CB_XORm` + `PANELVERSION 3.3.1` + `define('DB_NAME','azorult')` +
   GetWork markers; extracted: `xor_key` (03 55 AE), `panel_version`,
   `db_host`, `db_user`, `db_name`, `admin_pwd` defaults;
   `panel/config.json` via the 10/10 documented module flags.
3. **Captured stub↔panel wire bodies:** CB_XORm-decoded machine id
   (work-request) and work config (work-response): module_flags,
   file_grabber / loader / ip_country lines, bin-module bytes hashed.

JSON output shape: shared `grabberkit.Report` — `tool, version,
input{path,size,sha256}, family, identified, components[], config{fields,
work_request, work_response}, iocs{}, artifacts[], notes`. Stub-side
fixed-offset extraction is **not implemented** — documented as an
assumption only. Static parsing; no execution; no network; no writes
outside the CWD JSON.

## 6. IOCs

**None live.** The kit ships with defaults and placeholders only:

| Artifact | Kind | Source |
|---|---|---|
| admin / `123` | panel default credentials | panel source, README |
| DB `azorult` (user `root`) | panel default DB | `index.php:22`, `dump.sql` |
| `PANELVERSION 3.3.1` | panel version constant | `index.php:44` |
| `CB_XORm` key `03 55 AE` | transport key (protocol constant, not a secret) | `index.php:355` |
| `%mail%` | links.txt placeholder | `panel/links.txt` |
| `skales007 @ XakFor.Net` | cracker attribution | builder namespace/title |
| `bin.bin` sha256 `b37ae0a949ea4ae539a0d8a7ac6bdda1189c534574c9ef6db3297324ff80ac67` | module blob (unknown inner crypto) | `AU331/panel/modules/bin/bin.bin` |

Per-deployment operator-controlled values (do not block-list blanks): panel
URL (in the stub), DB credentials, admin password, module flags, loader
links.

## 7. Validation record

From `work/validations/azorult.json` (target
`work/x/azorult/azorult-3-3-7z/Azorult 3.3 Cracked/AU331/index.php`):

* **Result:** exit 0, `identified: true`; config keys recovered: `xor_key`,
  `panel_version`, `db_host`, `db_user`, `db_name`, `admin_pwd`, the 10
  module flags, `work_response` (module_flags / file_grabber / loader /
  ip_country / bin_module_bytes), `work_request` (machine_id).
* **Wire decoders validated** with synthetic work-request / work-response
  captures built per the documented GetWork protocol (10 flags + F/L/I
  lines + machine id) — CB_XORm round-trip matches the analysis' Python
  replication.
* **Builder path:** the real corpus builder exe (`Azorult 3.3 Cracked.exe`)
  identified via both w3 skales007 anchors (obfuscated — no static config,
  per the analysis).
* **Negative control:** abstealer `POST.php` fed to the extractor —
  correctly **not** identified.
* Stub absent from the corpus — the stub-side fixed-offset vector remains a
  documented assumption. `built: true`.

## 8. Limitations & known gaps

1. **Stub absent + builder obfuscated:** the stub config layout (panel URL +
   XOR key at fixed `.data` offsets) cannot be verified from this corpus;
   the extractor implements no stub path, only the panel and wire formats.
   The original 3.3 builder's fixed-offset write is assumed from public
   reporting — flagged as an assumption.
2. **bin.bin unknown:** the 4.4 MB module blob's header (`<n>`) and inner
   encryption are undocumented; hashing is the only safe operation on it.
3. **Cracked-copy binding:** the w3 anchors identify the *skales007*
   distribution; a clean or differently-cracked 3.3 builder would need the
   weaker panel-side markers or family-generic Azorult rules outside this
   suite's scope.
4. **No captured traffic:** CB_XORm decoding is validated only on synthetic
   bodies; real campaign POSTs could differ (e.g. key rotation by the
   operator editing `index.php`).
5. Panel is 346 PHP files; only the gate (`index.php`), `config.json`,
   `dump.sql` and admin defaults were modeled — deeper panel modules
   (report rendering, files browser) are out of scope.
