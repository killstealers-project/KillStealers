# Ab-Stealer (AbBuild v.1.0) — family reference

Ab-Stealer is a compact 2016-era VB.NET password-stealer *builder kit* authored
by "KingDomSc" (Skype handle of the same name): a WinForms builder
(`AbBuild v.1.0.exe`) carries an embedded VB.NET stub template
(`WindowsApplication710`), and a small PHP gate/panel (`POST.php` +
`Panel.php` &c., default credentials `admin`/`123`) receives victim data. The
builder's only job is a Mono.Cecil string-literal swap — it replaces the stub's
placeholder gate URL `"HHHH"` with the operator's URL and writes the built stub.
The stub harvests browser and FTP/messenger credentials (Chromium/Opera via
DPAPI, Firefox/Thunderbird via NSS, FileZilla/Pidgin via base64) and posts
passwords base64-encoded to `POST.php`. There is **no crypto of the kit's own**
anywhere — transport is plain POST + base64. The KillStealers extractor
identifies both stub and builder components, recovers the gate URL from the
stub's `#US` heap, and (from the builder) carves the embedded stub template.

## 1. Family overview

* **Name / version:** Ab-Stealer; builder "Ab Builder v.1.0" (file
  `AbBuild v.1.0.exe`, assembly `AbBuild` 1.0.0.0).
* **Author / actor hints:** "KingDomSc" — About box
  `Created By : KingDomSc . Skype : KingDomSc`, panel footer
  `Create By : KingDomSc`, PDB path user `kingdom`
  (`C:\Users\kingdom\Documents\Visual Studio 2013\Projects\...`).
  Russian-market style kit, EN UI.
* **Language / runtime:** VB.NET (.NET Framework, mscorlib 2.0-era references,
  VS2013). No packer.
* **Timeline:** builder PE timestamp **2016-07-07 20:23:34 UTC**; kit file
  dates Oct 2021 (collection re-pack, not a build date).
* **Delivery model:** builder + PHP gate/panel. Beacon
  `POST.php?online`; password exfil `POST.php?passwordenter` (base64).
* **Targets (from carved stub `#US` heap):** Chromium/Chrome + Opera
  `Login Data` (SQLite via custom `SQLiteHandler`, DPAPI
  `CryptUnprotectData`), Firefox + Thunderbird (`nss3.dll`
  `PK11SDR_Decrypt`), FileZilla `recentservers.xml`
  (`Pass[@encoding='base64']`), Pidgin `.purple/accounts.xml`.

Components (corpus root `work/x/abstealer/abstealer-7z/Ab-Stealer-main/`):

| Component | Path | Size | sha256 |
|---|---|---|---|
| Builder (WinForms) | `AbBuild v.1.0.exe` | 82 432 | `e1decc2f7b00ca0ae9055a28d3e3a464d95158a2bed01bebae28bd6658870074` |
| Cecil library | `Mono.Cecil.dll` | 312 320 | `cdadc26c09f869e21053ee1a0acf3b2d11df8edd599fe9c377bd4d3ce1c9cda9` |
| Gate | `Panel/POST.php` | 920 | `80e2a2ab43164f2ef40271c85ac5f67cd57cf08d40eabcfaf7830bfeaa7a51fb` |
| Panel UI | `Panel/Panel.php`, `index.php`, `login.php`, `info.php`, `ps.php`, `logout.php`, `style.css` | — | manifest |
| Panel creds file | `Panel/info.php` | 71 | `e3a7dbfa0a61cfc36b4d59fd7092487e714ad1468f9c1044f403c5b4eede9946` |
| **Stub template (carved)** | builder `.resources` → `work/analysis/abstealer/stub_template_carved.exe` | 51 200 | `0bcbcc726a52aa98cd469766461bacf1ef4865a02719630755bfad7c8ed54d91` |
| Builder duplicate | `Panel/img/AbBuild v.1.0/AbBuild v.1.0.exe` (+ Cecil dll) | 82 432 | identical |

**Stub carving evidence:** builder managed-resource blob #2
(`AbBuilder.Resources.resources`, 51 440 B, resource entry name
`WindowsApplication710`, serialized byte[] type 0x20) contains a full PE at
resource-relative offset 240 → section table ends at raw `0xc800` → 51 200
bytes. Carved file is a valid .NET PE (i386, 4 sections, no overlay) with PDB
path `C:\Users\kingdom\Documents\Visual Studio 2013\Projects\WindowsApplication710\
WindowsApplication710\obj\Debug\WindowsApplication710.pdb`.

## 2. Kit provenance

The kit arrived in the Ultimate-Stealer-Collection batch as a 7z archive
(`abstealer-7z/Ab-Stealer-main/`, GitHub-mirror style "main" layout) containing
builder + Cecil + full PHP panel source + README. No kit-authored YARA,
writeup or extractor existed; all deliverables were re-derived by fresh static
analysis (ECMA-335 metadata walks, `#US`/`#Strings` heap dumps, hand IL
disassembly of both builder and carved stub). README (191 B) gives the panel
credentials `admin:123` and screenshot links (i.ibb.co). No license —
market/cracked material; TLP:AMBER per the suite header.

## 3. Technical analysis

### Component layout

```
AbBuild v.1.0.exe ──Cecil ldstr swap──▶ stub (WindowsApplication710) ──▶ victim
Panel/POST.php?online        ◀── beacon (ip, computername, installdate, country)
Panel/POST.php?passwordenter ◀── exfil (id, pass)  [gate base64_decodes 'pass']
```

### Config storage — ONE string literal

The entire stub configuration is a single `ldstr` — the **gate base URL**
placeholder `"HHHH"`:

* `#US` heap offset 1 = `"HHHH"` (bytes `09 48 00 48 00 48 00 48 00 00` at
  file offset 0x79b9 of the template).
* IL at stub file offset `0x33e4`: `ldstr "HHHH"; stsfld 0x0400000C` (field
  named `Host` in `#Strings`).
* Stub later concatenates `Host + "POST.php?online"` (beacon; POST fields
  `ip`, `computername`, `installdate`, `country`) and
  `Host + "POST.php?passwordenter"` (exfil; POST fields `id`, `pass`).

### Builder ↔ stub coupling (disassembled from builder IL @ ~0xd5xx)

1. `TextBox1.Text` normalized — `EndsWith("/")` else `Concat(Text, "/")`
   (trailing `/` guaranteed in every built gate URL).
2. `My.Resources.WindowsApplication710` byte[] →
   `File.WriteAllBytes(savePath, stubBytes)` (template dropped to disk).
3. `AssemblyDefinition.ReadAssembly(savePath)` (Mono.Cecil).
4. For each type → `get_Methods` → `Body.Instructions`:
   `ConditionalCompareObjectEqual(instr.get_Operand(), "HHHH", False)` → if
   equal, `instr.set_Operand(url)`.
5. Save → `Thread.Sleep` → `MsgBox "Done Create File in : …"`.

In a shipped build the `#US` string stored to `stsfld Host` is the operator's
gate URL, e.g. `http://panel/` (trailing `/` guaranteed).

### Crypto

* **Builder:** none — pure Cecil string-literal replacement.
* **Stub credential crypto:** all standard, no family keys —
  Chromium/Opera DPAPI (`CryptUnprotectData`; `DATA_BLOB`,
  `CRYPTPROTECT_PROMPTSTRUCT`, `CryptProtectPromptFlags` in `#Strings`);
  SQLite read via custom `SQLiteHandler`/`sqlite_master_entry` classes (no
  SQLite lib); Firefox/Thunderbird `nss3.dll` (`PK11_GetInternalKeySlot`,
  `PK11_Authenticate`, `NSSBase64_DecodeBuffer`, `PK11SDR_Decrypt`,
  `NSS_Shutdown`); FileZilla/Pidgin base64.
* **Transport:** password report POSTed urlencoded (`pass=`); gate decodes
  with PHP `base64_decode` (`POST.php:22`). Verified by reading all stub
  `#US` literals + panel source — **no AES/RC4/XOR constants exist in the kit**.

### Notable behaviors

Beacon geo via `http://ip-api.com/json`. The panel's `ps.php` allows arbitrary
`$_GET['id']` file writes into the `pswdata` directory (`pswdata/ip-N.txt`)
— a trivially abusable gate (kit-quality note, not config). No persistence,
anti-analysis, clipping or injection in the analyzed code.

## 4. YARA suite — `rules/abstealer_suite.yar`

Two rules (v1.0, 2026-12-15, TLP:AMBER), both PE-guarded
(`uint16(0)==0x5A4D`):

| Rule | Weight | Anchors | Condition |
|---|---|---|---|
| `Abstealer_Suite` | 3 | `$a1 "KingDomSc"`, `$a2 "POST.php?online"` | either unique anchor |
| `Abstealer_Suite_Support` | 1 | `POST.php?passwordenter`, `WindowsApplication710`, `Users\kingdom\Documents\Visual Studio 2013\Projects\WindowsApplication710`, `pswdata`, `HHHH`, `Ab Builder v.1.0` | 2 of 6 |

Anchor table (from `work/analysis/abstealer/anchors.json`):

| Anchor | Context | Weight | Exclusivity |
|---|---|---|---|
| `KingDomSc` | author signature, builder `#US` + `Panel/ps.php:33` | 3 | **unique** (0 hits in 10-family binary scan + corpus rg) |
| `POST.php?online` | stub beacon endpoint; `POST.php:2` | 3 | **unique** |
| `POST.php?passwordenter` | stub exfil endpoint; `POST.php:17` | 2 | unique |
| `WindowsApplication710` | stub assembly/namespace + builder resource entry | 2 | unique in binary scans |
| `Users\kingdom\Documents\Visual Studio 2013\Projects\WindowsApplication710` | stub CodeView PDB path | 2 | unique (dev-path artifact) |
| `pswdata` | gate dump directory, `POST.php:21` | 2 | unique corpus-wide |
| `HHHH` | gate-URL placeholder | 1 | **not family-exclusive** — marker convention reused by several grabber kits |
| `Ab Builder v.1.0` | builder Form title | 2 | unique (builder-side) |

**Lineage notes:** `HHHH` is the one deliberately demoted anchor — it appears
only in the weight-1 supporting rule and never identifies alone (shared
grabber-kit placeholder convention; other corpora show it only as incidental
PNG/DLL byte noise, not as a `ldstr` marker). There is no abstealer entry in
`work/demotion_log.json` beyond that design decision recorded in the suite
header, and the v0.3 FP matrix records the suite firing **only** on the
family's own corpus (`Abstealer_Suite_Support` on the two `AbBuild v.1.0.exe`
copies) with zero cross-family fires in either direction.

## 5. Extractor — `toolsrc/abstealerextractor`

KillStealers extractor contract: `argv[1]` = sample path; `[AbStealer]`
progress lines on stdout; `AbStealer_extractor_output.json` in the CWD
announced via `KSEXTRACT:JSONFILE:<path>`; exit 0 = ran to completion (even
when `identified:false`), non-zero only for operational failures.

Identification gates and extraction paths:

1. **Victim stub PE (.NET):** identified by the family-unique `#US` anchors
   (`POST.php?online`, `POST.php?passwordenter`) plus the
   `WindowsApplication710` namespace; the **gate URL** is the `#US` string
   ending `/` that is not one of the fixed literals (`POST.php?online`,
   `POST.php?passwordenter`, `http://ip-api.com/json`). Placeholder `"HHHH"`
   at that slot ⇒ variant `unbuilt_stub` (template, not an operator build).
2. **AbBuild builder PE (.NET):** identified via builder anchors
   (`KingDomSc`, `Ab Builder v.1.0`, `AbBuilder.Resources.resources`); the
   embedded stub template is **carved** from the file (MZ scan +
   section-table bound — the same 51 200-byte template), parsed, and its gate
   slot reported.

JSON output shape: shared `grabberkit.Report` schema — `tool, version,
input{path,size,sha256}, family, identified, components[],
config{fields incl. gate_url, geoip_api}, iocs, artifacts[], notes`; the
carved template is emitted as an artifact (byte-identical to the analysis
carve). No keyed config exists, so no crypto block is produced. The sample is
parsed statically, never executed; no network; no writes outside the CWD JSON.

## 6. IOCs

No live gate URLs or webhooks exist in the corpus (panel template + placeholder
stub only). Static kit IOCs:

| IOC | Kind | Source |
|---|---|---|
| `admin` / `123` | panel credentials (template default) | `Panel/info.php`, README |
| `KingDomSc` (Skype: KingDomSc) | actor handle | builder `#US`, `Panel/ps.php:33` |
| `C:\Users\kingdom\…\WindowsApplication710` | dev machine artifact (user `kingdom`) | stub CodeView PDB path |
| `https://use.fontawesome.com/ef7ebb85cf.js` | panel CDN reference | `Panel.php:23`, `ps.php:19` |
| `http://ip-api.com/json` | geo service | stub `#US` |
| `pswdata` | gate dump dir name | `Panel/POST.php:21` |

Config-supplied per build (operator-controlled — do not block-list blanks):
the single gate URL (`gate_url`), always with trailing `/`.

## 7. Validation record

From `work/validations/abstealer.json` (target
`work/x/abstealer/abstealer-7z/Ab-Stealer-main/AbBuild v.1.0.exe`):

* **Result:** exit 0, `identified: true`; recovered config keys:
  `gate_url`, `geoip_api`.
* **Builder path:** identified via `KingDomSc` / `Ab Builder v.1.0` /
  `AbBuilder.Resources.resources`; the embedded `WindowsApplication710` stub
  template was carved from the `.resources` blob (51 200 bytes, sha256
  `0bcbcc72…ed54d91`, byte-identical to the analysis carve); gate slot =
  placeholder `HHHH` (variant `unbuilt_stub` — the kit ships the template,
  not a victim build).
* **Stub path:** direct run on the carved stub
  (`work/analysis/abstealer/stub_template_carved.exe`) also identifies and
  extracts gate/geoip fields.
* **Negative controls:** black-stealer `Stub.exe` and the azorult builder exe
  were fed to the extractor and correctly **not** identified.
* Extractor built cleanly (`built: true`); YARA anchors byte-verified against
  the three hashed corpus files in the suite header.

## 8. Limitations & known gaps

1. **No shipped/victim-built stub in corpus** — only the template with
   `HHHH`. The "URL in `#US` at the `stsfld Host` token" vector is proven on
   the real template bytes, not on a genuine operator build.
2. **VB late-binding assumption:** the builder's comparison is
   `ConditionalCompareObjectEqual(operand, "HHHH", False)` — the analysis
   assumes operand `ToString` equality, matching the observed code but not
   re-run against a live build.
3. **Panel abuse surface:** arbitrary `$_GET['id']` file writes
   (`pswdata/ip-N.txt`) make any deployed gate trivially abusable — noted as
   kit quality; the extractor does not model the panel.
4. The single-field config means a re-branded fork with different gate
   endpoint names (`POST.php?online` etc.) would dodge the identifying rule;
   only `KingDomSc` and the PDB path would remain.
5. No crypto to recover — password blobs are plain base64 in POST traffic;
   offline decryption of captured logs is not applicable (nothing is encrypted
   client-side).
