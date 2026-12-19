# Gremlin Stealer — family reference

Gremlin Stealer is a **Mars Stealer crack-era kit by the actor
@LLCPPC_REVERSE**: a native PE32 dialog builder (FASM-style, both PE
sections literally named `LLCPPC`) that patches an operator-supplied
gate URL into an embedded, packed stub template, plus a single-file PHP
gate/panel (`i.php`, Russian UI, default creds `admin`/`admin`). The
generated stub is `Gremlin_build.exe.llcppc`, masquerading as
`CefSharp.BrowsersSubprocess.exe` (the classic Mars disguise) and
exfiltrating multipart POSTs (field `file`) to the gate. The extractor
identifies the builder from its wide dialog anchors, and stubs via the
LLCPPC section names + CefSharp masquerade + a gate URL ending in
`/i.php` — the combination that separates Gremlin from its Mars/BLX
lineage siblings.

## 1. Family overview

* **Lineage (strong evidence):** Mars Stealer crack-era family by actor
  **@LLCPPC_REVERSE**. The corpus's own mars-stealer folders contain FASM
  sources with `section 'LLCPPC'`, the output
  `Mars_Stealer_cracked_by_LLCPPC.exe` and `# @LLCPPC_REVERSE`
  (Complete.sh); blx-stealer's `server.py` credits the same actor.
  `Gremlin_Builder.exe` shares the exact architecture: PE32, both
  sections named `LLCPPC`, minimal imports (kernel32:
  CreateFileA/WriteFile/CloseHandle/ExitProcess; user32:
  DialogBoxParamA/GetDlgItemTextA/MessageBoxA/SendDlgItemMessageA) — the
  canonical Mars-style FASM dialog builder. It also carries the same
  CefSharp 1.0.1.2 / "LLC 'Windows'" 2024 version-info strings inside
  its packed template region (Mars is publicly known to masquerade its
  stub as `CefSharp.BrowsersSubprocess.exe`).
* **Version covered:** unversioned single snapshot (builder PE
  timestamp `0x68121823`).
* **Language/runtime:** builder = native PE32 i386 (FASM-style, packed
  payload blob); stub output = `Gremlin_build.exe.llcppc` (Mars-lineage
  stub, CefSharp masquerade, embedded .NET template); panel = single-file
  PHP (`i.php`), Europe/Moscow timezone.
* **Packer/protector:** custom — both sections `LLCPPC`; the embedded
  stub template is a ~68 KB high-entropy blob (see §3/§8).
* **Actor hints:** dialog title `GREMLIN STEALER | BUILDER
  (@LLCPPC_REVERSE)`; panel title `Gremlin (LLCPPC)`.
* **Components inventory** (no stub sample in the corpus):

| role | path (under `work/x/gremlin-stealer/gremlin-stealer-zip/`) | size | sha256 |
|---|---|---|---|
| builder PE | `GREMLIN Stealer/Gremlin_Builder.exe` | 291 328 | `fc9e07873099baa06020a9f9775ec4629c6e091e915e090989735bc688eb2e74` |
| gate/panel | `GREMLIN Stealer/i.php` | 15 349 | `c0b3dbdd02e761a14c6eee6e876f500807ebe62cd40cf5d1c548d1f5edcff0be` |
| manual | `GREMLIN Stealer/manual.txt` | 396 | `b820de8fb689fdc5e5c3aeb07658a9f71b087d9c9c3855d2ae116d08cd487bad` |
| logo | `GREMLIN Stealer/logo.png` | 56 170 | `ff844023eeb6a44d2ff8c4cdb5ae1277904a8956cb62bfc7f09407c815740b26` |

PE structure of the builder (hand-parsed, `work/analysis/_w2c/pe_info.py`):
PE32 i386, 2 sections both `LLCPPC` (vaddr `0x1000` vsz `0x464ec`;
vaddr `0x48000` vsz `0x970`), no CLR dir, no overlay. High-entropy
region **0x2a200–0x3b200 (~68 KB)** = packed stub template (contains the
.NET `lSystem.Resources.ResourceReader` string at `0x25c74` → the
embedded stub is a .NET payload despite the hidden CLR), plus plaintext
template fragments: `-C:\Program Files\Slimjet\slimjet.exe` (`0x3189d`)
and the CefSharp version-info block (`0x437ef`–`0x461d8`).

## 2. Kit provenance

The kit arrived under
`work/x/gremlin-stealer/gremlin-stealer-zip/GREMLIN Stealer/`
(Ultimate-Stealer-Collection provenance per the YARA suite header).
`manual.txt` is the official build instruction sheet (change the i.php
password, upload, run the builder, output
`Gremlin_build.exe.llcppc`). There is no sale thread in the corpus; the
actor surface is the @LLCPPC_REVERSE handle, which cross-links three
corpus families: the Mars cracked builds (mars-stealer corpus), the BLX
Stealer crack (blx-stealer `server.py`: `# BLXStealer GATE by LLCPPC`),
and Gremlin itself. The PHP panel self-brands as
`<title>Gremlin (LLCPPC)</title>` with a Russian-language UI. Every
deliverable below was re-derived by fresh static analysis (hand-parsed
PE, dialog-resource reads, PHP source review) — no kit-authored logic
existed.

## 3. Technical analysis

### Builder ↔ stub ↔ gate coupling

```
Gremlin_Builder.exe (dialog, GetDlgItemTextA) ── gate URL ──▶ embedded stub template
    (packed blob 0x2a200–0x3b200; Mars-lineage fixed-offset patching)
        └──▶ Gremlin_build.exe.llcppc ── multipart POST field 'file' ──▶ i.php gate
                                                                └── uploads/<name>, logs
```

### Config storage + format (exact)

* **Builder side (dialog):** a single field — the **gate URL**
  (`Address to the gate (ex.: http://127.0.0.1/i.php): ` @ file offset
  `0x47092`, wide).
* **Stub side:** the builder patches the gate URL into the embedded stub
  template. The Mars-lineage mechanism is fixed-offset patching into the
  stub file — Mars's public cracked source uses `GATE_OFFSET=0x15790` /
  `HOST_OFFSET=0x15740` / `KEY_STUB_OFFSET=0x17A26` with stub
  code-region encryption at `0x400` len `0x11600`. Gremlin's exact
  offsets sit inside the packed template blob and are **not recoverable
  without unpacking** (documented gap).
* **Gate side (`i.php`):** operator config = `USERNAME`/`PASSWORD` consts
  (default `admin`/`admin`, lines 25–26), `uploads/` dir, `.htaccess`
  restriction; logs all requests (headers/POST/FILES) to
  `request_log.txt` and errors to `upload_errors.txt`.
* **Exfil protocol:** multipart POST, file field name **`file`** → saved
  as `uploads/<name>`; the panel lists/downloads/deletes files.

### Crypto

* **No crypto is byte-verifiable in this corpus.** The stub template is
  packed (68 KB high-entropy blob — tested with zlib/gzip/deflate at
  every 16-byte offset in `0x25d00–0x3c000`, zero hits; likely LZMA/
  custom or RC4-chained like Mars's `rc4.inc`/`MarsDecryptor.asm`).
* `i.php` contains no crypto (plaintext login/session only).
* **Honest status:** the Mars-lineage RC4/base64 machinery is documented
  in the sibling mars corpus but was NOT verified against Gremlin bytes —
  open question, not a claim.

### Notable behaviors

* Stub masquerade as `CefSharp.BrowsersSubprocess.exe` 1.0.1.2,
  CompanyName `LLC 'Windows'` (version-info block inside the builder's
  template region).
* The template also references `C:\Program Files\Slimjet\slimjet.exe` —
  a browser-target list fragment.
* Gate-side forensics: `request_log.txt`, `upload_errors.txt`, `uploads/`
  on the operator's server (compromise indicators for the gate host).

## 4. YARA suite — `rules/gremlinstealer_suite.yar`

Two rules, both `meta.family = "Gremlin Stealer"`, dated 2026-12-15, TLP
AMBER, both PE-guarded (`uint16(0) == 0x5A4D`).

| Rule | Weight | Detects what |
|---|---|---|
| `GremlinStealer_Suite` | 3 | MZ + any of the three family-unique wide dialog anchors |
| `GremlinStealer_Suite_Support` | 1 | MZ + 2 of 5 supporting/lineage markers |

Anchor table (anchor → context → weight):

| anchor | context | weight |
|---|---|---|
| `GREMLIN STEALER \| BUILDER (@LLCPPC_REVERSE)` | builder dialog title @`0x47006` (wide) | 3 |
| `GENERATE BUILD GREMLIN STEALER` | builder button caption @`0x4712e` (wide) | 3 |
| `Address to the gate (ex.: http://127.0.0.1/i.php): ` | builder gate prompt @`0x47092` (wide) | 3 |
| `Gremlin (LLCPPC)` | `i.php:66` panel title | 2 |
| `Gremlin Access` | `i.php` auth-page title | 2 |
| `Gremlin_build.exe.llcppc` | `manual.txt:4` generated stub filename | 2 |
| `4c 4c 43 50 50 43` (`LLCPPC` section name) | PE section table, both builder sections | 1 |
| `CefSharp.BrowsersSubprocess` | template version-info @`0x437ef` (stub masquerade) | 1 |
| `LLC 'Windows'` | masquerade company string | 1 |
| `request_log.txt` | `i.php:4` gate debug log | 1 |

**Lineage notes (supporting-only anchors and why):** the `LLCPPC`
section-name hex tags the whole @LLCPPC_REVERSE/Mars lineage, not Gremlin
exclusively — it appears in the mars-stealer FASM corpus
(`MarsStealer_Menu.asm section 'LLCPPC'`) and as the single-section
packer of the BLX Stealer stub; and the `CefSharp.BrowsersSubprocess`
string alone has real-world FP risk against legitimate CefSharp helper
binaries (hence the paired `LLC 'Windows'` requirement). Per
`work/demotion_log.json` there is no gremlin-stealer entry — its unique
anchors were never demoted — but the log's *blx* entry demotes
`Gremlin_build.exe.llcppc` and a wide `GREMLIN` fragment, i.e. the same
strings fire inside the BLX corpus (the actor reuses Gremlin kit strings
across its tools), confirming they cannot be exclusive identifiers for
any single LLCPPC-cluster family. The FP matrix shows the split works:
`GremlinStealer_Suite` and `..._Suite_Support` fired only on
`Gremlin_Builder.exe` itself, and no foreign rule fired on it.

## 5. Extractor — `toolsrc/gremlinstealerextractor/`

Go, stdlib + the shared `grabberkit` envelope. Contract: `argv[1]` =
sample path; `[GremlinStealer]` progress lines;
`GremlinStealer_extractor_output.json` in the CWD announced with
`KSEXTRACT:JSONFILE:<path>`; exit 0 unless operationally broken; static
only (the gate URL is reported as an IOC and never contacted).

* **Identification gates:** builder leg — any weight-3 wide anchor
  (dialog title / button / gate prompt, matched UTF-16LE; the same texts
  also appear as ASCII in kit-side files such as `manual.txt`); stub leg
  — the LLCPPC section names + CefSharp.BrowsersSubprocess / "LLC
  'Windows'" version-info masquerade **plus** a gate URL ending in
  `/i.php` (`https?://[!-~]+/i\.php`); source legs for `i.php` and
  `manual.txt`. LLCPPC/CefSharp alone are Mars-lineage-shared and never
  identify on their own.
* **What it extracts:** the gate URL (regex over the stub; the dialog
  example placeholder `http://127.0.0.1/i.php` is recognized and
  reported as the kit example, not a live IOC); panel default creds and
  gate telltale filenames from `i.php`; the generated-stub artifact
  filename from `manual.txt`.
* **Variant branches:** `builder`, `stub` (generated sample),
  `gate_panel` (i.php), `manual` (manual.txt).
* **JSON output shape:** shared `grabberkit.Report` envelope — `tool,
  version, input{path,size,sha256}, family, identified, variant,
  components[], config{}, config_notes, crypto[], iocs{c2[]/gates[]/
  other[]…}, artifacts[], notes`. No network; no writes outside the CWD
  JSON.

## 6. IOCs

Recovered indicators (all kit defaults / example values — none are live
campaign infrastructure):

| value | kind | source |
|---|---|---|
| `http://127.0.0.1/i.php` | example gate URL (dialog placeholder, not live) | `Gremlin_Builder.exe` @`0x47092` |
| `admin` / `admin` | default panel credentials (`USERNAME`/`PASSWORD` consts) | `i.php:25-26` |
| `request_log.txt`, `upload_errors.txt`, `uploads/` | gate-side telltale files (server-compromise indicators) | `i.php:4-20` |
| `Gremlin_build.exe.llcppc` | generated stub artifact filename | `manual.txt:4` |
| CefSharp masquerade (`CefSharp.BrowsersSubprocess.exe`, 1.0.1.2, `LLC 'Windows'`) | stub disguise | builder template @`0x437ef` |

**No live gate URL ships with the kit** (user-supplied at build) and no
webhook exists — a real gate URL recovered from a wild stub is operator
infrastructure.

## 7. Validation record

From `work/validations/gremlin-stealer.json`:

* **Target:** the real shipped builder
  `work/x/gremlin-stealer/gremlin-stealer-zip/GREMLIN Stealer/
  Gremlin_Builder.exe` (PE32 i386, 291 KB, both sections LLCPPC) —
  exit 0, `identified: true`, config keys `gate_prompt`, `gate_url`;
  identified via the 3 weight-3 wide dialog anchors (score 14) + LLCPPC
  sections + the CefSharp/`LLC 'Windows'` template masquerade + the
  `.NET ResourceReader` string inside the packed template blob.
* **Positive controls:** stub leg validated on a **synthetic**
  `Gremlin_build.exe.llcppc` fixture (LLCPPC sections + CefSharp
  masquerade + gate URL literal) → identified, gate URL recovered as
  IOC. Source legs: `i.php` → `gate_panel` variant with the admin/admin
  default creds + `request_log.txt`/`upload_errors.txt` telltales;
  `manual.txt` → `manual` variant.
* **Negative controls:** the **real Mars cracked stub**
  (`Mars_Stealer_cracked_by_LLCPPC.exe` — same LLCPPC lineage) correctly
  NOT identified (no `/i.php` gate → the discriminator works);
  `go.exe` not identified.
* **Build checks:** `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **Builder template blob not decoded** (`0x2a200–0x3b200`, ~68 KB):
   stub capabilities are inferred from Mars lineage + the manual, NOT
   enumerated from bytes. The compression scheme resisted
   zlib/gzip/deflate probing at every 16-byte offset — likely LZMA/
   custom or RC4-chained like Mars's `rc4.inc`, unverified for Gremlin.
2. **No stub sample in the corpus:** the stub extraction leg was
   validated on a synthetic fixture only; Mars-equivalent patch offsets
   (gate/host/key) are unknown for Gremlin and sit inside the packed
   blob — the gate-URL scan in the stub is heuristic (longest/last
   http string), not offset-exact.
3. **.NET vs FASM stub runtime unresolved:** the
   `lSystem.Resources.ResourceReader` string at `0x25c74` hints the
   embedded template is a .NET payload despite the hidden CLR; not
   confirmed.
4. **Mars/BLX lineage ceiling:** any @LLCPPC_REVERSE-cluster stub
   without a `/i.php` gate is *Mars-lineage*, not Gremlin — the
   validation's negative control demonstrates exactly this boundary
   (the Mars cracked stub is not identified). A future Gremlin build
   with a renamed gate path (not `i.php`) would likewise miss the stub
   rule.
5. **Gate-side analysis is source-level only:** `i.php` behavior
   (logging, `admin`/`admin`) is from PHP source review; no deployed
   gate was observed, so the deployment hardening operators apply is
   unknown.
