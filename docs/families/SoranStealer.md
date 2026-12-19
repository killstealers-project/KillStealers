# SoranStealer (Soran Stiller Builder) — family reference

SoranStealer ("Soran Stiller / Soran Stealer", archive name `SoranStiller`)
is a **Russian-language Telegram-C2 stealer *builder*** shipped as a single
file — a Python 3.12 / PyInstaller onefile tkinter GUI wrapped with
**VMProtect** (`.fptable` section, virtualized entry; the PyInstaller
bootloader and CArchive survive unprotected). It is a **pseudo-builder /
scam-grade kit**: the generated `stealer.py` contains *only* three plaintext
config lines (`TOKEN`, `CHAT_ID`, `TARGETS`) plus the Russian comment
"Добавьте сюда логику сбора и отправки данных" ("add the collection and
sending logic yourself") — **no stealing logic is ever generated**. The
extractor statically parses the VMProtect-wrapped builder (88-byte PyInstaller
6.x cookie walk), recovers the byte-verified config scaffold from the
marshaled `SoranStiller` script, and regex-extracts the TG token / chat id /
target tuple from generated victim artifacts.

## 1. Family overview

* **Lineage**: standalone Russian-market builder kit ("KYG"-style reseller
  artifact). No stub, no panel, no second stage — the kit *is* the builder
  binary alone. UI strings and code constants are Russian ("Ошибка / Заполните
  Token и Chat ID", "Успех: Sdelano…").
* **Versions covered**: the single shipped snapshot (`SoranStillerBuilder.exe`).
* **Language/runtime**: Python 3.12, **PyInstaller onefile** (tkinter GUI),
  the PE additionally wrapped with **VMProtect** (7 sections, extra
  `.fptable`, virtualized entry point).
* **Components inventory** (corpus
  `work/x/soran-stealer/soran-stealer-zip/Soran Stealer/`):

| role | path | size | sha256 |
|---|---|---|---|
| builder (the only file) | `SoranStillerBuilder.exe` | 11 174 690 | `a933024698c4e1dc2a45ecce8c72469d4c21cef17fef33a793d6388854886c52` |

PyInstaller CArchive (statically parsed, `analysis/_w1c/pyinst.py`): cookie at
**0xAA82CA** (pkglen 10 832 162, base = overlay start 0x53A00, pyvers 312,
`python312.dll`); entries: `struct`, `pyimod01…04`, `pyiboot01_bootstrap`,
`pyi_rth_inspect`, `pyi_rth__tkinter`, main script **`SoranStiller`**
(3 042 B), `base_library.zip`, `python312.dll`, `libcrypto-3.dll`,
`tcl86t.dll`/tk data, `PYZ.pyz` (110 stdlib modules — **no custom modules**),
VCRUNTIME140 / api-ms-* DLLs.

## 2. Kit provenance

Ultimate-Stealer-Collection kit entry: the single builder exe inside the
"Soran Stealer" folder. Provenance evidence: the embedded `SoranStiller`
module's Russian developer messages (RU-market origin) and the file/dir naming
("SoranStillerBuilder.exe"). No buyer-facing README, no panel, no credits,
no sale-thread material in the corpus. Nothing kit-authored (YARA/writeup/
extractor) shipped — all deliverables were re-derived by fresh static
analysis; the config template was reconstructed by unmarshaling the real
code-object constants of `build_stealer` (byte-verified, no execution).

## 3. Technical analysis

### Config storage (verified by unmarshaling real bytes)

The builder GUI (title "Stealer Builder", fields `Bot Token:` and `Chat ID:`)
writes `stealer.py` into a user-chosen folder with **exactly** this content
(reconstructed from the marshaled constants of `build_stealer`):

```python
TOKEN = '<bot token>'
CHAT_ID = '<chat id>'
TARGETS = ('tdata', 'ayugramdata', 'discord', 'passwords', 'cookies')  # selected subset
<blank line>
# Добавьте сюда логику сбора и отправки данных
```

* **TARGETS checkbox options** (exact tuple): `tdata` (Telegram desktop
  sessions), `ayugramdata` (AyuGram sessions), `discord`, `passwords`,
  `cookies`.
* Output messages: validation "Ошибка / Заполните Token и Chat ID";
  success "Успех: Sdelano, Если у тебя есть python скомпирируй прогу через
  Pyinstaller и укажи noconsole" — the builder tells the *buyer* to compile
  the scaffold with PyInstaller `--noconsole` themselves.

### Crypto

**None.** The config lines are plaintext Python assignments; no AES/XOR
constants exist in the extracted code objects. No decrypt-run is needed —
nothing is encrypted.

### Builder↔stub coupling — there is none

The kit generates a config scaffold only. Any real "Soran Stealer" sample in
the wild would be buyer-written code around this scaffold (it would still
carry the `TOKEN`/`CHAT_ID`/`TARGETS` assignments — that is the extraction
vector for victim artifacts). The 5-target tuple is the entire capability
*claim* of the kit; nothing implements it.

### Extraction-relevant byte layout (verified in the real builder)

* CArchive cookie at file offset **0xAA82CA**; pkglen 10 832 162; archive
  base = overlay start 0x53A00; pyvers 312; pylibname `python312.dll`
  (the PyInstaller 6.x **88-byte cookie** form).
* Main script TOC entry **`SoranStiller`**, 3 042 B (zlib-compressed) —
  the raw, uncompressed TOC name is the only strong raw-matchable anchor
  (~0xA9ABCC region in the file).
* All semantic constants (the scaffold pieces, the RU strings) live inside
  that zlib stream — recoverable only post-extraction.
* `PYZ.pyz` holds 110 stdlib modules and **no custom modules** — the GUI is
  pure-stdlib tkinter; nothing else is embedded.

## 4. YARA suite — `rules/soranstealer_suite.yar`

Two rules:

| Rule | Weight | Confidence | Condition |
|---|---|---|---|
| `SoranStealer_Suite` | 3 | high | `$a1` (`SoranStiller`) alone |
| `SoranStealer_Suite_Support` | 1 | low | 2 of 3 supporting anchors |

Anchor table (anchors.json):

| anchor | context | weight |
|---|---|---|
| `SoranStiller` | PyInstaller CArchive TOC entry name — raw, uncompressed bytes (at 0xA9ABCC region) — the **only strong raw-matchable anchor** | 3 |
| `Sdelano, Если у тебя есть python скомпирируй прогу через Pyinstaller и укажи noconsole` | success messagebox text — inside the zlib-compressed CArchive entry (**post-extraction match only**) | 2 |
| `# Добавьте сюда логику сбора и отправки данных` | scam-marker comment appended to the generated `stealer.py` (post-extraction) — proves the kit generates no stealing logic | 2 |
| `ayugramdata` | rare target name in the TARGETS tuple (post-extraction) — 0 hits corpus-wide | 2 |
| `MEI\x0c\x0b\x0a\x0b\x0e` + `.fptable` section | PyInstaller cookie + VMProtect section combo | 1 — supporting only (generic packer/runtime combo) |

Most semantic strings live inside a zlib stream, so raw-byte YARA can only use
the `SoranStiller` TOC name; the semantic anchors are usable post-extraction
(sandbox triage / archive tooling).

**Lineage notes.** `work/demotion_log.json` records **one demoted anchor** for
this family: `" SoranStiller"` (the space-prefixed variant of the TOC name)
was demoted in cross-family tuning; the shipped identify rule retains only
the exact `SoranStiller` string, which the FP matrix
(`work/fp_matrix.json`) shows firing **solely on the family builder exe**
(one hit, zero cross-family fires, no incoming fires on the corpus). The
structural MEI/`.fptable` combo was quarantined to the support tier by the
analysis itself (generic VMProtect+PyInstaller markers — the suite header
records the cross-family note) rather than via a demotion entry.

## 5. Extractor — `toolsrc/soranstealerextractor` (binary: `extractors/SoranStealer`)

```
Usage:   extractors/SoranStealer <sample-path>
Output:  [SoranStealer] progress lines on stdout
         SoranStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static parse only — never executed, no
network, no writes outside the CWD JSON artifact. PE inputs → the builder
CArchive leg; text inputs → the victim-artifact leg. Two legs:

* **Builder leg** (`handlePE`, variant `builder`): the PyInstaller CArchive
  walk `findCArchiveSoran` handles **both cookie layouts** — the classic
  24-byte cookie *and the newer 88-byte pylibname cookie* (magic
  `MEI\x0c\x0b\x0a\x0b\x0e` + 4 BE fields + 64-byte `python312.dll`;
  this kit is Python 3.12 / PyInstaller 6.x, which the shared grabberkit
  CArchive reader does not cover). The TOC parse (`parseTOCAt`) requires
  the entry walk to be consumed **exactly up to the cookie offset** — a
  sanity gate that rejects hostile/misaligned TOCs. Identification: the
  raw TOC entry name `SoranStiller` (w3) **or** post-inflation anchors
  inside the script entry (score ≥ 4). The script entry is zlib-inflated
  and marshal-walked statically (never executed); recovered scaffold
  fields: `builder_entry`, `output_file` (`stealer.py`), `config_format`
  (TOKEN/CHAT_ID/TARGETS template), `targets_options` (the 5-tuple),
  `template_token`, `scam_marker` (RU comment), `success_msg`,
  `validation_msg`. A `.fptable` section adds a VMProtect packer
  component (PE section-table scan).
* **Victim-artifact leg** (`handleVictimText`, variant `built_sample`):
  score ≥ 4 **and** a family-specific gate (`ayugramdata` ∨ the RU comment ∨
  `Sdelano`), then the three regexes extract the config:
  `^TOKEN\s*=\s*'([^']*)'` (Telegram bot token — IOCs-listed when it passes
  `IsTelegramToken`), `^CHAT_ID\s*=\s*'([^']*)'` (chat id, similarly
  validated), `^TARGETS\s*=\s*\(([^)]*)\)` (the 5-option target tuple,
  split into a config array). A PyInstaller exe built from `stealer.py`
  goes through the same CArchive leg (main-script pyc constants — the
  scaffold regexes run over the decoded `#US`/marshal strings).

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,version?,detail}],
config{fields{}, targets[]}, config_notes, iocs{telegram_tokens,
telegram_chats, …}, notes`. Variants ∈ {`builder`, `built_sample`}.

## 6. IOCs

**None live.** No webhook/token/API endpoint ships with the kit — the
generated output contains placeholders only (per the analysis IOC table: no
indicators recovered). Recoverable-per-campaign values (operator-supplied, do
not block-list blanks): the generated `TOKEN` (Telegram bot token),
`CHAT_ID`, and the `TARGETS` selection. Attribution surface: the kit's
Russian UI strings and the "SoranStiller" module name itself.

## 7. Validation record

From `work/validations/soran-stealer.json`:

* **Target**:
  `work/x/soran-stealer/soran-stealer-zip/Soran Stealer/SoranStillerBuilder.exe`
  — **exit 0, identified: true** (variant `builder`). The real builder binary
  (VMProtect `.fptable` + PyInstaller 6.x / Python 3.12) was fully parsed
  statically: the extractor needed its own **88-byte-cookie CArchive walk**
  (magic + 4 fields + 64-byte pylibname `python312.dll`; TOC consumes exactly
  to the cookie, 989 entries) because grabberkit only handles the classic
  24-byte cookie. Identified via the raw `SoranStiller` TOC entry name (w3)
  plus post-inflation anchors (`ayugramdata`, `Sdelano`, the RU scam-marker
  comment, TOKEN/CHAT_ID/TARGETS template pieces); scaffold constants
  extracted from the marshaled script entry.
* **Victim-artifact path validated on a synthetic fixture** built per the
  byte-verified generated template — token + chat IOC recovered.
* **Negative control**: `cstealer.py` not identified (exit 0,
  identified:false).
* Kit generates no stealing logic — pseudo-builder/scam-grade per the
  analysis, noted in the record.

## 8. Limitations & known gaps

1. **The kit is a scam-grade pseudo-builder** — the generated `stealer.py`
   contains no malware logic; any genuine "Soran Stealer" sample in the wild
   would be buyer-written code around the TOKEN/CHAT_ID/TARGETS scaffold. The
   suite/extractor detect the *builder* reliably; victim-side detection
   depends on the scaffold regexes surviving the buyer's code.
2. **VMProtect layer not unpacked** — not needed for extraction (bootloader
   and CArchive are outside the virtualized code), but any payload hidden
   inside virtualized code sections would be invisible.
3. **Raw-byte YARA is single-anchor** — the semantic anchors are zlib-
   compressed, so the shipped identify rule keys on the `SoranStiller` TOC
   name alone; a renamed TOC entry (a rebrand) drops to the post-extraction
   support tier (2-of-3: `Sdelano…`, RU comment, `ayugramdata`).
4. **No builder↔stub versioning** — one snapshot only; nothing is known
   about other Soran releases.
5. No buyer-facing README/panel material exists to corroborate sale-channel
   provenance; "reseller scam" classification is the analysis's assessment
   (high confidence, anchored on the byte-verified generated output), not a
   documented claim from the kit.
