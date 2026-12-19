# Dark-Stealer V1.2 — family reference

Dark-Stealer V1.2 is a Python 3.13 "400+ Powerful Features. Unmatched
Stealth" stealer kit — browser data, crypto wallets, messenger sessions,
Telegram alerts — shipped as a single **49.9 MB PyInstaller onefile GUI
tool** (PySide6/Qt6, qtawesome, pycryptodome) whose main script
(`ailurophilepy_prepared`) is protected with **PyArmor BCC** (runtime
`pyarmor_runtime_000000`, `payload.enc` data member). Per the kit README
the operator supplies a **Telegram Bot Token + Chat ID**; both live inside
the PyArmor-encrypted script and are **not statically extractable** (PyArmor
custom VM — no plaintext webhook/token/URL exists anywhere in the binary;
verified 0 raw hits). The extractor therefore performs family
identification via the unique CArchive TOC script name plus TOC/main-entry
verification, and reports the config location as a best-effort note only.
This is the documented LOW-confidence family of the batch.

## 1. Family overview

* **Lineage**: standalone marketed kit ("Dark-Stealer V 1.2" feature list);
  no sale thread/contact in corpus beyond the feature marketing text.
* **Versions covered**: V1.2 (only this one GUI exe in corpus; no stub
  binary shipped).
* **Language/runtime**: Python 3.13 (`python313.dll`, PYZ magic `f30d0d0a`,
  CPython 3.13) + PySide6/Qt6 GUI, packaged with **PyInstaller**
  (CArchive cookie `MEI\x0c\x0b\x0a\x0b\x0e`), main script protected with
  **PyArmor (BCC mode)**.
* **Packer**: PyInstaller + PyArmor (`pyarmor_runtime_000000` runtime pyd,
  `payload.enc` entry).
* **Components inventory** (under
  `work/x/darkstealer/dark-stealer-v1-2-zip/Dark-Stealer V1.2/`):

| component | path | size | sha256 |
|---|---|---|---|
| GUI executable (PyInstaller onefile) | `Dark-Stealer V 1.2.exe` | 49 940 673 | `22a5e3aad4d459961771790bba30aece7a4078deed529a6ae7189f32682f4e13` |
| README | `README.txt` (setup: TG token + chat id) | 36 | — |
| feature list | `V1.2.txt` | ~4 KB | — |
| deps | `requirements.txt` (requests, pycryptodome, PySide6, qtawesome, pyinstaller, websocket-client, python-docx/openpyxl/pptx/pypdf/reportlab…) | — | — |
| icon | `app_icon.ico` | — | — |

CArchive (parsed statically): 245 TOC entries, archive start 0x86c00;
scripts: `pyiboot01_bootstrap`, `pyi_rth_inspect`, `pyi_rth_pyside6`,
**`ailurophilepy_prepared`** (main, PyArmor-protected); `PYZ.pyz` (189
pure-Python stdlib modules, no stealer modules); binary deps `Crypto\*`
(pycryptodome), PySide6/Qt6, qtawesome fonts,
`pyarmor_runtime_000000\pyarmor_runtime.pyd`, `payload.enc` entry.

## 2. Kit provenance

Ultimate-Stealer-Collection kit entry: the single GUI exe + README +
feature list + requirements + icon. The README describes the operational
model: install Python 3.11, `pip install -r requirements.txt`, provide
"Telegram Bot Token : / Chat ID :". `V1.2.txt` is pure feature marketing
("400+ Powerful Features. Unmatched Stealth"). No authored
YARA/writeup/extractor shipped — identification anchors and the
CArchive-parsing extractor were re-derived by fresh static analysis (TOC
parse, main-entry zlib-inflate and PyArmor-marker verification all
executed and byte-verified against the real 49.9 MB exe).

## 3. Technical analysis

### Config storage

Per README the operator supplies **Telegram Bot Token** and **Chat ID**.
Where they are stored is inside the PyArmor-obfuscated main script
(`ailurophilepy_prepared` — BCC `payload.enc`): **not statically
extractable** (PyArmor VM). Verified: `https://discord`,
`api.telegram`, `webhook`, `bot_token`, `chat_id` — **0 raw hits in the
whole 49.9 MB binary**. No stub binary exists in corpus; if the tool builds
a victim binary, that mechanism is also inside the PyArmor payload
(unverified — the README's "install Python 3.11 + requirements" hint
suggests this exe may be an operator panel/builder with the stub compiled
on the operator machine).

### Crypto

* **PyArmor (BCC mode)**: main script body encrypted; runtime
  `pyarmor_runtime.pyd` (640 000 bytes uncompressed) carries strings
  `pyarmor-vax-000000`, `__pyarmor__`, `PYARMOR_RKEY`, "Load pyarmor
  obfuscated module", license checks ("this license key is expired",
  "missing license key to run the script") — standard PyArmor commercial
  protection. **No key material recoverable statically; no
  decrypt-and-run test possible.**
* pycryptodome is bundled (`Crypto\Cipher\_raw_aes.pyd` etc.) —
  stealer-side crypto is pycryptodome, algorithm/key unknown (inside the
  PyArmor payload).

### Verified static chain

```
PE ─► PyInstaller CArchive cookie (MEI\x0c\x0b\x0a\x0b\x0e)
   ─► TOC parse (245 entries; 64-byte-cookie, TOC-before-cookie layout)
   ─► entry 'ailurophilepy_prepared' (pos 23973, clen 33074)
   ─► zlib-inflate = 33 067 bytes: marshal header + __pyarmor__ / PY000000
   ─► entry 'pyarmor_runtime_000000\pyarmor_runtime.pyd' (pos 41606841, 640 000 B)
   ─► entry 'payload.enc' (137 728 B)
   ─► PYZ.pyz (pos 47702348; 189 stdlib modules; magic f30d0d0a = CPython 3.13)
```

## 4. YARA suite — `rules/darkstealer_suite.yar`

Two rules (the identify rule is not PE-guarded — it fires on the CArchive
script name wherever it appears):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `Darkstealer_Suite` | 3 | high | `ailurophilepy_prepared` (ascii) — the unique PyInstaller TOC main-script name |
| `Darkstealer_Suite_Support` | 1 | low | 2-of-3: `ailurophile`, `pyarmor_runtime_000000`, `PY000000` |

Anchor table (analysis anchors.json):

| anchor | kind | context | weight |
|---|---|---|---|
| `ailurophilepy_prepared` | string | PyInstaller CArchive TOC main-script name (PyArmor-protected payload) | 3 — unique; present in every V1.2 build (tool and, if the name is preserved, built outputs) |
| `ailurophile` | string | TOC script-name substring | 2 |
| `pyarmor_runtime_000000` | string | TOC entry name of the PyArmor runtime | 1 — **supporting only** (PyArmor-generic) |
| `PY000000` (+ `__pyarmor__`) | string | PyArmor BCC marker pair in the obfuscated script head | 1 — **supporting only** (PyArmor-generic) |
| structural combo: PyInstaller CArchive + python313.dll + PySide6 bundle | structural | identifies this exact packaging | 2 (corroboration) |

**Lineage notes.** `work/demotion_log.json` has **no darkstealer entry**,
but the shipped suite header quarantines the two PyArmor-generic anchors
(`pyarmor_runtime_000000`, `PY000000`) as NOT family-exclusive — PyArmor
is a public protector used by unrelated malware. The FP matrix records
exactly this effect as a **cross-family fire**: `Darkstealer_Suite_Support`
(weight 1) fires on
`x/doofi-stealer/doofistealer-v3-0-zip/DoofiStealer v3.0/DoofiStealer v3.0.exe`
— a PyArmor-protected Python build of a different family (DoofiStealer v3;
see `docs/families/DoofiStealer.md`) that shares the PyArmor runtime
markers. The identify rule (`ailurophilepy_prepared`) has zero
cross-family fires. On our own sample, the generic
`SalatStealer_Stage_PyInstaller_Dropper` stage rule also fires (fires on
any PyInstaller dropper — expected, correct context). Analysis FP scans
(`_w1b/fpcheck.py`) over the blackguard/destiny/vulturi/worldwind corpora:
`ailurophilepy_prepared`, `ailurophile`, `payload.enc` = zero hits.

## 5. Extractor — `toolsrc/darkstealerextractor` (binary: `extractors/Darkstealer`)

```
Usage:   extractors/Darkstealer <sample-path>
Output:  [DarkStealer] progress lines on stdout
         DarkStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib (`encoding/binary`, `bytes/zlib` via grabberkit) +
`toolsrc/grabberkit`. Static parse only, never executed, no network, no
writes outside the CWD JSON artifact. Per the analysis pseudocode:
identification + TOC parsing + best-effort config note **only** — config
extraction is impossible statically and the extractor does not pretend
otherwise.

* **Identification gate**: PE → robust PyInstaller CArchive locator
  (64-byte cookie, TOC-before-cookie method); looks for the TOC entry
  `ailurophilepy_prepared` (weight 3) OR the `ailurophile` substring
  corroborated by the PyArmor members (`pyarmor_runtime_000000*` entry or
  `payload.enc` entry). Miss → `identified:false`, exit 0.
* **On identification** (variant `gui_tool`): components
  `stub` ("Dark-Stealer main script 'ailurophilepy_prepared'
  (PyArmor BCC-protected)"), `runtime`
  (`pyarmor_runtime_000000\pyarmor_runtime.pyd`, uncompressed size), and
  `payload` (`payload.enc`, size). The main entry is zlib-inflated and the
  `__pyarmor__`/`PY000000` markers verified in the inflated bytes —
  emitted as the crypto block ("PyArmor BCC (custom VM)", "no key material
  recoverable statically").
* **Config fields are declared but explicitly marked**: `tg_token` and
  `tg_chat_id` = "inside PyArmor BCC-encrypted 'ailurophilepy_prepared'
  (not statically extractable)". ConfigNotes: config extraction impossible
  statically; README documents TG token + chat id; 0 plaintext hits.
* Notes field: PyInstaller onefile, python version, TOC entry count, PYZ
  archive count, PySide6/Qt6 GUI bundle with pycryptodome; low-confidence
  family (config vector not byte-verified).

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}],
config{fields{tg_token,tg_chat_id}}, config_notes, crypto[{scheme,
notes}], notes`.

Worked example (validation target): 245-entry CArchive (python 313);
identified via `ailurophilepy_prepared` +
`pyarmor_runtime_000000\pyarmor_runtime.pyd` (640 000 B) + `payload.enc`
(137 728 B); main entry inflated to 33 067 bytes with `__pyarmor__` /
`PY000000` markers verified — all byte values match the analysis.

## 6. IOCs

**None recovered** — no live URLs/tokens/wallets exist in the binary or the
kit text (the feature list is marketing only; the README mentions no
infrastructure). The only family-specific observable is the packaging
itself: the unique TOC script name `ailurophilepy_prepared`, the
PyArmor runtime entry, and the Qt6/PySide6/python313 bundle shape.

## 7. Validation record

`work/validations/darkstealer.json`:

* **Target**:
  `work/x/darkstealer/dark-stealer-v1-2-zip/Dark-Stealer V1.2/Dark-Stealer V 1.2.exe`
* **Exit 0, identified: true** — the real 49.9 MB GUI exe; CArchive
  parsed (245 entries, python 313, 64-byte-cookie TOC-before-cookie
  method); identified via the unique TOC script name
  `ailurophilepy_prepared` + `pyarmor_runtime_000000\pyarmor_runtime.pyd`
  (640 000 B) + `payload.enc` (137 728 B); main entry zlib-inflated
  (33 067 bytes) with `__pyarmor__`/`PY000000` markers verified — all
  byte values match the analysis.
* Config keys are the documented non-extractable fields (`tg_token`,
  `tg_chat_id` — inside the PyArmor BCC payload).
* Negative controls: `Soul Stealer.exe` and `BLX Stub.exe` **not
  identified** (correct negatives — other PyInstaller families without
  the ailurophile markers). Suite matrix: `Darkstealer_Suite` +
  `Darkstealer_Suite_Support` fire on the family exe (TP) plus the
  generic `SalatStealer_Stage_PyInstaller_Dropper` (PyInstaller-generic
  stage rule, expected); the single cross-family fire is the weight-1
  support rule on DoofiStealer v3.0.exe (§4).

## 8. Limitations & known gaps

1. **Config extraction impossible statically** — the Telegram token /
   chat id live inside the PyArmor BCC custom-VM payload; recovering them
   would require reimplementing the PyArmor VM (out of scope). The
   extractor deliberately reports "not statically extractable" rather
   than guessing.
2. **Builder-vs-stealer role unresolved** — whether this exe is the
   builder/operator panel or the final stealer is unknown; how a victim
   build is produced (and whether it preserves the
   `ailurophilepy_prepared` script name) is unverified — no stub in
   corpus.
3. **No behavioral indicators** — icon/mutex/behavioral IOCs are all
   inside the encrypted payload; the family has zero recoverable IOCs.
4. **PyArmor-shared ceiling** — identification relies on a single
   weight-3 string (the TOC script name). A renamed build (PyArmor
   re-serialization regenerates the script name only if the operator
   renames the source file) would drop to the weight-1 support rule,
   which also fires on unrelated PyArmor malware (e.g. DoofiStealer v3,
   §4) — i.e., effectively unidentifiable.
5. Confidence LOW (anchors.json): the config vector was never
   byte-verified because nothing is extractable; only the packaging layer
   is proven.
