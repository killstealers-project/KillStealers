# DoofiStealer v3.0 — family reference

DoofiStealer v3.0 ("2026" release per README) is a Python Discord/browser
stealer **builder** distributed as an already-built kit: a Python 3.12 /
PyInstaller onefile bundle with a Tkinter sidebar GUI, whose main module
(`DoofiStealer v3.py`) is **PyArmor-obfuscated** — builder logic and UI
config are not statically recoverable (documented limitation). The kit's
notable component is `_internal/obf.exe`, a **native Rust x64 crypter**
(PDB `file_encrypter.pdb`, built by Windows user **DohanyZoe**) that
AES-256-GCM-encrypts any input file and emits a self-decrypting Rust
dropper (`output.exe`) with the base64 key/nonce/ciphertext triple baked
into generated `main.rs`. Per README the builder produces an unencrypted
PyInstaller stub in `dist/` and obf.exe wraps it. The extractor identifies
the builder (via the unique PyInstaller TOC entry name), the crypter tool,
and implements the crypter-dropper decrypt chain (fixture-validated);
README credits "the team of UnknownExploit", kit GitHub
`github.com/elusiiive/DoofiStealer`.

## 1. Family overview

* **Lineage**: "team of UnknownExploit" credit; kit distributed via
  GitHub (`elusiiive/DoofiStealer`). No stub/victim binary ships in the
  corpus — the `dist/` output is generated at builder runtime.
* **Versions covered**: v3.0 (only release in corpus).
* **Language/runtime**: builder = Python 3.12 / PyInstaller onefile bundle
  with `_internal` tree (Tkinter GUI — `_tkinter.pyd`, `_tcl_data`,
  `doofi_sidebar.png`, customtkinter-style sidebar UI); deps:
  pythonforwindows, requests, pycryptodome, PIL, numpy, yaml, cffi.
  Crypter = native Rust x64.
* **Protection**: main module **PyArmor**-obfuscated (`__pyarmor__`,
  `PY000000`, `pyarmor_runtime_000000/pyarmor_runtime.pyd`).
* **Crypter**: `obf.exe` encrypts the input with **AES-256-GCM** (crates
  `aes-gcm 0.10`, `base64 0.21`), writes `output/src/main.rs` +
  `output/Cargo.toml` (`[package] name = "decryptor"`) containing
  `r#"…"#` raw strings with base64 key/nonce/ciphertext, runs
  `cargo build --release` and copies
  `output/target/release/decryptor.exe` → `output.exe` ("[+]
  Self-extracting EXE created as output.exe").
* **Actor hints**: README credits "the team of UnknownExploit"; obf.exe
  leaks the crypter author's build path `C:\Users\DohanyZoe\.cargo`.
* **Components inventory** (under
  `work/x/doofi-stealer/doofistealer-v3-0-zip/DoofiStealer v3.0/`):

| role | path | size | sha256 |
|---|---|---|---|
| builder (PyInstaller+PyArmor) | `DoofiStealer v3.0.exe` | 7 380 510 | `a8bf8faaf8a2a81b052a89c5a7843bf23f253ba0aec49cb8cba150962790f085` |
| crypter | `_internal/obf.exe` (Rust x64) | 320 512 | `1bd6aa7bb06c9a42a14f705e3c12796895d48587b8f879d224c5941ce3e84549` |
| UI asset | `_internal/doofi_sidebar.png` | 566 627 | `9a014bc299b56e6d3b0255db56a290b1c28559ea401905bb988bfcabbb26eac0` |
| pyarmor runtime | `_internal/pyarmor_runtime_000000/pyarmor_runtime.pyd` | — | — |
| deps | `_internal/` (numpy, PIL, Crypto, yaml, cffi, python312 runtime) | ~72 MB | — |
| docs | `README.txt`, `setup.bat` (`pip install -r _internal\requirements.txt`) | — | — |

Builder CArchive (statically parsed, `analysis/_w1c/pyinst.py`): cookie at
file offset **0x709DC6**, pkglen 7 037 470, TOC 656 B, Python 3.12;
entries: `struct`, `pyimod01…04`, `pyiboot01_bootstrap`, `pyi_rth_*`,
main script **`DoofiStealer v3.0`** (33 202 B zlib), `PYZ.pyz` (810
stdlib+lib modules — no custom doofi modules), `pyi-contents-directory
_internal`.

## 2. Kit provenance

Ultimate-Stealer-Collection kit entry: the already-built builder +
`_internal` tree + README + setup.bat. Provenance evidence: README
credits ("team of UnknownExploit"), the GitHub link
(`https://github.com/elusiiive/DoofiStealer`), and the Rust crypter's PDB
path leaking the build-machine username (`C:\Users\DohanyZoe\.cargo`).
Timeline note: obf.exe was compiled **2025-07-14** (timestamp 1752541121)
while the README claims a "2026" release — a recompiled crypter inside an
older kit. No authored YARA/writeup/extractor shipped — anchors and the
extractor's four legs were re-derived by fresh static analysis; the
CArchive parse of the real builder is byte-verified, the crypter
algorithm is verified from the embedded template source, and the dropper
chain is fixture-validated (§7).

## 3. Technical analysis

### Config storage

* **Builder internal config: NOT RECOVERABLE** — the entire
  `DoofiStealer v3.py` is PyArmor-encrypted (byte-verified: the extracted
  pyc contains only the `__pyarmor__` bootstrap, `PY000000` marker,
  `pyarmor_runtime_000000`, `__name__`, `__file__`, `DoofiStealer v3.py`,
  `<module>` + encrypted blobs).
* **Shipped stub (inferred, unverified — no stub sample in corpus):** the
  builder is a PyInstaller-based generator (README `/dist` output).
  Expected layout = PyInstaller exe whose main-script pyc `co_consts`
  carry the webhook/options in plaintext (PyArmor is applied to the
  builder only; nothing indicates the stub is also armored).
* **Crypter output (`output.exe`):** config = the embedded `r#"base64"#`
  triple — key (32 B), nonce (12 B), ciphertext (AES-256-GCM over the
  payload file). Recoverable statically from the generated Rust binary
  (all three values are baked in).

### Crypto

| item | algo | key material | status |
|---|---|---|---|
| builder code | PyArmor 8 (per-function AES obfuscation) | runtime keys in `pyarmor_runtime.pyd` | **not decryptable statically** (documented) |
| obf.exe → output.exe payload | AES-256-GCM (Rust `aes-gcm 0.10` crate), tag-appended | random 32-byte key + 12-byte nonce per build, embedded base64 in the generated `main.rs` | algorithm verified from the embedded template source; **no decrypt-run on a real output.exe possible** (no sample in corpus) — the extractor's chain is fixture-validated |

Honesty note from the analysis: the only in-corpus crypto is the PyArmor
layer (not statically verifiable) and the crypter template (no shipped
sample to decrypt) — both are reported as unverified-by-run.

### Build pipeline (inferred from README + obf.exe internals)

```
operator GUI (PyArmor-encrypted) ──▶ dist/ plain PyInstaller stub (unencrypted)
dist/ stub ──obf.exe──▶ output/src/main.rs + Cargo.toml ──cargo build──▶ output.exe
                (AES-256-GCM key/nonce/ct triple embedded as r#"…"# raw strings)
victim: output.exe (Rust dropper) ──self-decrypt──▶ inner PyInstaller stub
```

## 4. YARA suite — `rules/doofistealer_suite.yar`

Two rules (identify rule not PE-guarded — anchors appear in PEs and kit
text):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `DoofiStealer_Suite` | 3 | high | `DoofiStealer v3.0` ∨ `[+] Self-extracting EXE created as output.exe` ∨ `file_encrypter.pdb` ∨ `DohanyZoe` |
| `DoofiStealer_Suite_Support` | 1 | low | 2-of-4: `elusiiive`, `UnknownExploit`, PNG-header hex `{89 50 4e 47 … e1}` (doofi_sidebar.png, 440×893 RGBA), `__pyarmor__` |

Anchor table (analysis anchors.json):

| anchor | kind | context | weight |
|---|---|---|---|
| `DoofiStealer v3.0` | string | PyInstaller CArchive TOC entry name (raw bytes @0x709D48) | 3 — family-exclusive in the whole corpus |
| `[+] Self-extracting EXE created as output.exe` | string | obf.exe crypter success message (@0x3B058) | 3 |
| `file_encrypter.pdb` | string | PDB name of the Rust crypter (@0x4320C region) | 3 |
| `DohanyZoe` | string | crypter build-machine user (`C:\Users\DohanyZoe\.cargo` paths) | 3 — crypter-author opsec leak |
| `elusiiive` | string | kit GitHub author | 2 |
| `UnknownExploit` | string | team credited in README | 2 |
| doofi_sidebar.png header hex `{89 50 4e 47 … e1}` | hex | builder sidebar asset (566 627 B, sha256 `9a014bc2…`, 440×893 RGBA) | 2 |
| `__pyarmor__` (+ `PY000000`, `pyarmor_runtime_000000`) | string | PyArmor bootstrap markers | 1 — **supporting only** (any armored Python kit) |

**Lineage notes.** `work/demotion_log.json` has **no doofi entry** — no
anchors were demoted — but the suite header quarantines `__pyarmor__` as
NOT family-exclusive (PyArmor is a public protector; note the mirror
effect: `Darkstealer_Suite_Support` fires on our builder exe — §4 of
`docs/families/Darkstealer.md`). FP matrix: `DoofiStealer_Suite` fires on
the 3 family files (builder exe, `_internal/obf.exe`, `README.txt`) —
**zero outgoing cross-family fires**. Incoming fires recorded on *our*
corpus: `Darkstealer_Suite_Support` (weight 1, shared PyArmor markers) on
the builder exe, and `AuraStealer_Morphed_Code_Heuristic` on the
third-party `_internal/PIL/_avif…pyd` and
`numpy/_core/_multiarray_umath…pyd` (a generic morphed-code heuristic
tripping on vendor libraries — correct-negative context). Whole-corpus
`rg` FP check (17k files): every anchor 0 hits outside the family.

## 5. Extractor — `toolsrc/doofistealerextractor` (binary: `extractors/DoofiStealer`)

```
Usage:   extractors/DoofiStealer <sample-path>
Output:  [DoofiStealer] progress lines on stdout
         DoofiStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit` (PyInstaller CArchive reader, AES-GCM).
Static parse only, never executed, no network, no writes outside the CWD
JSON artifact. Identification uses only family-specific anchors; generic
PyArmor/PyInstaller markers carry weight 1 and never identify alone. Four
legs (per the analysis §5):

1. **Builder leg** (`reportBuilder`, variant `builder`): robust CArchive
   parse handling both the classic 24-byte cookie **and the newer 88-byte
   pylibname cookie**; the TOC entry name `DoofiStealer v*` is the
   weight-3 anchor; reports the PyArmor boundary (builder config
   unrecoverable) + best-effort webhook scan of the inflated entries/PYZ
   modules.
2. **Stub leg** (`reportStub`, variant `built_sample`): a PyInstaller
   archive whose inflated pyc constants contain doofi markers
   (`hasDoofiMarker`) + webhook regex hits — the victim-build layout.
   `scanEntriesForConfig` regexes
   `https?://discord(app)?.com/api/webhooks/\d+/[\w-]{40,}` over
   decompressed entry bytes and PYZ module code objects.
3. **Crypter-tool leg** (`handleNative` → `crypter_tool`): the w3 anchors
   `"[+] Self-extracting EXE created as output.exe"`,
   `file_encrypter.pdb`, `DohanyZoe` (score 9).
4. **Crypter-dropper leg** (`tryCrypterDropper`, variant
   `crypter_dropper`): finds the three long base64 runs; the two
   shortest decode to the 32-byte key / 12-byte nonce, the longest = the
   AES-256-GCM ciphertext (tag appended); decrypts → inner PyInstaller
   stub → re-enters leg 2 (doofi markers + webhook field, key/iv reported
   in the crypto block).

Plus `handleText` (variant `kit_docs`) for README.txt-style inputs
(elusiiive + UnknownExploit IOCs).

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{},
placeholders[]}, config_notes, crypto[{scheme,key_hex,iv_hex,notes}],
iocs{…}, notes`. Variants ∈ {`builder`, `built_sample`, `crypter_tool`,
`crypter_dropper`, `kit_docs`}.

## 6. IOCs

No webhooks/tokens in corpus (builder UI state is PyArmor-encrypted; no
built stub):

| kind | value | source file |
|---|---|---|
| infra | `https://github.com/elusiiive/DoofiStealer` | README.txt |
| author-credit | "team of UnknownExploit" | README.txt |
| opsec | Rust dev path `C:\Users\DohanyZoe\.cargo` (crypter author's username) | obf.exe |
| crypter artifacts | `file_encrypter.pdb`, `[+] Self-extracting EXE created as output.exe`, `output/target/release/decryptor.exe` flow | obf.exe |

## 7. Validation record

`work/validations/doofi-stealer.json` (RETRY, revalidated fresh; `go
build` + `go vet` clean):

* **Target**:
  `work/x/doofi-stealer/doofistealer-v3-0-zip/DoofiStealer v3.0/DoofiStealer v3.0.exe`
* **Exit 0, identified: true** — variant `builder` via the robust
  CArchive parse (14 entries, python 312, TOC entry `DoofiStealer v3.0`;
  the 88-byte pylibname cookie handled), with the documented PyArmor
  non-recoverability note.
* Real corpus coverage from the record: `_internal/obf.exe` →
  `crypter_tool` (weight-3 anchors `[+] Self-extracting EXE…` +
  `file_encrypter.pdb` + `DohanyZoe`, score 9); `README.txt` → `kit_docs`
  (elusiiive + UnknownExploit IOCs).
* **Crypter-dropper vector validated on the regenerated synthetic
  `work/fix/doofi-stealer/output_dropper_fixture.exe`**: b64
  key/nonce/ct triple → AES-256-GCM (tag-appended) → 858-byte inner
  PyInstaller stub → doofi markers + webhook field + key/iv reported in
  the crypto block.
* Negative control: necro fixture PE → `identified:false`, exit 0. No real
  stub/output.exe exists in the corpus (per analysis).
* Suite matrix: both rules fire only on the 3 family files; the only
  incoming cross-family fires are the weight-1
  `Darkstealer_Suite_Support` (shared PyArmor) and the generic Aura
  heuristic on vendor pyds (§4).

## 8. Limitations & known gaps

1. **Builder UI fields/config semantics unrecoverable** — PyArmor; the
   webhook/options layout of the builder is unknown (presumed
   webhook + build options).
2. **Whether the generated stub is also PyArmor-protected is inference**
   — the README implies a plain `/dist` output, but no stub sample exists
   to confirm; if armored, stub-leg scanning would fail.
3. **No victim-side sample at all** — neither a `dist/` stub nor a real
   `output.exe` is in the corpus; both extraction legs are
   fixture-validated only.
4. **obf.exe is a general-purpose crypter** — it could be reused by
   other kits; a crypter-only match (without a DoofiStealer string) must
   be treated as a generic AES-256-GCM crypter generator, not this
   family (the analysis and the extractor both enforce Doofi markers for
   identification).
5. **Timeline mismatch**: obf.exe compiled 2025-07-14 vs README's "2026"
   claim — the crypter was recompiled inside an older kit; version
   lineage between Doofi releases is unknown.
6. Confidence MEDIUM (anchors.json): strong family-exclusive anchors, but
   the config-extraction vector is inferred, not decrypt-verified on real
   output.
