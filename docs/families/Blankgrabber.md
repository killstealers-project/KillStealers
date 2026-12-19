# Blank Grabber — family reference

Blank Grabber is the **open-source Python grabber by GitHub user Blank-c**
(`github.com/Blank-c/Blank-Grabber`; project retired Aug 2023, continuation
fork `f4kedre4lity/Blank-Grabber` by noahmajors) — the trunk of an entire
family tree of rebrands (Amnesia, Kayzo, Rose, Tornado/Soul, Viro corpora
share its machinery). This corpus copy is the post-02/08/2023 tip: a
tkinter/customtkinter builder GUI that injects a `Settings` class into the
stub source (`%placeholders%`), wraps it in the author's own **BlankOBF**
obfuscator (marshal → 4-way base64/rot13/reverse split → lzma), encrypts
the result as `blank.aes` = reversed-zlib(AES-256-GCM(zip(stub-o.pyc)))
with per-build random key/iv embedded base64 in the loader, and packs a
PyInstaller onefile with post-build byte patches (`PyInstaller:`→
`PyInstallem:`, `pyi-runtime-tmpdir`→`bye-runtime-tmpdir`), entry-point
name scrubbing, sigthief cert cloning, optional UPX and zero-pumping.
**A cracked WinRAR (`rar.exe` + `rarreg.key` "Stealer License",
UID `e7ae0ee11c8703113d95`) ships inside every build.** The KillStealers
extractor unwraps the CArchive → loader key/iv → reversed-zlib-GCM chain →
`stub-o.pyc`, and the YARA suite deliberately identifies the *lineage*
(weight 2), because the shipped-build markers are shared by every
derivative.

## 1. Family overview

* **Lineage / actor:** open-source by Blank-c; README credits + a live
  update-hash GitHub workflow; continuation fork by noahmajors.
* **Version:** post-02/08/2023 tip (changelog latest entry 02/08/2023:
  bound-file encryption switched to "Reversed Zlib"; default archive
  password `blank123`).
* **Language / runtime:** Python 3.10+ stub, PyInstaller `--onefile`
  (bootloader may be gcc-recompiled). Builder GUI tkinter/customtkinter.
* **Packers/obfuscators (builder chain):** BlankOBF, junk-class generator,
  sigthief certificate cloning, bundled `upx.exe`, post-build byte
  patches, pump-with-zeros, entry-point randomization (`loader-o` →
  `\x00`+random same length).
* **Exfil C2:** Discord webhook (mode 0) or Telegram `token$chat_id`
  (mode 1); overflow upload to gofile.io / anonfiles (`stub.py:1591-1607`).
* **Corpus:** source-only (no prebuilt victim binary of the Blank-c brand
  itself) — but a real shipped build of the lineage (Soul Stealer, from
  the tornado corpus) validates the extraction chain end-to-end (§7).

Components (corpus `work/x/source-codes/blank-grabber-main-zip/
Blank-Grabber-main/`):

| Component | Path | Role | sha256 |
|---|---|---|---|
| Builder GUI | `Blank Grabber/gui.py` (902 lines) | customtkinter builder; writes config.json, invokes run.bat | `2541224e02dea793417cb301ee3de7097641b376df779041ff105cdf79692f1b` |
| Stub template | `Components/stub.py` (1 857 lines) | victim payload source with `%placeholders%` | `7602997372de338fbe45cb16f6bfe6d0c5bb57634ac7cf64e098a709c939d22c` |
| Loader template | `Components/loader.py` (23 lines) | PyInstaller entrypoint; decrypts `blank.aes` | `e7dbfe873c719006f28e6526ef54215d7b7598bce5566734c552dab9f1f487e6` |
| Build orchestrator | `Components/process.py` (205 lines) | config injection + crypto chain | `72f2b7cbcc38b79ce96d12e6fdd9a45874728a1abd49eed00438069ba8006f21` |
| Obfuscator | `Components/BlankOBF.py` | source obfuscation | `73bd45bbbf96aa84a2abf5eef93513126bd3adbbbb5ebd5272776643d99c1fb8` |
| Post-process | `Components/postprocess.py` | byte patches, sigthief, pump, entry rename | (see dir) |
| Bundled tools | `Components/upx.exe` (`a4240ea0…`), `Components/rar.exe` (`90341ac8…`) | packer / archiver shipped in builds | — |
| rarreg.key | `Components/rarreg.key` | cracked WinRAR license "Blank-c / Stealer License" UID `e7ae0ee11c8703113d95` | `58209c8ab4191e834ffe2ecd003fd7a830d3650f0fd1355a74eb8a47c61d4211` |
| Builder run | `Components/run.bat`, `Builder.bat` | PyInstaller command line | — |
| Config sample | `Components/config.json` | builder session settings (GUI persistence) | — |

## 2. Kit provenance

Ultimate-Stealer-Collection batch: the full open-source tree
(`blank-grabber-main-zip`, GitHub-mirror layout) including README
(features, requirements, project-status letter with the retirement + fork
pointer), `changelog.md` (full version history), and the
`.github/workflows/update-hash.yml` that auto-updates `Extras/hash` for
the builder integrity check. Credits inside source: BlankOBF
(`github.com/Blank-c/BlankOBF`), sigthief (Colin Morgan), rarreg.key
"Blank-c / Stealer License". The kit is public/retired rather than market
cracked-ware, but the bundled cracked WinRAR key is itself contraband —
TLP:AMBER handling per the suite header. No kit-authored YARA/writeup/
extractor existed for the corpus; deliverables re-derived by fresh static
analysis with an executed crypto round-trip
(`work/analysis/_w2b/blank_crypto_check.py`).

## 3. Technical analysis

### Config storage — two stages inside the shipped exe

1. **Stage A (entry loader):** PyInstaller onefile; entry script is
   `loader-o.py` (compiled pyc inside CArchive). Its constants embed
   `base64(AES-256-GCM key)` (44 chars) and `base64(12-byte IV)` (24
   chars), the data-file name `blank.aes` and module name `stub-o`
   (`loader.py:5-9`).
2. **Stage B (encrypted payload):** PyInstaller data member **`blank.aes`**
   = `zlib.compress(AES-256-GCM(zip(stub-o.pyc)))[::-1]`
   (`process.py:183-192`) — deflate then **full byte-reversal**. `stub-o.pyc`
   is the BlankOBF-obfuscated, config-injected stub; its `Settings` class
   (`stub.py:27-57`) holds the operator config.

Config fields (`Settings`, injected by `process.py WriteSettings`):

* `C2` = tuple `(mode, endpoint)` — mode 0 = Discord webhook URL, mode 1 =
  Telegram `"<bot token>$<chat_id>"` (`stub.py:1679-1746`). **Endpoint is
  stored base64-encoded** in source (`process.py EncryptString`:
  `base64.b64decode("<b64>").decode()`).
* `Mutex` (base64), `ArchivePassword` (base64; default `blank123`,
  `stub.py:1581`; `base64("blank123") = YmxhbmsxMjM=`), `PingMe`,
  `Vmprotect`, `Startup`, `Melt`, `UacBypass`, `HideConsole`, `Debug`,
  `RunBoundOnStartup` (bools).
* Capture switches: `CaptureWebcam/Passwords/Cookies/Autofills/History/
  DiscordTokens/Games/WifiPasswords/SystemInfo/Screenshot/Telegram/
  CommonFiles/Wallets`; `FakeError=(bool,(title,message,icon))`,
  `BlockAvSites`, `DiscordInjection`.
* `%injectionbase64encoded%` → base64 of the Discord injection JS whose
  `'%WEBHOOKHEREBASE64ENCODED%'` is replaced with `base64(C2 webhook)`
  (`stub.py:906`, `process.py:58-59`).

Serialization: plain Python source substitution, then BlankOBF wraps the
whole code: `marshal.dumps(compile(code))` → b64 split in 4 parts
(rot13 / plain / reversed / plain) → exec layer → lzma → second wrapper
layer; final pyc zipped into `blank.aes`.

### Crypto chain (verified end-to-end on real bytes)

| Step | Algorithm | Key material |
|---|---|---|
| stub code at rest | AES-256-GCM (`pyaes.AESModeOfOperationGCM`) | key = `os.urandom(32)`, IV = `os.urandom(12)`, both embedded base64 in loader (`process.py:187-198`) |
| container | `zlib.compress(ct)[::-1]` — reversed-zlib | none |
| config strings | base64 only | none |
| bound file | `zlib.compress(content)[::-1]` ("Reversed Zlib", since 23/07/2023) | none |
| browser data | victim-side AES-GCM (Chromium `os_crypt`, DPAPI + AES-GCM v10) | victim DPAPI |
| Discord tokens | local storage `dQw4w9WgXcQ:`-prefixed AES-GCM blobs | DPAPI key |

`_w2b/blank_crypto_check.py` reproduced the exact builder chain on the
real `stub.py` bytes (AES-256-GCM via `cryptography` AESGCM —
byte-compatible with pyaes GCM) and recovered the original zip member
`stub-o.pyc`: roundtrip **PASS**. pyaes GCM quirk: it is CTR-only with no
tag — decryption is the GCM keystream XOR (extractor implements this
directly, see §5).

### Post-build byte patches (`postprocess.py`)

`PyInstaller:` → `PyInstallem:`; `pyi-runtime-tmpdir` →
`bye-runtime-tmpdir`; `pyi-windows-manifest-filename` →
`bye-windows-manifest-filename`; entry-point name scrubbed
(`loader-o` → `\x00`+junk, same length); sigthief cert appended **after**
the 64-byte CArchive cookie (the extractor's TOC-before-cookie walk
accounts for this); pump-with-zeros; optional UPX. Cracked WinRAR
(`rar.exe` + `rarreg.key`) bundled via `--add-data` into every build —
used for log archiving (password `blank123` default).

## 4. YARA suite — `rules/blankgrabber_suite.yar`

**One rule** (v1.0, 2026-12-15, TLP:AMBER) — `Blankgrabber_Suite`,
weight **2**, confidence **medium**, "combined supporting anchors":

| Rule | Weight | Anchors | Condition |
|---|---|---|---|
| `Blankgrabber_Suite` | 2 | `blank.aes`, `PyInstallem:`, `bye-runtime-tmpdir`, `UID=e7ae0ee11c8703113d95`, `Grabbed by Blank Grabber`, `BlankOBF` | 2 of 6 |

Anchor table (from `work/analysis/blankgrabber/anchors.json`; FP scan vs
bloodystealer, blx-stealer, cstealer, crip, bytetools — zero hits on all
8 anchors):

| Anchor | Context | Weight | Exclusivity |
|---|---|---|---|
| `blank.aes` | data-member + loader constant, in every build | 3→1 | **demoted — cross-fires across the lineage tree** |
| `PyInstallem:` | postprocess patch of `PyInstaller:` magic | 3→1 | **demoted** |
| `bye-runtime-tmpdir` (+`bye-windows-manifest-filename`) | postprocess patch | 3→1 | **demoted** |
| `UID=e7ae0ee11c8703113d95` | cracked WinRAR "Stealer License" — strongest IOC-grade anchor | 3→1 | **demoted** |
| `Grabbed by Blank Grabber` | webhook embed footer (`stub.py:1692`) | 2 | unique (post-decrypt / memory rule) |
| `BlankOBF` / `github.com/Blank-c/BlankOBF` | obfuscator credit | 2 | unique |
| `blank123` | default archive password | 1 | weak tie-breaker |
| `stub-o` | zip module name / loader constant | 1 | tie-breaker |

**Lineage notes (the family tree):** `work/demotion_log.json` records four
demoted blankgrabber anchors — `PyInstallem:`,
`UID=e7ae0ee11c8703113d95`, `blank.aes`, `bye-runtime-tmpdir` — because
they cross-fire on every Blank-Grabber derivative. The v0.3 FP matrix
bears this out: `Blankgrabber_Suite` fires on **12 files in five sibling
corpora** — amnesia `postprocess.py`, kayzo `BuilderK.exe` +
`postprocess.py`, rose `post.py`, tornado/Soul-Stealer sources + built
exe, viro `builder.py` — all expected lineage hits (Amnesia is a Blank
derivative; Kayzo/Rose/Tornado/Viro carry the shared Components
machinery). Consequently the shipped rule identifies the **lineage** at
weight 2 / confidence medium rather than the Blank-c brand at weight 3 —
brand-level attribution needs the extractor (§5) or the unique footer/
BlankOBF strings. `dQw4w9WgXcQ` is excluded outright (generic Discord
token locator; present in cstealer).

## 5. Extractor — `toolsrc/blankgrabberextractor`

KillStealers extractor contract: `argv[1]` = sample path;
`[BlankGrabber]` progress lines; `BlankGrabber_extractor_output.json` in
the CWD announced via `KSEXTRACT:JSONFILE:<path>`; exit 0 = ran to
completion (even when `identified:false`), non-zero only for operational
failures.

Extraction chain (from `main.go`):

1. Parse the PyInstaller onefile **CArchive with the TOC-before-cookie
   method** (postprocess appends a stolen Authenticode cert after the
   64-byte cookie, so the classic cookie-relative walk breaks).
2. Locate the `blank.aes` data member; the entry-script name is
   postprocess-scrubbed, so the **loader pyc is identified by its
   constants** (`blank.aes` + `stub-o`; fallback regex for 44/24-char
   base64 literals with `=` padding).
3. From the loader's `co_consts`: the 44-char and 24-char base64 strings
   → AES-256-GCM key (32 B) / IV (12 B).
4. `s = reverse(blank.aes)`; `ct = zlib.decompress(s)`;
   **GCM keystream-XOR decrypt** (pyaes is CTR-only, no tag — implemented
   directly, verified end-to-end on real bytes) → inner zip.
5. Unzip the single member `stub-o.pyc`; unmarshal; peel BlankOBF layers
   (lzma → b64 4-way rot13/plain/reversed/plain → marshal) — **lzma is out
   of Go stdlib scope**; the boundary is documented (see §8).
6. From the stub code object's `Settings` constants: `C2` tuple →
   base64-decode the endpoint (webhook URL or `token$chat_id`);
   `Mutex` / `ArchivePassword` likewise; also dump the `rarreg.key`
   member (WinRAR UID `e7ae0ee11c8703113d95`) and the reversed-zlib
   bound file if present.

Source-side inputs (`.py` tree) identify via the unique anchors and parse
the 31 `Settings` placeholders (variant `unbuilt_stub`). JSON output
shape: shared `grabberkit.Report` — `tool, version, input{path,size,
sha256}, family, identified, components[], config{fields — ~31 keys},
iocs{other}, artifacts[], notes`. Static parsing only; never executed; no
network; no writes outside the CWD JSON.

## 6. IOCs

No live operator webhook/TG token exists in the corpus (source-only).
Builder-side IOC artifacts:

| IOC | Kind | Source |
|---|---|---|
| `https://raw.githubusercontent.com/Blank-c/Discord-Injection-BG/main/injection-obfuscated.js` | build-time injection-JS fetch (webhook substitution) | `process.py:20` (InjectionURL) |
| `https://raw.githubusercontent.com/Blank-c/Blank-Grabber/main/Blank%20Grabber/Extras/hash` | update-hash check | `gui.py:70` |
| RAR registration UID `e7ae0ee11c8703113d95` — "Blank-c / Stealer License", `rarreg.key` sha256 `58209c8ab4191e834ffe2ecd003fd7a830d3650f0fd1355a74eb8a47c61d4211` | cracked WinRAR license **packed into every build** | `Components/rarreg.key` |
| `api.gofile.io` / `api.anonfiles.com` | overflow upload hosts | `stub.py:1591-1607` |
| `blank123` | default log-archive password | `stub.py:1581`, changelog |
| `Grabbed by Blank Grabber` | webhook embed footer (every report) | `stub.py:1692` |

Per-build operator-controlled values (do not block-list blanks): C2
endpoint (webhook or `token$chat_id`), mutex, archive password, ~30
toggles, bound file.

## 7. Validation record

From `work/validations/blankgrabber.json` — target is a **real shipped
Blank-Grabber-lineage build** (Soul Stealer rebrand, from the tornado
corpus: `Tornado Stealer/Similar , Rebrands , Skids/Soul Stealer/Components/
process/index/Index2/index1/index1/Soul Stealer.exe`):

* **Result:** exit 0, `identified: true`; the CArchive parsed with the
  TOC-before-cookie method; loader located by constants despite the
  scrubbed entry name; **AES-256-GCM key/iv recovered from the loader's
  base64 constants (key `0370d6f6…`, iv `86c9ded6…` — matching the
  wave-4b analysis byte-for-byte)**; the `blank.aes` reversed-zlib-GCM
  chain decrypted to the inner zip and `stub-o.pyc` (104 997 B) recovered;
  `rarreg.key` component + IOC emitted. Config keys: the full ~31-field
  Settings contract (validated on `stub.py`).
* **Known boundary:** config literals inside `stub-o.pyc` are
  BlankOBF-layered — the **lzma layer is out of Go stdlib scope**; the
  source-side contract was validated on the family corpus
  (`stub.py` `unbuilt_stub` with 31 placeholders; `loader.py`,
  `postprocess.py`, `BlankOBF.py`, `rarreg.key` identified).
* **Negative control:** berserk `Berserk.py` fed to the extractor —
  correctly **not** identified.
* `built: true`; the analysis-side crypto round-trip
  (`blank_crypto_check.py`) backstops the chain constants.

## 8. Limitations & known gaps

1. **lzma BlankOBF layer** cannot be unwrapped by the Go extractor (stdlib
   lacks lzma) — shipped builds fully decrypt the container but stop at
   the obfuscated stub pyc; the boundary is documented, matching the
   analysis (step-5 alternative: decompile the pyc with a py310
   decompiler).
2. **No prebuilt Blank-c-brand victim binary in the corpus** — the victim
   vector is validated on the lineage sibling (Soul Stealer, §7); the
   original brand's own builds are expected identical but unproven.
3. **Lineage ambiguity by design:** the YARA suite identifies the family
   tree (weight 2) — distinguishing Blank-c originals from Amnesia/Kayzo/
   Rose/Tornado/Viro derivatives requires the extractor's deeper
   constants or the unique footer/BlankOBF strings.
4. **Entry-point randomization effect** (`loader-o` → `0x00`+junk) and
   the PyInstaller python-version cookie are unverified against a
   first-party sample; the loader-constant fallback covers it.
5. PyInstaller TOC format may be v2.0/2.1 (version not pinned in the
   corpus requirements) — the extractor handles both, per the analysis.
