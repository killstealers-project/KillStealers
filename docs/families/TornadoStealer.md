# TornadoStealer (Tornado-Grabber / Soul Stealer) — family reference

TornadoStealer is the corpus's **Blank-Grabber lineage** in rebrand form: a
Python 3.11 customtkinter builder GUI (the "Tornado-Grabber" kit) plus a
further rebrand "Soul Stealer" that kept the original Blank naming
(`blank.aes`, `archivePassword "blank"`, `BlankOBF.py`) — the corpus folder
is literally labeled "Similar , Rebrands , Skids". The kit chain is the
classic Blank one: stub template `stub.py` (~102 KB, header credits
Blank-c), PyInstaller `--onefile` shipping, AES-256-GCM-encrypted
`blank.aes`/`Tornado.aes` payload blob, BlankOBF/TornadoOBF stub
obfuscation, and heavy post-processing (sigthief cert theft, version-info
theft, `PyInstaller:`→`PyInstallem:` patching, stub pump, entry-name scrub).
**A real shipped build is in the corpus** — `Soul Stealer.exe`
(7 101 897 B) plus its pre-obfuscation intermediate `index1.pyw` carrying
the **live operator webhook**; the AES blob was decrypted end-to-end
statically and the webhook recovered.

## 1. Family overview

* **Lineage**: **Blank Grabber** (`Blank-c/Blank-Grabber`,
  github.com/Blank-c/Blank-Grabber) and its rebrands — the corpus contains
  BOTH the "Tornado-Grabber" builder (loader ships `Tornado.aes`) and the
  "Soul Stealer" rebrand (`blank.aes`). Sibling corpora of the same lineage
  tree in the collection: blank-grabber (the original), Amnesia, Kayzo,
  Rose, Viro (see `docs/families/Blankgrabber.md` §4).
* **Versions covered**: Tornado-Grabber-main + Soul Stealer (the one
  "Similar , Rebrands , Skids" corpus tree).
* **Language/runtime**: Python 3.11 payload (PyInstaller `--onefile`);
  customtkinter builder GUI (`gui.py`, 39 458 B Tornado / 35 453 B Soul).
* **Packer/toolchain**: PyInstaller onefile + BlankOBF/TornadoOBF +
  AES-256-GCM archive + sigthief stolen-cert + version-info theft + stub
  pump + entry-point name scrub + optional UPX; bundled `rar.exe` +
  `rarreg.key` (cracked WinRAR) for RAR-archived exfil.
* **Payload scope** (stub.py): passwords/cookies/history/autofills/Discord
  tokens/games/WiFi/system info/screenshot/webcam/Telegram session/common
  files/wallets, Discord injection, anti-VM
  (`BLACKLISTED_COMPUTERNAMES` analyst-host blacklist, 32 names), block AV
  sites, startup, UAC bypass, melt, ping-me, VM-protect checks, fake error,
  bound file.
* **Components inventory** (per variant; corpus
  `work/x/source-codes/tornado-stealer-zip/Tornado Stealer/`):

| component | Tornado-Grabber | Soul Stealer (rebrand) |
|---|---|---|
| builder GUI | `Tornado-Grabber-main/…/gui.py` (39 458 B) | `Similar , Rebrands , Skids/Soul Stealer/gui.py` (35 453 B) |
| payload template | `…/Components/stub.py` (102 109 B, sha16 `132a669aebfd`) | `…/Components/stub.py` (102 065 B, sha16 `7602997372de`) |
| build engine | `…/Components/process.py` (8 514 B) | `…/Components/process.py` (8 500 B) |
| obfuscator | `…/Components/TornadoOBF.py` (5 965 B) | `…/Components/BlankOBF.py` (5 945 B) |
| PyInstaller loader template | `…/Components/loader.py` (`Tornado.aes`, module `stub-o`) | `…/Components/loader.py` (`blank.aes`) |
| post-processor | `…/Components/postprocess.py` | idem (`PyInstallem:`/`bye-` patches) |
| tools | `rar.exe` (630 736 B, sha16 `90341ac8dcc9`), `upx.exe` (537 600 B, sha16 `a4240ea0e8a9`), `sigthief.py`, `run.bat` | same rar/upx sha16s |
| config | `…/Components/config.json` (`archivePassword "Tornado"`) | (`archivePassword "blank"`) |
| **shipped build** | — | `…/process/index/Index2/index1/index1/Soul Stealer.exe` (7 101 897 B) + `index1.pyw` (92 178 B intermediate) + `cert` (9 288 B) + `rarreg.key` (456 B) |

## 2. Kit provenance

Ultimate-Stealer-Collection kit entry: the tornado-stealer source tree —
two variants plus a **real shipped build** (Soul Stealer.exe and its
pre-obfuscation intermediate). Provenance evidence: the stub.py author
header "Blank-c", the BlankOBF header (github.com/Blank-c/BlankOBF), the
build-time injection fetch from
`raw.githubusercontent.com/Blank-c/Discord-Injection-BG`, and the corpus's
own "Similar , Rebrands , Skids" folder label acknowledging the rebrand
nature. Stolen-cert artifact: the `cert` (9 288 B) shipped beside the exe
is a sigthief copy of a legit Windows-signed binary's certificate —
tainted, not a real signing cert. Nothing kit-authored (YARA/extractor)
shipped — all deliverables re-derived by fresh static analysis; the shipped
build was fully decrypted statically (§5).

## 3. Technical analysis

### Config storage — exact

* **Builder config** (`Components/config.json`):
  `settings: { c2: [0, "<webhook>"], mutex, pingme, vmprotect, startup,
  melt, uacBypass, archivePassword ("Tornado"|"blank"), consoleMode,
  debug, pumpedStubSize, boundFileRunOnStartup }`;
  `modules: { captureWebcam, capturePasswords, captureCookies,
  captureHistory, captureAutofills, captureDiscordTokens, captureGames,
  captureWifiPasswords, captureSystemInfo, captureScreenshot,
  captureTelegramSession, captureCommonFiles, captureWallets,
  fakeError:[bool,[title,message,icon]], blockAvSites,
  discordInjection }`.
* **Stub-side injection** (`process.py WriteSettings`): template
  placeholders in the stub.py `Settings` class — `C2 = "%c2%"` →
  `(0, base64.b64decode("<b64 webhook>").decode())` (webhook is only
  base64'd); `%mutex%`, `%archivepassword%` (inline base64 literals),
  feature flags `%capture*%`→`bool("true")`, fake-error
  `%title%/%message%/%icon%`, and `%injectionbase64encoded%` ← build-time
  fetch of
  `https://raw.githubusercontent.com/Blank-c/Discord-Injection-BG/main/injection-obfuscated.js`
  (whose own `%WEBHOOKHEREBASE64ENCODED%` slot takes `base64(webhook)`).
* **Shipped layout** (all verified in the real exe): PyInstaller CArchive
  entries `blank.aes` (105 156 B) + a script entry whose name was scrubbed
  to random bytes (`RenameEntryPoint("loader-o")`) whose pyc constants hold
  `key = b64('A3DW9oaq4pxvrGcU0SjUma00VWhL2TBOeXGSndMlD74=')` (32 B),
  `iv = b64('hsne1kMQQE7cFypp')` (12 B), `blank.aes`, `stub-o`; plus
  bundled `rar.exe`, `rarreg.key`, `python311.dll`, `sqlite3.dll`, PYZ.

### Crypto

| step | algorithm | key material | verification |
|---|---|---|---|
| payload archive | **AES-256-GCM** (pyaes `AESModeOfOperationGCM` — CTR-only, no tag) | key = `os.urandom(32)` per build; THIS build: `03 70 d6 f6 86 aa e2 9c 6f ac 67 14 d1 28 d4 99 ad 34 55 68 4b d9 30 4e 79 71 92 9f dd 32 50 fb`; iv: `86 c9 de d6 43 10 40 4e dc 17 2a 69` | **decrypted the real `blank.aes`**: reverse → zlib → GCM-CTR keystream (J0 = iv‖1) → valid ZIP → `stub-o.pyc` (104 997 B) recovered |
| transport layering | `zlib.compress` then **byte-reverse** (`[::-1]`) | n/a | verified in the decrypt run |
| stub obfuscation | BlankOBF/TornadoOBF: marshal → b64 → 4-part split → getattr/`__import__` eval chains + junk classes | n/a | source-read (BlankOBF.py:41-66); layer emulation NOT implemented (§8) |
| config values | webhook/mutex = **plain base64** | n/a | decoded real values (§6) |
| browser data | CryptUnprotectData + sqlite3 | per-victim | stub.py Syscalls class |

## 4. YARA suite — `rules/tornadostealer_suite.yar`

One rule — a **lineage rule by design** (weight 2, medium, not PE-guarded
since anchors appear in sources and exes alike):

| Rule | Weight | Confidence | Condition |
|---|---|---|---|
| `TornadoStealer_Suite` | 2 | medium | 2 of 6 anchors |

Anchor table (anchors.json):

| anchor | context | weight |
|---|---|---|
| `bye-runtime-tmpdir` | postprocess.py anti-forensic patch of `pyi-runtime-tmpdir` — present in the shipped exe | 1 — **demoted** (lineage-wide) |
| `blank.aes` | encrypted payload blob filename (Soul/Blank variant) — loader pyc constants in the shipped exe | 1 — **demoted** (variant discriminator) |
| `Tornado.aes` | Tornado-Grabber variant blob filename | 1 — **demoted** |
| `PyInstallem:` | postprocess string patch of `PyInstaller:` | 1 — **demoted** |
| `BLACKLISTED_COMPUTERNAMES` | stub.py analyst-host blacklist identifier (32 names) — in source + pre-obfuscation intermediate | 2 (unique) |
| `Blank-c/Discord-Injection-BG` | build-time injection payload fetch URL | 2 (unique, builder-side) |
| `bee7370c-8c0c-4` | VM blacklist hostname — **SHARED with skuld antivm.go** | 1 — only ≥3 tuple entries combined |
| `stub-o` | zipimport module name constant in the loader | 1 — pair with a blob-name anchor |

**Lineage notes.** `work/demotion_log.json` records **four demoted
anchors** for this family — `" PyInstallem:"`, `" Tornado.aes"`,
`" blank.aes"`, `" bye-runtime-tmpdir"` — demoted because they
**cross-fire across the Blank-lineage family tree** (the same Components
machinery is carried by the blank-grabber, amnesia, kayzo, rose and viro
corpora; anchors.json marks each with "[demoted: cross-fires in corpus FP
matrix]"). FP matrix (`work/fp_matrix.json`):
`TornadoStealer_Suite` fires on 12 files — the 5 own artifacts
(`postprocess.py` ×2 variants, `process.py` + pyc, **Soul Stealer.exe**) and
7 expected lineage hits: amnesia `postprocess.py`, blank-grabber
`postprocess.py` + `process.py`, kayzo `BuilderK.exe` +
`postprocess.py`, rose `post.py`, viro `builder.py` (all also matched by
`Blankgrabber_Suite` in agreement — the shipped rule deliberately
identifies the *lineage* at weight 2). Incoming fires on our corpus:
`Blankgrabber_Suite` (the parent family) on most kit files,
`ViroStealer_Suite` on both `postprocess.py` files,
`META_WALLET_EXTENSION_HUNT` (stub.py, index1.pyw),
`REDLINE_WALLET_PARSER_CONFIG` (stub.py), and
`SalatStealer_UPX_Imphash_Cluster` on the bundled stock `upx.exe`
(generic UPX imphash cluster — correct-negative context).

## 5. Extractor — `toolsrc/tornadostealerextractor` (binary: `extractors/TornadoStealer`)

```
Usage:   extractors/TornadoStealer <sample-path>
Output:  [TornadoStealer] progress lines on stdout
         TornadoStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static parse only — never executed, no
network, no writes outside the CWD JSON artifact. Source leg + PE leg:

* **Identification** (source and PE alike): the anchor set
  (`Tornado.aes`/`blank.aes` blob names, `PyInstallem:`,
  `bye-runtime-tmpdir`, `BLACKLISTED_COMPUTERNAMES`,
  `Blank-c/Discord-Injection-BG`, the rebrand footers
  "Grabbed by Blank Grabber"/"Grabbed by Tornado Grabber",
  `BlankOBF`/`TornadoOBF`); gate = ≥1 w3 ∨ ≥2 w2 of the extractor's anchor
  table.
* **Source-leg variants**:
  * `unbuilt_stub` — `stub.py` template with `Settings` placeholders
    intact (the 30-field `%capture*%`/`%c2%`/`%mutex%`… contract +
    `%injectionbase64encoded%`).
  * `built_sample` — the pre-obfuscation **intermediate** (`index1.pyw`):
    `C2 = (mode, base64.b64decode('…'))` decoded — Discord webhook (mode 0)
    or Telegram `token$chat` (mode 1) — plus b64 `Mutex`/
    `ArchivePassword` and the bool feature flags.
  * `builder` — loader templates (`blank.aes`/`%key%`/`%iv%`; the
    `Tornado.aes` carrier), `postprocess.py`, `BlankOBF.py`/
    `TornadoOBF.py`, and `Components/config.json` (settings + modules
    toggles parsed).
* **PE leg** (`handlePyInstaller`, variant `built_sample (blank.aes
  variant)`): CArchive parsed with the **TOC-precedes-cookie method** —
  the cookie fields and TOC entries are **big-endian** here, and a stolen
  Authenticode cert may be appended after the cookie. Identification via
  the `blank.aes`/`Tornado.aes` TOC entry + `bye-runtime-tmpdir` patch;
  the loader script is located by its constants despite the scrubbed entry
  name; AES-256-GCM key/iv recovered from the loader's base64 constants
  (44-char b64 = 32-B key, 16-char b64 = 12-B iv); `blank.aes`
  reverse→zlib→GCM-CTR chain decrypted to the inner ZIP and `stub-o.pyc`
  recovered (104 997 B); stub pyc constants scanned (BlankOBF-layered —
  documented boundary, see §8).

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{},
placeholder_fields[]}, config_notes, crypto[{scheme, key_hex, iv_hex,
notes}], iocs{discord_webhooks, other}, notes`.

## 6. IOCs

Recovered from the **real shipped build** (Soul Stealer):

| kind | value | source |
|---|---|---|
| **live Discord webhook (C2)** | `https://discord.com/api/webhooks/1399500987722629230/XWAllvugTTChk0tZyknRPGN3zmFct5CF0UHWB3W25lYTVYHrNGBAZOXYsYAcFdgeGeCD` | `index1.pyw` `Settings.C2` (decoded) |
| mutex | `ddFtGcLcMrwACTQM` (b64 `ZGRGdEdjTGNNcldBQ1RRTQ==`) | index1.pyw Settings.Mutex |
| build-specific AES key/iv | key `0370d6f686aae29c6fac6714d128d499ad3455684bd9304e7971929dd3250fbe` / iv `86c9ded64310404edc172a69` (decrypts this sample's `blank.aes`) | Soul Stealer.exe loader script entry |
| build-time injection fetch | `https://raw.githubusercontent.com/Blank-c/Discord-Injection-BG/main/injection-obfuscated.js` | process.py InjectionURL |
| bundled cracking artifacts | stolen signing `cert` (9 288 B, sigthief output) + cracked-WinRAR `rarreg.key` (456 B) shipped beside the build | build directory |
| exfil | RAR-archived logs (`rar.exe` bundled, password = `archivePassword`) | config.json |

## 7. Validation record

From `work/validations/tornado-stealer.json`:

* **Target**: the real shipped build `…/index1/index1/Soul Stealer.exe` —
  **exit 0, identified: true**. CArchive parsed with the
  TOC-precedes-cookie method (stolen Authenticode cert appended after the
  cookie); identified via the `blank.aes` TOC entry +
  `bye-runtime-tmpdir` patch; loader located by constants despite the
  scrubbed entry name; **AES-256-GCM key/iv recovered from the loader
  base64 constants (`0370d6f6…`/`86c9ded6…`) matching the wave-4b analysis
  byte-for-byte**; `blank.aes` reversed-zlib-GCM chain decrypted to the
  inner zip and `stub-o.pyc` (104 997 B) recovered; `rarreg.key`/
  `rar.exe`/`python311.dll` components reported.
* Config literals inside `stub-o.pyc` are BlankOBF-layered (documented
  boundary); the **live webhook + mutex + 24 Settings flags** were
  recovered from the shipped intermediate `index1.pyw` (b64 literals
  decoded; matches the analysis IOCs exactly).
* **Source-side contract validated**: both `stub.py` variants (Soul with 31
  placeholders / Tornado via the "Grabbed by Tornado Grabber" footer),
  `loader.py` (`blank.aes` `%key%`/`%iv%`), the Tornado loader.py,
  `process.py`, `BlankOBF.py` all identified.
* **Negative controls**: `cstealer.py`, sirkeira `skstealer.py` — not
  identified (exit 0).

## 8. Limitations & known gaps

1. **BlankOBF layer emulation not implemented** — the final-layer stub
   constants are layered (marshal→b64→4-part eval chains), so webhook
   recovery from the *final* `stub-o.pyc` requires emulating BlankOBF;
   verified instead via the shipped pre-obfuscation intermediate. A wild
   sample without an accompanying intermediate would yield identification +
   AES blob decryption but not the webhook (documented boundary).
2. **`c2[0]` mode semantics** — mode 0 = Discord webhook verified from the
   real intermediate; other modes (Telegram, mode 1) handled by shape but
   `gui.py` was not fully read.
3. **The stolen cert's victim is untracked** — sigthief output is a copy of
   a legit Windows-signed binary's certificate; treat as tainted, not a
   real signing cert.
4. **Whether `Soul Stealer.exe` is a real deployment or the kit author's
   test build** is unknown — the webhook is live-formatted and treated as a
   real IOC regardless.
5. **Lineage ceiling**: the shipped YARA rule identifies the Blank
   *lineage* (weight 2) — distinguishing a Tornado/Soul rebrand from
   Blank-c originals or the Amnesia/Kayzo/Rose/Viro derivatives requires
   the extractor's deeper variant markers (blob name, OBF name, footer
   string).
6. Generic corpus noise: the bundled stock `upx.exe` trips the generic
   SalatStealer UPX imphash cluster — third-party tooling, not family
   attribution.
