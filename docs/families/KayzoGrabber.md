# Kayzo Grabber — family reference

Kayzo Grabber is a **Python Py stealer kit** from `github.com/kayzo-c/
kayzo-Grabber` — a **Blank Grabber lineage fork** (shared `blank.aes`
carrier and RAR-license tooling, licensee `Kayzo-c` vs the parent's
`Blank-c`) with its own custom obfuscator `kayzoOBF`. A shipped victim
`Built.exe` is a PyInstaller onefile with **three nested config layers**:
a loader pyc holding the base64 AES key/IV, an appended `blank.aes` =
`reverse(zlib(AES-256-GCM(zip(stub-o.pyc))))`, and inside that a
kayzoOBF-wrapped marshal blob whose `Settings` class carries the C2
(webhook or `token$chat_id`), mutex and archive password as base64
literals plus ~20 toggles. The whole chain was decrypted on the real
shipped 11.5 MB builder (`BuilderK.exe`) during analysis, recovering a
**live Telegram token**; the extractor reproduces that chain in pure Go.

## 1. Family overview

* **Lineage:** "Kayzo Grabber" (`github.com/kayzo-c/kayzo-Grabber`).
  Python 3.10+ kit; the Discord-injection payload is fetched from
  `raw.githubusercontent.com/kayzo-c/Discord-Injection-BG/main/
  injection-obfuscated.js`. The anti-VM blacklists (UUIDs/usernames/PC
  names) are copy-paste identical to the Rdimo/Hazard lineage ⇒ shared
  stealer-codex borrowing (noted, weight-1 lineage only). More
  decisively, the kit is a **Blank Grabber fork**: it re-uses the
  `blank.aes` encrypted-stub carrier and the bundled `rar.exe` +
  `rarreg.key` archive tooling (licensee **Kayzo-c**; the Blank lineage
  ships **Blank-c** — same RAR registration UID).
* **Language/runtime:** Python (stub + builder), shipped as PyInstaller
  onefile (victim `Built.exe`; the builder `BuilderK.exe` is itself a
  PyInstaller 3.14 onefile — `python314.dll`).
* **Packer/protection:** custom 3-layer obfuscator `kayzoOBF.py`
  (marshal → base64 4-part rot13/reverse shuffle → lzma + eval/getattr
  chains) + junk-code generator (`process.py` `junk()`); **sigthief**
  (stolen cert cloned from a random System32 exe — a
  Ratmilakes/sigthief lineage tool); `rar.exe` + `rarreg.key` bundled
  for the loot archive; UPX shipped but unused by default.
* **Exfil:** `Settings.C2 = (mode, value)`: mode 0 → POST webhook; mode
  1 → **Telegram** `token$chat_id`
  (`api.telegram.org/bot{token}/sendMessage|sendDocument`); archive
  upload to gofile with anonfiles fallback; Discord injection with
  `%WEBHOOKHEREBASE64ENCODED%` → b64(C2[1]) inside the injected JS.
* **Components inventory** (under
  `work/x/source-codes/kayzo-grabber-rar/kayzo grabber/`):

| component | path | size | sha256 |
|---|---|---|---|
| **BUILT BUILDER (real sample)** | `Kayzo-Grabber/Components/BuilderK.exe` | 11 502 007 | `8e362b729826a02035a41e06f7773b4be0309994557fb14a681da5547de14601` |
| stub source | `Components/stub.py` | 101 964 | `29308c84a41195fccb47769cf371c50fb5f3986e0f87a6bd1d2ba061489fc736` |
| build orchestrator | `Components/process.py` | 8 500 | — |
| loader template | `Components/loader.py` | 634 | — |
| obfuscator | `Components/kayzoOBF.py` | 5 641 | — |
| post-build signer | `Components/postprocess.py` | 2 497 | — |
| sigthief | `Components/sigthief.py` | 10 782 | — |
| builder entry | `gui.py` + `Builder.bat` | 39 458 / 1 107 | — |
| default configs | `config.json`, `Components/config.json` | 64 / 976 | — |
| deps | `rar.exe` (630 736), `rarreg.key` (456), `upx.exe` (537 600), `version.txt`, `cert` | — | — |
| update hash | `Extras/hash` `{"hash":"64165646f16d44149a55a087f15dfc30"}` | 49 | — |
| extracted blank.aes | `work/analysis/_w3a/kayzo_blank.aes` | 98 392 | `8fdd118a36aee0ecf9f2a9fda061a44aa7486c024426b03fa73159ccabc942f6` |
| decrypted stub-o.pyc | `work/analysis/_w3a/kayzo_stub_o.pyc` | 98 233 | `38d0341412b27b514868956e29fe098633831817a50adf029b839c774c6889c6` |

`BuilderK.exe` PE: native x64 header (7 sections incl. `.fptable`) +
an 11.2 MB PyInstaller overlay (MEI cookie, Python **3.14**
`python314.dll`, 4.5 MB PYZ, `blank.aes`, `rar.exe`, `rarreg.key`,
and a Sectigo/Symantec cert chain appended by sigthief).

## 2. Kit provenance

The kit arrived under
`work/x/source-codes/kayzo-grabber-rar/kayzo grabber/`
(Ultimate-Stealer-Collection provenance per the YARA suite header). It
is a public GitHub-source kit: the README (READme.txt) documents
"Python 3.10+, run Builder.bat"; a GitHub Action
(`update-hash.yml`) rotates `Extras/hash` as the builder's update
channel; the repo's `.github/workflows/image.jpg` (1.35 MB) doubles as
a repo-cover artifact and the loot-embed avatar. The sigthief lineage
(Ratmilakes/sigthief) is used for certificate cloning. The builder GUI
login password is `kayzo123` (top-level `config.json`). No sale
threads — free source with a live update channel.

## 3. Technical analysis

### Builder ↔ stub coupling — three nested layers in the shipped EXE

```
builder (gui.py → process.py): stub.py ──WriteSettings: 29 placeholders──▶ stub-o.py
    kayzoOBF: marshal → 4-part b64 (rot13/rev) → XZ/lzma  ──▶ stub-o.pyc
    zip → AES-256-GCM(key,iv) → zlib → REVERSE ──▶ blank.aes
    loader.py: %key% = b64(key), %iv% = b64(iv)  ──▶ loader pyc
    PyInstaller onefile + sigthief cert  ──▶ Built.exe
```

* **Layer 1 — loader.pyc** (PyInstaller main `s` entry; the entry name
  is scrubbed by `postprocess.py RenameEntryPoint`): holds
  `key = base64.b64decode("<44-char b64>")` (32 B) and
  `iv = base64.b64decode("<16-char b64>")` (12 B) — AES-256-GCM key/iv,
  random per build.
* **Layer 2 — `blank.aes`** (appended data file, PyInstaller TOC type
  `b`): `reverse(zlib.compress(AES-GCM(zip(stub-o.pyc))))`.
* **Layer 3 — `stub-o.pyc`** (py3.14 pyc of the kayzoOBF output): a
  marshal blob whose `Settings` class carries:
  * `C2 = (int, base64.b64decode("<c2-b64>").decode())` — webhook URL
    or `token$chat_id`
  * `Mutex`, `ArchivePassword` as base64 literals
  * ~20 feature flags: `%pingme% %vmprotect% %startup% %melt%
    %uacBypass% %hideconsole% %debug% %boundfilerunonstartup%
    %capture*% %fakeerror% %blockavsites% %discordinjection%`, each
    replaced by `true` (enabled) or `""` (disabled) by
    `process.py WriteSettings` (L22-61); `%injectionbase64encoded%` →
    b64 of the fetched injection JS.

Builder-side config fields (`config.json`): `c2[mode,url]`, `mutex`,
`pingme`, `vmprotect`, `startup`, `melt`, `uacBypass`,
`archivePassword`, `consoleMode`, `debug`, `pumpedStubSize`,
`boundFileRunOnStartup` + 14 `capture*` module flags +
`fakeError[title,message,icon]` + `blockAvSites` + `discordInjection`;
builder login password `kayzo123`.

### Crypto — verified on the real `BuilderK.exe` bytes

Chain (`process.py` L187-198 / `loader.py`):

```
key = os.urandom(32); iv = os.urandom(12)
ct  = AESModeOfOperationGCM(key, iv).encrypt(zip_bytes)   # pyaes appends the 16-B tag in-stream
blank.aes = zlib.compress(ct)[::-1]                       # reversed!
loader: base64(key), base64(iv) replace %key% / %iv%
```

**Verification run (python, this analysis):** from `BuilderK.exe` the
analysis extracted `blank.aes` (98 392 B) and the loader pyc (TOC entry
`s`, mangled name); recovered key b64
`3cz8oB1UDjOwUGJYZGgI057q8MYVSk6pIO1xl2Edniw=` (32 B) and iv b64
`Y3gqR0BpizqgkoQo` (12 B) from its marshal strings; then
`AES.new(key, AES.MODE_GCM, nonce=iv).decrypt(zlib.decompress(blank.aes[::-1]))`
→ **valid ZIP** → `stub-o.pyc` (98 233 B). Unwrapping kayzoOBF: XZ
blob in the pyc → lzma → 4 shuffled b64 parts (rot13/rev/straight/
straight) → b64decode → marshal blob (160 216 B) → live config
extracted (§6). The full ciphertext must be decrypted (the pyaes 16-B
GCM tag stays in-stream; zip parsing tolerates the tail).

## 4. YARA suite — `rules/kayzograbber_suite.yar`

Two rules, both `meta.family = "Kayzo Grabber"`, dated 2026-12-15, TLP
AMBER. (No PE guard — the kit's source files are the primary
artifacts.)

| Rule | Weight | Detects what |
|---|---|---|
| `KayzoGrabber_Suite` | 3 | any family-unique anchor |
| `KayzoGrabber_Suite_Support` | 1 | 2 of 5 supporting markers |

Anchor table (anchor → context → weight):

| anchor | context | weight |
|---|---|---|
| `kayzoGrabber` | module prefix `kayzoGrabber.Steal*/SendData`, stub.py ×60 — survives all obfuscation layers (the final marshal keeps module names) | 3 |
| `Grabbed by kayzo Grabber \| https://github.com/kayzo-c/kayzo-Grabber` | loot footer in stub.py + BuilderK marshal | 3 |
| `kayzo Grabber</b> got a new victim: <b>` | telegram/webhook embed caption | 3 |
| `https://raw.githubusercontent.com/kayzo-c/Discord-Injection-BG/main/injection-obfuscated.js` | builder-time injection payload fetch (`process.py`) | 3 |
| `blank.aes` | PyInstaller TOC `b` entry + loader `_MEIPASS` path — visible pre-extraction in shipped EXEs | 2 |
| `%WEBHOOKHEREBASE64ENCODED%` | webhook placeholder inside the fetched injection JS (replaced at runtime by stub.py L903) | 2 |
| `a2F5em8xMjM=` | b64 of `kayzo123` default archivePassword in shipped stub marshal | 2 |
| `https://kayzo-` | VM-check URL `https://kayzo-{random}.in` (stub.py L110) | 2 |
| `kayzo123` | builder login password in top-level config.json | 1 |

**Lineage notes:** `blank.aes` is **shared with the parent Blank
Grabber lineage** — it never identifies kayzo on its own; per the
extractor's design, identification requires a weight-3 kayzo-specific
anchor or the `Kayzo-c` rarreg licensee plus the blank.aes structure.
`work/demotion_log.json` records the mirror-image demotions on the
*blankgrabber* side (`blank.aes`, `UID=e7ae0ee11c8703113d95` demoted
from the Blank suite because they fire on the kayzo corpus) — i.e. this
fork is exactly why those strings stopped being Blank-exclusive. The
FP matrix records no cross-family fires for the kayzo rules
(`KayzoGrabber_Suite`/`..._Support` fired only on the kit's own
`process.py`/`stub.py`), and all weight≥2 anchors were FP-checked
against hazard/intersel/kematian/kry/krysa-src/intelix/kiev/krysa-exe
corpora with zero hits. `dQw4w9WgXcQ` and the Rdimo/Hazard-copied
anti-VM blacklists are deliberately **excluded** from the anchors
(lineage-shared). Caveat from the analysis: in shipped builds the
w3 strings sit inside zlib+lzma containers — pure YARA on the EXE will
only hit `blank.aes` (TOC) + loader pyc names, so post-extraction
scanning carries the identification; the `rar.exe`+`rarreg.key` bundle
is a strong behavioral marker.

## 5. Extractor — `toolsrc/kayzograbberextractor/`

Go (stdlib + a dedicated `xz.go` pure-Go XZ/LZMA2 decoder) + the shared
`grabberkit` envelope. Contract: `argv[1]` = sample path;
`[KayzoGrabber]` progress lines; `KayzoGrabber_extractor_output.json` in
the CWD announced with `KSEXTRACT:JSONFILE:<path>`; exit 0 = ran to
completion (even when not family); static only, never executed.

* **Identification gates:** weight-3 kayzo-specific anchors
  (`kayzoGrabber`, loot footer, embed caption, Injection-BG URL), or
  the Kayzo-c rarreg licensee + the blank.aes structure; `blank.aes`
  alone never identifies (shared Blank lineage — the negative control
  proves it, §7).
* **Extraction chain (mirrors the analysis exactly):**
  1. PyInstaller onefile parse — TOC-before-cookie parse order (the
     shipped builder's layout); take the `b` entry `blank.aes` and the
     main `s` script pyc (located by its constants despite the
     scrubbed entry name).
  2. From the loader pyc bytes, regex the two base64 strings: 44-char =
     AES key, 16-char = IV.
  3. `ct = zlib.decompress(blank.aes[::-1])`; AES-256-GCM decrypt of
     the whole ct (tag in-stream) → zip → `stub-o.pyc`.
  4. Pure-Go XZ/LZMA2 decode of the kayzoOBF layer → `layer1.py` with
     four equal-length b64 assignments (one rot13'd, one reversed);
     reassemble `b64decode(rot13(p1)+p2+p3[::-1]+p4)` → marshal blob.
  5. Regex the marshal blob: b64 strings decoding to
     `http…/webhook`/`token$chat_id`/`mutex`/password; `Settings`
     attribute names (`settingNames`, 26 attrs); `"true"` markers =
     enabled features.
* **Variant branches:** shipped-build leg (the above), `unbuilt_stub`
  (source `stub.py`, 29 placeholders intact), `builder` (`process.py`,
  Injection-BG anchor).
* **JSON output shape:** shared `grabberkit.Report` envelope — `tool,
  version, input{path,size,sha256}, family, identified, variant,
  components[], config{c2, c2_mode, telegram_bot_token,
  telegram_chat_id, mutex, archivepassword, settings_fields,
  enabled_toggles…}, config_notes, crypto[{scheme, key_hex, iv_hex}],
  iocs{telegram_tokens[], telegram_chats[], gates[], other[]…},
  artifacts[], notes`.

## 6. IOCs

Recovered **live** from the real shipped sample `BuilderK.exe`
(decrypted through the full chain during the analysis):

| kind | value | source |
|---|---|---|
| **telegram bot token** | `8321809232:AAHylYljtVeTz3PpkC_I1elbKHNXcQKXdGs` | BuilderK.exe → blank.aes → stub-o.pyc `Settings.C2` |
| **telegram chat id** | `7713939872` | same |
| mutex | `Ii82DBt0e7ku6jcD` | same |
| archive password | `kayzo123` (b64 `a2F5em8xMjM=`) | same + config.json |
| AES key/iv (this build) | key b64 `3cz8oB1UDjOwUGJYZGgI057q8MYVSk6pIO1xl2Edniw=`, iv b64 `Y3gqR0BpizqgkoQo` | BuilderK loader pyc |
| injection payload URL | `https://raw.githubusercontent.com/kayzo-c/Discord-Injection-BG/main/injection-obfuscated.js` | `process.py` |
| embed avatar | `https://raw.githubusercontent.com/kayzo-c/kayzo-Grabber/main/.github/workflows/image.png` | `stub.py` L1678 |
| fileshare APIs | `https://api.gofile.io/getServer`, `https://{}.gofile.io/uploadFile`, `https://api.anonfiles.com/upload` | `stub.py` |
| update check | `https://raw.githubusercontent.com/kayzo-c/kayzo-Grabber/main/kayzo%20Grabber/Extras/hash` | `gui.py` L68 |
| VM-check domain | `https://kayzo-{random}.in` | `stub.py` L110 |
| RAR license | `rarreg.key` licensee **Kayzo-c**, UID `e7ae0ee11c8703113d95` ("Stealer License") | `rarreg.key` |

The Telegram token/chat-id above is embedded in the *shipped builder*
(§8 open question: possibly the author's own pre-baked default). A
token recovered from a wild victim build is the buyer's campaign
infrastructure.

## 7. Validation record

From `work/validations/kayzo-grabber.json`:

* **Target:** the real shipped sample
  `…/Kayzo-Grabber/Components/BuilderK.exe` (11.5 MB PyInstaller
  python314 onefile + sigthief cert) — exit 0, `identified: true`:
  TOC-before-cookie parse; identified pre-decrypt via `blank.aes` +
  the rarreg.key licensee "Kayzo-c"; AES-256-GCM key/iv recovered
  (key hex `ddccfca0…`, iv `63782a47…` — matching the W3-a analysis);
  the reversed-zlib-GCM chain decrypted → zip → `stub-o.pyc` (sha256
  `38d03414…` — byte-identical to the analysis artifact) → pure-Go
  XZ/LZMA2 decode → 4-way b64 rot13/reverse reassembly → marshal blob
  160 216 B (sha `91c9f0cb…` == analysis) → live Telegram C2
  `8321809232:AAHylYljtVeTz3PpkC_I1elbKHNXcQKXdGs$7713939872`, mutex,
  archivePassword, 26 Settings attrs, 4 gate IOCs.
* **Source legs:** `stub.py` → `unbuilt_stub` (29 placeholders);
  `process.py` → `builder` (Injection-BG w3 anchor).
* **Negative controls:** the **blank-lineage** `Soul Stealer.exe`
  (`blank.aes` + Blank-c rarreg) correctly **NOT identified** (the
  lineage discriminator works); `loader.py` / `kayzoOBF.py` /
  `config.json` below anchor threshold, exit 0.
* **Build checks:** `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **Is BuilderK.exe itself a victim build?** its embedded stub uses a
   Telegram C2 with a **live token**; the same binary also contains the
   builder GUI (`gui.py` in PYZ) — it appears to be the compiled
   builder that ships with a pre-baked default `blank.aes`. Token
   liveness was not tested (static-only policy).
2. **No shipped victim `Built.exe` in the corpus:** the shipped real
   sample is the builder; the victim-build leg relies on the synthetic
   replication of the same byte-verified chain.
3. **Runtime substitution of the injection placeholder:**
   `%WEBHOOKHEREBASE64ENCODED%` remained un-replaced in the BuilderK
   stub marshal ⇒ the injection JS placeholder is substituted at
   runtime by the stub (stub.py L903), not by the builder — so the
   injected JS on a victim host is the second-order artifact.
4. **kayzoOBF `encrypt3()` disabled** (commented out) in this kit — if
   a wild build re-enables it, an extra b64+lzma outer wrapper must be
   added to the unwrapper.
5. **Python 3.14 target:** the pyc/marshal formats of the very new
   Python 3.14 were handled on the real bytes, but only one build was
   available to verify against.
6. **sigthief certificates rotate per build** (cloned from a random
   System32 exe) — the appended cert chain is a behavioral marker, not
   a stable anchor, and was not used for identification.
