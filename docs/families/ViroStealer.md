# ViroStealer (VIRO Grabber) — family reference

VIRO Grabber is an MIT-licensed open-source Discord/browser **grabber kit by
BenzoXdev** (GitHub `BenzoXdev/Viro-Grabber`, Telegram `t.me/benzoXdev`),
Python 3.11 with a customtkinter GUI builder — a **clear fork of Blank
Grabber** (its `tools/obfuscation.py` defines `class BlankOBFv2`, and the
identical post-processing tamper strings `PyInstallem:`,
`bye-runtime-tmpdir`, `bye-windows-manifest-filename` exist in the
blank-grabber corpus). Builds ship as PyInstaller onefile (optionally UPX /
Nuitka / BlankOBFv2-obfuscated loader / file-pumped / sigthief
authenticode-stolen), whose whole config-bearing stub is carried as a
**`viro.aes` CArchive entry**: `reverse(zlib(AES-256-GCM(key,iv)(zip(
viro-o.pyc))))` with the key/IV embedded as base64 literals in the compiled
loader. The crypto chain was round-trip-verified on real bytes including
webhook recovery; the EXE-side chain was validated on a synthetic shipped
build with a real CArchive. Stub behaviors include a DNS anti-VM canary,
Defender exclusion, browser-process killing, Discord injection and
self-destruct.

## 1. Family overview

* **Identity**: "Viro Grabber" by **BenzoXdev** — same author ships
  **Berserk Grabber** (corpus `berserk-grabber-zip/tools/update.py` pulls
  from BenzoXdev/Berserk-Grabber); see
  `docs/families/BerserkGrabber.md`.
* **Lineage**: **Blank Grabber fork** — `tools/obfuscation.py` defines
  `class BlankOBFv2`; the tamper strings
  (`PyInstallem:`/`bye-runtime-tmpdir`/`bye-windows-manifest-filename`) are
  byte-present in `blank-grabber-main-zip/Components/postprocess.py`.
  Sibling corpora of the same lineage tree: blank, tornado/Soul, kayzo,
  rose, amnesia (see `docs/families/Blankgrabber.md` §4 and
  `docs/families/TornadoStealer.md` §4).
* **Language/runtime**: Python 3.11, compiled via **PyInstaller (onefile,
  noconsole, optional UPX)** or **Nuitka**; optional BlankOBFv2
  obfuscation of the loader source; optional icon, file pumper
  (N zero bytes appended), authenticode theft (sigthief with a bundled
  `cert` blob).
* **Stub behaviors** (viro.py + 18 `options/*.py` modules): anti-VM/
  anti-debug (Debug.py incl. the `viro-<rand5>.in` **DNS canary**),
  anti-spam 60 s, random 16-char mutex, Defender exclusion via
  `Add-MpPreference`, browser data (kills browser processes first),
  Discord token + injection, Roblox, wallets, wifi, webcam, clipboard,
  screenshot, system info, startup, self-destruct, bound-file dropping
  (`bound.viro`), fake error.
* **Components inventory** (corpus
  `work/x/source-codes/viro-stealer-zip/VIRO Stealer/VIRO-main/` — builder
  kit, **no prebuilt victim EXE**):

| file | role | size | sha256 |
|---|---|---|---|
| `builder.py` | GUI builder (1 027 lines) | — | `de0ad81c284ff2dc56e335ab1f8f5353c82f8e45f7833eb8cce23be4ebbbe327` |
| `loader.py` | stub loader (decrypt + zipimport) | — | `e458be25c4307b024a3dc915e17decc49926ebc80ba8facb262c7505d46ea03e` |
| `viro.py` | payload main (177 lines) | — | `0346fbc64577000914c501e017798e30cd621855989a5c9c6d617a3f6a5aeb1e` |
| `injection.js` | Discord injection payload (embedded copy; runtime also fetches from GitHub) | 19 889 | `58f48689ee3efe0a147d350d29e4f665281f503e3fac05251c2f007b411071b8` |
| `options/*.py` | 18 feature modules (Browsers, Discord, Injection, Wallets, Debug…) | — | — |
| `tools/obfuscation.py` | BlankOBFv2 obfuscator | — | — |
| `tools/sigthief.py` | authenticode theft | — | — |
| `tools/upx.py` | UPX wrapper | — | — |
| `version.txt` | fake VS_VERSIONINFO (poses as "Microsoft® Group Policy Update Utility", GPUpdate.exe, 10.0.22621.3296) | — | `eb924ec331353a23de481b3e9caa4d5fd9e17c49893419e03fe85c1e9c78c47a` |
| `cert` | sigthief certificate blob (DER-ish, unsigned-extract) | 10 288 | `432f27d6e3ac27fa407bf0b3e3bb1e277e5cae4233c52b26c12be4a786f77dad` |
| `setup.bat` | env bootstrap, self-elevates, launches GUI | — | `1f4135765587fbe9572e9c34e54ee0ae395c74ed2c7650df2893233ab3845f9c` |

## 2. Kit provenance

Ultimate-Stealer-Collection kit entry: the VIRO-main builder-kit source
tree. Provenance evidence: the README (features + build walkthrough, MIT
LICENSE, GitHub links `BenzoXdev/Viro-Grabber` and
`BenzoXdev/Berserk-Grabber`), the author handle in
`options/Injection.py`/`injection.js`, and the Blank-lineage machinery
(`BlankOBFv2` class, sigthief, the shared post-processing tamper strings).
The fake version resource impersonates
"Microsoft® Group Policy Update Utility" (GPUpdate.exe); the bundled `cert`
is a sigthief-style blob rejected by `openssl x509` (identity unverified —
tainted material, not a parseable certificate). Nothing kit-authored
(YARA/extractor) shipped — all deliverables re-derived by fresh static
analysis; the crypto chain was round-trip verified on real corpus bytes
(`_w5a/viro_crypto_check.py`).

## 3. Technical analysis

### Config storage — exact (built EXE layout)

* The operator **webhook + all feature flags + a random 16-char mutex**
  live in a Python dict `__CONFIG__ = {...}` **prepended to the viro.py
  source** (builder.py `get_config()` L537-545), then
  `Viro(__CONFIG__["webhook"])` appended (L574).
* That source is `py_compile`d to `viro-o.pyc`, zipped, then
  **AES-256-GCM-encrypted, zlib-compressed and byte-reversed**
  (builder.py L657-670) and added as PyInstaller data
  `--add-data "viro.aes;."` → stored in the EXE's CArchive entry named
  **`viro.aes`**; the loader decrypts via `sys._MEIPASS/viro.aes`.
* The **AES key (32 B) and IV (12 B)** are embedded in the loader source as
  `%key%`/`%iv%` placeholders replaced by the builder with their base64
  (builder.py L674-675); the loader is compiled to the EXE entry point
  (name post-renamed "Viro"→random bytes by PostProcessing).
* Optional bound file: `bound.viro` (zlib+reversed) also in the CArchive,
  dropped as `bound.exe`.
* Config fields (exact dict, builder.py L47-66): `webhook, ping, pingtype,
  fakeerror, startup, bound_startup, defender, systeminfo, common_files,
  browser, roblox, obfuscation, injection, wifi, antidebug_vm, discord,
  anti_spam, self_destruct, clipboard, webcam, wallets, games, screenshot`
  + generated `mutex` (16 rand alnum).

### Crypto

```
payload pyc zip ──AES-256-GCM(key=os.urandom(32), iv=os.urandom(12), no AAD)──> ct||tag
              ──zlib.compress()──> ──[::-1] (whole-blob byte reverse)──> viro.aes
loader: blob[::-1] → zlib.decompress → AES-256-GCM decrypt → zip → zipimport("viro-o")
```

* `pyaes.AESModeOfOperationGCM(key, iv).encrypt()` = `ciphertext‖16-byte
  GCM tag`, no AAD — byte-identical to AESGCM in python `cryptography`.
* **Verified on real bytes** (`_w5a/viro_crypto_check.py`, payload = real
  corpus `viro.py` + test webhook): round-trip
  zip→AESGCM→zlib→reverse→reverse→decompress→decrypt recovered the exact
  payload incl. the `__CONFIG__` webhook literal; loader `%key%`/`%iv%` b64
  substitution verified. Output sizes: `zip(2 325 B) → viro.aes(2 352 B)`,
  recovered webhook `https://discord.com/api/webhooks/1234567890/W5ATEST…`.
* Shipped-blob magic: because of the reversal, `viro.aes` **ends with**
  the zlib header (`78 9c`/`78 da`) — the file *starts* with the compressed
  stream tail.

## 4. YARA suite — `rules/virostealer_suite.yar`

One rule — a combined 2-of-6 lineage-aware rule (weight 2, medium, not
PE-guarded since the anchors appear in sources and shipped EXEs):

| Rule | Weight | Confidence | Condition |
|---|---|---|---|
| `ViroStealer_Suite` | 2 | medium | 2 of 6: `viro.aes`, `Viro-Logged-`, `bound.viro`, `viro-o`, `bye-runtime-tmpdir`, `PyInstallem:` |

Anchor table (anchors.json):

| anchor | context | weight |
|---|---|---|
| `viro.aes` | PyInstaller `--add-data` payload blob name; CArchive TOC entry of every shipped EXE | 1 (analysis-recommended w3; **demoted** — see below) |
| `Viro-Logged-` | exfil zip filename `Viro-Logged-{user}.zip` built under localappdata | 1 (**demoted**) |
| `bound.viro` | bound-file carrier name (zlib+reversed, dropped as `bound.exe`) | 1 (**demoted**) |
| `viro-o` | zipimport module name (viro-o.pyc inside viro.aes; loader L9/L25) | 2 (unique) |
| `bye-runtime-tmpdir` / `PyInstallem:` / `bye-windows-manifest-filename` | PostProcessing tampered PyInstaller strings in shipped EXEs | 2 — **LINEAGE-SHARED with Blank Grabber** (verified in the blank-grabber corpus) |
| `NUKTEM_ONEFILE_PARENT` / `NUKTEM_ONEFILE_BINARY` | tampered `NUKTA_ONEFILE_*` strings in Nuitka builds | 2 (unique) |
| `https://i.ibb.co/yc89txQQ/Viro.png` | webhook avatar URL (stub, builder test-post, injection payload) | 2 (unique) |
| `https://raw.githubusercontent.com/BenzoXdev/discord-injection/refs/heads/main/injection.js` | live injection stager (fetched by stub + self-update inside injection.js) | 2 — author-shared with Berserk |
| `Viro Grabber Builder - Running on v` | builder GUI window title | 2 (unique, builder-side) |

**Lineage notes.** `work/demotion_log.json` records **eleven demoted
anchors** for this family: `" NUKTEM_ONEFILE_PARENT"`, `" PyInstallem:"`,
`" Viro Grabber Builder - Running on v"`, `" Viro-Logged-"`,
`" __CONFIG__"`, `" bound.viro"`, `" bye-runtime-tmpdir"`,
`" https://i.ibb.co/yc89txQQ/Viro.png"`, `" updated_dictionary"`,
`" viro-o"`, `" viro.aes"` — demoted because of cross-family fires in the
corpus FP matrix: the Blank-lineage tamper strings fire across the
blank/tornado/Soul/kayzo/rose/amnesia post-process corpora, and
`__CONFIG__` (the dict marker) also appears in the **Berserk** (same
author) and **Luna** grabber source corpora. Consequently the shipped rule
is the combined 2-of-6 form at weight 2 rather than a single-anchor
identify rule. FP matrix (`work/fp_matrix.json`):
`ViroStealer_Suite` fires on 9 files — the 3 own kit sources
(`builder.py`, `loader.py`, `viro.py`) and 6 **expected Blank-lineage
hits**: the `postprocess.py`/`post.py` files of amnesia, blank-grabber,
kayzo, rose and tornado (×2), all simultaneously matched by
`Blankgrabber_Suite` + `TornadoStealer_Suite` in agreement. Incoming fires
on our corpus: `BerserkGrabber_Suite_Support` + `Blankgrabber_Suite` +
`TornadoStealer_Suite` on `builder.py` (the shared lineage machinery),
`META_WALLET_EXTENSION_HUNT` on `options/Discord.py`,
`REDLINE_WALLET_PARSER_CONFIG` on `options/Wallets.py` (generic
wallet-list heuristics).

## 5. Extractor — `toolsrc/virostealerextractor` (binary: `extractors/ViroStealer`)

```
Usage:   extractors/ViroStealer <sample-path>
Output:  [ViroStealer] progress lines on stdout
         ViroStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static parse only — never executed, no
network, no writes outside the CWD JSON artifact.

**Identification gate**: ≥1 viro-specific w3 (`viro.aes`/`Viro-Logged-`/
`bound.viro`) ∨ ≥2 viro-specific w2 anchors — the lineage-shared
`PyInstallem:`/`bye-runtime-tmpdir` and the author-shared `BenzoXdev`
never identify on their own.

* **PyInstaller leg** (`handlePyInstaller`, variant `built_sample`):
  CArchive walk (own big-endian TOC parser); the **`viro.aes` TOC entry**
  is the primary hit; optional `bound.viro` → bound-file component; the
  loader pyc is located among script entries by its marshal constants
  (`viro.aes`/`viro-o`); `recoverKeyIVCands` extracts the loader's base64
  key/IV constants (44-char → 32 B key, 16-char → 12 B IV);
  `tryDecryptViroAES` runs the chain **reverse → zlib → AES-256-GCM
  (ct‖tag, no AAD) → zip**; `zipFindPyc` pulls `viro-o.pyc`;
  `scanConfig` walks the pyc marshal constants (ref-flag-aware, py3.11
  interned `Z`|0x80 records) to read the **24-key `__CONFIG__` dict** —
  webhook (→ IOC), mutex, pingtype and feature flags.
* **Source legs** (`handleSource`, variants `builder`/`stub`): `builder.py`
  (24-field `__CONFIG__` contract, `%key%`/`%iv%` loader slots, the
  exfil-zip `Viro-Logged-{user}.zip` and `bound.viro` carriers),
  `loader.py` (loader template), `viro.py` (stub), `injection.js` (stager
  + avatar IOCs).

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{},
config_fields}, config_notes, crypto[{scheme, key_hex, iv_hex, notes}],
iocs{discord_webhooks, gates, other}, notes`.

## 6. IOCs

| kind | value | source |
|---|---|---|
| **stager URL** | `https://raw.githubusercontent.com/BenzoXdev/discord-injection/refs/heads/main/injection.js` — live injection stager fetched at runtime; also the self-update URL inside injection.js | options/Injection.py L16; injection.js L15 |
| avatar URL | `https://i.ibb.co/yc89txQQ/Viro.png` (webhook avatar, imageboard CDN) | viro.py L84, options/*, builder.py L351, injection.js L151 |
| TG channel | `https://t.me/benzoXdev` | README.md |
| signing material | sigthief `cert` blob sha256 `432f27d6e3ac27fa407bf0b3e3bb1e277e5cae4233c52b26c12be4a786f77dad` | `cert` |
| impersonation | "Microsoft® Group Policy Update Utility / GPUpdate.exe / 10.0.22621.3296" fake version resource | version.txt |
| DNS canary | `viro-<rand5>.in` pattern (anti-VM canary domain) | options/Debug.py L145 |
| exfil artifact | `Viro-Logged-{user}.zip` | viro.py L75,84 |
| config-supplied | operator webhook (24-key `__CONFIG__`) | builder |

**No live victim-webhook tokens in corpus** (builder source only; the
webhook is operator-supplied).

## 7. Validation record

From `work/validations/viro-stealer.json` (source-only kit — no shipped
victim EXE in corpus):

* **Target**: the real `builder.py` — **exit 0, identified: true**
  (score 20: `viro.aes`/`bound.viro`/`viro-o`/`NUKTEM_ONEFILE_PARENT`/
  `Viro Grabber Builder`/i.ibb.co avatar/BenzoXdev/`PyInstallem:`/
  `bye-runtime-tmpdir`); the 24-field `__CONFIG__` contract extracted.
  Also identified: `loader.py` (loader template `%key%`/`%iv%`),
  `viro.py` (stub: `Viro-Logged-`/`bound.viro`), `injection.js` (stager
  + avatar IOCs).
* **EXE-side chain validated end-to-end on a synthetic shipped-build
  fixture** `work/fix/viro-stealer/viro_shipped.exe` — built with the
  kit's own builder.py algorithm (real AES-GCM+zlib+reverse, real CArchive
  cookie/TOC): the full chain `CArchive 'viro.aes' → loader pyc b64
  key/iv → reverse → zlib → AES-256-GCM ct‖tag → zip → viro-o.pyc →
  __CONFIG__` recovered **24/24 config keys, webhook + mutex + pingtype**
  (the extractor needed a ref-flag-aware marshal scanner — py3.11 interned
  `Z`|0x80 records — to read the dict keys).
* **Negative controls**: `cstealer.py`, blank-grabber `loader.py`
  (`blank.aes`) — not identified; `options/Injection.py` alone (a single
  author-shared anchor) stays below the 2-anchor gate (exit 0,
  identified:false). `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No shipped victim EXE in the corpus** — the EXE-side chain
   (CArchive parse, key/iv recovery, decrypt) is verified byte-wise on the
   source-level pipeline and a synthetic fixture, not on a real Viro
   CArchive; the steps are high-confidence-by-construction,
   unverified-on-sample.
2. **BlankOBFv2 layers not fully reversed** — unnecessary for the
   extractor (the key/iv b64 constants remain as literals in the layer
   output), but a heavily-obfuscated loader variant was not tested.
3. **Nuitka builds**: whether Nuitka embeds `viro.aes` the same way
   (`--include-data-file`) is assumed analogous — no Nuitka build exists
   in the corpus.
4. **The bundled `cert` is not a parseable DER certificate** (`openssl
   x509` rejects it); its embedded identity is unverified.
5. **Lineage ceiling**: the shipped rule is a weight-2 combined lineage
   rule (2-of-6) — it also fires on Blank-lineage sibling corpora
   (documented §4); distinguishing a Viro build from the Blank/Tornado/
   Kayzo/Rose/Amnesia derivatives needs the extractor's deeper markers
   (`viro.aes` carrier + `viro-o` + the viro-specific w2 set).
