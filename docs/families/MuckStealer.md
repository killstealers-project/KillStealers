# MuckStealer — family reference

MuckStealer ("Muck Stealer") is a **source-distributed, single-file Python 3
stealer** (1570 lines, `muck-stealer.py`) authored under the GitHub handles
`frankxrs` / org `MuckPro` (repo `botcry`), with a French-language authoring
scene (file-hunter keywords `mdp, motdepasse, compte, privé, casino, banque`,
primary game target the French Minecraft server **NationsGlory**). There is no
builder binary — the "builder" is a human editing the single config line
`hook = "WEBHOOK_HERE"` (line 76) and repacking via PyInstaller /
`auto_py_to_exe`. Exfiltration is Discord-webhook + **GoFile** (the uploader
function is misleadingly named `uploadToAnonfiles()`). The family's distinct
capability is **wallet-app trojanization**: the victim's Exodus/Atomic
`app.asar` is overwritten with attacker-patched builds fetched from
hard-coded Discord-CDN attachments, turning the installed wallets into
credential-forwarding clippers. The extractor recovers the `hook` webhook
(source or PyInstaller builds) plus the kit's live IOC set.

## 1. Family overview

* **Lineage**: shares `/HougaBouga/` (Yandex wallet-extension marker), the
  `"2895667": 14406413` embed color-key typo and `geolocation-db.com` with
  **CStealer** and **Hawkish-Eyes** — a French Python-stealer codebase
  cluster (weight-1 lineage markers; ancestry direction unproven).
* **Versions covered**: exactly the shipped source revision (no version
  string beyond the embed footer); nothing else is externally dateable —
  the kit `LOG` carries one future-dated stamp `2026-04-22 09:50:43`
  (staged clock or artifact, provenance unclear).
* **Language/runtime**: Python 3; victim builds = PyInstaller onefile /
  `auto_py_to_exe` ("One file and Windows Based — hide the console").
  Self-installs `pycryptodome` at runtime when missing.
* **Packer**: none in kit; README advises an external obfuscator ("it will
  be undetectable") — operator-side only.
* **Steal scope**: Chromium passwords/cookies/CC/autofill (DPAPI + AES-GCM
  v10/v11), Discord tokens (incl. Lightcord, `dQw4w9WgXcQ:` leveldb
  regex), ~40 crypto browser extensions, wallet apps (Atomic, Zcash,
  Armory, bytecoin, Exodus, Binance, Jaxx, Electrum, Coinomi), Steam
  `loginusers.vdf` (RememberPassword gate), Riot Client, Telegram tdata,
  NationsGlory accounts (`ngstealer` scraper), file hunter over
  Desktop/Downloads/Documents/Recent.
* **Components inventory** (corpus `work/x/source-codes/muck-stealer-zip/
  Muck-Stealer/`; source-only kit — no shipped victim binary):

| component | path | size | sha256 |
|---|---|---|---|
| stub (config carrier, everything) | `muck-stealer.py` | 74.5 KB / 1570 lines | `934ac05c72d1440fc2c05514b1b9c8c8a7114250a9a86e1bac4ccf6fd73da1d6` |
| setup doc | `README.md` | — | `c7e7f6be963212393592da4b25c7c1601951623cce90ae1b529d2030164d288c` |
| installer | `install.bat` | — | `48064c4d13ca4970d8169bf9ae9d5497ca4558a53779c10858b55eb57c567977` |
| dependencies | `requirements.txt` (requests, auto_py_to_exe, pyinstaller, pycryptodome, cryptography) | — | `acbbb752a02d5d55678e71938860bbcd250dfaf30dcb0c55027a0fb8e2aca5ed` |
| run log stub | `LOG` | — | `4d77db9f812db96658ff0bf089c8f088fe362e1454ca07594cbe12590c091bd7` |
| README assets | `img/*.PNG` (6) | — | — |
| repo boilerplate | `.github/FUNDING.yml`, `SECURITY.md`, `LICENSE`, `.gitignore`, workflows | — | `a72951e9…` (FUNDING) |

## 2. Kit provenance

Ultimate-Stealer-Collection **source-codes entry**: a GitHub-style repo
(source + README + install.bat + requirements.txt + screenshots), no builder
binary, no panel. Upstream references in the README/image links:
`github.com/frankxrs/Muck-Stealer`, `github.com/MuckPro/botcry`; embed
footer `Muck | https://github.com/frankxrs`, footer icon
`https://i.imgur.com/Npe8QuD.png`. The README's build instruction is
off-by-one: it says "Enter your own webhook address on line 45" but the
placeholder sits at **line 76** (exactly one `WEBHOOK_HERE` occurrence,
count-verified). No authored YARA, writeup or extractor shipped with the
kit — every anchor and both extractor paths were re-derived by fresh
static analysis of the source (byte-verified via `rg -a -F`).

## 3. Technical analysis

### Builder ↔ stub coupling

There is none mechanically: the operator edits

```
hook = "WEBHOOK_HERE"        # muck-stealer.py:76 — single config field
```

then runs PyInstaller / `auto_py_to_exe`. In a shipped build the webhook is
a **plaintext UTF-8 constant inside the marshalled `muck_stealer` pyc**
(PyInstaller CArchive entry script / PYZ member — same extraction pattern
as the kry-stealer / CStealer Python family). The injector-side derivation
verified in real code:

```
khook = f'{hook.split("webhooks/")[1]}:{exolink|atolink}'
```

`khook` is written into the `LICENSE` / `LICENSE.electron.txt` of the
trojanized wallets (muck-stealer.py:1044, 1076) — i.e. `<webhook_id>/
<webhook_token>:<gofile_link>`, so the patched wallet reports its own
gofile upload next to the campaign webhook.

### Config storage & crypto

| purpose | algorithm | key/IV |
|---|---|---|
| config | **none** — plaintext string global `hook` | n/a |
| browser values | `CryptUnprotectData` (DPAPI, entropy blob) + `AES.new(master_key, AES.MODE_GCM, iv)` on v10/v11 blobs, 16-byte tag stripped (`DecryptValue`, muck-stealer.py:139-152) | DPAPI master key, per-victim |

No hard-coded keys anywhere; no serialization; exactly 13 `LoadUrlib(hook,
data=…)` exfil post sites.

### Wallet trojanization (distinct behavior)

* **Exodus**: victim `app.asar` replaced by the patched build at
  `https://cdn.discordapp.com/attachments/1135684724585681039/1143224080603037827/app.asar`
  (muck-stealer.py:1034), `khook` written to `LICENSE`.
* **Atomic**: same via
  `https://cdn.discordapp.com/attachments/1086668425797058691/1113770559688413245/app.asar`
  (muck-stealer.py:1070), `khook` into `LICENSE.electron.txt`.

### Exfil / delivery

Discord webhook embeds (footer `Muck | https://github.com/frankxrs`, icon
`https://i.imgur.com/Npe8QuD.png`, embed color-key typo `"2895667":
14406413` — the author misspelled "color"); oversized logs to GoFile
(`api.gofile.io/getServer`, `{server}.gofile.io/uploadFile` via curl, hard
fallback `store4`); geo via `geolocation-db.com/jsonp/<ip>` +
`api.ipify.org`.

## 4. YARA suite — `rules/muckstealer_suite.yar`

Two rules:

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `MuckStealer_Suite` | 3 | high | any-of: embed footer, imgur footer icon, the two Discord-CDN `app.asar` trojan droplets, `ngstealer` |
| `MuckStealer_Suite_Support` | 1 | low | 2-of-4: `/HougaBouga/`, `"2895667": 14406413`, `geolocation-db.com`, `api.gofile.io/getServer` |

Anchor table (analysis anchors.json):

| anchor | context | weight |
|---|---|---|
| `Muck \| https://github.com/frankxrs` | webhook embed footer, muck-stealer.py:1224 | 3 |
| `https://i.imgur.com/Npe8QuD.png` | embed footer icon_url, :1226 | 3 |
| `https://cdn.discordapp.com/attachments/1135684724585681039/1143224080603037827/app.asar` | Exodus trojanization droplet, :1034 | 3 (live IOC) |
| `https://cdn.discordapp.com/attachments/1086668425797058691/1113770559688413245/app.asar` | Atomic trojanization droplet, :1070 | 3 (live IOC) |
| `ngstealer` | NationsGlory account scraper fn, :1090 | 3 |
| `/HougaBouga/` | Yandex wallet-ext path, :1274,1332 | 1 (shared: CStealer + Hawkish-Eyes) |
| `"2895667": 14406413` | embed color-key typo, :1221 | 1 (shared: CStealer) |
| `geolocation-db.com` | geo API, :160 | 1 (shared: CStealer) |
| `api.gofile.io/getServer` (+ fallback `store4`) | gofile infra, :1547-1548 | 1 (generic) |

**Lineage notes.** `work/demotion_log.json` has **no muck-stealer entry** —
no anchor was demoted; the supporting tier *is* where the shared French
codebase markers live by design (never identify alone). FP matrix
(`work/fp_matrix.json`): the suite fires on the family's own
`muck-stealer.py` (`MuckStealer_Suite` + `Support` + the generic
`META_WALLET_EXTENSION_HUNT`), plus **one outgoing cross-family fire**:
`MuckStealer_Suite_Support` (weight 1) on `cstealer.py` — the shared
HougaBouga / 2895667 / geolocation-db lineage markers, expected at support
level and recorded for the orchestrator. `WEBHOOK_HERE` (shared with
kry/blackcap/kudeta-lineage builders) and `dQw4w9WgXcQ`
(Discord-generic) are deliberately **not** anchors. A `($houga and $geodb
and $typo)` lineage cluster rule was recommended in the analysis but not
shipped as family identification.

## 5. Extractor — `toolsrc/muckstealerextractor` (binary: `extractors/MuckStealer`)

```
Usage:   extractors/MuckStealer <sample-path>
Output:  [MuckStealer] progress lines on stdout
         MuckStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit` (PyInstaller CArchive/PYZ readers,
marshalled-constant lifters). Static parse only; never executed; no
network; no writes outside the CWD JSON artifact.

* **Identification gate**: anchor scoring over candidate strings;
  `identified` requires **≥1 weight-3 family-exclusive anchor**. Shared
  lineage markers and `WEBHOOK_HERE` never identify alone. Miss →
  `identified:false`, exit 0.
* **Dispatch**: PE with a PyInstaller CArchive → `handlePyInstaller`
  (robust cookie/TOC locator, 24- and 64-byte cookie layouts, tolerates
  appended certs); other PE → not-this-family; non-PE text →
  `handleSource`.
* **Source path** (`handleSource`): regexes `hook = "<value>"` (the
  line-76 assignment), the kit IOC constants (droplets, footer icon, exfil
  and game infra), and the injector derivation marker
  `hook.split("webhooks/")`. Variants: `unbuilt_stub` (hook still
  `WEBHOOK_HERE`), `built source` (hook carries a real webhook → IOC),
  `stub_source` otherwise; config notes record the README line-45/76
  discrepancy.
* **PyInstaller path** (`handlePyInstaller`): lifts marshalled + ASCII
  strings from every CArchive entry (entry size-bounded at 32 MB) and all
  PYZ module data; special-cases the `muck_stealer` entry-script member;
  scores anchors over the combined string set; extracts the `hook` webhook
  constant → IOC. Variant `built_sample`; `unbuilt_stub` if the constant
  is still the placeholder.
* **Crypto**: none — config is plaintext; no decryption leg.

JSON output shape (grabberkit.Report): `tool, version, input{path,size,
sha256}, family, identified, variant, components[{type,detail}],
config{fields{hook,hook_placeholder,injector_derivation},config_notes},
iocs{gates[],discord_webhooks[]}, notes`.

## 6. IOCs

No live operator webhook ships (source carries the `WEBHOOK_HERE`
placeholder). Live actor infrastructure hard-coded in every build:

| value | kind | source |
|---|---|---|
| `https://cdn.discordapp.com/attachments/1135684724585681039/1143224080603037827/app.asar` | **patched Exodus app.asar served to victims** | `muck-stealer.py:1034` |
| `https://cdn.discordapp.com/attachments/1086668425797058691/1113770559688413245/app.asar` | **patched Atomic app.asar** | `muck-stealer.py:1070` |
| `https://i.imgur.com/Npe8QuD.png` | embed footer icon (attribution) | `muck-stealer.py:1226` |
| `github.com/frankxrs/Muck-Stealer`, `github.com/MuckPro/botcry` | actor repos | README |
| `api.gofile.io/getServer` + `{server}.gofile.io/uploadFile`, fallback `store4` | exfil infra | `muck-stealer.py:1547-1548` |
| `geolocation-db.com/jsonp/<ip>`, `api.ipify.org` | geo/IP lookups | `muck-stealer.py:160` |
| `nationsglory.fr/profile/<user>`, `skins.nationsglory.fr/face/<user>/16` | NationsGlory scraping | `muck-stealer.py` |

Per-build operator-controlled (do not block-list blanks): the `hook`
Discord webhook.

## 7. Validation record

`work/validations/muck-stealer.json`:

* **Target**: `work/x/source-codes/muck-stealer-zip/Muck-Stealer/
  muck-stealer.py` — **exit 0, identified: true** via the 5 weight-3
  anchors (footer + imgur icon + both `app.asar` trojan droplets +
  `ngstealer`, score 20); variant `unbuilt_stub` with
  `hook = WEBHOOK_HERE` (line 76) + the `injector_derivation` field; 8
  kit-IOC gates emitted.
* **PyInstaller victim path** validated on a **synthetic CArchive
  fixture** (a `muck_stealer` entry member; injected webhook recovered,
  variant `built_sample`) — no real packed build exists in the corpus.
* **Negative controls**: `cstealer.py` (carries the French-lineage
  HougaBouga/geolocation-db/gofile markers only) — **not identified,
  exit 0**; kry `bababababababababa.py` (`WEBHOOK_HERE` only) — **not
  identified, exit 0**.
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No shipped victim binary in corpus** — the PyInstaller/CArchive
   extraction leg is design-verified + fixture-verified only; no real
   operator build has been run through it.
2. **Obfuscation blind spot**: README advises obfuscating the repacked
   exe; a mangled-constant repack would strip the pyc-regex vector. The
   source-level anchors (footer, droplet URLs, `ngstealer`) cover the
   source and the CDN-side droplets regardless — but a fully obfuscated
   build with the CDN URLs also rewritten loses family identification.
3. **Lineage ceiling**: HougaBouga / `"2895667": 14406413` /
   `geolocation-db.com` only ever score 1 — they identify the French
   cluster, not the family; the muck↔cstealer↔hawkish-eyes ancestry
   direction is unproven.
4. **README is stale relative to source** (line 45 vs 76) — the kit has
   at least one unshipped revision; older/newer revisions' line positions
   may differ (the extractor regexes the assignment, not the line
   number, so it tolerates this).
5. **`LOG` timestamp `2026-04-22`** is future-dated (staged clock or
   artifact) — no reliable first-seen claim is possible from the kit.
6. The gofile uploader name `uploadToAnonfiles()` is a misnomer
   (uploads to gofile) — purely cosmetic, noted to avoid mis-triaging
   anonfiles.com as exfil infra.
