# Hawkish-Eyes — family reference

Hawkish-Eyes is a **Python 3.10 Discord/browser stealer builder kit** —
this snapshot is the "Hawkish-Eyes without Dual Hook" fork by
**SystemVll** (original kit by Hawkishx/Nolay/M4T, itself forked from
Hazard Grabber + Wasp-stealer). The notorious original-kit dual hook
(victim data silently posted to `https://panel.sordeal.com:3000/` in
addition to the operator webhook) is documented in the kit's own README;
this fork claims the second exfil was removed. The customtkinter builder
string-replaces **31 placeholders** into the 113 KB `main.py` stub (the
webhook base64-encoded into the `webh_secret` key), then optionally
Py-Fuscate-obfuscates and wraps with PyInstaller onefile + UPX 3.96. The
extractor peels that chain and recovers the webhook, 9 clipper wallets,
all toggles and the builder-machine name.

## 1. Family overview

* **Identity:** "Hawkish Eyes v7" — README title marks this snapshot as
  the **"Hawkish-Eyes without Dual Hook" fork by SystemVll**; original
  kit by Hawkishx/Nolay/M4T, forked from Hazard Grabber + Wasp-stealer
  (README credits).
* **Dual-hook episode:** the original main.py/inject.js also posted
  victim data to `https://panel.sordeal.com:3000/` (README section
  "Proofs that Hawkish-Eyes Stealer is a Dual Hook"); this fork claims
  removal, and `"InternalName": "Sordeal"` still survives in
  `version.txt`. Code review of this snapshot's `inject.js` found only a
  single webhook send (`config.webhook` + `onCompleted` handlers) — no
  second exfil, matching the fork's claim.
* **Language/runtime:** Python 3.10; customtkinter GUI builder; stub =
  `main.py`; optional **Py-Fuscate-style obfuscation**
  (`obfuscation.py`: marshal + random compressor chains
  lzma/gzip/bz2/zlib/binascii); PyInstaller `--onefile --version-file
  version.txt --hiddenimport=pypiwin32 [--uac-admin] [--noconsole]
  --upx-dir upx`.
* **Exfil:** Discord webhook (base64-encoded at build — changelog v3.3
  "Webhook Crypted in base64"); the data zip is also uploaded to
  **transfer.sh** and the link re-embedded into the Discord injection
  (`%TRANSFER_URL%`).
* **Capabilities** (README + code): browsers (Chrome/Edge/Brave/Opera/
  GX/Neon/Yandex/Vivaldi/Iron/Kiwi/Comodo/Slimjet/Torch…),
  passwords/cookies/history/credit cards/autofill, Discord tokens +
  injection (Discord/Canary/Lightcord/Ripcord/Xcord) with logout +
  stripe purchase interception, token-protector & BetterDiscord bypass,
  Steam/Minecraft/Metamask/Exodus/Roblox/NationGlory logins, antivirus
  enumeration, system info, screenshot, clipboard, WiFi passwords,
  **crypto clipper** (btc/eth/xmr/ada/dash/avax x/p/c-chain), startup
  persistence, fake error, Defender disable, anti-debug/anti-VM,
  process killer (task manager), and a **Chrome extension injector**
  (`extensions.zip`: extension-tokens + extension-roblox, patched with
  `%WEBHOOK%`, loaded via browser-shortcut hijack into 9 browsers).
* **Components inventory** (under
  `work/x/source-codes/hawkish-eyes-zip/Hawkish-Eyes/`; source-only kit,
  no shipped exe; builder=true / stub=true / panel=false):

| role | file | size | sha256 |
|---|---|---|---|
| stub source | `main.py` | 113 213 | `512069155a9bc3eec145a4533ac58e354c6b5aad56d1aae357085e1e066eb709` |
| builder GUI | `builder.py` | 29 862 | `d1cc3329cc795eadecb5bd10ba2256f27b9470ffedc34d9c5704b1f2ddede04c` |
| discord injection | `inject.js` | 38 863 | `6c2e9e2ae2d6669f15dbaecf4aebcca0bfd6146a6b2c89b093d56b0e1fa88ee4` |
| obfuscator (Py-Fuscate style) | `obfuscation.py` | 5 998 | `6974960050f58f4f47de888cc3310cd4b491c9d8b32014919f2fad66f757b99f` |
| chrome-extension payloads | `extensions.zip` | 210 305 | `8209138ecf13b9c5fda4dfbc35d4ece2e819163b21081e0e30b282711e326d6e` |
| version resource | `Hawkish_assets/version/version.txt` | 920 | `407cbd19db52b2aabf2b250668cebd7f7485e45f08dd4e3384b41eeb3dc5c8f1` |
| UPX 3.96 | `Hawkish_assets/upx/upx.exe` | 537 600 | `a4240ea0e8a916d15f8391edef9705ab4de1f516dd360f0a336c5358686d434b` |
| installer | `install.bat` | 49 | `ebda70b1032e47f5e35e1de47d993d8d8e0d3718e6d4f345ce6432f6dcffb705` |
| launcher | `start.bat` | 61 | `7fb068ae76dd007df3d1a8bd064d0713f7e9d961d407a92d0e34b0040fe82873` |

## 2. Kit provenance

The kit arrived under
`work/x/source-codes/hawkish-eyes-zip/Hawkish-Eyes/`
(Ultimate-Stealer-Collection provenance per the YARA suite header). The
README is the primary actor document: the dual-hook exposé, the
changelog v1.9→v6.1, the fork credits (SystemVll, Hawkishx, Nolay, M4T),
and the lineage fork credits (Hazard Grabber, Wasp-stealer). The builder
carries the actor's Telegram invite (`t.me/+WvJrz6yv5AxkYjY8`) and a
Discord RPC presence ("Build Some Eyes with Hawkish-Builder V5", RPC app
id `1106609314430472224`). This is a free GitHub-source kit (SystemVll
repo) rather than a sold kit; the second-stage payloads are fetched from
the same repo at runtime (§6).

## 3. Technical analysis

### Builder ↔ stub coupling (31 placeholders)

```
builder.py (customtkinter GUI) ── mk_file():428-457 string.replace() of 31 placeholders
    %_config_4888% = base64(webhook)  → json_confg["webh_secret"]
    %PC_CREATOR%   = builder-machine COMPUTERNAME (opsec leak)
    + 29 %_config_NNN% toggles/values (9 clipper wallets, 20 yes/no flags)
        ▼
main.py (113,213 B template) → built.py (112,985 B) → [obfuscation.py] → PyInstaller onefile (+UPX 3.96)
```

The config dict `json_confg` (main.py:84-116) holds all fields; the full
placeholder map mirrors `builder.py` exactly (reproduced in
`work/analysis/_w2c/hawkish_check.py`). `%USER_CREATOR%` is a **dead
replace** — `builder.py:430` replaces a token that does not occur in
`main.py` (rg-verified).

* **In a shipped exe:** the webhook exists as a base64 string constant of
  the main pyc inside the PyInstaller CArchive (the `webh_secret` value);
  obfuscated builds need the Py-Fuscate layer (marshal + random
  compressor chain) peeled first.
* **Victim-side second-stage configs:** `inject.js` placeholders
  `%WEBHOOK%`, `%NAME_CREATOR%`, `%TRANSFER_URL%` are patched at runtime
  by `main.py:1108-1113` after fetching inject.js from GitHub
  (`SystemVll/Hawkish-Eyes/main/inject.js` = `url_srdl`); extension
  `background.js` files also carry `%WEBHOOK%`.

### Crypto

* **No family crypto:** the webhook is merely **base64** (anti-AV trick,
  changelog v3.3).
* Victim-data decryption is standard: Chrome v10 blobs AES-256-GCM with
  `iv=buff[3:15]`, `payload=buff[15:]` (`main.py:1207-1211, 247-249,
  2222+`); DPAPI master key (`b64decode(encrypted_key)[5:]` +
  `CryptUnprotectData`).
* **Verified on real kit bytes** (`work/analysis/_w2c/hawkish_check.py`):
  (a) all 31 placeholders exist in the real `main.py` and are consumed
  exactly as `builder.py` does (113,213 → 112,985 B); (b) the kit's own
  decode expression recovers the webhook; (c) the v10 blob decrypt via the
  kit's exact slicing round-trips (AESGCM).

## 4. YARA suite — `rules/hawkisheyes_suite.yar`

Two rules, both `meta.family = "Hawkish-Eyes (No-Dual-Hook fork by
SystemVll; orig. Hawkishx/Nolay/M4T)"`, dated 2026-12-15, TLP AMBER.
Neither rule is PE-guarded — the kit's artifacts are text sources, so the
rules fire on both sources and built exes.

| Rule | Weight | Detects what |
|---|---|---|
| `HawkishEyes_Suite` | 3 | any family-unique anchor identifies |
| `HawkishEyes_Suite_Support` | 1 | 2 of 4 supporting markers |

Anchor table (anchor → context → weight):

| anchor | context | weight |
|---|---|---|
| `%_config_4888%` | `main.py:86` webhook b64 placeholder | 3 |
| `webh_secret` | `main.py:86,338,2187` json_confg key — survives into the built pyc | 3 |
| `SystemVll/Hawkish-Eyes/main/inject.js` | `main.py:102` `url_srdl` payload URL | 3 |
| `Hawkish Compagny` | `version.txt` CompanyName (InternalName `Sordeal`, ProductName `Hawkish ethical hacking System`) | 3 |
| `Hawkish Eyes - Builder` | `builder.py:80` GUI title | 2 |
| `rentry.co/shitonyourAV/raw` | `main.py:74` anti-AV regex fetch | 2 |
| `Build Some Eyes` | `builder.py:47` Discord RPC state | 2 |
| `buff[3:15]` | `main.py:247,1209,2222` Chrome v10 slicing | 1 |

**Lineage notes:** the only non-exclusive anchor is `buff[3:15]` — the
generic Chromium-stealer v10 slicing pattern, confined to the weight-1
support rule ("never identifies alone" per the suite header). All other
anchors scored zero external hits across the whole corpus
(whole-corpus `rg -F`/`rg -i` + spot-checks vs dedsec/dracula/
fleshstealer: 0/7). No Hawkish anchors were demoted in
`work/demotion_log.json`. The FP matrix records one explained inbound
cross-fire: `Empyrean_Suite_Support` (weight 1, requires 2-of-5) fires
on the Hawkish `main.py` — both kits descend from the
addi00000/Hazard-Grabber Discord-injection idiom and share placeholders
like `%WEBHOOK%`; it is an expected lineage echo, not a Hawkish suite FP.
The Hawkish rules themselves fired only on the kit's own files
(`version.txt`, `builder.py`, `inject.js`, `main.py`).

## 5. Extractor — `toolsrc/hawkisheyesextractor/`

Go, stdlib (`compress/{gzip,zlib,bzip2}`, `encoding/binary`) + the shared
`grabberkit` envelope. Contract: `argv[1]` = sample path;
`[HawkishEyes]` progress lines; `HawkishEyes_extractor_output.json` in
the CWD announced with `KSEXTRACT:JSONFILE:<path>`; exit 0 = ran to
completion (even for non-family); static only, never executed.

Three legs:

1. **text/source:** identify via family anchors; parse the `json_confg`
   pairs (template → placeholders intact; leaked built `.py` → real
   values); component legs for `inject.js` (`injection_template` with
   `%WEBHOOK%`/`%TRANSFER_URL%`), `version.txt` (`version_resource`:
   Hawkish Compagny / Sordeal), `builder.py` (`builder_source`).
2. **PyInstaller CArchive (robust cookie parse):** inflate entries,
   flag-aware marshal string scan of `'s'`/`'m'` entries, **Py-Fuscate
   blob peeling** (zlib/gzip/bz2/base64 chained, max depth 8; lzma
   layers are *flagged, not decoded* — no Go stdlib lzma); pair the
   `json_confg` keys-run with the preceding values run; base64-decode
   `webh_secret` → webhook IOC; recover the 9 clipper wallets, `creator`
   (the `%PC_CREATOR%` builder-machine COMPUTERNAME opsec leak) and
   `injection_url`.
3. **native PE without a CArchive** (e.g. UPX-packed build): identify
   via the wide version-info identity strings (Hawkish Compagny /
   Sordeal); config not recoverable without unpacking (documented
   boundary).

* **JSON output shape:** shared `grabberkit.Report` envelope — `tool,
  version, input{path,size,sha256}, family, identified, variant,
  components[], config{creator, webhook, browsers, antivirus, …, 9
  wallets, clipper_active…}, config_notes, crypto[], iocs{gates[],
  discord_webhooks[], other[]…}, artifacts[], notes`.

## 6. IOCs

Hard-coded remote-config / infrastructure URLs fetched by every build
(live external content — **not fetched** during analysis, static policy;
treat as out-of-band check targets):

| value | kind | source |
|---|---|---|
| `https://rentry.co/rh234/raw`, `.../fcrza/raw`, `.../qnvic/raw` | remote config fetch | `main.py:60-73` |
| `https://rentry.co/shitonyourAV/raw` | anti-AV regex fetch | `main.py:74` |
| `https://raw.githubusercontent.com/SystemVll/Hawkish-Eyes/main/inject.js` | injection payload fetch | `main.py:102` |
| `https://raw.githubusercontent.com/Hawkishx/testingsomedead/main/nope.json` | blacklist fetch | `main.py:118` |
| `https://github.com/SystemVll/Hawkish-Eyes/raw/main/extensions.zip` | extension injector download | `main.py:931` |
| `https://transfer.sh/` | victim-zip exfil host | `main.py:1769` |
| `https://panel.sordeal.com:3000/` | dual-hook panel of the ORIGINAL kit (README-documented) | `README.MD` |
| `1106609314430472224` | builder Discord RPC app id | `builder.py:29` |
| `https://t.me/+WvJrz6yv5AxkYjY8` | actor Telegram invite | `builder.py:284` |

The webhook itself is operator-supplied (base64 in `webh_secret`); no
live webhook ships with the kit.

## 7. Validation record

From `work/validations/hawkish-eyes.json` (corpus is source-only — no
shipped exe):

* **Target:** the real `main.py` — exit 0, `identified: true`,
  `unbuilt_stub` variant with the 31 `json_confg` placeholders intact
  (`%_config_4888%` + `%PC_CREATOR%` + 29 toggles/wallets) and 16 IOCs
  (the 8 gates of §6 plus kit-identity notes).
* **Positive controls:** `builder.py` → `builder_source` (anchor score
  7); `version.txt` → `version_resource` (Hawkish Compagny/Sordeal);
  `inject.js` → `injection_template` (`%WEBHOOK%`/`%TRANSFER_URL%`).
  **PE-side vector verified on synthetic fixtures** in
  `work/fix/hawkish-eyes`: CArchive → flag-aware marshal string scan →
  `json_confg` head/tuple-chunk pairing → `webh_secret` b64 decoded to
  the webhook URL, with 9 clipper wallets + creator + injection_url
  recovered; an `obfuscated_stub_fixture.exe` additionally exercises the
  Py-Fuscate peel (gzip+b64 layers, marshal blob scan) end-to-end.
* **Documented non-recoverable:** interned yes/no toggle values
  serialize as marshal refs (the one field class the CArchive leg cannot
  recover); lzma compressor layers unsupported (no Go stdlib lzma).
* **Build checks:** `go build` + `go vet` clean. (No negative-control
  file list is recorded in this validation JSON.)

## 8. Limitations & known gaps

1. **No shipped exe in the corpus:** the PyInstaller/Py-Fuscate
   extraction steps are format-derived (public tool formats), not
   byte-verified against a real Hawkish build — validated via synthetic
   fixtures only.
2. **Py-Fuscate lzma layers unsupported:** a build whose obfuscation
   chain picked lzma cannot be peeled by the extractor (flagged, not
   decoded — no Go stdlib lzma).
3. **Interned toggle values non-recoverable** from marshal'd pyc
   constants (documented in §7); the wallets, webhook, creator and URLs
   do recover.
4. **UPX-only native-PE builds:** if a build reaches the extractor as a
   UPX-packed exe the version-info strings still identify the family,
   but the config is not recoverable without unpacking (documented
   boundary).
5. **Dual-hook attribution risk:** the fork's inject.js shows a single
   exfil, but builds from the ORIGINAL kit (or a re-added dual hook)
   would exfiltrate to `panel.sordeal.com:3000` invisibly to this
   analysis; treat `InternalName: Sordeal` as a lineage flag, not proof
   of which exfil chain a given build carries.
6. **rentry.co URLs point at live external content** — not fetched
   (static policy); they may rotate and must be checked out-of-band
   before use as blocklist entries.
