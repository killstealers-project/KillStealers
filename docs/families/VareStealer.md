# VareStealer — family reference

Vare Stealer is a **NodeJS/Electron Discord-browser stealer** by
`saintdaddy` (GitHub `saintdaddy/Vare-Stealer`, Telegram
`t.me/varestealer`), self-described "Fully Undetected Discord Browser
Stealer" (version banner 1.0.4 in `vare.bat`; package.json 1.0.3). The kit
is pure JavaScript: the operator webhook is a plaintext constant in
`vare.js` edited **by hand**; the builder renames the `%...%` placeholder
identifiers, obfuscates with **javascript-obfuscator v4.0.2** (control-flow
flattening, dead-code injection, string-array rotation, debug protection,
self-defending) and packages a portable ia32 Electron EXE
(`VARE-Setup.exe`). There is **no config crypto** — the only protection is
the string-array rotation, which the extractor re-solves per sample.
Notably, the injected Discord payload `hooker()` **also posts every build's
victim logs to the author's backup exfil server on cyclic.app** — actor
telemetry embedded in every build. The string-array decode was verified on
real bytes (rotation 163), recovering the config object and the backup
exfil URL.

## 1. Family overview

* **Lineage**: standalone kit by `saintdaddy`; no forks in corpus.
  Turkish-actor-style builder UX (`secim` = "choice" in Turkish in
  `vare.bat`).
* **Versions covered**: 1.0.4 banner / 1.0.3 package.json (single snapshot).
* **Language/runtime**: NodeJS 16 (Node 18.15.0 embedded via Electron
  24.1.1/24.1.2), packaged with `electron-builder` as a **portable ia32
  Windows EXE** ("VARE-Setup.exe", appId randomized `Vare<10 rand chars>`).
* **Packer/obfuscator**: `javascript-obfuscator` v4.0.2 — **no PE-level
  packer**.
* **Actor hints**: the author keeps a live stager on his own GitHub repo
  (`raw.githubusercontent.com/saintdaddy/Vare-Stealer/main/injection/index.js`,
  fetched at runtime by every victim build) plus the **hardcoded backup
  exfil webhook on cyclic.app** — i.e. every build also leaks to the author.
* **Anti-VM**: long hardcoded blacklists of HWID UUIDs, usernames and
  hostnames (`vare.js` lines 21-23).
* **Components inventory** (corpus
  `work/x/source-codes/vare-stealer-zip/Vare Stealer/` — source kit only,
  no shipped EXE):

| file | role | size | sha256 |
|---|---|---|---|
| `vare.js` | stub payload source (1 441 lines) | 90 107 | `26befb0ba1f21ed3455e070aa83ca6ec7039c2ed60b1721499aea94eb9d0b467` |
| `build.js` | builder (rename → obfuscate → electron-builder) | — | `58f9c18241504c68fbebad828daaacca9f899f9a4be8f318b341a1e6d45f59fa` |
| `injection/index.js` | Discord injection payload (obfuscated JS, runtime-fetched stager) | 29 668 | `ab8d8d9cd17221bfa74ad8dadd24339e08d58abd7f98d42998d57e79d88352cc` |
| `vare.bat` | menu launcher (installer / builder / about) | — | `d43e7694bd7acdc460b474c1ed5447e393cc7727e6fa155e297a694125e69f2a` |
| `vare.json` | embed avatar/footer CDN URLs | — | `1b42a0cc7b212d78c6a669eabe13284b71ea42dd6d9735d8661a5478ea8d05fc` |
| `package.json` | deps (axios, sqlite3, jszip, vareapi, javascript-obfuscator…) | — | `1ed95ee3fb2047f4915afa75127934c4b2871647d61e896ce3b4247d6479e624` |
| `README.md` | kit README | — | `29bf37731cd09be2fbd4ee4f4537307701a96526aa1da514a15ddf4f4f1c2082` |

## 2. Kit provenance

Ultimate-Stealer-Collection kit entry: the Vare Stealer source zip — an
open-source repo snapshot (README references
`https://github.com/saintdaddy/Vare-Stealer`, TG channel, install steps).
Provenance evidence: the author handle `saintdaddy` throughout (stager URL,
embeds, `vare.json` fetch), the version banners in `vare.bat`, and the
split-parts cyclic.app backup exfil inside the injection stager. Nothing
kit-authored (YARA/extractor) shipped — all deliverables re-derived by
fresh static analysis; the string-array decode was verified on the real
`injection/index.js` bytes (`_w5a/vare_inj_deobf.py` →
`vare_inj_decoded163.js`, `vare_inj_array.json`).

## 3. Technical analysis

### Config storage — exact

* **In source kit**: the operator webhook is a literal constant in
  `vare.js` line 19: `const %webhookstring% = "REPLACE_YOUR_WEBHOOK"` —
  edited by hand (README: "Replace your webhook in `vare.js`"). No builder
  UI, no key.
* **In shipped EXE**: the whole `vare.js` is renamed (`%placeholders%` →
  random 25-char names) and obfuscated by javascript-obfuscator, placed in
  the Electron app dir as `varesource/vareobf.js` and packed into
  `resources/app.asar`. **The webhook survives as an entry of the
  obfuscator string array** (rotateStringArray).
* **In an infected Discord client**: `vare.js` `%INJECTT%()` downloads the
  stager
  `https://raw.githubusercontent.com/saintdaddy/Vare-Stealer/main/injection/index.js`
  and writes it over each Discord `desktop_core`/`index.js` after
  `data.replace("%WEBHOOK%", %webhookstring%)` (vare.js lines 1372-1386) —
  so in an infected install the operator webhook appears **literally**
  where the injection payload contains the `%WEBHOOK%` placeholder.
* **Injection payload config object** (decoded): `vare` (folder name),
  `webhook`, `notify_init`, `auto_buy_nitro`, `ping_on_run`, `ping_val`,
  `embed_name`, `embed_icon`, `injection_url`, `api`, `nitro` (SKU ids /
  prices for auto-buy), `filter`/`filter2` (URL filters), `badges` (emoji
  table). `vare.json` (avatar/footer CDN URLs) is fetched at runtime from
  the author's GitHub.

### Crypto

* **Config crypto: NONE** — webhook and URLs are plaintext constants; the
  only protection is javascript-obfuscator string-array rotation (verified:
  no XOR/AES on config anywhere in the kit).
* Exfil-side (victim data, standard Chromium, not config):
  `crypto.createDecipheriv("aes-256-gcm", key, iv)` (vare.js lines
  423/501/619/786) — AES-256-GCM Chromium cookie decryption with the v10
  key from Local State.
* **Verified decode (real bytes)**: the shipped `injection/index.js` is an
  obfuscated string-array file (204 entries); the runtime rotation is
  **163**. Decoded: `config['webhook'] == "%WEBHOOK%"`, `config['vare']
  == "vare"`, backup exfil endpoint
  `https://adventurous-gold-leopard.cyclic.app` (built at runtime from the
  split parts `'https:/'+'/advent'+'urous-g'+'old-leo'+'pard.cy'+'clic.ap'+'p'`),
  `Content-Type: application/json`, `POST`, `write()/end()` — all decoded
  consistently.

### Builder↔stub coupling

```
operator edits vare.js (REPLACE_YOUR_WEBHOOK)
  └─ build.js: rename %placeholders% → 25-char randoms
     → javascript-obfuscator v4.0.2 → electron-builder portable ia32
     → VARE-Setup.exe (resources/app.asar: varesource/vareobf.js)
victim: %INJECTT%() fetches saintdaddy stager → writes over Discord
        desktop_core/index.js with data.replace("%WEBHOOK%", webhook)
```

## 4. YARA suite — `rules/varestealer_suite.yar`

Two rules (text-oriented — the kit and its artifacts are pure JS text):

| Rule | Weight | Confidence | Condition |
|---|---|---|---|
| `VareStealer_Suite` | 3 | high | `Vare$tealer` ∨ `vareontop` ∨ the saintdaddy stager URL |
| `VareStealer_Suite_Support` | 1 | low | 2 of 7 corroborators |

Anchor table (anchors.json; all FP-checked 0/7 across berserk,
blank-grabber, luna, dracula, 44caliber, phemedrone, rose corpora):

| anchor | context | weight |
|---|---|---|
| `Vare$tealer` | webhook embed username/footer in vare.js (L210, 263, 312, 344, 446, 820…) and the decoded injection payload — brand string on every embed | 3 |
| `vareontop` | vare.js `BETTERBROKE()`: replaces `api/webhooks` in the BetterDiscord asar to break webhook interception — unique sabotage marker | 3 |
| `https://raw.githubusercontent.com/saintdaddy/Vare-Stealer/main/injection/index.js` | live stager URL (vare.js L20) | 3 |
| `REPLACE_YOUR_WEBHOOK` | vare.js L19 webhook placeholder — unconfigured-kit marker | 2 |
| `[VARE] ` | exfil staging dir names (`[VARE] Passwords/Cookies/Cards/AutoFill/User`) | 2 |
| `%WEBHOOK%` | literal placeholder in the obfuscated injection payload | 2 — **not family-exclusive** (placeholder style shared by other JS injectors; must be gated) |
| `saintdaddy` | author handle in URLs/embeds | 2 |
| `adventurous-gold-leopard.cyclic.app` | backup exfil webhook (split parts `/advent`,`urous-g`,`old-leo`,`pard.cy`,`clic.ap`,`p` in the raw file) | 2 |
| `vareapi` | npm dependency name (`require('vareapi')`) — custom helper lib | 2 |
| `~\|~\|~ Vare$tealer ~\|~\|~` | User Data.txt header written by `VAREUSERDATA()` | 2 |

**Lineage notes.** `work/demotion_log.json` has **no vare entry** — no
anchor was demoted; the analysis itself gated `%WEBHOOK%` (and
`saintdaddy`-style weak markers) behind family-marker combinations, and the
suite header quarantines `%WEBHOOK%` to the Support rule. FP matrix
(`work/fp_matrix.json`): `VareStealer_Suite` fires on exactly the two
family files (`vare.js`, `injection/index.js`) — **zero outgoing
cross-family fires**; incoming fires on `vare.js`:
`Empyrean_Suite_Support` + `META_WALLET_EXTENSION_HUNT` (generic
wallet-extension markers on the shared ecosystem target lists).

## 5. Extractor — `toolsrc/varestealerextractor` (binary: `extractors/Vare`)

```
Usage:   extractors/Vare <sample-path>
Output:  [Vare] progress lines on stdout
         Vare_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static parse only — never executed, no
network, no writes outside the CWD JSON artifact. Works on any file type
(source, obfuscated JS, Electron asar/PE — asar stores members verbatim so
the raw bytes carry the JS).

* **Identification gate**: `Vare$tealer` ∨ `vareontop` ∨ stager URL ∨
  `REPLACE_YOUR_WEBHOOK` ∨ `[VARE] ` ∨ `vareapi` ∨ banner; `saintdaddy`
  and `%WEBHOOK%` accepted only when gated by a family marker.
* **String-array solver** (`solveStringArray`, the core leg): parses the
  obfuscator array function (204 literals, escapes handled), then
  **re-solves the rotation by emulating the IIFE checksum with exact
  runtime semantics** (parseInt32/wrapInt32 emulation, the checksum
  expression tokenized and evaluated per candidate rotation) — the
  analysis-verified rotation 163 for the shipped stager is *never
  hard-coded*; a scoring fallback (`decoded(0x148)=='webhook'`-style
  constraints) covers rebuilt samples with re-randomized constants. Then
  `_0x??(0xNNN)` calls are substituted (`idx - offset`) producing the
  decoded text. An `obfuscation` config block reports entries/rotation/
  index offset.
* **Config extraction** (decoded text preferred, raw fallback):
  `webhook`, `vare`, `injection_url`, `embed_name`, `embed_icon`,
  `ping_val`; live operator webhook regex over both texts (→ IOC);
  `killdcop`; the browser keyword filter; the stager URL IOC; the
  **backup exfil** endpoint detected either as split parts in the raw
  text or reassembled parts in the decoded array (→ IOC with the
  "receives every build's logs" note).
* **Variants**: `unconfigured_source` (webhook =
  `REPLACE_YOUR_WEBHOOK` — vare.js kit), `injection_payload_template`
  (webhook = `%WEBHOOK%` — the obfuscated stager),
  `built_sample` (live operator webhook — shipped build or infected
  Discord `desktop_core/index.js`), `kit_artifact`. A `packaging`
  component is emitted when an electron-builder app.asar file table
  (`varesource/vareobf.js`) is present.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[], config{fields{}, obfuscation{scheme,
entries, rotation, index_offset}}, config_notes, crypto[], iocs{gates,
discord_webhooks, other}, notes`.

## 6. IOCs

| kind | value | source |
|---|---|---|
| **backup exfil webhook** | `https://adventurous-gold-leopard.cyclic.app` — the author's collection server; **receives ALL victim logs of every build** | injection/index.js (string-array, decoded) |
| stager URL | `https://raw.githubusercontent.com/saintdaddy/Vare-Stealer/main/injection/index.js` (live payload update channel) | vare.js L20 |
| injection_url | `https://cdn.discordapp.com/attachments/1098269323304374272/1099397327283818616/index.js` (self-update of the injected payload) | injection config |
| config URL | `https://raw.githubusercontent.com/saintdaddy/vare-stealer/main/vare.json` (runtime embed config) | vare.js L129 |
| embed icon | `https://cdn.discordapp.com/attachments/1096247603496239175/1096743166692053082/vare.png` | vare.json; injection config |
| TG channel | `https://t.me/varestealer` | README, vare.bat |
| nitro auto-buy | Discord SKU ids `521847234246082599`, `511651885459963904`, `511651880837840896`, `521846918637420545`, `511651871736201216` | injection config |
| config-supplied | operator webhook (hand-edited `REPLACE_YOUR_WEBHOOK`) | vare.js L19 |

## 7. Validation record

From `work/validations/vare-stealer.json` (source-only kit — no shipped
EXE in corpus; validated on real corpus artifacts + faithful replicas):

* **Target**: the real obfuscated `injection/index.js` — **exit 0,
  identified: true** (variant `injection_payload_template`): the
  string-array solved **in-extractor** by emulating the obfuscator IIFE
  checksum (204 entries, offset 0x119, **rotation converged to 163** —
  matching the analysis-verified value, never hard-coded; scoring fallback
  exists for rebuilt samples) → config decoded exactly per the analysis:
  webhook `%WEBHOOK%`, `vare`, `injection_url`, embed name
  `Vare$tealer - github.com/saintdaddy`, embed icon CDN, `ping_val`
  `@everyone`, and the **author backup exfil
  `https://adventurous-gold-leopard.cyclic.app` recovered from the split
  array parts**.
* Real `vare.js` → `unconfigured_source` (webhook =
  `REPLACE_YOUR_WEBHOOK`, stager URL, keyword filter, `killdcop=true`).
* **Infected-Discord replica** (the raw stager with `%WEBHOOK%` replaced
  by an operator webhook exactly as `vare.js`'s `data.replace` does):
  rotation 163 unchanged, live webhook extracted → `built_sample`.
* **Electron asar replica** (`vare_setup_replica.exe`, ia32 PE +
  app.asar file table with `varesource/vareobf.js`): full decode from raw
  bytes (asar members stored verbatim), packaging component detected.
* **Negative controls**: `krysa-mini.exe` and `Sryxen.cpp` — not
  identified, exit 0. `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **Rebuilt samples re-randomize the rotation** — the exact rotation
   constant of a *rebuilt* javascript-obfuscator output differs per build;
   the extractor must (and does) re-solve the rotation per sample; 163 was
   verified for the shipped `injection/index.js` only.
2. **No shipped `VARE-Setup.exe` in the corpus** — the Electron legs are
   replica-validated; whether real wild builds always carry an
   `app.asar` (vs. an unpacked `varesource` dir in some versions) is
   unknown — the raw-byte approach handles both.
3. **`vareapi` npm dependency not inspected** (offline; assumed a
   Discord-embed helper lib) — `package-lock.json` transitive content
   unknown.
4. **Actor telemetry is per-build, not per-victim config**: `hooker()`
   posts to the author's cyclic.app server in *every* build — an IOC of
   the kit itself rather than a campaign value; the split-parts
   construction means naive URL scanning can miss it (the extractor checks
   both raw parts and decoded arrays).
5. Anti-VM blacklists (HWID UUIDs/usernames/hostnames) were catalogued
   from source but not converted into detection anchors (values are
   generic analyst-host lists).
