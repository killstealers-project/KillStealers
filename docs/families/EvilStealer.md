# Evil Stealer — family reference

Evil Stealer ("evil-stealer v1.0") is a **Node.js/Electron credential-stealer
kit** authored by GitHub actor `Evil559` (Telegram `t.me/evil_stealer`). The
kit ships a pre-obfuscated 818 KB `core.js` stealer, a 48-byte `config.js`
holding exactly one operator field (the Discord webhook), and a
3 KB `encryption.js` crypter that wraps core+config in an AES-256-GCM
envelope with PBKDF2-HMAC-SHA512/2145 key derivation and emits a
`coreAES.js` runner executed through `new Function('require', …)`.
electron-builder (Electron 23) packages the result as a portable Windows
exe. The extractor recovers the operator webhook by peeling the GCM
envelope straight out of the shipped binary's asar, using the masterkey
and blob embedded in the runner itself.

## 1. Family overview

* **Lineage:** Node.js/Electron stealer kit; the builder architecture
  (Electron GUI + AES envelope + `new Function` runner) parallels the
  Dedsec Stealer 2025 crypter — same runner idiom and masterkey-derivation
  idiom — but the constants differ (AES-256-**GCM** + 64-byte salt +
  PBKDF2 **2145** iterations vs. the dedsec-style CBC/100000/16-byte
  profile), pointing to a distinct author or derivative of a shared
  tutorial lineage.
* **Version covered:** `evil-stealer v1.0` (README title; package
  `build 1.0.0.exe`).
* **Language/runtime:** Node.js, Electron 23, electron-builder → portable
  Windows x64 exe.
* **Packer/protector:** javascript-obfuscator v4 on the config
  (controlFlowFlattening 1, deadCode 1, stringArrayEncoding **rc4**,
  selfDefending, splitStrings 5); `core.js` ships pre-obfuscated with the
  same toolchain (RC4 string array).
* **Components inventory** (source-only kit; no shipped exe in the corpus):

| role | path (under `work/x/source-codes/evil-stealer-zip/Evil Stealer/`) | size | sha256 |
|---|---|---|---|
| stub core (pre-obfuscated) | `evil-stealer-master/core.js` | 818 431 | `c86e013ad0cd285a1a837f5b7d6acd179e4976d3dc6557c38c4693ae66465eb2` |
| config sample | `evil-stealer-master/config.js` | 48 | `883a6423b53501df09a21b45845f2c7550e78d0e1b6480ec2e2df4d11fc31714` |
| crypter/builder | `evil-stealer-master/encryption.js` | 3 023 | `06d72f2a53ad8559ef968659f3b20af0037aa555fc242a5e1efe14a80f3c3278` |
| electron main | `evil-stealer-master/main.js` | 416 | `e2d0a5aa9c8228d78463f98d747c25914f045b4d0b277ed4f9723d92e03356d2` |
| build script | `evil-stealer-master/install.bat` | 108 | `0f4f3aaaca1f407a628e8e80bddf53b79190a385b672009c2544a337f75d9350` |
| package manifest | `evil-stealer-master/package.json` | 899 | `dff1bd37125af81b541b11693b9ddc6d9069e3bd045c839be61271dd4a5a1a0f` |
| README | `evil-stealer-master/README.md` | 2 900 | `62fa5aa2b65ac3627a8c4220dc576d16a81d11228613caf38fd77f287f682afe` |
| icon | `evil-stealer-master/icon.ico` | 43 476 | `82ed5950b377852532b0423137fd90c8f2fc84897e59d2121fda1c759ca62cbf` |

* Build flow (`install.bat`): `npm i` → `node encryption.js` →
  `npm run electron-builder --win`.

## 2. Kit provenance

Material arrived under
`work/x/source-codes/evil-stealer-zip/Evil Stealer/evil-stealer-master/`
(Ultimate-Stealer-Collection provenance per the YARA suite header: "derived
by fresh static analysis of the Ultimate-Stealer-Collection kit material").
It is the public GitHub source of `Evil559/evil-stealer`: the README is
the kit manual (install steps, feature list, "FUD 0/64" claim, Telegram
channel) and its screenshot URLs carry the repo owner handle. The
`run({ webhook: 'https://REPLACE_ME_WEBHOOK' })` placeholder plus the
README line "Replace _REPLACE_ME_ with your webhook in config.js" make
the hand-edit flow explicit — there is no GUI builder and no panel; the
operator is expected to edit `config.js` directly. Free public source —
no sale threads or paid credits to report; the actor surface is the
Telegram channel and the GitHub account (both in §6).

## 3. Technical analysis

### Builder ↔ stub coupling

```
config.js (hand-edited webhook) ─┐
                                 ├─ encryption.js: obfuscate(config.js); concat core.js + "\n" + obfuscated config
core.js (pre-obfuscated) ───────┘        │
                                          ▼ AES-256-GCM envelope
                                   coreAES.js runner: const decrypted = decrypt(`<base64 blob>`, '<masterkey>');
                                                       new Function('require', decrypted)(require)
                                          ▼
                                   electron-builder --win → portable build 1.0.0.exe
```

### Config storage + format (exact)

* **Single config field: the Discord webhook URL.**
* Builder side: `config.js` — `run({ webhook:
  'https://REPLACE_ME_WEBHOOK' })`; the user hand-edits the placeholder.
* **In the shipped binary:** the exe is an Electron portable app whose
  `app.asar` contains `coreAES.js`; that member carries the config as the
  **two literals of the `decrypt()` call** — the base64 blob and the
  masterkey string. The webhook itself is inside the decrypted plaintext
  (the obfuscated-config segment, RC4 string array). Asar file data is
  uncompressed, so a raw-byte regex over the exe recovers both literals.

### Crypto chain (encryption.js:53-87, hex-exact derivation)

1. `secret` = 50 random `[a-z0-9]` chars;
   `key = base64(sha256(String(secret))).substr(0,32)` — a 32-char ASCII
   **masterkey**.
2. `salt = random(64)`, `iv = random(16)`.
3. `aeskey = PBKDF2-HMAC-SHA512(masterkey, salt, 2145 iterations, 32 bytes)`.
4. `AES-256-GCM(aeskey, iv)`; blob =
   `base64( salt[64] || iv[16] || tag[16] || ciphertext )`.
5. The runner embeds the blob and masterkey verbatim — self-defeating,
   since both halves of the key material travel with the payload.

**Verified** (`work/analysis/_w2c/evil_crypto_check.py`): a round-trip
over the REAL corpus plaintext (`core.js` 818 431 B + `config.js`)
reproduces the exact input bytes (sha256 `c86e013a…` /
`883a6423…`), the webhook is recovered from the decrypted plaintext, and
the blob slicing (64/16/16) is verified.

### Notable behaviors

Capability claims come from the README (core is fully obfuscated —
marked as claims, not code-verified): 12 desktop wallets, 62
browser-extension wallets, passwords/cookies/autofills for
Chrome/Edge/Brave/Opera(GX/Neon)/Yandex, Telegram tdata, Discord
token+profile, device info; anti-VM/anti-debug; exfiltration as a zip plus
embeds to the Discord webhook. electron-builder's default `icon.ico` is
used — no visible icon/resource patching step.

## 4. YARA suite — `rules/evilstealer_suite.yar`

Two rules, both `meta.family = "Evil Stealer"`, dated 2026-12-15, TLP
AMBER.

| Rule | Weight | Detects what |
|---|---|---|
| `EvilStealer_Suite` | 3 | family-unique anchors, any one identifies |
| `EvilStealer_Suite_Support` | 1 | lineage-shared markers; 2 of 2 required; never identifies alone |

Anchor table (anchor → context → weight):

| anchor | context | weight |
|---|---|---|
| `REPLACE_ME_WEBHOOK` | `config.js:2` webhook placeholder | 3 |
| `evil-stealer v1.0` | `README.md:2` title | 3 |
| `t.me/evil_stealer` | `README.md:8` actor Telegram | 3 |
| `Evil559` | README screenshot URLs (GitHub repo owner) | 3 |
| `coreAES.js` | `encryption.js:89` output runner; `main.js:6` loads it | 3 |
| `2145, 32, 'sha512'` | `encryption.js:56,69` KDF constants | 3 |
| `bData.slice(0, 64)` | `encryption.js:65` blob slicing | 2 |
| `new Function('require', decrypted)(require)` | `encryption.js:87` runner idiom | 1 |

**Lineage notes:** the `new Function('require', …)` runner idiom is
shared with Dedsec-2025-style Node crypters and is therefore confined to
the weight-1 support rule — the suite header states it explicitly ("NOT
family-exclusive … never identify alone"). No Evil Stealer anchors were
demoted in `work/demotion_log.json` (nothing needed post-hoc demotion:
the six unique anchors scored zero FPs across the whole 17k-file corpus
and spot-checks against dedsec, empyrean and fleshstealer returned zero
hits). The FP matrix agrees: `EvilStealer_Suite` fired only on the kit's
own sources (`.gitignore`, `README.md`, `config.js`, `encryption.js`,
`main.js`) and on nothing foreign; `EvilStealer_Suite_Support` fired only
on the kit's own `encryption.js`. The KDF-constant anchor
(`2145, 32, 'sha512'`) is the strongest single identifier — a combination
no other corpus family uses.

## 5. Extractor — `toolsrc/evilstealerextractor/`

Go, stdlib crypto + the shared `grabberkit` report envelope. Contract:
`argv[1]` = sample path; `[EvilStealer]` progress lines on stdout;
`EvilStealer_extractor_output.json` in the CWD announced with
`KSEXTRACT:JSONFILE:<path>`; exit 0 = ran to completion (even when not
family), non-zero only for operational failures.

* **Identification gates:** anchor score over raw text (plus
  inflateable gzip/zlib streams) using the eight-anchor table above;
  the weight-3 set identifies on its own, `bData.slice(0, 64)` adds
  weight-2 corroboration, and the shared `new Function` idiom never
  identifies.
* **What it extracts (binary leg — exe / asar / `coreAES.js`):** finds
  the runner signature `const decrypted = decrypt(` with the two
  literals (base64 blob of ≥128 chars, quoted masterkey 16–64 chars — all
  quote styles tolerated), peels the blob (`salt=b[0:64],
  iv=b[64:80], tag=b[80:96], ct=b[96:]`), derives the key with
  PBKDF2-HMAC-SHA512/2145, AES-256-GCM-decrypts with the 16-byte IV
  (Go GCM arbitrary-nonce path), then regexes the decrypted core+config
  for `https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]{20,}`.
* **Variant branches:** `built_sample` (binary leg, config recovered),
  `unbuilt_config` (config.js template), `crypter_tool` (encryption.js),
  `electron_main_source` (main.js), `kit_docs` (README) — five legs
  covering every kit component.
* **Documented boundary:** when the config segment is rc4-obfuscated (a
  faithful build), recovering the webhook plaintext needs a JS
  deobfuscator — the envelope decrypt and anchor identification still
  hold without it.
* **JSON output shape:** shared `grabberkit.Report` envelope — `tool,
  version, input{path,size,sha256}, family, identified, variant,
  components[{type,version,detail}], config{}, config_notes, crypto[],
  iocs{discord_webhooks[], telegram_tokens[], telegram_chats[], c2[],
  gates[], btc_wallets[], eth_wallets[], other[]}, artifacts[], notes`.
  Static only — sample never executed, no network, no writes outside the
  CWD JSON.

## 6. IOCs

Hard-coded kit identity (present in every build / every kit copy):

| value | kind | source file |
|---|---|---|
| `https://t.me/evil_stealer` | actor Telegram channel | `README.md` |
| `https://github.com/Evil559/evil-stealer` | kit repository | `README.md` (screenshot URLs) |

**No live webhook ships with the kit** — `config.js` carries the
`https://REPLACE_ME_WEBHOOK` placeholder only; any webhook recovered from
a shipped exe is operator campaign infrastructure, never kit
infrastructure. Infrastructure URLs implied by the stack (Discord
webhook API, Electron runtime) are generic and not listed as kit IOCs.

## 7. Validation record

**Validation record pending** — no `work/validations/evil-stealer.json`
exists for this family at the time of writing. The analysis-side crypto
verification stands (§3: round-trip over the real corpus plaintext,
`work/analysis/_w2c/evil_crypto_check.py`), but the extractor's
target/result matrix and negative controls have not been recorded by the
implementation agent. Do not assume extractor validation coverage.

## 8. Limitations & known gaps

1. **No shipped exe in the corpus:** the asar/Electron-portable offset
   details come from public electron-builder format documentation, not
   byte-verified against a real Evil Stealer build (flagged as an
   assumption in the analysis). The runner-literal regex approach is
   offset-independent by design, which mitigates but does not eliminate
   this.
2. **Fully obfuscated core:** feature claims (wallets, browsers, tdata,
   anti-VM) rest on the README alone — marked as claims, not verified
   against code.
3. **RC4 config segment:** in a faithful build the webhook sits inside
   the javascript-obfuscator rc4 string array of the decrypted config;
   the extractor documents this boundary rather than shipping a full JS
   deobfuscator.
4. **Icon/resource patching unknown:** nothing in the kit shows
   icon/resource patching beyond electron-builder's default `icon.ico`;
   a wild builder that re-icons output does not change detection but
   does change triage expectations.
5. **Validation gap:** see §7 — no validation record exists yet; treat
   extractor behavior on real Electron builds as unverified until the
   record lands.
