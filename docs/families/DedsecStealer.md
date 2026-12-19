# Dedsec Stealer 2025 — family reference

Dedsec Stealer 2025 is a **Node.js/JavaScript stealer with a Doenerium-derived
payload** (same keyword list, `C:/ProgramData/Steam/Launcher` staging dir,
`doenerium6969/wallet-injection` fake-wallet asar payloads), rebranded as a
French-actor ("DedSec" — note the `REMPLACE_ME` misspelling) builder kit. The
kit ships the full **Electron builder GUI** ("Dedsec Builder" v2.0), the
`stub.js` stealer source, two **crypters** (`crypter.js` for Discord,
`cryptertele.js` for Telegram builds), a JSConfuser wrapper, an icon
resource editor, and an installer that drops a second stage. Build chain:
the crypter replaces the webhook placeholder, **AES-256-CBC-encrypts the
entire stub source** (PBKDF2-HMAC-SHA512/100000 key derivation) and embeds
the four values (ciphertext, masterkey, salt, IV) into a runner
(`decrypt("<…>","<…>","<…>","<…>")` + `new Function('require', …)`);
the runner is JSConfuser-obfuscated and packed with
`pkg --targets node14-win-x64 --compress=GZip` into a PE whose virtual
filesystem is appended at the end. The whole crypto is self-defeating —
key material ships next to the ciphertext — and the extractor implements
the full chain, verified round-trip on the real stub.js bytes.

## 1. Family overview

* **Lineage**: Doenerium-derived payload (fake-wallet asar injections,
  staging dir), rebranded as a French "DedSec" kit.
* **Version**: "Dedsec Stealer 2025"; builder GUI v2.0
  (`gui/package.json` name "Dedsec Builder").
* **Language/runtime**: JavaScript (Node.js 14 target via `pkg`);
  Electron builder GUI.
* **Packer/protector**: JSConfuser ("medium" preset) on the runner +
  AES-256 envelope; final stub compiled with
  `pkg --targets node14-win-x64 --compress=GZip`.
* **Actor hints**: `t.me/dedsecstealer`; GitHub org `dedsec1313` (stub
  reset URL + dropper repo `homeddep31`); TG usernames `@m13majestic`,
  `@Yusufls18` embedded in every exfil embed.
* **Components inventory** (source-only kit, under
  `work/x/source-codes/dedsec-stealer-2025-zip/Dedsec Stealer 2025/`):

| role | path | size | sha256 |
|---|---|---|---|
| stub source (stealer) | `stub/stub.js` | 164 973 | `2fad7326a2be61200c4e80539c282680106b6e0ae47493203f0fbdcc414a745d` |
| Discord crypter | `stub/crypter.js` | 19 311 | `07d5e03d6ceae71b1b2aaf15e16d243a6257fad49b95aa9ca670b19c6d9e317f` |
| Telegram crypter | `stub/cryptertele.js` | 19 012 | `dc3ac817df7dc18951a7445228ebe1601f32b23f33eb0f5125d7d5dad521a6fa` |
| JSConfuser obfuscator | `stub/jscrypter.js` | 2 099 | `675892894c90e1205303f4c3a32fc73e98cf98e3923ca3c0de2194428e93e48a` |
| feature toggler | `stub/features.js` | 6 058 | `7158c4e1212c9ff525469dc44b91412cbfe9d2651710e9d2191708535b4b8bb0` |
| builder GUI (Electron) | `gui/` (main.js, src/*) | — | `7e524e8336451511ae5bfbebb44a2e1e917852d9291826aa3fabc158818b7a04` (main.js) |
| resource editor | `build/ressources.mjs` | 3 447 | `e2d4d8736e09dcc601051f00bb64d6c56fe909d28f18f1ed6db19efbca485191` |
| installer (2nd-stage dropper) | `install.bat` | 679 | `92cf1aa741e14f6a67557d6021ad6be0d044fec676f8277a0f1bd1b81487ec5d` |
| launcher | `start.bat` | 170 | `5f6de8f13e91f508cf0e0074b15d11e4f6f96c3cfc428c98e048d31a89441476` |
| config sample (empty) | `gui/info.json` | 79 | — |
| icons | `icon/*.ico` (chrome/epic/timer…) | 36k–410k | — |

No shipped PE in the corpus (`builder=true`, `stub=true`, `panel=false`).

## 2. Kit provenance

Ultimate-Stealer-Collection source-codes entry: the complete kit tree
above. Embedded credits: "Ressources editor made by t.me/dedsecstealer"
(ressources.mjs:11); `stub.js` self-credits `@m13majestic @Yusufls18 |
t.me/dedsecstealer` on every exfil embed; `gui/package.json` name
"Dedsec Builder". The kit-update URL (`raw.githubusercontent.com/
dedsec1313/dedsecstealer/.../stub/stub.js`) shows the GitHub org is the
distribution channel. No authored YARA/writeup/extractor shipped — the
anchors, the crypto chain and the extractor were re-derived by fresh
static analysis; the crypto round-trip was executed on the real stub.js
bytes (`_w2c/dedsec_crypto_check.py`).

## 3. Technical analysis

### Config storage

* **Builder side**: `gui/info.json` —
  `{"discordWebhookURL","telegramBotToken","telegramChatID"}` (empty
  strings in the sample). Feature toggles in `gui/src/checkbox.json`
  (`games, browsers, filevpn, backupcodes, wallet, disableuac,
  computerinfo, hideconsole, startup, antivm`); bind URL in
  `gui/src/link.json`.
* **Stub side**: plain JS constants in stub.js (lines 27-30):
  `const url='BINDER-LINK-HERE'; const botToken='YOURBOTTOKEN'; const
  chatId='YOURCHATID'; const discordWebhookUrl='REMPLACE_ME';`
* **Shipped binary**: the ENTIRE stub.js (with webhook baked in) is
  AES-encrypted and embedded as a base64 blob inside the runner
  (`node_modules/input.js` → JsConfuser-obfuscated to `build/index.js` →
  `pkg` exe). In the PE the config lives in the pkg virtual-filesystem
  payload (appended at the end of the PE), as the arguments of
  `decrypt("<encryptedData>","<encryptionKey>","<salt>","<iv>")` (4
  base64 values). Serialization is JS source text — config recovered by
  regexing the decrypted stub source for the four `const` assignments.

### Crypto chain (hex/base64 exact, from `stub/crypter.js:22-42,80-96`)

1. `secret = random(32)`; `encryptionKey =
   base64(sha256(String(secret))).substr(0,32)` — a 32-char ASCII
   **masterkey string** (NOT the AES key itself).
2. `iv = random(16)`, `salt = random(16)` (base64 in the runner).
3. `key = PBKDF2-HMAC-SHA512(masterkey, salt, 100000 iters, 32 bytes)`.
4. `AES-256-CBC(key, iv)` encrypt UTF-8 stub source → PKCS7 → base64
   `encryptedData`.
5. Runner embeds all four values verbatim:
   `const decrypted = decrypt("${encryptedData}", "${encryptionKey}",
   "${salt}", "${iv}");` then `new Function('require', decrypted)(require);`

**Verified**: round-trip encrypt→decrypt reproduces the exact 164 973-byte
stub source (sha256 `2fad7326a2be61200c4e80539c282680106b6e0ae47493203f0fbdcc414a745d`);
PBKDF2-SHA512/100000 confirmed as the KDF; webhook value recovered from
the decrypted text. The whole crypto is **self-defeating**: key material
ships next to the ciphertext.

### Notable behaviors

Feature toggles (incl. `antivm`, `disableuac`, `startup`,
`hideconsole`); browser/wallet/game grabbing with backup-code theft;
Discord and Telegram exfil variants (two crypters); binder/link feature
(`BINDER-LINK-HERE`); Doenerium-lineage fake-wallet injection (atomic.asar
/ exodus.asar dropped into `C:/ProgramData/Steam/Launcher` staging);
2nd-stage dropper in `install.bat`; icon/resource editor for victim-binary
dressing.

## 4. YARA suite — `rules/dedsecstealer_suite.yar`

Two rules (identify rule not PE-guarded — anchors appear in kit text and
packed blobs alike):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `DedsecStealer_Suite` | 3 | high | `REMPLACE_ME` ∨ `BINDER-LINK-HERE` ∨ `t.me/dedsecstealer` ∨ `dedsec1313` |
| `DedsecStealer_Suite_Support` | 1 | low | 2-of-4: `imYD7uep15`, `Dedsec Builder`, `ProgramData/Steam/Launcher`, `doenerium6969/wallet-injection` |

Anchor table (analysis anchors.json):

| anchor | kind | context | weight |
|---|---|---|---|
| `REMPLACE_ME` | string | stub.js:30 webhook placeholder, replaced by crypter.js | 3 — French-misspelled, kit-exclusive |
| `BINDER-LINK-HERE` | string | stub.js:27 bind-url placeholder | 3 — paired with REMPLACE_ME |
| `t.me/dedsecstealer` | string | exfil embed footer + GUI credits (stub.js:464,517,569,709,1324…) | 3 — actor Telegram |
| `dedsec1313` | string | GitHub org (stub reset + dropper repo) | 3 — actor account |
| `imYD7uep15` | string | 2nd-stage dropper exe name in install.bat/start.bat | 2 — kit delivery marker |
| `Dedsec Builder` | string | gui/package.json name | 2 — builder identity |
| `ProgramData/Steam/Launcher` | string | stub.js:22 staging dir | 1 — **supporting only** (Doenerium lineage) |
| `doenerium6969/wallet-injection` | string | fake-wallet asar URLs stub.js:25-26 | 1 — **supporting only** (Doenerium lineage) |
| `pbkdf2Sync(masterkey, salt, 100000, 32, 'sha512')` | string | crypter.js:25 / cryptertele.js:15 | 2 — code-level |

**Lineage notes.** `work/demotion_log.json` has **no dedsec entry** — no
anchors were demoted — but the shipped suite header quarantines the two
Doenerium-lineage markers (`ProgramData/Steam/Launcher`,
`doenerium6969/wallet-injection`) as NOT family-exclusive: they tag the
*payload lineage* (shared with wild Doenerium builds), not this kit. The
FP matrix shows `DedsecStealer_Suite` firing on 16 files — **all inside
the family's own source tree** (stub.js, crypter.js, cryptertele.js,
jscrypter.js, features.js, binder.js/resetbinder.js, the Electron GUI
html/js, install.bat, start.bat, ressources.mjs, script_*.js) — with
**zero cross-family fires**; the generic `REDLINE_WALLET_PARSER_CONFIG`
and `META_WALLET_EXTENSION_HUNT` meta rules also fire on `stub.js`
(wallet-extension machinery, expected). Whole-corpus `rg -F` FP check
(17k files): every anchor matched only inside the dedsec tree;
spot-check vs empery an/evil-stealer/fleshstealer: 0/8 anchors present.

## 5. Extractor — `toolsrc/dedsecstealerextractor` (binary: `extractors/DedsecStealer`)

```
Usage:   extractors/DedsecStealer <sample-path>
Output:  [DedsecStealer] progress lines on stdout
         DedsecStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib (incl. `compress/gzip`, `compress/zlib` for the pkg VFS) +
`toolsrc/grabberkit` (PBKDF2-SHA512, AES-CBC). Static parse only, never
executed, no network, no writes outside the CWD JSON artifact. Two legs:

* **Shipped-binary leg** (`handleBinary`): text candidates = raw bytes +
  every inflateable gzip/zlib stream (pkg-VFS best-effort); JsConfuser
  string-concealment concatenations are merged (`"a"+"b"` → `ab`);
  parse the `decrypt(ct, masterkey, salt, iv)` call — or fall back to a
  bounded shape-based base64 cluster (runs ≥256 = ciphertext, 32-char =
  masterkey, 22–24-char decoding to 16 bytes = salt/IV, bounded
  combinatorics). Then `decryptEnvelope`: key = PBKDF2-HMAC-SHA512
  (masterkey ascii, salt, 100000, 32); pt = AES-256-CBC decrypt + PKCS7
  strip; validity gates (≥128 bytes, mostly printable, JS-looking —
  `const`/`function`/`require`). The plaintext **must carry family
  anchors** (t.me/dedsecstealer or the stub const set + Doenerium
  lineage) to identify → variant `built_sample`, components
  `pkg-runner`; then regex the four `const` assignments (webhook, bot
  token, chat id, bind URL) and harvest IOCs (wallet-injection URLs,
  dedsec1313 URLs, actor handles).
* **Kit-text leg** (`handleText`): `stub.js` template → variant
  `unbuilt_stub` (4 config consts + placeholders; `built_sample` if real
  values) — `crypter.js`/`cryptertele.js` → `crypter_tool` with the
  crypto record; `install.bat` → `installer_script` with the
  `imYD7uep15` dropper IOC; GUI sources → `builder_gui_source`;
  other kit docs → `kit_docs`. Score ≥ 3 with the kit anchors to
  identify; `harvestIOCs` collects the Doenerium injection URLs, the
  dedsec1313 raw URLs, and the actor Telegram strings.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{
discord_webhook, telegram_bot_token, telegram_chat_id, bind_url},
placeholders[]}, config_notes, crypto[{scheme,kdf,key_hex,iv_hex,notes}],
iocs{…}, notes`. Variants ∈ {`built_sample`, `unbuilt_stub`,
`crypter_tool`, `builder_gui_source`, `installer_script`, `kit_docs`}.

## 6. IOCs

No live webhook/token values (info.json empty in this sample); recovered
kit-side IOCs:

| value | kind | source |
|---|---|---|
| `https://raw.githubusercontent.com/dedsec1313/dedsecstealer/refs/heads/main/stub/stub.js` | kit-update URL | `gui/src/scripts/script_build.js:92` |
| `https://raw.githubusercontent.com/dedsec1313/homeddep31/98c617bc1e114652e6f2a20c18fb2e8b990407a0/imYD7uep15.exe` | dropper/2nd-stage download | `install.bat` |
| `https://github.com/doenerium6969/wallet-injection/raw/main/atomic.asar` | fake-wallet injection (Doenerium lineage) | `stub.js:25` |
| `https://github.com/doenerium6969/wallet-injection/raw/main/exodus.asar` | fake-wallet injection | `stub.js:26` |
| `t.me/dedsecstealer`, `@m13majestic`, `@Yusufls18` | actor TG | `stub.js:464` etc. |
| `imYD7uep15.exe` | 2nd-stage binary name | `install.bat`/`start.bat` |

## 7. Validation record

**v1.1.0 (v0.4.2 double-check):** two hot-path fixes. (1) The
shape-based envelope fallback iterated ct x key x salt x iv and ran a
100k-iteration PBKDF2-HMAC-SHA512 per combo - base64-rich .NET DLLs
(Mono.Cecil, Newtonsoft.Json) burned 10-14s of CPU per off-family run;
the derived key is now cached per (masterkey, salt) and a 32-derivation
budget caps the process (real stubs need one). (2) Inflate candidates are
bounded (1MB/stream, 12 streams, 8MB total) and an exact prefilter gates
the regex battery - negative runs are back to milliseconds.

`work/validations/dedsec-stealer.json`:

* **Target**:
  `work/x/source-codes/dedsec-stealer-2025-zip/Dedsec Stealer 2025/stub/stub.js`
* **Exit 0, identified: true** — the real stub.js → variant `unbuilt_stub`
  with the 4 config consts + placeholders (score 11 via REMPLACE_ME /
  BINDER-LINK-HERE / t.me/dedsecstealer + lineage markers); config keys:
  `discord_webhook`, `telegram_bot_token`, `telegram_chat_id`,
  `bind_url`, placeholders.
* Kit-side artifacts also validated: `crypter.js` + `cryptertele.js` →
  `crypter_tool` (PBKDF2-SHA512/100000 + AES-256-CBC crypto record);
  `install.bat` → `installer_script` (imYD7uep15 dropper IOC);
  `gui script_build.js` → kit docs (dedsec1313 kit-update URL).
* **PE-side envelope vector verified on synthetic fixtures** built in
  `work/fix/dedsec-stealer` from the REAL stub.js bytes:
  `plain_fixture.exe` (runner `decrypt(ct,masterkey,salt,iv)` call →
  PBKDF2-SHA512/100000 → AES-256-CBC → 165 KB stub source decrypted,
  webhook + TG placeholders + binder consts extracted) and
  `vfs_fixture.exe` (JsConfuser-style split-quoted chunks merged +
  gzip pkg-VFS-like appended payload inflated → same chain end-to-end).
* Negative controls: antarctida PE + hawkish main.py → no envelope,
  `identified:false`, exit 0. `go build` + `go vet` clean.
* Suite matrix: `DedsecStealer_Suite` fires on the 16 family source files
  (TP); zero cross-family fires (§4).

## 8. Limitations & known gaps

1. **No shipped PE in corpus** — the pkg VFS offset math follows pkg's
   public format, not byte-observed on a real Dedsec exe (marked
   assumption); the binary leg is fixture-validated only.
2. **JsConfuser string-concealing may split the base64 blobs** — the
   extractor merges adjacent quoted chunks, but heavier presets could
   defeat the `decrypt(…)` call regex; the shape-based base64-cluster
   fallback is bounded and may miss heavily scattered envelopes.
3. **2nd-stage content unknown** — `imYD7uep15.exe` was not downloaded
   (static-only policy); its behavior is uncharacterized.
4. **Doenerium-lineage markers are shared in the wild** — a vanilla
   Doenerium build (not this kit) carrying
   `ProgramData/Steam/Launcher` / `doenerium6969/...` scores only the
   weight-1 support rule; that is by design (lineage tag, not kit ID).
5. The crypto is self-defeating (key ships with the ciphertext), so the
   envelope is decryptable — but if a future kit build moved the key out
   of the runner (e.g. remote fetch), the binary leg would recover only
   the ciphertext, not the config.
