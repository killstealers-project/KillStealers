# Fancy Wallet Monitor & Recovery (Wallet-Stealer) — family reference

"Fancy Wallet Monitor & Recovery v1.3.2 (FUD)" is a **native C++ (MSVC)**
wallet stealer / targeted keylogger leaked as source on GitHub
("Wallet-Stealer-main", VS solution `exouds.sln`), with Polish-language
comments and log strings. It watches for foreground target windows (file
wallets, browser-wallet exes, browsers), arms a `WH_KEYBOARD_LL` keylogger,
captures the password on ENTER, decrypts the victim's wallet vault
on-the-fly (MetaMask/Exodus, PBKDF2/scrypt + AES-256-GCM) to read balances,
zips the wallet data with bundled miniz and exfiltrates to a **Discord
webhook** (multipart chunking) plus an optional Discord-bot side channel
that creates per-victim channels and accepts remote rescan/alert commands.
There is **no builder and no config crypto**: the operator edits the
webhook constant in source and recompiles. The kit's wallet-path fragments
are hidden behind repeating-key XOR with `super_secret_key_123` — the key
itself ships as a plaintext constant, which is the family's strongest
anchor. The extractor recovers the webhook (the leaked source retains the
**original author webhook — live infrastructure**), the XOR key and the
de-obfuscated wallet paths.

## 1. Family overview

* **Lineage/brand:** "Fancy Wallet Monitor & Recovery" (README branding,
  v1.3.2 "FUD"); two stub generations inside one leak — current
  `main.cpp` (v3.0 "DCBot Integration") and legacy `exouds.cpp`
  (v8.0 "Spectre" — older standalone variant with a webhook placeholder).
* **Language/runtime:** native x86/x64 C++, MSVC
  (`/subsystem:windows /entry:WinMainCRTStartup`), winhttp-based exfil;
  dependencies: OpenSSL, nlohmann/json, miniz 1.15 (bundled).
* **Packer:** none — plain native compile.
* **Components:** builder = **false** (operator edits source and
  recompiles), stub = true, panel = false.
* **Actor hints:** Polish-language development ("Wysyłanie danych na
  webhook…", "Znaleziono portfele…"); README hosts its screenshots on the
  author's Discord attachment CDN.
* **Targets:** file wallets (Exodus, Atomic, Electrum, Armory, Guarda,
  Jaxx, Zcash, Bitcoin/Litecoin Core, Monero GUI, Ledger Live), browser
  extensions (MetaMask, Phantom, Coinbase, Ronin), offline/paper wallet
  files.
* **Component inventory** (source-only corpus, under
  `x/source-codes/wallet-stealer-main-zip/Wallet-Stealer-main/`):

| file | role | lines | sha256 |
|---|---|---|---|
| `main.cpp` | current main (v3.0 "DCBot Integration") | 826 | `84bb56c7c8b956b7b2cc66a3f1cf1bd9922543034c26c7cc7cb83c1d992e0072` |
| `exouds.cpp` | legacy standalone (v8.0 "Spectre"), webhook placeholder | 532 | `fd7e19839761524bda9cf3ba7ba6334937e64a0895a94e00d6bfe0fd55f260db` |
| `browsewallet.cpp` | browser-wallet discovery/monitor/exfil | 803 | `7060159771f91bca2db1c64ae621c658514738ce4907dca13b48da4254a887aa` |
| `filewallet.cpp` | file-wallet discovery + zip exfil | 621 | `10cbf5c959b04d47fcc1ced8300bdf5c0636deec5aedfc7214ff5e6d26bfb42d` |
| `metamask.cpp` | MetaMask vault grabber + chunked multipart send | 538 | `c4f6a5f8f066f5871399d6ac08f77fa79efb08be42b42f115e22e0e0cfced6cf` |
| `wuncrypt.cpp` | vault decryptor (MetaMask / Exodus SECO) | 1048 | `0eba8090d0bf8494345a50037fbba4da44b00cdc0a5ea8fffea314b8eaff101c` |
| `dcbot.h` | Discord-bot module header (**dcbot.cpp missing from the leak**) | 46 | `37ed7d74b210bb8791820535c8287470a1a1586f8a0d7bc4bdb1486d0cef38fe` |
| `common.h` | shared structs (BotConfig…) | 98 | `e57263ce0eed83ffa1c1f761245d873bf6e2e920743989fd2192f62dd8bb0dd5` |
| `json.hpp` | nlohmann/json third-party | — | `9bea4c8066ef4a1c206b2be5a36302f8926f7fdc6087af5d20b417d0cf103ea6` |
| `miniz*.{c,h}` | miniz 1.15 zip (public domain) | — | — |
| `x.log` | runtime log file (0 bytes in corpus) | — | — |
| `README.md` | kit advertisement | — | `43e09164a40417d8029f787802618e645e27d236d730a27ab90f2bae48d1a85b` |

Note: the vcxproj lists `dcbot.cpp`, but the file is absent — **the leak
will not link as-is** (§8).

## 2. Kit provenance

GitHub leak distribution: repo name "Wallet-Stealer-main", README
marketing "Fancy Wallet Monitor & Recovery v1.3.2 (FUD)" with
supported-wallet badges and webhook screenshots (hosted on the author's
Discord attachment CDN — see §6). The corpus arrived inside the
Ultimate-Stealer-Collection batch under
`x/source-codes/wallet-stealer-main-zip/` with **source only, no
compiled sample, no authored YARA/writeup**; every deliverable below was
re-derived by fresh static analysis (W5-a). Because there is no builder,
the "sale thread" model does not apply: the operator obtains source,
edits `g_webhookUrl` (and ideally `getBotToken()`), and recompiles with
MSVC + OpenSSL + nlohmann/json.

## 3. Technical analysis

### Config storage

* **Webhook (current main):** `common.h` declares `getWebhookUrl()`;
  implemented in `main.cpp` L183 as
  `static const std::string g_webhookUrl = "https://discord.com/api/webhooks/1411489684294467654/8dUvYcXnQd8ANja33Qb7qjPTx3n5eFRWEeCucC4Efnwm5mqknX7H5-Q3f1ogM9DyNewR";`
  — in a compiled build a **plaintext ASCII string in .rdata**. The
  leaked source retains the **original author webhook** (live IOC, §6).
* **Webhook (legacy `exouds.cpp`):** L44 placeholder constant
  `"------>>>>>WEBHOOK WEBHOOK WEBHOOK …<<<<<------` to be replaced by the
  operator.
* **Discord bot token:** `getBotToken()` declared (`dcbot.h` L20); the
  definition lives in the **missing `dcbot.cpp`** — the token constant is
  not present in the corpus.
* **BotConfig runtime struct** (`common.h` L12-24): `fake_alert,
  webhook_send, dcbot_send, autostart, file_wallet_paths,
  file_wallet_exe_paths, browser_wallet_paths, offline_wallet_paths,
  discord_guild_id, discord_category_id` — initialized/saved by
  `initialize_bot_module()`/`update_and_save_wallets()` (both in the
  missing dcbot.cpp); persisted file format unknown (likely JSON, given
  json.hpp usage).

### Crypto

* **Config crypto: none.** The webhook is a plaintext string; builder
  coupling is "edit and recompile".
* **Evasion XOR (verified on real bytes):** `main.cpp` L678-691 builds
  wallet-path fragments via `xor_crypt(fragment, "super_secret_key_123")`
  (repeating-key XOR) so the cleartext paths are absent from the binary's
  string table. Verified round-trip of all 12 fragments, e.g.
  `\Exodus\exodus.wallet` → `2f 30 08 0a 16 2a 00 39 06 0a 0a 10 2a 18 4b 0e …`
  → back. **The key itself is a plaintext .rdata constant** — a perfect
  detector anchor; any obfuscated path in a sample decrypts with it.
* **Victim vault decryption (`wuncrypt.cpp`, OpenSSL):**
  * MetaMask vault: PBKDF2/scrypt-derived key + AES-256-GCM (nested blob
    handling, miniz-decompressed).
  * Exodus SECO: v4-experimental = PBKDF2-HMAC-SHA256, **10 000
    iterations**, zero-salt special case (L466-468); v4 = scrypt
    (n,r,p params); nested AES-256-GCM blob-in-blob walk (L110-151).
  * Key material = the victim's password (captured by the keylogger) +
    per-vault salt/iv/tag from the wallet files — per-victim crypto, not
    config crypto.

### Behaviors

* **Keylogger** (`WH_KEYBOARD_LL`) armed only while a target process
  window is foreground; captures the password on ENTER.
* **Balance recovery** through on-the-fly vault decryption (above).
* **Exfil:** zip (miniz) → Discord webhook with multipart chunking; the
  Discord-bot side channel creates per-victim channels (guild/category ids
  in BotConfig) and accepts remote rescan/alert commands.
* **Persistence:** schtasks autostart.
* **Lure:** fake TaskDialog error; **anti-VM** via disk-size heuristic;
  **dead-code "distraction" functions** (`distraction1_calculateSum`).

## 4. YARA suite — `rules/walletstealer_suite.yar`

2 public rules, `meta.family = "Fancy Wallet Monitor & Recovery
(Wallet-Stealer)"`. Both rules are **PE-guarded**
(`uint16(0) == 0x5A4D`) — the family's corpus is source-only, but the
shipped detection target is the compiled native stub.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `WalletStealer_Suite` | 3 (high conf.) | `super_secret_key_123` (XOR key constant) or `main.cpp v3.0 - DCBot Integration` (boot log literal, written to x.log every run) | PE and 1-of-2 |
| `WalletStealer_Suite_Support` | 1 (low conf.) | 2-of-6: Spectre legacy banner, `[Wuncrypt\|SECO]`, `distraction1_calculateSum`, XOR-fragment hex head, README branding, `x.log` | PE and 2-of-6 |

Anchor table (from `work/analysis/wallet-stealer/anchors.json`):

| anchor | kind | context | weight |
|---|---|---|---|
| `super_secret_key_123` | string | main.cpp L676+ — repeating-key XOR key for wallet-path fragments; ships as plaintext .rdata constant | 3 |
| `main.cpp v3.0 - DCBot Integration` | string | main.cpp L643 boot log message written to x.log on every run | 3 |
| `Aplikacja uruchomiona (v8.0 - Spectre).` | string | exouds.cpp L84 — legacy-generation boot log | 2 |
| `[Wuncrypt\|SECO]` | string | wuncrypt.cpp log tags (Exodus vault decryptor) | 2 |
| `distraction1_calculateSum` | string | dead-code distraction function names (anti-analysis) | 2 |
| `{ 2f 30 08 0a 16 2a 00 39 06 0a 0a 10 2a 18 4b 0e }` | hex | first 16 bytes of XOR(`\Exodus\exodus.wallet`, key) — embedded obfuscated-fragment signature | 2 |
| `Fancy Wallet Monitor & Recovery` | string | README.md branding | 2 |
| `x.log` | string | runtime log filename | 1 |

**Lineage notes:** no demotions are recorded for this family in
`work/demotion_log.json`, and the FP matrix
(`work/fp_matrix.json`) shows **zero fires in either direction** — no
`WalletStealer_*` rule fires on any other family's corpus, and no other
suite fires on this family's corpus (the PE guard plus the family-unique
anchors make both directions quiet). The single deliberately demoted
anchor, per the suite header: **`x.log`** — a generic-ish filename that
must only ever appear in the supporting rule, never identify alone.
Deliberately *not* used as anchors: the hard-coded browser-extension id
map (MetaMask `nkbihfbeogaeaoehlefnkodbefgpgknn` etc.) — generic across
stealers, AND-condition material only.

## 5. Extractor — `toolsrc/walletstealerextractor` (binary: `extractors/WalletStealer`)

```
Usage:   extractors/WalletStealer <sample-path>
Output:  [Wallet] progress lines on stdout
         WalletStealer_extractor_output.json in the CWD, announced with
         KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also for identified:false)
         2 = usage, 1 = operational failure
```

Go (grabberkit scaffold); static parse only.

**Identification gate:** any of the seven string anchors (XOR key, DCBot
banner, Spectre banner, `[Wuncrypt|SECO]`, distraction function,
webhook placeholder, README branding); the XOR-fragment hex head
(`2f 30 08 0a 16 2a 00 39`) identifies standalone; `x.log` corroborates
only in combination with the key/banner.

**What it extracts:**

* **Webhook:** regex
  `https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+` over
  the whole file (source constant or compiled .rdata); multiple hits →
  `webhook` + `webhook_extra`; the legacy placeholder → reported as
  `placeholder (------>>>>>WEBHOOK WEBHOOK … <<<<<------)`.
* **Discord bot token** (dcbot module, missing from the leak): shape
  scan `[A-Za-z0-9]{24}\.[A-Za-z0-9-]{6}\.[A-Za-z0-9-]{27,38}`,
  excluding webhook matches — opportunistic for full builds.
* **Wallet path fragments**, three input forms merged and deduplicated:
  1. source form `xor_crypt("<fragment>", key)`;
  2. compiled plaintext path literals in .rdata
     (`\Exodus|atomic|Electrum|Armory|Guarda|Zcash|Bitcoin|Litecoin|Monero|
     Ledger Live|com.liberty.jaxx…`);
  3. **XOR-obfuscated byte runs**: every offset where `data[o] ^ 's' ==
     '\'` starts a candidate, decrypted forward under the repeating
     20-byte key, with the key-padding artifacts trimmed (zero padding
     decodes to the key itself).
* **Behavior components** derived from present strings: schtasks
  autostart (persistence), wuncrypt vault decryptor (MetaMask/Exodus
  SECO — PBKDF2/scrypt + AES-256-GCM), dead-code distraction + disk-size
  anti-VM (anti-analysis); a `Crypto` entry documents the XOR-evasion
  scheme with the key in hex.

**Variants:** `built_sample` (PE with live `http` webhook),
`unconfigured_source` (legacy exouds.cpp placeholder intact),
`source_kit` (source with fragments/key — webhook on the file is the
original author webhook), `kit_artifact` (wuncrypt.cpp / README.md
etc.).

**JSON output shape** (`grabberkit.Report`): `tool, version,
input{path,size,sha256}, family, identified, variant, components[{type,
detail}], config{fields{webhook, webhook_extra, bot_token, xor_key,
wallet_paths}, wallet_paths[], config_notes}, crypto[{scheme, key_hex,
notes}], iocs{discord_webhooks[]…}`.

## 6. IOCs

| kind | value | source |
|---|---|---|
| **live Discord webhook** | `https://discord.com/api/webhooks/1411489684294467654/8dUvYcXnQd8ANja33Qb7qjPTx3n5eFRWEeCucC4Efnwm5mqknX7H5-Q3f1ogM9DyNewR` — the **original author webhook retained in the leak**: anyone compiling the leak as-is exfiltrates here | `main.cpp` L183 |
| author CDN screenshots | `https://cdn.discordapp.com/attachments/1337604131992502272/1414075851028562030/image.png` (+ `…1414075926031106080`) | `README.md` |
| XOR evasion key | `super_secret_key_123` (plaintext constant in every build) | `main.cpp` L676 |
| runtime artifact | `x.log` written next to the exe | `main.cpp` L171, `exouds.cpp` L77 |
| persistence | schtasks autostart | `main.cpp` |

Whether operators rebuild with their own webhook or (lazily) ship the
author webhook as-is is unknown — treat the webhook as **active malicious
infrastructure** regardless.

## 7. Validation record

From `work/validations/wallet-stealer.json` (source-only kit, no compiled
sample in corpus — validated on real source artifacts + a synthetic
compiled replica):

* **Real `main.cpp`:** `identified: true`, exit 0 — via the XOR key +
  `main.cpp v3.0 - DCBot Integration` banner; author webhook extracted
  exactly per analysis §7 (L183) + **52 wallet path fragments** including
  all 12 `xor_crypt` fragments + the XOR key; variant `source_kit` with
  the retained-webhook IOC note.
* **Real `exouds.cpp`:** legacy v8.0 Spectre banner + the
  `---->>>>>WEBHOOK` placeholder → variant `unconfigured_source`.
* **Real `wuncrypt.cpp`** (`[Wuncrypt|SECO]`) and **`README.md`** (Fancy
  Wallet branding) identified as kit artifacts.
* **Synthetic compiled replica** (`work/fix/wallet-stealer/
  built_stub_replica.exe`, native x64 PE with the documented .rdata
  surface): variant `built_sample` — plaintext webhook, key constant,
  boot banner **and the XOR-obfuscated fragment blobs de-XORed with the
  repeating 20-byte key** (`\exodus\Exodus.exe`, `\Monero\wallets`
  recovered byte-exact; padding artifacts trimmed); the xorhead hex
  anchor `2f30080a162a0039` hit.
* **Bot-token shape-scan** present for full builds (dcbot.cpp missing
  from the leak — nothing to recover in corpus).
* **Negative controls:** `krysa-mini.exe`, `Sryxen.cpp` →
  `identified: false`, exit 0.
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **`dcbot.cpp` missing from the leak** — the Discord bot token
   constant, the persisted config file name/format, and the remote
   command protocol implementation are unverifiable; BotConfig fields
   are known only from `common.h`. The vcxproj expects the file, so the
   leak **does not compile as-is**.
2. **No compiled sample in corpus** — all .rdata claims are
   source-inferred (standard MSVC behavior) and validated only on a
   synthetic replica, not on a real operator build.
3. **Two stub generations in one tree** — `exouds.cpp` (Spectre v8.0) vs
   `main.cpp` (DCBot v3.0): which one is "the" shipped stub is
   build-dependent; both are covered by the anchors, but a
   next-generation rewrite with new log strings would not be.
4. **Operator webhook unknown** — the only webhook ever observed is the
   retained author webhook; whether operators replace it is unknowable
   from the corpus (treat the author webhook as live either way).
5. **YARA is PE-only** — the source corpus itself cannot fire the suite
   (by design, PE-guarded); a leaked source distribution would be caught
   only by the extractor's source-path variants.
