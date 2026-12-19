# ShadowSniff (sqlerrorthing/ShadowSniff v2.2.0) — family reference

ShadowSniff is an **open-source (MIT) Rust info-stealer for Windows** by
GitHub user **`sqlerrorthing`** (repo `sqlerrorthing/ShadowSniff`, README:
"Lightweight information stealer written in Rust … (PoC. For Educational
Purposes only)", "Made in Russia."). Because the source is public,
criminal rebrands/rebuilds appear in the wild. It has **no graphical
builder and no shipped stub**: the `builder` crate is an interactive CLI
that asks for sender credentials and **recompiles the whole stealer from
source**, splicing the operator's values into `src/release.rs` via
`include!(env!("BUILDER_*"))` sites — the config is *compiled into the
binary*. Runtime strings are obfuscated with **obfstr 0.4.4**
(compile-time encrypted literals), producing a ~750 KB stripped native
Rust PE. The extractor recovers the builder↔stub splice points from
source, and from a shipped binary the plaintext anchors + the Telegram
`chat_id` `mov`-immediate; obfstr-encrypted values (webhook/token) are
reported as a documented boundary, never guess-decrypted.

## 1. Family overview

* **Lineage / origin:** open-source project by **`sqlerrorthing`**
  (MIT, © 2025), version **2.2.0** (Cargo.toml); public source means
  wild rebrands — the detection anchors target compile-time artifacts of
  the shipped stub.
* **Language / runtime:** Rust (2021 edition), `#![no_std]` +
  `#![no_main]` Windows subsystem, `panic=abort`, custom `WinHeapAlloc`
  global allocator — a *native* Rust PE, no CRT.
* **Builder model:** interactive CLI ("configurator", clap) — asks for
  sender creds, then runs `cargo build --release --features
  builder_build` with env vars `BUILDER_SENDER_EXPR`,
  `BUILDER_CONSIDER_EMPTY_EXPR`, `BUILDER_START_DELAY`,
  `BUILDER_MESSAGE_BOX_EXPR` pointing at temp files of Rust code pulled
  into the stub via `include!(env!(...))` (src/release.rs:49-92).
  Config is therefore **compiled into the binary**; no fixed stub bytes
  exist.
* **String obfuscation:** nearly all runtime strings use
  `obfstr::obfstr!` (crate obfstr 0.4.4) — compile-time encrypted
  literals decrypted lazily at use; plus `strip=true`, `opt-level=z`,
  LTO — small ~750 KB stub (README badge "STUB SIZE 750KB").
* **Anti-analysis:** none significant (no anti-debug/anti-VM module);
  the `hollowing` crate is a process-hollowing helper for self-injection;
  the `regedit` crate does registry RW for tasks. The optional fake
  "message box" (before/after execution) is a social-engineering decoy.
* **Capability set:** browsers (Chromium DPAPI+AES-GCM, Gecko), FTP,
  VPN, games, messengers; sender backends **Telegram bot / Discord
  webhook / Gofile / Catbox / TmpFiles**.
* **First-seen:** nothing in the kit is externally dateable; no claim.

Components inventory (`ShadowSniff-master/`, source-only — **no PE files
in corpus**):

| component | path | size | sha256 (first 16) |
|---|---|---|---|
| workspace manifest | `Cargo.toml` | 1 988 | `971c48e24aa8…` |
| stub entry | `src/main.rs` | 1 867 | `99824749cf32…` |
| stub release flow (splice points) | `src/release.rs` | 3 399 | `b76b257df9ad…` |
| builder CLI crate | `builder/src/*.rs` | ~40 KB | — |
| sender backends (TG/Discord/gofile/catbox/tmpfiles) | `sender/src/*.rs` | ~40 KB | — |
| stealer tasks (browsers/messengers/ftp/vpn/games) | `shadowsniff/**` | many | — |
| process-hollowing lib | `hollowing/src/lib.rs` | 14 441 | `e4d08d8aed28…` |
| hand-rolled ZIP/ZipCrypto writer | `zip/src/create.rs` | 8 277 | `c8a3bf04a546…` |
| embedded sqlite3 amalgamation | `database/sqlite3/sqlite3.c` | 9 089 040 | `c01235302fe8…` |
| builder↔stub contract | `build.rs` | 1 586 | `0970c63376e0…` |

## 2. Kit provenance

The material arrived in the Ultimate-Stealer-Collection batch under
`source-codes/shadowsniff-master-zip/` — the **master source tree** of
the public repo (GitHub release builds are produced by CI and are not
included). It is one of the few genuinely open-source families in the
corpus: authorship, license (MIT) and version (2.2.0) are all
self-documented; README is 640 lines (feature matrix, build
instructions, Mermaid flow). All KillStealers deliverables were
re-derived by fresh static analysis of the source tree; anchors were
verified by corpus-wide byte-search (`_w4b/anchorcheck.py`, 0 hits in
the other W4-b families).

## 3. Technical analysis

### Config storage — compiled-in, no external config

* **Builder-side** (`BuilderConfig`, builder/src/lib.rs:84, serialized
  as pretty JSON to an operator-picked file, `--config`/`--save`).
  Exact serde field list:
  * `send_settings[]`: `service` =
    `{"type":"telegram_bot","chat_id":i64,"token":string}` **or**
    `{"type":"discord_webhook","webhook":string}`; optional `uploader` =
    `{"service":"Gofile"|"TmpFiles"|"Catbox","usecase":"Always"|"WhenLogExceedsLimit"}`
  * `consider_empty[]`: `"WhenEmptyBrowsers"|"WhenEmptyMessengers"|"WhenEmptyVpnAccounts"`
  * `start_delay`: `"Fixed"(u32)` | `"Random"(range)` | `"None"` →
    emitted as `Sleep()` code
  * `message_box`: optional `{"show":"Before"|"After","message":{…}}`
* **Stub-side (shipped binary):** the four `include!(env!(...))` sites
  splice generated Rust code into `src/release.rs`; e.g. the webhook
  becomes
  `sender::discord_webhook::DiscordWebhookSender::new(obfstr::obfstr!("https://discord.com/api/webhooks/…"))`
  (builder/src/sender_service.rs:146-155); the TG token similarly
  (lines 90-102), with the chat_id as a bare `i64` immediate. In the
  final PE the config therefore lives as:
  1. obfstr-encrypted byte arrays (+ per-string key material) in
     `.rdata`,
  2. a plain `i64` chat_id immediate in `.text`,
  3. non-obfstr'd plaintext literals (log-name suffix, ZIP charset, API
     format strings) in `.rdata` — **these double as the identification
     anchors**.

### Crypto

| use | algorithm | key material |
|---|---|---|
| operator strings (webhook/TG token/URLs) | obfstr 0.4.4 compile-time cipher | random per-string key generated by the proc-macro; encrypted bytes + key embedded in `.rdata` |
| log ZIP encryption | **PKWARE ZipCrypto** (hand-rolled, zip/src/create.rs:242-290) | key state init `k0=0x12345678, k1=0x23456789, k2=0x34567890`; CRC32 poly `0xEDB88320`; 12-byte encryption header, last byte = high CRC word |
| log ZIP password | 15 random chars from charset `"shadowsniff0123456789"` via ChaCha20Rng seeded from QPC nanoseconds | charset literal in src/release.rs:67 |
| Chromium/Gecko victim data | standard Windows DPAPI / AES-GCM (`BCrypt` via windows-sys) | per-victim keys, not kit constants |

**Decrypt-verification status:** no shipped stub binary exists in the
corpus, so no real encrypted config bytes exist to decrypt (the obfstr
claim is source-derived, §8). The ZipCrypto implementation was verified
by reading the constants above — the three u32 init constants +
`0xEDB88320` are **generic ZipCrypto, deliberately excluded from
anchors**.

## 4. YARA suite — `rules/shadowsniff_suite.yar`

Two rules, both PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Detects what |
|---|---|---|
| `Shadowsniff_Suite` | 3 | any of: `shadowsniff0123456789` (ZIP charset) / `.shadowsniff.zip` (log suffix) / `SnadowSniff` (TG footer typo, sic) |
| `Shadowsniff_Suite_Support` | 1 | `2 of them`: the TG `{}/{}` format literal, the repo credit URL, `\output` wide |

Anchor table (anchor → context → weight):

| anchor | context | weight | exclusive? |
|---|---|---|---|
| `shadowsniff0123456789` | ZIP password charset, plain literal release.rs:67 | 3 | yes |
| `.shadowsniff.zip` | log filename suffix, release.rs:104 | 3 | yes |
| `SnadowSniff` | Telegram caption footer **typo** ("SnadowSniff" sic), telegram_bot.rs:142 | 3 | yes (highly distinctive) |
| `https://api.telegram.org/bot{}/{}` | format literal telegram_bot.rs:312 (not obfuscated) | 2 (support) | the `{}/{}` double-placeholder form is family-specific, but the plain TG API base is generic |
| `https://github.com/sqlerrorthing/ShadowSniff` | discord embed URL + TG footer href | 2 (support) | yes, but rebrands may strip it |
| `\output` (wide) | virtual-FS output dir, release.rs:59 | 1 | weak/generic |

**Lineage notes.** The ZipCrypto constants
(`0x12345678/0x23456789/0x34567890`) are **standard ZipCrypto** and are
deliberately excluded from the suite — any ZipCrypto writer shares them.
The bare Telegram API base is FP-prone across all stealers; only the
unusual `{}/{}` double-placeholder form is used, as support. The wide
`\output` path is a generic path, support-only. Cross-family hits on
*our* corpus (FP matrix, for the orchestrator): the generic wallet-name
meta rule `META_WALLET_EXTENSION_HUNT` fires on
`shadowsniff/messengers/src/discord.rs` — wallet-extension lists are
cross-family by nature and never used by this suite. No foreign suite
fires elsewhere on the ShadowSniff corpus and no ShadowSniff rule fires
outside it.

## 5. Extractor — `toolsrc/shadowsniffextractor` (binary: `extractors/ShadowSniff`)

```
Usage:   extractors/ShadowSniff <sample-path>
Output:  [ShadowSniff] progress lines on stdout
         ShadowSniff_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false), 1 = operational failure, 2 = usage
```

Go, stdlib + shared `grabberkit`. Identification = one weight-3 anchor,
or two weight-2 anchors; weak/generic markers alone stay below the gate.
Input branches:

* **Source branch (text):** `src/release.rs` → `stub_source` variant:
  reports all four `include!(env!("BUILDER_*"))` splice points, the ZIP
  charset, the log-name format and the version. `sender/
  telegram_bot.rs` → `sender_source` variant (via the `SnadowSniff` typo
  + the `{}/{}` literal). A `builder_config.json` → `builder_config`
  variant with the full BuilderConfig (chat_id/token/uploader/
  consider_empty/start_delay/message_box).
* **Binary branch (shipped PE):** Telegram build → the plain
  `https://api.telegram.org/bot{}/{}` literal gates the
  `telegram_bot` flavor; the chat_id is recovered from `mov imm64`
  candidates near the string's code (7/6-digit immediates correctly
  filtered out); the token is an obfstr blob. Discord build →
  `discord_webhook` flavor; the webhook is obfstr'd, so the extractor
  reports the **documented obfstr-0.4.4 boundary** (crate algorithm not
  vendored in the corpus; no guess-decrypt) and performs a
  plaintext-webhook rebrand scan (rebrands that skip obfstr are caught).
  Uploader flavor (Gofile/Catbox/TmpFiles) via plaintext URL matches;
  ZipCrypto constants are recognized but never used for identification.

JSON output shape (shared grabberkit envelope): `tool, version,
input{path,size,sha256}, family, identified, variant
(stub_source | sender_source | builder_config | built_sample),
components[], config{fields{splice_points,charset,log_suffix,
chat_id_candidates,…}, crypto[]}, iocs{telegram_tokens[],
discord_webhooks[],gates[]}, notes`.

## 6. IOCs

**None live** — no shipped build / live operator config exists in this
corpus (the builder's output dir is empty; no webhook/token strings in
any file). Upstream URLs the *stub* contacts by design (obfstr-encrypted
in a real build):

| use | URL |
|---|---|
| IP geo | `https://ipinfo.io/json`, `https://ip.wtf` |
| Telegram exfil | `https://api.telegram.org/bot…/sendDocument` |
| Discord exfil | `https://discord.com/api/webhooks/…` |
| token validation | `https://discord.com/api/v9/users/@me` |
| uploaders | `https://upload.gofile.io/uploadFile`, `https://catbox.moe/user/api.php`, `https://tmpfiles.org/api/v1/upload` |

Static hunt markers: the three w3 anchors (charset, log suffix, footer
typo) + the repo credit URL.

## 7. Validation record

`work/validations/shadowsniff.json` (extractor newly built; `go build` +
`go vet` clean; source-only corpus, no shipped PE per analysis):

* **Source legs (real kit files):** `src/release.rs` → identified
  (`stub_source`) via the w3 anchors (charset, `.shadowsniff.zip`, repo
  URL — score 8): all four `include!(env!(BUILDER_*))` splice points +
  ZIP charset + log-name format reported.
  `sender/src/telegram_bot.rs` → `sender_source` via the `SnadowSniff`
  typo + the TG `{}/{}` literal (score 7).
* **Binary legs (synthetic fixtures, `work/fix/shadowsniff/`):**
  * TG fixture → `built_sample` `telegram_bot` flavor — `movabs` chat_id
    candidates recovered (incl. `123456789012`; 7/6-digit immediates
    correctly filtered);
  * Discord fixture → `built_sample` `discord_webhook` flavor with the
    honest obfstr-0.4.4 boundary note (no guess-decrypt);
  * `builder_config.json` fixture → `builder_config` variant with the
    full BuilderConfig + the TG-token IOC
    (`1234567890:AAHshadow-sniffTESTtoken…`, fixture value).
* **Negative controls (exit 0, identified:false):** `README.md` (repo
  URL alone below the gate), `builder/src/sender_service.rs`, a necro
  fixture PE, and ork `ORK.exe`.

## 8. Limitations & known gaps

1. **No shipped binary in corpus** → the config-extraction vector is
   **unverified against real bytes** (analysis confidence recorded
   MEDIUM). The binary path was proven on synthetic fixtures only.
2. **obfstr 0.4.4 boundary:** the exact keystream algorithm lives in
   the crate source, which is **not vendored in the corpus** — a static
   decryptor for the webhook/token cannot be implemented from the kit
   bytes alone. The extractor reports the boundary and never
   guess-decrypts; replicating obfstr 0.4.4 in Go is the known next
   step for full config recovery.
3. **Symbols stripped** (`strip=true`): assume no crate names in the
   binary — do not anchor on "shadowsniff" symbol names; only the
   plaintext charset survives.
4. **Rebrand resilience unknown:** public source invites edits —
   whether real-world rebrands keep the plaintext footer strings is
   unknown; the 3-anchor OR-condition is the hedge (any one of charset /
   log suffix / typo fires).
5. **`hollowing` crate role untraced:** self-injection vs. unused in
   shipped builds was not traced end-to-end.
6. **Public-source family:** hits on this suite may be *benign* builds
   of the educational PoC itself — treat the w3 anchors as
   family-identification, and rely on extracted config (sender creds)
   to judge criminal use.
