# Visage — family reference

Visage ("Stealer by @visage24wr") is a Russian-language, source-only stealer
kit: a PyQt6 **builder GUI** (`gui.py`) that patches a **Go 1.22 client**
(`go_client/`) by plain text replacement of two Telegram placeholders and
compiles it with `go build -ldflags "-s -w -H=windowsgui"`. The Go stub
harvests Steam tokens, Telegram tdata (Telegram/ExteraGram/AyuGram) and
Discord tokens, and exfiltrates a combined `@visage24wr.zip` archive through
the Telegram Bot API `sendDocument`. Persistence is aggressive for a small
kit: a watchdog ("Service Host.exe"), a dropped `USB Audio Driver.exe` in 14
application directories, a `CoreMonitorTask` schtasks task, a fodhelper UAC
bypass and a RunPE manual-PE-mapper module; a JSON command-poll loop exists
but is stubbed. There is **no config crypto at all** — the extractor
recovers the bot token/chat id as plain Go string literals from `.rodata`
after family confirmation through the mutex/brand anchors.

## 1. Family overview

* **Lineage/brand:** "Visage" / `@visage24wr` (Telegram actor handle;
  GUI title "Stealer by @visage24wr"); seller/community tag
  `discord.gg/un1x` (note: `un1x`, not the UnixStealer `unix` channel —
  different brand, same leetspeak neighborhood). The hard-coded mutex
  `Global\FuckRAT_Client_Default_Mutex_Placeholder452` betrays the base
  project: the client was forked from a project named **FuckRAT** (no other
  corpus family shares the string — checked against 6 family corpora).
* **Versions covered:** the single 4.0-era source snapshot in the corpus
  (`visage-7z`, no version literal; no first-seen date — nothing in the kit
  is externally dateable).
* **Language/runtime:** stub **Go 1.22** (`go_client/go.mod`, `module
  main_module`, only external dep `golang.org/x/sys`); builder **Python 3 /
  PyQt6**.
* **Packer:** none beyond Go's own runtime; the builder strips symbols and
  sets the windowsgui subsystem via ldflags.
* **Exfil:** Telegram Bot API only (`https://api.telegram.org/bot<token>/
  sendDocument`), archive `@visage24wr.zip`, caption footer "made by
  @visage24wr".
* **Component inventory** (source-only kit — **no shipped binaries**), under
  `x/source-codes/visage-7z/visage/`:

| file | role | size | sha256 |
|---|---|---|---|
| `gui.py` | PyQt6 builder GUI (377 lines) | — | `acb58f4db5253311db0e1eca2932a48d64f32845fb9177e861b00036b7407462` |
| `go_client/main.go` | stub entry, config consts (424 lines) | — | `a84458d11ac6e65d96fbd966831f799a5c19f03b147a30cf8a235c5401d68635` |
| `go_client/clienttelegram/telegram.go` | tdata collection (142 lines) | — | `7d92271d219916e3ccfc107c16e9a8b8496bfa85293dcfcc608b0fd03199a4b1` |
| `go_client/clientdiscord/discord.go` | Discord token grab, AES-GCM (162 lines) | — | `a6e818cb9e9b8b60353cbb4a270670336df713e3969c3a82d6eac0343575b6c7` |
| `go_client/clientsteam/steam.go` | Steam tokens (251 lines) | — | `39701d476da90c498259ec6829858a26e6edeb598d59d0762e03cd36a815bfb8` |
| `go_client/clientstartup/startup.go` | persistence/watchdog (565 lines) | — | `956420930535fa0404fd4ec81ba62daa36cd2a64ee798349aa653d0921f476a7` |
| `go_client/clientutils/utils.go` | utils/HWID (607 lines) | — | `4817116ef0843bfe8fbd884605e7fd406813a27751fe5bc8cccfe2da48a7d566` |
| `go_client/memory_exec/memory_exec.go` | RunPE manual PE mapping (372 lines) | — | `b4ddb1908b9930a120717590f56b96f47ebebec966789ec46fa339c902b8d6b5` |
| `go_client/uacbypass/uacbypass.go` | fodhelper UAC bypass (96 lines) | — | `8f3a917a2c84fad659db0af29ec39372c44e40d75afad84ae465a976bcae8f83` |
| `go_client/hideconsole/hideconsole.go` | hide console (14 lines) | — | — |
| `go_client/go.mod` | `module main_module / go 1.22` (rewritten by builder) | — | — |
| `bg.png` / `icon.ico` | GUI assets | — | `3724d12f…` / `c3af7212…` |

builder=true, stub=true, panel=false. No panel/loader infrastructure exists.

## 2. Kit provenance

The corpus arrived inside the Ultimate-Stealer-Collection batch under
`x/source-codes/visage-7z/` — **source only, no compiled EXE, no authored
YARA, no writeup**. Attribution/credits from the kit itself:

* GUI title + About: "Stealer by @visage24wr" (`gui.py` L134/L169).
* Seller community label: `discord.gg/un1x` (`gui.py` L173).
* Every exfil Telegram document carries the caption footer "made by
  @visage24wr" (`main.go` L202); the archive name embeds the handle
  (`@visage24wr.zip`, `main.go` L399).
* The UI is Russian-language ("Закрыть", "Сгенерировать и Собрать Go код").

Kit-author demo config: the corpus `main.go` contains `"1"`/`"1"` for
token/chat id — a **post-replacement snapshot** (someone already ran a
build through the builder); no live operator token exists in the corpus.
The `FuckRAT` mutex placeholder indicates the Go client was forked from an
unrelated RAT project and re-skinned; the builder-side placeholder text
(`YOUR_TELEGRAM_BOT_TOKEN_PLACEHOLDER`) survives only in `gui.py`.

## 3. Technical analysis

### Builder ↔ stub coupling (verified)

`gui.py` `build_go_script()` (L254-346) reads `go_client/main.go` and
text-replaces:

```
"YOUR_TELEGRAM_BOT_TOKEN_PLACEHOLDER" → operator Bot Token
"YOUR_TELEGRAM_CHAT_ID_PLACEHOLDER"   → operator Chat ID
```

then rewrites `go.mod` (`module main_module` + `go 1.22`), runs
`go clean -modcache`, `go mod tidy`, and
`go build -ldflags "-s -w -H=windowsgui" -o client.exe`. That is the entire
config mechanism — a two-string substitution, no serialization, no
encryption, no resource or overlay.

### Config storage — exactly four constants

`main.go` L28-30:

```go
TELEGRAM_BOT_TOKEN      = "1"                       // operator value
TELEGRAM_CHAT_ID         = "1"                       // operator value
TELEGRAM_API_BASE_URL    = "https://api.telegram.org/bot"   // fixed
MUTEX_NAME               = "Global\FuckRAT_Client_Default_Mutex_Placeholder452"
```

In a compiled `client.exe` all four live as **plain UTF-8 Go string
literals in `.rodata`** — the bot token is stored unobfuscated, with
`https://api.telegram.org/bot` preceding it in the string table.

### Crypto

* **Config crypto: NONE.** Verified — no XOR/AES/base64 touches the config
  anywhere in the kit.
* Victim-data crypto (for completeness, verified by code read):
  * **Discord token:** Local State `encrypted_key` (DPAPI
    `CryptUnprotectData`) → AES-256-GCM open of the LevelDB token blob
    (`nonce = buf[3:15]`, `ct||tag = buf[15:]`) — `discord.go` L115-131.
  * **Steam tokens:** `CryptUnprotectData` with account-name entropy blob —
    `steam.go` L39-56.
  * **tdata:** copied as zip archives, no decryption.

### Behaviors

* **Harvest:** Steam tokens (`loginusers.vdf` / registry ConnectCache),
  Telegram tdata for three clients (Telegram, ExteraGram, AyuGram),
  Discord token (LevelDB + Local State AES-GCM).
* **Persistence** (`clientstartup/startup.go`): watchdog process
  `Service Host.exe` (settings.WatchDogFile) + dropped
  `USB Audio Driver.exe` (settings.ServerFile) copied into **14 application
  directories**; schtasks task **`CoreMonitorTask`** (every 1 min);
  app-instance name `SystemWatcher`; self-defense via kernel-object ACL.
* **UAC bypass:** fodhelper registry hijack (`uacbypass/`).
* **Execution:** `memory_exec` RunPE — manual PE mapping for
  `execute_downloaded_file`.
* **C2:** `pollForCommands` loop with a JSON command protocol
  (`command_id` / `command_type` / `command_data`) and live handlers for
  `download_file` / `execute_downloaded_file` — but the poll loop itself is
  **stubbed to sleep** and no endpoint exists; the protocol appears
  stripped/disabled before sale (see §8).

## 4. YARA suite — `rules/visage_suite.yar`

2 public rules, `meta.family = "Visage Stealer"`. **No PE guard** — this is
a source-kit family whose anchors are plain strings, so the rules scan any
file (Go source, Python source, compiled Go PE).

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `Visage_Suite` | 3 (high conf.) | any of: `@visage24wr.zip` (exfil archive name), `made by @visage24wr` (TG caption footer), `Stealer by @visage24wr` (builder GUI title) | 1-of-3 |
| `Visage_Suite_Support` | 1 (low conf.) | 2-of-7: FuckRAT mutex literal, `discord.gg/un1x`, `USB Audio Driver.exe`, `Service Host.exe`, `CoreMonitorTask`, `telegram_extract_temp_`, `YOUR_TELEGRAM_BOT_TOKEN_PLACEHOLDER` | 2-of-7 |

Anchor table (from `work/analysis/visage/anchors.json`):

| anchor | context | weight | placement |
|---|---|---|---|
| `@visage24wr.zip` | `main.go` L399, combined exfil archive filename | 3 | Suite |
| `made by @visage24wr` | `main.go` L202, TG sendDocument caption footer | 3 | Suite |
| `Stealer by @visage24wr` | `gui.py` L134/169, builder window title | 3 | Suite |
| `discord.gg/un1x` | `gui.py` L173, seller community label | 2 | Support |
| `USB Audio Driver.exe` | `startup.go` L62, settings.ServerFile | 2 | Support |
| `Service Host.exe` | `startup.go` L64, settings.WatchDogFile | 2 | Support |
| `CoreMonitorTask` | `startup.go` L66, schtasks task name | 2 | Support |
| `telegram_extract_temp_` | `main.go` L335-337, temp dir prefixes | 2 | Support |
| `SystemWatcher` | `startup.go` L61, AppInstanceName | 2 | Support (extractor only) |
| `YOUR_TELEGRAM_BOT_TOKEN_PLACEHOLDER` | `gui.py` L282, builder placeholder | 2 | Support |
| `FuckRAT_Client_Default_Mutex_Placeholder452` | `main.go` L30, MUTEX_NAME | 1 | Support |

All anchors FP-checked against 6 other family corpora (vare, viro,
wallet-stealer, xorium, ztrace, berserk) with **zero hits** during the
family analysis; the final v0.3 corpus scan is below.

**Lineage notes / demotions** (`work/demotion_log.json`, family `visage` —
6 recorded demotions): `@visage24wr.zip`,
`FuckRAT_Client_Default_Mutex_Placeholde…`,
`Stealer by @visage24wr`, `YOUR_TELEGRAM_BOT_TOKEN_PLACEHOLDER`,
`discord.gg/un1x`, `made by @visage24wr`. The shipped suite resolved these
as follows, per the rule header's cross-family note — the anchors **not
family-exclusive** and confined to the supporting rule (never identify
alone) are the **FuckRAT mutex literal** (a base-project name + placeholder
suffix, i.e. lineage-shared with the upstream FuckRAT code the client was
forked from) and **`Service Host.exe`** (a generic camouflage filename that
should never identify alone). The remaining demotion-log entries are
brand/actor anchors which stayed in the weight-3 identifying rule because
the full-corpus FP matrix shows them firing nowhere outside the visage
corpus:

* FP matrix (`work/fp_matrix.json`): `Visage_Suite` fires only on the
  family's own `gui.py` and `go_client/main.go`; `Visage_Suite_Support`
  additionally on `go_client/clientstartup/startup.go` — **zero outgoing
  fires** on any other family's corpus, and **zero incoming** fires from any
  other suite on the visage corpus.

## 5. Extractor — `toolsrc/visageextractor` (binary: `extractors/Visage`)

```
Usage:   extractors/Visage <sample-path>
Output:  [Visage] progress lines on stdout
         Visage_extractor_output.json in the CWD, announced with
         KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also for identified:false)
         2 = usage error, 1 = operational failure
```

Go (uses the shared `grabberkit` report scaffold); static parse only — the
sample is never executed, no network, no writes outside the CWD JSON
artifact.

**Identification gate** (per `anchors.json` FP table): any one weight-3
anchor **or** two weight-2 anchors, scored over the whole file — so the
extractor accepts the compiled PE, the Go source and the Python builder
alike.

**What it extracts, per input shape:**

* **Compiled `client.exe`** (Go PE, symbols stripped): confirms family from
  the anchor strings in `.rodata`; then
  * bot token via the Telegram token regex `[0-9]{8,10}:[A-Za-z0-9_-]{35}`
    over extracted ASCII strings;
  * chat id via a raw-byte scan for standalone `-?[0-9]{6,15}` literals,
    choosing the candidate **closest to the bot-token literal** (Go packs
    string consts contiguously in `.rodata`); candidates >8192 bytes away
    are emitted as `(candidate; heuristic)` because the Go linker merges
    string literals into shared blobs;
  * fixed constants: `telegram_api_base_url`, `mutex` (FuckRAT literal);
  * `YOUR_TELEGRAM_*_PLACEHOLDER` intact ⇒ variant `unbuilt_stub`.
* **`go_client/main.go` source:** parses the four const declarations
  (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `TELEGRAM_API_BASE_URL`,
  `MUTEX_NAME`); the corpus's `"1"`/`"1"` values are reported as a
  post-replacement snapshot (test values, not a live token).
* **`gui.py` builder source:** variant `builder` — reports the two
  placeholder slots as `placeholder_bot_token` / `placeholder_chat_id`.
* **Any other kit Go module** (e.g. `startup.go`): variant
  `builder`/`go-module` with the persistence component inventory.

For every identified shape, the persistence components are enumerated as
typed components: `USB Audio Driver.exe` in 14 app dirs, `Service Host.exe`
watchdog, `CoreMonitorTask` schtasks task, `@visage24wr.zip` exfil archive.

**JSON output shape** (`grabberkit.Report`): `tool, version,
input{path,size,sha256}, family, identified, variant, components[{type,
detail}], config{fields{}, config_notes}, iocs{...}, notes` — with
`config.fields` carrying `telegram_bot_token`, `telegram_chat_id`,
`telegram_api_base_url`, `mutex` (and the placeholder pair on the builder
variant).

## 6. IOCs

No live bot token/chat id exists in the corpus (the kit ships the
post-replacement `"1"`/`"1"` snapshot; every real build gets the operator's
own values — do not block-list blanks). Recovered static indicators:

| kind | value | source |
|---|---|---|
| actor handle | `@visage24wr` (Telegram, `t.me/visage24wr`) | `gui.py` L134/169, `main.go` L202/L399 |
| community invite | `discord.gg/un1x` | `gui.py` L173 |
| exfil infra | `https://api.telegram.org/bot<token>/sendDocument` | `main.go` consts |
| exfil artifact | `@visage24wr.zip` (combined archive) | `main.go` L399 |
| mutex | `Global\FuckRAT_Client_Default_Mutex_Placeholder452` | `main.go` L30 |
| dropped files | `USB Audio Driver.exe` (14 app dirs), `Service Host.exe` (watchdog) | `startup.go` L62/L64 |
| scheduled task | `CoreMonitorTask` (every 1 min) | `startup.go` L66 |
| temp artifacts | `telegram_extract_temp_`, `combined_data_temp_` | `main.go` L335-348 |
| config test values | token/chat id = `"1"`/`"1"` (author build snapshot, not live C2) | `main.go` L28-29 |

## 7. Validation record

From `work/validations/visage.json`:

* **Target:** the corpus is source-only, so the EXE path was validated on a
  **real compiled Visage client**: the corpus `go_client` module itself
  (`module main_module`, go 1.22, only external dep `golang.org/x/sys`)
  compiled with the kit's own builder flags
  (`go build -ldflags '-s -w -H=windowsgui'`, GOOS=windows) into
  `work/fix/visage/client_real_fixture.exe`. Result: `identified: true`,
  exit 0, score 19 — mutex + `@visage24wr.zip` + `made by @visage24wr` +
  `USB Audio Driver.exe` + `Service Host.exe` + `CoreMonitorTask` +
  `telegram_extract_temp_` + `SystemWatcher` all present in `.rodata`;
  mutex + API base URL recovered; token/chat-id correctly absent (corpus
  `main.go` is the post-replacement `"1"`/`"1"` snapshot, expected).
* **Token-rodata path** additionally proven on a synthetic Go PE fixture
  with a real-shaped token: the regex
  `[0-9]{8,10}:[A-Za-z0-9_-]{35}` matched exactly; chat id = nearest
  standalone numeric literal (heuristic by design — Go linker merges
  rodata strings).
* **Negative controls:** santa `stub.exe` and `cstealer.py` — both
  `identified: false`, exit 0.
* Config-key coverage in the validation record: `telegram_bot_token`,
  `telegram_chat_id`, `telegram_api_base_url` (fixed),
  `mutex_name`, plus the builder placeholder pair.
* `telegram.go` has no anchors and is correctly unidentified.

## 8. Limitations & known gaps

1. **No shipped victim binary in corpus** — every binary-side claim
   (rodata layout, token adjacency) is validated on a self-compiled
   fixture built from the kit's own source with the kit's own flags, not
   on an operator-distributed `client.exe`.
2. **Chat-id recovery is heuristic** — Go's linker merges string literals
   into shared blobs, so the nearest-numeric-literal heuristic may pick a
   Go runtime table digit run; distant candidates are explicitly flagged
   `(candidate; heuristic)` in the output.
3. **C2 protocol half-stripped:** `pollForCommands` is stubbed to a sleep
   loop with no endpoint; the JSON command schema
   (`command_id`/`command_type`/`command_data`) and the live
   download+execute handlers exist, so a future server-enabled variant
   would not be described by this doc.
4. **FuckRAT lineage unevidenced beyond the mutex** — the base project name
   is inferred from one string; no other corpus family shares it (checked
   6 corpora), but no upstream FuckRAT sample was available to compare.
5. **`discord.gg/un1x` is an invite, not infrastructure** — similar in
   shape to the UnixStealer `discord.gg/unix` brand channel; the two
   families are nonetheless unrelated by every other anchor.
6. **Version drift:** the single-source-snapshot corpus cannot speak to
   other Visage versions; the anchors chosen are all brand/mutex strings
   that a re-brand would strip.
