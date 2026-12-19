# XillenStealer — family reference

XillenStealer V4.0 is a "kitchen-sink" marketing kit by the **Xillen
Killers team** (Telegram `t.me/XillenAdapter`, GitHub
`BengaminButton/XillenStealer`, Russian-language README + English). The
victim stub is a single huge Python 3.11 `stealer.py` (4,846 lines, ~90
classes) compiled with PyInstaller (upx=True, console=False); the builder
is an **Electron GUI** whose Python sidecar (`builder_backend.py`,
password-gated) text-replaces a few config lines and prepends a
`MODULES_CONFIG` dict. The collection core (browsers, wallets, Telegram
report via telebot) is real; many advanced classes (UEFIRootkit,
DMAAttacks, BlockchainC2, CDNC2, Steganography, "XillenKernel.sys") are
aspirational/decoy code. There is **no config crypto** — the config is
the `AdvancedConfig` class with the **author's hardcoded Telegram bot
token + chat id** as env-var defaults. Critically, the builder's token
replacement (`TG_BOT_TOKEN = "YOUR_BOT_TOKEN"` → operator value) is a
**verified no-op** — that pattern does not exist in the shipped
`stealer.py` — so every builder-made build **retains the author's token**:
a leaked-source backdoor effect where the author's bot receives all logs.
The extractor parses `AdvancedConfig` from source, or the PyInstaller
CArchive/pyc constants from a built EXE, and flags that retention.

## 1. Family overview

* **Identity:** "XillenStealer V4.0" by Xillen Killers — Telegram
  `t.me/XillenAdapter`, GitHub `https://github.com/BengaminButton`.
  Report signature on every exfil: "Создано командой Xillen Killers
  (t.me/XillenAdapter) | https://github.com/BengaminButton". MIT badge on
  the README (cosmetic).
* **Language/runtime:** Python 3.11 stub (PyInstaller + UPX onefile,
  console=False); Electron (main.js + renderer.js RU/EN UI) +
  `builder_backend.py` sidecar over stdin JSON. Cross-platform claims
  (Windows/Linux; Linux paths present).
* **Packer:** PyInstaller `upx=True`.
* **Exfil:** Telegram bot (telebot/pyTelegramBotAPI) — report.html +
  report.txt + screenshot to `TG_BOT_TOKEN`/`TG_CHAT_ID`. Decoy exfil
  channels: CDNC2 (cdnjs/jquery URL requests), BlockchainC2, cloud proxy.
* **Browser crypto:** Chromium AES-GCM + DPAPI master key
  (`win32crypt CryptUnprotectData`, `AES.MODE_GCM` nonce=iv) — standard
  victim-data decryption (stealer.py L3497-3521).
* **Companion tool:** `XillenStealerAntiDot.py` — a "self-antidote"
  cleaner that kills stealer processes/services by known signatures
  (XillenStealer, steler.py, WindowsUpdateService…) — which corroborates
  the kit's internal component names.
* **Component inventory** (source-only kit, no built EXE, under
  `x/source-codes/xillenstealer-4-0-zip/XillenStealer-4.0/`):

| file | role | lines | sha256 |
|---|---|---|---|
| `stealer.py` | victim stub (4,846 L, ~90 classes) | — | `69ec1a7af899c057f35ea18d9e1388ef31b75d7af99ce1d3de3163faa677852e` |
| `XillenStealerAntiDot.py` | self-cleaner/antidote | 973 | `faa3904c43de1f96b72a7f44e7978a39ef445139acabfff6719971db0ec9bf12` |
| `electron_builder/builder_backend.py` | builder sidecar (config injection + PyInstaller) | 236 | `283eee68f0c84b83f8e5f5bfa391232a798f888a7a7ed0f327b7d80efd706c10` |
| `electron_builder/main.js` | Electron main (spawns backend) | 231 | `720537369d91c3e9937a3ddf3f5ce29c146e824b2c9344010576904b820729f7` |
| `electron_builder/renderer/renderer.js` | builder UI logic (RU/EN) | 1,807 | `1ae70eb007f8016b116296c3a60256a33003080d597f2a25dc6d0b80328c965a` |
| `README.md` / `README_EN.md` / `BUILD_INSTRUCTIONS.md` | docs | — | — |
| `install_deps.bat` / `install_deps.sh`, `commit_fix.bat`, `final_push.bat` | env scripts | — | — |

builder=true, stub=true (source), panel=false.

## 2. Kit provenance

Free/public GitHub-style source distribution (repo
`BengaminButton/XillenStealer`; the zip is named `XillenStealer-4.0`).
The README is the sale/usage doc (feature marketing, V4.0 changelog,
Telegram/GitHub links, MIT badge); `BUILD_INSTRUCTIONS.md` documents the
build steps. The corpus arrived inside the Ultimate-Stealer-Collection
batch under `x/source-codes/`; no authored YARA/writeup; all deliverables
re-derived by fresh static analysis (W5-a). The builder is password
-gated (`PASSWORD = "@xillenadapter"`, sha256-checked in
builder_backend.py L14).

## 3. Technical analysis

### Config storage — `class AdvancedConfig`

`stealer.py` L2406-2462 (instance `config` at L2461):

```python
TG_BOT_TOKEN = os.environ.get('TG_BOT_TOKEN', '8474305805:AAHZ98s7nr9IAFQehnqh0x3iGV1OmVhTq9I')
TG_CHAT_ID   = os.environ.get('TG_CHAT_ID',   '7368280792')
TELEGRAM_LANGUAGE = "ru";  ENCRYPTION_KEY = Fernet.generate_key()  # random/run-time
POLYMORPHIC_SEED = random;  ANTI_DEBUG/ANTI_VM = True;  API_HAMMERING = True
SLEEP_BEFORE_START = random.randint(5,30);  SELF_DESTRUCT = False;  SLOW_MODE = True
CHUNK_SIZE = 1MB;  BROWSERS {chromium/firefox/specialized};  CRYPTO_WALLETS [...]
```

### Builder coupling — and the no-op backdoor

`builder_backend.py` `modify_config` (L23-42) text-replaces on the
`stealer.py` source:

* `TG_BOT_TOKEN = "YOUR_BOT_TOKEN"` → operator token — **this pattern
  does not exist in stealer.py** (verified: `rg "YOUR_BOT_TOKEN"
  stealer.py` → 0 hits). The replace is a **silent no-op**, so every
  build made through the Electron builder **retains the author's
  hardcoded default token/chat id** (unless the operator edits
  stealer.py by hand or sets env vars) — a leaked-source backdoor
  effect: the author's bot receives all logs. Replace-simulation on the
  real stealer.py bytes proved it (token untouched, 0 replacements)
  while the sleep/chunk/language patterns do match.
* `self.SLEEP_BEFORE_START = random.randint(5, 30)` → fixed value
  (works).
* `self.CHUNK_SIZE = 1024 * 1024` → operator value (works).
* `self.TELEGRAM_LANGUAGE = "ru"` → operator language (works).
* Prepends `MODULES_CONFIG = { '<module>': True/False, … }` before
  `class AdvancedConfig:` — 40+ module toggles from the UI (anti_debug,
  anti_vm, browsers, clipboard_monitor, keylogger, docker, kubernetes,
  gpu_memory, iot, wallets…).

### In a shipped EXE

The built `dist/<name>.py` is compiled into the PyInstaller CArchive as
the main script; the TG token/chat id live as **plain string constants
in the .pyc** (marshal consts) — extract by parsing the CArchive main
entry and scanning constants, or simply scanning the EXE for the
Telegram-token regex.

### Crypto

* **Config crypto: NONE.** Token/chat id are plaintext strings with an
  env-var override.
* Victim-data: Chromium AES-256-GCM + DPAPI master key (standard);
  `ENCRYPTION_KEY = Fernet.generate_key()` is run-time random, not
  persisted config.
* Verified on real bytes: the token regex over the corpus's real
  stealer.py recovers `8474305805:AAHZ98s7nr9IAFQehnqh0x3iGV1OmVhTq9I`
  and `7368280792`; no encryption to invert.

## 4. YARA suite — `rules/xillenstealer_suite.yar`

2 public rules, `meta.family = "XillenStealer V4.0"`. No PE guard —
source-kit family; anchors are plain strings in sources, docs and pyc
consts.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `Xillenstealer_Suite` | 3 (high conf.) | any of: `XillenStealer` brand, `Xillen Killers (t.me/XillenAdapter)` caption signature, `@xillenadapter` builder password | 1-of-3 |
| `Xillenstealer_Suite_Support` | 1 (low conf.) | 2-of-7: the author bot token `8474305805:AAHZ…`, `xillen_crash.log`, `system@xillen.com`, `XillenKernel`, `MODULES_CONFIG`, `XillenAntidote`, `BengaminButton` | 2-of-7 |

Anchor table (from `work/analysis/xillenstealer/anchors.json`; all 10
FP-checked vs 6 other family corpora with zero hits):

| anchor | context | weight | placement |
|---|---|---|---|
| `XillenStealer` | brand — README, AntiDot signatures, repo names | 3 | Suite |
| `Xillen Killers (t.me/XillenAdapter)` | caption signature on every Telegram report (ru+en) | 3 | Suite |
| `@xillenadapter` | builder password (builder_backend.py L14) | 3 | Suite |
| `8474305805:AAHZ98s7nr9IAFQehnqh0x3iGV1OmVhTq9I` | author's default TG bot token (L2408) — live IOC + config default | 3 (analysis) → **1 in YARA** | Support |
| `xillen_crash.log` | crash handler output file (L4846) | 2 | Support |
| `system@xillen.com` | fake SMS-from address in the MFA SMS-email gateway decoy (L1047) | 2 | Support |
| `XillenKernel` / `Xillen Kernel Service` / `XillenKernel.sys` | decoy kernel-driver service names (L2125-2135, `CreateServiceA`) | 2 | Support |
| `MODULES_CONFIG` | builder-injected module-toggle dict header | 2 | Support |
| `XillenAntidote` | companion cleaner class | 2 | Support |
| `BengaminButton` | actor GitHub account in README/signature URLs | 2 | Support |
| `t.me/XillenAdapter` | actor TG channel | 2 | Support (extractor) |

**Lineage notes / demotions** (`work/demotion_log.json`, family
`xillenstealer` — 8 recorded demotions): `8474305805:AAHZ…`,
`@xillenadapter`, `BengaminButton`, `Xillen Killers (t.me/XillenAdapter)`,
`XillenKernel`, `XillenStealer`, `system@xillen.com`, `xillen_crash.log`.
Corpus verification: all of these strings occur **only inside the
family's own kit corpus** — but they fire across the kit's *whole
distribution* (README, BUILD_INSTRUCTIONS, install scripts, the Electron
renderer), which is exactly what the FP matrix shows:
`Xillenstealer_Suite` fires on 16 files of the family's own kit and
**nothing else**; the support rule fires only on `stealer.py` +
`XillenStealerAntiDot.py`. The shipped suite resolved the demotion
entries as follows: the three actor-IOC identifiers (brand, caption
signature, builder password) stayed in the weight-3 rule; the remaining
five recorded anchors (author bot token, crash log, `system@xillen.com`,
`XillenKernel`, `BengaminButton`) were confined to the support rule. The
suite header calls out the **author bot token** explicitly as not
family-exclusive / never identifying alone — per anchors.json it is
"live IOC + config default [demoted: cross-fires in corpus FP matrix]";
it is also a per-build *value* rather than a structural marker (an
operator who hand-edits the token drops the anchor). Zero cross-family
fires in either direction across the corpus.

## 5. Extractor — `toolsrc/xillenstealerextractor` (binary: `extractors/XillenStealer`)

```
Usage:   extractors/XillenStealer <sample-path>
Output:  [XillenStealer] progress lines on stdout
         XillenStealer_extractor_output.json in the CWD, announced
         with KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also for identified:false)
         2 = usage, 1 = operational failure
```

Go (grabberkit scaffold). Static only. Identification uses the anchor
list above (4×w3 + 7×w2; token regex corroboration). Three input legs:

* **Text/source:** `stealer.py` → variant `stub_source` — parses
  `AdvancedConfig` with field regexes (`TG_BOT_TOKEN`/`TG_CHAT_ID`
  defaults, `TELEGRAM_LANGUAGE`, `SLEEP_BEFORE_START`, `CHUNK_SIZE`,
  `SELF_DESTRUCT`, `SLOW_MODE`, `ANTI_DEBUG_ENABLED`,
  `ANTI_VM_ENABLED`, `API_HAMMERING`) plus any builder-injected
  `MODULES_CONFIG` toggles (`'module': True/False` pairs); emits the
  author-token IOC with the backdoor-retention note.
  `XillenStealerAntiDot.py` → `antidote_tool`; electron_builder/
  builder_backend.py → `builder_backend_source` (@xillenadapter password
  IOC); README → `kit_docs`.
* **PyInstaller CArchive (robust cookie parse):** flag-aware marshal
  string scan of inflated entries + raw-byte Telegram-token regex
  (`[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}`) + 7-10-digit chat-id literal
  nearby; `MODULES_CONFIG` present ⇒ `builder_made` flag with the
  author-token-retention note (unless the token was hand-edited).
* **Native PE without a CArchive** (UPX-packed build): anchors + raw
  token regex best-effort.

IOCs emitted: author default token + chat id, `t.me/XillenAdapter`,
`github.com/BengaminButton`, ipify/ipapi lookup URLs, the builder
password.

**JSON output shape** (`grabberkit.Report`): `tool, version,
input{path,size,sha256}, family, identified, variant (stub_source |
builder_made | antidote_tool | builder_backend_source | kit_docs),
components[{type, detail}], config{fields{tg_bot_token, tg_chat_id,
telegram_language, sleep_before_start, chunk_size, self_destruct,
slow_mode, anti_debug, anti_vm, api_hammering, author_default_token,
modules_config}, config_notes}, iocs{telegram_tokens[],
telegram_chats[], gates[], other[]}`.

## 6. IOCs

| kind | value | source |
|---|---|---|
| **live Telegram bot token** | `8474305805:AAHZ98s7nr9IAFQehnqh0x3iGV1OmVhTq9I` — the **author's default bot; receives the logs of every un-customized/builder-made build** | stealer.py L2408 |
| Telegram chat id (author default) | `7368280792` | stealer.py L2409 |
| actor channel | `t.me/XillenAdapter` (also the builder password root `@xillenadapter`) | captions; builder_backend.py L14 |
| actor GitHub | `https://github.com/BengaminButton` | README_EN.md |
| IP/country lookups | `https://api.ipify.org`, `https://ipapi.co/<ip>/country_name/` | stealer.py L3433-3434 |
| crash artifact | `xillen_crash.log` | stealer.py L4846 |
| decoy identity | `system@xillen.com` (fake SMS-from) | stealer.py L1047 |
| decoy service | `XillenKernel` / `XillenKernel.sys` (fake kernel driver) | stealer.py L2125-2135 |

## 7. Validation record

From `work/validations/xillenstealer.json` (source-only corpus; validated
on the shipped kit artifacts):

* **Real `stealer.py`** — `identified: true`, exit 0, variant
  `stub_source`: `AdvancedConfig` fully parsed (author TG token
  `8474305805:AAHZ…q9I` + chat `7368280792`, language `ru`, sleep
  random(5,30), toggles; 19-anchor score).
* **Real `XillenStealerAntiDot.py`** → `antidote_tool`;
  **electron_builder/builder_backend.py** → `builder_backend_source`
  (@xillenadapter password IOC); **README_EN.md** → `kit_docs`.
* **PE-side vector verified on synthetic PyInstaller CArchive fixtures**
  (`work/fix/xillenstealer/`):
  * `builder_made_fixture.exe` — MODULES_CONFIG injected, **author token
    retained** + backdoor note emitted (the no-op effect reproduced).
  * `operator_fixture.exe` — hand-edited token `1234567890:AAFake…` +
    chat `1112223334` extracted from the pyc constants via the
    flag-aware marshal string scan + raw-token regex fallback.
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No built EXE in corpus** — the PyInstaller CArchive extraction leg
   is exercised only on synthetic fixtures, not on a real operator
   build; the raw-token-regex fallback was verified on source bytes.
2. **The no-op backdoor may be fixed in later repo revisions** — either
   an intentional backdoor or a builder/source revision mismatch; the
   effect is verified for THIS corpus only (replace-simulation on real
   bytes).
3. **Decoy capabilities** — UEFIRootkit, DMAAttacks, BlockchainC2, CDNC2,
   Steganography, GPU-memory, "XillenKernel.sys" are aspirational/decoy
   classes; capability claims in this doc are limited to the verified
   collection + Telegram exfil chain.
4. **UPX leg is best-effort** — a UPX-packed native PE without a
   parseable CArchive relies on anchors + the token regex; no UPX
   unpacker is invoked by this extractor.
5. **Anchor-IOC overlap:** the strongest anchor doubles as the family's
   live IOC (the author bot token); when an operator hand-edits the
   token, identification falls back on the brand/caption/password
   anchors, and a fully re-branded fork would drop below the threshold.
