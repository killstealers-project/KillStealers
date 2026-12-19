# Kematian (C2) — family reference

Kematian is a modern 2025-era **standalone stealer/C2 kit** by the actor
channel `t.me/electronic_sex`: a **Go agent** (chromedp-based browser
extraction), a **polymorphic Rust `compat-layer.dll`** that is
reflectively injected into browsers with all strings compile-time
Feistel-XOR-encrypted, and a **Python Flask panel** with an E2EE ingest
channel (X25519 + HKDF-SHA256 + ChaCha20-Poly1305) plus a Telegram
fallback. Operator config is baked into the Go source at build time by
exact-string replacement — panel endpoint, ingest bearer key, optional
Telegram token/chat-id — and lands as plaintext `.rodata` literals in a
shipped `kematian.exe`. The kit ships the real Rust DLL; the E2EE
scheme was verified by an independent python round-trip.

## 1. Family overview

* **Lineage:** "Kematian" standalone stealer/C2 by actor channel
  **https://t.me/electronic_sex** (project URL in `builder.py`/
  `crypto.py`/`setup.md` headers). The corpus's sister kit **Tonya**
  (tonyac2) shares the panel scaffold and actor channel but uses its
  own E2EE constants (`relay-e2ee-*`, `tonya.log`) — see §4.
* **Components:** Go agent (module `recovery`, go 1.26,
  chromedp/x-sys/x-sqlite3), Rust `compat-layer.dll` (reflectively
  injected into browsers; anti-analysis), Python Flask panel (dashboard,
  builder page, E2EE ingest, loot blobs).
* **Language:** Go (`-H=windowsgui -s -w`, CGO on) + Rust
  (`x86_64-pc-windows-gnu`, static CRT, cdylib) + Python (panel).
* **Packer:** none — instead a **polymorphic build**: every build
  regenerates `rust-extractor/src/gen.rs` with fresh constants
  (GEN_SEED, CFF_KEY, K_TOKEN…) and random RUSTFLAGS
  (opt-level/codegen-units/target-cpu) ⇒ unique binary hashes. Rust
  strings are compile-time encrypted with a per-byte Feistel-XOR
  keystream (`obf.rs`: `ks_byte(key,i,nonce)`, per-string nonces) ⇒
  **no plaintext strings in the DLL** (verified: `RECOVERY_PIPE`/`amsi`
  absent from the real DLL bytes).
* **Exfil:** panel E2EE (X25519+HKDF+ChaCha20-Poly1305) to
  `POST /api/ingest`; Telegram fallback
  (`api.telegram.org/bot%s/sendDocument`, sendPhoto for webcam).
* **Components inventory** (under
  `work/x/source-codes/kematianc2-zip/kematianc2/kematianc2/`;
  builder=true / stub=true / **panel=true**):

| component | path | size | sha256 |
|---|---|---|---|
| Go agent source | `Kematian-Standalone/native/**` (~60 .go files) | ~250 KB | (source) |
| agent entry (config site) | `native/cmd/exfil/main.go` | 2 002 | (source) |
| panel exfil + config site | `native/recovery/exfil/panel.go` | 6 331 | (source) |
| telegram exfil | `native/recovery/exfil/telegram.go` | 7 430 | (source) |
| **REAL RUST DLL (shipped)** | `rust-extractor/target/x86_64-pc-windows-gnu/release/compat_layer.dll` | 350 208 | `5090695c17587313cd1c84f147e37f7739c7fe45aa271a691a19c231bbf24f8f` |
| same DLL (go:embed copy) | `native/recovery/platform/compat-layer.dll` | 350 208 | identical (`5090695c…`) |
| string obfuscator | `rust-extractor/src/obf.rs` | 3 296 | (source) |
| polymorphic generator | `rust-extractor/src/gen.rs` | 842 | (source; per-build random) |
| web builder | `panel/builder.py` | 12 618 | (source) |
| E2EE (panel side) | `panel/crypto.py` | 2 421 | (source) |
| CLI builder | `final/build_final.bat` | 6 564 | (source) |
| panel app | `panel/app.py` (Flask) | 29 011 | (source) |
| **panel env (live keys)** | `panel/panel.env` | 111 | — |
| panel DB | `panel/kematian.db` (SQLite, 22 tables, all empty) | 110 592 | — |
| reflective loader (vendored) | `vendor/injection/ReflectiveLoader.c` | 21 845 | (source) |

DLL exports: `DllMain`, `ReflectiveLoader` (in `.edata`; verified in the
real DLL bytes at `0x53e4d`/`0x53e55`).

## 2. Kit provenance

The kit arrived under
`work/x/source-codes/kematianc2-zip/kematianc2/kematianc2/`
(Ultimate-Stealer-Collection provenance per the YARA suite header). It
is a source-complete kit with a **real shipped Rust DLL** (byte-identical
to its `go:embed` copy) and a **live panel environment file** (§6). The
actor channel `t.me/electronic_sex` appears in every module header — a
single-operator project with no observed sale threads. Vendored
third-party code: stephenfewer/ReflectiveDLLInjection
(`ReflectiveLoader.c`) and chromedp-based browser automation (go.mod
deps). The panel DB is present but empty — no victim loot ships with
the kit. `setup.md` / `panel/README.md` document the full setup and the
E2EE contract.

## 3. Technical analysis

### Builder ↔ stub coupling (config baking)

Config is baked into the Go source at build time by **exact-string
replacement** (verified in both `panel/builder.py` L234-249 and
`final/build_final.bat` L132-146):

1. `native/recovery/exfil/panel.go` L31-36:
   * `PanelEndpoint = "http://127.0.0.1:5000/api/ingest"` → buyer's
     panel URL
   * `PanelAuth = "CHANGE-ME"` → ingest key (`PANEL_INGEST_KEY`)
   * `PanelPubKey = ""` (optional; else auto-fetched at runtime from
     `GET {base}/e2ee/pub` with `Authorization: Bearer <PanelAuth>`)
2. `native/cmd/exfil/main.go` L19-22:
   * `defaultBotToken = "YOUR_BOT_TOKEN_HERE"` → Telegram bot token
   * `defaultChatID = "YOUR_CHAT_ID_HERE"` → chat id (placeholders
     disable Telegram)
3. In a **shipped kematian.exe** these are Go string literals in
   `.rodata` (Go does not obfuscate them; `-s -w` keeps `.rodata` +
   `pclntab`).

**Documented bug:** `build_final.bat`'s replace pattern
`PanelAuth = "kematian-ingest-key-CHANGE-ME"` does **not** match
`panel.go`'s actual `PanelAuth = "CHANGE-ME"` ⇒ the CLI builder's
panel-auth patch silently fails (the web builder `builder.py` is
correct). Extraction must handle both possible default strings.

### Crypto — E2EE scheme (VERIFIED with a python round-trip)

Agent→panel seal (`panel.go e2eeSeal`, mirrored in `panel/crypto.py`):

* ephemeral X25519 keypair per message;
  `shared = ECDH(eph_priv, panel_pub)`
* `key = HKDF-SHA256(shared, salt="kematian-e2ee-salt",
  info="kematian-e2ee-v1", 32)`
* `ct = ChaCha20-Poly1305(key, nonce 12B random)`
* wire = `base64( ephemeral_pub(32) ‖ nonce(12) ‖ ct )`; POST JSON
  `{"enc": wire}`, header `Authorization: Bearer <PanelAuth>`

**Verification run:** an independent python implementation round-tripped
a realistic CollectionResult JSON — seal → wire → panel-side decrypt
recovered the plaintext **byte-identically**. Panel private key:
`panel/kematian_e2ee.key` (X25519 raw 32B; not present in the corpus —
created on first panel run).

Victim-data crypto (agent side, not config): AES-GCM v10/v20 browser
keys, DPAPI. Rust-side string crypto: the Feistel-XOR keystream with
per-build `gen.rs` constants — not config, and the constants rotate per
build (so they must never be used as anchors).

### Notable behaviors

* Reflective injection of `compat-layer.dll` into browsers (browser-key
  extraction over the `KEY:%s:%s` / `EXIT` pipe protocol,
  `pipe.go` L250-276).
* Loot markers: `kematian.log` (agent log), loot zip name prefix
  `kematian_` + `20060102_150405` timestamp.
* Agents without an embedded panel pubkey fetch it at runtime —
  leaking the panel endpoint via the `/e2ee/pub` GET.

## 4. YARA suite — `rules/kematianc2_suite.yar`

Two rules, both `meta.family = "Kematian Stealer/C2
(Kematian-Standalone)"`, dated 2026-12-15, TLP AMBER. (No PE guard — the
kit's source artifacts are primary evidence.)

| Rule | Weight | Detects what |
|---|---|---|
| `Kematianc2_Suite` | 3 | any of the three family-unique constants |
| `Kematianc2_Suite_Support` | 1 | 2 of 6 supporting markers |

Anchor table (anchor → context → weight):

| anchor | context | weight |
|---|---|---|
| `kematian-e2ee-salt` | HKDF salt, `panel.go` L39 + `crypto.py` L25 — plaintext in every Go agent | 3 |
| `kematian-e2ee-v1` | HKDF info, `panel.go` L40 + `crypto.py` L26 | 3 |
| `kematian.log` | agent log filename, `main.go` L25 | 3 |
| `PANEL_INGEST_KEY` | panel env var name (panel.env/README/setup.md) | 2 |
| `kematian-ingest-key-CHANGE-ME` | documented default ingest key (README L19) | 2 |
| `kmtn-` | live ingest-key prefix in `panel.env` | 2 |
| `YOUR_BOT_TOKEN_HERE` / `YOUR_CHAT_ID_HERE` | Telegram template placeholders, `main.go` L21-22 | 2 |
| `DllMain`+`ReflectiveLoader` export pair | `compat_layer.dll` `.edata` @`0x53e4d`/`0x53e55`; 10 sections; ~350 KB | 2 |
| `KEY:` / `EXIT` pipe fragments | DLL @`0x13775`/`0x137b7`; `pipe.go` L250-276 | 2 |
| `kematian-build-` | `builder.py` L302 tempdir prefix | 1 |
| `http://127.0.0.1:5000/api/ingest` | `panel.go` L32 default | 1 |

**Lineage notes:** the declared non-exclusive anchor in the suite header
is the **export pair** (`DllMain`+`ReflectiveLoader` is a generic
name — the pair is only meaningful combined with size, section layout
and the `KEY:`/`EXIT` fragments; the same generic name was demoted in
the bh-stealer corpus too). `work/demotion_log.json` additionally lists
`kematian-e2ee-salt`, `kematian-e2ee-v1` and `kematian.log` as demoted
for this family, while the shipped suite retains them in the weight-3
identifying rule — in the current FP matrix those three constants appear
only inside the kematian corpus, so the log entry and the shipped rule
disagree; recorded as a documentation discrepancy (§8), not silently
resolved. The live cross-family pressure is on the **support** rule:
`Kematianc2_Suite_Support` fires on the **Tonya** (tonyac2) corpus —
`Tonya-Standalone/final/build_final.bat`, `panel/builder.py`,
`panel/setup.sh` — because Tonya inherited the Kematian panel scaffold
(`PANEL_INGEST_KEY`, `YOUR_BOT_TOKEN_HERE`). The mirror image is in the
demotion log's tonyac2 entry (`KEY:`, `YOUR_BOT_TOKEN_HERE`,
`kematian-build-`, `t.me/electronic_sex` demoted from the Tonya suite
because they fire on the kematian corpus). `dQw4w9WgXcQ` is present in
`discord/common.go` but excluded as a generic Discord-stealer marker.

## 5. Extractor — `toolsrc/kematianc2extractor/`

Go, stdlib + the shared `grabberkit` envelope. Contract: `argv[1]` =
sample path; `[KematianC2]` progress lines;
`KematianC2_extractor_output.json` in the CWD announced with
`KSEXTRACT:JSONFILE:<path>`; exit 0 = ran to completion (even when not
family); static only, never executed.

* **Legs:**
  * **Shipped Go agent PE (rodata leg):** confirm family via the ASCII
    `kematian-e2ee-salt` / `kematian-e2ee-v1` constants; endpoint =
    regex `https?://[!-~]+/api/ingest`; auth = the Bearer key literal —
    a short ASCII string within a ~0x200-byte `.rodata` pooling window
    of the endpoint literal; Telegram token
    `\d{8,10}:AA[A-Za-z0-9_-]{33,40}` + all-digit chat id nearby
    (`YOUR_BOT_TOKEN_HERE` ⇒ Telegram disabled; Go runtime numeric
    literals are filtered by a known-constant set); loot markers
    `kematian.log` and the `kematian_`+`20060102_150405` zip prefix.
    The Go (ptr,len) string-header scan runs over read-only sections so
    literals are recovered exactly.
  * **Shipped Rust DLL (export leg):** own `.edata` export-dir parser —
    `DllMain`+`ReflectiveLoader` pair, 10 sections, ~350 KB, plus the
    `KEY:`/`EXIT` pipe-protocol fragments ⇒ variant
    `rust_extract_dll`; **no operator config in the DLL** (polymorphic
    Feistel-XOR strings, per-build constants).
  * **Source legs:** `panel.go` (unbuilt_stub: PanelEndpoint default +
    `CHANGE-ME`), `main.go` (placeholders), `panel.env`
    (`PANEL_INGEST_KEY`/`PANEL_SECRET` live keys), `builder.py` +
    `build_final.bat` (builder variant, patch-site vector),
    `crypto.py` (panel).
* **JSON output shape:** shared `grabberkit.Report` envelope — `tool,
  version, input{path,size,sha256}, family, identified, variant,
  components[], config{panel_endpoint, panel_auth, panel_pubkey,
  telegram_bot_token, telegram_chat_id}, config_notes, crypto[],
  iocs{other[]/gates[]…}, artifacts[], notes`. No config decryption is
  needed anywhere — values are plaintext Go literals.

## 6. IOCs

Live indicators shipped with the kit (from real kit files):

| kind | value | source |
|---|---|---|
| panel ingest key | `kmtn-a7f3b9c1e5d2f8a4b6c0e9d3f1a7b5c2` | `panel/panel.env` |
| panel session secret | `9f3a1c8b7d2e4f6a5e1d0c7b3a9f2e8d1c4b7a2f` | `panel/panel.env` |
| actor channel | `https://t.me/electronic_sex` | `builder.py`/`crypto.py`/`setup.md` headers |
| Telegram API | `https://api.telegram.org/bot%s/sendDocument` (+sendPhoto) | `telegram.go` L27 |
| default panel endpoint | `http://127.0.0.1:5000/api/ingest` | `panel.go` L32 |
| DLL artifacts | `compat_layer.dll` exports `DllMain`+`ReflectiveLoader`, `KEY:`/`EXIT` pipe protocol | real DLL bytes |

**No live bot token** ships (template placeholders only) and the panel
DB is empty (no victim loot). A panel endpoint/ingest key recovered from
a wild agent is the buyer's campaign infrastructure — note the ingest
key above is the *kit author's shipped default* and would exfiltrate to
the author's own panel if left unchanged.

## 7. Validation record

From `work/validations/kematianc2.json`:

* **Target:** the real shipped Rust DLL
  `…/rust-extractor/target/x86_64-pc-windows-gnu/release/compat_layer.dll`
  (sha256 `5090695c…`) — exit 0, `identified: true`: `.edata` export
  pair `DllMain`+`ReflectiveLoader` (own export-dir parser) + `KEY:`/
  `EXIT` fragments @`0x13775`/`0x137b7`, 10 sections, variant
  `rust_extract_dll`; no operator config in the DLL (polymorphic).
* **Agent-leg positive controls (no shipped Go agent exists in the
  corpus):** validated on **two synthetic kematian agents** compiled
  with the project Go 1.24 toolchain (`GOOS=windows`, `-s -w
  -H=windowsgui`) mirroring the `panel.go`/`main.go` literals — the
  *built* variant recovers `panel_endpoint`, `panel_auth` (a
  `kmtn-…` 37-char key via the rodata pooling window), the Telegram
  token (canonical 35-char hash truncation) and chat id (Go
  (ptr,len) string-header scan) **byte-exactly**; the *unbuilt* variant
  reports `unbuilt_stub` with defaults + placeholders.
* **Source legs:** real `panel.go` (unbuilt_stub: `127.0.0.1:5000` +
  `CHANGE-ME`), `main.go` (placeholders), `panel.env` (live `kmtn-`
  ingest key IOC), `builder.py` + `build_final.bat` (builder variant,
  patch-site vector), `crypto.py` (panel).
* **Negative controls:** `hazard.py`, kayzo `stub.py`, and the **Go
  toolchain binary itself** — all not-identified, exit 0.
* **Build checks:** `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No built `kematian.exe` in the corpus:** the agent-side `.rodata`
   extraction leg is designed from Go toolchain semantics and validated
   on the two synthetic agents — not on a real built agent.
2. **CLI builder bug (documented):** `build_final.bat`'s panel-auth
   replace pattern mismatches the source default (`kematian-ingest-key-
   CHANGE-ME` vs `CHANGE-ME`) — the patch silently fails; both possible
   default strings are handled by the extractor.
3. **Polymorphic Rust side:** `gen.rs` constants rotate per build and
   string constants do not survive — DLL identification rests on the
   export pair + section layout + pipe fragments only.
4. **Pubkey auto-fetch leak:** agents built without an embedded
   `PanelPubKey` leak their panel endpoint via the `/e2ee/pub` GET —
   useful for network detection, not recoverable statically.
5. **Demotion-log vs shipped-rule discrepancy:** the log lists the
   three weight-3 constants as demoted while the shipped suite still
   identifies on them (§4); unresolved at documentation time — treat
   the shipped rule as authoritative for scoring, the log as the
   lineage record.
6. **Panel scope:** the panel is analyzed at source level only
   (`app.py` Flask app, 22-table SQLite schema); no deployed panel was
   observed, so deployment hardening/rotation of the shipped default
   keys is unknown.
