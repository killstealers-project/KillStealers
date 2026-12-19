# Tonya C2 (tonyac2) — family reference

Tonya is a full **collector-C2 kit** — a Go agent, a polymorphic Rust
anti-analysis DLL, a Python Flask panel with a loot dashboard and build UI,
plus .NET/native crypters and PowerShell memory-run loaders — authored under
the contact **`https://t.me/electronic_sex`** (in every file header). It is
not a plain webhook stealer: victim data flows to an operator-hosted panel
(`/api/ingest`) under **true end-to-end encryption**
(X25519→HKDF-SHA256→ChaCha20-Poly1305; the panel private key never ships in
the agent). Every build is **polymorphic**: the builder regenerates the Rust
DLL with fresh constants, XOR-encrypts it into `compat-layer.bin`, rotates
the agent's `cfgDecode` single-byte-XOR config key (1..254), rewrites all Go
string literals as `obf.D("…")` blobs, and renames/scrubs PE sections. The
extractor peels the `obf.D` layer, brute-forces `cfgDecode`, and recovers
the panel endpoint / ingest key / Telegram token / chat id. Tonya's sister
kit **Kematian** (`docs/families/Kematianc2.md`) shares the panel scaffold
and the actor channel.

## 1. Family overview

* **Identity**: "Tonya" — agent + Flask panel (sqlite `tonya.db`, X25519
  keypair `tonya_e2ee.key`) + web builder + crypters. Author contact
  `https://t.me/electronic_sex` in every file header.
* **Lineage**: standalone kit; **Kematian (kematianc2) is the corpus's sister
  kit** — same actor channel and shared panel scaffold, but Tonya uses its
  own E2EE constants (`relay-e2ee-*` vs Kematian's `kematian-e2ee-*`) and
  the `obf.D`+`pe_hide` build chain (§4).
* **Language/runtime**: Go 1.21+ agent (`-trimpath -ldflags
  "-H=windowsgui -s -w"`), Rust anti-analysis DLL (20 modules: antihook/
  antisbx/antivm/syscall-spoof/flow-obf/…), Python Flask panel, .NET (csc)
  + native crypters, PowerShell loaders (`mem.ps1`, `invoke_memrun.ps1`).
* **Packer/polymorphism chain (per build!)**:
  * builder regenerates `rust-extractor/src/gen.rs` with ~25 fresh random
    constants + random `RUSTFLAGS` (target-cpu, cgu, opt-level) → rebuilds
    the Rust DLL;
  * `pe_hide.py` renames DLL sections (`.xxxxxxx`, 7 random letters);
  * DLL **XOR-encrypted (random 32-byte key)** into `compat-layer.bin` +
    generated `dllkey.go` (`var dllXorKey = []byte{…}`);
  * Go string literals rewritten by `tools/obfstr` into `obf.D("b64")`
    calls (4-byte random key prepended in the blob);
  * final exe sections renamed + Rich header/timestamp/debug stripped by
    `pe_hide`.
* **Capability set (agent)**: passwords/cookies/autofill/history/bookmarks/
  credit cards/Discord tokens/wallets/extensions/Telegram sessions/keys/app
  credentials/gaming (Steam, Roblox `.ROBLOSECURITY`)/VPNs/seeds, screen/
  desktop capture (`netio/desk_windows.go`, 28 KB), websocket client;
  injection support: reflective DLL (vendored ReflectiveLoader) + manual
  mapping + `compat-layer.dll` (Rust) for browser key extraction.
* **Components inventory** (corpus `work/x/source-codes/tonyac2-zip/`,
  `tonyac2/`):

| component | path | role |
|---|---|---|
| panel (Flask, sqlite `tonya.db`, X25519 `tonya_e2ee.key`) | `panel/app.py` (1 116 L) | dashboards, loot hosting, build UI |
| web builder | `panel/builder.py` (496 L) | patches agent config, polymorphic rebuild |
| E2EE decrypt | `panel/crypto.py` (72 L) | X25519+HKDF+ChaCha20-Poly1305 |
| agent Go tree | `Tonya-Standalone/native/**` (~150 files) | collector + exfil |
| panel config in agent | `native/svc/netio/panel.go` (276 L) | cfgDecode values, E2EE seal, JSON payload |
| TG exfil | `native/svc/netio/telegram.go` | `🔥 New Log Received 🔥` caption |
| string obfuscator | `native/tools/obfstr/main.go` + `native/svc/obf/obf.go` | `obf.D` scheme |
| PE section renamer | `Tonya-Standalone/tools/pe_hide.py` | random `.xxxxxxx` names |
| Rust anti-analysis DLL | `Tonya-Standalone/rust-extractor/**` (20 modules) | polymorphic compat-layer.dll |
| batch builder | `Tonya-Standalone/final/build_final.bat` | interactive, patch+restore |
| crypters | `Tonya-Standalone/crypter{,-native}/` | .NET/native payload crypter |
| PS loaders | `tonyac2/mem.ps1`, `invoke_memrun.ps1` (26.5 KB each) | memory exec loader |

## 2. Kit provenance

Ultimate-Stealer-Collection kit entry: the **source-only** tonyac2 tree
(`work/x/source-codes/tonyac2-zip`) — no compiled agent / crypter output
ships. Provenance evidence: the author promo URL `https://t.me/electronic_sex`
across 11 files (setup.md, panel/*, builder, crypter headers);
`setup.md` (177 lines) documents the end-to-end setup + the `PANEL_*` env
reference; `panel/README.md`, `example_post.py` (ingest client example) and
`tonya.service` (systemd unit) accompany the panel. The Go agent module is
`winlib/svc/…` (`native/go.mod`); the Rust crate is `compat-layer 0.1.0`.
Nothing kit-authored (YARA/writeup/extractor) shipped — all deliverables
were re-derived by fresh static analysis; the config crypto chain was
verified on the real corpus literals (§3/§5).

## 3. Technical analysis

### Config storage — exact

Agent-side constants as shipped (all decoded — see §5):

```go
// native/svc/netio/panel.go:26-32
const cfgKey = 0x5B
PanelEndpoint = cfgDecode("My8vK2F0dGppbHVrdWt1amFua2trdDorMnQyNTw+KC8=")  // = http://127.0.0.1:5000/api/ingest
PanelPubKey   = ""                        // fetched at runtime from GET /e2ee/pub
PanelAuth     = cfgDecode("GBMaFRwedhYe")  // = CHANGE-ME
// native/cmd/service/main.go:16-21
cfgKey2        = 0x5B
defaultBotToken = cfgDecode2("AhQOCQQZFA8EDxQQHhUEEx4JHg==")  // = YOUR_BOT_TOKEN_HERE
defaultChatID   = cfgDecode2("AhQOCQQYExoPBBIfBBMeCR4=")        // = YOUR_CHAT_ID_HERE
```

`cfgDecode(s)` = base64-std → XOR every byte with the single-byte key.
The corpus ships placeholders — live builds carry operator values with
rotated keys.

**Builder↔stub coupling**:
* Web builder (`panel/builder.py:_build`): picks a **fresh random key
  1..254 per build**, rewrites `cfgKey = 0x…` and the
  `PanelEndpoint/PanelAuth = cfgDecode("<b64(xor(key))>")` literals; same
  for `defaultBotToken/defaultChatID` with `cfgKey2`+`cfgDecode2` (only if
  TG provided); then obfstr → go build → pe_hide.
* Batch (`build_final.bat`): plaintext replace of
  `YOUR_BOT_TOKEN_HERE`/`YOUR_CHAT_ID_HERE` in main.go + endpoint/auth
  replace in panel.go, `go build -ldflags "-H=windowsgui -s -w"`, then
  git-restore — note the bat's panel.go replace targets the plaintext URL
  form while the shipped panel.go stores it encoded, so **the web builder
  is the authoritative mechanism**.

Panel env config: `PANEL_SECRET` (Flask sessions), `PANEL_INGEST_KEY`
(Bearer — equals agent `PanelAuth`), `PANEL_PORT` 5000,
`PANEL_ALLOWED_IPS`, rate limits, `PANEL_DECOY_NAME=nginx` (decoy
`Server:` header), `PANEL_PUBLIC_URL`, `BUILDER_*`. Build form fields:
panel endpoint URL, ingest key, TG bot token, TG chat ID, build name.

### Crypto

| use | algorithm | key material | verification |
|---|---|---|---|
| agent config (endpoint/auth/TG) | base64 + single-byte XOR (`cfgDecode`) | `cfgKey`/`cfgKey2` = 0x5B in corpus; **rotated per build** by the web builder | decoded real corpus values (§5) |
| all agent string literals | `obf.D`: `base64(key[4]+pt[i]^key[i&3])` | 4-byte random key embedded at the blob head | roundtrip verified on 3 vectors |
| **E2EE ingest** | X25519 ECDH (ephemeral) → HKDF-SHA256 (`salt="relay-e2ee-salt"`, `info="relay-e2ee-v1"`, 32 B) → **ChaCha20-Poly1305** (12 B nonce); wire = `b64(ephPub‖nonce‖ct)`; `POST /api/ingest {"enc":…}` | panel X25519 privkey `tonya_e2ee.key`; agent fetches the pubkey from `/e2ee/pub` | scheme cross-read Go↔Python (panel.go:45-88 ↔ crypto.py:25-72) |
| embedded Rust DLL | XOR with random 32-byte `dllXorKey` (rotating) | generated `dllkey.go` | builder.py `_encrypt_dll` read |
| crypter payload | RC4 (fresh 24-32 B key) over gzip'd payload, as .NET managed resource; XOR'd probe literals, random word-composed identifiers + fresh strong-name keypair | per-build | crypter `build.py` docstring |
| browser data | DPAPI + AES-GCM (Go/CryptoWindows) | per-victim | crypto_windows.go |

## 4. YARA suite — `rules/tonyac2_suite.yar`

Two rules (text-oriented — the strongest anchors live in source/panel
artifacts):

| Rule | Weight | Confidence | Condition |
|---|---|---|---|
| `Tonyac2_Suite` | 3 | high | `relay-e2ee-salt` ∨ `relay-e2ee-v1` |
| `Tonyac2_Suite_Support` | 1 | low | 2 of 7 corroborators |

Anchor table (anchors.json; all unique across the 8 W4-b families):

| anchor | context | weight |
|---|---|---|
| `relay-e2ee-salt` | HKDF salt in agent E2EE (panel.go:46) and panel (crypto.py:25) — **obf.D-encrypted in the final exe**; plaintext in leaked source/panel; extractor-recoverable | 3 |
| `relay-e2ee-v1` | HKDF info (panel.go:47, crypto.py:26) — pair with the salt | 3 |
| `cfgDecode` | config decoder function name (panel.go, main.go) — leaked-source detection | 2 |
| `PANEL_INGEST_KEY` | panel env var / builder form (8 files) — panel-side | 2 |
| `tonya_e2ee.key` / `tonya.db` | panel X25519 private-key filename / sqlite DB — **seizing a panel yields the E2EE private key = decrypt of all historical loot** | 2 |
| `recovery-key-extractor.dll` | Rust anti-analysis DLL build output name — build-tree detection | 2 |
| `compat-layer.dll` / `compat-layer.bin` | XOR-encrypted embedded Rust DLL (go:embed'ed into the agent) | 2 |
| `YOUR_BOT_TOKEN_HERE` / `YOUR_CHAT_ID_HERE` | source placeholders (leak detector) | 1 |
| `t.me/electronic_sex` | author promo URL in file headers (11 files) | 1 — **demoted** (see below) |

**Lineage notes.** Final `.exe` builds carry **effectively no plaintext
anchors** (all literals obf.D'd, sections randomly renamed, Rich/timestamp/
debug stripped, `-trimpath`) — YARA on final artifacts must rely on the
extractor or generic-Go heuristics; the identify rule therefore targets
leaked source/panel material. `work/demotion_log.json` records **four
demoted anchors** for tonyac2: `" KEY:"`, `" YOUR_BOT_TOKEN_HERE"`,
`" kematian-build-"`, `" t.me/electronic_sex"` — all demoted because they
**cross-fire on the Kematian sister corpus** (Tonya inherited the shared
panel scaffold, and the actor channel is common to both kits;
`anchors.json` marks `t.me/electronic_sex` non-unique with the note
"[demoted: cross-fires in corpus FP matrix]"). FP matrix
(`work/fp_matrix.json`): `Tonyac2_Suite` fires only on the two own
E2EE-marker files (`panel.go`, `crypto.py`); `Tonyac2_Suite_Support` fires
on the own corpus (12 files) **plus the Kematian corpus** (`panel/app.py`,
`panel/builder.py` + its pyc, `setup.md`, `setup.bat`) — the mirror image
of `Kematianc2_Suite_Support` firing on Tonya's `build_final.bat`,
`panel/builder.py`, `panel/setup.sh` (documented in §4 of
`docs/families/Kematianc2.md`). Incoming generic fires on our corpus:
`META_WALLET_EXTENSION_HUNT` on `native/svc/discord/common.go`,
`REDLINE_WALLET_PARSER_CONFIG` on `native/svc/scanner/wallets_windows.go`.

## 5. Extractor — `toolsrc/tonyac2extractor` (binary: `extractors/TonyaC2`)

```
Usage:   extractors/TonyaC2 <sample-path>
Output:  [TonyaC2] progress lines on stdout
         TonyaC2_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static parse only — never executed, no
network, no writes outside the CWD JSON artifact. Handles any file type
(PE, source, panel artifacts):

* **String collection**: raw text + wide text + `obf.D` decodes. `obfDDecodeAll`
  scans base64 blobs (`[A-Za-z0-9+/]{8,}={0,2}`, up to 200 000), decodes
  the scheme (`raw[:4]` = key; `pt[i] = raw[4+i] ^ key[i&3]`), keeps
  printable results.
* **Identification gate** (family-specific only, per anchors.json): the
  E2EE salt/info pair (found plaintext or *decoded*), the author URL
  `t.me/electronic_sex`, the source trio `cfgDecode`+`YOUR_*` placeholders,
  or panel artifacts (`PANEL_INGEST_KEY`/`tonya_e2ee.key`/
  `compat-layer.bin`). **Last-chance gate**: a `cfgDecode` literal that
  brute-decodes to a `/api/ingest` URL — covers a built agent with the E2EE
  markers obfuscated away.
* **Config extraction** (`bruteCfgAll`): every base64-looking string (raw,
  plaintext-literal, or obf.D-decoded) is base64-decoded and XOR-brute-
  forced over keys 1..255, classified by shape — endpoint
  (`^https?://…/api/ingest`), Telegram token
  (`^\d{5,12}:[A-Za-z0-9_-]{30,60}$`), chat id (`^-?\d{5,15}$`);
  `PanelAuth` is recovered by re-bruting the sibling literals with the
  endpoint's key (they share one `cfgKey`). Fields: `panelendpoint`,
  `panelauth`, `bottoken`, `chatid` (+ IOCs).
* **Variant logic**: placeholder/default values (`CHANGE-ME`,
  `YOUR_BOT_TOKEN_HERE`, `YOUR_CHAT_ID_HERE`, dev endpoint
  `http://127.0.0.1:5000/api/ingest`) → `source_defaults`; a filled config
  → `built_agent`; non-PE with author/source markers → `source_leak`.
* **Components/crypto**: PE section layout (the `.xxxxxxx`-renamed
  sections), `e2ee_ingest` component when the salt/info markers are
  present, `panel_artifacts` component; crypto blocks for all three layers
  (cfgDecode, obf.D, E2EE); `obf_d_decoded` count + up to 8 sample decodes;
  author URL IOC.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[], config{fields{}, obf_d_decoded,
obf_d_sample[]}, config_notes, crypto[{scheme, kdf, notes}],
iocs{other/gates/…}, notes`.

## 6. IOCs

| kind | value | source |
|---|---|---|
| author/promo | `https://t.me/electronic_sex` | 11 files (setup.md, panel/*, builder, crypter headers) |
| default dev endpoint | `http://127.0.0.1:5000/api/ingest` + `CHANGE-ME` auth (placeholders in this leak; live builds carry the operator's real panel URL + ingest key) | panel.go (decoded) |
| **panel hardening artifacts** (server-side hunting) | decoy `Server: nginx` header, rate limit 10 req/60 s, `tonya.db` SQLite + **`tonya_e2ee.key` X25519 private key file** — seizing a panel yields the E2EE private key = decryption of all historical loot | panel/* |
| Rust DLL artifacts | `recovery-key-extractor.dll`, `compat-layer.dll`/`compat-layer.bin` | build tree |
| TG exfil | `🔥 New Log Received 🔥` caption; `api.telegram.org` sendDocument path | telegram.go |
| config-supplied | panel endpoint + ingest key + TG token/chat per build | builder form |

## 7. Validation record

From `work/validations/tonyac2.json` (source-only kit — no compiled agent in
corpus; per spec, identification validated on shipped source/panel
artifacts + a synthetic built-agent fixture):

* **Target**: `…/Tonya-Standalone/native/svc/netio/panel.go` — **exit 0,
  identified: true**; the cfgDecode literal brute recovers
  `PanelEndpoint http://127.0.0.1:5000/api/ingest` + `PanelAuth CHANGE-ME`
  (key 0x5B).
* Real `main.go` → TG placeholders `YOUR_BOT_TOKEN_HERE`/`YOUR_CHAT_ID_HERE`;
  `setup.md` → `t.me/electronic_sex` IOC.
* **Synthetic built-agent fixture**
  (`work/fix/tonyac2/built_agent_fixture.exe`, random `.xxxxxxx` section,
  obf.D blobs with rotated `cfgKey` 0x37): the full **double-layer decode
  (obf.D → cfgDecode brute)** recovers endpoint + auth + TG token + chat.
* **Negative controls** (all exit 0, identified:false): `compat-layer.dll`
  and `.bin` (the Rust component — correctly not identified as an agent),
  `mem.ps1` loader, `Umbral.payload`, `SirTrust.exe`, `Stealerv37.exe`.
* `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No compiled tonya.exe / crypter output in the corpus** — the blob-
   scanning legs (steps 2-4 of the analysis §5 design) were validated on a
   synthetic fixture, not a real built agent; the `cfgDecode` layer *was*
   verified on real corpus literals and `obf.D` on roundtrip vectors.
2. **Final binaries are detection-hostile by design** — obf.D'd literals +
   `pe_hide` random section names + stripped Rich/timestamp/debug +
   `-trimpath` leave no plaintext anchors; the shipped identify rule only
   catches leaked source/panel material. Practical guidance from the
   analysis: flag Go `windowsgui` binaries with random `.xxxxxxx` sections +
   ≥1000 base64 blobs + recovered `relay-e2ee-salt` as Tonya (extractor-
   assisted).
3. **If obfstr fails at build time it is skipped** (builder treats failures
   as skip) — such builds would carry single-layer cfgDecode literals only;
   the extractor handles both layers.
4. **`mem.ps1` / `invoke_memrun.ps1` not fully reversed** (26 KB each,
   likely standard reflective PE loader shells) — flagged for follow-up.
5. **`crypter-native/build.py` not read in depth** — the RC4 .NET crypter is
   summarized from its docstring.
6. **Batch-builder drift**: `build_final.bat`'s panel.go plaintext replace
   is stale vs the encoded panel.go — if some deployments use a plaintext-
   endpoint variant, a plain string scan suffices there (noted, not
   covered by a dedicated rule).
7. Confidence MEDIUM (anchors.json): strong source-level anchors, but the
   final-build detection surface is weak by construction.
