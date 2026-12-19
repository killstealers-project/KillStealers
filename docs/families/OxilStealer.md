# OxilStealer — family reference

OxilStealer ("OXIL Stealer") is an **open-source, Discord-oriented stealer
written in Go** (GitHub `benzoXdev/oxil`, MIT "educational" license, French
comments, Go module `github.com/benzoXdev/oxil`), publicly forked/rebranded
by many operators. The kit ships source + a **Python/Tkinter GUI builder**
(`builder.py`) that regex-patches `main.go` (webhook + 11 clipper crypto
addresses + module toggles) and recompiles with
`go build -ldflags "-s -w [-H=windowsgui]"`. Config is a Go map literal —
**no config crypto**: webhook and clipper wallets compile as plaintext
string literals in `.rodata`/`.noptrdata` (they survive `-s -w`), and
module import paths survive in the pclntab. Exfiltration is the
operator's Discord webhook (+ GoFile file drop); the kit's distinct
behaviors are Discord injection (payload fetched from the public
Mimar5513R repo) and **wallet injection** via `is.gd` shortlinks. The
extractor recovers webhook, the 11 clipper addresses, and the module set
from source or a built Go PE.

## 1. Family overview

* **Lineage**: open-source benzoXdev/oxil; the corpus shows one derived
  kit already — the skuld corpus shares `modules/tokens/tokens.go` +
  `utils/requests/requests.go` (support-rule fires, §4); skuld is
  effectively an oxil fork. Author "benzoXdev"; webhook embed footer
  `oxil - made by benzoXdev`.
* **Versions covered**: the single `OXIL_STEALER-main` snapshot (go.mod
  module `github.com/benzoXdev/oxil`; deps `modernc.org/sqlite`
  pure-Go sqlite, `golang.org/x/sys`). No version string.
* **Language/runtime**: Go (windows amd64) stub; Python/Tkinter builder;
  French code comments and builder UI strings.
* **Packer**: none by default; optional UPX checkbox in the builder;
  `go build -ldflags "-s -w [-H=windowsgui]"` (symbol strip; pclntab
  still embedded).
* **Module set** (20 modules): antivm (23 KB MAC/GPU-UUID blocklist),
  antidebug, antivirus, fakeerror, startup, adminpersistence,
  taskpersistence, uacbypass/elevation_mode, browsers (+masterkey),
  discordinjection, walletsinjection, wallets, tokens, discodes, games,
  system, commonfiles, startupfolder, hardware.
* **Components inventory** (corpus `work/x/source-codes/oxil-stealer-zip/
  OXIL STEALER/OXIL_STEALER-main/`; source-only — no prebuilt stub or
  panel; the build output is produced on the operator machine):

| component | path | size | sha256 |
|---|---|---|---|
| stub main | `main.go` | 2 557 | `27d1159316384082391c481af383aa1f393aa0b27d99e0af42c09f033d2bf527` |
| builder (GUI) | `builder.py` | 76 956 | `31d3b94646c80b349679114301336ceb86c73ea5d07d39b011461628b2b2d951` |
| exfil/webhook lib | `utils/requests/requests.go` | 3 845 | `08acf8de69d71e79e424669296ed4c4ae787003a1dc83c6111b56e55cf30e0a2` |
| discord tokens | `modules/tokens/tokens.go` | 12 709 | `45f442d7343e7242a417e8f8935f888b1e55dc210b84689c5d034a73d837f581` |
| discord injection | `modules/discordinjection/injection.go` | 3 820 | `a5b149d49a9ed3ae72f40b0ce2fbef5a39796f13ff34389980310b55bb90a371` |
| wallet injection | `modules/walletsinjection/walletsinjection.go` | 2 042 | `225132c1c3a422bf80cc1d393f65fd37132fe01646f7a6594d2dab6e93dfb45b` |
| 18 other modules | `modules/…` (antivm 23 342 B, wallets 8 807 B, system 10 156 B, browsers/*, …) | — | — |
| go.mod | `go.mod` | 1 695 | `5563a13b2bbc05affc3869505bdff214c2e0b1c80773b2caaf959f020d4476d9` |

Also: `README.md` (features/install/disclaimer), `setup.bat`/`start.bat`
(environment bootstrap), `main.go.backup` (pristine template — see §3).

## 2. Kit provenance

Ultimate-Stealer-Collection source-codes entry: the GitHub-style repo
snapshot of benzoXdev/oxil plus the skid-added Tkinter builder.
"Leaked-source"/MIT-educational framing with GitHub badges. No authored
YARA/writeup/extractor — all anchors re-derived by fresh static analysis
(FP-checked with 0 hits against the stealerium, luna-grabber, blackcap,
cyberstealer and dracula corpora). Actor attribution strings: footer
`oxil - made by benzoXdev`, embed avatar
`https://i.ibb.co/GFZ2tHJ/shakabaiano-1674282487.jpg`, author avatar
`https://avatars.githubusercontent.com/u/145487845?v=4`.

## 3. Technical analysis

### Config storage — Go map literal, plaintext

`main.go:32-47`:

```go
CONFIG := map[string]interface{}{
    "webhook": "",
    "cryptos": map[string]string{ "BTC":"", "BCH":"", "ETH":"", "XMR":"",
        "LTC":"", "XCH":"", "XLM":"", "TRX":"", "ADA":"", "DASH":"", "DOGE":"" },
}
```

Compiled into the Go binary as **plaintext string literals**
(`.rodata`/`.noptrdata`); map keys `webhook`, `cryptos`, `BTC`…`DOGE`
stay adjacent in rodata even with `-s -w`.

### Builder ↔ stub coupling (builder.py `modify_main_go`, L1049–1186)

* Regex `("webhook"):\s*"[^"]*"` → `("webhook"): "<url>"`, same per
  ticker (`("BTC"):\s*"[^"]*"` …).
* Module toggles by commenting/uncommenting `go <module>.Run()` lines
  (`// … // Disabled by builder`).
* No encryption, no resource rewrite, no overlay — plain source patch +
  recompile. Builder persists state in `builder_config.json`
  (`CONFIG_FILE`, builder.py:27) and writes `main.go.backup`.
* Toggled-off persistence modules are still imported via the dummy
  `var adminPersistenceFunc = adminpersistence.Run` (main.go:28-29), so
  import-path strings persist regardless.
* The corpus's `main.go` is already toggled (the `// go
  adminpersistence.Run() // Disabled by default` comments at main.go:61-62
  carry the builder's toggle format); `main.go.backup` (1 992 B) is the
  pristine template.

### Crypto

| layer | algorithm | key material |
|---|---|---|
| config | **none** — plaintext Go literals | n/a (verified literal bytes in main.go) |
| victim Chromium | AES-256-GCM on `v10` blobs: prefix `v10`, nonce `blob[3:15]`, ct `blob[15:]` | DPAPI-unwrapped 32-B master key from `Local State` `os_crypt.encrypted_key` (skip 5-byte `DPAPI` prefix — masterkey.go:37) |
| victim Gecko | key4.db ASN.1 PBE (metaData/nssPrivate), 3DES key `[:24]` | standard NSS scheme |

Verified with `_w5b/oxil_crypto_check.py`: the AES-256-GCM v10 layout
port round-trips a representative secret (labeled synthetic vector — no
shipped binary in corpus); the plaintext-config claim verified against
real `main.go` bytes.

### Behaviors / delivery

Discord-token grabbing (`dQw4w9WgXcQ:` leveldb regex — token prefix
deliberately excluded from anchors, industry-wide), Discord injection
(payload fetched at runtime from
`https://raw.githubusercontent.com/Mimar5513R/discord-injection/refs/heads/main/injection.js`,
main.go:72), wallet injection payloads via `https://is.gd/pSMzx0` /
`https://is.gd/mRarbS` (main.go:76-77). Exfil: operator webhook embeds
(footer/avatar per §2) + file drop to `https://api.gofile.io`
(requests.go:72,114); IP via `https://api.ipify.org` (requests.go:39).

## 4. YARA suite — `rules/oxilstealer_suite.yar`

Two rules (no PE guard — the anchors are source/textual and fire on the
shipped source corpus by design):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `OxilStealer_Suite` | 3 | high | `oxil - made by benzoXdev` or `github.com/benzoXdev/oxil/` (module path; survives `-s -w` in pclntab) |
| `OxilStealer_Suite_Support` | 1 | low | 2-of-6: ibb avatar, `Too many friends to display.`, `Too many servers to display.`, Mimar5513R injection URL, `is.gd/pSMzx0`, author avatar URL |

Anchor table (analysis anchors.json):

| anchor | context | weight (analysis → shipped) |
|---|---|---|
| `oxil - made by benzoXdev` | webhook embed footer, requests.go:180 — every build | 3 → Suite |
| `github.com/benzoXdev/oxil/` | Go import paths, persist in pclntab | 3 → Suite |
| `https://i.ibb.co/GFZ2tHJ/shakabaiano-1674282487.jpg` | webhook avatar_url, requests.go:175 | demoted → Support (see below) |
| `Too many friends to display.` / `Too many servers to display.` | token/server-count embed wording, tokens.go:407/447 | 2 → Support |
| `https://raw.githubusercontent.com/Mimar5513R/discord-injection/…/injection.js` | Discord-injection payload, main.go:72 — **shared public infra** | 2 → Support (corroborate only) |
| `https://is.gd/pSMzx0` ( + `is.gd/mRarbS`) | wallet-injection shortlinks, main.go:76-77 | 2 → Support |
| `https://avatars.githubusercontent.com/u/145487845?v=4` | author GitHub avatar (footer icon) | 2 → Support |

**Lineage notes / demotions** (`work/demotion_log.json`, family
`oxil-stealer`): one recorded demotion — the embed avatar
`https://i.ibb.co/GFZ2tHJ/shakabaiano-1674282487.jpg`, demoted from the
identification tier to the supporting rule (cross-fires in the corpus FP
matrix). The Mimar5513R Discord-injection raw URL is public infra reused
by several injection kits (it also appears in the berserk-grabber
demotion list) — it never identifies alone. The 23- KB antivm
MAC/GPU-UUID blocklist and `dQw4w9WgXcQ:` were excluded outright
(generic FP risk). FP matrix (`work/fp_matrix.json`): `OxilStealer_Suite`
fires on the family's own 22 source files (including `README.md`,
`CONTRIBUTING.md`, every module `.go`); **one outgoing cross-family fire**:
`OxilStealer_Suite_Support` (weight 1) on the skuld corpus
(`skuld-main/modules/tokens/tokens.go` and
`utils/requests/requests.go`) — skuld is an oxil fork sharing those two
files. Incoming on the oxil corpus (for the orchestrator): the generic
`META_WALLET_EXTENSION_HUNT` (tokens.go) and `REDLINE_WALLET_PARSER_CONFIG`
(wallets.go).

## 5. Extractor — `toolsrc/oxilstealerextractor` (binary: `extractors/OxilStealer`)

```
Usage:   extractors/OxilStealer <sample-path>
Output:  [OxilStealer] progress lines on stdout
         OxilStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static parse only; never executed; no
network; no writes outside the CWD JSON artifact. Dispatch: PE (Go binary,
optional UPX) → binary path; text/source → source path.

* **Identification gate**: weight-3 anchors (`oxil - made by benzoXdev`,
  the ibb avatar, the `github.com/benzoXdev/oxil` module-path prefix);
  the Mimar5513R URL is marked non-unique and never identifies alone.
* **Source path**: parses the `CONFIG` map literal directly —
  `"webhook"\s*:\s*"…"` and `"<TICKER>"\s*:\s*"…"` slots (the exact
  builder.py injection sites inverted), plus `^\s*go\s+([a-z]+)\.Run\(\)`
  for active modules and `// … // Disabled by builder` for toggled-off
  ones. Variants: `unbuilt_stub` (empty webhook), built source otherwise;
  `requests.go` etc. identified as library components via footer+avatar
  anchors.
* **Binary path** (variant `built_sample`): optional UPX unpack; confirms
  Go PE via pclntab; scans rodata for the webhook regex
  `https://discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/[\w-]{20,}`,
  lifts the **11 clipper addresses by ticker adjacency** (ticker literal
  next to a base58/Bech32/0x…-shaped string), collects module inventory
  from `github.com/benzoXdev/oxil/modules/<name>` pclntab paths, and
  confirms family via the footer/avatar identity strings.
* **Crypto**: none applied to config (plaintext); victim-data layouts
  documented but not exercised on samples.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{webhook,
cryptos.BTC…cryptos.DOGE}, modules_active[], modules_disabled_by_builder[]},
iocs{gates[]}, notes`.

## 6. IOCs

No live operator webhook in corpus (builder default empty). Kit defaults
(live at runtime):

| kind | value | source |
|---|---|---|
| Discord-injection payload | `https://raw.githubusercontent.com/Mimar5513R/discord-injection/refs/heads/main/injection.js` | `main.go:72` |
| wallet-injection payloads | `https://is.gd/pSMzx0`, `https://is.gd/mRarbS` | `main.go:76-77` |
| exfil file host | `https://api.gofile.io` | `requests.go:72,114` |
| IP lookup | `https://api.ipify.org` | `requests.go:39` |
| brand avatar | `https://i.ibb.co/GFZ2tHJ/shakabaiano-1674282487.jpg` | `requests.go:175` |
| author avatar | `https://avatars.githubusercontent.com/u/145487845?v=4` | `requests.go:181` |

Per-build operator-controlled (do not block-list blanks): the webhook and
the 11 clipper wallet addresses.

## 7. Validation record

`work/validations/oxil-stealer.json`:

* **Target**: `…/OXIL_STEALER-main/main.go` — **exit 0, identified:
  true** via the benzoXdev/oxil module-path w3 anchor (+ is.gd links,
  score 9) → `unbuilt_stub` with the full CONFIG map parsed (webhook
  `""`, all 11 clipper slots empty), active modules (antidebug/
  antivirus/antivm/fakeerror/startup) and builder-disabled ones
  (adminpersistence/taskpersistence); `requests.go` identified via
  footer+avatar anchors (score 8).
* **Go-binary path** validated on a synthetic PE32+ `.rdata` fixture
  (footer + module paths + webhook + 11 ticker/wallet pairs + kit IOCs;
  all 11 clipper addresses recovered by the ticker-adjacency heuristic;
  `built_sample`, score 21) — no shipped Go build exists in the corpus.
* **Negative controls** (exit 0, `identified:false`): xorium
  `Stealerv37.exe` (PE, no anchors) and pentagon `main.py`;
  `builder.py` below the anchor gate (GUI credit only).
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No compiled oxil sample in corpus** — pclntab persistence of import
   paths under `-s -w` + UPX is asserted from Go toolchain knowledge,
   not verified on a real oxil build (the synthetic fixture validates
   the rodata/ticker vector only).
2. **Fork identification ceiling**: the skuld corpus shares
   `tokens.go`/`requests.go` — a heavily rebranded fork that strips the
   benzoXdev strings would leave only support anchors (embed wording,
   avatar) — scored lineage, not family.
3. **Ticker-adjacency heuristic** assumes the 11-ticker map compiles to
   adjacent literals; a refactored CONFIG (array, struct) would need
   manual review — alternates are not exported.
4. **UPX leg untested** on a real packed oxil build.
5. `main.go.backup` vs `main.go` diff implies the corpus snapshot is
   post-builder-toggle; pristine-template vs toggled state of a found
   source copy is distinguished by the extractor's active/disabled
   module fields.
