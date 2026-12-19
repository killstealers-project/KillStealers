# SryxenGo

## 1. Overview

SryxenGo is the **original Go generation** of Sryxen
(github.com/BenjiTrapp/Sryxen) — distinct from the newer native C++
rewrite already covered by this repo as "Sryxen Stealer (Rewrite)"
(`rules/sryxen_suite.yar`, the EndSED export + the 36-byte SED
xor_key). The kit is both the C2 panel and the payload: a
gorilla/mux operator server (`SryxenStealerC2` per its own init.bat)
with a builder endpoint, a Go harvester module (`sryxen`) and a
Go dropper template (`client-stealer`) that the panel patches. No
wild samples existed at collection time — a **source-only round**:
every finding is verified against the public source bytes, and the
PE-form rules are additionally validated against inert synthetic PEs
(marker strings only, no code; built with the repo's own
fixturegen PE-builder skeleton for the validation record and not
shipped). Nothing was ever executed, interpreted or emulated.

| material | role |
|---|---|
| root module (`main.go`, `AgentHandler/`, `Router/`, `Server/`, `LocalServer/`, `Database/`, `api-key/`, `public/`) | the SryxenStealerC2 panel: /agents, /clients, /builder, **/logAgent**, **/generate-payload**, api_key.json |
| `src/` (module `sryxen`) | the Go harvester: browsers, banking, games, socials, vpn, target, utils |
| `client-stealer/` | the dropper template + `pump.go` (the zero-pad pumper) |
| `init.bat` | the build script (`go mod init SryxenStealerC2` / `sryxen`, CGO_ENABLED=1) |

## 2. Provenance

- Public source, github.com/BenjiTrapp/Sryxen (README markets the
  paid version through t.me/codepulze / pulzetools and a Discord).
  The C++ rewrite this repo already covers was published later;
  the two codebases share no byte-level anchors.
- The dropper template's loader is still published under the
  EvilBytecode org:
  `https://github.com/EvilBytecode/Sryxen/releases/download/v1.0.0/
  sryxen_loader.ps1` (iex-downloaded at run time) — a live
  operator-controlled delivery URL and a first-class IOC.

## 3. Technical analysis (all findings static-verified)

### 3.1 The panel (SryxenStealerC2)

`Router/router.go` wires the mux routes: `HandleLogAgent` at
**POST /logAgent** (the victim collector), `HandleBuilderForm` at
**POST /generate-payload** (the builder), `/agents` + `/clients`
(listing pages over `LocalServer`/`Server` variants) and the static
`public/` UI (`builder.html`, `clients.html`, `home.html`).
`AgentHandler/acceptor.go` validates the upload: multipart `file`
field plus the `OS` / `Name` / `MAC_Address` form fields, the
**X-API-Key** header checked against the stored key, a one-hour
per-IP rate limit (`rateLimitMap`), a 25 MB cap and an `uploads/`
store. `api-key/api-key.go` mints panel keys as
`"SRYXEN_" + base64url(scrypt(rand32, rand16, N=16384))`, persisted
in `api_key.json`. `GeneratePayload(serverURL, apiKey, botToken,
chatID)` is the builder glue: it stamps the dropper template
constants with the operator values and compiles the per-victim
build.

### 3.2 The dropper template (`client-stealer/template.go`)

The template compiles the four builder-stamped constants:

```go
botToken  = "%YOUR_BOT_TOKEN%"
chatID   = "%YOUR_CHAT_ID%"
serverURL = "%SERVER_URL_HERE%" + "/logAgent"
apiKey   = "%SRYXEN_API_KEY_GENERATED%"
```

The main flow refuses to run under Sysmon (`CheckForSysmon` — a
CreateToolhelp32Snapshot/Process32FirstW/NextW walk for
`sysmon.exe`), iex-downloads the EvilBytecode loader ps1 through
PowerShell, resolves `%TEMP%\<username-lowercased>` (the harvester's
output dir), `Compress-Archive`s it to
`%TEMP%\<username>.zip`, collects OS/user/MAC metadata, and
multipart-POSTs the zip to the panel with `InsecureSkipVerify` TLS
and the OS/Name/MAC_Address fields; **if the panel upload fails it
falls back to Telegram `SendTelegramDocument(botToken, chatID)`**.
`client-stealer/pump.go` is the zero-pad pumper
(`sryxen-built.exe` → `srxen-pumped.exe`).

### 3.3 The Go harvester (`src/`, module `sryxen`)

- `main.go`: gecko + chromium harvest into `%TEMP%\<username>\`
  staging (`gecko/passwords.txt`, `cookies.txt`, `history.txt`,
  `autofill.txt`, `downloads.txt`, `creditcards.txt`), the PC spec
  dump (`pc_specifications.json`), the single-instance mutex
  `Global\3575659c-bb47-448e-a514-22865732bbc`, and the
  persistence pair: registry Run key value
  **"Microsoft Display Driver Manager"** and a scheduled task
  **"Microsoft Defender Threat Intelligence Handler"**
  (`schtasks.exe /create /sc ONLOGON /rl HIGHEST`, hidden window).
- `target/cfg_ws_chromium.go` — the kit's signature technique: it
  launches chrome/edge/brave/opera with
  `--remote-debugging-port=9222 --remote-allow-origins=* --headless
  --user-data-dir=...`, reads the WebSocket debugger URL from
  `http://localhost:9222/json` and lifts cookies through the
  Chrome DevTools protocol (no SQLite, no DPAPI — the browser
  hands the cookies over the debug socket).
- `target/gecko.go` + `utils/os.go`: the Gecko battery
  (`GetGeckoPasswords/Cookies/History/AutoFill/Downloads/
  CreditCards`) over key4.db/logins.json with `CryptUnprotectData`
  and `GetGeckoMasterKey`.
- `banking/cryptowallets.go`: local wallets (Armory, Atomic,
  Bitcoin, Bytecoin, Coinomi, Dash, Electrum, Exodus, Litecoin,
  Monero GUI, Zephyr) plus the browser-extension set (Binance Chain
  Wallet `fhbohimaelbohpjbbldcngcnapndodjp`, ExodusWeb3
  `aholpfdialjgjfhomihkjbmgjidlcdno`, and the rest), staged into
  `TEMP\<user>\cryptowallets`.
- `socials/discord.go`: the classic `dQw4w9WgXcQ:([^"]*)` token
  regex over the Discord leveldb Local Storage, DPAPI +
  AES-GCM token decryption, all three Discord variants
  (discord/discordcanary/discordptb).
- `games/games.go`: `minecraftstealer` (14+ client folders),
  `epicgames_stealer`, `ubisoftstealer`, `electronic_arts`,
  `growtopiastealer`. `vpn/vpn.go`: `protonvpnStealer`,
  `surfsharkvpnStealer`, `openvpnStealer` (staged into
  `TEMP\<user>\vpn`).

## 4. YARA suite

`rules/sryxengo_suite.yar` — four rules:

| rule | weight | conjunction |
|---|---|---|
| `SryxenGo_Harvester_ID` | 3 | PE + 1 of the module-path function names (sryxen/games, sryxen/banking, sryxen/vpn, GetGeckoPasswords) + 3 of 12 (DevTools flags, mutex GUID, Run-key/scheduled-task identities, dQw4w9WgXcQ, per-module stealer names, pc_specifications.json) |
| `SryxenGo_Dropper_ID` | 2 | PE + /logAgent + the sryxen_loader.ps1 delivery URL + (2 of the %…% placeholders or 2 of the Sysmon/Compress-Archive/X-API-Key battery) |
| `SryxenGo_Panel_Source` | 1 | non-PE, 3 of 7 (SryxenStealerC2, /generate-payload, /logAgent, api_key.json, SRYXEN_, X-API-Key, HandleLogAgent) |
| `SryxenGo_Source` | 1 | non-PE, 3 of 17 (per-module stealer names, DevTools flags/URL, persistence identities, wallet/Discord anchors) |

Disjointness from the C++ rewrite: the existing Sryxen (Rewrite)
suite anchors on the MSVC `EndSED` export and the 36-byte SED
xor_key; the Go suite anchors on the `sryxen/` module-path symbols,
the DevTools battery and the persistence identities — zero shared
bytes, both directions verified against each other's material.

## 5. Extractor

`toolsrc/sryxengoextractor` → `extractors/SryxenGo{,.exe}`.
Variants: `harvester` (module symbols + capability battery; surfaces
the mutex GUID and both persistence identities as IOCs),
`dropper` (the /logAgent endpoint, the loader delivery URL, the
Sysmon/Compress-Archive battery, unbuilt %…% placeholders vs built
operator values, the SRYXEN_ panel key), `panel-source`,
`dropper-template-source`, `harvester-source`. Telegram credentials
and panel URLs are recovered from the string tables; Go build
metadata (version, build ID) is surfaced for both PE variants. The
source variant rejects non-printable (compiled) inputs so extractor
binaries can never misidentify as source. 5/5 positives, 0
identification fires on 713 negatives, 0 self-matches, ≤0.01 s per
input.

## 6. IOCs (recovered statically from this round)

- `https://github.com/EvilBytecode/Sryxen/releases/download/v1.0.0/sryxen_loader.ps1` — the live loader delivery URL
- `/logAgent` — the victim collector endpoint (operator URL per build)
- `X-API-Key` + `SRYXEN_` — the panel API-key header and prefix
- `Global\3575659c-bb47-448e-a514-22865732bbc` — the harvester's hardcoded mutex
- `Microsoft Display Driver Manager` — the registry Run-key persistence value
- `Microsoft Defender Threat Intelligence Handler` — the scheduled-task persistence name
- `--remote-debugging-port=9222 --remote-allow-origins=* --headless` + `http://localhost:9222/json` — the DevTools cookie-lift battery
- `dQw4w9WgXcQ:` — the Discord token regex constant
- `api_key.json` — the panel's stored credential file name
- Per-build: the stamped botToken/chatID (Telegram fallback), serverURL+/logAgent and apiKey values (recovered by the extractor from the dropper's string tables)

## 7. Validation record

Full matrix in `work/validations/sryxengo.json`.

## 8. Limitations

- Source-only kit: the PE-form rules validate against inert
  synthetic PEs built from the verified source literals (the
  repo's synthetic-coverage scope); the first live sample will
  confirm the conjunctions end to end.
- The C++ rewrite boundary is byte-clean today, but a future Go
  build that drops the `sryxen/` module path (garble) and the
  DevTools battery would need the literal support path —
  documented, not yet shipped.
- The dropper's built values (token, chatID, serverURL, apiKey)
  are per-build constants concatenated at runtime
  (`"%SERVER_URL_HERE%" + "/logAgent"` compiles as two literals),
  so the extractor reports the /logAgent suffix hit and any full
  URLs found in the string tables rather than assuming a single
  concatenated literal.
- The panel source has no compiled form in this round; a compiled
  SryxenStealerC2 server would identify through the source rules'
  anchors only if compiled with literals intact — noted as a gap.
