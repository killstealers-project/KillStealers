# ASK Stealer

## 1. Overview

ASK Stealer is a Chromium-credential stealer kit distributed as a cracked
archive on thread-community.net (April 2026 generation; the kit's build
Dockerfile was created 2026-04-12 and the two shipped payload builds are
timestamped 2026-04-21 and 2026-05-01). The kit is a five-component stack:
a mingw-w64 C++17 browser payload DLL, the public sRDI 0.1.0
shellcode-wrapper, a Rust `DWrite.dll` sideloading loader, a Next.js +
Prisma + Postgres control panel with a Discord-bot log relay, and a
Notion.exe DLL-sideloading delivery package. The archive shipped with a
live operator webhook compiled into the loader build, and the C2 relay's
output directory contains one real victim log — the kit was used in the
wild before being cracked and shared.

| sha256 | role |
|---|---|
| `9492e6f1494ba073d76d80db94680d6c441438977cd5be1e516c1ef76f7f3c45` | `out/payload.dll` — shipped mingw build (1.93 MB, 2026-04-30, exports `Run`) |
| `1403b55319b170cf6c7c678732e2b0fc1a5662232623c7a6a34bd3a95e7edd39` | `main_payload/payload.dll` — 2026-04-21 build of the same source (same imphash `27e8cace9ca1d906cb213e01d8e7f379`) |
| `cd6f14afdaf91e11275105abb530406700fd5083067f9c11d5b3f9c8450da2a6` | `out/shellcode.bin` — sRDI-wrapped payload (1.94 MB) |
| `757049d1c5502c9c3724418230e9060e21cb2a493607f8eeef37592e13e42faf` | `out/sideloading/DWrite.dll` — the Rust ask_loader build (13.6 MB) |
| `871f6b9e3c90511dacb6d4b21ee7941a28059580fa6f8a1bc2efa21abe90403f` | `builder_manager/bin/builder_manager` — the Rust build daemon (Linux ELF) |
| `6580792d81bdd2a2e65b1a954d1ac4861e72cc3f16b6619f8e47d8eea29ddc2c` | `out/sideloading/Notion.exe` — the genuine, signed Notion Electron host (214 MB, unmodified masquerade) |
| `36425f0f0af28bdc…` (full value in `work/validations/ask-stealer.json`) | `out/sideloading.zip` — the delivery package (123.2 MB) |

Everything below was recovered statically; nothing was ever executed,
interpreted or emulated.

## 2. Provenance

- The operator-supplied 620 MB cracked archive (split into thirteen
  48 MB parts) collected from thread-community.net, December 2026.
- The kit's teaching lineage is visible in the archive: the `msgbox`
  crate is the XSS.AC "DLL Sideloading Demo" DWrite.dll source
  verbatim (its `DWriteCreateFactory` export shows
  *"Hello to all XSS.AC readers! Confirming DLL Sideloading
  successfully!"*), and the loader crate reuses the same export shape.
- `sup/generate_shellcode` + `sup/reflective_loader.dll` are the public
  sRDI 0.1.0 ("Shellcode Reflective DLL Injection") tool by
  nickharper/monoxgas, identified by its clap usage strings
  (`--loader`, `--payload`, `--function (SayHello)`,
  `--parameter (https://localhost:1337/)`, `--flags`).
- The ABE-bypass COM IID battery follows the public 2024-2025
  app-bound-encryption research; the Edge-144+ elevator IID
  (`8F7B6792-…`) marks the kit as a 2026 refresh of that lineage.
- One victim log (`stealer_c2/workspace/output/04d448ca-….zip`) was
  left in the relay's output directory — evidence the stack ran against
  real victims before distribution. Its structure (browser/profile
  staging trees) is documented below; its contents were never read.

## 3. Technical analysis (all findings static-verified)

### 3.1 The payload DLL (`main_payload/payload.dll`)

A 64-bit mingw-w64 C++17 DLL built by the command preserved in the kit
file `com`:

```
x86_64-w64-mingw32-g++ -shared -static-libgcc -static-libstdc++ \
  -o payload.dll main.cpp modules/sqlite/sqlite3.o -O2 -s \
  -Wl,--gc-sections -luser32 -lversion -lshell32 -lole32 \
  -loleaut32 -lcrypt32 -lbcrypt -std=c++17
```

Eleven sections (`.text .data .rdata .pdata .xdata .bss .edata .idata
.CRT .tls .reloc`), one export `Run`, the SQLite 3.49.1 amalgamation
statically linked, imports limited to bcrypt/CRYPT32/ole32/OLEAUT32/
SHELL32/VERSION/msvcrt/KERNEL32. Nothing about the DLL is
self-starting — `DllMain` is empty and the single export is the
loader's entry point.

**Host-process self-gating.** `Recon::CollectData` begins with
`GetModuleFileNameA(NULL, …)` and compares the lowercased process name
against `chrome.exe` / `brave.exe` / `msedge.exe`; anything else aborts
with `ExitProcess(1)`. The payload is designed to run *inside a real
browser process* (the loader APC-injects it into genuine browser
binaries), which simultaneously satisfies the ABE trust boundary (the
elevator service decrypts for browser-hosted callers) and keeps the
process census innocent.

**The ABE unwrap battery.** The Local State `app_bound_encrypted_key`
is read (5 MB cap, `Local State` + `profiles_order` + per-profile
parsing all hand-rolled string ops — no JSON library), base64-decoded
via `CryptStringToBinaryA`, the 4-byte `APPB` prefix stripped, and the
key unwrapped through the browser's COM elevation service:

| browser | CLSID | IIDs attempted |
|---|---|---|
| Chrome | `{708860E0-F641-4611-8895-7D867DD3675B}` | `{463ABECF-410D-407F-8AF5-0DF35A005CC8}`, `{1BF5208B-295F-4992-B5F4-3A9BB6494838}` |
| Brave | `{576B31AF-6369-4B6B-8560-E4B203A97A8B}` | same pair |
| Edge | `{1FCBE96C-1697-43AF-9140-2897C7C69767}` | `{C9C2B807-7731-4F34-81B7-44FF7779522B}`, `{8F7B6792-784D-4047-845D-1782EFBEF205}` (Edge 144+ `IElevator2`) |

All GUIDs are UTF-16 strings fed to `CLSIDFromString`/`IIDFromString`
(and are the decisive YARA anchor set, `wide` in the binary at
`0x18f9xx-0x18fa1x` region offsets). The COM calls use
`CoInitializeEx(APARTMENTTHREADED)` +
`CoSetProxyBlanket(RPC_C_AUTHN_LEVEL_PKT_PRIVACY, IMPERSONATE,
EOAC_DYNAMIC_CLOAKING)` and `DecryptData` on the elevator interface —
the standard v1-then-v2 fallback shape. The kit also ships the
intermediate Edge interface IIDs (`A949CB4E-…`, `E12B779C-…`) as C++
interface declarations; only the seven strings above are compiled in.

**Collection.** Six tables over `file:<path>?nolock=1` read-only URIs
(SQLite compiled without locking), per profile (`profiles_order`):

- `logins`: `SELECT origin_url, username_value, password_value FROM logins`
- `cookies`: `SELECT host_key, name, path, is_secure, is_httponly, expires_utc, encrypted_value FROM cookies` (values post-processed by a 32-byte domain-hash prefix strip)
- `credit_cards` + `local_stored_cvc` (CVCs joined per-GUID into the card records)
- `local_ibans`
- `token_service` (`service, encrypted_token, binding_key`, with a
  three-column fallback when `binding_key` is absent)

**Locked-file fallback.** When the read-only open fails (browsers lock
their DBs), `HandleUnlocker::ReadLockedFile` enumerates
`NtQuerySystemInformation(SystemExtendedHandleInformation)` (class 64,
32 MB buffer, 5 attempts / 800 ms), opens the browser processes with
`NtOpenProcess(PROCESS_DUP_HANDLE)`, duplicates each handle with
`NtDuplicateObject`, filters `File` objects whose NT name (via
`NtQueryObject` with a 100 ms watchdog thread) ends with
`\user data\…` (lowercased `QueryDosDeviceW` path), reads via
`NtReadFile` into a `GetTempFileNameA` copy, and reopens that — the
classic "duplicate the browser's own handle" bypass. The six NT API
names and the wide `\user data\` string are compiled in verbatim.

**Crypto.** Every blob is a Chromium `v20` envelope: 3-byte prefix +
12-byte IV + ciphertext + 16-byte GCM tag, decrypted with bcrypt
(`BCRYPT_AES_ALGORITHM` + `ChainingModeGCM` wide at `0x192190`)
under the COM-unwrapped master key. No key material is stored in the
binary — the key is unwrapped per host at runtime.

**Staging.** All results are written to
`%TEMP%\browser_data\<Browser>\<Profile>\` as
`Passwords.json` / `Cookies.json` / `Cards.json` / `Ibans.json` /
`Tokens.json` (one JSON object per line, hand-rolled `EscapeJson`),
plus `%TEMP%\browser_data\<Browser>\info.txt` (`Browser:` /
`Version:` (via `GetFileVersionInfoA`) / `User Data Dir: ` /
`Master Key: ` / `Profiles:` — all five format strings are compiled
in and anchor the staging behavior), plus
`Extensions_Data\<Name>\{LocalExtensionSettings,IndexedDB[,.blob]}`
copies for exactly two wallets: **MetaMask**
(`nkbihfbeogaeaoehlefnkodbefgpgknn`) and **Phantom**
(`bfnaelmomeimhlpmgjnjophhpkkoljpa`).

### 3.2 The sRDI wrapper (`shellcode.bin`)

`sup/generate_shellcode --loader reflective_loader.dll --payload
payload.dll --function Run --parameter "" --flags 1 --output
shellcode.bin` produces the 1,944,655-byte shellcode: the public sRDI
x64 bootstrap at offset 0 (`E8 00 00 00 00 59 49 89 C8 56 48 89 E6
48 83 E4 F0 48 83 EC 30 48 89 4C 24 20 48 83 6C 24 20 05` — call+pop
r10, stack alignment, flag store), the ReflectiveLoader stub, and the
**raw payload DLL embedded byte-exact at +0x364f** (verified: the
carved 1,930,752 bytes hash to `9492e6f1…`, the standalone build).

### 3.3 The loader (`loader/` → `ask_loader.dll` → `DWrite.dll`)

A Rust cdylib (`x86_64-pc-windows-gnu`, edition 2021, deps
`windows-sys`, `reqwest` blocking, `zip`, `chrono`, `uuid`, `sysinfo`
0.30, `winreg`, `serde_json`) exporting exactly
`DWriteCreateFactory` (+ the zip crate's `bz_internal_error`) — the
Notion DWrite.dll hijack shape. `DWriteCreateFactory`:

1. `%TEMP%\browser_data` staging directory + `systeminfo.json`
   (`MachineGuid` from `HKLM\SOFTWARE\Microsoft\Cryptography`, OS from
   the sysinfo crate, geo from **`http://ip-api.com/json/`**).
2. For each configured browser — the shipped build hardcodes
   `C:\Program Files\Google\Chrome\Application\chrome.exe`,
   `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
   `C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe`
   — `CreateProcessA(CREATE_NO_WINDOW|CREATE_SUSPENDED)` →
   `VirtualAllocEx` → `WriteProcessMemory` of the
   `include_bytes!("/workspace/out/shellcode.bin")` payload →
   `VirtualProtectEx(PAGE_EXECUTE)` → `QueueUserAPC` → `ResumeThread`.
3. A 10-second settle wait, then `%TEMP%\browser_data` is zipped to
   `%TEMP%\browser_data_<HWID>.zip` (zip crate, deflate level 9) and
   multipart-POSTed to the build webhook with the message
   `Browser data exfiltration [HWID: …] (part N/M) - X MB`; archives
   over 7 MB are split into `browser_data_<hwid>.partN_M.zip` parts.
   The zip and the staging directory are deleted afterwards.

The shipped build carries the operator's live webhook:
`https://discord.com/api/webhooks/1495262158852849787/Dyur5V32YgjulY16qXQBXWPHtszUN7EHVXxvz8QXtpkMthgiK4_R44JmtAIB_m0UCdLn`
(ASCII at `0x75cdd0`; the shellcode blob itself sits at `0x581d7a`
and the embedded payload DLL at `0x5853c9`). Per-build webhook and
browser lists are patched into `lib_template.rs` by the builder —
`{WEBHOOK_URL}` / `{browsers}` placeholders; the template's
`build_browsers_vec` writes the Brave path with a lowercase
"application" segment (NTFS case-insensitivity hides the typo).

### 3.4 The panel, builder and relay

- **`docker-compose.yml`**: five services on network `ask_network` —
  `postgres:15-alpine` (`ask`/`askpass`/`ask`), the Next.js `frontend`
  (port 80→3000), the mingw+Rust `builder`, the `stealer_c2` relay and
  `adminer` (8080). The `postgres/data` directory (47 MB) ships the
  initialized cluster with the kit's schema.
- **Panel** (`web/`, Next.js + Prisma): `/api/builder/{create,list,
  status,result,download}` — the build queue (a Builder row per
  webhook+browsers request; the built zip is stored back in
  `fileData`); `/api/gate` — the log collector (AdmZip parse,
  `systeminfo.json` extraction, per-browser Passwords/Cookies/Cards
  counts, raw zip bytes into `Logs`); `/api/discord_tokens` — the
  token registry.
- **`stealer_c2`** (Python 3.11): one `discord.py` bot per registered
  token (the tokens are exfiltrated Discord credentials reused as
  log-collection bots). Each bot walks guild channel history (200
  messages) for `browser_data_(?P<hwid>…).part(?P<n>…)_(?P<m>…).zip`
  attachments, downloads and reassembles the parts, POSTs the combined
  zip to `http://frontend:3000/api/gate`, then **deletes the Discord
  messages** — Discord doubles as the exfil dead-drop and the relay
  covers the trail into the Postgres backend.
- **`builder_manager`** (Rust ELF, Dockerized): polls
  `/api/builder/list` every second, generates `lib.rs` from the
  template, runs the g++ compile, sRDI and `cargo build --release
  --target x86_64-pc-windows-gnu`, copies
  `ask_loader.dll → sideloading/DWrite.dll`, zips `sideloading/` and
  POSTs it to `/api/builder/result`.

### 3.5 The delivery form

`sideloading.zip` (123.2 MB) contains the genuine signed
`Notion.exe` (Electron, 214 MB — unmodified, it is the victim's own
app), the malicious `DWrite.dll`, and Notion's `icudtl.dat` +
`v8_context_snapshot.bin`. At startup Notion loads `DWrite.dll` from
its directory; the hijack export runs, injects the embedded shellcode
into the installed browsers, and the payload empties the browser
profiles inside the real browser processes.

## 4. YARA suite

`rules/askstealer_suite.yar`, eleven rules (weights per the repo's
scoring model):

| rule | w | fires on | expectation |
|---|---|---|---|
| `AskStealer_Payload_ID` | 3 | payload DLLs + the embedded copy in loaders | 3/7 GUID battery (`wide`) + `app_bound_encrypted_key` + `profiles_order` + 2/6 SQLs |
| `AskStealer_Payload_Support` | 1 | payload DLLs | 8 of the 19-marker structural battery |
| `AskStealer_Payload_Source` | 1 | kit C++/Rust sources, `shellcode.bin` | 3 of 15 source-form anchors |
| `AskStealer_Loader_ID` | 3 | `DWrite.dll`/`ask_loader.dll` | dual exports (`DWriteCreateFactory`+`bz_internal_error`) + webhook/exfil battery + `\browser_data` |
| `AskStealer_Loader_Support` | 1 | loaders | 5 of 9 (reg key, MachineGuid, ip-api, sysinfo, browser paths, ask_loader, src/lib.rs) |
| `AskStealer_SRDI_Shellcode` | 2 | `shellcode.bin` + the embedded copy in loaders | sRDI bootstrap + MZ + the ABE payload markers inside |
| `AskStealer_Sideloading_Package` | 2 | `sideloading.zip` | PK + all four entry names |
| `AskStealer_Log_Artifact` | 1 | exfil/log zips | PK + 3 of the output-name set |
| `AskStealer_Panel_Source` | 1 | panel routes / schema / docker-compose | gate/builder/token/disjunctions |
| `AskStealer_Builder_Infra` | 1 | builder_manager ELF, compile.rs, `com` | mingw command + 3 of 14 pipeline anchors |
| `AskStealer_C2_Relay` | 1 | discord_bot.py + its .pyc | `browser_data_` + 2 of 7 relay anchors |

Pipeline scores on this corpus: `payload.dll` → ASK Stealer 4;
`DWrite.dll` → ASK Stealer 10 (all five PE rules). The two v0.4.3
cross-family QA fixes made while validating this corpus (the Warden
morphed-pool gate catching the SQLite amalgamation's printable strings,
and the Mops junk-spray gate catching stock Rust std / Unicode
test-sentence text) are documented in CHANGELOG v0.4.3.

## 5. Extractor

`extractors/AskStealer` (sources: `toolsrc/askstealerextractor`,
stdlib-only Go, anchors XOR-hex-encoded so the compiled binary can
never self-match the suite). One binary handles every shape:

| variant | input | recovers |
|---|---|---|
| `payload-dll` | payload.dll | the IID/CLSID battery with wide offsets, the six SQLs, NT fallback, extension IDs, process gate, GCM profile, SQLite amalgamation, staging formats |
| `loader-with-embedded-payload` | DWrite.dll / ask_loader.dll | loader components + webhook + injection targets + fingerprint chain, **and carves `AskStealer_carved_shellcode.bin` + `AskStealer_carved_payload.dll` byte-exact** (verified: the carved payload hashes to the standalone `9492e6f1…`), then runs the full payload battery on the embedded copy |
| `srdi-shellcode` | shellcode.bin | bootstrap identification + embedded payload carve + full payload battery |
| `sideloading-package` | sideloading.zip | central-directory inventory, the masquerade note |
| `log-artifact` | browser_data zips | `systeminfo.json` victim metadata (HWID/OS/IP/geo) + per-browser approximate JSON object counts — **credential values are never read** |
| `builder-manager` | builder_manager ELF | panel endpoints, pipeline evidence |
| `*-source` | kit sources / .pyc | variant classification + webhook/config extraction |

Exit codes and the `KSEXTRACT:JSONFILE:AskStealer_extractor_output.json`
artifact follow EXTRACTOR_SPEC.md; `identified:false` exits 0.

## 6. IOCs (recovered statically from this corpus)

- Discord webhook (compiled into the shipped loader build):
  `discord.com/api/webhooks/1495262158852849787/Dyur5V32…m0UCdLn`
- Geolocation: `http://ip-api.com/json/`
- Panel endpoints (per-deployment, default compose hostnames):
  `http://frontend:3000/api/builder/{list,result}`,
  `http://frontend:3000/api/gate`
- Database credential (shipped default): `ask:askpass`
- COM elevators: the seven CLSID/IID strings of §3.1
- Host targets: `chrome.exe` / `msedge.exe` / `brave.exe` at their
  Program Files paths
- Registry: `HKLM\SOFTWARE\Microsoft\Cryptography` → `MachineGuid`
- Staging: `%TEMP%\browser_data`, `systeminfo.json`,
  `info.txt`, `Passwords.json`, `Cookies.json`, `Cards.json`,
  `Ibans.json`, `Tokens.json`, `Extensions_Data\…`
- Exfil artifacts: `browser_data_<HWID>.zip`,
  `browser_data_<hwid>.partN_M.zip` (7 MB split),
  `Browser data exfiltration [HWID: …]` message format
- Files: `DWrite.dll` (export shape `DWriteCreateFactory` +
  `bz_internal_error`), `Notion.exe`, `icudtl.dat`,
  `v8_context_snapshot.bin`

## 7. Validation record

`work/validations/ask-stealer.json` — YARA 23/23 kit positives
(11/11 binaries-and-package set + 12 source/artifact files), 0 fires on
146 negatives (repo fixtures, the three real sample_tests PEs, all 124
shipped extractor binaries including this round's, both pipeline
binaries, system files); extractor 26/26 positives across all nine
variant shapes, 0 identification fires on 148 negatives; carve
round-trip proven (embedded payload == standalone build, sha256
verified); pipeline end-to-end smoke (scoring + dispatch) at v0.4.3;
off-family hot-path timing ≤ 0.25 s on the 13.6 MB loader. Nothing was
ever executed.

## 8. Limitations

- The webhook, browser list and panel endpoints are per-build /
  per-deployment values; the extractor reports only what is compiled
  into the analyzed sample.
- The genuine `Notion.exe` host and the public sRDI tooling ship
  unchanged from upstream; identification deliberately targets the
  malicious `DWrite.dll` / payload / package forms, not those upstream
  bytes.
- The victim log zip's credential values were never read — only its
  structure, the systeminfo.json metadata and object counts are
  surfaced.
- `loader/src/modules/loader.rs` (the APC-injection module alone)
  carries no family-decisive marker of its own; it is covered through
  `lib.rs`/`lib_template.rs` and the compiled loader forms.
- The builder Dockerfile alone (generic Ubuntu + mingw + Rust
  bootstrap) does not identify; the surrounding build sources and the
  builder_manager binary do.
