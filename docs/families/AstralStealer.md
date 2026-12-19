# Astral Stealer — family reference

Astral Stealer v1.8.1 is a **Hazard-Grabber-derived Python-payload builder
kit** (README: "Forked From: Hazard Grabber, Wasp-stealer"). The builder is
a .NET 8 C# WinForms GUI (Guna.UI2, 32-bit IL, shipped as a DLL + apphost
launcher); the victim payload it generates is a **Python script** carrying
its whole config as a dict literal `json_confg = { … }` with ~35 obfuscated
keys — including `hooking_hawk` = base64(Discord webhook) and a battery of
clip-replace wallet keys (`A8666ACLLLL` = BTC, `LOA444KVDSO` = ETH, …) —
optionally run through a marshal/lzma/gzip/bz2/zlib obfuscator and compiled
with PyInstaller. Version resource of generated builds spoofs "Luma Stealer
On Top". Distribution/support via Discord `bFYcmjbFdw` ("Piro Sentinel");
author credits "le_chat_blanc666." / github.com/freeman649, obfuscator
"Modified by xTyzenIV". The KillStealers extractor identifies the builder
from its unique `#US` anchor keys, parses the embedded Python template, and
unwraps shipped PyInstaller victims to recover the dict (webhook decoded
from `hooking_hawk`).

## 1. Family overview

* **Name / version:** Astral Stealer v1.8.1 (version.txt; README changelog
  v1.5–v1.7).
* **Lineage:** Hazard-Grabber fork (with Wasp-stealer credit) — share-level
  markers like `dQw4w9WgXcQ` (generic Discord-token regex) are common to
  the lineage and deliberately never used to identify.
* **Builder:** .NET 8 C# WinForms (Guna.UI2), 32-bit IL assembly, no packer
  (metadata stream names deliberately mangled — obfuscator artifact, not a
  packer). **Payload:** Python script → optional obfuscation → PyInstaller.
* **Victim masquerade:** generated builds spoof version resource "Luma
  Stealer On Top" v7.9.0.5.5489 (borrowed from Luma Stealer).
* **Exfil:** `hooking_hawk` Discord webhook (base64) + `apilink` gate/paste
  service (`paste-pgpj.onrender.com`); token exfil via the Discord
  injection JS `Placed`/API_URL endpoint.
* **Components:** builder only — no stub binary, no panel, **no victim build
  in the corpus**.

Components (corpus `work/x/astral-stealer/astral-stealer-zip/Astral Stealer/`):

| Role | Path | Size | sha256 |
|---|---|---|---|
| Builder GUI (managed) | `Astral Stealer.dll` | 363 520 | `50559b226e9c1a45d598d83743b2227821092ea6f8d8e1d91d8a518d137e9b79` |
| Apphost launcher | `Astral Stealer.exe` | 142 848 | `3803e9229fdf3feba7edfa843369adda40148a533893c1a775a9d5752c970e99` |
| PDB | `Astral Stealer.pdb` | 26 208 | `66a37b5e5cd4a15061335fdf1f75879b1f63a2056f6255c88d8a349c9481dde2` |
| Runtimeconfig | `Astral Stealer.runtimeconfig.json` (net8.0 + WinDesktop) | — | — |
| Payload obfuscator | `Astral_assets/obfuscation/obfuscation.py` | ~6 KB | — |
| Discord injector template | `Astral_assets/Injection/discord-injection.js` | 89 584 | — |
| UPX | `Astral_assets/upx/upx.exe` | 537 600 | — |
| Version resource | `Astral_assets/version/config.txt` + `version.txt` (1.8.1) | — | — |
| UI libs | `Guna.UI2.dll`, `Newtonsoft.Json.dll`, `System.Management.dll` | 2 228 104 / 712 464 / 74 384 | — |
| Helper bats | `install.bat`, `install-python.bat`, `requirements.txt` | — | — |

The separate source zip (`source-codes/astral-stealer-source-zip/`) contains
only `README.md`, `Astral Stealer.sln`, and `cso.dat` (VS code-model cache
confirming `GenerateCustomPythonScript`, `pythonCode`, `outputFile`) — no
`.cs` sources; the payload template was recovered from the builder DLL's
`#US` heap.

## 2. Kit provenance

Ultimate-Stealer-Collection batch: one ZIP with the built builder + assets
(`Astral_assets/` incl. obfuscator, injection JS, UPX, version resources),
plus a "source" zip that is really just README + sln + VS cache. Kit
marketing: Discord invite `https://discord.gg/bFYcmjbFdw` (README ×2),
Telegram `t.me/Piro_Sentinel` (premium upsell). README credits "Forked From:
Hazard Grabber, Wasp-stealer", author `le_chat_blanc666.` /
github.com/freeman649; obfuscator marked "Modified by xTyzenIV". Donation
wallets in README (see §6). No kit-authored YARA/writeup/extractor
existed; all deliverables re-derived by fresh static analysis (ECMA-335
`#US` walks, PDB method names, executed FP counters in
`work/analysis/_w3d/`). TLP:AMBER per the suite header.

## 3. Technical analysis

### Builder ↔ payload coupling — token substitution on an embedded Python template

The builder embeds a Python payload template as C# string literals
(`pythonCodeTemplate` / `GenerateCustomPythonScript` — method names in
`#Strings` + PDB + `cso.dat`). At build time it substitutes `%TOKENS%`
(`%B64_WBH_STR%`, `%API_LINK%`, `%PC_CREATOR%`, per-module `*_Options%`…)
and emits the victim `.py`, then (per the shipped obfuscator + requirements)
optionally obfuscates and compiles with PyInstaller ≥ 5.0.

### Config storage — `json_confg` dict literal

The victim payload carries its config as a **Python dict literal
`json_confg = { … }` near the top of the generated `.py`** (obfuscated key
names, values substituted from `%TOKENS%`). In a shipped PyInstaller build
the dict lives inside the marshalled code object of the main script
(`PYZ`/`main` entry); unobfuscated builds carry it as plain source. Full
field map (verified in the builder `#US` heap at file offsets
0xe345–0xe999):

```python
json_confg = {
 "created_by": "%PC_CREATOR%",            # attacker-chosen creator name
 "apilink": "%API_LINK%",                 # exfil gate / api url (paste service)
 "hooking_hawk": "%B64_WBH_STR%",        # base64(DISCORD WEBHOOK)
 "browsers_found": "%_GetBrowsers_Options%",
 "found_av": "%AntiVirus_Options%",
 "files_mc": "%_Games_Options%",
 "sys_found": "%Sys_Options%",
 "roblox_found": "%Roblox_Options%",
 "screen_found": "%Screen_Options%",
 "ping_config": "%Ping_Options%",
 "clipboard_found": "%ClipBoard_Options%",
 "w1f1_found": "%Wifi_Options%",
 "hide_config": "%Hide_Options%",
 "pingtype_config": "%PingType_Options%",
 "killdiscord_config": '%KillDiscord_Options%',
 "fake_error_config": "%_error_thiefcat%",
 "startup_config": "%Startup_Options%",
 "little_voice": "%_LilVoice_Options%",
 "chromenject_config": "%InjectBrowsers_Options%",
 "telegram_found": "%Telegram_Options%",
 "filezilla_found": "%Telegram_Options%",  # (template bug: dup key wiring)
 "SAEZRTYRES1": '%Debugger_Options%',     # anti-debug/VM gate
 "AEAZAKG55": "%Disable_Defender_Options%",
 "AEZRETRYY5": "%InjectDiscord_Options%",
 "AEZAZRETG55": "%ADA_address_Options%",  # ADA clip-replace address
 "MPALFLLLL": "%CryptoReplacer_Options%",
 "A8666ACLLLL": "%BTC_address_Options%",  # BTC clip-replace
 "AEZ56TRYY5": "%DASH_address_Options%",
 "LOA444KVDSO": "%_ETH_address_Options%",
 "MPALAGZBLL": "%_XCHAIN_address_Options%",
 "MPLAO55599BL": "%PACHAIN_address_Options%",
 "LOGZKNNNN": "%CCHAIN_address_Options%",
 "AKEOZDSON9N": "%MONERO_address_Options%",
 "bindoption": "%Bind_Options%",
 "launcher_found": "%_Found_Launcher%",
 "crypto_found": "%Crypto_Options%",
}
```

Secondary runtime file: the injector writes `discord-injection.js` into the
Discord install dir with `%WEBHOOK%`, `%API_URL%`, `%CLIENTEMAIL%`,
`%NAME_CREATOR%`, `%TRANSFER_URL%` replaced — the **plaintext webhook
appears there** in victim builds.

### Crypto

* **No keyed config encryption.** Config confidentiality is only base64:
  `hooking_hawk = base64(utf8(webhook))`; payload does
  `base64.b64decode(find_in_config("hooking_hawk"))` → `eco_baby` →
  `thishawk_webh` (string refs verified at file offset 0x16939, UTF-16LE).
* Payload browser credential crypto is standard (no kit keys): Chrome v10+
  AES-256-GCM (`iv=buff[3:15]`, payload `buff[15:]`, tag = last 16 B) with
  DPAPI-unwrapped Local State master key (`b64decode(...)[5:]`); Firefox NSS
  via ctypes `PK11_GetInternalKeySlot`; `CryptUnprotectData` for Windows
  creds.
* **Obfuscation chain** (`obfuscation.py`, build-time):
  `marshal.dumps(compile(src,'AstralStealer','exec'))` then a random choice
  of lzma/gzip/bz2/zlib/base64, repeated `--strength` times, optionally
  recursive `-r`. The marshal code filename `AstralStealer` survives inside
  every obfuscated layer — a durable anchor.

### Notable behaviors

Clipper across 8 chains (BTC/ETH/DASH/ADA/XCHAIN/PACHAIN/CCHAIN/MONERO);
browser injection (`chromenject_config`), Discord injection + kill, Telegram
sessions, Roblox, Minecraft files, wifi, clipboard, screenshot, anti-debug
gate (`SAEZRTYRES1`), Defender disable, startup, bind, fake error,
"little_voice". Zero-width-space variant of the API link token
(`%\u200BAPI_LINK%`) seen in the template — parsing must normalize.

## 4. YARA suite — `rules/astralstealer_suite.yar`

Two rules (v1.0, 2026-12-15, TLP:AMBER). The identifying rule is **not
PE-guarded** — it must catch text assets (`.py`/`.js`) too:

| Rule | Weight | Anchors | Condition |
|---|---|---|---|
| `AstralStealer_Suite` | 3 | `Astral_Stealer.Form1`, `hooking_hawk`, `A8666ACLLLL`, `AstralStealer` | any of 4 |
| `AstralStealer_Suite_Support` | 1 | `SAEZRTYRES1`, `eco_baby`, `w1f1_found`, `GenerateCustomPythonScript`, `B64_WBH_STR`, `thiefcat_TelegramSessions`, `dQw4w9WgXcQ` | 2 of 7 |

Anchor table (from `work/analysis/astral-stealer/anchors.json`; all
verified 0-hit against berserk, blackcap, bh, black, cyberstealer corpora
via rg -F + raw-byte scans):

| Anchor | Context | Weight |
|---|---|---|
| `Astral_Stealer.Form1` | builder `#Strings` + `.resources` | 3 |
| `hooking_hawk` | `json_confg` webhook key — **survives into victims** | 3 |
| `A8666ACLLLL` | `json_confg` BTC clip-replace key | 3 |
| `AstralStealer` | marshal code filename in obfuscator output / injection JS | 3 |
| `SAEZRTYRES1` | anti-debug gate key | 2 |
| `eco_baby` | decoded-webhook variable | 2 |
| `w1f1_found` | wifi toggle key | 2 |
| `GenerateCustomPythonScript` | builder method (`#Strings`, PDB, cso.dat) | 2 |
| `B64_WBH_STR` | builder template token | 2 |
| `thiefcat_TelegramSessions` | internal "thiefcat" method | 2 |
| `dQw4w9WgXcQ` | generic Discord-token regex, Hazard-lineage-shared | 1 — **never alone** |

**Lineage notes:** `dQw4w9WgXcQ` is the one non-exclusive anchor — the
analysis explicitly recommends it NOT be used for identification (generic
Discord token regex across all Discord stealers); it sits in the weight-1
support rule only. No astral anchors appear in `work/demotion_log.json`.
The v0.3 FP matrix records the suite firing on the family's own 5 files
(builder DLL, its `.res0_raw0.bin` resource dump, strings dump,
`discord-injection.js`, `obfuscation.py`) with Support on 2. Cross-family
fires **into** the astral corpus (recorded in `work/fp_matrix.json`, all
explained): `META_WALLET_EXTENSION_HUNT` (generic wallet-extension rule)
fires on the builder DLL + resource dump + strings dump — the payload
carries a wallet-extension list — and `SalatStealer_UPX_Imphash_Cluster`
fires on `Astral_assets/upx/upx.exe` — the stock third-party UPX binary
shipped in the kit (imphash-cluster match, not a family attribution).

## 5. Extractor — `toolsrc/astralstealerextractor`

KillStealers extractor contract: `argv[1]` = sample path;
`[AstralStealer]` progress lines; `AstralStealer_extractor_output.json` in
the CWD announced via `KSEXTRACT:JSONFILE:<path>`; exit 0 = ran to
completion (even when `identified:false`), non-zero only for operational
failures.

Identification gates: ≥2 of the family-unique config keys
(`hooking_hawk`, `A8666ACLLLL`, `SAEZRTYRES1`, `eco_baby`, `w1f1_found`,
`thiefcat_TelegramSessions`) or a builder-side anchor
(`Astral_Stealer.Form1`, `GenerateCustomPythonScript`, …);
`dQw4w9WgXcQ` deliberately excluded from the gate. Input classes:

1. **Builder PE (.NET):** the embedded `json_confg` Python template is
   parsed out of the `#US` heap — 37 fields with `%TOKEN%` placeholders
   intact ⇒ variant `builder_template`.
2. **Victim PyInstaller build:** CArchive entries inflated, marshalled
   constants scanned (`MarshalStringsFast`) for the config keys/values;
   obfuscation layers (gzip/zlib/bz2/base64 — **lzma not in the Go
   stdlib**, reported when seen) unwrapped best-effort; webhook recovered
   by base64-decoding `hooking_hawk`.
3. **Plain `.py` payload source:** the `json_confg` dict parsed directly.

JSON output shape: shared `grabberkit.Report` — `tool, version,
input{path,size,sha256}, family, identified, components[], config{fields —
37 `json_confg` keys mapped to semantic names (created_by, api_link,
webhook_b64/webhook, browsers_grab, btc_address, eth_address, ada_address,
anti_debug, w1f1_found, kill_discord, startup_config, bind,
crypto_replacer, …)}, iocs{}, artifacts[], notes`. Static parsing only; no
execution; no network; no writes outside the CWD JSON.

## 6. IOCs

| IOC | Kind | Source |
|---|---|---|
| `https://paste-pgpj.onrender.com/?p=${token}` | token-exfil paste service (×10 refs; injection `Placed`/API_URL endpoint) | `Astral_assets/Injection/discord-injection.js` |
| `https://raw.githubusercontent.com/freeman649/assets-thief/main/discord-inject.js` | injector self-update/re-download URL | injection.js `injection_url` |
| `https://raw.githubusercontent.com/freeman649/assets-thief/main/icons8-trou-noir-48-removebg-preview.png` | embed icon fetch (×7) | injection.js |
| `https://discord.gg/bFYcmjbFdw` | kit support Discord ("Piro Sentinel") | README ×2 |
| `t.me/Piro_Sentinel` | premium upsell Telegram | README |
| ETH `0x2b97A321216D31aba58DB3144Bf8750276181d86` | donation wallet | README |
| BTC `bc1qvltjz8ulctrv0wh80vfn89q33w9x026n7pqxxp` | donation wallet | README |
| USDT `0xB843B41Fe446c44e843CF328e7130ffE0B573C3D` | donation wallet | README |
| LTC `LbhJziyAgjGXaNgpemy4TRz5Typ2drdDGH` | donation wallet | README |
| "Luma Stealer On Top" v7.9.0.5.5489 | victim version-resource masquerade | `Astral_assets/version/` |

No live webhook exists in the builder (placeholder-only; no victim build in
corpus). Per-build operator-controlled values (do not block-list blanks):
`hooking_hawk` (base64 webhook), `apilink`, `created_by`, clip-replace
wallets, all module toggles.

## 7. Validation record

From `work/validations/astral-stealer.json` (target
`work/x/astral-stealer/astral-stealer-zip/Astral Stealer/Astral Stealer.dll`):

* **Result:** exit 0, `identified: true`; config keys recovered: the full
  37-key `json_confg` set mapped to semantic names (`created_by`,
  `api_link`, `webhook_b64/webhook`, `browsers_grab`, `btc_address`,
  `eth_address`, `ada_address`, `anti_debug`, `w1f1_found`,
  `kill_discord`, `startup_config`, `bind`, `crypto_replacer`, …).
* **Builder path:** identified via ≥9 unique anchors (`hooking_hawk`,
  `A8666ACLLLL`, `SAEZRTYRES1`, `Astral_Stealer.Form1`,
  `GenerateCustomPythonScript`, `B64_WBH_STR`, …); the embedded Python
  template extracted from the `#US` heap with `%TOKEN%` placeholders intact
  (variant `builder_template`).
* **Victim paths:** payload-source and PyInstaller victim vectors validated
  with synthetic vectors per the analysis (webhook recovered by
  base64-decoding `hooking_hawk`).
* **Negative controls:** abstealer .NET stub and the Astral apphost exe
  (`Astral Stealer.exe` — native launcher, zero family strings) correctly
  **not** identified.
* `go build`/`go vet` clean (`built: true`).

## 8. Limitations & known gaps

1. **Builder-only corpus** — the webhook base64 decode is not exercised on
   a live value; the victim-side vector is proven at builder/template
   level plus synthetic vectors only.
2. **lzma layers:** the shipped obfuscator randomly chooses lzma among its
   compressors; the Go stdlib lacks lzma, so the extractor reports (rather
   than unwraps) lzma-headed layers — a real heavily-lzma'd build may need
   manual completion.
3. **Builder internals not read:** the source zip has no `.cs` files, so the
   exact C# replace calls were inferred from method names + template tokens
   (`GenerateCustomPythonScript`, `UpdatePythonCode`,
   `pythonCodeTemplate`).
4. **Zero-width-space API-link token** (`%\u200BAPI_LINK%`) seen in the
   template — must be normalized when parsing; a naive `%API_LINK%` regex
   will miss it.
5. **Version drift:** the `json_confg` key set is a snapshot of v1.8.1;
   other versions (README changelog v1.5–v1.7) may rename keys. The
   durable victim anchors are `hooking_hawk` + `AstralStealer` (marshal
   filename).
