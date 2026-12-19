# BLX Stealer ("BLXStealer CRACK" by LLCPPC) — family reference

BLX Stealer is a Python 3.12 credential stealer compiled with **Nuitka** and
wrapped in a **custom native packer that produces a single PE section named
`LLCPPC`** (56 MB PE32 x86). The kit is a cracked release ("BLXStealer
CRACK") authored by **LLCPPC** (`@LLCPPC_REVERSE`) with a Russian-language
instruction file; the shipped stub carries Turkish taunt strings — mixed
RU/TR actor hints. Delivery is Telegram via a **gate**: an aiogram bot +
TCP log receiver (`server.py`) that also acts as the builder, patching the
operator's gate IP into the packed stub at a **fixed file offset
(`0x1B772E9`, 4 bytes, network order)**. There is no config crypto — the
second config layer is the Nuitka plaintext constants blob (~0x1a00000–
0x2b00000), which survives packing and yields the tracking URLs, chat id
and module lists. The extractor reads both layers without unpacking and
recovers the gate IP, tracking/tgproxy URLs and the Telegram chat id.

## 1. Family overview

* **Lineage / actor hints**: gate-side text is Russian
  (`Инструкция.txt`, "BLXStealer GATE by LLCPPC for BLXStealer CRACK",
  `@LLCPPC_REVERSE`, "v2 - UPDATED"); stub carries a Turkish taunt
  (`yorsan program bitti toz ol!` — "if you can read this, the program is
  done, scram!") and `yeah it was ME ALL ALONG NYE NYE`.
* **Version**: crack release dated 2025-04; gate labelled "v2 - UPDATED".
* **Language/runtime**: stub = Nuitka-compiled Python 3.12 (evidence:
  `NUITKA_PACKAGE_certifi`, `python312.dll`, `certifi\__init__.py`
  constant blobs), PE32 x86, one section `LLCPPC` (raw 0x200,
  56 098 816 bytes; vsize 0x357ffd6). No CLR. No MEI cookie — not
  standard PyInstaller.
* **Packer**: custom native self-extracting loader (import-name table
  `CreateFileA/FindClose/FindFirstFileA/GetFileSize/LocalAlloc/LocalFree/
  ReadFile/Sleep/VirtualProtect` before the embedded `_sqlite3.pyd`
  module data); internals not reversed.
* **Components**: builder+gate+panel in one (`server.py`), stub
  (`Stub.exe`), documentation (`Инструкция.txt`):

| component | path | size | sha256 |
|---|---|---|---|
| stub (packed Nuitka) | `BLX Stealer/Stub.exe` | 56 099 328 | `4deca6793b6810f2745224e00abebf6edc7aa48c1f14d5bc77571a5e4190e163` |
| gate (TG bot + TCP server + auto-build) | `BLX Stealer/server.py` | 5 557 | — |
| instructions (RU) | `BLX Stealer/Инструкция.txt` | 1 029 | — |

* **Modules** (from the Nuitka constants blob): ~30 Chromium browsers
  (Chrome/Edge/Brave/Opera GX/Yandex/Thorium/Maple/…), 60+ wallet
  extensions (`\Local Extension Settings\<extid>` incl. Metamask
  `nkbihfbeogaeaoehlefnkodbefgpgknn`), WALLET_PATHS, FILE_KEYWORDS
  (passw/mdp/motdepasse/login/secret/paypal/banque/metamask/wallet/crypto/
  exodus/discord/2fa/code/memo/compte/token/backup/seecretpassphrase),
  ALLOWED_EXTENSIONS (.txt .log .doc … .gif .webp .mp4), DISCORD_PATHS,
  DISCORD_IDS, CHROMIUM_SUBPATHS (Default, Profile 1–5), gofile.io
  upload fallback.

## 2. Kit provenance

Single Ultimate-Stealer-Collection source-codes entry
(`work/x/source-codes/blx-stealer-zip/`): the cracked stub template + the
gate script + RU deployment instructions. The instructions describe the
operational model: a **dedicated server is required** (else the stub gets
the wrong IP and loops forever), a BotFather bot, an @myidbot profile id,
pip deps, run `server.py`. Gate captions: `🔥 LOG NOTIFICATION! | BLX
STEALER by LLCPPC`, `🔥 BUILD! | BLX STEALER by LLCPPC`, with an IP-block
inline keyboard (anti-spam). No authored YARA/writeup/extractor shipped —
all anchors and the extractor were re-derived by fresh static analysis
(byte-verified reads against the real 56 MB stub).

## 3. Technical analysis

### Config storage — two plaintext layers

1. **Native packer layer — fixed file-offset C2 IP**: the gate's
   auto-builder patches the victim gate IP directly into the packed stub at
   **file offset `0x1B772E9`, 4 bytes, network byte order**
   (`server.py:158-161: buf[0x1B772E9:0x1B772E9+4] = ip_bytes`). Verified
   on the real Stub.exe: bytes `c0 a8 b8 34` = `192.168.184.52`
   (placeholder LAN IP; the server.py comment shows placeholder
   `192.168.220.52`). The IP sits in the native loader-stub region (after
   the import-name table, before the `_sqlite3.pyd` embedded module data).
2. **Python (Nuitka constants blob — plaintext)**:
   * tracking server `http://94.154.34.249:80` (`uhttp://94.154.34.249:80`
     @0x1aa84f1, "Returns the URL of the tracking server")
   * Telegram proxy base `http://94.154.34.249/tgproxy/` (@0x1aa79ff) +
     endpoints `/tgproxy/1186869425/track` (@0x1aa70bd), `/sendMessage`
     with `chat_id=TELEGRAM_CHAT_ID`
   * `TELEGRAM_CHAT_ID`/`USERID` = `1186869425` (@0x1aa70c6, 0x1aa85a9)
   * `13355861278849698` standalone constant near cookie handling
     (@0x1aa746f — unresolved; likely author/user marker)
   * gofile.io upload fallback (`https://api.gofile.io/servers`,
     `https://<srv>.gofile.io/uploadFile`)
   * Discord API v9/v10 `https://discord.com/api/v9/users/@me`

The stub has **no embedded TG bot token** — exfil Telegram messages are
relayed through the gate's HTTP `tgproxy`
(`http://<gate>/tgproxy/<chat_id>/sendMessage`), so the token lives only
in `server.py` (operator fills `TELEGRAM_BOT_TOKEN`,
`OWNER_TELEGRAM_ID`).

### Exfil protocol (gate side, server.py:45-81)

Stub connects TCP to gate:80; gate sends `LLC7P7PC`; stub replies
`CP7P7CLL`; stub sends `log_size` (8 bytes `<Q` LE) + `log_path` (1024
bytes UTF-8 null-padded) + `log` bytes; gate forwards as a Telegram
document to the owner.

### Crypto

| purpose | algorithm | key | verification |
|---|---|---|---|
| config (C2 IP) | none — plaintext bytes at fixed offset | n/a | **verified read**: 0x1B772E9 = c0a8b834 → 192.168.184.52 |
| stub constants | none — Nuitka plaintext constants blob | n/a | verified reads (URLs/ids above) |
| victim browser data | `Crypto.Cipher` AES `MODE_GCM` + `win32crypt.CryptUnprotectData` (DPAPI) | victim DPAPI | code-level (constants `aAES`, `anew`, `aMODE_GCM`, `adecrypt`, `awin32crypt`, `aCryptUnprotectData` @0x1aa72xx) |
| Chrome cookies (headless) | Chrome DevTools protocol (`--headless --remote-debugging-port=9222`, `Network.getAllCookies` via websocket) | n/a | constants verified @0x1aaa region |
| TG cookie-theft check | Discord token regex `dQw4w9WgXcQ:[^\"]*`, pattern `[\w-]{24}\.[\w-]{6}\.[\w-]{25,110}` | n/a | constants verified |

No config-layer crypto — the family relies on the custom packer for
obscurity.

## 4. YARA suite — `rules/blxstealer_suite.yar`

Two rules:

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `BlxStealer_Suite` | 3 | high | `$a1 = "<b>BLX Stealer \| New Victim</b>"` (TG report template) OR `$a2 = "http://94.154.34.249/tgproxy/"` |
| `BlxStealer_Suite_Support` | 1 | low | 2-of-8: `LLCPPC`, `yeah it was ME ALL ALONG NYE NYE`, `/tgproxy/1186869425/track`, `yorsan program bitti toz ol`, `LLC7P7PC`, `BLX STEALER by LLCPPC`, `13355861278849698`, `NUITKA_PACKAGE_certifi` |

Anchor table (analysis anchors.json, post-demotion):

| anchor | kind | context | weight |
|---|---|---|---|
| `<b>BLX Stealer \| New Victim</b>` | string | TG report template in Nuitka constants blob | 3 — verified plaintext in the packed stub @0x1aa7cd6 |
| `http://94.154.34.249/tgproxy/` | string | tgproxy base (IOC) | 3 — @0x1aa79ff |
| `/tgproxy/1186869425/track` | string | execution-tracking URL | 2 — contains chat id |
| `yorsan program bitti toz ol` | string | Turkish taunt | 2 — @0x1aaa808 |
| `LLC7P7PC` | string | gate handshake (stub replies `CP7P7CLL`) | 2 — gate-side only |
| `BLX STEALER by LLCPPC` | string | gate TG captions | 2 — server.py:88,111,178 |
| `LLCPPC` (hex `4c 4c 43 50 50 43`) | section name | single custom PE section | 1 — **supporting only** (demoted) |
| `yeah it was ME ALL ALONG NYE NYE` | string | taunt in AES/DPAPI module | 1 — **supporting only** (demoted) |
| `13355861278849698` | string | unresolved numeric constant | 1 — @0x1aa746f |
| `NUITKA_PACKAGE_certifi` | string | Nuitka compile marker | 1 — Nuitka-generic |

**Lineage notes (demotions).** `work/demotion_log.json` records **24
demoted anchors** for this family — the largest demotion set among the
documented kits. The demoted cluster is: the wallet-brand list (`Atomic`,
`Jaxx`, `Coinbase`, `Coinomi`, `Electrum`, `Exodus`, `Guarda`, `Armory`),
generic Chromium/Discord machinery (`Google(x86)`,
`CefSharp.BrowsersSubprocess`, `dQw4w9WgXcQ`,
`discord.com/api/v9/users/@me`, `api.gofile.io/servers`, `WEBHOOK_HERE`,
`https://cdn.discordapp.com/attachments/`, `<:keyy:1343298302837526528>`),
the wide literals `Address`/`GENERATE`/`GREMLIN `, the **LLCPPC packer
name** (ascii + hex `4C 4C 43 50 50 43`), the KRY-rebrand strings
(`KRY Stealer | 新的…`, `yeah it was ME ALL ALONG NYE NYE`, `Gremlin_build.exe.llcppc`).
Why: BLX shares its Chromium/wallet-extension harvesting lists with the
whole skidded-Python corpus, its `LLCPPC` packer with **Gremlin Stealer**
(demotion evidence: `Gremlin_build.exe.llcppc`), and its report/taunt
strings with **KRY Stealer** — a BLX-derived rebrand whose
`babababa.py` contains the BLX report template. The FP matrix confirms the
surviving cross-fire: `BlxStealer_Suite_Support` fires on
`source-codes/kry-stealer-main-zip/KRY-Stealer-main/babababa.py`
(weight-1 support only, expected — KRY carries BLX constants), and
mirror-image `KryStealer_Suite_Support` fires on the BLX `Stub.exe`.
The identify rule therefore keeps only the BLX-specific report template and
the gate tgproxy URL; LLCPPC/NYNE-NYE/Nuitka markers are never allowed to
identify alone.

## 5. Extractor — `toolsrc/blxstealerextractor` (binary: `extractors/BlxStealer`)

```
Usage:   extractors/BlxStealer <sample-path>
Output:  [BLXStealer] progress lines on stdout
         BLXStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib (incl. `net` for IP parsing) + `toolsrc/grabberkit`. Static
parse only, never executed, no network, no writes outside the CWD JSON
artifact. Dispatch: `MZ` magic → PE path (`handlePE`), otherwise source
text (`handleSource`).

* **Identification gate (PE)**: anchor scoring over ASCII strings ≥ 6 chars
  (weights above; identified = score ≥ 3 **with a unique weight-3 hit**,
  OR the structural `LLCPPC` single-section PE layout — the packer
  signature alone is accepted as structural identification, since the
  demotion only removed the *string* from identify duty). Miss →
  `identified:false`, exit 0.
* **Variant `packed_stub`**: components `stub` (Nuitka-compiled Python
  3.12, custom LLCPPC single-section packer) + `packer` (native
  self-extracting loader).
  * **Layer 1**: reads bytes `[0x1B772E9:0x1B772ED]` → gate IP (network
    order). Private/loopback/unspecified → reported as the template
    placeholder with a config note (real operator builds carry the gate
    IP); public → C2 IOCs `ip`, `ip:80`.
  * **Layer 2**: scans the ASCII-strings set (constants blob lives at
    ~0x1a00000–0x2b00000 but the scan is whole-file) for:
    `uhttp://94.154.34.249:80` → `tracking_server`;
    `uhttp://…tgproxy/` or `http://…tgproxy/` → `tgproxy_base`;
    regex `/tgproxy/(\d{6,15})/track` → `telegram_chat_id` +
    `tracking_url`; `13355861278849698` → `unknown_account_id`;
    `api.gofile.io/servers` → `gofile_fallback`;
    `discord.com/api/v\d+/users/@me` → Discord token-check IOC.
  * The exfil protocol is recorded in the report notes (TCP gate:80,
    `LLC7P7PC`→`CP7P7CLL`, u64le size + 1024B path + log).
* **Variant `gate`** (source text, score ≥ 4 with a unique hit): fields
  `telegram_bot_token` / `owner_telegram_id` (operator-filled placeholders,
  gate-side only), `listen = 0.0.0.0:80`, `stub_patch_offset =
  0x1B772E9`. `Инструкция.txt`-style material without the gate fields →
  variant `kit_documentation`.
* JSON output shape: `tool, version, input{path,size,sha256}, family,
  identified, variant, components[{type,detail}],
  config{fields{gate_ip,tracking_server,tgproxy_base,tracking_url,
  telegram_chat_id,gofile_fallback,unknown_account_id}}, config_notes,
  iocs{telegram_chats[],gates[],other[]}, notes`.

Worked example — the shipped `Stub.exe`: `gate_ip = 192.168.184.52
(file offset 0x1B772E9)` (flagged as private-range template value),
`tracking_server = http://94.154.34.249:80`,
`tgproxy_base = http://94.154.34.249/tgproxy/`,
`telegram_chat_id = 1186869425` (via `/tgproxy/1186869425/track`),
plus gofile fallback and the unresolved `13355861278849698`.

## 6. IOCs

From the shipped stub template in the corpus:

| value | kind | source |
|---|---|---|
| `94.154.34.249:80` | gate/tracking C2 (TCP log exfil target after IP patch + HTTP tgproxy host) | Stub.exe @0x1aa79ff / 0x1aa84f1 |
| `http://94.154.34.249/tgproxy/1186869425/track` | execution-tracking URL | Stub.exe @0x1aa70bd |
| `1186869425` | Telegram chat_id (victim reports + logs) | Stub.exe @0x1aa70c6 / 0x1aa85a9 |
| `192.168.184.52` (bytes `c0a8b834`) | placeholder gate IP at config offset 0x1B772E9 (template artifact — do not block-list) | Stub.exe @0x1B772E9 |
| `13355861278849698` | unidentified account/author constant | Stub.exe @0x1aa746f |
| `https://discord.com/api/v9/users/@me` | Discord token-check endpoint (generic machinery) | Stub.exe constants |

The TG bot token is gate-side only (`server.py`
`TELEGRAM_BOT_TOKEN`/`OWNER_TELEGRAM_ID` placeholders); it never appears
in a stub.

## 7. Validation record

**v1.1.0 (v0.4.2 double-check):** the LLCPPC packer section alone
identified as BLX — but the shared LLCPPC crypter also ships the Mars
v3/v6/v8 cracked builds, the Gremlin (Mars-lineage) builder and the SVC
builder (10 corpus FPs). The real BLX packed stub is a single-section
image whose only section is LLCPPC; identification requires that shape
(or the content anchors), and multi-section LLCCPPC binaries get an
advisory note only.

`work/validations/blx-stealer.json`:

* **Target**: `work/x/source-codes/blx-stealer-zip/BLX Stealer/Stub.exe`
  (the real 56 MB packed stub).
* **Exit 0, identified: true** — via the LLCPPC single-section structure +
  weight-3 anchors (score 14). Config keys recovered: `gate_ip` (fixed
  offset 0x1B772E9), `tracking_server`, `tgproxy_base`, `tracking_url`,
  `telegram_chat_id`, `gofile_fallback`, `unknown_account_id`; all values
  match the analysis byte-offsets.
* IOCs recorded: `telegram_chats: ["1186869425"]`, gates
  `http://94.154.34.249:80`, `http://94.154.34.249/tgproxy/`,
  `https://discord.com/api/v9/users/@me`; other `13355861278849698` and
  the placeholder `192.168.184.52` (flagged as private-range template
  value at 0x1B772E9).
* Gate-side identification: `server.py` identified as the `gate` variant
  (LLC7P7PC handshake + stub patch offset documented); exfil protocol
  noted.
* Negative controls: `berserk Berserk.py` **not identified** (correct
  negative — different family despite shared Discord machinery). No config
  crypto present (plaintext fixed-offset IP + constants, per analysis).

## 8. Limitations & known gaps

1. **Native `LLCPPC` packer internals not reversed** — how the Nuitka
   payload is launched (self-extraction to temp suggested by the loader
   import set) is unresolved; no unpacker. Full Python module extraction
   would need a Nuitka constants-blob parser (config reads need no
   unpacking, which is what the extractor implements).
2. **Fixed-IP offset stability**: `0x1B772E9` is exact per server.py:161
   and verified on the template. Every shipped build is re-based on this
   template by the official gate/crack, so the offset should hold for the
   lineage — but an independently rebuilt stub could shift it (flagged in
   the analysis as lineage-specific).
3. **Two config spots**: the gate IP appears both at the native offset and
   (hard-coded host part) inside the tracking/tgproxy constants; real
   operator builds patch only the offset, so the constants-layer host
   (`94.154.34.249`) is the crack author's infrastructure, not the
   operator's.
4. `13355861278849698` purpose unresolved.
5. **Rebrand ceiling**: KRY Stealer (and any other BLX rebrand) preserves
   the BLX report template/taunt constants; the identify rule's two
   weight-3 anchors (report template, crack author's tgproxy URL) separate
   BLX-template builds from rebrands only when the rebrand rewrites the
   template string — the KRY corpus keeps it, so those files score BLX
   identify-level as well (visible as the KRY cross-fire in §4; the
   support-only fire shown there is the *reverse* direction).
6. Stub-side TG exfil depends on the gate's tgproxy — no direct
   api.telegram.org use from the stub; tokenless exfil makes
   network-level attribution of a seized stub point at the gate, not a
   Telegram account.
