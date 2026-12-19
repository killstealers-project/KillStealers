# Rose Stealer ("Rose-Stealer_old" v2.3) — family reference

Rose-Stealer is a Python 3 Discord-token stealer **swiss-army builder**
(repo `0xrose/Rose-Stealer_old`, assets under `rose-dll/Rose-Stealer`;
Telegram `t.me/rosegrabber`, Discord `discord.gg/sMawrDqnta`; current
version 2.3, 2023-12-19, last maintainer `gumbobr0t`). Beyond token
grabbing and browser credential theft it ships Discord client **injection
JS** (Rdimo lineage), two RATs (**Rose-RAT** socket + **Knight-RAT**
Discord-bot), **Fernet ransomware** (`.rose.encrypted`), an **XMR miner**
dropper, Roblox theft, webcam capture, anti-VM, UAC bypass, BSOD and a
site-blocker — ~26 boolean feature toggles. Builds are PyInstaller
onefile with optional blankobf/pycloak obfuscation, UPX -9, SigThief
certificate forging and a file pumper. Exfiltration goes to a Discord
webhook whose name/footer is literally
`Rose-Stealer | t.me/rosegrabber`. The extractor recovers the ~11 string
config slots (webhook, RAT sockets/tokens, ransomware and XMR fields) and
the toggle set from the PyInstaller archive or the source kit.

## 1. Family overview

* **Name / brand:** "Rose-Stealer"; webhook name/footer
  `Rose-Stealer | t.me/rosegrabber`; repo `0xrose/Rose-Stealer_old`;
  assets by `rose-dll/Rose-Stealer`; TG `t.me/rosegrabber`; Discord
  `discord.gg/sMawrDqnta`; README notes "full rewrite in progress".
* **Versions covered:** v2.3 per `docs/CHANGELOG.md` (2023-12-19);
  updates by `gumbobr0t` (also credited in the decrypter banner). The
  corpus is the `_old-main` source snapshot.
* **Type / capability inventory (config toggles):** `token_stealing,
  browser_stealing, deviceinf_stealing, ipinf_stealing, roblox_stealing,
  screenshot, webcam, games, injection, discord_ping, nitro_auto_buy,
  start_up, fake_error, uac_bypass, antivm, rose_discord_rat,
  knight_discord_rat, ransomware, xmr_miner, spread_malware,
  rose_melt_stub, ts_bsod, bbcrash, disable_protectors, block_sites,
  debug_mode` (~26 toggles).
* **Stack:** pure Python stub (`resources/source/rose.py`, 3218 lines),
  PyInstaller onefile builds; optional **blankobf + pycloak** pyc
  obfuscation, optional **UPX -9** (bundled UPX 4.1.0), optional
  **SigThief** cert forging (`utils/comp/sigthief.py` + `cert`), optional
  file pumper (zero-byte overlay).
* **Exfil:** Discord webhook (discord.py `SyncWebhook`), avatar/name
  "Rose-Stealer | t.me/rosegrabber".
* **Components:** builder + stub source; **no compiled victim build in
  the corpus** (source kit only).

Components inventory:

| path | size | sha256 | role |
|---|---|---|---|
| `resources/source/rose.py` | 3 218 L | `d286b26a8bb5fd3dbb0fba28f7d4b99ab3b01d405c900461ed8fdfc992c4aeb6` | stub (Config class at top) |
| `resources/ui/builder.py` | 611 L | `d7fa4910ac44ca17781776104e80a4195d7537f99685182023bde5e5eb5c86a5` | builder (string-replace + compile pipeline) |
| `resources/data/injection.js` | 31 100 B | `4c630658cdbaefbfb7b5eded6776ee5e21e9a70064ea915d719a9c69e998255f` | Discord injection JS (Rdimo-style) |
| `resources/data/obf-injection.js` | 384 852 B | — | obfuscated injection payload (also fetched live from GitHub raw) |
| `resources/source/dev/xmri.py` | 1 646 B | `18d2852cdec353f1e8a72f2688070b9b3b7e9dd86f2144118a2e5a3edd07af51` | XMRig dropper with hardcoded pool+wallet |
| `resources/utils/rosedec/rose-decrypter.py` | 127 L | — | ransomware decrypter (Fernet key hex input) |
| `resources/utils/upx-4.1.0-win64/upx.exe` | bundled | — | stock UPX 4.1.0 |
| `resources/utils/comp/sigthief.py` + `cert` | bundled | — | signature forging |

## 2. Kit provenance

The kit arrived in the Ultimate-Stealer-Collection batch under
`source-codes/rose-stealer-zip/` (`Rose-Stealer_old-main`) as a complete
source kit: stub, builder UI, injection payloads, obfuscation/packing
tooling, ransomware decrypter, CHANGELOG and README. Authorship is
self-documented: repo `0xrose/Rose-Stealer_old`, TG `t.me/rosegrabber`,
Discord `discord.gg/sMawrDqnta`, maintainer `gumbobr0t` (v2.3,
2023-12-19). The injection JS credits **Rdimo** (Discord-Webhook-
Protector references) — the shared Discord-injection lineage of Viro,
Empyrean and Hazard (§4). All KillStealers deliverables were re-derived
by fresh static analysis of the source tree; the config vector was
verified in source (placeholder set + builder replacement table), with
no compiled build to byte-verify against.

## 3. Technical analysis

### Config storage — plaintext placeholders, text-replaced

Config lives in the stub's `class Config.__init__` (rose.py:63-111) as
literal placeholder strings that the builder text-replaces
(builder.py:174-214):

```python
self.webhook = "WEBHOOK_URL"                                  # Discord webhook
self.rose_discord_rat_socket_link = "ROSE_DISCORD_RAT_SOCKET_LINK"
self.knight_discord_rat_bot_token = "KNIGHT_DISCORD_RAT_BOT_TOKEN"
self.knight_discord_rat_channel_id = "KNIGHT_DISCORD_RAT_CHANNEL_ID"
self.knight_discord_rat_prefix = "KNIGHT_DISCORD_RAT_PREFIX"
self.ransomware_email_adress = "RANS0MWARE_EMAIL"
self.ransomware_monero_wallet_adress = "RANSOMWARE_MONERO_ADRESS_"
self.ransomware_discord_webhook_url = "RANSOMWARE_WEBHOOKURL"
self.ransomware_amount_of_money = "RANSOMWARE_AMOUNT_0F_MONEY"
self.xmr_adress = "wallet_adressss"
self.spread_malware_msg = "SPRMALWARE_MSFG"
# + ~24 "<field> = False" boolean toggles the builder rewrites to True
```

In shipped builds these are plain strings inside the PyInstaller archive
(the compiled `rose` pyc). Webhook normalization happens at build time
(`discordapp.com`→`discord.com`, strip `canary.`/`ptb.`,
builder.py:86-88). The Discord injection JS uses `%WEBHOOK%` /
`%WEBHOOK_KEY%` (injection.js:6-7) replaced at inject time.

### Crypto

* **Config: none** — plain string replacement.
* **Ransomware:** **Fernet** (cryptography lib), key =
  `Fernet.generate_key()` per victim, posted to the ransomware webhook;
  encrypted files get the `.rose.encrypted` suffix; the decrypter takes
  the Fernet key as hex input.
* **Browser creds:** DPAPI master key + AES-GCM (rose.py:549-584).
* No config decryption is needed anywhere — the extractor deals with
  plain strings.

### Notable behaviors

* Discord client injection via the `discord_desktop_core-1` replace
  trick (rose.py:1729) with the bundled/obf JS payload (also fetched
  live from GitHub raw — can drift from the bundled copy).
* Rose-RAT over a `ws://`/`wss://` socket; Knight-RAT over a Discord
  bot (token + channel id + command prefix).
* XMRig 6.21.0 dropper with hardcoded pool+wallet (§6); UAC bypass,
  anti-VM, BSOD (`ts_bsod`, `bbcrash`), site-blocker, protectors
  disable, startup, self-melt.

## 4. YARA suite — `rules/rosestealer_suite.yar`

Two rules. **Note the deliberate absence of a PE magic guard** — this is
a Python-source family, so the rules must fire on source files, `.pyc` /
CArchive artifacts and JS payloads, not just PEs:

| Rule | Weight | Detects what |
|---|---|---|
| `RoseStealer_Suite` | 3 | any of: `Rose-Stealer \| t.me/rosegrabber`, `KNIGHT_DISCORD_RAT_BOT_TOKEN`, `RANS0MWARE_EMAIL`, `SPRMALWARE_MSFG` |
| `RoseStealer_Suite_Support` | 1 | `2 of them`: `.rose.encrypted`, `rose-dll/Rose-Stealer` GitHub raw URLs, `%WEBHOOK%` |

Anchor table (anchor → context → weight):

| anchor | context | weight | exclusive? |
|---|---|---|---|
| `Rose-Stealer \| t.me/rosegrabber` | webhook name/footer, rose.py:109-111, builder.py:99 | 3 | yes |
| `KNIGHT_DISCORD_RAT_BOT_TOKEN` | builder placeholder, rose.py:73 | 3 | yes |
| `RANS0MWARE_EMAIL` | ransomware email placeholder, rose.py:78 (leetspeak) | 3 | yes |
| `SPRMALWARE_MSFG` | spread-message placeholder, rose.py:100 | 3 | yes |
| `ROSE_DISCORD_RAT_SOCKET_LINK` | Rose-RAT socket placeholder | 3 | yes |
| `.rose.encrypted` | ransomware file extension (rose-decrypter.py) | 2 | yes |
| `rose-dll/Rose-Stealer` | GitHub raw asset URLs (avatar, obf-injection.js) | 2 | yes |
| `%WEBHOOK%` / `discord_desktop_core-1` | Discord injection placeholder + replace trick | 1 (support) | **no — Rdimo injection lineage (Viro/Empyrean/Hazard)** |

**Lineage notes (why the Rdimo markers are support-only).** The
Discord-injection JS is the shared **Rdimo-lineage** component of this
corpus: the FP matrix shows `Empyrean_Suite_Support` firing on our
`rose.py` and `old/InjectX.py` — the Empyrean suite's injection-lineage
anchors match Rose's (and vice versa). `%WEBHOOK%` alone also appears in
Viro/Hazard material. Hence Rdimo-lineage markers never identify Rose;
identification is exclusively the Rose branding + placeholder tokens
(which are strong even for the *kit/builder* itself).

Other cross-family hits on our corpus (recorded for the orchestrator,
none are this suite's FPs):

* the bundled **stock UPX 4.1.0 binary** (`utils/upx-4.1.0-win64/upx.exe`)
  trips `SalatStealer_UPX_Imphash_Cluster` — a stock-UPX imphash cluster
  rule; tool binaries bundled with kits are expected non-family hits;
* the PyInstaller compile helper `utils/comp/post.py` trips the
  `Blankgrabber`, `TornadoStealer` and `ViroStealer` suites — shared
  PyInstaller compile-script anchors (the same anchors those suites
  demoted in their own logs: `PyInstallem:`, `bye-runtime-tmpdir`).

For packed victim builds (pycloak/UPX) rely on `t.me/rosegrabber` and
webhook URLs in strings rather than placeholder tokens.

## 5. Extractor — `toolsrc/rosestealerextractor` (binary: `extractors/RoseStealer`)

```
Usage:   extractors/RoseStealer <sample-path>
Output:  [RoseStealer] progress lines on stdout
         RoseStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false), 1 = operational failure, 2 = usage
```

Go, stdlib + shared `grabberkit` (PyInstaller CArchive walker). Input
branches:

* **PyInstaller onefile (victim build):** finds the `MEI` magic overlay,
  walks the CArchive, locates the `rose` entry/pyc, parses its constants
  → collects webhook (`https://discord.com/api/webhooks/…`, canary/ptb
  tolerated), `ws(s)://` Rose-RAT socket, Knight-RAT bot token
  (`\d{9,10}:[A-Za-z0-9_-]{30,45}`) + channel id + prefix, XMR wallet
  (base58 body `4[123456789A-HJ-NP-Za-hj-km-z]{94,105}`) and pool,
  ransomware fields, and the compiled True/False toggles. Variant:
  `built_sample`.
* **Source kit (text):** scores the anchors, then parses
  `class Config` — the 11 string placeholders (unbuilt: placeholder
  names intact → `placeholder_fields`) and the boolean toggles
  (`self.<field> = True/False`); `builder.py` is classified as the
  `builder` variant via its replacement-table chain.
* **Fallback:** raw string scan for the webhook regex + `rose` markers
  (for pycloak/UPX builds).

JSON output shape (shared grabberkit envelope): `tool, version,
input{path,size,sha256}, family, identified, variant
(unbuilt_stub | builder | built_sample), components[],
config{fields{webhook,rose_rat_socket_link,knight_rat_bot_token,
knight_rat_channel_id,knight_rat_prefix,ransomware_email,
ransomware_monero_wallet,ransomware_webhook_url,ransomware_amount,
xmr_wallet,spread_message}, toggles{}, placeholder_fields[]},
crypto[], iocs{gates[],other[]}, notes`.

## 6. IOCs

Hardcoded in the shipped kit (no webhook/token values — the kit is
unconfigured):

| kind | value | source |
|---|---|---|
| XMR wallet | `49vfj17oFnshJpoX52tmacXhXd9ivUjdJC51fPUG8dFsXY8m39rTYj2TzrMWp7QwARP3QtBCKEqvkjDiYDMADD5PALx1XBu` | `resources/source/dev/xmri.py:44` |
| mining pool | `de.monero.herominers.com:1111` | `xmri.py:44` |
| XMRig dropper URL | `https://github.com/xmrig/xmrig/releases/download/v6.21.0/xmrig-6.21.0-gcc-win64.zip` | `xmri.py:28` |
| live injection payload URL | `https://raw.githubusercontent.com/rose-dll/Rose-Stealer/main/resources/data/obf-injection.js` | `rose.py:1719`, `injection.js:17` |
| avatar asset | `https://raw.githubusercontent.com/rose-dll/Rose-Stealer/main/resources/assets/rose.png` | `rose.py:110` |
| Telegram channel | `https://t.me/rosegrabber` | `rose.py:109` |

Per-build (operator-controlled, placeholder in kit): `webhook`, Rose-RAT
socket link, Knight-RAT bot token/channel/prefix, ransomware email /
monero wallet / webhook / amount, XMR address, spread message, and all
feature toggles.

## 7. Validation record

`work/validations/rose-stealer.json`:

* **Target:** the real
  `Rose-Stealer_old-main/resources/source/rose.py`; exit 0,
  `identified: true` via 5 weight-3 anchors (banner + 4 placeholder
  tokens, score 21) → variant `unbuilt_stub` with all 11 Config string
  placeholders + 26 boolean toggles (all False) + 5 kit IOCs (injection
  payload, rose.png, xmrig dropper, herominers pool, TG).
* **Builder coverage:** `builder.py` identified as the `builder`
  variant (replacement-table chain).
* **PyInstaller victim path (synthetic fixture):** a synthetic CArchive
  fixture with a `rose` entry member — webhook + wss RAT socket +
  Knight-RAT bot token + XMR wallet recovered (variant `built_sample`).
  The XMR regex was corrected to the base58 body per the real `xmri.py`
  wallet shape during validation.
* **Negative controls:** `luna.py` (carrying only the Rdimo-lineage
  `%WEBHOOK%` + `discord_desktop_core-1` markers) and `muck-stealer.py`
  → not identified, exit 0 — proving the lineage markers do not gate.
* **Build hygiene:** `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No compiled victim sample in corpus:** the PyInstaller-archive
   extraction path is validated on a synthetic CArchive fixture only, not
   on a real Rose build (source-level vector verified in source).
2. **Live payload drift:** `obf-injection.js` (384 KB pre-obfuscated) is
   also fetched live from GitHub raw at runtime — the fetched payload can
   drift from the bundled copy, so injection behavior is not fully
   pinned by static analysis of the kit.
3. **Obfuscation ceiling:** blankobf/pycloak-obfuscated builds lose the
   placeholder/anchor strings; for those the extractor falls back to raw
   webhook/rose string scans and can miss heavily obfuscated samples.
4. **Builder internals unmapped:** the builder UI library and the exact
   PyInstaller import list (builder.py:258+) were not fully mapped —
   not needed for extraction, but completeness is limited.
5. **Rdimo-lineage ceiling:** a Rose build stripped of Rose branding
   (only `%WEBHOOK%`/`discord_desktop_core-1` left) scores
   Rdimo-injection-lineage, not RoseStealer — by design.
6. **Single snapshot:** one source snapshot (`_old-main`, v2.3); the
   "full rewrite in progress" README note means later Rose generations
   may differ structurally from this corpus.
