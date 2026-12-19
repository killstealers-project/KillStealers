# KRY Stealer — family reference

KRY Stealer is a free/public GitHub Python credential-stealer kit (repo
`kry213/asdfasdfasf`, zip `KRY-Stealer-main`, Telegram `t.me/krystealer`)
with a Chinese-language operator face (embed title `KRY Stealer | 新的受害者`,
"new victim"). The kit is a source-only corpus: a 57-line `builder.py` that
prompts for a Discord webhook, regex-replaces the single `WEBHOOK_HERE`
placeholder in the 992-line stub source `babababa.py`, and compiles it with
`pyinstaller --onefile --noconsole`. Exfiltration is Discord-webhook embeds
plus Gofile; IP lookup via `api.ipify.org`. There is exactly **one config
field** (`MAIN_URL`), plaintext, no crypto; in a shipped build the webhook
lives as a UTF-8 constant inside the zlib-compressed `babababa` pyc of the
PyInstaller PYZ archive. The extractor parses the CArchive/PYZ and recovers
the webhook; the kit's operator identity is pinned by a cluster of custom
Discord emojis and a fixed actor avatar (`asd23.jpg`) from one server. The
kit is amateur: the builder rewrites stub source in place, and the ABE v20
module (`main.py`) is invoked via `subprocess.run(["python","main.py"])`,
which cannot work inside a PyInstaller onefile.

## 1. Family overview

* **Lineage/brand:** "KRY Stealer", free/public GitHub edition. README
  advertises a paid **Premium** tier (Rust stub, 250 KB, FUD, 50+ wallets,
  dead-cookie recovery) — not in corpus (§8).
* **Language/runtime:** Python 3 (Windows), stub built with
  `pyinstaller --onefile --noconsole`.
* **Packer:** none (PyInstaller bundling is the only step).
* **Actor hints:** Chinese-language operator facing (embed title
  `KRY Stealer | 新的受害者`); webhook embeds use a cluster of custom
  Discord emojis from one server (IDs `1343258…`–`1343302…`) and the fixed
  actor avatar `asd23.jpg` — tying all builds to one operator Discord
  server.
* **Component quality (amateur, documented):**
  * destructive builder — rewrites the stub source **in place**;
  * `main.py` is invoked via `subprocess.run(["python","main.py"])` which
    cannot work inside a PyInstaller onefile (main.py is not bundled) —
    whether the Free build actually steals v20 passwords is doubtful;
  * known bug `"seecret" "passphrase"` (implicit concatenation) in the
    FILES keyword list.
* **Components inventory** (source-only kit — **no shipped binaries in
  corpus**), under `x/source-codes/kry-stealer-main-zip/KRY-Stealer-main/`:

| file | role | size | sha256 |
|---|---|---|---|
| `builder.py` | builder CLI (webhook prompt + pyinstaller) | 4.2 KB / 57 lines | `9cd669cc0b81e754e78daefc33c6f63356dcb276fc31975f422e3de875123a4d` |
| `babababa.py` | stub source (entrypoint; config carrier) | 54 KB / 992 lines | `0df1dbc6e6f2681e6d0e972947ad473918b048b73fcd579462c5a1fdcd6a57a7` |
| `main.py` | ABE v20 Chrome/Brave/Edge credential module (broken at runtime in onefile) | 12 KB / 325 lines | `ce2c5a0b0e4ee9470c6adbf372b26bf371fb3bfbb347d9d3fd1c5616ccae2f0a` |
| `sysinfo.py` | system info helper (platform/cpu/ram/ip) | 1.1 KB | `41d2678b0790a9f4c52ea15ec1bcfc9395cca4451ba6b6081c04cc8bf43b0dd7` |
| `install.bat` | pip deps installer | 1.6 KB | `7f2eebf7b8a34a697a35e3c1958c5d8293102a5ee66a50e21db3312c33ec08b9` |
| `README.md` | sale/usage doc | — | `749daab00b7763d8b17d9f833d07fcfa35933b97eb4eb79d273cd979df6d4dfc` |
| `img/1-4.png` | screenshots (builder UI + logs) | 4 files | — |
| `LICENSE` | MIT-style boilerplate | — | `513aaa448bc07c33207858212a8b1ea3d568798bb6c65bf3f2f56e7e3de9ba4f` |

## 2. Kit provenance

Free/public GitHub distribution: repo `kry213/asdfasdfasf`, zip named
`KRY-Stealer-main`, README contact `t.me/krystealer` (README.md:10,87; repo
README:29). The README doubles as the sale/usage doc (feature table Free vs
Premium, install steps). License text is MIT-style boilerplate — not a real
licensing gesture for stolen-data tooling, just copied text. The corpus
arrived inside the Ultimate-Stealer-Collection batch under
`x/source-codes/kry-stealer-main-zip/` with **source only**; all binary-side
claims below (PYZ placement of the webhook) are design-verified, exercised
only against synthetic fixtures (§7/§8).

## 3. Technical analysis

### Config storage — exactly one field

* **Source:** plaintext Python assignment, `babababa.py:47` →
  `MAIN_URL = "WEBHOOK_HERE"`. No resource, no overlay, no serialization,
  no crypto. Verified: exactly **one** occurrence of the placeholder in the
  stub (the builder's `re.sub(r'WEBHOOK_HERE', webhook, code)` replaces one
  instance — simulated on a read-only copy in `_w4c/kry_builder_sim.py`:
  `occurrences replaced: 1`).
* **Usage:** Discord webhook for all exfil posts
  (`requests.post(MAIN_URL, …)` at babababa.py:862, :949; default arg
  `webhook_url=MAIN_URL` at :421).
* **In a shipped build:** `babababa.py` is compiled by PyInstaller into the
  `babababa` pyc inside `PYZ-00.pyz` of the onefile CArchive → the webhook
  lives as a UTF-8 constant inside the zlib-compressed pyc. Raw `strings`
  on the exe will **not** reliably show it; the PyInstaller archive must be
  parsed (tail magic `MEI\x0c\x0b\x0a\x0b\x0e`, CArchive TOC, type-`z`
  PYZ entry).

### Crypto

* **Config: NONE** — the webhook is stored/inserted in plaintext.
* **Victim-data crypto (in stub, not config):**
  * DPAPI (`win32crypt.CryptUnprotectData`) for classic Chrome v10 keys.
  * AES-GCM v10 cookie/password decryption (`decrypt_data`,
    babababa.py:306: `iv=data[3:15]`, `ciphertext=data[15:-16]`).
  * App-Bound Encryption v20 (main.py:52–90) with three hard-coded
    fallback master keys — the publicly known Chrome ABE debug keys
    ("chromego" PoC lineage), transcribed from main.py:54,57,60 (verified
    32-byte hex-decodable):
    * flag 1 — AES-256-GCM key `B31C6E241AC846728DA9C1FAC4936651CFFB944D143AB816276BCC6DA0284787`
    * flag 2 — ChaCha20-Poly1305 key `E98F37D7F4E1FA433D19304DC2258042090E2D1D7EEA7670D41F738D08729660`
    * flag 3 — XOR key `CCF8A1CEC56605B8517552BA1A2D061C03A29E90274FB2FCF59BA4B75C392390` + CNG key `Google Chromekey1` / `Brave Softwarekey1` / `Microsoft Edgekey1` (lsass impersonation + `NCryptDecrypt`)
  * No ciphertext exists in the corpus, so the ABE key claims could not be
    exercised against real bytes (§8).

### Extractor design (verified example)

```
1. Detect PyInstaller onefile: tail magic "MEI\x0c\x0b\x0a\x0b\x0e".
2. Parse CArchive TOC (PyInstaller >=5.3 format); find "PYZ-00.pyz" (type 'z').
3. Decompress PYZ entries (zlib); find module "babababa".
4. Regex in the decompressed pyc consts:
     /https:\/\/(?:discord\.com|discordapp\.com)\/api\/webhooks\/\d+\/[\w-]+/
   Fallback: the same regex across ALL decompressed PYZ modules.
5. Output {"webhook": <url>}. No decryption needed.
```

## 4. YARA suite — `rules/krystealer_suite.yar`

2 public rules, `meta.family = "KRY Stealer"`. **No PE guard** — this is a
source-kit family, so the rules scan any file (Python source, pyc, exe).

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `KryStealer_Suite` | 3 (high conf.) | any of: `KRY Stealer \| 新的受害者` (embed title), `<:keyy:1343298302837526528>` (operator emoji), `https://cdn.discordapp.com/attachments/1408813846013149314/1441806217281409116/asd23.jpg` (operator avatar) | 1-of-3 |
| `KryStealer_Suite_Support` | 1 (low conf.) | 2-of-5: `yeah it was ME ALL ALONG NYE NYE`, ABE debug key `B31C6E24…84787`, `Google(x86)`, `WEBHOOK_HERE`, `api.gofile.io/servers` | 2-of-5 |

Anchor table:

| anchor | context | weight | placement |
|---|---|---|---|
| `KRY Stealer \| 新的受害者` | webhook embed title (babababa.py:837) — brand + operator language | 3 | Suite |
| `<:keyy:1343298302837526528>` | operator custom-emoji markup (babababa.py:468,851) | 3 | Suite |
| `…1441806217281409116/asd23.jpg` | operator avatar URL (babababa.py:478,875,943) | 3 | Suite |
| `yeah it was ME ALL ALONG NYE NYE` | debug print in `zip_to_storage()` (babababa.py:316) | 3 → **demoted to 1 in YARA** | Support only |
| `B31C6E24…84787` (ABE AES debug key) | main.py:54 — chromego lineage, public constant | 2 | Support only |
| `Google(x86)` | browser path typo (babababa.py:55,63) — shared with 44caliber + stealerium | 1 | Support only |
| `WEBHOOK_HERE` | builder placeholder (builder.py:44 / babababa.py:47) — also in blackcap/muck builders | 1 | Support only |
| `api.gofile.io/servers` | gofile exfil endpoint (babababa.py:884) — generic infra | 1 | Support only |

Lineage notes — demotions and cross-family fires (the heart of this
family's rule design):

* **`work/demotion_log.json` records 13 demoted anchors for kry-stealer:**
  `/tgproxy/1186869425/track`, `13355861278849698`,
  `<b>BLX Stealer \| New Victim</b>`, `Coinbase`, `Google(x86)`, `LLCPPC`,
  `NUITKA_PACKAGE_certifi`, `api.gofile.io/servers`, `dQw4w9WgXcQ`,
  `discord.com/api/v9/users/@me`, `http://94.154.34.249/tgproxy/`,
  `yeah it was ME ALL ALONG NYE NYE`, `yorsan program bitti toz ol`. These
  were candidates found during analysis that cross-fire the corpus FP
  matrix (mostly on the **BLX Stealer** corpus — BLX is a KRY derivative)
  and were therefore removed from identifying rules.
* The suite header documents the same demotions: `yeah it was ME ALL ALONG
  NYE NYE`, the ABE debug key, `Google(x86)`, `WEBHOOK_HERE` and
  `api.gofile.io/servers` are **not family-exclusive** and appear only in
  the supporting rule, never identifying alone. (The extractor still counts
  the NYE-NYE string among its four identification anchors — see §5 — the
  two scorers disagree by design: YARA must survive BLX corpus scans, the
  extractor requires the full anchor set plus gates.)
* Cross-family fires in the v0.3 FP matrix:
  * Inbound on `babababa.py`: `BlxStealer_Suite_Support` (the BLX support
    rule — shared KRY-lineage constants), plus the meta rules
    `REDLINE_WALLET_PARSER_CONFIG` and `META_WALLET_EXTENSION_HUNT` (wallet
    tactics, family-agnostic).
  * Outbound: `KryStealer_Suite_Support` fires on
    `blx-stealer-zip/BLX Stealer/Stub.exe` — the BLX stub carries the
    shared KRY debug/infra constants (this is exactly why the weight-3
    anchor set is operator-IOC-based: brand string, emoji, avatar).

## 5. Extractor — `toolsrc/krystealerextractor` (binary: `extractors/KRYStealer`)

```
Usage:   krystealerextractor <sample-path>
Output:  [KRYStealer] progress lines on stdout
         KRYStealer_extractor_output.json written to the CWD and announced
         with KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also when not family); non-zero only for
         operational failures
```

Go; static parse only (never executed, no network, no writes outside the
CWD JSON artifact).

* **Identification anchors (weight-3, family-exclusive):** embed title
  `KRY Stealer | 新的受害者`, debug string `yeah it was ME ALL ALONG NYE
  NYE`, operator emoji `<:keyy:1343298302837526528>`, operator avatar URL
  `asd23.jpg`. Shared-lineage markers (`WEBHOOK_HERE`, `Google(x86)`, ABE
  debug key, gofile infra) never identify alone — they corroborate.
* **Input shapes handled:**
  * Python source (the shipped kit) — `babababa.py` with `MAIN_URL =
    "WEBHOOK_HERE"` intact ⇒ `unbuilt_stub` + placeholder reported; the
    three ABE v20 debug keys noted; the operator IOCs (avatar, emojis,
    thumbnail, gofile/ipify) reported.
  * PyInstaller onefile exe — CArchive TOC parse → `PYZ-00.pyz` →
    zlib-decompress → locate module `babababa` → regex the webhook
    (`https://(?:discord.com|discordapp.com)/api/webhooks/\d+/[\w-]+`) in
    the pyc consts; fallback: same regex over all PYZ entries ⇒
    `built_sample` with `{webhook}`.
  * `builder.py` alone ⇒ below the anchor gate (only shared
    `WEBHOOK_HERE`), not identified.
* **JSON output shape:** `tool, version, input, family, identified,
  components[], config{MAIN_URL, MAIN_URL_placeholder, abe_debug_keys},
  iocs{gates[]}`.

## 6. IOCs

No live webhook/token exists in the corpus (source ships with the
`WEBHOOK_HERE` placeholder). Recovered operator infrastructure (static,
from embeds):

| kind | value | source file |
|---|---|---|
| operator avatar | `https://cdn.discordapp.com/attachments/1408813846013149314/1441806217281409116/asd23.jpg` (signed CDN URL, `ex=6923222d`) | `babababa.py:478,875,943` |
| embed thumbnail | `https://cdn.discordapp.com/attachments/1343280507835912325/1348286089286258770/circle.png` | `babababa.py:937` |
| operator emoji IDs | `1342581548855332905 (Logo_Dark_Souls)`, `1343298302837526528 (keyy)`, `1343280335160610947 (mann)`, `1343280344110993439 (emaill)`, `1343298839980937366 (idd)`, `1343280337035464734 (phonee)`, `1343280340994887854 (lockk)`, `1343280348007628841 (nitro)`, `1326679494580375623 (staff)`, … | `babababa.py:462–469, 838–851` |
| exfil endpoint | Discord webhook + Gofile (`api.gofile.io/servers`, `{server}.gofile.io/uploadFile`) | `babababa.py:884` |
| IP lookup | `api.ipify.org` | `babababa.py` |
| contact | `t.me/krystealer`; repo `github.com/kry213/asdfasdfasf` | `README.md:10,87,29` |

## 7. Validation record

From `work/validations/kry-stealer.json` (extractor validation, real corpus
target):

* **Target:** the real shipped source `…/KRY-Stealer-main/babababa.py` —
  `identified: true`, `exit 0`, built: true. Identified via the four
  weight-3 anchors (embed title + NYE-NYE debug string + keyy emoji +
  asd23.jpg avatar, score 15) ⇒ `unbuilt_stub` with
  `MAIN_URL=WEBHOOK_HERE` placeholder, ABE v20 debug keys noted, and 4
  operator IOCs recovered (gates: asd23.jpg avatar, circle.png thumbnail,
  gofile servers, ipify).
* **PyInstaller victim path validated on a synthetic CArchive fixture**
  (babababa entry-script member + PYZ `sysinfo` module; injected webhook
  recovered as `MAIN_URL`) ⇒ `built_sample`.
* **Negative controls:** pentagon `main.py` (carries only the shared
  `Google(x86)` lineage typo) and `muck-stealer.py` (only `WEBHOOK_HERE`)
  → not identified, `exit 0`.
* `builder.py` correctly stays below the anchor gate (shared
  `WEBHOOK_HERE` only).
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No shipped victim binary in corpus** — the PyInstaller
   archive-parsing leg (steps 1–4 of the extraction vector) is
   design-verified and exercised only on a synthetic CArchive fixture, not
   on a real KRY build.
2. **ABE v20 module is latent, probably broken** — `main.py` is invoked
   via `subprocess.run(["python","main.py"])`, which cannot work inside a
   PyInstaller onefile; treat the ABE code as copied/latent rather than
   functional. Its claims were never exercised against real ciphertext.
3. **BLX derivative overlap:** the BLX Stealer kit reuses enough KRY
   material that the KRY support rule fires on the BLX stub. Only the
   operator-IOC anchors (brand string, emoji, avatar) separate the two; a
   re-branded KRY fork that swaps embed title/emojis/avatar would drop
   below the identification threshold.
4. **Premium tier not observed** — the README's paid Rust stub (250 KB,
   FUD, 50+ wallets, dead-cookie recovery) is not in the corpus; it is a
   separate variant to hunt, with no anchors here.
5. **Builder screenshots not analyzed** — `img/*.png` (builder UI + logs)
   were not visually inspected in this pass.
6. **Webhook-only config:** any KRY build with more fields than `MAIN_URL`
   (e.g. tokens in later versions) would not be recovered by the
   single-field extractor.
