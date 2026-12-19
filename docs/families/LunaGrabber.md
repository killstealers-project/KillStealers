# Luna Grabber — family reference

Luna Grabber ("Luna Token Grabber") is a public-source Python 3.11+ Discord
token grabber + full stealer by **Smug246** (github.com/Smug246/
Luna-Token-Grabber; embed footer "Luna Grabber | Created By Smug") with a
customtkinter builder GUI (`builder.pyw`, pyuac admin). The build chain:
read `luna.py` → regex-replace the top-of-file `__CONFIG__` dict → write
`<name>.py` → `pyinstaller --onefile --clean --noconsole` (+ optional UPX
4.1.0, optional BlankOBF marshal/lzma/b64 layering, optional zero-pump,
icon). Feature set: browser passwords/cookies/cards, Discord token
injection (script fetched at runtime from the author's GitHub), Roblox,
Minecraft, wifi, backup codes, clipboard, screenshot, system info. The
whole config is one **plaintext Python dict** — `webhook` string + 19
booleans — no crypto anywhere in the config path; steal-time crypto is the
standard DPAPI + AES-GCM v10 chain. The corpus is source-only (no shipped
binary); the extractor parses the `__CONFIG__` dict from source or the
PyInstaller archive of built samples.

## 1. Family overview

* **Identity:** "Luna Token Grabber" by Smug246 — public-source kit
  (github.com/Smug246/Luna-Token-Grabber / Luna-Grabber; injection repo
  Smug246/luna-injection).
* **Language/runtime:** Python 3.11+; builder = `builder.pyw`
  (customtkinter GUI, pyuac admin). No PE binaries in the corpus —
  everything below is derived from the source (documented format).
* **Packer:** none by default; optional UPX 4.1.0 + BlankOBF obfuscation
  (marshal+lzma+b64 layering, Blank-c/BlankOBF) applied to the .py before
  compile; optional file pumper (appends N MB of zeros).
* **Steal scope:** browser passwords/cookies/cards, Discord tokens +
  injection, Roblox, Minecraft, wifi, backup codes, clipboard,
  screenshot, system info.
* **Lineage note:** `Smug246` also appears in the rose-stealer README
  (credits/derivative) — not exclusive; and the **Berserk Grabber** is a
  Luna derivative that kept the Luna brand strings (see §4 — this drove
  the YARA design).
* **Components inventory** (all under
  `x/source-codes/luna-grabber-zip/Luna-Grabber-main/`):

| file | role | size |
|---|---|---|
| `luna.py` | stub source (1 039 lines) | ~41 KB |
| `builder.pyw` | builder GUI | ~34 KB |
| `tools/obfuscation.py` | BlankOBF wrapper | ~6 KB |
| `tools/upx.py` | UPX downloader (4.1.0 win64 from GitHub releases) | ~1 KB |
| `tools/update.py`, `setup.bat`, `README.md`, `gui_images/*` | aux | small |

## 2. Kit provenance

Ultimate-Stealer-Collection batch, source-only under
`x/source-codes/luna-grabber-zip/Luna-Grabber-main/` — the public
Smug246 repo snapshot (README with features/install/credits and the repo's
star-history). No sale threads, no license gate, no panel: this is an
open-source grabber that operators self-build. Deliverables were re-derived
from the shipped source (`luna.py`, `builder.pyw`, `tools/*`); the
builder↔stub coupling is source-proven (builder.pyw:425-441 regex/replace
+ compile args 462-484), and the victim-crypto logic was verified with a
synthetic v10-blob round-trip built exactly to luna's layout.

## 3. Technical analysis

### Config storage and format — exact

* **In stub source:** top-of-file Python dict literal (luna.py:25-46):

```
__CONFIG__ = { "webhook": "None", "ping": False, "pingtype": "None",
  "fakeerror": False, "startup": False, "defender": False,
  "systeminfo": False, "backupcodes": False, "browser": False,
  "roblox": False, "obfuscation": False, "injection": False,
  "minecraft": False, "wifi": False, "killprotector": False,
  "antidebug_vm": False, "discord": False, "anti_spam": False,
  "self_destruct": False, "clipboard": False }
```

* **Builder injection** (`builder.pyw get_config()`): regex
  `__CONFIG__\s*=\s*{(.*?)}` (DOTALL) → replaced by
  `__CONFIG__ = {repr(updated_dictionary)}` — the webhook URL is a plain
  string literal; all flags are Python booleans.
* **In a built exe:** the config lives inside the compiled `luna.pyc`
  (PyInstaller onefile) — either as the main script or inside the PYZ
  archive (zlib-compressed marshalled code objects). Webhook = cleartext
  string in the .pyc constants; the 19 toggles are compiled constants.
* **Config crypto: none** (plain literal).

### Steal-time crypto (verified by synthetic round-trip)

* Chrome-family master key: Local State `os_crypt.encrypted_key` →
  b64decode → strip 5-byte `DPAPI` prefix →
  `win32crypt.CryptUnprotectData` (luna.py:598-606, 278-283).
* v10 blobs: `iv = buff[3:15]`, `payload = buff[15:]`,
  `AES.new(master_key, AES.MODE_GCM, iv)` then
  `.decrypt(payload)[:-16]` — the 16-byte GCM tag is stripped **without
  verify** (luna.py:267-273 for Discord, 610-616 for browsers).
* Discord token regexes: `[\w-]{24}\.[\w-]{6}\.[\w-]{25,110}` and the
  encrypted marker `dQw4w9WgXcQ:[^\"]*` (luna.py:258-259).
* **Verification:** a synthetic v10 blob built exactly to luna's layout
  (`v10` + 12 B IV + ct||16 B tag) was decrypted with the exact luna
  logic — round-trip OK (no victim bytes exist in the corpus; documented
  as synthetic).

### Behaviors worth noting

* Discord injection fetched at runtime:
  `https://raw.githubusercontent.com/Smug246/luna-injection/main/obfuscated-injection.js`
  with `%WEBHOOK%` substituted (luna.py:864).
* DiscordTokenProtector nulling: `iterations_iv` / `iterations_key` /
  `version: 69420` (luna.py:189-191) — a copy-paste snippet shared by
  other Python grabbers (berserk, viro, hawkish-eyes, hazard-v2).
* Exfil message identity: webhook avatar
  `a_0949440b832bda90a3b95dc43feb9fb7.gif?size=4096` (Discord server
  958782767255158876), embed title "Luna Logger", footer
  "Luna Grabber | Created By Smug"; loot zips named `Luna-Logged-…`.

### Extractor design (for built Luna exes)

```
1. PyInstaller onefile: locate CArchive (magic 'MEI\x0c\x0b\x0a\x0b\x0e'
   near EOF; cookie at end).
2. Walk TOC, extract PYZ archive; zlib-decompress each module; the entry
   script (or a module containing) luna source = marshalled code objects.
3. Search the decompressed pyc/consts for the literal `__CONFIG__` or
   "webhook"; regex
   "(?:https://)?(?:discord\.com|discordapp\.com)/api/webhooks/\d+/[\w-]+".
   (If BlankOBF was used, run its inverse:
   marshal.loads(lzma.decompress(b64decode(...)))).
4. Parse the dict: webhook = string; 19 boolean flags in documented order.
5. Fallback (no PyInstaller walk): scan raw exe for
   `discord.com/api/webhooks/` ASCII.
```

Source-proven; no built exe exists in the corpus to byte-verify the
PyInstaller/PYZ walk (§8).

## 4. YARA suite — `rules/lunagrabber_suite.yar`

**One rule only** — `LunaGrabber_Suite`, weight 2, confidence medium,
`meta.family = "Luna Token Grabber (Luna Grabber)"`, condition
**2-of-6** (no PE guard — a source-kit family). Because every
formerly-strong Luna anchor cross-fires on the Berserk corpus, the suite
was collapsed into a single combined-supporting rule:

| anchor | context | original weight | status |
|---|---|---|---|
| `Luna-Logged-` | victim zip filename (luna.py:69,199) | 3 | **demoted** — cross-fires |
| `Luna Grabber \| Created By Smug` | embed footer | 3 | **demoted** — cross-fires |
| `a_0949440b832bda90a3b95dc43feb9fb7.gif?size=4096` | webhook avatar (server 958782767255158876) | 3 | **demoted** — cross-fires |
| `https://raw.githubusercontent.com/Smug246/luna-injection/main/obfuscated-injection.js` | runtime-fetched injection | 2 | in rule |
| `Luna Logger` | embed title | 2 | in rule |
| `iterations_iv` | DiscordTokenProtector nulling snippet | 1 | in rule (lineage) |

Lineage notes — this family has the heaviest demotion set of the batch:

* **`work/demotion_log.json` lists 15 demoted anchors for luna-grabber:**
  `%WEBHOOK%`, `Luna Grabber | Created By Smug`, `Luna Logger`,
  `Luna-Logged-`, `__CONFIG__`,
  `a_0949440b832bda90a3b95dc43feb9fb7.gif?`,
  `blackListedHWIDS`,
  `cG93ZXJzaGVsbC5leGUgU2V0LU1wUHJlZmVyZW5` (base64 PowerShell
  defender-kill), `dQw4w9WgXcQ`, `dQw4w9WgXcQ:`, `dd_setup.txt`,
  `discord.com/api/v9/users/@me`, `https://raw.githubusercontent.com/Smug2…`,
  `iterations_iv`, `WEBHOOK_URL` (from the hazard-v2-style shared set).
  **Why:** the **Berserk Grabber corpus is a Luna derivative** that kept
  the Luna brand strings, avatar, `__CONFIG__` and shared
  Python-grabber constants — every Luna "unique" anchor cross-fires
  there. The suite therefore identifies Luna only on a 2-of-6 combination
  (weight 2, medium confidence), and the Berserk family carries the
  distinguishing anchors instead.
* Cross-family fires in the v0.3 FP matrix:
  * `luna.py` → **`BerserkGrabber_Suite_Support`** (the derivative's
    support rule fires on the original — expected),
    **`Empyrean_Suite_Support`** (shared Python-grabber lineage), plus
    the family-agnostic `META_WALLET_EXTENSION_HUNT` and the self-hit
    `LunaGrabber_Suite`.
  * `builder.pyw` → `BerserkGrabber_Suite_Support` only (the builder GUI
    carries no Luna family anchors of its own — identification is
    stub-side).
* YARA-visibility note (from the analysis): in PyInstaller builds these
  strings live inside zlib-compressed PYZ — raw-file YARA catches them
  only when the module is the entry script (uncompressed-ish) or
  post-extraction.

## 5. Extractor — `toolsrc/lunagrabberextractor` (binary: `extractors/LunaGrabber`)

```
Usage:   lunagrabberextractor <sample-path>
Output:  [LunaGrabber] progress lines on stdout
         LunaGrabber_extractor_output.json written to the CWD and
         announced with KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also when not family); non-zero only for
         operational failures
```

Go; static parse only (never executed, no network, no writes outside the
CWD JSON artifact).

* **Identification anchors:** `Luna-Logged-`, "Luna Grabber | Created By
  Smug", the operator-server avatar hash (weight 3), "Luna Logger",
  `Smug246/luna-injection` (weight 2); shared Python-grabber lineage
  markers (`iterations_iv`/`iterations_key` pair, `dQw4w9WgXcQ`) never
  identify alone.
* **Input shapes:**
  * Python source — the `__CONFIG__` dict parsed directly ⇒
    `unbuilt_stub` when `webhook` is the shipped `"None"` placeholder.
  * PyInstaller onefile exe — CArchive cookie/TOC walk → PYZ extract →
    zlib-decompress → find the pyc containing `__CONFIG__` → regex the
    webhook (`discord.com|discordapp.com /api/webhooks/\d+/[\w-]+`) →
    parse the 19 booleans ⇒ `built_sample`. BlankOBF-wrapped builds need
    layer unwrapping (marshal/lzma/b64 inverse).
  * Fallback: raw ASCII scan for the webhook URL pattern.
* **JSON output shape:** `tool, version, input, family, identified,
  components[], config{webhook, ping, pingtype, fakeerror, startup,
  defender, systeminfo, backupcodes, browser, roblox, obfuscation,
  injection, minecraft, wifi, killprotector, antidebug_vm, discord,
  anti_spam, self_destruct, clipboard}, iocs{gates[]}`.

## 6. IOCs

No hardcoded exfil webhook exists in the corpus (the template ships
`"webhook": "None"`). Recovered kit indicators:

| value | kind | source |
|---|---|---|
| `https://raw.githubusercontent.com/Smug246/luna-injection/main/obfuscated-injection.js` | remote payload (Discord injection, fetched at runtime, `%WEBHOOK%` substituted) | luna.py:864 |
| `https://cdn.discordapp.com/icons/958782767255158876/a_0949440b832bda90a3b95dc43feb9fb7.gif?size=4096` | operator Discord server icon (webhook identity) | luna.py:66,231 |
| `https://api.ipify.org` | IP service | luna.py:222 |
| `https://discord.com/api/v9/users/@me`, `/api/v6/…/billing/payment-sources` | functional Discord endpoints | luna.py:222,436 |
| `https://github.com/upx/upx/releases/download/v4.1.0/upx-4.1.0-win64.zip` | builder dependency fetch | tools/upx.py |
| `Luna-Logged-` loot-zip prefix; "Luna Logger" embed title | family markers | luna.py:69,199,222 |

## 7. Validation record

From `work/validations/luna-grabber.json` (extractor validation, real
corpus target):

* **Target:** the real `luna.py` (source-only kit; no shipped victim exe
  in corpus) — `identified: true`, `exit 0`, built: true; identified via
  **5 anchors** (Luna-Logged- + Created By Smug + avatar hash + Luna
  Logger + Smug246/luna-injection, score 15) ⇒ `unbuilt_stub` with the
  full **20-key `__CONFIG__` dict parsed** (webhook=None placeholder, 19
  boolean toggles) + 3 kit IOCs (injection URL, avatar, ipify).
* **PyInstaller victim path validated on a synthetic CArchive fixture**
  (luna entry member; injected webhook + pingtype recovered; 20 config
  key constants present) ⇒ `built_sample`.
* **Negative controls:** kry `babababa.py` (only the shared
  `dQw4w9WgXcQ` lineage marker) and muck `muck-stealer.py` → not
  identified, `exit 0`. `builder.pyw` has no family anchors (GUI title
  only) — identification is stub-side.
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No built sample in corpus** — the PyInstaller extraction vector is
   format-proven, not byte-proven; BlankOBF-wrapped builds need
   marshal/lzma/b64 layer unwrapping that was never exercised on real
   bytes.
2. **Heaviest demotion set of the batch:** because Berserk Grabber kept
   the Luna brand strings, this suite cannot separate Luna from Berserk at
   weight 2 alone — a Luna/Berserk sample scoring only 2-of-6 shared
   anchors is ambiguous between the two families (the Berserk suite
   carries the differentiators).
3. **Builder-side blindness:** `builder.pyw` carries no family anchors;
   the builder GUI alone is not identifiable as Luna.
4. **Shared Python-grabber lineage:** `iterations_iv`/`iterations_key`,
   `dQw4w9WgXcQ`, `discord.com/api/v9/users/@me`, `%WEBHOOK%`,
   `dd_setup.txt` etc. are shared across the Python grabber generation
   (berserk/viro/hawkish-eyes/hazard) — lineage markers only.
5. **v10 tag not verified:** Luna strips the AES-GCM tag `[:-16]` without
   verify — the extractor inherits the same semantics and cannot detect
   tampered ciphertext.
6. **Rose-stealer credit overlap:** the `Smug246` string also appears in
   the rose-stealer README (credits/derivative) — not exclusive.
