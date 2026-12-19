# Berserk Grabber — family reference

Berserk Grabber (v1.1) is a **pure-Python Discord-token/browser grabber
kit** (BenzoXdev, self-updater pulls from `github.com/BenzoXdev/
Berserk-Grabber`) with a Tkinter/customTkinter builder (`builder.pyw`,
French UI strings) and a single-file Python payload (`Berserk.py`, 91 KB).
It is a **Luna-Grabber-lineage derivative** — the stub still carries
Luna-era markers (`Luna Grabber | Created By Smug` lineage strings,
`%WEBHOOK%`, `dd_setup.txt`, `dQw4w9WgXcQ`) that cross-fire on the Luna /
Hazard / Viro corpora and were therefore demoted to supporting-only. Victim
config is a **plaintext Python dict `__CONFIG__` (28 fields) at the top of
the generated `.py`** — no encryption at all: the webhook is plaintext and
`bound_exe` is single-layer base64. Builds compile via PyInstaller onefile
(`--noupx`) or cxfreeze or ship raw, with optional BlankOBF marshal/base64
obfuscation and `\x00` junk-pumping. The Discord injection payload is
fetched at runtime from the Mimar5513R repo. The KillStealers extractor
parses the `__CONFIG__` dict with the builder's own regex, recovers the
webhook/bound PE and all toggles.

## 1. Family overview

* **Name / version:** Berserk Grabber v1.1 (`tools/update.py`).
* **Language / runtime:** Python — builder customTkinter GUI; victim
  PyInstaller onefile (or cxfreeze / raw `.py`).
* **Lineage:** Luna-Grabber derivative (Smug lineage; the demotion log
  records the shared Luna-era anchors — see §4); BlankOBF is a *public*
  obfuscator — never attributable alone.
* **Kit actor:** BenzoXdev (self-updater repo); injector repo Mimar5513R;
  French UI strings in the builder ("Compilation PyInstaller en cours").
* **Packer/obfuscation:** none by default; optional BlankOBF
  (marshal+base64 chains), PyInstaller `--onefile --clean --noconsole
  --noupx`, junk-pumping (append N MB of `\x00`).
* **Exfil:** Discord webhook (plaintext `webhook` field; validated
  `startswith https://discord.com/api/webhooks/` and len>50 —
  `Berserk.py:93`); exfil zip named `Berserk-Logged-{username}.zip` in
  `%LOCALAPPDATA%`.
* **Components:** builder + stub (source); no panel; **no compiled victim
  in the corpus**.

Components (corpus `work/x/source-codes/berserk-grabber-zip/
Berserk-Grabber-main/`):

| Role | Path | Size | sha256 |
|---|---|---|---|
| Stub/payload source | `Berserk.py` | 91 245 | `c8451433c23eb07fc4b0dca31702a145f744c3887bedbe1371623188bd762ea5` |
| Builder GUI | `builder.pyw` | 46 500 | `1e5c510ed4087b093bad0dcb17f52f83f540a9306ad18a1691cb0938ef0c9114` |
| Obfuscator (BlankOBF-derived) | `tools/obfuscation.py` | — | `80edeb1b30156c05ed940f2e9360d3334817ddf71c74e139e70b39a34b2027dd` |
| Self-updater | `tools/update.py` | — | `42ddb75cd940a34797cc5085bcda57eeed63b7fa975a57e71acdede1f8fa9f1c` |
| Helpers | `run.bat` / `setup.bat` / `requirements.txt` | — | `549304f2…` / `5a280ebc…` / `8be7e586…` |

Requirements: psutil, cryptography, requests, pypiwin32, wmi,
requests-toolbelt, colorama; `setup.bat` installs Python 3.11 + requirements
and runs the updater.

## 2. Kit provenance

Ultimate-Stealer-Collection batch: a source-only ZIP
(`berserk-grabber-zip/Berserk-Grabber-main/`, GitHub-mirror layout). No
README in the zip — kit identity comes from the builder window title
"Berserk Grabber Builder" and the updater repo `BenzoXdev/Berserk-Grabber`
(v1.1). The injection payload is fetched at runtime from
`github.com/Mimar5513R/discord-injection` (quoted statically in every
shipped stub). The corpus is source-only: no compiled victim exists, so all
verification ran on the real source bytes (the builder's own config regex
executed against `Berserk.py`, the embedded base64 blob decoded). No
kit-authored YARA/writeup/extractor existed — deliverables re-derived by
fresh static analysis. TLP:AMBER per the suite header.

## 3. Technical analysis

### Config storage — plaintext `__CONFIG__` dict (no encryption)

The victim config is a plaintext Python dict literal at the top of the
generated `.py` (`Berserk.py:31`). The builder does exactly
(`builder.pyw:538`):

```python
config_regex = r"__CONFIG__\s*=\s*{(.*?)}"
code = code.replace(config, f"__CONFIG__ = {repr(copy_dict)}")
```

then compiles via `python -m PyInstaller --onefile --clean --noconsole
--noupx --distpath=./ --hidden-import …` (or cxfreeze, or ships raw `.py`).
28 fields (order verified by running the builder's own regex on real
bytes): `webhook, ping, pingtype, error, startup, defender,
block_av_sites, systeminfo, backupcodes, browser, roblox, obfuscation,
injection, minecraft, wifi, killprotector, antidebug_vm, discord,
anti_spam, self_destruct, crypto, autofills, common_files, mutex,
uac_bypass, growtopia, bound_exe, bound_run_startup`.
`bound_exe` = **base64 of the bound/bundled PE** (`builder.pyw:551`),
decoded and dropped at runtime (`Berserk.py:355`).

### Crypto

* **No config encryption at all** — webhook stored plaintext in
  `__CONFIG__`.
* Verified decode on real bytes (`work/analysis/_w3d/`):
  `Berserk.py:422` embeds
  `b64decode(b'cG93ZXJzaGVsbC5leGUgU2V0LU1wUHJlZmVyZW5jZS…')` (928 b64
  chars) → 696 decoded bytes beginning
  `powershell.exe Set-MpPreference -DisableIntrusionPreventionSystem $true
  -DisableIOAVProtection $true -DisableRealtimeMon…` — the Defender-disable
  command; proves the single-layer base64 storage used for `bound_exe` too.
* Browser credential decryption: standard Chrome v10 AES-256-GCM
  (`iv=buff[3:15]`, payload `buff[15:]`, strip last 16 B tag) with
  DPAPI-wrapped master key (`class Browsers`, `decrypt_val`);
  `CryptUnprotectData` for Windows/Edge legacy — no kit-specific keys.
* Obfuscation (optional, BlankOBF): `marshal.dumps(compile(src))` + layered
  base64/getattr chains — public tool, not unique.

### Notable behaviors

Defender disable via the embedded PowerShell blob (`defender` toggle);
anti-VM HWID blacklist (`blackListedHWIDS` — list *contents* are shared
skid lists, never used as anchors); anti-spam timestamp file
`dd_setup.txt` in `%TEMP%`; anti-debug/VM (`antidebug_vm`), killprotector,
self-destruct, UAC bypass, startup, block-AV-sites, growtopia/minecraft/
roblox targeting, crypto-wallet grabbing, Discord injection (fetched from
Mimar5513R), IP check via `https://api.ipify.org`.

## 4. YARA suite — `rules/berserkgrabber_suite.yar`

Two rules (v1.0, 2026-12-15, TLP:AMBER); neither is PE-guarded (source-form
artifacts must match):

| Rule | Weight | Anchors | Condition |
|---|---|---|---|
| `BerserkGrabber_Suite` | 3 | `$a1 "Berserk-Logged-"` (exfil zip prefix — survives into compiled victims) | present |
| `BerserkGrabber_Suite_Support` | 1 | `cG93ZXJzaGVsbC5leGUgU2V0LU1wUHJlZmVyZW5jZS`, `Mimar5513R`, `dd_setup.txt`, `updated_dictionary`, `Berserk Grabber Builder`, `__CONFIG__`, `blackListedHWIDS`, `BenzoXdev/Berserk-Grabber` | 2 of 8 |

Anchor table (from `work/analysis/berserk-grabber/anchors.json`):

| Anchor | Context | Weight | Exclusivity |
|---|---|---|---|
| `Berserk-Logged-` | exfil zip prefix (`Berserk.py` ×3) | 3 | unique — the only w3 |
| `cG93ZXJzaGVsbC5leGUgU2V0LU1wUHJlZmVyZW5jZS` | Defender-disable b64 prefix (928 b64 chars) | 1 | **demoted — cross-fires in the FP matrix** |
| `Mimar5513R` | injection fetch URL repo path | 1 | **demoted — cross-fires** (also an IOC) |
| `dd_setup.txt` | anti-spam timestamp file | 2 unique / demoted | support rule |
| `updated_dictionary` | builder staging dict (×10) | 2 | unique (builder-side) |
| `Berserk Grabber Builder` | builder window title | 2 | unique |
| `__CONFIG__` | config dict marker (33 refs) | 2 | common across Python kits — never alone |
| `blackListedHWIDS` | anti-VM attr (contents shared skid lists) | 1 | name-only |
| `BenzoXdev/Berserk-Grabber` | self-updater repo | 2 | unique (IOC) |

**Lineage notes (Luna-Grabber family tree):** `work/demotion_log.json`
records **17 demoted berserk anchors** — `%WEBHOOK%`, `Luna Grabber |
Created By Smug`, `Luna Logger`, `Luna-Logged-`, `Mimar5513R`,
`__CONFIG__`, `a_0949440b832bda90a3b95dc43feb9fb7.gif?`, `blackListedHWIDS`,
`cG93ZXJzaGVsbC5leGUgU2V0LU1wUHJlZmVyZW5jZS`, `dQw4w9WgXcQ`,
`dQw4w9WgXcQ:`, `dd_setup.txt`, `discord.com/api/v9/users/@me`,
`github.com/benzoXdev/oxil/`, `https://is.gd/pSMzx0`,
`https://raw.githubusercontent.com/Mimar`, `https://raw.githubusercontent.
com/Smug2`, `iterations_iv` — i.e. Berserk retains Luna/Smug-lineage strings
that fire on the Luna, oxil and Smug-referencing corpora. The FP matrix
shows the residual cost: `BerserkGrabber_Suite_Support` fires on
**luna-grabber** (`builder.pyw`, `luna.py`) and **viro-stealer**
(`builder.py`) — expected lineage overlaps, not FPs of the identifying
rule, which fires only on Berserk's own corpus (`.gitignore`, `Berserk.py`,
`README.md`). Other suites firing *into* the Berserk corpus (recorded in
`work/fp_matrix.json`): `Empyrean_Suite_Support` + generic
`META_WALLET_EXTENSION_HUNT` on `Berserk.py` — both generic wallet-list
rules, not family attributions.

## 5. Extractor — `toolsrc/berserkgrabberextractor`

KillStealers extractor contract: `argv[1]` = sample path;
`[BerserkGrabber]` progress lines; `BerserkGrabber_extractor_output.json`
in the CWD announced via `KSEXTRACT:JSONFILE:<path>`; exit 0 = ran to
completion (even when `identified:false`), non-zero only for operational
failures.

Identification gates: family-specific anchors only — weight-3
`Berserk-Logged-` / `Mimar5513R` / the Defender b64 prefix, or weight-2
unique markers; **`__CONFIG__` alone never identifies** (common across
Python grabber kits), nor do generic HWID-blacklist contents. Input
classes:

1. **Stub/builder `.py` source:** anchor scan; the `__CONFIG__` dict is
   parsed with the builder's own regex `__CONFIG__\s*=\s*\{(.*?)\}`
   (DOTALL) + `ast.literal_eval`-equivalent parsing.
2. **PyInstaller onefile victim exe:** CArchive constants scan — the dict
   keys/values live as marshalled string constants of the main script,
   paired by adjacency; `webhook` recovered plaintext, `bound_exe`
   base64-decoded to a PE artifact; BlankOBF layering (dense base64 +
   `getattr`/`__import__` chains) unlayered best-effort.
3. **Non-matching files:** identify nothing, exit 0.

JSON output shape: shared `grabberkit.Report` — `tool, version,
input{path,size,sha256}, family, identified, components[],
config{fields — all 28 keys}, iocs{gates, other}, artifacts[] (bound PE),
notes`. Static parsing only; no execution; no network; no writes outside
the CWD JSON.

## 6. IOCs

| IOC | Kind | Source |
|---|---|---|
| `https://raw.githubusercontent.com/Mimar5513R/discord-injection/refs/heads/main/injection.js` | runtime-fetched Discord injection (quoted statically in every shipped stub) | `Berserk.py:1643` |
| `https://github.com/BenzoXdev/Berserk-Grabber/archive/refs/heads/main.zip` + raw update URL | self-updater source | `tools/update.py` |
| `https://api.ipify.org` | IP check for blacklist comparison | `Berserk.py` |
| `Berserk-Logged-<user>.zip` in `%LOCALAPPDATA%` | exfil artifact name | `Berserk.py` |
| `dd_setup.txt` in `%TEMP%` | anti-spam timestamp file | `Berserk.py` |
| Embedded `powershell.exe Set-MpPreference -DisableIntrusionPreventionSystem $true …` (696 B decoded) | Defender-disable command | `Berserk.py:422` |

No live webhook in the corpus (default `'None'`; builder-only). Per-build
operator-controlled values (do not block-list blanks): `webhook`, `mutex`,
`bound_exe`, all 25 module toggles.

## 7. Validation record

From `work/validations/berserk-grabber.json` (target
`work/x/source-codes/berserk-grabber-zip/Berserk-Grabber-main/Berserk.py`):

* **Result:** exit 0, `identified: true` (stub anchors: `Berserk-Logged-`,
  `Mimar5513R`, Defender b64 prefix, `dd_setup.txt`; score 14); all 28
  config keys recovered by running the builder's own regex; IOC gates
  (Mimar5513R injection URL, `api.ipify.org`) and the decoded
  Defender-disable blob (696 B) reported.
* **Builder path:** `builder.pyw` identified as the builder variant.
* **Victim path:** PyInstaller victim vector validated with a synthetic
  CArchive fixture — webhook recovered, `bound_exe` decoded to a PE.
* **Negative controls:** `cstealer.py` and blackcap `builder.py` fed to the
  extractor — correctly **not** identified.
* `built: true`.

## 8. Limitations & known gaps

1. **Source-only corpus** — the PyInstaller extraction path is validated
   against a synthetic CArchive fixture, not real kit output; the config
   regex itself *was* verified against the real template bytes.
2. **BlankOBF is a public tool** — an obfuscated build only *implies* the
   kit may be Berserk; attribution must combine with the `__CONFIG__`
   shape and unique anchors.
3. **Lineage ceiling:** because the Luna-era anchors are demoted, a
   Berserk build that renames the exfil zip prefix (`Berserk-Logged-`) and
   strips the Mimar injection URL / Defender blob would identify as
   generic Luna-lineage, not Berserk.
4. **Builder-file hash caveat:** the `builder.pyw` sha256 in the inventory
   is from the verify run — treat as indicative.
5. The `README.md` fires the identifying rule (mentions
   `Berserk-Logged-`); text-form hits are expected and harmless but mean
   YARA alone cannot distinguish kit docs from live samples.
