# Hazard Token Grabber v2 — family reference

Hazard Token Grabber v2 is a **Python 3.10 Discord token grabber** —
Rdimo's "Hazard Token Grabber" carried through a fork/repost chain
(`gumbobr0t` / `zappelig` / `S1LKT0UCH`), shipped as a single-file
`hazard.py` stub plus an interactive CLI builder that wraps it into a
PyInstaller onefile `--noconsole` EXE. The operator config is a plain
Python dict at the top of the stub whose `webhook` value is the literal
placeholder `WEBHOOK_URL`, substituted by a bare
`data.replace("WEBHOOK_URL", webhook)` — **no crypto anywhere**. The
Discord injection payload is fetched live from the successor project
DamagingRose/Rose-Injector. The extractor recovers the webhook, the five
feature toggles and the 30-name process blacklist from either the source
dict or the pyc marshal stream inside a shipped exe.

## 1. Family overview

* **Lineage:** fork/repost of Rdimo's "Hazard Token Grabber" (README
  credits "Credits to Rdimo"); this copy credits the re-poster chain
  `gumbobr0t` / `zappelig` / `S1LKT0UCH` — taunt strings and the repo
  URL in the source point at
  `github.com/S1LKT0UCH/Hazard-Token-Grabber-v2`. The README marks the
  project **discontinued in favor of DamagingRose/Rose-Injector**, whose
  injection payload this stub fetches live.
* **Language/runtime:** Python 3.10, single-file script (`hazard.py`),
  shipped as a **PyInstaller onefile, noconsole** EXE with icon
  `icons/exe.ico`. No packer beyond PyInstaller itself.
* **Actor hints:** S1LKT0UCH taunt key `"S1LKT0UCH just raped your
  token-protector shit LMAOOOO https://discord.gg/HfwtKBEFAJ"`; Discord
  contact `1075072806892621874`; community `discord.gg/59EbJfEFpk`
  (README).
* **Components inventory** (source-only kit — no binaries shipped in the
  corpus; under
  `work/x/source-codes/hazard-v2-zip/Hazard-Token-Grabber-v2-main/`):

| component | path | size | sha256 |
|---|---|---|---|
| stub source | `tools/src/hazard.py` | 32 923 | `18d6331f005190bb73bbc2ce1c85e141157e50fd695365ac7c782e009707f222` |
| builder | `tools/builder.py` | 3 867 | `b16a9fe42f21b280594eb2ce360eeb921ada017ce6cd6684c6ce9f957342c157` |
| readme | `README.md` | 4 994 | — |
| launcher | `start.bat` | 96 | — |
| icon (stub) | `tools/icons/exe.ico` | 119 726 | — |
| icon (toast) | `tools/icons/hazard.ico` | 269 342 | — |
| deps list | `tools/requirements/requirements.txt` | 113 | — |

Builder = interactive CLI (`tools/builder.py`); stub = `hazard.py` (the
victim payload); no panel. Stub identifiers in a shipped EXE: module
`hazard` (→ `hazard.pyc` inside the PyInstaller PYZ), window title
`Hazard-Grabber Builder`.

## 2. Kit provenance

The kit arrived under
`work/x/source-codes/hazard-v2-zip/Hazard-Token-Grabber-v2-main/`
(Ultimate-Stealer-Collection provenance per the YARA suite header). It
is a public GitHub source kit: the README documents the upstream credit
chain and the Discord contacts, and the README itself announces the
project's discontinuation in favor of DamagingRose/Rose-Injector — the
upstream lineage being
Rdimo/Hazard-Token-Grabber → S1LKT0UCH/Gumbobr0t reposts →
DamagingRose/Rose-Injector (successor). The S1LKT0UCH taunt string
embedded in the stub doubles as a re-poster signature. Free source; no
sale threads; every deliverable below was re-derived by fresh static
analysis of the shipped source files.

## 3. Technical analysis

### Builder ↔ stub coupling (verified)

`tools/builder.py:12-27, 77-90`:

1. Read `src/hazard.py`; `data.replace("WEBHOOK_URL", user_webhook)`
   (line 23) — plain string substitution, **no crypto**.
2. Write back; run `pyinstaller --noconsole --onefile -n <name> -i
   icons/exe.ico src/hazard.py` (line 47).
3. Revert: `data.replace(user_webhook, "WEBHOOK_URL")` written back
   (line 81) — the source tree is restored after each build.

**Verified round-trip on the real `hazard.py`** (python check run in the
analysis): `replace("WEBHOOK_URL", webhook)` followed by the reverse
replace reproduces the original source **byte-identically** — output:
`VERIFIED: builder.py replace('WEBHOOK_URL', webhook) round-trip OK`.

### Config storage + format (exact)

* **Source kit:** Python dict literal `config = {...}` at the top of
  `tools/src/hazard.py`, lines 40–93. Fields:
  `webhook` (str — the placeholder `"WEBHOOK_URL"`), `kill_processes`
  (bool), `startup` (bool), `hide_self` (bool), `anti_debug` (bool),
  `auto_buy_nitro` (bool), `blackListedPrograms` (list of ~30 process
  names).
* **Shipped EXE:** the dict compiles into `hazard.pyc` inside the
  PyInstaller onefile `PYZ-00.pyz` archive (mirrored in the extracted
  `<name>.pyc` at the archive root). The webhook is a **plain ASCII
  string constant in the pyc marshal data** — no encryption anywhere.

### Crypto

* **Config crypto: none.** Plain string substitution only (verified
  above).
* Victim-data crypto (not config): AES-256-GCM Chrome/Edge credential
  decrypt (`Crypto.Cipher.AES`, `iv = buff[3:15]`,
  `payload = buff[15:]`, strip the trailing 16 tag bytes) and the master
  key via `CryptUnprotectData` after stripping the 5-byte `DPAPI` prefix
  of the base64 `os_crypt.encrypted_key` — standard, not
  family-specific.

### Notable behaviors

* Discord injection payload **fetched live** from
  `raw.githubusercontent.com/DamagingRose/Rose-Injector/main/injection/`
  with the `auto_buy__TRUE__`/`auto_buy__FALSE__` variants (auto-nitro
  purchase interception).
* BetterDiscord anti-exfil tamper (`Rdmo1TheGoat` replace string, L331).
* Loot zip naming `Hazard-v2-[<victim>].zip`; exfil embed author
  `Just ran Hazard Token Grabber-v2`; credit footer `🌟・Grabber By Rdimo`
  (UTF-8 emoji bytes `f0 9f 8c 9f e3 83 bb` precede the ASCII credit).
* Geo via `https://ipinfo.io/json`; Discord CDN avatar/author images for
  the loot embed.

## 4. YARA suite — `rules/hazardv2_suite.yar`

One rule, `meta.family = "Hazard Token Grabber v2"`, dated 2026-12-15,
TLP AMBER.

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `HazardV2_Suite` | 2 | medium | 2-of-6 combined supporting anchors |

Anchor table (anchor → context → post-demotion weight):

| anchor | context | weight |
|---|---|---|
| `Hazard_Token_Grabber_V2` | class name, hazard.py L196 — survives as pyc code name | 1 (demoted from 3) |
| `Just ran Hazard Token Grabber-v2` | exfil embed author, L585 | 1 (demoted from 3) |
| `Grabber By Rdimo` (UTF-8-emoji prefixed) | loot-file header/footer + embed footer, L543/546/632 | 1 (demoted from 3) |
| `Rdmo1TheGoat` | BetterDiscord asar anti-exfil replace, L331 | 2 (demoted from standalone) |
| `auto_buy__TRUE__injection.js` | Rose-Injector fetch path, L147 | 2 (demoted) |
| `Hazard-v2-[` | loot zip name prefix, L563 | 2 (demoted) |
| `dQw4w9WgXcQ` | encrypted-token regex, L206 | 1 (never exclusive) |
| `WEBHOOK_URL` | builder placeholder | 1 (never exclusive) |

**Lineage notes (why every anchor is supporting-only):** per
`work/demotion_log.json`, hazard-v2 had **twelve anchors demoted** —
`%WEBHOOK%`, `Grabber By Rdimo`, `Hazard-v2-[`,
`Hazard_Token_Grabber_V2`, `Just ran Hazard Token Grabber-v2`,
`Rdmo1TheGoat`, `WEBHOOK_URL`, `auto_buy__TRUE__injection.js`,
`dQw4w9WgXcQ` (and its `:` variant), `discord.com/api/v9/users/@me` and
`iterations_iv` — after cross-family fires in the v0.3 FP matrix. The
generic ones are demonstrably shared: `dQw4w9WgXcQ` is present in the
kematianc2/kayzo/kry/krysa corpora; `WEBHOOK_URL` is the standard
Python-kit placeholder convention; `discord.com/api/v9/users/@me`,
`iterations_iv` and `%WEBHOOK%` belong to the Luna/Berserk/VIRO
Discord-injection idiom that pervades the corpus (the same constants
were likewise demoted from the luna and berserk suites). Consequently no
single Hazard anchor is allowed to identify alone — the shipped rule
requires **2-of-6 at weight 2 / medium confidence**, and the suite
header records the demoted set explicitly ("NOT family-exclusive …
never identify alone"). In the post-demotion FP matrix,
`HazardV2_Suite` fires only on the kit's own `hazard.py`; the one
inbound cross-fire on that file is `Empyrean_Suite_Support` (weight 1,
2-of-5) — an expected echo of the shared `WEBHOOK_URL` placeholder
idiom, not a Hazard FP.

## 5. Extractor — `toolsrc/hazardv2extractor/`

Go, stdlib + the shared `grabberkit` envelope. Contract: `argv[1]` =
sample path; `[HazardV2]` progress lines;
`HazardV2_extractor_output.json` in the CWD announced with
`KSEXTRACT:JSONFILE:<path>`; exit 0 = ran to completion (even when not
family); static only, never executed, no network.

* **Identification gate:** anchor score ≥ 3 **and** at least one
  family-unique anchor hit (the six kit-specific strings;
  `dQw4w9WgXcQ` / `WEBHOOK_URL` are flagged non-unique and never
  identify). The extractor keeps the pre-demption per-anchor weights
  (3/2) internally for scoring, but no single generic marker can pass the
  gate.
* **Legs / variants:**
  * `unbuilt_stub` — source `hazard.py` with the config dict intact
    (`webhook` = `WEBHOOK_URL` placeholder; toggles parsed from the
    dict; `blackListedPrograms` counted).
  * `built_sample` — source with a real webhook (regex
    `https://discord(app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+`) or the
    PyInstaller leg: locate the `MEI` cookie, extract the `hazard`
    member pyc, walk its **marshal constant stream**
    (BUILD_CONST_KEY_MAP layout, interned-key flag `0x80` cleared) and
    reassemble the config dict — webhook value, five booleans, the
    process list; whole-file webhook regex as fallback when the archive
    leg is unavailable.
  * `builder` — `tools/builder.py`; `kit-artifact` — other kit files.
* **IOC harvesting:** URLs matching the three stub host patterns
  (`raw.githubusercontent.com/DamagingRose/`, `ipinfo.io/`,
  `cdn.discordapp.com/attachments/`), routed into the shared IOC buckets.
* **JSON output shape:** shared `grabberkit.Report` envelope — `tool,
  version, input{path,size,sha256}, family, identified, variant,
  components[], config{webhook, kill_processes, startup, hide_self,
  anti_debug, auto_buy_nitro, blackListedPrograms}, config_notes,
  crypto[], iocs{discord_webhooks[], gates[], other[]…}, artifacts[],
  notes`.

## 6. IOCs

Live infrastructure referenced by the stub source (present in every
build; fetched at runtime):

| kind | value | source |
|---|---|---|
| payload-fetch URL | `https://raw.githubusercontent.com/DamagingRose/Rose-Injector/main/injection/auto_buy__TRUE__injection.js` | `hazard.py` L147 |
| payload-fetch URL | `https://raw.githubusercontent.com/DamagingRose/Rose-Injector/main/injection/auto_buy__FALSE__injection.js` | `hazard.py` L149 |
| geo API | `https://ipinfo.io/json` | `hazard.py` L553 |
| avatar CDN | `https://cdn.discordapp.com/attachments/1018946825585168446/1031609195256090624/e1jWmMP.webp` | `hazard.py` L581 |
| author icon CDN | `https://cdn.discordapp.com/attachments/1018946825585168446/1031610712377802783/200w.gif` | `hazard.py` L587 |
| repo credit | `https://github.com/S1LKT0UCH/Hazard-Token-Grabber-v2` | `hazard.py` L543/586/632 |

No webhook/token IOC is live in the shipped corpus — the kit is
source-only with the placeholder intact; any real build gets the
per-buyer webhook.

## 7. Validation record

From `work/validations/hazard-v2.json`:

* **Target:** the real `tools/src/hazard.py` — exit 0, `identified:
  true` via 7 anchors (score 19) → `unbuilt_stub` with the full 7-key
  config dict parsed (`webhook` = `WEBHOOK_URL` placeholder, five
  toggles `True`, `blackListedPrograms` = 30 process names) + the 5 kit
  IOC URLs.
* **Positive control (victim path):** a **synthetic CArchive fixture**
  (`work/fix/hazard-v2/hazard_pyi_fixture.exe`, pyc compiled from a
  webhook-substituted copy of `hazard.py` per the `builder.py:23`
  vector) → identified `built_sample`, webhook IOC + full config dict
  recovered from the marshal const stream. `builder.py` → `builder`
  variant.
* **Negative controls:** kry `babababa.py` and kematian
  `wallets_windows.go` — not identified, exit 0.
* **Build checks:** `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No shipped EXE in the corpus:** the "extract pyc from PYZ and walk
   consts" leg is documented from the builder's own pyinstaller
   invocation and validated on the synthetic fixture, not executed on a
   real build; the whole-file string fallback covers it in practice.
2. **PyInstaller version drift:** `pyinstaller>=5.0` is only pinned as a
   floor in requirements — per-build pyc magic varies; the extractor
   therefore regex-scans the whole file rather than trusting a fixed
   magic.
3. **Second-order config channel:** the `%WEBHOOK%` placeholder inside
   the live-fetched Rose-Injector JS is not on disk — the stub re-patches
   it at runtime, so a victim-side `index.js` is the artifact that would
   carry the operator webhook twice-removed.
4. **Post-demotion identification ceiling:** with all identity anchors
   demoted to supporting, a Hazard build that strips the six kit strings
   scores nothing — such a sample would be attributed to the
   Rose-Injector/Hazard *lineage* at best. The 2-of-6 rule is a
   compromise between coverage and the cross-family fires recorded in
   the demotion log.
5. **Attribution overlap with Rose-Injector users:** because the
   injection payload is fetched live from the successor project, the
   `auto_buy__TRUE__injection.js` anchor is shared with any kit that
   fetches Rose-Injector payloads — it is a lineage marker, one reason
   it was demoted.
