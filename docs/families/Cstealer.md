# CStealer — family reference

CStealer is an **open-source Python 3 Discord-centric stealer** (GitHub
"CStealer-main", MIT-style repo) with browser/crypto-wallet/app grabbing,
Discord injection and a leetspeak identifier style
(`G371P`, `Z1PF01D3r`, `G37D474`, `D3CrYP7V41U3`, `L04DUr118`,
`G108411NF0`, `injeCTmED0cT0r_cont`) that is a source-level family
signature in itself. The customtkinter builder ("CStealer Builder ~
Version 1.3") POSTs the operator's Discord webhook to the
**stealer.to webhook-protection service** (`/create`), receives a
`protected_url`, line-replaces the module-level global
`h00k = "https://stealer.to/post?uniqueid=eee7b6f6"` in `cstealer.py` and
runs PyInstaller `--noconsole --onefile`. There is no config crypto — in a
shipped exe the protected URL is a marshalled string constant of the main
script inside the PyInstaller CArchive. All secondary config (embed names,
footer, wordlist, Discord-injection JS) is fetched at **runtime from
rentry.co pastes**. Author contacts: t.me/creal_stealer (README) and
t.me/cstealerr (builder popup), assets on Turkish image host
i.hizliresim.com — Turkish authoring-community hints. The extractor
identifies source and PyInstaller builds and recovers the `h00k` C2 plus
the rentry runtime-config URL set.

## 1. Family overview

* **Lineage**: open-source skidded Python stealer; not FUD by the author's
  own admission ("Builded file won't be undetected (FUD). You can get FUD
  from Telegram channel").
* **Versions covered**: builder "Version 1.3"; older versions' format
  compatibility unknown.
* **Language/runtime**: Python 3; builder = customtkinter GUI
  (`builder.pyw`, 87 lines); shipped builds = PyInstaller
  `--noconsole --onefile`.
* **Packer**: none beyond PyInstaller; FUD sold separately via the
  author's Telegram.
* **Distinctive style**: leetspeak identifiers throughout the source —
  `G371P, Z1PF01D3r, G37D474, D3CrYP7V41U3, L04DUr118, G108411NF0,
  TrU57, G37C0D35, r3F0rM47, inj3c710n`.
* **Components inventory** (source-only corpus
  `work/x/source-codes/cstealer-zip/CStealer-main/CStealer-main/`):

| component | path | size/lines | sha256 |
|---|---|---|---|
| stub source | `cstealer.py` | 1 276 lines, 53 functions | `6e5ea6bb4da3cb0f22465233f07c49551831d314699a58f15d902fcf3f434192` |
| builder | `builder.pyw` | 87 lines | `a626174ac73284b6b85063c648f177adedf7b55e05bda6b14194665a68713ed1` |
| README | `README.md` | — | `373fd111c6a155a48cdd61b62b3913fd7ca8663504941c49412f6d2389fcbe87` |
| install/reqs | `install.bat`, `requirements.txt` (requests, pycryptodome, pyinstaller, customtkinter, wmi) | — | — |
| assets | `CStealer_assets/img/*` (logo.ico, screenshots) | — | — |

No shipped victim binary in corpus.

## 2. Kit provenance

Ultimate-Stealer-Collection source-codes entry: the GitHub-style repo
(source + builder + README + install.bat + requirements). README feature
list: Discord info incl. Nitro/badges/billing/HQ friends/gift codes; browser
data; crypto extensions+softwares; Steam/Riot/Telegram; Discord injection;
file stealer; VT sandbox check. Author contact channels:
**t.me/creal_stealer** (README) and **t.me/cstealerr** (builder popup);
assets hosted on `i.hizliresim.com` (Turkish image host). No authored
YARA/writeup/extractor — anchors and the two extractor paths (source text
+ PyInstaller CArchive) were re-derived by fresh static analysis;
`cstealer.py:118` template read verified in real bytes.

## 3. Technical analysis

### Builder ↔ stub coupling (builder.pyw:21-53)

The builder takes the operator's Discord webhook, POSTs it to
**`https://stealer.to/create`** (`data={"webhook": webhook}`) and receives
a JSON `protected_url` (stealer.to = webhook-protection/proxy service). It
then rewrites the single line in `cstealer.py`:

```
h00k = "https://stealer.to/post?uniqueid=eee7b6f6"   (template value; the line starting 'h00k =')
```

to `h00k = "<protected_url>"` (line-wise replacement, builder.pyw:24-36),
then runs `pyinstaller cstealer.py --noconsole --onefile [--icon=...]`.

### Config storage

**In a shipped exe**: the C2 (protected webhook URL) is the Python global
`h00k` — a string constant inside the marshalled code object of
`cstealer.py` (main script) in the PyInstaller onefile archive
(CArchive → PYZ; **not plaintext in the raw file**). All other "config" is
fetched at runtime from the remote paste service **rentry.co**
(cstealer.py:102-119):

* `cname = https://rentry.co/u4tup/raw` (webhook display name)
* `smallcname = https://rentry.co/5crcu/raw` (short name →
  `username: f"{cname} | t.me/{smallcname}r"`)
* `footerc = https://rentry.co/dfghg/raw` (embed footer)
* `words = https://rentry.co/5uu99/raw` (wordlist)
* `inj3c710n_url = https://rentry.co/discord-injection/raw`
  (Discord-injection JS, `%WEBHOOK%` replaced with `h00k`, written to
  Discord `index.js` — cstealer.py:204-232)

Hardcoded template default: `h00k =
"https://stealer.to/post?uniqueid=eee7b6f6"` (cstealer.py:118).

### Exfil format

Discord webhook embeds (`dumps(data)` with
`username: f"{cname} | t.me/{smallcname}r"`, avatar
`https://media.discordapp.net/attachments/1111364024408494140/1111364181032177766/cs.png`)
POSTed to `h00k` with 8 retries (`L04DUr118`).

### Crypto

| purpose | algorithm | key | verification |
|---|---|---|---|
| config | none — plain string constant `h00k` | n/a | template value verified at cstealer.py:118 |
| browser values | AES-GCM (v10/v11): `iv=buff[3:15]`, payload `buff[15:]`, tag stripped `[:-16]` (cstealer.py:158-168) via `Crypto.Cipher.AES` | DPAPI master key (`CryptUnprotectData` via crypt32, cstealer.py:148-156) | code-level (standard Chromium v10) |
| webhook protection | stealer.to service (server-side) | n/a | builder chain documented |

No config-layer crypto. The stub self-installs pycryptodome at runtime if
missing (cstealer.py:31-39).

### Notable behaviors

Discord injection (rentry-served JS, `%WEBHOOK%` substitution into Discord
`index.js`); IP blacklist set literal (VT/sandbox list, cstealer.py:75);
geo via geolocation-db.com / api.ipify.org / checkip.amazonaws.com; VT
sandbox check; file stealer; browser + crypto-extension + Steam/Riot/
Telegram grabbing.

## 4. YARA suite — `rules/cstealer_suite.yar`

Two rules:

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `Cstealer_Suite` | 3 | high | `stealer.to` ∨ `L04DUr118` ∨ `G108411NF0` ∨ the cs.png avatar URL (any-of) |
| `Cstealer_Suite_Support` | 1 | low | 2-of-4: `rentry.co/u4tup/raw`, `t.me/cstealerr`, `eee7b6f6`, `injeCTmED0cT0r_cont` |

Anchor table (analysis anchors.json):

| anchor | kind | context | weight |
|---|---|---|---|
| `stealer.to` | string | webhook-protection C2 service (create/post endpoints) — builder POST + stub exfil base | 3 |
| `L04DUr118` | string | leet-named uploader function | 3 |
| `G108411NF0` (leet name set incl. `D3CrYP7V41U3`, `Z1PF01D3r`, `G37D474`, `G371P`, `TrU47`, `G37C0D35`, `r3F0rM47`) | string | source-side signature set | 3 |
| `https://media.discordapp.net/attachments/1111364024408494140/1111364181032177766/cs.png` | string | webhook avatar_url constant in embed payloads — survives into shipped pyc constants | 3 |
| `rentry.co/u4tup/raw` (+ `5crcu`/`dfghg`/`5uu99`) | string | remote config pastes | 2 |
| `t.me/cstealerr` / `t.me/creal_stealer` | string | TG channels | 2 |
| `eee7b6f6` | string | template stealer.to uniqueid (author's demo account) | 2 |
| `injeCTmED0cT0r_cont` | string | leet injection variable | 2 |

**Lineage notes.** `work/demotion_log.json` has **no cstealer entry** — no
anchors demoted. One anchor was excluded outright during analysis:
`dQw4w9WgXcQ` is present in cstealer.py but also in blank-grabber and
generic stealers, so it is never used. The FP matrix records the suite
firing only on the family's own two files (`cstealer.py`,
`builder.pyw`) — zero outgoing cross-family fires. Incoming cross-family
hits on *our* source (other suites, for the orchestrator):
`Empyrean_Suite_Support` and `MuckStealer_Suite_Support` fire on
`cstealer.py`, plus the generic `META_WALLET_EXTENSION_HUNT` — expected
shared Python-stealer machinery (wallet-extension lists / Discord token
handling) between CStealer and the Empyrean/Muck lineages, all at
support/weight-1 level. Explicitly not used as anchors: `rentry.co` alone
(generic paste host), IP-blacklist literals (shared lineage-wide),
`pyinstaller` markers alone.

## 5. Extractor — `toolsrc/cstealerextractor` (binary: `extractors/Cstealer`)

```
Usage:   extractors/Cstealer <sample-path>
Output:  [CStealer] progress lines on stdout
         CStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib (`encoding/binary`) + `toolsrc/grabberkit` (incl. PyInstaller
CArchive/PYZ readers and marshalled-constant string lifters). Static parse
only, never executed, no network, no writes outside the CWD JSON artifact.
Dispatch: PE with a PyInstaller CArchive → `handlePyInstaller`; otherwise
text → `handleSource`.

* **Identification gate**: anchor scoring over candidate strings (weights
  above); identified = weight-3 unique anchor present. Generic markers
  (`dQw4w9WgXcQ`, bare `rentry.co`, `pyinstaller`) are never used for ID.
  Miss → `identified:false`, exit 0.
* **Source path** (`handleSource`): regexes `h00k = "<url>"`,
  rentry-config URLs, avatar URL; variants: `builder` when the
  stealer.to/create chain is present (fields `build_chain`,
  `template_uniqueid = eee7b6f6`), `stub_source` otherwise; template
  `h00k` value (eee7b6f6) vs a real protected URL distinguishes
  unbuilt template from an operator-patched source copy.
* **PyInstaller path** (`handlePyInstaller`): robust CArchive locator
  (TOC directly before the cookie, 24- and 64-byte cookie layouts, works
  with an appended certificate); iterates CArchive entries and the PYZ
  (module data), lifting marshalled-constant strings + ASCII strings;
  scores anchors over the combined set; extracts:
  `h00k` (first `stealer.to/post?uniqueid=` constant — the operator's
  protected webhook, IOC), `remote_config` (first
  `https://rentry.co/…/raw`), `brand_avatar` (cs.png),
  `webhook_direct` (unprotected `discord.com/api/webhooks/…` shape, if an
  operator skipped stealer.to). Variant `built_sample`; config note when
  the `h00k` constant is not recovered (obfuscated build).
* Crypto: none — config is plaintext; webhook proxied via stealer.to
  server-side.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}],
config{fields{h00k,cname_paste,smallcname_paste,footer_paste,
wordlist_paste,injection_paste,brand_avatar,remote_config,webhook_direct,
build_chain,template_uniqueid}}, iocs{gates[],discord_webhooks[]}, notes`.
Variants ∈ {`builder`, `stub_source`, `built_sample`}.

Worked example — `cstealer.py` (validation target): identified via 10
anchors (score 27); `h00k` parsed (template `eee7b6f6`); all 5 rentry
runtime-config pastes + the brand avatar lifted as gate IOCs.

## 6. IOCs

No live operator webhook (source distribution); the template `h00k`
points at the author's stealer.to demo account `eee7b6f6` — a live-looking
uniqueid, treated as IOC:

| value | kind | source |
|---|---|---|
| `https://stealer.to/create` | webhook-protection service (builder POST) | `builder.pyw:50` |
| `https://stealer.to/post?uniqueid=eee7b6f6` | template C2 (default `h00k`, author demo) | `cstealer.py:118` |
| `https://rentry.co/u4tup/raw`, `/5crcu/raw`, `/dfghg/raw`, `/5uu99/raw`, `/discord-injection/raw` | remote config/injection pastes | `cstealer.py:102-119` |
| `https://media.discordapp.net/attachments/1111364024408494140/1111364181032177766/cs.png` | brand avatar | `cstealer.py` |
| `https://t.me/cstealerr`, `https://t.me/creal_stealer` | TG channels | `builder.pyw:66`, README |
| `https://geolocation-db.com/jsonp/{ip}`, `https://api.ipify.org`, `https://checkip.amazonaws.com` | geo/IP lookups | `cstealer.py:184,128,78` |

## 7. Validation record

`work/validations/cstealer.json`:

* **Target**:
  `work/x/source-codes/cstealer-zip/CStealer-main/CStealer-main/cstealer.py`
* **Exit 0, identified: true** — via 10 anchors (stealer.to endpoints +
  leet identifiers + cs.png avatar, score 27); config keys recovered:
  `h00k`, `cname_paste`, `smallcname_paste`, `footer_paste`,
  `wordlist_paste`, `injection_paste`, `brand_avatar` (template `h00k` =
  `eee7b6f6`); gates: all 5 rentry pastes + the stealer.to template C2 +
  the cs.png avatar.
* Notes from the record: `builder.pyw` identified as the `builder`
  variant (stealer.to/create chain); the **PyInstaller victim path was
  validated with a synthetic CArchive fixture** (h00k + rentry pastes as
  marshalled constants — `h00k` recovered, stealer.to gate IOCs emitted).
* Negative controls: berserk `Berserk.py` **not identified** (correct
  negative — different Python family). Suite matrix: both rules fire only
  on the family's own `cstealer.py`/`builder.pyw`; zero cross-family
  fires (see §4).
* No config crypto; webhook proxied via stealer.to server-side, per the
  analysis.

## 8. Limitations & known gaps

1. **No shipped victim binary in corpus** — the PyInstaller/CArchive
   extraction vector is validated only on the synthetic fixture; no real
   operator `h00k` has been recovered from a packed build.
2. **stealer.to service semantics unresolved** — only the create/post API
   observed; whether the uniqueid maps 1:1 to operator webhooks (and
   whether stealer.to can revoke/repoint) is unknown.
3. **rentry.co remote config rotates server-side** — the URLs are baked
   into the stub, but their contents (embed names, injection JS) can
   change at any time; static analysis cannot recover what the pastes
   currently contain.
4. **Version 1.3 only** — older CStealer versions' format compatibility
   unknown.
5. The IP-blacklist literal (VT/sandbox list) is shared lineage-wide and
   deliberately not an anchor — builds customized around it will not be
   distinguishable.
6. Detection of the shipped exe depends on anchors surviving inside the
   marshalled constants (verified for the avatar URL/leet names on the
   fixture); a heavily obfuscated repack that mangles constants would
   only leave `stealer.to` + rentry URLs — still weight-3 via
   `stealer.to`, but a webhook-direct build with stealer.to stripped
   would score weight 1 only.
