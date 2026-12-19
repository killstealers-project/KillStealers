# Empyrean — family reference

Empyrean is an open-source **Python Discord token grabber** published by the
`addi00000` GitHub actor (source snapshot `empyrean-main`, early-2020s era).
The kit is source-only — a single 72 KB `main.py` stealer plus a 938-byte
`build.bat` "builder" — with no panel and no prebuilt binary. The operator
compiles a per-campaign payload by having the builder substitute one
Discord webhook URL into the source and wrapping it with PyInstaller
(`--onefile --noconsole`, optional UPX 3.96). The extractor recovers the
operator's webhook from either the unbuilt source or the PyInstaller
CArchive of a shipped exe, along with the kit's hard-coded branding and
IOCs.

## 1. Family overview

* **Lineage:** the addi00000 open-source Python stealer line (same author
  lineage as Blank Grabber; later corpus kits — notably Rose Stealer —
  reuse its code and carry its credits).
* **Version covered:** `empyrean-main` (GitHub `main` snapshot, 2022–23
  era). No version constant exists in the kit itself.
* **Language/runtime:** Python 3.10, shipped as a PyInstaller
  `--onefile --noconsole -i NONE` onefile; UPX 3.96 (win64) is downloaded
  by the builder at build time and applied outside the CArchive.
* **Packer:** UPX 3.96 (build-time, optional in the wild).
* **Components inventory** (source-only kit, no prebuilt exe):

| role | path (under `work/x/source-codes/empyrean-zip/`) | size | sha256 |
|---|---|---|---|
| stealer stub (single file) | `empyrean-main/main.py` | 72 504 | `5c601d8699c96b9ac3de176325d22c051751d7215c27fb3a589cee3c25125d9c` |
| builder | `empyrean-main/build.bat` | 938 | `de8debe79eab0ddcdefd8654b3fe558f284e5016d37062b347650074b0df7449` |
| dependencies | `empyrean-main/requirements.txt` | 63 | `2d3abcd536c634ce98585aab5f610ab6f7b3b30467f4c115680d282ceba9a81f` |
| README | `empyrean-main/README.md` | 2 544 | `d58ced8a5ff688895729ddc4d215d84d7dbbb032ff7b0af17d37e77e65c31c88` |
| screenshots | `img/embed_ex.png`, `img/embed_ex-1.png` | ~280 KB | — (non-code) |

* **Capability set:** Discord token grabber (27 browser/Discord leveldb
  paths; token regex `[\w-]{24}\.[\w-]{6}\.[\w-]{25,110}` plus the
  `dQw4w9WgXcQ:` encrypted-token form), full Discord account profiling
  including HQ friends/guilds with invite links, Chrome passwords +
  cookies (AES-GCM after DPAPI), screenshot, system spec, Discord
  `index.js` injection, registry Run persistence
  (`HKCU\...\Run /v Empyrean` → `%APPDATA%\Empyrean\<exe>`), and an
  anti-VM gate (user/PC/HWID/IP/MAC/process blacklists, incl.
  `ksdumper`, `vmtools`, `wireshark`).

## 2. Kit provenance

The material arrived in the batch corpus under
`work/x/source-codes/empyrean-zip/empyrean-main/` (Ultimate-Stealer-
Collection lineage: the YARA suite header records the rules as "derived
by fresh static analysis of the Ultimate-Stealer-Collection kit
material"). It is the public GitHub source: README points at
`github.com/addi00000/empyrean` with build instructions, and the stub
self-credits in two places:

* embed footer — `Empyrean ❤ Made by https://github.com/addi00000`
* EOF comment — `# 600 lines of gay code made by https://github.com/addi00000 # dont skid :)`

License notes: public source reposted in a leak collection; no explicit
license file ships with the kit (README only). No sale threads, channels
or paid credits exist for this family — it is a free open-source stealer,
which matters for attribution: any actor can rebuild it, and the
self-credit strings are therefore *kit branding*, not operator identity.

## 3. Technical analysis

### Builder ↔ stub coupling

```
build.bat: main.py ──content.replace('WEBHOOK_URL', input('Webhook URL: '))──▶ built.py
            built.py ──PyInstaller --onefile --noconsole -i NONE──▶ built.exe (UPX 3.96 optional)
victim:     %LOCALAPPDATA%\discord\app-*\modules\...discord_desktop_core\index.js
            written with code.replace("%WEBHOOK%", webhook) inside an obfuscated JS string pool
```

### Config storage + format (exact)

* **Single config field: the Discord webhook URL.**
* Stub side: `main("WEBHOOK_URL")` (last lines of `main.py`) — the literal
  is swapped for the real URL at build time; verified byte-exactly by the
  analysis script (`work/analysis/_w2c/empyrean_check.py`): performing the
  builder's replacement on the real `main.py` bytes produces
  `main("https://discord.com/api/webhooks/123456/TEST")` with the
  placeholder fully consumed.
* The Discord-injection payload embeds the same webhook via
  `code.replace("%WEBHOOK%", webhook)` — the `%WEBHOOK%` literal is
  confirmed present in the real `main.py` injection template.
* **In a shipped exe:** the webhook appears as a plain string constant of
  the main-script pyc (`built` entry) inside the PyInstaller CArchive
  (zlib-compressed entries, `MEI` cookie); the onefile layer may be
  UPX-compressed outside the CArchive.
* **On an infected host:** the injected `discord_desktop_core/index.js`
  carries the same webhook inside an obfuscated JS string pool — the prime
  host-triage artifact.

### Crypto chain

**No family crypto of its own** — the kit never encrypts its config.
Victim-data decryption only, all standard:

* Chrome v80+ / Discord tokens: `Local State` →
  `os_crypt.encrypted_key` → strip 5-byte `DPAPI` prefix →
  `CryptUnprotectData` → AES-256-GCM with `iv = buff[3:15]`,
  `payload = buff[15:]` on the `v10 || iv || ct || tag` blob
  (`main.py` `decrypt_val`, `google.decrypt_password`).
* Verified in `work/analysis/_w2c/empyrean_check.py`: the kit's exact
  slicing decrypts a format-true blob with AESGCM.

### Notable behaviors

* Discord `index.js` injection (identical technique to the Blank Grabber /
  Rose Stealer lineage — the shared-ancestry marker).
* Registry Run persistence, value name **`Empyrean`**, payload copied to
  `%APPDATA%\Empyrean\<exe>`.
* Anti-VM/anti-analysis blacklists (user, PC, HWID, IP, MAC, process —
  incl. `ksdumper`, `vmtools`, `wireshark`); IP self-lookup via
  `https://api.ipify.org`.

## 4. YARA suite — `rules/empyrean_suite.yar`

Two rules, both `meta.family = "Empyrean"`, dated 2026-12-15, TLP AMBER.

| Rule | Weight | Detects what |
|---|---|---|
| `Empyrean_Suite` | 3 | family-unique anchors, any one identifies |
| `Empyrean_Suite_Support` | 1 | lineage-shared markers; requires 2 of 5; low confidence, never identifies alone |

Anchor table (anchor → context → weight):

| anchor | context | weight |
|---|---|---|
| `Empyrean /// Google Chrome Passwords` | `main.py:338` chrome-passwords.txt exfil header | 3 |
| `600 lines of gay code made by https://github.com/addi00000` | `main.py` EOF comment | 3 |
| `Empyrean` | registry Run value / embed author / webhook username | 3 |
| `ihzoAWl` | `main.py:45,48` imgur avatar id | 2 |
| `addi00000` | embed footer credit | 2 |
| `WEBHOOK_URL` | builder placeholder (`main.py`, `build.bat`) | 1 |
| `%WEBHOOK%` | Discord index.js injection placeholder | 1 |
| `dQw4w9WgXcQ:` | encrypted-token regex marker | 1 |

**Lineage notes (why some anchors are supporting-only):** the anchors
`addi00000`, `WEBHOOK_URL`, `%WEBHOOK%` and `dQw4w9WgXcQ:` are *not*
family-exclusive and live only in the supporting rule by design. The FP
matrix (`work/fp_matrix.json`) confirms this empirically:
`Empyrean_Suite_Support` fires on foreign corpus sources — berserk-grabber
`Berserk.py`, cstealer `cstealer.py`, hawkish-eyes `main.py`, hazard-v2
`tools/src/hazard.py`, luna-grabber `luna.py`, rose-stealer `rose.py` +
`InjectX.py`, vare-stealer `vare.js` — all of which share the
addi00000-descended webhook-placeholder / token-grabber idiom. The main
`Empyrean_Suite` rule (unique anchors only) fired on nothing but the
Empyrean kit files themselves (`main.py`, `README.md`). No Empyrean
anchors were demoted in `work/demotion_log.json` — the demotion happened
*at birth*: the shared anchors were placed in the weight-1 support rule
rather than the identifying rule.

## 5. Extractor — `toolsrc/empyreanextractor/`

Go, stdlib + the shared `toolsrc/grabberkit` library. Contract:
`argv[1]` = sample path; `[Empyrean]` progress lines on stdout;
`Empyrean_extractor_output.json` written to the CWD and announced with
`KSEXTRACT:JSONFILE:<path>`; exit 0 = ran to completion (even for
non-family samples), non-zero only for operational failures.

* **Identification gate** (mirrors the analysis YARA recommendation):
  ≥ 2 × w3 anchors, or 1 × w3 + 1 × w2. Weight-1 anchors never
  contribute to identification.
* **Input routing:** text file → unbuilt-source branch; `MZ` file with a
  PyInstaller CArchive (both classic 24-byte and newer 88-byte
  `pylibname` cookies; the TOC parser requires exact consumption and sane
  fields, with a `grabberkit.CArchive` fallback) → built-sample branch;
  other `MZ` → native-PE branch.
* **What it extracts:** the webhook via
  `https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+`
  from the inflated main pyc string constants (exact marshal string
  boundary) or raw bytes; the `WEBHOOK_URL` placeholder intact in
  unbuilt source (variant `unbuilt_source`); documented kit IOCs
  (`https://i.imgur.com/ihzoAWl.jpeg`, `https://api.ipify.org`) reported
  when present.
* **Variant branches:** `unbuilt_source` (placeholder intact, builder
  replace leg documented), `built_sample` (webhook recovered from
  CArchive), plus a native-PE fall-through. UPX-packed builds are
  flagged with an unpack-first note.
* **JSON output shape** (shared `grabberkit.Report` envelope):
  `tool, version, input{path,size,sha256}, family, identified, variant,
  components[{type,version,detail}], config{}, config_notes, crypto[],
  iocs{discord_webhooks[], telegram_tokens[], telegram_chats[], c2[],
  gates[], btc_wallets[], eth_wallets[], other[]}, artifacts[], notes`.
  Static only — the sample is never executed; no network; no writes
  outside the CWD JSON.

## 6. IOCs

Recovered live indicators from the kit material (all are hard-coded
kit branding or infrastructure, present in every build):

| value | kind | source file |
|---|---|---|
| `https://i.imgur.com/ihzoAWl.jpeg` | kit avatar/icon URL (exfil embed branding) | `main.py:45,48` |
| `https://api.ipify.org` | IP lookup (also used for the anti-VM list compare) | `main.py:481` |
| `https://discord.com/api/v9/users/@me` (+ v6 endpoints) | token validation/profiling API | `main.py:56+` |
| `HKCU\...\CurrentVersion\Run` value `Empyrean` | persistence artefact name | `main.py` (reg_add) |
| `%LOCALAPPDATA%\discord\app-*\...\discord_desktop_core\index.js` | injection target path | `main.py` |

**No live webhook ships with the kit** — the operator supplies the single
webhook at build time; treat any webhook found in a shipped Empyrean exe
as campaign infrastructure, never kit infrastructure.

## 7. Validation record

From `work/validations/empyrean.json` (target, result, negative controls):

* **Target:** `work/x/source-codes/empyrean-zip/empyrean-main/main.py` —
  exit 0, `identified: true`, config keys `["webhook"]`; variant
  `unbuilt_source` with the `WEBHOOK_URL` placeholder intact (3 × w3
  anchors hit); documented kit IOCs present in the real source.
* **Positive controls added by the implementation agent:** real
  `README.md` identified (1 × w3 + 1 × w2 gate); a **synthetic built-exe
  fixture** (`work/fix/empyrean/built_exe_fixture.exe` — a PyInstaller
  CArchive with a `built` entry carrying marshal constants) identified as
  `built_sample` with the webhook extracted from the exact marshal string
  boundary.
* **Negative controls:** real `build.bat` and `requirements.txt` correctly
  NOT identified (no unique anchors); `hazard.py` (foreign family) not
  identified.
* **Build checks:** `go build` + `go vet` clean.

The source-only caveat is recorded in the validation itself: no shipped
exe exists in the corpus, so the built-exe leg was validated via the
synthetic fixture per the spec.

## 8. Limitations & known gaps

1. **No shipped binary in the corpus:** the PyInstaller CArchive
   extraction offsets are derived from the public format
   (pyinstxtractor-compatible), byte-verified only against the synthetic
   fixture — not against a real Empyrean build. A wild sample with an
   unusual PyInstaller/Python version combination is the main residual
   risk for the built-sample branch.
2. **UPX variance:** `build.bat` pins UPX 3.96, but wild actors often
   rebuild without UPX or with other versions; the extractor flags
   UPX-packed builds with an unpack-first note instead of unpacking.
3. **Blank Grabber / Rose boundary:** the corpus also contains
   `blank-grabber-main` (a separate corpus family of the same author
   lineage). Shared-ancestry FPs on generic strings are a documented
   risk; the suite handles this by keeping all lineage-shared anchors in
   the weight-1 support rule (see §4).
4. **Single-field config:** the kit's config is exactly one webhook URL —
   there is no richer operator configuration to recover; builds that
   re-hardcode other constants at source level (rename `Empyrean`
   branding, strip the imgur avatar) would degrade to weight-1 support
   hits only and go unreported, by design.
5. **Open questions** (from the analysis): no dateable artefacts in the
   kit, so no first-seen claim is made beyond the 2022–23 GitHub-snapshot
   era estimate.
