# Sirkeira Stealer (SK-Builder) — family reference

Sirkeira Stealer is a small, openly published **Python credential-stealer kit**
by Brazilian developer "CirqueiraDev": a PyQt5 builder GUI ("SK-Builder") that
assembles a single-file Python payload from 17 optional feature modules, plus a
standalone single-file stub ("SirkeiraStealer", self-reported version 1.5.2)
shipped as source. The builder hides the operator's Discord webhook with a
repeating-key XOR (29-byte Portuguese phrase) + base64url, then wraps the whole
payload script in a `compile → marshal → [zlib] → base64` loader template;
victims can be delivered as `.py`/`.pyw` or a PyInstaller `--onefile --noconsole`
exe. Exfiltration is a Discord webhook message with a `%TEMP%` zip
(`SK_<random>.zip`). The extractor recovers the webhook (full XOR round-trip),
the selected feature set, and the stub's plaintext `Malware.__init__` config
fields — all statically, never executing the sample.

## 1. Family overview

* **Lineage**: independent / open-source ("educational" repositories
  `CirqueiraDev/SK-Builder` and `CirqueiraDev/SirkeiraStealer`). No
  re-branded fork chain, no shared constants with other kits in the corpus —
  every anchor FP-checks 0 hits across the 7 sibling families of its analysis
  wave.
* **Versions covered**: builder GUI ("SK-Builder", no version string beyond the
  name) and stub `stealer_version = "1.5.2"` (skstealer.py:28). The stub README
  carries a VirusTotal hash `e0fb6a9d…4ee8e3ab`, "7/63" detections.
* **Language/runtime**: pure **Python 3.11**. Builder = PyQt5 GUI; payload =
  single Python script, optionally **PyInstaller --onefile --noconsole** into an
  exe. **No native code, no packer, no crypter** — the only obfuscation is the
  source-level marshal/zlib/base64 wrapper.
* **Kit actor hints**: Portuguese identifiers throughout
  (`CirqueiraAmaOEstadoDeSaoPaulo` = "Cirqueira loves the state of São Paulo",
  comments "Gerar texto Python bonitinho", "configurando os algoritmos…");
  Discord `Cirqueira`, Telegram `@cirqueiradev` / `@CirqueiraDev`, Instagram
  `sirkeirax`; RootNet community Discord (`github.gg/r7EGGCp6sC`) listed as
  the author's promotion channel.
* **Capability set** (17 toggles): browsers (passwords/cookies/history/
  downloads/cards/extensions via the sqlite3 `disk_conn.backup()` idiom),
  wallets, game launchers, app sessions, Discord tokens
  (regex `[\w-]{24}\.[\w-]{6}\.[\w-]{25,110}`), Roblox `.ROBLOSECURITY`
  cookie, screenshot, **webcam** (cv2), system info + geolocation
  (`https://ipwhois.app/json/`), "interesting files" search, task-manager
  blocking, startup persistence, anti-VM/anti-debug, anti-tamper.
* **Components inventory** (two corpus halves merged as one family):

| component | path (in kit) | size | sha256 (16-hex prefix) |
|---|---|---|---|
| builder GUI entry | `SK-Builder-main/main.py` | 356 | `43743a1d1c0e…` |
| build engine (payload assembly, `CirqueiraLover` template) | `src/functions/build_manager.py` | 11 460 | `ce79fb0b47c6…` |
| payload definitions — 17 b64/zlib/marshal blobs | `src/functions/payload_manager.py` | 90 745 | `96e9c483f711…` |
| crypto/obfuscation tools (`protect_webhook`, `obfuscate_code`) | `src/functions/tools.py` | 2 912 | `8660f24304c9…` |
| GUI pages (builder/options/messagebox/splash) | `src/pages/*.py` | ~17 KB | — |
| tests (blob/marshal loader, obfuscation CLI) | `src/test/*.py` | ~4 KB | — |
| standalone stub (single-file stealer) | `SirkeiraStealer-main/skstealer.py` | 73 973 | `e0fb6a9dfac0…` (matches VT hash in README) |
| stub README + requirements | `SirkeiraStealer-main/README.md`, `requirements.txt` | 3 257 / 306 | `c07379f00f7f` / `c8c682618a2a` |

Builder = GUI app; "stub" = generated payload (shipped as `.py`/`.pyw`/`.exe`).
**No web panel** exists in the kit.

## 2. Kit provenance

Ultimate-Stealer-Collection kit entries:
`work/x/source-codes/sirkeira-stealer-zip` (SK-Builder sources) and
`work/x/source-codes/sirkeira-stealer-stub-zip` (SirkeiraStealer stub) —
**source code only, no compiled binaries**. This is the family's defining
provenance trait: identification and extraction must work on text/source
artifacts (and on the constants inside the marshal layer), not on PEs.

Sale/promotion surface: the author's public GitHub repos (in-corpus READMEs),
Telegram `https://t.me/CirqueiraDev`, and the RootNet community Discord
(`github.gg/r7EGGCp6sC`) as promotion channel. No license notes beyond the
"educational" framing in the repositories; no crack/re-brand banners.

No kit-authored YARA rules, writeup, or extractor shipped with the corpus —
anchors, the crypto chain, and the extractor logic were re-derived by fresh
static analysis of the two source trees. The webhook XOR round-trip and all 17
payload-blob decodes were verified on the real bytes
(`work/analysis/_w4b/sirkeira_verify.py`).

## 3. Technical analysis

### Build pipeline and builder↔stub coupling

```
SK-Builder GUI (webhook_url, compress, selected_payloads, file_name/type/icon)
   └─ build_manager.buildStealer: imports(selected) + temp_dir/zip_filename
      + webhook_raw = "<b64url(XOR(webhook,key))>" + funcs_blobs{...}
      + class CirqueiraLover(de_webhook/loader/cleanup_file/send_discord/generateFile)
        └─ Tools.obfuscate_code: compile() -> marshal.dumps() -> [zlib] -> base64
           wrapped in loader template: a='<b64>' / b=base64.b64decode(a)
           [b=zlib.decompress(b)] / c=marshal.loads(b) / exec(c)
      └─ output .py / .pyw / PyInstaller .exe
```

The assembled payload runs `webhook_url = CirqueiraLover.de_webhook(webhook_raw)`
and, on success, `send_discord(webhook_url, zip_filename)`. The 17 feature
bodies live as per-feature `b64(zlib(marshal(code)))` blobs in
`payload_manager.py` (`funcs_blobs` entries carry `blob` + entry `func` name).

### Config storage — exact formats

* **Generated payload (builder output)**: `webhook_raw =
  "<base64url(XOR(webhook,'CirqueiraAmaOEstadoDeSaoPaulo'))>"` near the top of
  the assembled script; `funcs_blobs` dict of feature blobs; `zip_filename =
  SK_ + 16 alnum chars + .zip` in `%TEMP%`. The **whole script** is then
  marshal/zlib/base64-wrapped (layer above).
* **GUI surface** (builder_page/options_page): `webhook_url` (str, validated by
  `Tools.send_webhook`), `compress` (bool → zlib layer), `selected_payloads`
  (17 toggles: Startup, Anti-Tamper, Apps, Game Launchers, Wallets, Passwords,
  History, Extensions, Downloads, Cookies, Credit Cards, Files, Roblox Cookies,
  System Info, Discord Tokens, Anti VM/Debug, Screenshot, Webcam), `file_name`,
  `file_type` (.exe/.py/.pyw), `file_icon_path` (optional .ico).
* **Standalone stub (`skstealer.py`)**: plaintext `Malware.__init__` fields —
  `webhook_url` ("YOUR DISCORD WEBHOOK HERE" placeholder), `zip_name =
  SK_{randint(10^10,10^11-1)}.zip`, `stealer_version` "1.5.2",
  `malware_name` "Sirkeira Stealer", `malware_author
  "https://t.me/CirqueiraDev"`, `browser_infos` [extensions, passwords,
  cookies, history, downloads, cards], `session_files` [Wallets, Game
  Launchers, Apps], `task_manager_blocked` (bool).

### Crypto chain

| purpose | algorithm | key material (hex-exact) | verification |
|---|---|---|---|
| webhook hiding | repeating-key XOR + base64url | ASCII `CirqueiraAmaOEstadoDeSaoPaulo` (29 B) = `43 69 72 71 75 65 69 72 61 41 6d 61 4f 45 73 74 61 64 6f 44 65 53 61 6f 50 61 75 6c 6f`; `pt[i] ^ key[i % 29]` | round-trip verified byte-for-byte against `protect_webhook`/`de_webhook` on a demo webhook (`_w4b/sirkeira_verify.py`) |
| whole-payload obfuscation | `compile → marshal → [zlib] → base64` loader template | none (integrity-less) | 17/17 corpus blobs decoded statically (no exec) |
| per-feature blobs | `b64(zlib(marshal(code)))` | none | 17/17 decoded; real constants recovered (see below) |
| browser DB decryption | sqlite3 `disk_conn.backup()` + browser_cookie3 / chromium DPAPI | per-victim keys | source-level, not run |

Decoded blob constants (sample, from the analysis run): Roblox blob →
`https://users.roblox.com/v1/users/authenticated`; Discord-token blob →
`https://discord.com/api/v9/users/@me`, regex
`[\w-]{24}\.[\w-]{6}\.[\w-]{25,110}`,
`https://cdn.discordapp.com/avatars/`,
`_discordtokens.<locals>.ExtractToken`, "No discord tokens found.";
system-info blob → `https://ipwhois.app/json/`; browser blobs → the
`disk_conn` sqlite backup idiom.

### Notable behaviors

Task-manager blocking, startup persistence, anti-VM/anti-debug, anti-tamper
(all blob-gated); webcam capture via cv2; screenshot; "interesting files"
search. Anti-analysis internals were only partially decoded from the blobs —
capabilities are asserted from names + README (see §8).

## 4. YARA suite — `rules/sirkeira_suite.yar`

Two rules (text-oriented; not PE-guarded — this family ships no PEs):

| Rule | Weight | Confidence | Condition | Detects what |
|---|---|---|---|---|
| `Sirkeira_Suite` | 3 | high | any of `$a1..$a3` | the three family-unique anchors |
| `Sirkeira_Suite_Support` | 1 | low | 2 of (`$a1..$a5`) | supporting markers — combine with context |

Anchor table (anchors.json, all byte-verified in the family corpus):

| anchor | context | weight |
|---|---|---|
| `CirqueiraAmaOEstadoDeSaoPaulo` | webhook XOR key, default arg of `de_webhook` / `Tools.protect_webhook`; plaintext in builder sources, inside the marshal layer of generated payloads | 3 |
| `https://github.com/CirqueiraDev \| @CirqueiraDev` | Discord embed footer.text in builder validation and payload exfil embed | 3 |
| `Sirkeira Stealer` | stub `malware_name` (skstealer.py:29) + both READMEs — plaintext in the stub variant | 3 |
| `c=marshal.loads(b)` | loader-template line present in **every** builder-produced .py/.pyw | 2 |
| `CirqueiraLover` | generated payload class name | 2 |
| `We got him >:D` | random exfil taunt in `send_discord` | 2 |
| `de_webhook` | `CirqueiraLover` static method name | 2 |
| `disk_conn` | sqlite3 backup idiom local var, 9× in the stub browser stealer | 1 |

**Lineage notes.** `work/demotion_log.json` has **no sirkeira entry** — no
anchor was demoted for cross-family FPs. The suite nevertheless quarantines
the weight-2/1 anchors in `Sirkeira_Suite_Support` (2-of-5 required, weight 1,
confidence low): the analysis itself flagged `c=marshal.loads(b)` as a *mild
generic risk* (an exact template line, but present in generic marshal-loader
tooling — it is deliberately never scored as a family identifier alone). FP
matrix (`work/fp_matrix.json`): `Sirkeira_Suite` fires on exactly the four
family files (`skstealer.py`, both READMEs, `build_manager.py`) plus
`tools.py` for the Support pair — **zero outgoing cross-family fires**; the
only incoming fire on our corpus is the generic `META_WALLET_EXTENSION_HUNT`
on `skstealer.py` (wallet-extension enumeration, generic by design —
correct-negative context). `payload_manager.py` carries no plaintext anchors
(blobs only) and is correctly unmatched by the suite.

## 5. Extractor — `toolsrc/sirkeiraextractor` (binary: `extractors/Sirkeira`)

```
Usage:   extractors/Sirkeira <sample-path>
Output:  [Sirkeira] progress lines on stdout
         Sirkeira_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit` (marshal const walker, CArchive reader).
Static parse only — never executed, no network, no writes outside the CWD
JSON artifact. ONE extractor covers both corpus halves (stub + builder).

**Identification gates** (from `anchors.json`): score ≥ 3 **and** at least one
weight-3 anchor (`CirqueiraAmaOEstadoDeSaoPaulo` / `CirqueiraDev…@CirqueiraDev`
/ `Sirkeira Stealer`). For generated payloads the w3 anchors sit *inside* the
marshal layer, so the loader template (`a='<b64>'` regex,
`[A-Za-z0-9+/]{200,}={0,2}`) is decoded first — b64 → optional zlib
(`0x78 01/5e/9c/da` signature) → marshal constants — and identification is
re-scored on the decoded constants; a looser inner gate accepts any two w2+
markers in the decoded layer. PE inputs (hypothetical PyInstaller builds) go
through `grabberkit.CArchive` and the same decode on the `'s'` script entries.

**What it extracts:**

* `unbuilt_stub` — the eight `Malware.__init__` fields via regex
  (`webhook_url`, `zip_name`, `stealer_version`, `malware_name`,
  `malware_author`, `browser_infos`, `session_files`,
  `task_manager_blocked`); the placeholder webhook
  `"YOUR DISCORD WEBHOOK HERE"` is reported as config-note, a real
  webhook flips the variant to `built_sample` and is IOCs-listed;
  `https://ipwhois.app/json/` detection adds the geolocation API field.
* `built_sample` (generated payload) — `de_webhook` recovery: b64url decode
  of the candidate blob + repeating-key XOR with the 29-byte key, validated by
  `IsDiscordWebhook` before accepting; plus `compress`, `selected_payloads`
  (from the 19 known feature names), `webhook_raw`, `webhook_xor_key`, and
  the crypto block.
* `builder` — builder-side sources: webhook XOR key + crypto notes,
  `buildStealer`/`obfuscate_code`/`protect_webhook` component markers, and
  static decode of the per-feature blobs (`payload_blobs_decoded = n/m`,
  HTTP constants collected, capped at 12).
* `builder` (fallback) — README/requirements-class artifacts with kit IOCs.

JSON output shape (grabberkit Report): `tool, version,
input{path,size,sha256}, family, identified, variant, components[{type,
version?, detail}], config{fields{}, selected_payloads[],
payload_blob_constants[]}, config_notes, crypto[{scheme, notes}],
iocs{discord_webhooks, gates, other, …}, notes`.

## 6. IOCs

**No live campaign indicators**: no operator webhook anywhere in the corpus
(the stub ships `YOUR DISCORD WEBHOOK HERE`; the builder validates but stores
nothing). Everything below is static-by-design network surface (table with
source files):

| kind | value | source |
|---|---|---|
| exfil | Discord webhook (operator-supplied at build time) | build_manager.py / skstealer.py |
| geolocation | `https://ipwhois.app/json/` | system-info blob / skstealer.py |
| token API | `https://discord.com/api/v9|v8|v6/users/@me…` | Discord-token blob |
| Roblox | `https://users.roblox.com/v1/users/authenticated` | Roblox blob |
| avatars | `https://cdn.discordapp.com/avatars/…` | Discord-token blob |
| author contact | `https://t.me/CirqueiraDev` | skstealer.py `malware_author` |
| kit repos | `https://github.com/CirqueiraDev/SK-Builder`, `/SirkeiraStealer` | READMEs |
| promotion | `github.gg/r7EGGCp6sC` (RootNet Discord) | stub README |
| artifact pattern | `%TEMP%\SK_<16 alnum>.zip` (builder) / `SK_<11-digit>.zip` (stub) | build_manager / skstealer |

## 7. Validation record

From `work/validations/sirkeira.json` (source-only kit; one extractor for both
halves):

* **Target**: `work/x/source-codes/sirkeira-stealer-stub-zip/SirkeiraStealer-main/skstealer.py`
  — **exit 0, identified: true**; config keys recovered: `webhook_url`,
  `zip_name`, `stealer_version`, `malware_name`, `malware_author`,
  `browser_infos`, `session_files`, `task_manager_blocked`, `geolocation_api`
  (unbuilt-stub plaintext fields).
* Real builder sources from the record: `build_manager.py` identified via
  `CirqueiraAmaOEstadoDeSaoPaulo`/`CirqueiraLover`/`de_webhook`/
  `We got him >:D` (score 14); `tools.py` via the loader template
  `c=marshal.loads(b)` (score 8).
* **Generated-payload path validated on the synthetic fixture**
  `work/fix/sirkeira/generated_payload.py` — built with the builder's own
  `obfuscate_code` chain; the webhook was recovered **exactly** through the
  loader decode → marshal const walk → b64url + XOR `CirqueiraAmaOEstadoDeSaoPaulo`
  (`de_webhook`) chain.
* Negative controls from the record: `payload_manager.py` correctly
  **unidentified** standalone (no plaintext anchors — blobs only, consistent
  with anchors.json `verified_files`); `cstealer.py` (cross-family control)
  not identified.

## 8. Limitations & known gaps

1. **PyInstaller .exe extraction path is unverified** — no .exe build exists
   in the corpus. The CArchive leg is implemented per the analysis
   pseudocode but never exercised on a real Sirkeira exe; the exact PYZ entry
   layout was not byte-verified (analysis §9).
2. **Anti-tamper / anti-VM / anti-debug blob internals only partially
   decoded** — constants were scanned, behavior not fully disassembled;
   the sandbox-evasion claim rests on blob names + README.
3. **Builder↔stub drift**: stub 1.5.2 uses `SK_` + 11-digit `randint` zip
   names, builder output uses `SK_` + 16 alnum chars; both kept as anchors
   context, and the bare `SK_` prefix was deliberately **excluded** as an
   anchor (too short/generic to score).
4. **No live operator infrastructure** — IOCs are all static-by-design
   endpoints; nothing here is block-listable beyond the author's promotion
   surfaces.
5. **Source-only corpus bias** — the YARA suite keys on plaintext anchors and
   therefore matches kit sources/READMEs; a PyInstaller build in the wild
   needs the extractor (payload strings sit inside the zlib/marshal layers,
   invisible to raw string scan), paired with a PyInstaller packer rule per
   the analysis recommendation.
6. Confidence HIGH (anchors.json) for identification; the exe vector and
   anti-analysis internals are the soft edges.
