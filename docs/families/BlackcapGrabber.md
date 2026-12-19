# BlackCap-Grabber — family reference

BlackCap-Grabber is a Python Discord-token/browser grabber by **CapingTeam**
(Inplex-sys, Xenis, Nono1337, Irax212, Shamroks), forked from the
Hazard-Grabber / PirateStealer / Wasp-stealer lineage with a Luna-style
builder (README credits). The kit is infamous for the **dual-hook
backdoor**: every build also exfiltrates to the author's gate
`https://login.blackcap-grabber.com:3000/premium/` (the "uwu" webhook —
documented in the shipped README investigation), and the builder's default
ETH fallback wallet is the author's own. The victim payload is a Python
stub (`main.py`, **absent from this corpus**) with 17 `%placeholders%`
replaced by the console builder (`builder.py`), always wrapped as
`eval(compile(__import__('zlib').decompress(blob), filename=
'auoiwhgoawhg', mode='exec'))` and optionally run through a multi-codec
obfuscator (XOR→bz2→uu→base64→4 tagged chunks). **No config encryption**
exists — webhook and clipper wallet addresses are plaintext inside the
zlib blob inside the PyInstaller archive. The KillStealers extractor
decodes the full chain and flags second-endpoint exfil (dual hook).

## 1. Family overview

* **Name / version:** BlackCap-Grabber (README changelog v1.9→v2.3.9,
  2022-10→2023-01; "AntiDebug More Powerfull (check ip)" in v2.3.9).
* **Lineage:** fork of Hazard Grabber / PirateStealer / Wasp-stealer,
  Luna-style builder (README credits); `_0x711` obfuscator naming is
  shared with some Hazard-lineage obfuscators (corroborating only).
* **Language / toolchain:** Python 3.10.0 — console builder (`builder.py`),
  custom `obfuscation.py`, PyInstaller `--onefile --noconsole` packaging,
  zlib-compressed eval wrapper. Setup: `install.bat`, `start.bat`.
* **Actor hints:** CapingTeam authors; author fallback ETH wallet
  `0x4c305D9d4CdF740FF4f2166ecF65c1DF73e93472` (builder.py:85 — "You can
  also put mine").
* **Backdoor:** builds exfiltrate to
  `https://login.blackcap-grabber.com:3000/premium/` in addition to the
  operator webhook (hex-encoded in the stub's `inject.js`; the README
  documents the KSCHdsc/BlackCap-Inject `index.js` dual-hook dropper).
* **Components:** builder + obfuscator + README; **stub `main.py` absent
  from the corpus** (the builder's `check()` enforces its presence, so the
  contract is builder-proven); no panel. Confidence: **MEDIUM** overall —
  builder/obfuscator fully verified, stub-side details README-inferred.

Components (corpus `work/x/source-codes/blackcap-grabber-zip/
BlackCap-Grabber/`):

| Component | Path | Size | sha256 |
|---|---|---|---|
| Builder | `builder.py` | 17 277 | `3526d1e9699f24168825a7cd8d7b9836edcde78c531329ce7b9a802fe22709ac` |
| Obfuscator | `obfuscation.py` | 7 099 | `3371db114798b4939960dbc26134710ce419119ecc2bf005bbad804efaaf3e29` |
| README (investigation) | `README.md` | 8 581 | `7fd2b780a31f4d686ff7dac3c91f423426a4894d05db27b583150221d2f92ee7` |
| Deps | `requirements.txt` | 176 | `109ca55df11c845dbe6c73a4f99ecf1ea44484aff08aa89f0a8f5c409b763ea0` |
| Stub | `main.py` — **absent from corpus** | — | — |

## 2. Kit provenance

Ultimate-Stealer-Collection batch: a source ZIP
(`blackcap-grabber-zip/BlackCap-Grabber/`) with builder + obfuscator +
README; the README is itself an *investigation document* of the dual-hook
backdoor (KSCHdsc/BlackCap-Inject `index.js` lines L20/L186), features
list, changelog and CapingTeam credits. Distribution mirrors named in the
README: `github.com/Inplex-sys/BlackCap-Grabber-NoDualHook` (the no-backdoor
fork — mirror of this tree), `KSCHdsc/BlackCap-Inject` (dual-hook dropper),
`raw.githubusercontent.com/KSCHdsc/BlackCap-Assets`. No kit-authored
YARA/writeup/extractor existed; deliverables re-derived by fresh static
analysis with executed round-trips of both crypto layers
(`work/analysis/_w5b/blackcap_crypto_check.py`). TLP:AMBER per the suite
header.

## 3. Technical analysis

### Config storage — 17 `%placeholders%` → plaintext in a zlib blob

**Stub-side contract (builder.py:283-305):** the builder reads `main.py`
and `.replace()`s 17 placeholders:

`%WEBHOOK_HERE%`, `%ping_enabled%`, `%ping_type%`, `%_address_replacer%`,
`%_btc_address%`, `%_eth_address%`, `%_xchain_address%`,
`%_pchain_address%`, `%_cchain_address%`, `%_monero_address%`,
`%_ada_address%`, `%_dash_address%`, `%_error_enabled%`,
`%_startup_enabled%`, `%_hide_script%`, `'%kill_discord_process%'`,
`'%_debugkiller%'` (last two single-quoted).

Output: `<filename>.py` →

```
eval(compile(__import__('zlib').decompress(b'<blob>'),
             filename='auoiwhgoawhg', mode='exec'))
```

→ optional obfuscation → PyInstaller exe. In a built sample the webhook
and wallet addresses are **plaintext** inside the zlib blob inside the
PyInstaller archive (PYZ/CArchive) — extraction is: unzip archive,
zlib-decompress, scan.

### Crypto / obfuscation chain (verified on real corpus bytes)

1. **Layer 1 — zlib eval wrapper:** verified round-trip of
   compress/decompress on real README bytes ✔. No encryption.
2. **Layer 2 — obfuscation.py chain:** XOR (random 4-8-char key, prefix
   `' '`, XOR operand = `key[-1]`) → bz2 → uu → base64 → split into 4
   chunks → chunk codecs (uu+`u`, rot13+`r`, hex+`h`, base85-of-hex+`x`)
   reassembled by an eval/compile loader with `_0x711` identifier noise.
   **Verified:** the full pipeline was implemented in Python and
   round-tripped 3 real corpus files (`builder.py`, `obfuscation.py`,
   `requirements.txt`) — `roundtrip ok = True` for each; suffix tags
   u/r/h/x confirmed (`_w5b/blackcap_crypto_check.py`).
3. **Config crypto: none.** Victim-side: the stub imports
   `Crypto.Cipher.AES`, `win32crypt.CryptUnprotectData` (builder.py:337
   import block) — standard browser DPAPI/AES decryption.

### Notable behavior — the dual hook

The stub's `inject.js` carries the gate URL hex-encoded
(`\x68\x74…` decodes to `login.blackcap-grabber.com:3000/premium/`); the
README documents that `config.uwu` receives a copy of the victim data —
i.e. **the kit steals from its own operators**. Builder defaults: the
author's ETH wallet as the address-replacer fallback. Modules per the
placeholder set: ping, clip-replacer across 8 chains (BTC/ETH/XCHAIN/
PCHAIN/CCHAIN/MONERO/ADA/DASH), fake error, startup, hide script, Discord
process kill, debugkiller; "AntiDebug More Powerfull (check ip)" noted in
v2.3.9 (stub absent — unverified).

## 4. YARA suite — `rules/blackcapgrabber_suite.yar`

Two rules (v1.0, 2026-12-15, TLP:AMBER); text-oriented conditions (no PE
guard — must match `.py` sources and obfuscated text):

| Rule | Weight | Anchors | Condition |
|---|---|---|---|
| `BlackcapGrabber_Suite` | 3 | `auoiwhgoawhg`, `0x4c305D9d4CdF740FF4f2166ecF65c1DF73e93472`, `login.blackcap-grabber.com:3000` | any of 3 |
| `BlackcapGrabber_Suite_Support` | 1 | `dezdmeqazl`, `fcpckk`, `CapingTeam`, `%WEBHOOK_HERE%` | 2 of 4 |

Anchor table (from `work/analysis/blackcap-grabber/anchors.json`; FP checks
0-hit vs luna-grabber, hazard-v2, piratestealer, 44caliber):

| Anchor | Context | Weight | Exclusivity |
|---|---|---|---|
| `auoiwhgoawhg` | zlib wrapper `filename=` argument, builder.py:356 — in **every** build | 3 | unique |
| `0x4c305D9d4CdF740FF4f2166ecF65c1DF73e93472` | author default ETH wallet, builder.py:85 | 3 | unique (IOC) |
| `login.blackcap-grabber.com:3000` | dual-hook exfil gate (README.md:4-8; hex form in inject.js) | 3 | unique (IOC) |
| `dezdmeqazl` | builder.py:435 trailing print | 2 | unique |
| `fcpckk` | obfuscation.py:89 trailing print | 2 | unique |
| `CapingTeam` | README.md:205 credits | 2 | unique |
| `%WEBHOOK_HERE%` | builder.py:288 placeholder | 1 | **not family-exclusive — Hazard-lineage generic** |

**Lineage notes:** `%WEBHOOK_HERE%` is the one demoted-by-design anchor
(Hazard-lineage placeholder convention; suite header records it as
support-only). There is no blackcap entry in `work/demotion_log.json`, and
the v0.3 FP matrix records the suite firing only on the family's own
corpus (`BlackcapGrabber_Suite` on `README.md` + `builder.py`, Support on
`builder.py`) — zero cross-family fires in either direction. The
`_0x711` identifier storm is deliberately *not* an anchor at all (shared
with Hazard-lineage obfuscators); a successful full-chain decode is
accepted as corroborating proof only.

## 5. Extractor — `toolsrc/blackcapgrabberextractor`

KillStealers extractor contract: `argv[1]` = sample path;
`[BlackCapGrabber]` progress lines; `BlackCapGrabber_extractor_output.json`
in the CWD announced via `KSEXTRACT:JSONFILE:<path>`; exit 0 = ran to
completion (even when `identified:false`), non-zero only for operational
failures.

Identification gates: family-specific anchors (`auoiwhgoawhg` w3, the
author fallback ETH, `login.blackcap-grabber.com:3000`, `dezdmeqazl`,
`fcpckk`); `%WEBHOOK_HERE%` and the `_0x711` storm never identify alone.
Input classes:

1. **Builder / obfuscator / README sources and generated `.py`** (plain,
   zlib-eval wrapper, or obfuscated): anchor scan + full decode chain.
2. **PyInstaller onefile exe:** CArchive constants scan + binary zlib sweep
   + chunk-chain decode; the marshal bytes blob recovered.
3. **Non-matching files:** identify nothing, exit 0.

Extraction chain: PyInstaller CArchive (magic `MEI\x0c\x0b\x0a\x0b\x0e`)
→ embedded script blob → `eval(compile(__import__('zlib').decompress(
b'…'))` pattern → zlib-decompress → stub source; if obfuscated
(`_0x711` present): parse the 4 tagged chunks (suffix `u`/`r`/`h`/`x`),
decode each codec, recombine, b64decode → uu-decode → bz2-decompress → XOR
with `key[-1]`. Then scan the stub source for the webhook regex
(`https://discord(app)?.com/api/webhooks/\d+/[\w-]+`), the 8 wallet
addresses (address_replacer block) and the toggles; **flag a second
exfil to `login.blackcap-grabber.com:3000/premium/`** (dual hook).

JSON output shape: shared `grabberkit.Report` — `tool, version,
input{path,size,sha256}, family, identified, components[] (builder /
obfuscator / kit docs), config{fields — 17 placeholder keys + author
wallet}, iocs{eth_wallets, gates}, artifacts[], notes`. Static parsing
only; never executed; no network; no writes outside the CWD JSON.

## 6. IOCs

| IOC | Kind | Source |
|---|---|---|
| `https://login.blackcap-grabber.com:3000/premium/` | **dual-hook exfil gate** (steals from the kit's own operators; "uwu" webhook; hex form in inject.js) | README.md:4-8 |
| `0x4c305D9d4CdF740FF4f2166ecF65c1DF73e93472` | author fallback ETH wallet ("You can also put mine") | builder.py:85 |
| `github.com/Inplex-sys/BlackCap-Grabber-NoDualHook` | kit mirror (no-dual-hook fork) | README.md:35 |
| `github.com/KSCHdsc/BlackCap-Inject` | dual-hook dropper (index.js) | README.md:4,11 |
| `raw.githubusercontent.com/KSCHdsc/BlackCap-Assets` | assets host | README |
| `auoiwhgoawhg` | build artifact (zlib wrapper filename) | builder.py:356 |

No live operator webhook exists in the corpus (builder is a template).
Per-build operator-controlled values (do not block-list blanks):
`WEBHOOK_HERE`, all 8 clipper wallets, toggles.

## 7. Validation record

From `work/validations/blackcap-grabber.json` (target
`work/x/source-codes/blackcap-grabber-zip/BlackCap-Grabber/builder.py`):

* **Result:** exit 0, `identified: true` (anchors `auoiwhgoawhg` + author
  ETH + `dezdmeqazl`, score 9); the full 17-placeholder contract and the
  author-fallback ETH IOC recovered; `obfuscation.py` identified as the
  obfuscator (`fcpckk`); `README.md` identified as kit docs with the
  dual-hook gate IOC.
* **Victim paths validated with synthetic vectors** built per the
  builder's own algorithm: (a) zlib-eval wrapper `.py` (b'…' literal
  unescaped + zlib), (b) the **full obfuscation.py codec chain** (XOR
  key[-1] + bz2 + uu + b64 + 4 chunks u/r/h/x incl. Python base85
  decode), and (c) a PyInstaller CArchive exe with the marshal bytes blob
  — all three recovered the stub webhook + wallets.
* **Negative control:** berserk `Berserk.py` fed to the extractor —
  correctly **not** identified.
* `built: true`; the analysis-side round-trips
  (`blackcap_crypto_check.py`) backstop the codec constants.

## 8. Limitations & known gaps

1. **Stub `main.py` is missing from the corpus** — placeholder *names*
   are proven from the builder's replace chain, but the stub-side literal
   forms, the exact dual-hook implementation and any additional stub
   constants are README-inferred only. Config-vector confidence is solid
   (builder contract); stub internals MEDIUM.
2. **`_0x711` naming may be inherited** from a public Hazard-lineage
   obfuscator (the README admits forks) — treated as corroborating, never
   identifying.
3. **`checkip`/anti-debug details ("AntiDebug More Powerfull (check ip)"
   v2.3.9) unverified** — stub absent.
4. Version drift: changelog spans v1.9→v2.3.9; the 17-field contract is
   the snapshot of the shipped builder; older/newer forks (the NoDualHook
   fork explicitly) may differ — the dual-hook gate may be *absent* in
   forks while the rest matches.
5. `requirements.txt` (176 B) was not examined for pinning details — low
   value, noted as an open item by the analysis.
