# PentagonStealer — family reference

PentagonStealer ("Pentagon Stealer") is a **Python 3 "gate-server"
stealer kit** shipped as a single-file stub source (`main.py`, 674 lines)
— no builder, no panel, no binaries in the corpus. Config is
**hand-edited plaintext** in the source: the numeric operator id
(`userid = 3`, sent as `X-User-Identifier`), the gate base URL
(`MAIN_URL = "https://stealer.cy"`) and six fixed endpoints
(`/create_log`, `/log_data`, `/log_files`, `/delivery`, `/exodus`,
`/atomic`). Uploads are tied together with a `log_uuid` carried in
`X-Trace-ID`. The kit's distinct behavior is **Exodus/Atomic wallet
app.asar replacement injection**, with the malicious `app.asar` hosted by
the gate itself at `/exodus` and `/atomic` (and the log uuid dropped into
`LICENSE`/`LICENSE.electron.txt`). Code lineage is shared with
KRY-Stealer (`create_log`/`log_uuid` flow + the cookie-expiry constant
`13355861278849698`) — Pentagon is the **panel/gate variant** of that
template, KRY the webhook variant. The extractor recovers the gate URL,
operator id, staging path, endpoint set and protocol headers from source
or PyInstaller builds.

## 1. Family overview

* **Lineage**: generic Python Chromium-stealer template
  (Stealerv37-style browser lists); shared constants with KRY-Stealer
  (`create_log`/`log_uuid` + `13355861278849698`) — common ancestor
  confirmed, derivation direction unknown. Pentagon = gate variant,
  KRY = webhook variant (`MAIN_URL = "WEBHOOK_HERE"`).
* **Versions covered**: the single `main.py` snapshot. Era hint: UA
  `Chrome/131.0.0.0` (late-2024); no other version/date strings.
* **Language/runtime**: Python 3 single-file source; self-installs deps
  at runtime (`pip install pycryptodome pypiwin32 pywin32 requests
  websocket-client`). Deployment as raw `.py` or PyInstaller onefile is
  an inference (no shipped binary in corpus).
* **Packer**: n/a (source).
* **Steal scope**: Chromium passwords/cookies (`decrypt_data` AES-GCM
  v10/v11 + DPAPI), Discord tokens (validated against
  `discord.com/api/v9/users/@me`), Exodus/Atomic wallet injection,
  file delivery to the gate.
* **Components inventory** (corpus `work/x/source-codes/
  pentagon-stealer-zip/`):

| path | size | sha256 | role |
|---|---|---|---|
| `Pentagon-Stealer/main.py` | 33 743 B | `1596adfdc7f00ac104af9098a0bf3c7a40d95f8078a04d66c1a86df9051f6847` | stub source (the whole kit) |

No builder PE, no panel, no binaries.

## 2. Kit provenance

Ultimate-Stealer-Collection source-codes entry ("pentagon-stealer-zip"):
one self-documenting `main.py`, no README, no authored YARA/writeup/
extractor — everything re-derived by fresh static analysis. The unused
`cryptography.fernet` import (dead code) hints the source was copied
from a template that used Fernet for config. Operator id `userid = 3`
on gate `https://stealer.cy` is the kit author's demo operator. The
panel/gate software is not included; its API shape
(`create_log` → `log_uuid`) was reverse-engineered from the stub only,
and the `/create_log` response format is inferred from code.

## 3. Technical analysis

### Config storage — plaintext source assignments

No encryption, no placeholder substitution, no builder — hand-edited:

| field | value | site |
|---|---|---|
| `userid` | `3` (operator id, sent as `X-User-Identifier`) | `main.py:14` |
| `MAIN_URL` | `"https://stealer.cy"` (gate base) | `main.py:35` |
| `STORAGE_PATH` | `APPDATA\Microsoft Store` (loot staging dir) | `main.py:34` |
| endpoints | `/create_log`, `/log_data`, `/log_files`, `/delivery`, `/exodus`, `/atomic` | fixed strings |

In a shipped PyInstaller build the same values sit as plain strings in
the embedded `main.pyc` (marshalled constants) — recoverable via the
extractor's CArchive/PYZ walk, or classically via pyinstxtractor +
decompyle / `strings`.

### Crypto

| layer | algorithm | key material |
|---|---|---|
| config | **none** — plaintext (Fernet import dead code) | n/a |
| victim Chromium v10/v11 | `decrypt_data()` `main.py:273-280`: `[3B "v10/v11"][12B IV][ciphertext][16B GCM tag]`, AES-256-GCM, tag stripped without verification (plaintext minus last 16 bytes) | DPAPI-unwrapped master key from `Local State → os_crypt.encrypted_key` (strip 5-byte `DPAPI` prefix) |

No kit-level key material (no hardcoded AES key, no Fernet key).

### Gate protocol & behaviors

* `POST MAIN_URL + /create_log` (with `X-User-Identifier`) → `log_uuid`;
  all subsequent uploads carry `X-Trace-ID: <log_uuid>` — the header pair
  ties uploads to the created log.
* **Wallet injection**: victim's Exodus/Atomic `app.asar` replaced with
  the malicious build fetched from `https://stealer.cy/exodus`
  (`main.py:321`) / `https://stealer.cy/atomic` (`main.py:341`); the
  `log_uuid` is dropped into `LICENSE` / `LICENSE.electron.txt` so the
  trojanized wallet reports through the same log.
* Single-run mutex: **directory-existence marker**
  `LOCALAPPDATA\HD Realtek Audio Player` (main.py:41-44) — a decoy-named
  mutex dir, family-exclusive.
* Token validation against `discord.com/api/v9/users/@me` (benign).

## 4. YARA suite — `rules/pentagonstealer_suite.yar`

Two rules (no PE guard — the anchors fire on source text as shipped):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `PentagonStealer_Suite` | 3 | high | `https://stealer.cy` (gate) or `HD Realtek Audio Player` (mutex dir) — either alone identifies |
| `PentagonStealer_Suite_Support` | 1 | low | 2-of-3: `X-User-Identifier`, `X-Trace-ID`, `13355861278849698` |

Anchor table (analysis anchors.json):

| anchor | context | weight |
|---|---|---|
| `https://stealer.cy` | MAIN_URL gate base, main.py:35 — family-exclusive domain | 3 |
| `HD Realtek Audio Player` | LOCALAPPDATA mutex-marker dir, main.py:41-44 | 3 |
| `X-User-Identifier` | operator-id header, main.py:624 | 2 |
| `X-Trace-ID` | log_uuid header, main.py:297/644 — unique in corpus, generic header name in the wild | 2 |
| `13355861278849698` | cookie-expiry constant in Netscape cookie lines — **shared with KRY-Stealer** | 1 (lineage only) |

**Lineage notes.** `work/demotion_log.json` has **no pentagon-stealer
entry** — no anchor was demoted; the KRY-shared constant
`13355861278849698` was placed in the support tier by design (never
identifies alone), and `create_log` (generic gate verb) and
`dQw4w9WgXcQ` (universal Discord-token marker) were never used as
anchors. FP matrix (`work/fp_matrix.json`): the suite fires on the
family's own `main.py` only — zero outgoing cross-family fires.
**Incoming** hits on `main.py` (for the orchestrator): the generic
`REDLINE_WALLET_PARSER_CONFIG` and `META_WALLET_EXTENSION_HUNT`
(wallet-extension/broswer-list machinery shared across Python stealers).

## 5. Extractor — `toolsrc/pentagonstealerextractor` (binary: `extractors/PentagonStealer`)

```
Usage:   extractors/PentagonStealer <sample-path>
Output:  [PentagonStealer] progress lines on stdout
         PentagonStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit` (PyInstaller CArchive/PYZ readers,
marshalled-constant lifters). Static parse only; never executed; no
network; no writes outside the CWD JSON artifact. Dispatch: PE with a
PyInstaller CArchive → binary path; text → source path.

* **Identification gate**: a weight-3 anchor (`https://stealer.cy` or
  `HD Realtek Audio Player`) identifies; the `X-User-Identifier` +
  `X-Trace-ID` pair corroborates (both required together); the
  KRY-shared constant `13355861278849698` and `create_log` never
  identify alone.
* **Source path** (variant `stub_source`): regexes
  `^MAIN_URL\s*=\s*"([^"]+)"` (gate), `^userid\s*=\s*(\d+)$`
  (operator id), `STORAGE_PATH\s*=\s*os.path.join\(APPDATA,\s*"([^"]+)"\)`
  (staging dir) and `MAIN_URL\s*\+\s*"(/[a-z_]+)"` (endpoint set);
  emits both protocol headers as identifiers.
* **PyInstaller path** (variant `built_sample`): robust CArchive/PYZ
  walk; lifts marshalled constants from the `main` entry member and
  scores anchors over the combined string set; recovers the same
  config fields.
* **Crypto**: none applied to config; victim-data layout documented,
  DPAPI-bound, not exercised.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{MAIN_URL,
userid, STORAGE_PATH, protocol_header_userid, protocol_header_trace,
endpoints[]}}, iocs{gates[]}, notes`.

## 6. IOCs

| kind | value | source |
|---|---|---|
| gate URL | `https://stealer.cy` | `main.py:35` |
| malicious `app.asar` downloads | `https://stealer.cy/exodus`, `https://stealer.cy/atomic` | `main.py:321,341` |
| operator id (demo) | `3` (X-User-Identifier) | `main.py:14` |
| token validation (benign) | `discord.com/api/v9/users/@me` | `main.py:304` |
| mutex marker dir | `%LOCALAPPDATA%\HD Realtek Audio Player` | `main.py:41-44` |

Per-build operator-controlled: `userid`, `MAIN_URL`, `STORAGE_PATH`.

## 7. Validation record

`work/validations/pentagon-stealer.json`:

* **Target**: `…/pentagon-stealer-zip/Pentagon-Stealer/main.py` —
  **exit 0, identified: true** via 4 anchors (`stealer.cy` gate +
  `HD Realtek Audio Player` mutex dir + the `X-User-Identifier`/
  `X-Trace-ID` header pair, score 12) → `stub_source` with
  `MAIN_URL = https://stealer.cy`, `userid = 3` (the author's demo
  operator id), `STORAGE_PATH = Microsoft Store`, all 6 endpoints and
  both protocol headers.
* **PyInstaller victim path** validated on a synthetic CArchive fixture
  (`main` entry member; gate + header pair + endpoint set recovered,
  `built_sample`, score 11) — no real packed build exists in the corpus.
* **Negative control**: kry `babababa.py` (shares only the lineage
  constants `13355861278849698` + `create_log`) — **not identified,
  exit 0**.
* Config is hand-edited plaintext; no crypto (Fernet import is dead
  code). Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No shipped binary in the corpus** — the PyInstaller presence is
   inference (runtime `pip install` self-dependency logic suggests raw
   Python or a PyInstaller onefile with a real interpreter); the
   packed-build vector is fixture-validated only.
2. **Gate/panel software not included** — API shape reconstructed from
   the stub; the `/create_log` response format (`log_uuid`) is inferred
   from code, not observed.
3. **KRY relationship direction unknown** — shared ancestor confirmed
   by two constants; which derived from which is unresolved.
4. **Domain-limited identification**: `stealer.cy` is a single gate
   domain; an operator repointing `MAIN_URL` to a new gate while
   stripping the mutex-dir name leaves only the support-tier header
   pair — lineage-level, not family.
5. The wide-string form of `stealer.cy` for PE binaries (ascii + wide
   scan) is noted in the analysis but only the ascii form is encoded
   in the shipped rule.
6. Operator `userid = 3` is the kit author's demo value — do not treat
   as live campaign attribution.
