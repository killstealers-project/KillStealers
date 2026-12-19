# Vulturi Stealer — family reference

Vulturi Stealer is a Russian-market kit distributed here as a **cracked
build from lamp-ret.fun (2021)** — the builder banner reads "Vulturi
Stealer Cracked [lamp-ret.fun]", credit "Cracked by: Trouble and Eshelon
Mayskih", while the original author tag (`L1ghtM3n@protonmail.com`) sits in
every panel file. It is a three-piece kit: a .NET Framework 4.x builder
(.NET Reactor-style obfuscated, dnlib-based), a .NET stub whose strings are
AES-GCM obfuscated through embedded BouncyCastle, and a Python 3.8
Flask/uwsgi **panel** listening on `0.0.0.0:5050`. The client talks to the
panel over an HTTP gate `http://<panel>:5050/gate?username=<owner>` with
**RC4-encrypted payloads** — the per-owner RC4 key is stored in the panel's
SQLite `encryption` table and byte-replaced into the stub's `#Strings` key
slot by the builder. The extractor recovers the gate URL pieces, the
default/operator RC4 key and the embedded stub template; the stub-side
gate/username literals are AES-GCM blobs whose key derivation was not
recovered statically (confidence MEDIUM).

## 1. Family overview

* **Lineage/brand:** "Vulturi Stealer", original author
  `L1ghtM3n@protonmail.com`; this corpus copy is the lamp-ret.fun cracked
  edition (2021). No other corpus family shares any anchor (whole-corpus
  FP scan: zero hits).
* **Versions covered:** the single cracked build (no version literal
  anywhere; the builder output message is "Rebuilded!").
* **Language/runtime:** builder + stub **C# / .NET Framework 4.x** (PE32,
  CLR v4.0.30319); panel **Python 3.8 Flask + uwsgi**.
* **Packers/obfuscation:** builder carries a .NET Reactor-style protector
  (member names like `Resources_Invoker100663309`, Necrobit-like Invoker
  members); stub strings are AES-GCM-obfuscated base64 literals
  (BouncyCastle, `/GCM`, `AES`, `Key length not 128/192/256 bits`,
  `mac check in GCM failed` in #US).
* **Exfil protocol:** HTTP gate (port 5050), functions `fetch_options`
  (RC4-encrypted `SUCCESS:<apps>|<extensions>|<paths>|<maxsize>`) and
  `send_report` (RC4-encrypted ZIP in POST body + RC4+b64
  `counter/cookies/passwords/information` query args); panel-side Telegram
  notifier (`🗃 *Vulturi new report!*`). Browser passwords via the Chromium
  `encrypted_key`/`v10`/`v11` DPAPI path; FileZilla grabber with format
  string `Hostname: https://loliland.ru\nUsername: `.
* **Component inventory** (under `x/vulturi-stealer/vulturistealer-zip/
  VulturiStealer/`):

| Component | Path | Size | sha256 |
|---|---|---|---|
| Builder | `VulturiBuilder.exe` | 1,291,264 | `e660925a7cbb5b271d569b50285c862e20b5a15c8596b7442ec2a4c29bfcfd4e` |
| Stub (decoded from builder's base64 MZ Ldstr) | `analysis/_w1b/vulturi_stub.bin` | 297,984 | `a755f15181061057ff1c7869fcad12cce6cd68dfeb333318ee608c6ad5c2648c` |
| Panel source | `Panel/**` — `main.py`, `core/modules/{encryption,telegram,grabber,searcher,sorter,targets}.py`, `core/manager/api/{public,private}.py` | — | — |
| Panel DBs | `db/accounts.db`, `db/reports.db`, `db/bak/*`, `GeoLite2-City.mmdb` | — | — |
| deps | `dnlib.dll` (shipped with the builder — the rebuild engine) | — | — |

builder=true, stub=true, panel=true — one of the few full-stack kits in
the batch.

## 2. Kit provenance

Cracked-build market provenance, fully self-documented:

* Builder banner: "Vulturi Stealer Cracked [lamp-ret.fun]" + linkLabel
  `https://lamp-ret.fun/` and `© 2021 lamp-ret.fun` (builder #US).
* Crack credits: "Cracked by: Trouble and Eshelon Mayskih" (builder #US
  @0x1292fd) — identifies *this specific* cracked edition.
* Original author: `# Coded by L1ghtM3n@protonmail.com` header comments in
  4 panel templates (dashboard/converter/statistics/settings.html).
* The kit shipped with **live panel databases**: `db/accounts.db` holds
  owner accounts with per-owner RC4 keys (see §6) and a Flask
  `pbkdf2:sha256` admin hash; `db/reports.db`'s `sqlite_sequence` counts
  **130 reports** — the cracked kit leaked the cracker's (or a previous
  operator's) victim data.

The corpus arrived inside the Ultimate-Stealer-Collection batch; no
authored YARA or writeup shipped with it — every deliverable below was
re-derived by fresh static analysis (W1-b, anchors finished W4-c).

## 3. Technical analysis

### Builder UI and gate construction

Builder `#US` heap (UI strings in Russian, in order): `tbPanel` ("Панель:",
default `panel.com`), `tbKey` ("Ключ:", default
`Vulturi_YCMTgsBLMsQBcQYDfnjkuUXXorST`), button `tbBuild` ("Перестроить" =
rebuild) → output message "Rebuilded!". The gate URL is built as
`String.Concat("http://", panel, ":5050/gate")`. The whole stub template
travels inside the builder as **one giant base64 MZ Ldstr** (builder #US
@0x67123/raw 0x1ca5) decoding to the 297,984-byte `VulturiClient`
assembly; the shipped `dnlib.dll` indicates a dnlib-based rebuild.

### Config storage — three fields

```
panel_domain   → gate = http://<panel>:5050/gate
owner_username → query ?username=<owner> (default 'root')
rc4_key        → per-owner (default template key below)
```

**Stub template (decoded from the builder):**

* **RC4 key slot:** the literal `Vulturi_YCMTgsBLMsQBcQYDfnjkuUXXorST`
  appears **verbatim in the stub's `#Strings` heap** (ASCII, file offset
  0x3342c) among obfuscated type names (`Vulturi_<26 random>` — 1193
  identifiers in the template, re-counted W4-c). The builder
  **byte-replaces this slot** with the operator's key; a built stub carries
  the operator key at the same heap offset.
* **Gate URL pieces** in stub #US: `'http://'`, `'?username='`,
  `'fetch_options'`, `'send_report'` — plus **AES-GCM-obfuscated base64
  literals**:
  `DBMtXz9A6ZTtoBJXLAlMwjB1sttlDE6Kzpl43HXgvyY=`, `JQowSGo=`,
  `NjBpTFcK8/+ppg4+XmUwtT148plkaw==`,
  `VVJuHTNW8sH3915XeB1WyjV+sYthXEGSn8gtwHfn/CZsUzzC` — the encrypted
  panel/username values (assumption; not statically decryptable, §4).

**Panel side (source-documented):** `core/manager/api/public.py` — gate
handler for `fetch_options` and `send_report`; RC4 key =
`GetEncryptionKey(owner)` read from the SQLite `encryption` table
(`Panel/core/modules/encryption.py` holds the full custom RC4
implementation — S-box init + keystream XOR with b64 `Encrypt`/`Decrypt`
wrappers — the identical implementation on both ends).

### Crypto

* **RC4** (custom, identical on both ends): key = per-owner string.
  Template default `Vulturi_YCMTgsBLMsQBcQYDfnjkuUXXorST` (37 chars,
  verified byte-present at builder #US 0x62d51 and stub 0x3342c).
  Panel-side per-owner keys are 22 chars — key length is unconstrained by
  RC4. **Verified locally** on the shipped panel implementation:
  RC4(key, RC4(key, data)) == data (the shipped impl is idempotent).
  Attempting RC4(key) decryption of the stub's base64 literals yields
  garbage — they are AES-GCM blobs, not RC4.
* **AES-GCM** (BouncyCastle in the stub): obfuscates stub string
  literals. AES-GCM(nonce = ct[:12]) with keys {SHA256 / MD5 /
  zero-padded of the template key string} was tried on the four literals —
  **all failed**; key/nonce derivation is unknown without IL disassembly
  of the obfuscator's decryptor (open question, §8).
* Browser password decryption: Chromium `encrypted_key`/`v10`/`v11`
  DPAPI path (stub #US strings).

## 4. YARA suite — `rules/vulturistealer_suite.yar`

2 public rules, `meta.family = "Vulturi Stealer"`.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `VulturiStealer_Suite` | 3 (high conf.) | any of: `VulturiBuilder` (builder #Strings), `:5050/gate` (wide, builder #US), `Vulturi_YCMTgsBLMsQBcQYDfnjkuUXXorST` (template RC4 key, builder + stub) | 1-of-3 |
| `VulturiStealer_Suite_Support` | 1 (low conf.) | 2-of-6: `Vulturi_LoEMQKJQyNFiuMCohAatfAPkBQFAA` (first of the 1193-name cluster), `fetch_options` + `send_report` (wide gate API), `Cracked by: Trouble and Eshelon Mayskih` (wide), `L1ghtM3n@protonmail.com` (panel), `https://discordapp.com/api/v6/users/@me` (wide) | 2-of-6 |

Anchor table (from `work/analysis/vulturi-stealer/anchors.json`; all
offsets byte-verified W4-c):

| anchor | kind | context | weight |
|---|---|---|---|
| `VulturiBuilder` | ascii #Strings @0x65bd6 | builder assembly/module name | 3 |
| `:5050/gate` | wide #US @0x129181 | gate URL suffix | 3 |
| `Vulturi_YCMTgsBLMsQBcQYDfnjkuUXXorST` | ascii @0x62d51 (builder) / 0x3342c (stub) | default RC4 key slot | 3 |
| `Vulturi_<26+>` identifier cluster | ascii #Strings | 1193 obfuscated type names (family-unique); regex `Vulturi_[A-Za-z0-9]{26,}` ×100+ | 3 (cluster) / 2 (single name) |
| `fetch_options` / `send_report` | wide #US @0x3a4aa / @0x3a502 | gate functions 1 & 2 | 2 |
| `Cracked by: Trouble and Eshelon Mayskih` | wide #US @0x1292fd | cracked-build credit | 2 |
| `L1ghtM3n@protonmail.com` | ascii | panel source headers (4 templates) | 2 |
| `https://discordapp.com/api/v6/users/@me` | wide #US @0x3bbc4 | Discord token validation (old v6 API) | 1 |

**Lineage notes:** no demotions are recorded for this family in
`work/demotion_log.json` (no cross-family fires were ever observed —
every anchor scored zero hits in the whole-corpus FP scan). The one
deliberately demoted anchor is per the analysis itself:
`https://discordapp.com/api/v6/users/@me` — the old Discord v6 API string
is **semi-generic** (shared with older Discord stealers) and appears only
in the supporting rule, never identifying alone (documented in the suite
header as the family's single non-exclusive anchor). FP matrix
(`work/fp_matrix.json`): `VulturiStealer_Suite` fires only on the
family's own `VulturiBuilder.exe`; zero outgoing and zero incoming
cross-family fires.

## 5. Extractor — `toolsrc/vulturiextractor` (binary: `extractors/VulturiStealer`)

```
Usage:   extractors/VulturiStealer <sample-path>
Output:  [Vulturi] progress lines on stdout
         Vulturi_extractor_output.json in the CWD, announced with
         KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also for identified:false)
         2 = usage, 1 = operational failure
```

Go (grabberkit scaffold; PE/ECMA-335 parsing: `#US`/`#Strings` walks,
dual Unicode string walk). Static only.

**Identification gate** (family-specific only): `VulturiBuilder` in
`#Strings` (.NET metadata check), OR the wide `:5050/gate` marker, OR ≥50
`Vulturi_[A-Za-z0-9]{26,}` identifiers. The Discord v6 string never
participates in identification.

**Branches:**

* **Builder** (`VulturiBuilder` in #Strings or `:5050/gate`): dumps the
  #US heap; extracts panel default (`panel.com`), username default
  (`root`), default RC4 key (exact-length `Vulturi_` literal or template
  key), reconstructs `gate_url = http://<panel>:5050/gate`; emits cracked
  credits + lamp-ret.fun / L1ghtM3n IOCs; **decodes the giant base64 MZ
  Ldstr in-extractor** and runs the stub analysis on the decoded 297,984
  -byte template (recording its sha256) — the same sample yields both the
  builder-side and stub-side findings.
* **Stub** (cluster ≥50): locates the RC4 key slot — template default
  verbatim ⇒ `rc4_key_state: template_default`; otherwise reads the
  exact slot at the template `#Strings` heap offset (`templateKeySlotOff
  = 0x7ebc`, file 0x3342c) where the builder byte-replaces the operator
  key, with a Vulturi_-flanked literal heuristic as fallback; records
  `rc4_key_state: operator_key (…)`; emits a `Crypto` entry (RC4, key
  hex); documents `gate_url`/`owner_username` as AES-GCM-obfuscated —
  with the explicit note that they are **recoverable at the network
  layer** by RC4-decrypting captured `/gate?username=<owner>` traffic
  with the recovered key.
* Feature inventory components: gate API (`fetch_options`/`send_report`),
  Discord v6 validation, FileZilla loliland template.

**JSON output shape** (`grabberkit.Report`): `tool, version,
input{path,size,sha256}, family, identified, variant (builder|stub),
components[{type,version,detail}], config{fields{panel_domain, gate_url,
owner_username, rc4_key, rc4_key_state}, config_notes}, crypto[{scheme,
key_hex, notes}], iocs{gates[]…}, artifacts[{embedded_stub_template}]`.

## 6. IOCs

| kind | value | source |
|---|---|---|
| cracker forum | `https://lamp-ret.fun/` (linkLabel) + `© 2021 lamp-ret.fun` | builder #US |
| per-owner RC4 keys (panel DB) | `root` → `RW0cRe5Zs02XCURF84ns2Q`; `Light` → `GLzuSNE_-lqSWJJK9h4esQ` | `Panel/db/accounts.db` `encryption` table (sqlite read, verified) |
| template RC4 key | `Vulturi_YCMTgsBLMsQBcQYDfnjkuUXXorST` | builder #US @0x62d51 + stub @0x3342c |
| author contact | `L1ghtM3n@protonmail.com` | panel source headers |
| panel admin hash | account `root`, `pbkdf2:sha256:260000$sFpnT3AAk3ACgydh$30f93e0c…` | `Panel/db/accounts.db` |
| Telegram notify template | `🗃 *Vulturi new report!*` | `Panel/core/modules/telegram.py` |
| panel bind | uwsgi `0.0.0.0:5050` (gate port), https protocol | `Panel/config.ini` |
| FileZilla host fmt | `Hostname: https://loliland.ru\nUsername: ` | stub #US @0x3f8bd |
| panel stats | 130 reports in `sqlite_sequence` (kit shipped with victim data) | `Panel/db/reports.db` |

Gate URL `http://<panel>:5050/gate` is operator-supplied per build (do not
block-list the `panel.com` default blank).

## 7. Validation record

From `work/validations/vulturi-stealer.json`:

* **Target:** real corpus builder `VulturiBuilder.exe` — `identified:
  true`, exit 0, built: true. Builder #US gate pieces →
  `http://panel.com:5050/gate`, owner default `root`, default RC4 key
  recovered, cracked credits + lamp-ret.fun IOCs; the giant base64 MZ
  Ldstr was **decoded in-extractor** to the 297,984-byte VulturiClient
  stub (sha256 `a755f151…` matching the analysis artifact) whose
  in-memory stub analysis reports the 1193-name `Vulturi_` cluster +
  `fetch_options`/`send_report` gate API.
* **Standalone stub input** (`work/fix/vulturi-stealer/stub_template.bin`,
  decoded template): identified as `stub` with the template RC4 key slot
  (@0x3342c / heap 0x7ebc) and the AES-GCM-obfuscated gate/username
  documented as not statically recoverable (per analysis).
* **Built-stub path** validated on a fixture with the key slot
  byte-replaced by a 37-char operator key → `operator_key` recovered at
  the same heap offset.
* **Negative controls:** `dnlib.dll`, `Umbral.payload`,
  `SentinelStealer.exe` → `identified: false`, exit 0.
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **Stub AES-GCM literals unrecovered:** the four base64 literals holding
   (by assumption) panel domain + username cannot be decrypted statically —
   key/nonce derivation lives in the obfuscator's IL. The exact panel-URL
   slot in a shipped stub is therefore unverified; full stub config is a
   network-layer job (RC4-decrypt captured gate traffic with the
   recovered key).
2. **Builder write mechanism unproven:** how the builder writes the panel
   URL into the stub (byte-replace of an AES blob slot vs dnlib re-encode)
   is hidden behind the builder's obfuscated IL; the shipped dnlib.dll
   suggests dnlib-based rebuild but this was not reconstructed.
3. **RC4 key length ambiguity:** template key 37 chars vs panel DB keys 22
   chars — unconstrained by RC4; possible builder padding unverified.
4. **Confidence is MEDIUM, not HIGH** (recorded in anchors.json): the
   builder-side vector, RC4 key slot and panel-side key retrieval are all
   proven, but the full config vector from a shipped stub is not
   statically provable.
5. **Panel side not part of triage:** the YARA/extractor pair only covers
   builder and stub PEs; a live panel (`Panel/**` Python source) would be
   identified only via the `L1ghtM3n@protonmail.com` support anchor.
6. **Cracked-edition scope:** anchors like the Trouble/Eshelon credit tie
   the suite to this specific cracked build; an uncracked original or a
   re-cracked variant would rely on `VulturiBuilder`/`:5050/gate`/the
   identifier cluster alone.
