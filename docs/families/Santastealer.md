# SantaStealer (Blueline-derived, panel by "Unix") — family reference

SantaStealer is a **2-stage native C stealer** (MinGW64 x64, statically
linked SQLite) paired with a **FastAPI Python panel** (chunked upload +
merge + XOR-decrypt + a builder endpoint), branded "SantaStealer"
(Telegram `t.me/SantaStealer`, panel title "SantaStealer | Unix",
Discord `discord.gg/uniz`) by a Russian-speaking actor aliasing **"Unix"**
(Russian code comments throughout `server.py`). The C stub is
**Blueline-Stealer-derived** — the exfil protocol carries the hardcoded
`auth: @BluelineStealer` header and the panel's constants were taken "iz
dekompilivannogo koda" (from decompiled code). Config lives as plaintext
`.rdata` literals of the stub (UTF-16LE C2 IP at file offset 0x190044,
`/upload` endpoint, ASCII 64-hex auth token); loot is XOR-obfuscated with
the auth token and uploaded in 10 MB chunks. The extractor recovers the
C2 vector, the 18.7 KB module-grabber JSON, the second-stage payload PE
and the encrypted `f2 4e 42 ce` blobs.

## 1. Family overview

* **Name / brand:** "SantaStealer"; Telegram `t.me/SantaStealer`; panel
  titles "SantaStealer | Unix" and "Santa Stealer Panel |
  discord.gg/uniz". Actor alias "Unix" — Russian-language code comments
  ("Sohranyaem patched fail v papku builds"); same alias family as the
  separate UnixStealer corpus entries (actor hint, **not proven**).
* **Type:** 2-stage native C stealer + FastAPI panel:
  * stage 1 — `stub.exe` loader (`GetPayloadModuleHandle`,
    `payload_main`) that drops the embedded second-stage PE;
  * stage 2 — RCDATA 20 = 2.7 MB payload PE (also MinGW, browser
    harvesting);
  * inside both, RCDATA blobs starting with magic `f2 4e 42 ce`
    (encrypted module data, 1.6 MB / 2.6 MB — **not reversed**, §8);
  * panel — FastAPI (upload/merge/decrypt/builder endpoints).
* **Lineage:** **Blueline-Stealer-derived** — Blueline's C-stub +
  PHP-panel exfil style survives: multipart `/upload` + XOR'd zip loot +
  the `@BluelineStealer` auth branding.
* **Toolchain:** MinGW64 (MSYS2) — build paths `D:\W\B\src\build-MINGW64`
  in both PEs; statically linked SQLite.
* **First-seen:** nothing in the kit is externally dateable; no claim.

Components inventory:

| path | size | sha256 | role |
|---|---|---|---|
| `SantaStealer/stub.exe` | 6 190 080 | `e1c045c2c33ca3843dbb245bc81d4fa21cf84212af0bca14a5ed16b2bee0239d` | shipped stub (MinGW C, 11 sec, .rsrc 4.3 MB with payload + blob) |
| `SantaStealer/server.py` | 24 446 | `015079790d009f22b97e88817962f838b32e9b33d6c3c0c05e9fe9875f2d9a70` | FastAPI panel (upload/merge/decrypt/builder) |
| `SantaStealer/main.py` | 492 | `62146f0c4482353837750b1384b1b69e475cf52a296ada0de99adb28a83135be` | one-shot builder (IP patcher) |
| embedded `RCDATA /10/20` (→ `_w4a/santa_payload1.exe`) | 2 753 347 | `a2913dffa34b85e8a5edb00b688b5bccf00110ee9636988d4309129a7b665b8d` | 2nd-stage payload PE |
| embedded `RCDATA /10/27` | 1 673 675 | — | encrypted blob, magic `f2 4e 42 ce` |
| `templates/*.html`, `static/` | — | — | panel UI ("SantaStealer \| Unix") |
| `requirements.txt` | — | — | fastapi 0.115.5, uvicorn 0.32.1, python-multipart 0.0.18 |

## 2. Kit provenance

The kit arrived in the Ultimate-Stealer-Collection batch under
`source-codes/santastealer-7z/` as a **complete kit**: shipped stub PE,
FastAPI panel source, one-shot builder, panel templates/static assets
and requirements. Provenance is layered: the C stub descends from
**Blueline-Stealer** (constants re-used from decompiled code — the panel's
own comments say so, citing `patched.exe.i64_dump.txt` lines
18427-18436); the panel/builder side is authored by the "Unix" alias
(Russian comments, `discord.gg/uniz`, `t.me/SantaStealer` branding).
No README or sale thread ships. All KillStealers deliverables were
re-derived by fresh static analysis of the stub, payload and panel
source; the C2 vector is byte-verified at exact offsets (§3) and the loot
XOR round-trip was verified on synthetic bytes.

## 3. Technical analysis

### Config storage — verified in real bytes (stub `.rdata`)

| field | offset | form | corpus value |
|---|---|---|---|
| C2 host | **0x190044** | UTF-16LE, NUL-padded | `127.0.0.1` (local-test build; author template default `80.76.49.43` per `main.py:3`) |
| endpoint | **0x19005c** | UTF-16LE | `/upload` |
| multipart field | 0x190036 | UTF-16LE | `file` (POST) |
| auth token | **0x190098** | ASCII, 64 hex chars | `3eb81cc2b6ec0658e13798532a05514210d64f0488c7e5771175f5974325bae8` (sent as `auth: %s` header; checked by panel `EXPECTED_AUTH`, server.py:31) |
| module config JSON | 0x192120–0x196a80 (18 784 B) | ASCII JSON | see below |
| branding | 0x190126 | ASCII | `@BluelineStealer` |

The builder flow: `main.py:3` replaces the IP (always exactly one
occurrence, NUL-padded to the old length); the panel `/api/build`
re-patches from `127.0.0.1` similarly. Module JSON keys:
`anti_cis, exec_delay_seconds, env_licence, env_environment,
only_wallet_extensions, force_steam_reauth, fake_error, error_msg,
watermark (Santa ASCII + t.me/SantaStealer), file_extensions,
excluded_filetypes, excluded_file_names, max_file_size_mb, max_total_*,
search_paths, keyword_categories, applications`. HTTP UA is spoofed from
the installed Chrome/Edge/Opera version
(`Software\Google\Chrome\BLBeacon`).

### Crypto

* **Loot transport (Blueline legacy), documented in the panel
  (`server.py:83-130`) from the decompiled stub:**
  * `plain[0] = enc[0] ^ 0x33`
  * `plain[i] = enc[i] ^ key[i & 0x3F]` where **key = ASCII bytes of the
    64-char auth token** (NOT hex-decoded)
  * result = ZIP (`PK\x03\x04`), uploaded as `*.zip.NNN` 10 MB chunks
    (`filename.zip.001`…).
  * Round-trip verified on synthetic bytes (`analysis/_w4a`,
    `PK\x03\x04` recovered); **no real loot sample exists in the corpus**.
* 2nd-stage blobs with magic `f2 4e 42 ce` — **encryption not
  reversed** (§8).
* Browser decryption lives in the stage-2 payload (SQLite-driven; DPAPI
  calls not located in the quick scan — unverified).

## 4. YARA suite — `rules/santastealer_suite.yar`

Two rules. Like the Rose suite these are **deliberately not PE-guarded**
— the corpus includes the Python panel source and HTML templates that
must be scannable as kit artifacts:

| Rule | Weight | Detects what |
|---|---|---|
| `Santastealer_Suite` | 3 | any of: `t.me/SantaStealer` (watermark JSON / templates) / the auth token hex / `@BluelineStealer` |
| `Santastealer_Suite_Support` | 1 | `2 of them`: `discord.gg/uniz`, `"anti_cis": false`, `D:\W\B\src\build-MINGW64`, `GetPayloadModuleHandle` |

Anchor table (anchor → context → weight):

| anchor | context | weight | exclusive? |
|---|---|---|---|
| `t.me/SantaStealer` | watermark in stub JSON config @0x192876 + panel templates | 3 | yes |
| `3eb81cc2b6ec0658…325bae8` | auth token, stub @0x190098 / panel `EXPECTED_AUTH` | 3 | yes |
| `@BluelineStealer` | auth header value / panel `EXPECTED_W` @0x190126 | 3* | yes in this corpus — but a **Blueline-lineage marker** (treat as lineage-strong) |
| `discord.gg/uniz` | panel FastAPI title, server.py:24 | 2 | yes |
| `"anti_cis": false` | module config JSON key @0x192120 | 2 | yes |
| `D:\W\B\src\build-MINGW64` | MinGW debug build paths (stub + payload1) | 2 | yes |
| `GetPayloadModuleHandle` / `payload_main` | loader names in stub `.rdata` | 2 | loader-specific |

**Lineage notes.** `@BluelineStealer` is weight-3 *within this corpus*
(0 FP here), but it is the upstream Blueline family's branding carried by
the exfil protocol — on a broader corpus it identifies the
**Blueline-derived cluster**, so it is treated as lineage-strong rather
than Santa-exclusive evidence (the Santa-exclusive anchors are the
`t.me/SantaStealer` watermark and the kit's auth token). Cross-family
hits on *our* corpus (FP matrix, for the orchestrator): the generic
wallet-name meta rule `META_WALLET_EXTENSION_HUNT` fires on `stub.exe`
(the module JSON carries `only_wallet_extensions` / wallet lists) —
expected for any wallet-stealing payload; no other foreign suite fires
on the Santa corpus.

## 5. Extractor — `toolsrc/santastealerextractor` (binary: `extractors/SantaStealer`)

```
Usage:   extractors/SantaStealer <sample-path>
Output:  [SantaStealer] progress lines on stdout
         SantaStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false), 1 = operational failure, 2 = usage
```

Go, stdlib + shared `grabberkit`. Identification = anchor scoring over
the anchors table (a weight-3 hit gates; weak markers alone stay below
the gate).

* **PE branch (stub):** scans `.rdata` for the UTF-16LE C2 host
  (`d+.d+.d+.d+`, e.g. `127.0.0.1` @0x190044) adjacent to the UTF-16LE
  `/upload` endpoint → `c2 = http://<ip>/upload`; extracts the ASCII
  64-hex auth token (closest-to-endpoint heuristic disambiguates a second
  unrelated 64-hex string); carves and decodes the 18.7 KB
  module-grabber JSON (18 scalars + list counts; watermark carries
  `t.me/SantaStealer`); enumerates the 2nd-stage resources — RCDATA
  /10/20 payload PE (sha256 reported, matched against the analysis
  value `a2913dffa34b85e8…`) and RCDATA /10/27 `f24e42ce` blob; documents
  the loot XOR (`enc[0]^0x33`, then `data[i]^tokenASCII[i&0x3F]` →
  ZIP, `*.zip.NNN` chunks).
* **Panel source branch (text):** identifies `server.py`-style panel
  sources (anchors incl. `discord.gg/uniz`, `SantaStealer | Unix`),
  extracting `EXPECTED_AUTH` / `EXPECTED_W` constants.

JSON output shape (shared grabberkit envelope): `tool, version,
input{path,size,sha256}, family, identified, variant, components[],
config{fields{c2,c2_ip,endpoint,auth_token,anti_cis,exec_delay_seconds,
…module JSON scalars…,watermark}}, crypto[{scheme,key,notes}],
iocs{gates[],other[]}, artifacts[{kind,path,detail}], notes`.

## 6. IOCs

| kind | value | source |
|---|---|---|
| author default C2 | `http://80.76.49.43/upload` (template IP before local patching) | `main.py:3` |
| corpus stub C2 | `http://127.0.0.1/upload` (local-test build) | stub.exe `.rdata` @0x190044 |
| auth token (also loot-XOR key) | `3eb81cc2b6ec0658e13798532a05514210d64f0488c7e5771175f5974325bae8` | stub.exe @0x190098; server.py:31 |
| Telegram channel | `https://t.me/SantaStealer` | stub watermark; templates |
| panel Discord | `discord.gg/uniz` | server.py:24 |
| build machine | `D:\W\B\src\build-MINGW64` | stub.exe + payload1 debug paths |
| lineage marker | `@BluelineStealer` (auth header value) | stub.exe @0x190126, server.py:32, dashboard.html:278 |

## 7. Validation record

`work/validations/santastealer.json` — **real-binary validation** on the
shipped stub:

* **Target:** `SantaStealer/stub.exe` (sha `e1c045c2…`); exit 0,
  `identified: true`.
* **Config keys (byte-verified at the analysis offsets):** `c2, c2_ip,
  endpoint, auth_token` + the full module-JSON field set
  (`anti_cis, exec_delay_seconds, env_licence, env_environment,
  only_wallet_extensions, force_steam_reauth, fake_error, error_msg,
  watermark, file_extensions, excluded_filetypes, excluded_file_names,
  max_file_size_mb, max_total_file_size_per_file_type_mb,
  max_total_size_mb, search_paths, keyword_categories, applications`) —
  18.7 KB JSON carved and decoded (18 scalars + counts).
* **Second stage enumerated:** RCDATA /10/20 payload PE (2 753 347 B,
  sha256 `a2913dffa34b85e8…` — matches the analysis extraction) +
  RCDATA /10/27 `f24e42ce` blob (1 673 675 B).
* **Auth-token disambiguation:** the closest-to-endpoint heuristic picks
  the real token over a second unrelated 64-hex string.
* **Panel coverage:** `server.py` identified (score 8) with
  `EXPECTED_AUTH`/`EXPECTED_W` extracted.
* **Negative controls:** blank-grabber `stub.py` → not identified;
  `main.py` (the IP-patcher, no family markers) → score 0, correctly
  unidentified. Loot XOR crypto documented (synthetic round-trip in
  analysis).

## 8. Limitations & known gaps

1. **`f2 4e 42 ce` blob encryption unresolved:** the 1.6/2.6 MB encrypted
   module blobs in both stages were not reversed — likely the encrypted
   "modules" data; needs deeper RE of the loader. Their contents are
   invisible to this toolchain.
2. **Stage-2 browser-decryption path not fully mapped:** SQLite is
   visible but DPAPI calls were not located in the quick scan;
   browser-decryption claims for the payload are unverified.
3. **Loot XOR verified only synthetically:** no real uploaded loot
   sample exists in the corpus; the algorithm comes from the panel code
   with constants verified present in the stub.
4. **Corpus stub is the local-test build** (`127.0.0.1`); the
   author-default `80.76.49.43` is documented only from `main.py:3`, not
   byte-observed in a shipped build.
5. **"Unix" ↔ UnixStealer relationship unproven:** same alias and similar
   Russian comments, but no shared code was demonstrated — treat the
   alias overlap as a hint only.
6. **Blueline-lineage ceiling:** a Santa build with the Santa watermark
   stripped (Blueline `auth:` header left) scores Blueline-lineage, not
   SantaStealer — by design (§4).
