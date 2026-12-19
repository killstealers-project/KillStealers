# ZTrace Web Stealer — family reference

ZTrace-Web-Stealer (branded **"ZeroTrace Panel"**, Telegram
`t.me/ZeroTraceDevOfficial`) is a Go 1.24 kit marketed as "educational
data-extraction simulation" (module name `asd`). It is two Go programs
with **no builder**: a victim `stub/` (Windows, `-H=windowsgui`) that
harvests browser passwords/cookies/history/bookmarks/downloads/autofill
(Chromium DPAPI+AES-GCM incl. Opera/OperaGX variants, plus a **custom
Yandex browser local-encryptor implementation**), Discord tokens,
Telegram tdata, wallet files, a full-display screenshot and documents
from Desktop/Documents/Downloads — staged into a `Results\` folder,
zipped under a random 16-char name and **uploaded over HTTP to the panel
with the hardcoded login `admin` / `securePa$$word123`** — and a Gin
web panel `gopanel/` (`/login` session cookie, `/upload`,
`/logs`, `/checker`, `/download/:id`, port 8080) that stores and serves
the stolen zips. All config is **plaintext Go constants** (no
serialization, no crypto): the C2 endpoint
`http://51.38.196.118:8080` in `stub/main.go continuewithme()` (the
README instructs operators to edit exactly that line) and the panel
credentials on both sides of the channel. Because the credentials are
compile-time constants mirrored in stub and panel, **every deployed
ZTrace panel in the wild accepts the kit defaults**.

## 1. Family overview

* **Identity:** "ZTrace-Web-Stealer" / "ZeroTrace Panel"; Telegram
  `t.me/ZeroTraceDevOfficial`; Go 1.24 (module `asd`).
* **Language/runtime:** Go — stub built with
  `go build -gcflags="all=-N -l" -ldflags -H=windowsgui` (build.txt);
  panel is Gin.
* **Packer:** none (the author recommends UPX but does not apply it;
  output is ~20 MB).
* **Exfil:** HTTP upload of a zip of `Results\` to the panel
  (`POST /upload` after `/login` with the default credentials); the
  panel serves the zips back at `/download/:id`.
* **Author-acknowledged gaps (README):** the `Results` folder + random
  zip are visible to the victim; the console is not fully hidden; ~20
  MB output.
* **Component inventory** (source-only corpus, under
  `x/source-codes/ztrace-web-stealer-zip/ztrace-web-stealer-tool-main/`):

| file | role | lines | sha256 |
|---|---|---|---|
| `stub/main.go` | victim stub entry + C2 uploader | 788 | `208a0bba3b5ceb92d3a0da83f02c0320e583da8c8a46caaa50094b3b89f7dfbd` |
| `stub/passwords/passwords.go` | Chromium password grab (DPAPI+AES-GCM) | — | — |
| `stub/cookies/cookies.go` | cookies (Netscape-format export) | — | — |
| `stub/yandex_decrypt/yandex_decrypt.go` | Yandex browser local encryptor | 392 | `6e4f63c64771b61ea4f670d9816ce2f85051d86cf72983667f585456ae7681bf` |
| `stub/messengers/messengers.go` | Telegram tdata copy | — | — |
| `stub/wallets/wallets.go` | wallet-files grab | 323 | — |
| `stub/{bookmarks,downloads,history,searchandcopy,discord}…` | other collectors | — | — |
| `stub/build.txt` | build command | — | `343d6bc27e71652ab718936f344fce2cc8b3af01530070e4b01633ca4d36ab93` |
| `gopanel/mypanel.go` | Gin C2 panel | 430 | `70af1b4407a7317bf6e3db2019d4c406dc2813f553b4e08a7ff7964d9c3f0945` |
| `gopanel/templates/{login,home,index,checker}.html` | panel UI ("ZeroTrace Panel") | — | — |
| `README.md` | instructions (IP/port edit in `continuewithme`) | — | `51aa1c4589194c712788b666c6b3dbe6eb248045ef06133175a015ec2f53ef12` |

builder=false (config is hand-edited in `main.go`), stub=true,
panel=true.

## 2. Kit provenance

Free source distribution (GitHub-style zip
`ztrace-web-stealer-tool-main`), inside the Ultimate-Stealer-Collection
batch under `x/source-codes/`. The README is the build/run doc and the
de-facto sale text: edit IP/port in `continuewithme()`, the build.txt
command, the author's known-issues list, contact
`t.me/ZeroTraceDevOfficial`. The "educational data-extraction
simulation" framing is the marketing wrapper. No authored YARA/writeup;
re-derived by fresh static analysis (W5-a).

## 3. Technical analysis

### Config storage — three plaintext constants

* **Stub C2 endpoint:** `stub/main.go continuewithme()` L605:
  `defaultServerURL := "http://51.38.196.118:8080"` — the operator
  edits source (README: "open main.go … find the func continuewithme()
  … you will see IP and Port"). In a compiled stub it is a plaintext
  Go string in `.rodata`.
* **Panel credentials (both sides hardcoded):** `admin` /
  `securePa$$word123` — `gopanel/mypanel.go` L34-35
  (`AdminUsername`/`AdminPassword`) and the stub's login call sites
  (`main.go` L487/L551). Changing them requires rebuilding **both**
  components; most deployments likely keep the defaults, so panels are
  effectively open to anyone who knows the kit.
* **Panel port:** 8080 on both sides (README says keep them equal).
* Other constants: `Results` staging-folder name; the zip name is
  `generateRandomString(16) + ".zip"`.

No serialization, no builder app, **no config crypto**.

### Victim-data crypto (read from source)

* Chromium passwords: DPAPI (`CryptUnprotectData` via golang.org/x/sys +
  local `procDecryptData`) for the master key, then AES-GCM ("v10"
  prefix) — `passwords.go`.
* **Yandex browser (yandex_decrypt.go):** SQLite `active_keys.
  sealed_key` → PBKDF2-HMAC-SHA256 (iterations from the sealed_key JSON)
  → AES-256-GCM private-key decrypt (nonce = first 12 bytes, salt as
  AAD) → PKCS8 RSA private key → RSA-OAEP(SHA-256) unwrap of the
  encryption key → strip the Yandex signature `08 01 12 20`;
  `local_encryptor_data` blob → AES-256-GCM with that key → 32-byte
  data key (prefix `v10`, ≥96 bytes). This matches the public
  "yandex-browser-passwords" technique family.
* Panel session cookie: HMAC-signed with a per-run random 32-byte
  secret (not config).

### Exfil chain (stub)

login (`admin`/`securePa$$word123`) → `POST /upload` of the random-name
zip → panel stores under `uploads/` as `<id>_<zipname>` → operator
downloads via `/download/:id`. The `/checker` page exists but its logic
was not examined in depth (§8).

## 4. YARA suite — `rules/ztraceweb_suite.yar`

2 public rules, `meta.family = "ZTrace Web Stealer (ZeroTrace Panel)"`,
PE-guarded.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `ZtraceWeb_Suite` | 3 (high conf.) | any of: `securePa$$word123` (in every stub EXE; identifies every panel deployment), the default C2 `http://51.38.196.118:8080`, `ZeroTrace Panel` (panel HTML) | PE and 1-of-3 |
| `ZtraceWeb_Suite_Support` | 1 (low conf.) | 2-of-5: `continuewithme`, `ZeroTraceDevOfficial`, `{08 01 12 20}`, `local_encryptor_data`, `Results` | PE and 2-of-5 |

Anchor table (from `work/analysis/ztrace-web/anchors.json`):

| anchor | kind | context | weight |
|---|---|---|---|
| `securePa$$word123` | string | default panel credential, hardcoded on BOTH stub (login calls) and panel (AdminPassword) | 3 |
| `http://51.38.196.118:8080` | string | default C2 endpoint in `continuewithme()` L605 (live IOC; editable per build) | 3 |
| `ZeroTrace Panel` | string | panel HTML branding (login/home/index/checker) | 3 |
| `continuewithme` | string | the quirky function name holding the C2 URL — README-documented edit site | 2 |
| `ZeroTraceDevOfficial` | string | actor TG channel in README | 2 |
| `08 01 12 20` | hex | `yandexSignature` (Yandex key prefix) — **shared with the public Yandex-decryptor lineage** | 2 → support-only |
| `local_encryptor_data` | string | SQLite meta key of the Yandex chain — same lineage note | 2 → support-only |
| `Results` | string | victim-side staging folder — generic name | 1 (combo only) |

**Lineage notes:** no demotions are recorded for this family in
`work/demotion_log.json`, but the FP matrix
(`work/fp_matrix.json`) records one real cross-family fire:
**`ZtraceWeb_Suite_Support` fires on the salsa-stealer build outputs**
(`Salsa/obj/Debug/Stealer3.dll`, `Salsa/obj/Release/Stealer.dll`) —
verified on bytes: those DLLs contain both the Yandex-decryptor
signature `{08 01 12 20}` **and** the generic `Results` string, i.e. 2
-of-5 support hits. That is precisely why the suite header demotes
`08 01 12 20`, `local_encryptor_data` and `Results` to the
supporting-only tier: the Yandex constants match the public
Yandex-browser-password-decryptor tool lineage (any stealer embedding
that technique carries them), and `Results` is a generic staging-folder
name. The weight-3 identifiers (the credential string, the default C2,
the panel branding) have **whole-corpus uniqueness**:
`securePa$$word123` occurs in exactly 2 files across the entire corpus
(the kit's own stub+panel sources) and `51.38.196.118` in exactly 1
(stub/main.go). The `ZtraceWeb_Suite` identifying rule fires on nothing
outside the family; no other suite fires on this corpus.

## 5. Extractor — `toolsrc/ztracewebextractor` (binary: `extractors/ZtraceWeb`)

```
Usage:   extractors/ZtraceWeb <sample-path>
Output:  [ZTrace] progress lines on stdout
         ZTraceWeb_extractor_output.json in the CWD, announced with
         KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also for identified:false)
         2 = usage, 1 = operational failure
```

Go (grabberkit scaffold). Static only. Accepts the compiled stub PE, the
panel PE, or kit source files.

**Identification gate** — whole-corpus-unique anchors only:
`securePa$$word123`, the default C2, `ZeroTrace Panel`,
`continuewithme`, `ZeroTraceDevOfficial`, or the Yandex combo
(`local_encryptor_data` + `{08 01 12 20}`/`yandexSignature`). The
generic `Results`+`/upload` combo was tested during validation and
**removed after it false-positived** on `krysa-mini.exe` (§7).

**What it extracts:**

* **C2 endpoint:** the kit default verbatim ⇒ `c2_state:
  kit_default`; otherwise a `^https?://<ip>` rodata regex — **bounded
  port scan** (longest digit prefix ≤ 65535 after `:`), because Go
  strings are unterminated in `.rodata` — ⇒ `c2_state:
  operator_edited`; `panel_port` parsed from the URL.
* **Panel credentials:** `admin` / `securePa$$word123` (the pair
  emitted as an IOC with the "every deployed panel accepts the kit
  defaults" note).
* **Variant classification:**
  * `stub` — creds/C2 + `Results` evidence: the full collector chain
    (browsers, Discord, tdata, wallets, screenshot, documents →
    `Results\` → random zip → `POST /upload`).
  * `panel` — `ZeroTrace Panel` branding, or `session_token` +
    `uploads` strings: the Gin panel route map.
  * `kit_artifact` — README / module source (config lives in
    `continuewithme()` + `mypanel.go`).
* **Yandex decryptor component** when the signature combo is present,
  with a `Crypto` entry documenting: no config crypto; victim-data =
  Chromium DPAPI+AES-GCM + the custom Yandex local-encryptor chain
  (PBKDF2-HMAC-SHA256 / AES-256-GCM / RSA-OAEP-SHA256).

**JSON output shape** (`grabberkit.Report`): `tool, version,
input{path,size,sha256}, family, identified, variant (stub | panel |
kit_artifact), components[{type, detail}], config{fields{server_url,
c2_state, panel_port, admin_username, admin_password}, config_notes},
crypto[{scheme, notes}], iocs{gates[], other[]}`.

## 6. IOCs

| kind | value | source |
|---|---|---|
| **live C2 panel endpoint** | `http://51.38.196.118:8080` (default `defaultServerURL` constant) | stub/main.go L605 |
| **panel credentials** | `admin` / `securePa$$word123` — default on every deployment (static finding; no panel was contacted) | gopanel/mypanel.go L34-35 |
| actor channel | `https://t.me/ZeroTraceDevOfficial` | README.md |
| panel fingerprint | upload storage `uploads/` (`<id>_<zipname>`), session cookie `session_token`, routes `/login` `/upload` `/logs` `/checker` `/download/:id` | mypanel.go |
| victim-side artifacts | `Results\` folder + random 16-char `.zip` next to the EXE | main.go |

Operator values: the C2 IP/port is edited per deployment (README
instructs); the credentials are compile-time constants on both sides —
likely unchanged in most deployments (§8).

## 7. Validation record

From `work/validations/ztrace-web.json` (source-only kit; the stub
needs CGO go-sqlite3 + module downloads and is unbuildable in the
sandbox, so the EXE leg was validated on a **real compiled Go PE** built
with the kit's own build flags):

* **EXE leg:** `work/fix/ztrace-web/ztrace_stub_replica.exe`
  (GOOS=windows, `go build -ldflags '-H=windowsgui'`, stdlib carrier
  embedding the kit's exact constants) — `identified: true`, exit 0:
  via `securePa$$word123` + default C2 + `Results`; extracted
  `server_url=http://51.38.196.118:8080` (`kit_default`),
  `panel_port=8080`, `admin`/`securePa$$word123` — exactly the three
  documented constants; the Go-rodata port scan bounded/validated.
* **Operator-edited replica** (C2 `http://45.155.205.33:8443`, creds
  unchanged): identified, `c2_state=operator_edited` — creds stay
  hardcoded in every stub per the kit design.
* **REAL source legs:** `stub/main.go` → `stub` variant (C2+creds from
  `continuewithme()`/login calls); `gopanel/mypanel.go` → `panel`
  variant (AdminUsername/AdminPassword); README.md + `yandex_decrypt.go`
  (`local_encryptor_data` + `08 01 12 20`) → `kit_artifact`.
* **Negative controls:** the generic `Results`+`/upload` gate was tested
  and **removed after it false-positived on `krysa-mini.exe`**; final
  gate leaves `krysa-mini.exe` and `Sryxen.cpp` correctly
  `identified: false`, exit 0.
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No shipped/built binary in corpus** — rodata claims are source
   -level (standard Go string storage); the EXE leg was validated on a
   self-compiled replica with the kit's own build flags, not on an
   operator-distributed stub.
2. **Default credential = threat-intel corollary, not verified live** —
   any discovered ZTrace panel should accept `admin`/
   `securePa$$word123`, but no panel was contacted (static-only
   pipeline).
3. **Yandex constants are lineage-shared** — `08 01 12 20` +
   `local_encryptor_data` appear in the public Yandex-decryptor lineage
   (and fire the support rule on salsa-stealer DLLs); they corroborate
   only, never identify.
4. **Panel `/checker` not examined** in depth.
5. **Operator credential changes require rebuilding both components** —
   unobserved in the wild; the corpus cannot say how often defaults
   survive, but the design pushes deployments toward keeping them.
6. **Port-scan heuristic** — the bounded `:port` scan over unterminated
   Go rodata strings is validated against ≤65535 but remains a shape
   heuristic; an IP-literal regex would miss DNS-based endpoints
   (operators are told to set "IP and Port", so IP-literals dominate).
