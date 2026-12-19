# SVC Stealer — family reference

SVC Stealer is a **server-side-gate stealer kit**: the native x64 C++
(MSVC-1700) victim stub never holds exfil credentials — it POSTs its exfil
ZIP to an operator-hosted PHP gate (`svcstealer/get.php`) via wininet with a
fixed multipart boundary, and the **gate** (holding the Telegram bot token +
chat id) forwards to Telegram `sendDocument` with the caption `🔥 SVC
STEALER: NEW LOG!`. The kit ships a Win32 dialog builder
(`SVCBuilder.exe`, author handle **@LLCPPC_REVERSE**, both PE sections named
`LLCPPC`) that embeds the full stub PE and patches the operator's panel IP
after a dialog input, writing `SVC_build.exe.llcppc`. Static extraction of a
victim build therefore yields only the **gate URL** — which is exactly the
actionable IOC; Telegram secrets are recoverable only from a seized
`get.php`. The extractor handles builder / stub / PHP-gate artifacts; all
config strings were byte-located at exact offsets in the real shipped
binary.

## 1. Family overview

* **Design**: server-side-gate architecture (see above). This is the one
  design in the corpus where *token hygiene* is enforced by construction —
  tokens never live in the victim binary.
* **Lineage**: standalone kit, authored under the `.llcppc` branding (the
  builder's own PE sections are named `LLCPPC`, output extension `.llcppc`,
  dialog title credits `@LLCPPC_REVERSE`).
* **Language/runtime**: victim stub = native **x64 C++ (MSVC-1700)** with
  statically linked sqlite3 + zlib/minizip, wininet transport, bcrypt/DPAPI
  (gdiplus screenshots, msi.dll inventory). Builder = x86 Win32 dialog app.
  Gate = PHP. No .NET, no Python.
* **Packer**: custom `.llcppc` toolchain on the **builder** (sections named
  `LLCPPC`, suspicious IMPORT data-directory spanning a whole section —
  possibly tampered data directories from the packing step); the stub itself
  is a standard MSVC PE.
* **Steal scope** (from stub strings): 8 Chromium browsers (Chrome/Edge/
  Brave/Opera/Vivaldi/Yandex/Comodo Dragon/UR) — Local State
  `encrypted_key`, Login Data, Cookies, History, Web Data (autofill
  `SELECT`/credit cards), downloads; UUID-based uid (`UuidCreate`),
  screenshot (gdiplus/GDI32), system inventory (GetVersionExW,
  GlobalMemoryStatusEx, K32EnumProcesses, GetLocalTime), MSI product info
  (msi.dll), sqlite-based DB dumps.
* **Components inventory** (corpus `work/x/svc-stealer/svc-stealer-zip/`,
  `SVC Stealer/`):

| component | path | size | sha256 (16-hex prefix) |
|---|---|---|---|
| builder PE (dialog + embedded stub) | `SVCBuilder.exe` | 1 216 632 | `1cb3de4ef8a1…` |
| PHP exfil gate (TG token/chatid live here) | `svcstealer/get.php` | 1 229 | `902db8afdb06…` |
| usage manual | `manual.txt` | 287 | `a09e5b6a8789…` |
| embedded victim stub PE (inside builder @ 0x33C) | — | 1 217 536 | machine 0x8664, 6 sections, EP RVA 0xD1404 |

No panel web UI (the gate is the whole "panel"). Gate requirements: uploaded
file field `log`, size ≥ 102 400, PK zip magic — else
`ERROR: Too small.` / `ERROR: Not a ZIP file.` / `ERROR.`.

## 2. Kit provenance

Ultimate-Stealer-Collection kit entry: the three-file kit (builder, gate,
manual) — **a real shipped binary** is present (the one family in its
analysis wave with one). Provenance evidence: the dialog author credit
`@LLCPPC_REVERSE` (RT_DIALOG 37 title), the `.llcppc` section/extension
branding, and the hardcoded **default gate IPs `185.81.68.156` and
`176.113.115.149`** shipping inside the builder template — i.e. the kit
author's own demonstration panel infrastructure. `manual.txt` documents the
6-step setup (BotFather → chatid → edit get.php → upload → build). Nothing
kit-authored (YARA/writeup/extractor) shipped — all deliverables were
re-derived by fresh static analysis of the real bytes (`_w4b/svc_pe.py` and
follow-up parses: outer PE, embedded x64 stub PE, RT_DIALOG 37, get.php
logic).

## 3. Technical analysis

### Config storage — exact (all plaintext `.rdata` in the stub)

| value | file offset in built stub | notes |
|---|---|---|
| gate path `/svcstealer/get.php` | 0xF3688 (builder-abs 0xF39C4) | fixed, never user-editable |
| gate IP #1 `185.81.68.156` | 0xF36A0 (builder-abs 0xF39DC) | patched by builder with operator IP |
| gate IP #2 `176.113.115.149` | 0xF36B0 (builder-abs 0xF39EC) | second/fallback slot |
| multipart boundary `----7d82751e2bc0858` | ~0xF3B48 region | fixed |
| `uid=%s&ver=%s` / `tsk=%s` POST formats | 0xF3984 / 0xF39FC | fixed |

Built-file offsets assume the builder writes the embedded PE (base 0x33C)
unchanged except the IP patch — derived from the template layout, byte-
verified inside `SVCBuilder.exe` (see §8 caveat).

* **Builder side (operator input)**: dialog `RT_DIALOG` resource id 37
  (file 0x12A1F0) — edit box "Your panel IP address (ex.: 127.0.0.1):" +
  hint label "Full URL to the panel must be like this:
  http://127.0.0.1/svcstealer/get.php" + button "GENERATE BUILD SVC
  STEALER"; output filename `SVC_build.exe.llcppc`; success/error strings
  "Build generated: SVC_build.exe.llcppc" / "Can't create file:
  SVC_build.exe.llcppc".
* **Gate side (operator edits before upload)**: `$botToken` / `$chatId`
  PHP vars (placeholders `'XXXX'`/`'XXX'` in the corpus) — the actual
  secret lives only on the operator's server.

### Crypto

| use | algorithm | key material | verification |
|---|---|---|---|
| victim browser decryption | DPAPI (`CryptUnprotectData`) master key + AES-GCM via `BCryptDecrypt`/`BCryptGenerateSymmetricKey` (`CryptStringToBinaryA` for b64) | per-victim | import list + `encrypted_key` string verified in embedded stub bytes |
| config (gate IP) | **none — plaintext strings** | n/a | byte-verified at the §3 offsets |
| log upload | multipart/form-data over wininet with fixed boundary | n/a | boundary string byte-verified |

No kit-embedded key material exists to decrypt — extraction is pure string
reading.

## 4. YARA suite — `rules/svcstealer_suite.yar`

Two rules, both PE-guarded:

| Rule | Weight | Confidence | Condition |
|---|---|---|---|
| `SvcStealer_Suite` | 3 | high | any of: `/svcstealer/get.php` ∨ `----7d82751e2bc0858` ∨ wide `SVC STEALER \| BUILDER (@LLCPPC_REVERSE)` |
| `SvcStealer_Suite_Support` | 1 | low | 2 of 6 corroborators |

Anchor table (anchors.json; every anchor unique across the 8 W4-b families):

| anchor | context | weight |
|---|---|---|
| `/svcstealer/get.php` | fixed gate URI path in **every** build (builder + stub), builder-abs 0xF39C4 — cheap and precise | 3 |
| `----7d82751e2bc0858` | hardcoded multipart/form-data boundary for the wininet log upload | 3 |
| `SVC STEALER \| BUILDER (@LLCPPC_REVERSE)` *(wide)* | builder dialog title (RT_DIALOG id 37, file 0x12A1F0) — author credit | 3 (builder-only) |
| `185.81.68.156` | default gate IP slot #1 (builder-abs 0xF39DC) | 2 — **IOC-watch only** (operators patch it) |
| `176.113.115.149` | default gate IP slot #2 (0xF39EC) | 2 — IOC-watch |
| `uid=%s&ver=%s` | stub POST body format to the gate (pair with the next) | 2 |
| `tsk=%s` | task POST format | 2 |
| `SVC_build.exe.llcppc` | builder output filename strings | 2 (builder-only) |
| `GENERATE BUILD SVC STEALER` *(wide)* | builder button label | 2 (builder-only) |

**Lineage notes.** `work/demotion_log.json` has **no svc entry** — no
anchor was demoted. The analysis itself quarantined the two default gate IPs
out of the identify tier deliberately (they are operator-patchable rotating
infrastructure → threat-intel watch, not YARA identification); the shipped
identify rule therefore keys on the fixed path, the fixed boundary and the
builder-only wide strings, with the POST-format pair/output name/button in
the support rule. FP matrix (`work/fp_matrix.json`): `SvcStealer_Suite` +
`_Support` fire **only on `SVCBuilder.exe`** — zero outgoing cross-family
fires, and **zero incoming** fires on the kit corpus.

## 5. Extractor — `toolsrc/svcstealerextractor` (binary: `extractors/SVC`)

```
Usage:   extractors/SVC <sample-path>
Output:  [SVC] progress lines on stdout
         SVCStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static parse only — never executed, no
network, no writes outside the CWD JSON artifact. PEs → PE leg; text →
gate-source leg.

**Identification gate**: any of the six anchors (gate path, boundary, the
`uid=%s&ver=%s`+`tsk=%s` pair, output name, wide dialog title, wide button).
The default gate IPs are *never* identification (operators patch them).

* **Builder variant** (`builder`): reports the RT_DIALOG-37 builder
  component; `@LLCPPC_REVERSE` → IOC; locates the **embedded victim stub PE**
  via an inner-MZ scan whose `e_lfanew` resolves to a valid `PE\0\0`
  (here: file offset 0x33C, machine 0x8664); `LLCPPC` ASCII → packer
  component (`.llcppc` toolchain branding).
* **Stub variant** (`stub`): x64 MSVC-1700 stub component (sqlite3/zlib
  statically linked, wininet transport); boundary → exfil component.
* **Gate config (both PE legs)**: IP-shaped ASCII strings (octets
  validated) inside a 512-byte window around each `/svcstealer/get.php` hit
  — the two template slots sit 0x18/0x28 past the path (byte-verified; the
  window tolerates builder-side re-alignment on patched builds). Emits
  `gate_url` = `http://<ip>/svcstealer/get.php` (+`gate_url_secondary`) as
  fields and IOCs, plus `panel_ip_1/2`, `upload_boundary`,
  `stub_post_formats`. Config notes distinguish the unpatched template
  (kit-default IPs) from an operator-patched build.
* **PHP-gate leg** (`php_gate`, for `get.php` inputs): marker caption
  `SVC STEALER: NEW LOG!`; regexes `\$botToken\s*=\s*'…'` /
  `\$chatId\s*=\s*'…'` — placeholder `'XXXX'`/`'XXX'` values are reported
  with a note (operator fills before upload); a *configured* gate yields the
  **live operator Telegram credentials** as IOCs.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{},
gate_url, gate_url_secondary, …}, config_notes, iocs{gates, other},
notes`. Variants ∈ {`builder`, `stub`, `php_gate`}.

## 6. IOCs

| kind | value | source |
|---|---|---|
| **gate IP (live infra shipping as kit defaults)** | `185.81.68.156` | SVCBuilder.exe @0xF39DC |
| **gate IP (secondary)** | `176.113.115.149` | SVCBuilder.exe @0xF39EC |
| gate path | `/svcstealer/get.php` (uploads field `log`, min 102 400 B, PK zip; forwards to Telegram `sendDocument`) | get.php |
| author handle | `@LLCPPC_REVERSE` (dialog title) | SVCBuilder.exe |
| branding | `.llcppc` output extension + `LLCPPC` section names | SVCBuilder.exe |
| stub transport | wininet-only, UA `Mozilla/5.0`, fixed multipart boundary `----7d82751e2bc0858` | embedded stub |
| operator secrets | **NOT in corpus** — `$botToken='XXXX'`/`$chatId='XXX'` placeholders in get.php; recoverable only from a seized gate | get.php |

## 7. Validation record

From `work/validations/svc-stealer.json`:

* **Target**: `work/x/svc-stealer/svc-stealer-zip/SVC Stealer/SVCBuilder.exe`
  — **exit 0, identified: true** via all 6 anchors (gate path @0xF39C4,
  boundary, `uid=%s&ver=%s`+`tsk=%s` pair, `SVC_build.exe.llcppc`, wide
  dialog title + button). The **embedded x64 stub was located by the
  inner-MZ+PE scan at file offset 0x33C**; both kit-default gate IPs were
  recovered from the IP-shaped-strings-near-gate-path window **exactly at
  the analysis offsets** (185.81.68.156 @0xF39DC, 176.113.115.149 @0xF39EC)
  → gate URLs emitted as IOCs.
* **Stub leg validated twice**: on the carved real template stub
  (`work/fix/svc-stealer/carved_stub_template.exe` — anchors at
  stub-relative 0xF3688/0xF36A0/0xF36B0 exactly per the analysis §3), and on
  a **builder-style patched replica**
  (`work/fix/svc-stealer/built_stub_replica.exe` with operator IPs
  `45.155.205.33`/`185.220.101.200`) → gate URLs recovered + the
  operator-patched note.
* **PHP-gate leg**: the real `get.php` identified (`php_gate` variant;
  `$botToken='XXXX'`/`$chatId='XXX'` placeholders intact; caption anchor).
* **Negative controls**: `krysa-mini.exe` and `Sryxen.cpp` — not
  identified, exit 0. `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **Builder→stub patch mechanics unverified** — no produced
   `SVC_build.exe.llcppc` exists in the corpus; the built-file offsets in §3
   are derived from the template layout and may shift if the builder
   re-writes headers. The two default IPs strongly suggest at least one
   slot is replaced by the dialog IP (validated only on the replica).
2. **`.llcppc` toolchain identity unknown** — the builder's own PE has
   `LLCPPC` sections and a suspicious IMPORT data-directory spanning the
   whole section (possibly tampered/faked data directories from the packing
   step); deeper builder triage was time-boxed out.
3. **Stub network protocol details beyond the observed strings**
   (`uid`/`ver`/`tsk` semantics, `InternetOpenUrlA` fallback) were not
   reversed at instruction level.
4. **Operator Telegram credentials are unreachable statically** — they live
   only server-side in `get.php`; the extractor's php_gate leg recovers them
   only from a seized gate file.
5. PE timestamps of the outer builder and embedded stub were read during
   analysis but not recorded in the report (available in the `_w4b` run
   logs if chronology is ever needed).
