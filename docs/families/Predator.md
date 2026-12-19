# Predator — family reference

Predator ("**Predator The Thief : v3.3.4 Release**", `VERSION` macro) is
a **native C++ source-leak kit** (VS solution, Win32 + x64, two targets:
EXE `PredatorTheStealer` and DLL `PredatorTheStealer Dll` exporting
`MainThread` + `DllMain`, Russian UTF-16LE comments) watermarked
*"Developed by Alexuiop1337 | Buy Predator at t.me/sett9"*. There is no
builder and no panel software — operators edit `Shared.h` and recompile.
Config is two-layer: a **compile-time layer** (`#define PANEL
"panellink"` gate domain + `PORT`; compiled as XOR'd string plus two
integrity dwords that pin the panel value via the kit's **custom
double-pass CRC32** and `simpleHash`) and a **remote layer** fetched each
run from `<PANEL>/api/check.get` (base64 → **RC4 with the panel URL
itself as key** → flags/grabber/loader-rules sections). All strings are
ADVobfuscator-style compile-time-obfuscated (single-byte XOR / ADD%16 /
wide-NOT / XorInt, `__TIME__`-seeded). The kit embeds a **full mini-Tor
client** (`mini/mini/tor/*`, ~340 files) for optional onion C2, plus a
loader subsystem with download+execute rules. The extractor brute-forces
the obfuscated strings and verifies the panel via the integrity dwords.

## 1. Family overview

* **Lineage**: standalone native kit (v3.3.4); `XorCompileTime` namespace
  derives from the public ADVobfuscator technique (upstream public —
  support-tier only). No shared-code lineage with other corpus families
  (w3 anchors corpus-unique).
* **Versions covered**: v3.3.4 exactly (single source snapshot, 463
  files, 3.3 MB).
* **Language/toolchain**: native C++ (VS solution, Win32/x64; `RELEASE_
  BUILD` define → XorStr active).
* **Packer**: none; compile-time string/int obfuscation instead.
* **Steal scope**: browsers (DPAPI/Chromium, Firefox PBE via
  `MozillaPBE.h`, BerkeleyDB+3DES via `TripleDesDecrypt.h`, Foxmail
  custom decode with hardcoded salts `~draGon~`/`~F@7%m$~`), wallets,
  messengers, remote config-driven modules; webcam/screenshot/self-delete
  as remote flags; loader download+execute.
* **Components inventory** (corpus `x/source-codes/predatorthestealer-zip/
  PredatorTheStealer/`; source-only — no builder binary, no prebuilt
  stub, no panel):

| path | sha256 |
|---|---|
| `Shared.h` (PANEL/PORT defines) | `135c195f892506968e185f799e5e69b802e7dc7fb51bd206fe5f2b13696d3e7a` |
| `Defines.h` (RESERVE/ONION defines) | `1211049f0cddeeadb421df5fc8b2d0e28387030c8ab8785402fb8bc122fa4227` |
| `PredatorTheStealer Dll/Main.cpp` | `e0f5fb1e801a367f555175c3f0e1a6ad40319b01e22e85fb25adfc078f502601` |
| `PredatorTheStealer Dll/Stealing.cpp` | `f81b0d91b33617b577c64eda7e7dd728778605d1dce700360af093fd7caa2281` |
| `PredatorTheStealer Dll/Stealing.h` | `ad7c41ed33cb3ea420304c2006d8329e4f45191af27340a28b56595c7722c6bd` |
| `PredatorTheStealer Dll/xor.h` | `83a10e11efc517825248e5a703f9845be21c7f55e4b60f16055c4f96369ea722` |
| `PredatorTheStealer Dll/Hash.h` | `599d8aa140808064dbfa4ddd11b5c1e378f6f59e91ea2c39e86b0b6c1143ca39` |
| `mini/mini/tor/*` (~340 files) | embedded mini-Tor client for optional onion C2 |

## 2. Kit provenance

Ultimate-Stealer-Collection source-codes entry ("predatorthestealer-zip"):
the full VS solution + the embedded mini-Tor library. Actor: developer
**Alexuiop1337**, sales channel **t.me/sett9** (WATERMARK macro in
`Stealing.h`). No authored YARA/writeup/extractor — everything re-derived
by fresh static analysis; all four crypto primitives
(XorString/XorInt, RC4, custom CRC32, simpleHash) reimplemented in
Python and round-tripped on real source-derived data
(`_w3c/predator_check.py`, including the CRC table parsed from real
`Hash.h` bytes).

## 3. Technical analysis

### Config — two layers, no builder

1. **Compile-time** (`Shared.h`, what the operator edits):
   * `#define PANEL "panellink"` — gate domain (kit placeholder);
   * `#define PORT INTERNET_DEFAULT_HTTP_PORT` (80; 443 auto-sets the
     SECURE flag);
   * optional `RESERVE`/`RESERVE_DOMAIN`, `ONION_ROUTING` (`Defines.h`,
     commented out).
   Compiled into the binary as `UpLoadLink = XOR(PANEL)` plus **two
   integrity constants** computed at compile time:
   `advance_hash = simpleHash(PANEL)` and `panel_hash = crc32(PANEL)`
   (`Main.cpp:75-79`). Runtime tamper check: if
   `crc32_hash(UpLoadLink) != panel_hash` the stealer exits
   (`Main.cpp:126-127`) — the dwords pin the panel value, which is what
   the extractor verifies against.
2. **Remote config** (per run): `GetSettings(UpLoadLink,
   "api/check.get")` → GET → base64 → **RC4(key = the panel URL itself)**
   → format:

```
[bWebCam;bAntiVm;bSkype;bSteam;bScreenshot;bSelfDelete;bTelegram;bWindowsCookie;
 iSumFileSize;b64powershellScript;bHistory]#<grabber-rules>#<city;country;lat;lon;
 ip;timeZone;zipCode>#<loader-rules>#<modules>
```

   (split `#`, `;` inside; loader rules carry url/launchType/systemType/
   args/onlyDomains/cryptoOnly/addAutoStart/launchAsAdmin/randomName/
   repeat/id).

### Crypto (all verified round-trip)

| layer | algorithm | key material |
|---|---|---|
| string obfuscation (`xor.h`) | `XorString<0>` per-string single-byte XOR; `XorString<1>` ADD (key%16); `XorStringW` bitwise NOT; `XorInt` int ^ rand | keys LCG-random per build from `__TIME__` — brute force 127 XOR keys + 15/16 ADD offsets |
| remote settings | RC4 (classic KSA/PRGA, `Stealing::RC4`) | **key = the panel URL string itself** |
| integrity | custom CRC32: non-standard 256-dword table (`0x41047A6A, 0x8208F4D4, 0xC30C8EBE, …`), **double pass**; `simpleHash`: `h=37; h=(h*54059)^(c*76963); %86969` | applied to PANEL |
| victim data | Firefox PBE, BerkeleyDB+3DES, Edge/Chromium DPAPI; Foxmail custom decode | hardcoded salts `~draGon~`/`~F@7%m$~` (runtime-bound) |

Computed kit test vectors (from the real source table):
`crc32("panellink") = 508879750`, `simpleHash("panellink") = 59896`.

### Upload protocol (reconstructed from Main.cpp + Stealing.cpp)

Stats via `api/gate.get?p1=..p10`; logs as **multipart POST** of
`<hwid>.zip`, field `file`, boundary `-----------------------------228`;
geo via `ip-api.com`.

## 4. YARA suite — `rules/predator_suite.yar`

Two rules, PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `Predator_Suite` | 3 | high | any-of: hex CRC-table prefix `6a 7a 04 41 d4 f4 08 82 be 8e 0c c3 df ef 60 df`, `Predator The Thief`, `Alexuiop1337`, `t.me/sett9` |
| `Predator_Suite_Support` | 1 | low | 2-of-4: `api/check.get`, boundary `-----------------------------228`, `panellink`, `~draGon~` |

Anchor table (analysis anchors.json):

| anchor | kind | context | weight |
|---|---|---|---|
| CRC32 table dwords `6a 7a 04 41 d4 f4 08 82 be 8e 0c c3 df ef 60 df` | hex | first 4 LE dwords of the custom constexpr table (`Hash.h`) — **compiled verbatim into shipped builds, immune to XorStr (not a string)**; the single best PE anchor | 3 |
| `Predator The Thief` | string | VERSION watermark | 3 (source-leak/kit-distribution; XorStr'd in builds) |
| `Alexuiop1337` / `t.me/sett9` | string | WATERMARK macros | 3 (same caveat) |
| `api/check.get`, `api/gate.get?p1=` | string | panel API endpoints | 2 (XorStr'd in builds — decrypted-verify markers) |
| `-----------------------------228` | string | multipart upload boundary | 2 (XorStr'd in builds) |
| `panellink` | string | PANEL placeholder in `Shared.h`/`Defines.h` | 2 (source-distribution only) |
| `~draGon~` / `~F@7%m$~` | string | Foxmail decode salts — **generic, shared across stealers** | 1 |
| `XorCompileTime` | string | ADVobfuscator-derived namespace — public technique | 1 |

**Lineage notes.** `work/demotion_log.json` has **no predator entry** —
no anchor was demoted; `~draGon~` and `XorCompileTime` were placed at
weight 1 by design (generic/public). YARA caveat recorded in the
analysis: the w3 *string* anchors are XorStr'd in shipped builds (YARA
cannot cover 127 keys) — they are kit-source/distribution markers, while
the **CRC-table hex anchor covers shipped builds**; the extractor's
decrypted-verify step covers the rest. FP matrix
(`work/fp_matrix.json`): **no entry for this family** — no fires in
either direction recorded (the predator corpus is not in the matrix's
positive scan set). DLL-form builds: exports `MainThread` + `DllMain`
only (minimal exports, noted for triage).

## 5. Extractor — `toolsrc/predatorextractor` (binary: `extractors/Predator`)

```
Usage:   extractors/Predator <sample-path>
Output:  [Predator] progress lines on stdout
         Predator_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit` (RC4). Static parse only; never
executed; no network; no writes outside the CWD JSON artifact.

* **Identification gate**: w3 anchors — the CRC-table dwords (hex scan)
  and the watermark strings **plain or brute-decoded**; w2 anchors
  (`api/check.get`, boundary, `panellink`) corroborate; generic
  constants never identify.
* **Binary branch** (variant `built_sample`): enumerates
  `.rdata`/`.data` string blobs; brute-forces **127 XOR keys and 15 ADD
  offsets** per blob (both XorString variants, key-char NUL-site cut for
  the layout); a candidate "hits" if printable and matches the panel
  shape (`^https?://` / bare domain) or the protocol/watermark markers.
  **Panel verification**: computes the custom-table double-pass CRC32
  (table located verbatim in `.rdata`, LE dword array) + `simpleHash`
  and compares with the adjacent integrity dwords
  (`advance_hash`/`panel_hash`) — the recovered panel is confirmed
  cryptographically, not heuristically. PORT noted (80/443).
* **Source branch** (variants `stub_config` for `Shared.h`, source for
  others): parses `#define PANEL` / `#define PORT`, the endpoints from
  `Main.cpp` (UTF-16LE sources handled), the CRC table from `Hash.h`.
* **Settings-blob branch** (variant `settings_payload`): decodes a
  captured `api/check.get` response — base64 → RC4(key = panel URL,
  `panellink` placeholder by default) → 5 `#`-sections with the
  positional 11-field flag vector parsed per `Stealing::GetSettings`.
* Crypto notes in output describe the XorString scheme and the
  brute-force recovery.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{panel,
port, …}, crypto{}}, iocs{c2[], gates[]}, notes`.

## 6. IOCs

No live panel in the kit (placeholder `panellink`). Actor/sale IOCs:

| value | kind | source |
|---|---|---|
| `t.me/sett9` | sales channel (WATERMARK) | `Stealing.h` |
| `Alexuiop1337` | developer handle | `Stealing.h` |
| `ip-api.com` | geo lookup | `Stealing.cpp` |
| `api/check.get`, `api/gate.get?p1=..p10` | panel API endpoints | `Main.cpp` |
| multipart field `file`, boundary `…-228`, upload name `<hwid>.zip` | upload protocol | `Stealing.cpp` |

Per-build operator-controlled: `PANEL`, `PORT`, remote settings.

## 7. Validation record

**v1.1.0 (v0.4.2 double-check):** off-family PEs spent seconds of CPU
in the 142-pass whole-file XorString brute (27s wall on a 1MB .NET build
under load). The negative path now uses a delta-signature scan (one
`bytes.Index` per anchor per op covers all 127 XOR / 15 ADD keys at once,
keys recovered and range-checked per hit - exact scoring equivalence
proven on a 12-branch synthetic matrix); the full brute runs only on
identified builds.

`work/validations/predator.json`:

* **Target**: `…/PredatorTheStealer Dll/Stealing.h` — **exit 0,
  identified: true** via w3 watermark anchors (score 9: Predator The
  Thief / Alexuiop1337 / t.me/sett9). Also identified from source:
  `Shared.h` → `stub_config` with `#define PANEL 'panellink'` + PORT;
  UTF-16LE `Main.cpp` → `api/check.get` + `api/gate.get` endpoints;
  `Hash.h` → custom CRC32 table dwords (source form).
* **Built-binary vector** validated on the synthetic
  `work/fix/predator/built_stub.exe` (real corpus `Hash.h` table compiled
  verbatim + XorString XOR/ADD blobs + integrity dwords): panel
  `http://predator-gate.example.com` recovered by the 127-key XOR +
  15-offset ADD brute and **verified** via `advance_hash=59476` /
  `panel_hash=4056093194` dword match using the kit's double-pass
  custom-table CRC32 + simpleHash; watermark/developer/sales-channel/
  boundary/endpoints all decoded.
* **Remote-settings chain** validated on `settings_blob.b64`: base64 →
  RC4(panel-URL key, `panellink` placeholder) → 5 `#`-sections with the
  positional 11-field flag vector parsed.
* **Negative controls**: necro fixture and the pony report blob — not
  identified, exit 0. Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No compiled Predator sample in the corpus** — shipped-build claims
   (XorStr blob layout, CRC-table placement in `.rdata`) are
   design-verified from source semantics and exercised only on the
   synthetic fixture.
2. **XorString object layout is compiler-dependent** (key char + array
   layout); the extractor brute-forces rather than relying on layout,
   but exotic compiler layouts could slow or miss blob recovery.
3. **Mini-Tor library provenance not fully attributed** — if the same
   library appears in other kits the table anchor is unaffected (the
   CRC table lives in predator's own `Hash.h`).
4. **Panel verification requires the integrity dwords** — a stripped
   build that removes the runtime tamper check loses the cryptographic
   verification; the panel candidate then relies on shape heuristics
   only.
5. The remote-settings semantics (grabber/loader rule fields) are
   positionally parsed from source; a panel emitting a reordered
   `#`-section list would misparse.
6. `ONION_ROUTING`/`RESERVE` options are commented out in the kit —
   the onion C2 path is compiled-in but unexercised and its live shape
   is unknown.
