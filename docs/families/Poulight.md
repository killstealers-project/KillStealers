# Poulight — family reference

Poulight Stealer is a **Russian-language .NET Framework (x86)
Chromium/wallet/messenger stealer kit (~2020)** with webcam capture and
clipper modules, exfiltrating **base64 zips to a PHP gate** (POST
parameter `zipx`). Authorship markers: Russian method names
(`ishi_pidor`), cp1251 encoding, and the persistent double-L misspelling
`Poullight.*` across the whole kit. The builder (WinForms
`WindowsFormsApp6`, LZMA-compressed inner logic) ships Mono.Cecil 0.11.x
and **injects the `.resources` blob** (`Poullight.Properties.Resources.
resources`) into the stub at build time — the kit stub ships with the
CLR Resources RVA = 0, i.e. the config slot (`String0` = gate URL) is
present but unfilled. No config crypto. The extractor recovers
`String0`/`cpp`/`SteamCfg` from a built stub's `.resources` blob.

## 1. Family overview

* **Lineage**: standalone Russian kit; no shared-code lineage with other
  corpus families (all w3 anchors corpus-unique; `zipx` has rar.exe
  noise, `D877F783D5D3EF8C` is generic tdata magic — support tier).
* **Versions covered**: the single shipped generation (no version
  strings; era ~2020 per the report). No sale thread included in the
  corpus; no README shipped.
* **Language/runtime**: stub = C# .NET Framework x86 PE32 (3 sections, 82
  types incl. embedded BouncyCastle `Org.BouncyCastle.*` AES-GCM/SHA256);
  builder = WinForms `WindowsFormsApp6`, LZMA-packed logic, loads
  `Mono.Cecil.dll` at runtime from its own folder.
* **Packer**: none on the stub; the builder carries LZMA-compressed
  inner logic (7-Zip SDK decoder classes `RangeDecoder`, `LenDecoder`,
  `m_IsRepG0Decoders`… in `#Strings`).
* **Module set** (metadata-walked stub types): `EGChromeC` (Chrome
  pw/cookies/cards/autofill), `BTCQt/BTCByte/BTCDASH/BTCETH/BTCMON`
  (wallets), `Pidgin`, `clipper`, `NordVPN`, `CBoard` (clipboard),
  `DFiles` (grabber), `DesktopImg`, `DS` (Discord), `FZ` (FileZilla),
  `Information`, `ProcList`, `Skype`, `Steam`, `TG` (Telegram tdata),
  `WebCam`, `Buffer`, `Starter`, `XS` (uploader), `Encrypter`,
  `EntryLoader.EntryPoint` (Main / `activate_check`).
* **Components inventory** (corpus `x/poulight/poulight-7z/Poulight/`):

| path | size | sha256 | role |
|---|---|---|---|
| `Builder.exe` | 37 888 B | `e43fce5ee67ac0ba1f492320d1e23a407629f61e82231356548390bcfd30cf61` | builder (WinForms `WindowsFormsApp6`, LZMA logic, Mono.Cecil) |
| `stub.bin` | 78 336 B | `26d256ad3e9f0a8eb31c938b853abfd51b92bab1ef4878d21c0b259a1ea8520c` | stub (PE32 .NET; ships without `.resources`) |
| `Mono.Cecil.dll` | 345 088 B | `7744c9c84c28033bc3606f4dfce2adcd6f632e2be7827893c3e2257100f1cf9e` | builder's patching library |
| `Panel/gate.php` | 325 B | `7c4dca2e567d4051f04188d19927841e4e5c99a2f8b08f6e96ea1ec8c5a3321e` | gate (writes `logs/<ip>_<date>_<time>.zip` from POST `zipx`) |
| `Panel/logs/index.html` | 0 B | — | logs dir placeholder |

## 2. Kit provenance

Ultimate-Stealer-Collection entry: the four-part binary kit (builder +
stub template + Mono.Cecil + PHP gate). Family naming from the
`Poullight.*` namespace + the "Poulight" archive name. The builder's
internal project name `WindowsFormsApp6` (assembly references
`WindowsFormsApp6.Form1.resources`, `WindowsFormsApp6.exe`) shows a
skid-grade build. No authored YARA/writeup/extractor — everything
re-derived by fresh static analysis (metadata/IL byte parsing; no
execution; wide-string FP scans executed corpus-wide in Python plus
`rg -F` per anchor; spot-checks vs blitzed/amnesiastealer/
sentinelstealer).

## 3. Technical analysis

### Config storage — `.resources` `String0` slot (builder↔stub coupling)

* Gate URL = the .NET resource string **`String0`** of class
  `Poullight.Properties.Resources` (base-name string verified in `#US`:
  `"Poullight.Properties.Resources"` at file offset `0x71561`).
  Additional resource-config entries: **`cpp`** (Chrome module,
  `get_cpp` call at RVA `0x4b1e`) and **`SteamCfg`** (Steam module, RVA
  `0x5d06`).
* The kit's `stub.bin` contains **no embedded `.resources`** (CLR
  header Resources RVA = 0, no BEEFC0DE magic) — the builder injects the
  `Poullight.Properties.Resources.resources` blob into the stub at build
  time via Mono.Cecil (the builder's `#Strings` contain `DataField`,
  `.cctor`, and it ships Mono.Cecil.dll for this purpose). That is the
  coupling to invert.
* Other EntryPoint static fields (`run`, `chrome`, `close`, `key`,
  `activation`) are runtime state; kit `.cctor` initializes `key = ""`
  (`ldstr ""` → `stsfld 0x04000038`, verified at file offset `0x101d`).

### IL evidence of the config chain (token-resolved on real bytes)

`XS.Start` does `call get_ResourceManager; ldstr "String0"; callvirt
ResourceManager::GetString; … newobj WebClient; .UploadValues(url, nv)`
(refs at `0x4ba4..0x4bd8`); the `NameValueCollection` contains
`"zipx" = <base64 zip>` (`ldstr "zipx"` ref at `0x493c`, token
`0x70002590`); the gate response is compared to `"good"` (`ldstr`
ref `0x4be2`, token `0x70002716`). In the kit stub the `String0` getter
resolves to the resource name `"String0"` (ldstr token `0x70002a3c` at
`0x4ba9`) — the slot is present but unfilled.

### Crypto

| layer | algorithm | key material |
|---|---|---|
| config | **none** — plaintext resource string | n/a |
| victim Chromium v80+ | embedded BouncyCastle `AesEngine` + `GcmBlockCipher` + `Sha256Digest`; DPAPI key via `ProtectedData.Unprotect` (member ref `0x0a00005f`) | victim-derived |
| NordVPN configs | `NordVPN.Decrypt` (RVA `0x4d40`) — DES/3DES class usage | victim-derived |
| Firefox logins | standard `os_crypt`/`encrypted_key`/`<ulfile>` handling | — |

No hardcoded kit key material.

### Gate protocol (verified from gate.php bytes + stub IL)

`POST <gate>` with `zipx=<url-encoded base64 of log zip>` → gate writes
`logs/<ip>_<d-m-Y>_<h-i>.zip` and echoes `good` (stub checks equality).

## 4. YARA suite — `rules/poulight_suite.yar`

Two rules, PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `Poulight_Suite` | 3 | high | any-of: wide `Poullight.Properties.Resources`, `EntryLoader.EntryPoint` (#Strings), `ishi_pidor` |
| `Poulight_Suite_Support` | 1 | low | 2-of-5: wide `Program has been crashed`, `zipx`, wide `pll_test`, the gate.php server-side signature, wide `D877F783D5D3EF8C` |

Anchor table (analysis anchors.json):

| anchor | kind | context | weight |
|---|---|---|---|
| `Poullight.Properties.Resources` | wide | `#US` ResourceManager base name @ `0x71561` + `#Strings` type name; double-L family token, survives every shipped build | 3 |
| `EntryLoader.EntryPoint` | string | `#Strings` namespace/type of the entry class | 3 |
| `ishi_pidor` | string | `#Strings` method name (Information class) — Russian authorship marker | 3 |
| `Program has been crashed` | wide | `#US` FailFast message in Main (token `0x7000255e`) | 2 |
| `zipx` | string | POST param (token `0x70002590`) + gate.php — **rar.exe/amnesia noise** | 2 (combined only) |
| `pll_test` | wide | `#US` leftover test/mutex string @ `0x114e7` | 2 |
| `$_POST["zipx"] base64_decode logs/` gate signature | string | gate.php server-side artifact | 2 |
| `D877F783D5D3EF8C` | wide | tdata directory magic — **generic tdata knowledge** | 1 |

**Lineage notes.** `work/demotion_log.json` has **no poulight entry** —
no anchor was demoted; `zipx` (noise in amnesia `Rar.txt` docs +
`rar.exe` binaries) and the tdata magic were placed in the supporting
tier by design and never identify alone. FP matrix
(`work/fp_matrix.json`): `Poulight_Suite` + `_Support` fire on the
family's own `stub.bin` only — zero cross-family fires in either
direction.

## 5. Extractor — `toolsrc/poulightextractor` (binary: `extractors/Poulight`)

```
Usage:   extractors/Poulight <sample-path>
Output:  [Poulight] progress lines on stdout
         Poulight_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static byte-level parsing only; the
sample is never executed.

* **Identification gate**: weight-3 anchors only (double-L
  `Poullight.Properties.Resources` wide, `EntryLoader` namespace token,
  `ishi_pidor`); `zipx` alone and the tdata magic never identify.
* **Stub branch** (PE with w3 anchors): walks the CLR header →
  Resources RVA/size → managed resource area → locates the embedded
  `Poullight.Properties.Resources.resources` chunk → parses the
  `.resources` format (magic `0xBEEFC0DE`, entries
  `String0`/`cpp`/`SteamCfg`). Variants: `kit_stub` (Resources RVA=0,
  slot present-but-unfilled — exactly the shipped template),
  `built_sample` (blob present; `String0` = gate URL → IOC;
  `cpp`/`SteamCfg` recovered). Corroborates the IL chain (`zipx`,
  `good`, `WebClient.UploadValues`).
* **Gate branch**: `gate.php` server-side signature
  (`$_POST["zipx"]` + `base64_decode` + `logs/` write) → variant `gate`.
* **Builder branch**: the LZMA-packed `Builder.exe` carries **no
  family-unique anchor** and is reported `identified:false` with an
  explanatory note (`WindowsFormsApp6`/`DataField` hints are not
  family-unique); `Mono.Cecil.dll` is a third-party non-match.
* **Crypto**: none on config; victim-side layers documented only.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{String0,
cpp, SteamCfg}, anchor_hits[]}, iocs{c2[], other[]}, notes`.

## 6. IOCs

No live gate URL in the kit (the `String0` slot ships empty). Kit-side
artifacts:

| value | kind | source |
|---|---|---|
| `zipx` POST protocol (`zipx=<base64 zip>`, response `good`) | gate protocol marker | stub `#US` + `gate.php` |
| `logs/<ip>_<d-m-Y>_<h-i>.zip` | gate log path pattern | `gate.php:8` |
| `Poullight` namespace + Russian method names (`ishi_pidor`), cp1251 | attribution | stub metadata |

Per-build operator-controlled: `String0` (gate URL), `cpp`, `SteamCfg`
resource values.

## 7. Validation record

`work/validations/poulight.json`:

* **Target**: `x/poulight/poulight-7z/Poulight/stub.bin` — **exit 0,
  identified: true**, variant `kit_stub`: the `String0` slot
  present-but-unfilled exactly per the analysis (CLR Resources RVA = 0);
  4 w3/w2 anchors hit (incl. the double-L
  `Poullight.Properties.Resources` + `ishi_pidor`).
* `gate.php` validated — variant `gate` (zipx/base64_decode/logs
  signature); gate protocol IOC emitted.
* **Built-stub vector exercised**: a Mono.Cecil-equivalent
  `.resources` injection on a copy of the real stub
  (String0/cpp/SteamCfg) → `built_sample` + gate IOC
  (`http://1.2.3.4/gate.php` in the simulation).
* **Negative controls**: `Builder.exe` correctly `identified:false`
  (LZMA-packed, no family-unique anchor statically present —
  explanatory note printed); `Mono.Cecil.dll` clean non-match.

## 8. Limitations & known gaps

1. **Builder internals not statically provable** — the logic is
   LZMA-compressed and runtime-loaded; the exact patch operation
   (resource injection vs `.cctor` field write) is corroborated (stub's
   empty-Resources design + `String0` getter + Mono.Cecil shipping)
   but not proven without executing (forbidden). The resource-injection
   path is the working hypothesis and matches the exercised vector.
2. **No shipped build in the corpus** — no real `String0` gate URL or
   `cpp`/`SteamCfg` contents have been observed; their exact semantics
   are inferred from module call sites (`get_cpp` at RVA `0x4b1e`,
   Steam module at `0x5d06`).
3. **`activation`/`activate_check` (RVA 0x8380)** suggests a
   licensing/activation check in the stub; semantics not decoded
   (fail-closed assumption noted).
4. **Builder is YARA/extractor-blind by design** (LZMA-packed, no
   family-unique anchor) — triage of a lone Builder.exe calls it
   unclassified; only the stub/gate artifacts carry identification.
5. `zipx` alone must never identify (rar.exe binaries and amnesia
   Rar.txt docs noise — corpus-verified); the suite and extractor both
   enforce the combined form.
