# Phemedrone — family reference

Phemedrone Stealer **2.3.1 [HOT FIX]** (builder version 2.2.0,
`Phemedrone.Tools/Constants.cs:5`) is an **own-codebase .NET source-leak
kit** (`namespace Phemedrone`, Russian comments — NOT
Stealerv37-derived), credited to "Developed by https://t.me/webster480 &
https://t.me/TheDyer" with channel `t.me/freakcodingspot` and chat
`https://t.me/+TQtP-r0B6XY0ODI6`. The full kit ships **stub source +
builder source + panel source + gate.php**. The stub targets .NET
Framework 4.0 (`AssemblyName=system`); the builder is a dnlib 3.6.0 tool
chain that rewrites the stub `Config` class `.cctor` (sender + 12
fields), then **XOR+base64-obfuscates every `ldstr`** with a per-build
16-char key and **fully renames the module** (forced assembly version
`1.4.4.8`, module name `Hello`). Exfiltration is Telegram / Gate /
Panel senders; with `EncryptLogs` the log becomes a `.phem` file
(RSA-OAEP-wrapped AES key + AES-256-CBC). The extractor recovers the
full 13-field config — including the XOR key from the injected Decrypt
type's `.cctor` — from shipped builds, source drops or the gate script.

## 1. Family overview

* **Lineage**: own codebase, no Stealerv37 derivation; no shared-code
  lineage with other corpus families (all anchors corpus-unique).
* **Versions covered**: stub 2.3.1 [HOT FIX] (README changelog: auto-updater
  added); Tools 2.2.0.
* **Language/runtime**: C#; stub = .NET Framework 4.0 WinExe
  (`Phemedrone-Stealer.csproj:12`, LangVersion 11); Tools/Panel =
  .NET Framework projects using bundled dnlib 3.6.0 (`packages/`).
* **Packer**: none; shipped builds get the kit's own dnlib string-XOR
  obfuscation + full rename.
* **Steal scope**: Chromium (v10/v11 BCrypt AES-GCM), Firefox
  (key4.db PBE + Gecko logins 3DES), crypto wallets, file grabber
  (`*.txt,*seed*,*.dat,*.mafile`, 5 MB cap, depth 2), screenshots;
  anti-VM / anti-debug / anti-CIS config gates.
* **Components inventory** (corpus `work/x/source-codes/phemedrone-zip/
  Phemedrone/`; source-only — no prebuilt binaries):

| path | sha256 |
|---|---|
| `Phemedrone-Stealer/Config.cs` | `894650e10140fe2aaaf115e81d637e9618c3d755f8593f4c9ce9376feacb856f` |
| `Phemedrone-Stealer/Program.cs` | `19f3a7f5a03fd74d44dfcb2153147ac26ad25dfa6e66b451f157a96b4d43ff2e` |
| `Phemedrone-Stealer/Services/System/Information.cs` | zip-comment marker (see §4) |
| `Phemedrone.Tools/Program.cs` | `7a69877d56639e70dbec6c4a6d09d9492f54505e3adaad8baf28b6e039453939` |
| `Phemedrone.Tools/Builder/Phase.cs` | `7cd204eec51e63297dfecd1398945f02456aeb77310333302fc796d22b0a6600` |
| `Phemedrone.Tools/Builder/ConstantChanger.cs` | `60dd70a6e4b08a49eb2263a79265074ebbe3c4dcfb7cfb98a2100eecedf81fac` |
| `Phemedrone.Panel/Program.cs` | `c197e3373aa76f50260fb556482c7f9b3ddaf1aee066784fbd8e2762674f1126` |
| `Phemedrone Gate/gate.php` | `bc550b7fb11ad5f914339d6e6aa54c06813973728a20c014078869727f03f99c` |

## 2. Kit provenance

Ultimate-Stealer-Collection source-codes entry: the full four-part kit
(stub, Tools builder, Panel, PHP gate) + README + gate readme (EN+RU
deployment instructions). Builder console title: `Phemedrone Tools |
t.me/freakcodingspot | Version: 2.2.0`. The builder has an
**auto-updater feed** at `https://pastebin.com/raw/kny5Yz3q`
(Constants.cs:6) — a live IOC. No authored YARA/writeup/extractor —
all anchors re-derived by fresh static analysis; FP re-checked against
the pryntstealer/peredoz/pentagon corpora and corpus-wide (0 hits).

## 3. Technical analysis

### Config — static fields of `Phemedrone.Config`, `.cctor` IL

| field | type | default | builder prompt |
|---|---|---|---|
| `SenderService` | ISender | `new Telegram("BOT TOKEN","CHAT ID")` | Telegram / Gate / Panel + args |
| `EncryptLogs` | bool | false | Telegram only; enables RSA log enc |
| `Tag` | string | `"SomeTag"` | custom tag (default "Default") |
| `BuildID` | string | `""` | random 3× RandomString(3) |
| `FilePatterns` | List\<string\> | `*.txt,*seed*,*.dat,*.mafile` | grabber patterns |
| `GrabberFileSize` | int | 5 | MB cap |
| `GrabberDepth` | int | 2 | recursion depth |
| `AntiCIS` | bool | false (builder default true) | stops on CIS countries |
| `AntiVm` | bool | true | anti-VM |
| `MutexValue` | string | `"BestStealer"` | builder default RandomString(15) |
| `AntiDebug` | bool | false | kills HTTPDebugger/Wireshark etc. |

### Builder → stub coupling (dnlib 3.6.0, the thing to invert)

1. **`ConstantChanger.Run`** loads the compiled stub (`stub/stub`) and
   rewrites the `Config` class `.cctor`: for `SenderService` emits
   `ldstr arg1[, ldstr arg2, ldstr pubkey]; newobj <sender ctor>;
   stsfld`; every other field gets ldstr/ldc.i4/list-add sequences
   (`ConstantChanger.cs:23-120`).
2. **`StringObfuscation.Run`** injects helper type
   `Phemedrone.Decryption` and replaces **every `ldstr`** (except
   initonly/const patterns) with `ldstr base64(XOR) ; call Decrypt`.
3. **`Renamer.Run`** random-renames types/namespaces/methods/fields and
   forces `module.Assembly.Version = 1.4.4.8`, `module.Name = "Hello"`
   (`Renamer.cs:75-77`).
4. Writes `build/<RandomString(3)>.exe`; if Telegram+`EncryptLogs` also
   writes `build/<name>.xml` with the RSA **private** key beside the
   build.

### Crypto (both verified in `_w3c/phemedrone_check.py`)

| layer | algorithm | key material |
|---|---|---|
| string obfuscation | `plain[i] ^ key[i%16]` → base64; runtime `Decrypt` XORs back | per-build random 16 chars `[a-z0-9]`, stored as a **plain ldstr in the injected Decrypt type's `.cctor`** (readonly field exempt via the `IsInitOnly` check, `StringObfuscation.cs:43-50`). Round-trip verified on the real string `https://api.telegram.org/bot{0}/sendDocument` |
| log encryption `.phem` (Telegram sender, `EncryptLogs`) | `[RSA(OAEP-SHA1, aesKey) len=RSAbytes][IV 16][AES-256-CBC payload]`; filename `.zip`→`.phem` | AES-256 key random per log; RSA public key XML as 3rd ctor arg; **private key saved beside the build**. Round-trip verified algorithmically on a real-format zip payload (no real `.phem` exists in corpus) |
| victim Chromium | AES-256-GCM via raw BCrypt, layout `[3B "v10/v11"][12B IV][ct][16B tag]` (`AesGcm.cs:20-37`) | DPAPI-bound master key |
| victim Firefox | key4.db PBE: SHA1(globalSalt+masterPass) + PBKDF2-HMAC-SHA256(iters=1, entrySalt, 32) + AES-CBC-Zeros, IV `04 0E || partIv` (`PBE.cs:26-47`); Gecko logins 3DES-CBC | runtime-bound |

### C2 / delivery

Telegram sender: `https://api.telegram.org/bot{0}/sendDocument`
(`Senders/Telegram.cs:37`), report `[CC]IP-Phemedrone-Report.zip`
(geo via `get.geojs.io/v1/ip/geo.json`); Gate sender posts to a
`gate.php` URL; Panel sender to `ip:port`. The log zip carries a
base64-encoded ASCII-art banner ZIP comment (credits + channel links)
that survives into **every shipped build and every uploaded log**
(see §4 anchor).

## 4. YARA suite — `rules/phemedrone_suite.yar`

Two rules, PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `Phemedrone_Suite` | 3 | high | any-of: base64 banner zip-comment prefix `CiAgICAsZDg4Yi5kODhiLCAgICAK`, `Phemedrone-Report.zip`, `webster480`, `freakcodingspot` |
| `Phemedrone_Suite_Support` | 1 | low | 2-of-4: `TheDyer`, `https://t.me/+TQtP-r0B6XY0ODI6`, `get.geojs.io/v1/ip/geo.json`, `BestStealer` |

Anchor table (analysis anchors.json):

| anchor | kind | context | weight |
|---|---|---|---|
| `CiAgICAsZDg4Yi5kODhiLCAgICAK` (base64 banner prefix) | string | `Information.cs:90` zip comment; decodes to ASCII-art banner + webster480/TheDyer/freakcodingspot + chat link; embedded in every build + every log zip | 3 |
| `Phemedrone-Report.zip` | string | log filename `[CC]IP-Phemedrone-Report.zip` (`Information.cs:145`, Panel `Program.cs:54`) | 3 |
| `webster480` | string | developer handle (`Information.cs:35,99`, README, gate.php) | 3 |
| `freakcodingspot` | string | channel handle in caption `@freakcodingspot` + tools title | 3 |
| `TheDyer` | string | developer handle | 2 |
| `https://t.me/+TQtP-r0B6XY0ODI6` | string | chat invite inside the base64 zip comment (recovered from real decoded bytes) | 2 |
| `get.geojs.io/v1/ip/geo.json` | string | geo lookup — public API, unique in corpus but common in the wild | 1 |
| `BestStealer` | string | source-default mutex (`Config.cs:37`) — **leaked-source only**, builder replaces with a random mutex | 1 |

**Lineage notes.** `work/demotion_log.json` has **no phemedrone entry**
— no anchor was demoted. `get.geojs.io` is support-tier by design
(public API). The zip-comment anchor is itself XOR-obfuscated in
shipped builds (it is a normal `ldstr`), so the shipped rule text
matches the *source/unobfuscated* form; the analysis recommends a
shipped-build variant keyed on the 16×`[a-z0-9]` key + base64 density of
the `#US` heap — the extractor implements exactly that (§5). FP matrix
(`work/fp_matrix.json`): zero outgoing fires (the phemedrone corpus is
not in the matrix's positive scan set beyond one file); **incoming**
cross-family hit on the family's own corpus (for the orchestrator):
`REDLINE_WALLET_PARSER_CONFIG` fires on
`Phemedrone-Stealer/Services/Crypto/CryptoWallets.cs` (shared
wallet-parser machinery). The bundled `dnlib.dll` is a documented
non-match (third-party lib, never identified).

## 5. Extractor — `toolsrc/phemedroneextractor` (binary: `extractors/Phemedrone`)

```
Usage:   extractors/Phemedrone <sample-path>
Output:  [Phemedrone] progress lines on stdout
         Phemedrone_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static byte-level parsing only; the
sample is never executed. `dnlib.dll` presence, dnlib string density and
generic .NET/tdata markers are **never** used for identification
(documented FP: dnlib.dll is bundled by many kits).

* **Identification gate, two-stage**: (1) raw anchor scan (source/clean
  artifacts); (2) for obfuscated shipped builds — a
  `tryDeobfuscate` pass over `#US`-heap strings: candidate 16-char
  `[a-z0-9]` keys, base64+XOR decode, confirmed when decoded markers
  (`webster480`, `freakcodingspot`, `Phemedrone`, `TheDyer`) appear →
  variant `built_sample` with the key + all decoded strings.
* **Source/clean-PE branch** (`sourceOrCleanPE`): parses
  `Config.cs` field initializers directly — sender regexes
  (`new Telegram("…","…")` / `new Gate("…")` / `new Panel("…")`),
  bools (`EncryptLogs|AntiCIS|AntiVm|AntiDebug`), strings
  (`Tag|BuildID|MutexValue`), ints (`GrabberFileSize|GrabberDepth`);
  also `namespace Phemedrone` as a source-form anchor (I2-b direct FP
  check: hits only this family's source drop among corpus samples).
  Variants: `unbuilt_stub` (Telegram placeholders), `built_source`,
  `gate` (`gate.php` receiver), `kit_readme`, `source`.
* **Obfuscated-build branch** (`obfuscatedBuild`): recovers the XOR key
  from the injected Decrypt type's plain `ldstr`, decodes every
  obfuscated `ldstr`, re-derives the config fields (sender args by
  shape: Telegram token `\d{5,12}:AA[\w-]{30,45}` + chat id digits;
  Gate URL ending `.php`; Panel `ip:port`), and corroborates assembly
  version `1.4.4.8` / module name `Hello`.
* XOR/base64 deobfuscation implemented exactly per the analysis
  (`xorDecrypt` verified against the analysis test vector string/key
  `a7f3k9p2qz5w8xc1`).

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{sender,
bottoken, chatid, encryptlogs, tag, buildid, filepatterns,
grabberfilesize, grabberdepth, anticis, antivm, mutexvalue, antidebug}},
iocs{information_cs[]}, notes`.

## 6. IOCs

No live operator token/chat in the corpus (placeholders). Kit-side:

| kind | value | source |
|---|---|---|
| builder auto-updater feed | `https://pastebin.com/raw/kny5Yz3q` | `Phemedrone.Tools/Constants.cs:6` |
| actor channel | `https://t.me/freakcodingspot` | README, Information.cs |
| actor chat invite | `https://t.me/+TQtP-r0B6XY0ODI6` | zip comment (decoded real bytes) |
| devs | `https://t.me/webster480`, `https://t.me/TheDyer` | README, Information.cs, gate.php |
| geo lookup | `get.geojs.io/v1/ip/geo.json` | `Information.cs:174` |
| exfil endpoint | `https://api.telegram.org/bot{0}/sendDocument` | `Senders/Telegram.cs:37` |
| log artifact | `[CC]IP-Phemedrone-Report.zip` (`.phem` when encrypted) | `Information.cs:145` |

Per-build operator-controlled (do not block-list blanks): sender args,
`Tag`, `BuildID`, `MutexValue`, patterns and toggles.

## 7. Validation record

`work/validations/phemedrone.json`:

* **Target**: `…/phemedrone-zip/Phemedrone/Phemedrone-Stealer/Config.cs`
  — **exit 0, identified: true**: all 13 Config static fields + Telegram
  placeholders → `unbuilt_stub`; `Information.cs` identified via 6
  anchors + the base64 banner decoded (484 B); `gate.php` → variant
  `gate`. IOCs: `t.me/webster480`, `t.me/TheDyer`, decoded banner.
* **Negative control**: the bundled `dnlib.dll` — correctly
  `identified:false` (the documented FP; the deobfuscation path
  requires decoded family markers, never dnlib density).
* XOR+base64 deobfuscation implemented exactly per analysis; Go
  `xorDecrypt` verified against the analysis test vector
  (string/key `a7f3k9p2qz5w8xc1`).
* No compiled stub ships in the corpus — the shipped-build
  (XOR-obfuscated, renamed) path is design-verified, exercised on
  synthetic coverage of the deobfuscation vector.

## 8. Limitations & known gaps

1. **No compiled `stub/stub` or built sample in the corpus** — the
   Config-`.cctor` IL extraction pseudocode is source-derived, not run
   against a real shipped PE. The XOR-key location (plain `ldstr` in the
   Decrypt type's `.cctor`, inferred from the `IsInitOnly` branch of
   `StringObfuscation.cs`) is high-confidence but unexercised on real
   bytes.
2. **`.phem` verification is algorithm-equivalence** on self-built bytes
   following the exact C# layout — no real captured `.phem` log exists.
3. **Zip-comment double-encoding**: the base64 banner `ldstr` is itself
   XOR-obfuscated in shipped builds — the YARA text form matches the
   source/unobfuscated form only; shipped builds rely on the
   deobfuscation heuristics (16-char key + base64 density) or the
   network-side filename (`Phemedrone-Report.zip`).
4. **Renamer strips the namespace** — a shipped build has no
   `Phemedrone` namespace token; identification there depends on
   decoded markers post-deobfuscation (family survives, namespace
   doesn't).
5. `BestStealer` mutex and `SomeTag` tag are source defaults only;
   shipped builds carry random values — never block-list.
6. The panel/gate HTTP protocol beyond `gate.php`'s receiver role was not
   reconstructed (panel client side is thin; sender shapes are
   documented).
