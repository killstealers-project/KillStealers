# MeltStealer — family reference

MeltStealer is a **rebrand of LimerBoy's public StormKitty-2025**
(`github.com/LimerBoy/StormKitty`) — proven by the builder PDB path leak
`StormKitty-2025-builder\StormKittyBuilder\obj\Debug`, the literal stub
namespace `StormKitty.*`, and the config password constant, which is the
ASCII URL `https://github.com/LimerBoy/StormKitty` itself. Stack: C#/.NET
Framework 4.7.2 console builder + .NET stub (x86); the builder pipeline
(Mono.Cecil placeholder replacement → **ConfuserEx CLI**, compressor
packer + `anti ildasm` + `constants`, preset maximum) means wild builds
arrive ConfuserEx-packed. Both kit PEs corrupt `SizeOfOptionalHeader`
(stub 34 186 / builder 25 614) as an anti-ildasm trick. Config lives as
UTF-16 literals in the stub `#US` heap (`StormKitty.Config..cctor`):
`--- <Name> ---` placeholders that the builder replaces with plaintext or
`"ENCRYPTED:"+base64` values — AES-256-CBC(PKCS7) with a
PBKDF2-HMAC-SHA1 key derived from the github-URL password + salt
`ff40bf6f17037177e779fc704f20729c` (both recovered byte-exact from the
shipped binaries and round-trip verified). Capability set: browsers,
card-regex bank, Credential Manager, IE, `.user.config` XML, Telegram
tdata, Discord tokens, Firefox key3/key4, keystore hunting, keylogger with
RU keyword lists, 7-coin clipper, webcam, UAC/Defender tampering; exfil via
Telegram Bot API (+ AnonFile helper).

## 1. Family overview

* **Identity:** MeltStealer = rebrand of LimerBoy's **StormKitty-2025**.
  Evidence (all in shipped binaries): builder PDB path
  `C:\Users\Admin\Desktop\New folder\StormKitty-2025-builder\
  StormKittyBuilder\obj\Debug\StormKittyBuilder.pdb` (builder `#Strings`);
  stub namespaces `StormKitty.Implant.StringsCrypt`,
  `StormKitty.Telegram.Report`; config password constant = ASCII
  `https://github.com/LimerBoy/StormKitty`; leftover artifacts
  `StormKittyBuilder.exe.config` / `StormKittyBuilder.pdb`; builder UI
  string `✅ *MeltStealer* builder connected successfully!`.
* **Actor hints:** builder compiled by user `Admin`; "MeltStealer"
  branding in embeds (`MeltStealer - Report:`, `MeltStealer Log`) and the
  Telegram test message `✅ *MeltStealer* builder connected
  successfully!`.
* **Stack:** C#/.NET Framework 4.7.2 console builder + .NET Framework
  stub, x86 (machine 0x14c), 3 sections, no overlay; .NET detected via
  `BSJB` (stub @0x10080, builder @0x1344) — no CLR data-dir in either PE.
* **Packer:** none on the shipped template; final builds via **ConfuserEx
  CLI** (`.crproj`: packer `compressor`, protections `anti ildasm`,
  `constants`, preset `maximum`) — wild samples will be
  ConfuserEx-compressed/constant-obfuscated.
* **Anti-analysis:** corrupted `SizeOfOptionalHeader` in both kit PEs
  (anti-ildasm; naive PE parsers break — sections must be read from the
  standard PE32 offset 224).
* **Capability set (stub `#US`):** Chromium/Gecko browsers, credit-card
  regex bank, Windows Credential Manager, Internet Explorer passwords,
  `.user.config` Username/Password XML, Telegram Desktop tdata, Discord
  leveldb tokens, Firefox key3/key4, keystore hunting (`*.key`,
  `*.keystore`, `\Ethereum\keystore`), keylogger with Russian keyword
  lists (`кредит`, `купить`, `банк`, `биткоин`), clipper (7 coins:
  BTC/ETH/XMR/XLM/XRP/LTC/BCH), webcam screenshots, UAC elevation +
  Defender exclusions (`reg add … DisableAntiSpyware`), hidden scheduled
  task XML, PowerShell `-WindowStyle Hidden -ExecutionPolicy Bypass`,
  BCrypt AES-GCM v20 (App-Bound style, `KeyDataBlob`), self-preservation
  `SystemSettings.exe`.
* **Exfil:** Telegram Bot API (`api.telegram.org/bot<token>/sendDocument`
  / `/sendMessage`) with report embeds; AnonFile upload helper.
* **Components inventory** (`x/melt-stealer/meltstealer-7z/MeltStealer/`):

| file | role | size | sha256 |
|---|---|---|---|
| `MeltStealerBuilder.exe` | builder (console, Mono.Cecil + ConfuserEx pipeline) | 20 480 | `2e2af06689dfc301553d56bacff28bf02272dc1007afaa397673cdaff0c7b405` |
| `stub/stub.exe` | template stub, **unconfigured** (placeholders intact) | 162 304 | `898b9f7c850be66af4b64c1256da7126551d5000a09299f1d60e1ef30a784b0b` |
| `StormKittyBuilder.exe.config` | builder runtime config (.NET 4.7.2) | 189 | `47e5a0f101af4151d7f13d2d6bfa9b847d5b5e4a98d1f4674b7c015772746cdf` |
| `StormKittyBuilder.pdb` | builder debug symbols (leaked original name) | 52 736 | `d9b7ea0330c6a6f9f28ceb1c9329e0b82b8d3193f0f25bbc825866ad30f40820` |
| `stub/DotNetZip.dll` | Ionic.Zip (log archive) | 458 752 | `00da1597d92235d3f84da979e2fa5dbf049bafb52c33bd6fc8ee7b29570c124c` |
| `Mono.Cecil*.dll/pdb` (5 pairs) | builder's stub-rewrite library | — | `Mono.Cecil.dll 7744c9c84c28033bc3606f4dfce2adcd6f632e2be7827893c3e2257100f1cf9e` |

## 2. Kit provenance

Ultimate-Stealer-Collection batch under `x/melt-stealer/meltstealer-7z/`:
builder + template stub + DotNetZip + Mono.Cecil (5 dll/pdb pairs) — plus
leaked original-name artifacts (`StormKittyBuilder.exe.config`,
`StormKittyBuilder.pdb`). The upstream code is public
(`github.com/LimerBoy/StormKitty`, StormKitty-2025); the kit is a
closed-source rebrand compiled by user `Admin` (PDB leak) with the
ConfuserEx pipeline bolted on (`obfuscator\Confuser.CLI.exe` is invoked
but **not shipped** in the kit). No sale thread, channel or price survives
in the binaries, so none is claimed. The rebrand is proven, not inferred:
PDB path + namespaces + the password constant are byte-verified.

## 3. Technical analysis

### Config storage — exact

* **In the template stub:** all config = **UTF-16 string literals in the
  `#US` metadata heap**, initialized in `StormKitty.Config..cctor`
  (method #280 @RVA 0xae14) with placeholder defaults, consumed by
  `Config.Init` (#278 @0xacc8) / `StringsCrypt.DecryptConfig` (#393
  @0x112f8). Field list (exact placeholders, from the `.cctor` IL):

```
TelegramAPI       "--- Telegram API ---"     TelegramID  "--- Telegram ID ---"
BuilderID         "--- BuilderID ---"        Mutex       "--- Mutex ---"
AntiAnalysis      "--- AntiAnalysis ---"    Startup     "--- Startup ---"
StartDelay        "--- StartDelay ---"       WebcamScreenshot "--- WebcamScreenshot ---"
Keylogger         "--- Keylogger ---"       Clipper     "--- Clipper ---"
UACBypass         "--- UACBypass ---"
ClipperAddresses  { btc:"--- ClipperBTC ---", eth:"--- ClipperETH ---",
                    xmr:"--- ClipperXMR ---", xlm:"--- ClipperXLM ---",
                    xrp:"--- ClipperXRP ---", ltc:"--- ClipperLTC ---",
                    bch:"--- ClipperBCH ---" }
```

* **Builder↔stub coupling (verified from builder IL):** `Main` →
  prompts (`Telegram API token`, `Telegram chat ID`, `Use anti
  analysis?`, …) → `ReadStub` (reads `stub\stub.exe`) →
  `ReplaceConfigParams` (#7 @RVA 0x2170): for each key of the
  `ConfigValues` dictionary builds `"--- " + key + " ---"` and **replaces
  that placeholder string in the stub**; `GetStringValue/GetBoolValue/
  GetEncryptedString` produce plain or `"ENCRYPTED:"+base64` values →
  `WriteStub` writes `stub\build.exe` → `Obfuscate` writes `.crproj` and
  shells `cmd.exe /C title Confuzer && color f && obfuscator\
  Confuser.CLI.exe -n <proj> && timeout /t 7` → final `\build\build.exe`.
* `DecryptConfig` IL (stub #393):
  `value.StartsWith("ENCRYPTED:") ? Decrypt(value.Substring(9)) : value`
  — built values are optionally encrypted, prefix-marked.
* Miscellaneous stub strings `settings` / `key_data` (ldstr pair at file
  0x5611/0x561f, inside the 161-KB `ScanData` method) — role not fully
  traced (suspected env-var handoff; §8).

### Crypto — byte-exact, recovered from the shipped binaries

Config encryption (identical in builder `EncryptConfig` @0x2538 and stub
`StringsCrypt.Decrypt` @0x111e8):

```
AES = RijndaelManaged{ KeySize=256, BlockSize=128, Mode=CBC, Padding=PKCS7 }
kdf = Rfc2898DeriveBytes(password, salt, 1000)      // PBKDF2-HMAC-SHA1
AES.Key = kdf.GetBytes(32)                           // first 32 bytes
AES.IV  = kdf.GetBytes(16)                           // next 16 (sequential)
ciphertext = AES-CBC-PKCS7(plaintext utf-8)
stored value = "ENCRYPTED:" + base64(ciphertext)
```

**Key material** (recovered via the SHA-256-named
`<PrivateImplementationDetails>` array fields — Roslyn convention; each
field name *is* sha256(bytes), verified):

* **password bytes (38):** ASCII `https://github.com/LimerBoy/StormKitty`
  — stub file offset **0x269e0** (field
  `4ACDF780C59C51FA1663A503E275650BA7099CACB51E54889D693D1316BF81EE`);
  identical constants in the builder.
* **salt (16):** `ff40bf6f17037177e779fc704f20729c` — stub offset
  **0x26f58** (field
  `E0CFAA5A692BF7845AE59939493B0B96CCFFDACB3413C4CB3CD461DDE28C3D0D`).
* third array (32): `a9b64fb3fc368a94a763d8d8c7db0af983a6aa91edf88e4ec489653e8e6bf586`
  @ stub 0x26a28 — not tied to the config path (open question, §8).

**Verification run** (`analysis/_w4c`, real key bytes recovered from the
shipped stub):

```
dk   = pbkdf2_hmac(sha1, b"https://github.com/LimerBoy/StormKitty",
                   unhex("ff40bf6f...20729c"), 1000, 48)
key  = dk[:32] = e91c411779ad6a028bcf7a2c7c5bf0e69e7edb2cb228aa6b6b453852ba27f1ad
iv   = dk[32:] = ab2413f493b9564066ea4b35e36d56d0
round-trip: True | 7041455303:AAE-melt-stormkitty-test-token-VECTOR
stored-form => ENCRYPTED:zQnu9ByHVA3rgWfa/E5MmSCuRJI3722KpS4pyPcjm8NDpUwEajUofLWwjTrb+At+X/dKqiLXlRm8th7bJqzf8g==
```

No wild `ENCRYPTED:` ciphertext exists anywhere in the corpus (melt stub
+ destiny/nullpoint StormKitty-lineage builds all checked), so the chain
was verified against self-generated ciphertext using the
**binary-recovered key/salt** (limitation noted, §8).

Victim-data crypto: DPAPI + BCrypt AES-GCM (`KeyDataBlob`, v20
app-bound style) for Chromium; Firefox key3/key4 handling (`key3.db`,
`key4.db` literals in `#US`).

## 4. YARA suite — `rules/meltstealer_suite.yar`

2 public rules, PE-guarded (`uint16(0) == 0x5A4D`), `meta.family =
"MeltStealer"`.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `MeltStealer_Suite` | 3 (high conf.) | wide `MeltStealer - Report:` (stub), wide `MeltStealer Log` (stub), `✅ *MeltStealer* builder connected successfully!` (builder), wide `--- Telegram API ---` (template placeholder), `StormKitty-2025-builder\…\obj\Debug` (builder PDB leak) | MZ and 1-of-5 |
| `MeltStealer_Suite_Support` | 1 (low conf.) | 2-of-4: ascii `https://github.com/LimerBoy/StormKitty` (the AES password itself), hex salt `ff 40 bf 6f …`, wide `--- ClipperBTC ---`, wide `ENCRYPTED:` | MZ and 2-of-4 |

Anchor table (FP = whole-corpus `rg -a -F` + UTF-16 re-encoding scans +
byte scans of destiny/nullpoint/pryntstealer — the other
StormKitty-lineage families):

| anchor | kind | in (offset) | FP result | placement |
|---|---|---|---|---|
| `MeltStealer - Report:` / `MeltStealer Log` | wide | stub `#US` 0x21a77 / 0x2218f | 0 hits corpus-wide | Suite |
| `✅ *MeltStealer* builder connected successfully!` | string | builder `#US` 0x3a22 | 0 hits | Suite |
| `--- Telegram API ---` / `--- Telegram ID ---` | wide | stub `#US` 0x1e325… | 0 hits (nullpoint carries only `--- Clipper* ---`) | Suite |
| `StormKitty-2025-builder\StormKittyBuilder\obj\Debug` | string | builder `#Strings` 0x4550 | 0 hits — build-machine leak | Suite |
| `https://github.com/LimerBoy/StormKitty` | string | stub 0x269e0 + builder; also destiny×4, nullpoint ZeroStub | StormKitty-lineage marker | Support |
| salt `ff 40 bf 6f 17 03 71 77 e7 79 fc 70 4f 20 72 9c` | hex | stub 0x26f58; destiny×4, nullpoint | lineage marker | Support |
| `--- ClipperBTC ---` | wide | stub; also nullpoint ZeroStub.exe | shared StormKitty-2025 lineage | Support |
| `ENCRYPTED:` | wide | stub `#US` 0x23d66; pryntstealer source, unixstealerv2 | lineage marker | Support |

Lineage notes (demotions / cross-family fires):

* **No entry for melt-stealer in `work/demotion_log.json`** — the
  weight-3 anchors are melt-exclusive in the whole corpus. The suite
  header demotes the four StormKitty-**lineage** markers (github-URL
  password, salt, `--- ClipperBTC ---`, `ENCRYPTED:`) to the supporting
  rule by design: they also appear in the destiny, nullpoint and
  pryntstealer/unixstealerv2 material (all StormKitty-lineage).
* Cross-family fires in the v0.3 FP matrix:
  * **Inbound:** `Pryntstealer_Suite_Support` fires on both
    `MeltStealerBuilder.exe` and `stub/stub.exe` (pryntstealer is a
    StormKitty derivative — shared `StormKitty.Implant` namespaces /
    `ENCRYPTED:` / KDF constants).
  * **Outbound:** `MeltStealer_Suite_Support` fires on the destiny stub
    (`DestinyClientTelegram.exe`) — the same shared lineage constants.
  * Self-hits: both kit PEs → `MeltStealer_Suite` + `_Support`.

## 5. Extractor — `toolsrc/meltstealerextractor` (binary: `extractors/Melt`)

```
Usage:   meltstealerextractor <sample-path>
Output:  [Melt] progress lines on stdout
         Melt_extractor_output.json written to the CWD and announced with
         KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also when not family); non-zero only for
         operational failures
```

Go; static analysis only — the sample is never executed.

1. **PE-load; parse sections from the STANDARD offset
   (e_lfanew+24+224)** — ignores the deliberately corrupted
   `SizeOfOptionalHeader`; locate CLR metadata via `BSJB`; parse the
   stream table; take the `#US` heap.
2. **Decode `#US` entries** (compressed-len + UTF-16LE + flag byte).
3. **Config classification:**
   * `--- <Name> ---` seen → unconfigured field (report placeholder);
   * `ENCRYPTED:` prefix → base64-decode; AES-256-CBC-PKCS7 decrypt with
     key/iv = PBKDF2-HMAC-SHA1(password
     `https://github.com/LimerBoy/StormKitty`, salt
     `ff40bf6f17037177e779fc704f20729c`, 1000, 48) split 32/16 — the
     extractor prefers the password/salt recovered from the sample's own
     `<PrivateImplementationDetails>` arrays and falls back to the
     kit-generation constants;
   * otherwise → plaintext value (token / chat id may be stored plain).
4. **Fields:** telegram_api, telegram_chat_id, builder_id, mutex,
   bools {anti_analysis, startup, start_delay, webcam_screenshot,
   keylogger, clipper, uac_bypass}, clipper wallets {btc, eth, xmr, xlm,
   xrp, ltc, bch}.
5. On ConfuserEx-protected wild builds, unpack first (compressor packer);
   the `constants` protection may relocate string data — anchor on the
   StormKitty namespaces post-unpack.

JSON output shape: `tool, version, input, family, identified,
components[], config{fields, placeholder_fields, encrypted_values},
iocs{telegram_tokens[], telegram_chats[]}`.

## 6. IOCs

The template stub ships unconfigured (placeholders intact; builder not
yet fed), so no operator-supplied live IOC exists. Recovered kit
indicators:

| value | kind | source |
|---|---|---|
| Telegram token `7884642899:AAGo4woWWGvyurLdYYE1hdK8PrSSoQtfD08` + chat `7825537402` | kit-author constants near the `Telegram.Report` code (reported as IOCs by the extractor on the shipped stub; treat as kit-demo values) | `stub/stub.exe` |
| `https://api.telegram.org/bot<token>/sendDocument` / `/sendMessage` | exfil API | stub `#US` |
| `✅ *MeltStealer* builder connected successfully!` | builder beacon (sent to operator Telegram at startup, with `api.ipify.org` geo in BuilderID) | builder `#US` |
| AnonFile upload helper; `https://api.ipify.org` | infrastructure (generic) | stub / builder `#US` |
| `reg add HKLM\SOFTWARE\Policies\Microsoft\Windows Defender /v DisableAntiSpyware` | Defender-disable behavior IOC | stub `#US` |
| password `https://github.com/LimerBoy/StormKitty` + salt `ff40bf6f17037177e779fc704f20729c` | StormKitty-lineage crypto constants (self-documenting password) | stub 0x269e0 / 0x26f58 |
| hidden scheduled task XML; self-preservation `SystemSettings.exe` | persistence behaviors | stub `#US` |

## 7. Validation record

From `work/validations/melt-stealer.json` (extractor validation, real
corpus target):

* **Target:** the shipped `stub/stub.exe` — `identified: true`, `exit 0`,
  built: true; identified as `unbuilt_stub`: **18 `--- X ---`
  placeholders mapped to fields** (incl. telegram_api /
  telegram_chat_id / clipper wallets). The derived key/iv **reproduce the
  analysis values exactly** (`e91c4117…` / `ab2413f4…` via
  PBKDF2-SHA1 1000 over the github-URL password + `ff40bf6f…` salt found
  **in the sample**). Kit telegram token/chat-id constants near
  `Telegram.Report` code reported as IOCs (§6).
* `MeltStealerBuilder.exe` identified as builder (StormKitty-2025-builder
  PDB path + `✅ *MeltStealer*` banner).
* **No wild `ENCRYPTED:` ciphertext exists in the corpus**, so the
  decrypt leg was exercised on a **synthetic built copy** (Telegram API +
  Mutex slots replaced with `ENCRYPTED:` values + plain chat-id): both
  decrypted, telegram_api field + IOC recovered.
* **Negative controls:** destiny stub and nullpoint ZeroStub — the other
  StormKitty-lineage kits in the corpus — → `identified: false`, `exit 0`
  (correct: they carry the lineage constants but not the melt brand
  anchors).
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No wild encrypted config exists** — the round-trip was verified
   against self-generated ciphertext using the binary-recovered key/salt;
   no real operator `ENCRYPTED:` blob was ever decrypted from this corpus.
2. **ConfuserEx-packed builds untested:** the builder pipeline runs
   ConfuserEx (compressor + constants) on final builds; no
   ConfuserEx-compressed melt build exists in the corpus to test the
   unpack-first requirement — wild builds may hide the `#US` constants
   until unpacked.
3. **Lineage ceiling:** destiny, nullpoint (and pryntstealer's source)
   share the StormKitty-2025 crypto constants and placeholder scheme.
   Only the melt brand anchors (`MeltStealer - Report:`, `MeltStealer
   Log`, `✅ *MeltStealer*`, `--- Telegram API ---` pair, PDB path)
   separate them; a de-branded StormKitty build scores only as
   StormKitty-lineage.
4. **Unresolved objects:** the `settings` / `key_data` ldstr pair in
   `ScanData` (suspected env-var handoff to the elevated child) and the
   32-byte array `a9b64fb3…` @0x26a28 (possibly telegram `key_data` or a
   zip key) are not tied to the config path.
5. **ArchivePassword is runtime-random** (`GenerateRandomData("0")`) —
   not statically recoverable, so the loot-zip password cannot be
   extracted.
6. **Dead resource path:** the builder imports
   `BeginUpdateResource/EndUpdateResource` + "Config" — a possible older
   StormKitty builder code path; unverified.
