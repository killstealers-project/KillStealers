# WorldWind Stealer — family reference

WorldWind is a .NET kit by `zxc4we` (in-binary credits: "Author zxc4we",
`GitHub.com/zxc4we`, `Twitter.com/zxc4we`) with **two generations** in the
corpus: **v0.3** ("Builder WorldWind Pro.exe" + `stub.dll") — a
**StormKitty-derived** .NET stealer with Telegram exfil — and **v3.1.1**
("WorldWind 3.1.1.exe" manager + `Stub\Stub.exe`) — a Telegram-bot
-controlled RAT/stealer suite with FileManager/FileSearcher/SendFile
plugins, keylogger, XMR miner and password recovery. The victim stub's
config is a placeholder block in the .NET `#US` heap (`%TelegramToken%`,
`%TelegramChatID%`, `%Key%`, plus an **AsyncRAT-style set** —
`%Hosts% %Ports% %MTX% %Serversignature% %BDOS%` …) that the builder
substitutes textually (dnlib ships for module rewrite). The extractor
walks the `#US` heap, maps the 17 template slots or shape-classifies the
operator values in a built sample, and recovers the family's constants —
including a **hardcoded Telegram bot token** in the stub template and a
v0.3 pastebin gate URL.

## 1. Family overview

* **Lineage/brand:** "WorldWind" (internal version string "WorldWind
  3.0.1"); author zxc4we. Two distinct stub lineages:
  * v0.3 stub.dll: **StormKitty fork** — in-binary ref
    `raw.githubusercontent.com/LimerBoy/StormKitty/.../DotNetZip.dll`;
    contact `@X_Splinter`.
  * v3.1.1 Stub.exe: **AsyncRAT-style placeholder config** + Telegram
    C2 (`api.telegram.org/bot{token}/getUpdates`); contacts
    `@FlatLineStealer` (developer) and `@CashOutGangTalk` (channel).
* **Language/runtime:** C#/.NET throughout (manager, builders, stubs —
  raw .NET, no packer).
* **Versions covered:** v0.3 and v3.1.1 (corpus zips
  `worldwind-stealer-v0-3-7z`, `worldwind-3-1-1-7z`).
* **Kit-hygiene note:** v3.1.1 ships a UTF-16 `Fixer.bat` annotated
  ":: removed the backdoor that runs from fixer.bat" — the original kit
  contained a **backdoor in that script**; this leak has it stripped.
* **Component inventory:**

| file | size | sha256 |
|---|---|---|
| `worldwind-3-1-1-7z/WorldWind 3.1.1.exe` — manager/builder (.NET) | 5,786,624 | `9a05764010ef6bd246156dcc47e8605e7dbbd519f03bbb76cabc154309a55977` |
| `worldwind-3-1-1-7z/Stub/Stub.exe` — **stub template w/ placeholders** (.NET) | 168,960 | `014f68a3f73a8c94a12fa9842f12fc87ce2ad600dfe7fddea2ff7bc7ec79058f` |
| `worldwind-stealer-v0-3-7z/…/stub.dll` — v0.3 stub (.NET) | 173,568 | `ec3aa251b8fc99c510f9f6f7d59bfe57f1b79d925d3e5faa0e2e08610597fe09` |
| `worldwind-stealer-v0-3-7z/…/Builder WorldWind Pro.exe` — v0.3 builder (.NET) | 426,496 | `e0e74379954acb4d9847c0cfb63e8a4028217d859c74ad97b40504627277d16b` |
| support libs: `7z.exe/7z.dll`, `BouncyCastle.Crypto.dll`, `dnlib.dll`, `DotNetZip.dll`, `System.Data.SQLite.dll`, `cGeoIp.dll`, `Vestris.ResourceLib.dll`, `ServerCertificate.p12`, `BackupCertificate.zip`, `file.bin` (ZIP→file_2.zip), `Fixer.bat`, `WorldWind 3.1.1.exe.config` | — | — |

builder=true, stub=true, panel=false. `ServerCertificate.p12` +
`BackupCertificate.zip` are server TLS material for the client link;
`file.bin` is a nested ZIP(ZIP(file_2.zip)) resource bundle (not
unpacked, §8).

## 2. Kit provenance

Both generations arrived inside the Ultimate-Stealer-Collection batch as
complete kit zips (builder + stub + support libraries). Attribution
comes entirely from in-binary credits:

* Author: `zxc4we` (manager `WorldWind 3.1.1.exe` @5668918 ×3 —
  GitHub + Twitter handles).
* v3.1.1 developer/channel: `@FlatLineStealer`, `@CashOutGangTalk`
  (stub @134878/@134972 + manager).
* v0.3 contact: `@X_Splinter` (stub.dll).
* Lineage credits: `LimerBoy/StormKitty` (both stubs — DotNetZip URL).
* The `Fixer.bat` backdoor note documents an upstream distribution whose
  fixer script was itself backdoored — the kit author's hygiene note,
  not an IOC of this copy.

No authored YARA or writeup shipped; all deliverables re-derived by
fresh static analysis (W5-c sweep).

## 3. Technical analysis

### Config storage — #US placeholder block

**v3.1.1 stub (`Stub.exe`):** the `#US` heap (UTF-16LE user-string
literals) contains a placeholder block the builder substitutes —
byte-verified offsets in the template:

```
%TelegramToken% @129958   %TelegramChatID% @129990   %Key% @130128
+ AsyncRAT set: %Hosts% %Ports% %Version% %Install% %Folder% %File%
  %MTX% %Certificate% %Serversignature% %Anti% %Pastebin% %BDOS% %Delay% %Group%
```

Builder fields (from `WorldWind 3.1.1.exe.config`
Server.Properties.Settings + #US): Ports, Group, IP, Mutex, Pastebin,
Filename, Install, Version, `txtWallet`/`txtPool`/`txtxmrPass` (XMR
miner wallet/pool/password), `txtBlocked`, and version-info spoof fields
(txtCompany/txtCopyright/txtDescription/…). The hardcoded template bot
token sits in the `/send` URL at @132437 (UTF-16LE).

**v0.3 stub (`stub.dll`):** placeholder `%AppData%`; hardcoded gate
`https://pastebin.com/raw/7B75u64B` (@139885) + Telegram token chosen at
build.

Builder↔stub coupling: the builder reads `Stub\Stub.exe` (coupling path
string @5660142; 'Stub Not Found!' error) and replaces the placeholder
literals — dnlib is present in the kit for module rewrite. The v0.3
builder is a tiny 426 KB .NET binary whose `#US` has only one resource
string — likely a dnlib-driven stub patcher (exact patch map not
extracted, §8).

### Crypto

* Credential recovery (victim-side, not config): BCrypt AES-GCM
  (`BCRYPT_AES_ALGORITHM`, `BCRYPT_CHAIN_MODE_GCM`, KeyDataBlob) for
  Chromium v80+ passwords; DPAPI `CryptUnprotectData`;
  `RijndaelManaged` + `Aes256`/`aes256` helper class; CNG import
  (`BCryptImportKey`), CRL/OAEP strings (BouncyCastle TLS link).
* `%Key%` semantics not decompiled (likely an AES traffic key for the
  stub↔manager link). No static key constants were recovered to
  decrypt-test; the shipped template has **no real config**
  (placeholders), so no decrypt-run test was possible on corpus bytes —
  the byte-verified placeholder offsets are the config-vector proof.

## 4. YARA suite — `rules/worldwindstealer_suite.yar`

2 public rules, `meta.family = "WorldWind Stealer"`, both PE-guarded.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `WorldwindStealer_Suite` | 3 (high conf.) | any of: `%TelegramToken%` (wide, template), `WorldWindClient` (wide, type name), the hardcoded bot token `1119746739:AAGM…`, the pastebin gate `https://pastebin.com/raw/7B75u64B` | PE and 1-of-4 |
| `WorldwindStealer_Suite_Support` | 1 (low conf.) | 2-of-5: `zxc4we`, `Stub\Stub.exe`, `@FlatLineStealer`, `LimerBoy/StormKitty`, `%Serversignature%` | PE and 2-of-5 |

Anchor table (from `work/analysis/worldwind-stealer/anchors.json`;
verified with 0 hits in 10 other family dirs):

| anchor | kind | context | weight |
|---|---|---|---|
| `%TelegramToken%` (+ full placeholder block) | wide | stub template @129958; builder @5670120 | 3 |
| `WorldWindClient` | wide/ascii | manager @5672682; v0.3 stub.dll @115958 | 3 |
| `1119746739:AAGMhvpUjXI4CzIfizRC--VXilxnkJlhaf8` | wide | hardcoded bot token in Stub.exe `/send` URL @132437 (also IOC) | 3 |
| `https://pastebin.com/raw/7B75u64B` | wide | v0.3 stub.dll gate @139885 (also IOC) | 3 |
| `zxc4we` | wide | author credits in manager @5668918 ×3 | 2 |
| `Stub\Stub.exe` | wide | builder stub path @5660142 | 2 |
| `@FlatLineStealer` / `@CashOutGangTalk` | wide | actor handles (stub + manager) | 2 |
| `LimerBoy/StormKitty` | ascii | lineage marker, both stubs | 1 |
| AsyncRAT set `%Serversignature% %BDOS% %MTX% %Group%` | wide | stub @130140-130308 — shared AsyncRAT lineage | 1 |

**Lineage notes:** no demotions are recorded for this family in
`work/demotion_log.json`. Per the suite header, two anchors are demoted
to the supporting rule because they are **not family-exclusive**:
`LimerBoy/StormKitty` (the StormKitty repo URL — WorldWind v0.3 is a
StormKitty fork, and the *nullpoint/zero-trace* family cluster is
StormKitty-derived too, so the marker is shared lineage material) and
`%Serversignature%` (the AsyncRAT placeholder set — shared verbatim
with AsyncRAT derivatives). Cross-family fires in the v0.3 FP matrix
(`work/fp_matrix.json`):

* Incoming: `MeltStealer_Suite_Support` + `Pryntstealer_Suite_Support`
  fire on both stub templates (`Stub/Stub.exe`, v0.3 `stub.dll`) —
  shared .NET-stealer support markers; the weight-3 WorldWind anchors
  keep the identification unambiguous. `REDMETA_BOUNCYCASTLE_AESGCM_
  STACK` fires on the kit's third-party `BouncyCastle.Crypto.dll`
  (generic meta rule, correct).
* Outgoing: `WorldwindStealer_Suite` fires only on the family's own
  manager, Stub.exe and v0.3 stub.dll — nothing outside the corpus.

## 5. Extractor — `toolsrc/worldwindstealerextractor` (binary: `extractors/WorldwindStealer`)

```
Usage:   extractors/WorldwindStealer <sample-path>
Output:  [WorldWindStealer] progress lines on stdout
         WorldWindStealer_extractor_output.json in the CWD, announced
         with KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also for identified:false)
         2 = usage, 1 = operational failure
```

Go (grabberkit scaffold: PE → .NET check → CLR metadata → `#US` dual
walk). Static only; requires a managed PE.

**Identification gate** (family-specific markers only — AsyncRAT-shared
placeholders never suffice): the `%TelegramToken%`+`%TelegramChatID%`
pair, `WorldWindClient` in `#Strings`, the pastebin gate, `Builder
WorldWind Pro`, or ≥2 of the author/handle/path markers (optionally
corroborated by the StormKitty URL or `%AppData%`).

**Variant branches:**

* **v0.3 stub** (gate + `%AppData%`/`WorldWindClient`/`@X_Splinter`):
  `unbuilt_stub`, version v0.3 — `%AppData%` slot + pastebin gate.
* **v3.1.1 stub template** (`%TelegramToken%`+`%TelegramChatID%`
  present): `unbuilt_stub`, version v3.1.1 — maps all 17 placeholder
  slots (`%TelegramToken%→telegram_bot_token`, `%MTX%→mutex`, …,
  `%AppData%→appdata`) into `fields` + `placeholder_fields`.
* **Builder/manager** (`zxc4we` + `Stub\Stub.exe` or Builder_WorldWind_
  Pro): `builder` — reports the embedded placeholder block when the
  manager carries the stub template.
* **Built sample** (default): shape-classifies `#US` values — Telegram
  token (`\d{8,10}:[A-Za-z0-9_-]{30,}` / `IsTelegramToken`), chat id,
  URLs (pastebin gate / hosts; telegram + github constants excluded as
  non-operator), `stratum+tcp` pool URLs, 95-char wallet strings —
  because slot-exact mapping is impossible after placeholder
  replacement.

IOCs emitted: the hardcoded template bot token (also from
`api.telegram.org/bot<token>` URL literals), the pastebin gate, the
three actor handles, the author credit.

**JSON output shape** (`grabberkit.Report`): `tool, version,
input{path,size,sha256}, family, identified, variant, components[{type,
version, detail}], config{fields{}, placeholder_fields[], config_notes},
crypto[{scheme, notes}], iocs{telegram_tokens[], gates[], other[]}`.

## 6. IOCs

| kind | value | source |
|---|---|---|
| telegram-bot-token (template constant) | `1119746739:AAGMhvpUjXI4CzIfizRC--VXilxnkJlhaf8` | Stub.exe `/send` URL @132437 |
| gate URL (v0.3) | `https://pastebin.com/raw/7B75u64B` | stub.dll @139885 |
| actor handles | `@FlatLineStealer` (developer), `@CashOutGangTalk` (channel) | builder @5666917/@5662713 + stub @134878/@134972 |
| actor handle (v0.3) | `@X_Splinter` | stub.dll |
| author | `zxc4we` (`GitHub.com/zxc4we`, `Twitter.com/zxc4we`) | manager @5668918 ×3 |
| lineage | `LimerBoy/StormKitty` (DotNetZip URL) | both stubs |
| kit hygiene | `Fixer.bat` ":: removed the backdoor that runs from fixer.bat" | v3.1.1 kit |
| infra API | `api.telegram.org/bot{token}/getUpdates` (v3.1.1 C2) | Stub.exe |

Operator values (token/chat id/hosts/pool/wallet) are builder-supplied
per build — no built sample exists in the corpus, so no live operator IOC
is recovered beyond the template constant above.

## 7. Validation record

From `work/validations/worldwind-stealer.json`:

* **Target:** real corpus v3.1.1 `Stub/Stub.exe` — `identified: true`,
  exit 0, built: true, variant `unbuilt_stub`: the 17-slot
  AsyncRAT-style placeholder block (incl. `%TelegramToken%`/
  `%TelegramChatID%`/`%Key%`) mapped into `fields` +
  `placeholder_fields`; the hardcoded template bot token + 2 actor
  handles recovered as IOCs.
* **v0.3 `stub.dll`** → `unbuilt_stub` (v0.3): `%AppData%` + pastebin
  gate `7B75u64B` IOC. **`WorldWind 3.1.1.exe`** manager and
  **`Builder WorldWind Pro.exe`** → `builder`.
* **Built-sample path** validated on a synthetic in-place `#US` patch
  fixture (token/chat/hosts/pastebin recovered by the shape classifier).
* **Negative tests:** Antarctida stub and WhiteSnake Stub-20 →
  `identified: false`, exit 0.
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No shipped/patched build in corpus** — the config vector is proven
   at template level (byte-verified placeholder offsets) but the
   replacement direction is untested on real operator builds; the
   built-sample leg is fixture-validated only.
2. **`%Key%` semantics unresolved** — likely the AES key for the
   stub↔manager link (server TLS cert material ships in the kit), but
   the stub↔manager protocol was not decompiled.
3. **v0.3 builder patch map missing** — the 426 KB builder's `#US` has
   one resource string; the exact dnlib patch flow was not extracted.
4. **`file.bin` not unpacked** — the nested ZIP(ZIP(file_2.zip)) bundle
   could hold additional plugins (v3.1.1 ships
   FileManager/FileSearcher/SendFile plugins by README of the manager).
5. **Shared-lineage ceiling:** with placeholders replaced and branding
   stripped, a built stub would be identifiable only via
   `WorldWindClient` + the bot-token/pastebin constants; AsyncRAT-style
   slots alone are intentionally insufficient.
6. **Confidence recorded as MEDIUM** (anchors.json) — crypto layer not
   statically verified because no real config bytes exist to decrypt.
