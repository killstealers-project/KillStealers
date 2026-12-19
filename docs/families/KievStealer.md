# Kiev Stealer — family reference

Kiev Stealer is a small Russian-developed .NET credential-stealer *builder kit*
obtained by the KillStealers batch as a cracked/repacked distribution credited
`!Crack By TROONIUM88`. The kit is a two-part dnlib patcher design: an
unconfigured .NET Framework stub template (`og.exe`, namespaces obfuscated to
`IRoveroll.*`) plus a .NET 8.0 WinForms patcher GUI (`PatcherGUI.exe`/
`PatcherGUI.dll`) that swaps two plaintext UTF-16LE placeholder literals —
`LOLREPLACEMETOO` (chat id) and `REPLACEMELOLXDD` (bot token) — for the
operator's Telegram credentials and writes `built.exe`. Loot is packaged in an
in-memory zip whose entries are prefixed `__________GO-DESTORY-KIEV_________`
(sic) and exfiltrated via the Telegram Bot API (`sendMessage` /
`sendDocument`). The shipped extractor recovers the bot token + chat id from
patched stubs, identifies unpatched templates and builder DLLs, and reports the
`IRoveroll` / `GO-DESTORY-KIEV` attribution markers.

## 1. Family overview

* **Lineage:** "Kiev" stealer, distributed as a **cracked/repacked kit** — the
  patcher window text `!Crack By TROONIUM88` (wide string in
  `PatcherGUI.dll`) marks the crack; the stub code contains Russian-locale
  error strings (`Ошибка OpenProcessToken`…) implying a RU-speaking original
  developer. The loot zip entry prefix `__________GO-DESTORY-KIEV_________`
  (typo of "DESTROY") plus the folder name `kiev-7z` give the family name.
* **Versions covered:** one corpus only (`kiev-7z`); no version string was
  recovered from any component — nothing in the kit is externally dateable or
  versioned.
* **Language/runtime:**
  * `og.exe` — .NET Framework PE32 stub template, namespaces obfuscated to
    `IRoveroll.*` (`IRoveroll.Tar_gets.*` = "Targets", `IRoveroll.Brwsrs`
    "Browsers", `IRoveroll.Cryptography`, `IRoveroll.SQL`).
  * `PatcherGUI` — .NET 8.0 WinForms: native x64 apphost `PatcherGUI.exe` +
    managed `PatcherGUI.dll` + `runtimeconfig.json` (WindowsDesktop
    framework), patching via the shipped `dnlib.dll`.
* **Packer:** none; obfuscation is namespace/type renaming only.
* **Components inventory** (no panel — builder + stub only):

| component | path (`x/kiev-stealer/kiev-7z/`) | size | sha256 |
|---|---|---|---|
| patcher host (native x64 apphost, net8.0) | `PatcherGUI.exe` | 151 552 | `165fe373412150981eeae1490e4f5bb41de4e67aa04520f47f87f918185b9731` |
| patcher (.NET dll, WinForms + dnlib) | `PatcherGUI.dll` | 8 704 | `26e52cbdb4d84a15fc7d48dcd0ccd2a6ec47705bb1c6fd31d235c4e6e626a035` |
| runtime config | `PatcherGUI.runtimeconfig.json` | 458 | `c71152bf25e40d647b2440c5b39be157a3d356106be9d5b678ab97bb87b4e782` |
| **stub template (.NET FW PE32)** | `og.exe` | 204 288 | `8cf9c129a5b4d2226ae9e0c478f230023af58f9298c4f3344e35a8d858605195` |
| dnlib library | `dnlib.dll` | 1 182 720 | `3b88e0948e2a6c49e5372c7e7d27817f5d2fb7ffed949b40cc98a2e5037b73ef` |

* **Stub behavior** (from string heaps): NSS/Firefox `Key4Database` decrypt
  (PKCS#5/PBES2 OIDs `2A864886F70D010C050103` DES-EDE3-CBC,
  `2A864886F70D01050D` PBES2, `nssPrivate`, `metaData`), browser
  passwords/cookies/autofill, Telegram Desktop session theft, self-melt
  (`cmd.exe` + `/C timeout 3 > nul & rmdir /s…`), public-IP fetch via
  `http://icanhazip.com`.
* **Exfil:** Telegram Bot API only — `https://api.telegram.org/bot{token}/
  sendMessage` / `sendDocument` with `chat_id`; loot packaged in-memory
  (`ZipArchiveMemory`) with entries named
  `__________GO-DESTORY-KIEV_________[Keys]…`.

## 2. Kit provenance

The kit material arrived inside the Ultimate-Stealer-Collection batch under
`x/kiev-stealer/kiev-7z/` as **samples only** — no authored YARA, no writeup,
no extractor source. Every deliverable below was therefore re-derived by fresh
static analysis of the five binaries (string heaps, ECMA-335 metadata walks,
IL decoding of the stub's `Init()`).

Distribution history visible in the binaries themselves:

* The kit is a **cracked/repacked distribution**: the patcher credit
  `!Crack By TROONIUM88` (wide string, `PatcherGUI.dll` @0x1302) and the
  window title `Kiev Patcher` (@0x132c) are the only authorship strings in
  the corpus; no sale thread, Telegram channel or price is recorded anywhere
  in the material, so none is claimed.
* The stub's Russian-locale error strings (`Ошибка OpenProcessToken`, …)
  indicate the pre-crack developer wrote RU-locale code; the original
  (pre-obfuscation) namespace is unknown (`IRoveroll` looks like obfuscator
  output).
* License notes: none present (no EULA, no HWID gate, no kill-switch strings
  recovered).
* The shipped `dnlib.dll` (1.18 MB) is an unmodified third-party library —
  generic, not a family anchor.

## 3. Technical analysis

### Builder↔stub coupling — verified at IL level

`og.exe` keeps its two operator values as static fields (FieldDef rows 1/2),
initialized in `Init()`; the disassembly (real bytes from this analysis):

```
// og.exe method Init() — 31 bytes of IL:
ldstr "LOLREPLACEMETOO"   ; stsfld field#1 CHAT_ID
ldstr "REPLACEMELOLXDD"   ; stsfld field#2 BOT_TOKEN
ret
```

* Placeholders are UTF-16LE `ldstr` literals in the `#US` heap of `og.exe`:
  `LOLREPLACEMETOO` (CHAT_ID) at file offset **0x26136** (`#US` offset 1),
  `REPLACEMELOLXDD` (BOT_TOKEN) at **0x26156** (`#US` offset 0x21).
* The patcher (`PatcherGUI.dll`, method `<Main>$>b__0`) follows the ldstr
  sequence `og.exe` → … → `REPLACEMELOLXDD` → `LOLREPLACEMETOO` →
  `built.exe`: it reads the template, replaces the two placeholders via
  dnlib, and saves the configured copy as `built.exe`.
* UI strings: `Kiev Patcher`, `Bot Token:`, `ID:`, and the warning
  `Do NOT run it here, as it will melt the whole folder` — i.e. the builder
  itself tells the operator the stub self-deletes its folder (matches the
  `cmd.exe /C timeout 3 > nul & rmdir /s…` melt in the stub).
* Oddity (documented, not security-relevant): the stub reuses the CHAT_ID
  placeholder literal inside `Key4Database` (the NSS decrypt path); the
  patcher replaces it with the chat id — likely a copy-paste of the
  "password" variable.

### Config storage and format

* **Storage:** two plaintext UTF-16LE string literals swapped in-place in the
  stub's `#US` heap; no overlay, no resource, no separate config file.
* **Format:**
  * `BOT_TOKEN` — Telegram bot token shape `\d{8,10}:AA[A-Za-z0-9_-]{33,40}`
  * `CHAT_ID` — all-digit (optionally negative) numeric string, adjacent to
    the token in the `#US` heap (exactly where the placeholder sat)
* **Crypto: NONE for the config** — a plaintext dnlib string swap. Victim-data
  crypto (not config) is standard: DPAPI master key + AES-GCM v10/v20, and
  Firefox NSS `key4.db` decrypt via PBES2 OIDs (`2A864886F70D010C050103`
  DES-EDE3-CBC, `2A864886F70D01050D` PBES2) — generic browser-stealer
  techniques, not family-specific.
* The Telegram URL `https://api.telegram.org/bot{token}/…` is hard-coded
  around the placeholders in the stub.

### Byte-verification anchors (this analysis, real bytes)

| marker | where | file offset |
|---|---|---|
| wide `LOLREPLACEMETOO` | `og.exe` / `PatcherGUI.dll` | 0x26136 / 0x144a |
| wide `REPLACEMELOLXDD` | `og.exe` / `PatcherGUI.dll` | 0x26156 / 0x142a |
| wide `Kiev Patcher` | `PatcherGUI.dll` | 0x132c |
| wide `!Crack By TROONIUM88` | `PatcherGUI.dll` | 0x1302 |
| wide `built.exe` / `og.exe` | `PatcherGUI.dll` | 0x13f4 / 0x13e6 |
| wide `__________GO-DESTORY-KIEV_________` | `og.exe` | 0x2ce8e |
| ascii `IRoveroll` / `IRoveroll.Tar_gets` | `og.exe` #Strings | 0x21ac7 / 0x23694 |

## 4. YARA suite — `rules/kievstealer_suite.yar`

2 public rules, PE-guarded (`uint16(0) == 0x5A4D`), `meta.family = "Kiev
Stealer (cracked kit by TROONIUM88)"`.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `KievStealer_Suite` | 3 (high conf.) | Any of: wide `LOLREPLACEMETOO` (unpatched template), wide `REPLACEMELOLXDD`, ascii `IRoveroll` (survives every build), wide `Kiev Patcher` (builder), wide `!Crack By TROONIUM88` (crack credit) | MZ and 1-of-5 anchors |
| `KievStealer_Suite_Support` | 1 (low conf.) | 2-of-4 supporting markers: wide `__________GO-DESTORY-KIEV_________` (loot zip prefix — present in every shipped stub), wide `built.exe`, wide `og.exe`, wide `ZipArchiveMemory` | MZ and 2-of-4 |

Anchor table (weight / why):

| anchor | context | weight | rule placement |
|---|---|---|---|
| `LOLREPLACEMETOO` (wide) | CHAT_ID placeholder, builder↔stub coupling | 3 | Suite (identifies unpatched templates) |
| `REPLACEMELOLXDD` (wide) | BOT_TOKEN placeholder, builder↔stub coupling | 3 | Suite (placeholder or patched build context) |
| `IRoveroll` (ascii) | obfuscated root namespace — survives any build | 3 | Suite |
| `Kiev Patcher` (wide) | patcher window title | 3 | Suite (builder detection) |
| `!Crack By TROONIUM88` (wide) | cracked-distribution marker | 3 | Suite |
| `__________GO-DESTORY-KIEV_________` (wide) | loot zip entry prefix | 2 | Support only |
| `built.exe` / `og.exe` (wide) | patcher input/output filenames | 2 | Support only |
| `ZipArchiveMemory` (wide) | in-memory zip class | 1 | Support only — **demoted by design** |

Lineage notes (demotions / cross-family fires):

* **No entries for this family in `work/demotion_log.json`** — none of the
  Suite (weight-3) anchors was demoted; the FP checks of all weight≥2 anchors
  against the 8-family cross-check corpus were clean.
* `ZipArchiveMemory` is **not family-exclusive** (a generic .NET kit class
  name) and is therefore demoted to the supporting rule by design — the rule
  header documents it as never identifying alone (requires a second marker).
* Cross-family fires recorded in the v0.3 FP matrix
  (`work/fp_matrix.json`), all *inbound* (other suites firing on this kit's
  files, expected lineage overlaps):
  * `Aesthetic_InteliX_Collectors` (weight 2) fires on `og.exe` — the Kiev
    stub embeds InteliX-lineage collector classes, the same shared lineage
    seen in the UnixStealer V2 and other sibling families.
  * `CripStealer_Suite` (weight 3) fires on `PatcherGUI.dll` — the Crip kit
    (`crip-steal-7z`) ships the *same patcher architecture* (a
    `PatcherGUI.dll` + `og.exe` dnlib-patcher layout), so the two kits are
    sibling repacks of one patcher design.
* Mirror-image fire (outbound, on another family's file):
  `KievStealer_Suite_Support` fires on `crip-stealer/crip-steal-7z/
  PatcherGUI.dll` — the shared wide `built.exe`/`og.exe` patcher filenames;
  this is *why* those anchors live in the weight-1 supporting rule and never
  identify Kiev alone.

## 5. Extractor — `toolsrc/kievstealerextractor` (binary: `extractors/KievStealer`)

```
Usage:   kievstealerextractor <sample-path>
Output:  [Kiev] progress lines on stdout
         Kiev_extractor_output.json written to the CWD and announced via
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also when not family); non-zero only for
         operational failures; 2 on missing argv
```

Implementation: Go, family markers = the six analysis anchors above
(placeholder pair, `IRoveroll`, patcher title/credit, loot prefix); the
Telegram chat-id literal shape is matched with `^-?(0|[1-9]\d{4,14})$`
(decimal, optional sign, no leading zeros — a chat id replaces the
`LOLREPLACEMETOO` placeholder verbatim). Parsed statically — the sample is
never executed, no network, no writes outside the CWD JSON artifact.

Identification gates and variant branches:

1. **Identify** — .NET PE (CLR directory present); family via wide
   `LOLREPLACEMETOO` / `REPLACEMELOLXDD` / `GO-DESTORY-KIEV` or ascii
   `IRoveroll`; builder via wide `Kiev Patcher` / `!Crack By TROONIUM88`.
2. **Unpatched template branch** (`unbuilt_stub`): wide placeholders still
   present in the `#US` heap ⇒ no live IOC; report placeholders +
   attribution.
3. **Patched/build branch** (`built_sample`): scan the file bytes for
   UTF-16LE `\d{8,10}:AA[A-Za-z0-9_-]{33,40}` (bot token) plus the adjacent
   all-digit (optionally negative) chat id — they sit where the placeholders
   were.
4. Report token + chat id + `IRoveroll` namespaces as attribution.

JSON output shape: `tool, version, input, family, identified,
components[{type,version,detail}], config{fields{}, placeholder_fields[]},
iocs{}` — the validation run confirms `config_keys = ["fields",
"placeholder_fields"]`.

## 6. IOCs

**No live operator credentials exist in this corpus** — the shipped `og.exe`
is the unpatched template (both placeholders intact), so no token/chat-id
recovered from kit material.

Recovered kit indicators:

| kind | value | source file |
|---|---|---|
| actor | `TROONIUM88` (cracker credit, wide string @0x1302) | `kiev-7z/PatcherGUI.dll` |
| family marker | `GO-DESTORY-KIEV` (loot zip entry prefix; typo of DESTROY) | `kiev-7z/og.exe` |
| namespace | `IRoveroll` (obfuscated root ns) | `kiev-7z/og.exe` |
| geo API | `http://icanhazip.com` | `kiev-7z/og.exe` |
| UA spoof | `com.google.Drive/6.0.230903 iSL/3.4` (Google-Drive client spoof) | `kiev-7z/og.exe` |
| infrastructure (delivery) | `api.telegram.org/bot{token}/sendMessage`, `/sendDocument` | `kiev-7z/og.exe` |
| runtime artefacts | self-melt `cmd.exe /C timeout 3 > nul & rmdir /s…` | `kiev-7z/og.exe` |

## 7. Validation record

From `work/validations/kiev-stealer.json` (extractor validation, real corpus
target):

* **Target:** `work/x/kiev-stealer/kiev-7z/og.exe` — `identified: true`,
  `exit 0`, built: true. `og.exe` identified as `unbuilt_stub` (CHAT_ID =
  `LOLREPLACEMETOO` / BOT_TOKEN = `REPLACEMELOLXDD` placeholders intact in
  `#US`, `IRoveroll` + `GO-DESTORY-KIEV` markers).
* `PatcherGUI.dll` identified as builder (`Kiev Patcher` / `TROONIUM88`
  anchors).
* **No shipped `built.exe` exists in the corpus**, so the patched-sample leg
  was exercised on a **synthetic copy** (placeholders swapped for a token +
  chat id via a `#US` heap re-encode): the extractor reported
  `built_sample` with telegram token + chat-id IOCs recovered.
* **Negative controls:** `dnlib.dll` and the native apphost
  `PatcherGUI.exe` → `identified: false`, `exit 0` (third-party library /
  native bootstrap — correct rejections).
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No real built sample** — the patched-token extraction leg was validated
   only on a synthetic `#US` re-encode, never on a shipped operator build (the
   builder↔stub coupling itself is proven at IL level, so the risk is low,
   but no real-build confirmation exists).
2. **Pre-obfuscation identity unknown** — `IRoveroll` is obfuscator output;
   the original family/author name cannot be recovered from this corpus. The
   analysis notes a possible relationship to the intelix builder (both share
   the Telegram `api.telegram.org/bot` + `sendDocument` flow and
   Stealerv37-era features, and both use dnlib patchers) — **no shared markers
   were found between the two corpora**, so this remains speculation and is
   marked as such.
3. **Builder↔Crip sibling ambiguity:** because the Crip kit shares the
   `PatcherGUI.dll` + `og.exe` patcher architecture, a bare Crip patcher DLL
   also fires `KievStealer_Suite_Support` (weight 1). Only the Kiev-specific
   weight-3 anchors (placeholders / `IRoveroll` / `Kiev Patcher` /
   `TROONIUM88`) separate the kits; a Crip stub would not fire the Kiev main
   rule.
4. **Apphost blindness:** `PatcherGUI.exe` (native .NET 8 apphost) contains no
   family strings and is correctly rejected by both the extractor and the
   YARA suite; family evidence lives only in the adjacent `PatcherGUI.dll`.
5. **Single-version corpus:** only this one cracked repack was available;
   re-branded Kiev builds (different placeholders, de-obfuscated namespaces)
   would be detected only via the `GO-DESTORY-KIEV` loot prefix (weight 1,
   support rule) or the InteliX-lineage collectors — i.e. they would not be
   positively identified as Kiev.
