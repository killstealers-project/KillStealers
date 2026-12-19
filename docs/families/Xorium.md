# Xorium — family reference

Xorium is the KillStealers name for a **CvMega / Intelix "Stealerv37"
fork** (cracked by UnAssembler, re-branded `push0push0` in the corpus
source): C# 12 / .NET Framework 4.8 WinExe x64, no packer, ~180 Intelix
target modules (70+ browsers/messengers/games/FTP/RDP/VPN grabbers,
screenshot, wifi keys, product keys, process dump) and **Telegram
sendDocument exfil** with a `--run-once` guard (`crashreport.txt`
marker). The kit is a *source tree plus its own build outputs* — the
shipped victim binary `Stealerv37.exe` carries a **live operator Telegram
token + chat id** in the `#US` heap, and the builder-template
`obj/Release/net48/stub.exe` carries **fixed-width 60-char placeholder
literals** (`BOT_TOKEN_PLACEHOLDER_123456789012345678901234567890`)
designed for same-length in-place patching with no metadata fixups. There
is **no config crypto**; the lineage keeps a legacy C2 channel
(`cvls0` XOR + MD5 key hashing + HKLM CrashReports registry cache)
that this fork does not use. The extractor walks the `#US` heap and
recovers the token + the adjacent chat id — verified end-to-end on the
real shipped binary.

## 1. Family overview

* **Identity:** corpus dir `123`, project
  `aoStealerv35_c6.csproj`/`.sln`, assembly name `stub`; namespaces
  **CvMega** (helper/stub) + **Intelix** (targets). Built stub banner:
  "Code by @neverliet cracked by @UnAssembler"; internal build name
  "zalupa stealer"; developer caption `t.me/neverliet` (binaries) vs
  `t.me/push0push0` (corpus source — a re-brand).
* **Lineage:** fork of the **Stealerv37 / Intelix family tree** (the
  classic `Intelix.Targets.*` stealer). Verified lineage sharing:
  * `toxsteal-standalone-zip` contains the **same
    `CvMega.Helper/SimpleEncryptor.cs`** (incl. key `cvls0`),
    `RegeditKey.cs` (HKLM\SOFTWARE\Google\CrashReports) and the
    `crashreport.txt`/`--run-once` markers;
  * `unixstealerv2source-zip` shares the `neverliet`/`zalupa` branding
    in SystemInfo.cs (the UnixStealer V2 lineage documented in
    UnixStealer.md — "Zalupa Stealer is itself a Stealerium fork").
  Namespace anchors are therefore **lineage-level, not corpus-unique**.
* **Language/runtime:** C# 12 / .NET Framework 4.8 WinExe x64; multi
  -targeted builds present in obj/ (net462, net472, net48,
  net8.0-windows).
* **Exfil:** Telegram Bot API `sendDocument` (in-memory zip), retry
  logic, `--run-once` guard via marker file `crashreport.txt`.
* **Companion dead code:** `CvMega.Helper.Client` — an HTTP C2 with
  `cvls0` XOR + MD5-key hashing + plugin-registry cache, inherited from
  the original panel-based Stealerv37; unused by the TG exfil path in
  this fork.
* **Component inventory** (under `x/source-codes/xorium-7z/123/`):

| file | role | size | sha256 |
|---|---|---|---|
| `CvMega/Plugin.cs` | stub main (Program, target lists, TG exfil) | — | — |
| `CvMega.Helper/Client.cs` | C2 client (cvls0 XOR, plugin cache) — dead code | — | — |
| `CvMega.Helper/SimpleEncryptor.cs` | XOR crypto helper | — | — |
| `CvMega.Helper/RegeditKey.cs` | registry cache at HKLM\SOFTWARE\Google\CrashReports | — | — |
| `Intelix.Helper*/Intelix.Targets.*` | ~180 target-module source files | — | — |
| `aoStealerv35_c6.csproj` / `.sln` | project (AssemblyName=stub, net48 WinExe x64) | — | — |
| `obj/Release/Stealerv37.exe` | **shipped victim binary (LIVE config)** | 299,520 | `85f4cbeda92f9c8da0a667114ff1a31fcf17fcdee22f45491ec4156137688068` |
| `obj/Release/net48/stub.exe` | builder-template binary (placeholders) | 260,096 | `5ae018d240b0965f74311c96a0e980b6211e7354060b43d97031def3b75f5aaa` |
| `obj/Debug/net48/stub.exe` | debug build | 276,480 | `e8d3b6d75b89fc050e1ea67e5c95ee47b3444ce6b81562795782ea1fce69b023` |
| `obj/Release/net48/Stealerv37.pdb` | portable PDB | 87,948 | — |
| `obj/Release/{net462,net472,net8.0-windows}` | multi-target outputs | — | — |

builder=false (no builder app — operators patch the template binary or
edit source), stub=true, panel=false.

## 2. Kit provenance

The corpus is a full VS source tree **with its own build outputs**
(rare in the batch: source + template + a live-configured victim binary
in one tree). Attribution from the binaries and source:

* Original author `@neverliet` (developer caption
  `t.me/neverliet_projects`; also the UnixStealer V2 "cracked by
  @neverliet" creditor — same actor neighborhood).
* Cracker `@UnAssembler` ("Code by @neverliet cracked by
  @UnAssembler" banner in the stub template, also the screenshot jpeg
  caption).
* Corpus re-brander `push0push0` (`t.me/push0push0` caption in
  CvMega/Plugin.cs).
* The shipped `Stealerv37.exe` retains the **live operator token** —
  i.e. the tree's owner actually built and configured a victim binary.

Arrived inside the Ultimate-Stealer-Collection batch under
`x/source-codes/xorium-7z/`; no authored YARA/writeup; re-derived by
fresh static analysis (W5-a).

## 3. Technical analysis

### Config storage — plaintext #US literals (verified end-to-end)

* **Source form** (CvMega/Plugin.cs MainAsync):
  `string botToken = "bot token"; string chatId = "chat id";` —
  plaintext local constants.
* **Builder-template binary** (`obj/Release/net48/stub.exe`, #US heap
  hand-parsed): `BOT_TOKEN_PLACEHOLDER_123456789012345678901234567890`
  and `CHAT_ID_PLACEHOLDER_123456789012345678901234567890` —
  fixed-width (60-char) #US literals designed for **in-place
  same-length patching** of the #US heap without metadata fixups
  (implying an in-the-wild patcher builder not included in the corpus).
* **Shipped victim binary** (`obj/Release/Stealerv37.exe`, #US heap):
  the slot holds live values
  `8411431993:AAEfSmY06vKocYc98OuqgKAVox4ZvamireQ` (token) and
  `8042562351` (chat id — the entry immediately following the token in
  heap order; a decoy digit run `00061561` also exists); fixed strings
  `https://api.telegram.org/bot`, `start`, `--run-once`,
  `crashreport.txt`, `UnknownHWID`.
* C2 legacy config (`Client.currentHost`) is empty in this fork
  (unused).

### Crypto

* **Config crypto: NONE** — token/chat id are plaintext, in-place
  patchable #US literals.
* **CvMega C2 channel crypto** (lineage standard, round-trip verified
  on the exact algorithm semantics):
  * `SimpleEncryptor.XorEncrypt`: repeating-key XOR with key **`cvls0`**
    (UTF-8 bytes), then base64 (+UrlEncode) for C2 params; verified:
    `Encrypt('plugin') → 'ExoZFFkN' → Decrypt → 'plugin'` (also
    resource/command/name/hwid).
  * `XorEncryptMyKey(data, 66)`: single-byte XOR **0x42** for plugin
    caching in the registry — values `ao<name>` =
    base64(XOR0x42(bytes)) — round-trip verified.
  * `Hash`: MD5 hex, first 10 chars, UrlEncoded (param-key obfuscation).
* Victim-data crypto: the Intelix.Helper.Encrypted library set
  (AES-GCM, ChaCha20, Blowfish, DPAPI, NSS, Navicat11, RC4…) — standard
  lineage browser/wallet decryption.

## 4. YARA suite — `rules/xorium_suite.yar`

2 public rules, `meta.family = "Xorium / CvMega Stealerv37 fork (cracked
by UnAssembler)"`, PE-guarded.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `Xorium_Suite` | 3 (high conf.) | any of: the full 60-char token placeholder, the 60-char chat-id placeholder, the live operator token constant, `push0push0`, the neverliet/UnAssembler banner | PE and 1-of-5 |
| `Xorium_Suite_Support` | 1 (low conf.) | 2-of-5: `aoStealerv35_c6`, `zalupa stealer`, `SOFTWARE\Google\CrashReports`, `cvls0`, `Intelix.Targets` | PE and 2-of-5 |

Anchor table (from `work/analysis/xorium/anchors.json`):

| anchor | context | weight | placement |
|---|---|---|---|
| `BOT_TOKEN_PLACEHOLDER_123456789012345678901234567890` | fixed-width 60-char #US placeholder (builder template) — **must match the full 60-char string**; the short prefix `BOT_TOKEN_PLACEHOLDER` collides with visage's `YOUR_TELEGRAM_BOT_TOKEN_PLACEHOLDER` (verified FP); full string: zero FPs corpus-wide | 3 | Suite |
| `CHAT_ID_PLACEHOLDER_123456789012345678901234567890` | companion chat-id placeholder | 3 | Suite |
| `8411431993:AAEfSmY06vKocYc98OuqgKAVox4ZvamireQ` | live operator TG token in shipped Stealerv37.exe — IOC + config value | 3 | Suite |
| `push0push0` | corpus source re-brander caption | 3 | Suite |
| `Code by @neverliet cracked by @UnAssembler` | crack banner in stub.exe #US (screenshot jpeg caption too) | 3 | Suite |
| `aoStealerv35_c6` | project/solution names | 2 | Support |
| `zalupa stealer` | internal build name — **shared with unixstealer corpus** | 2 | Support |
| `SOFTWARE\Google\CrashReports` | HKLM registry plugin-cache key — shared with toxsteal lineage | 2 | Support |
| `crashreport.txt` + `--run-once` | run-once marker — shared with toxsteal/unixstealer | 2 | Support (extractor) |
| `cvls0` | SimpleEncryptor XOR key — **identical file in the toxsteal corpus** | 1 | Support |
| `Intelix.Targets` | namespace family across 180 source files — **lineage-shared (toxsteal)** | 1 | Support |

**Lineage notes:** no demotions are recorded for this family in
`work/demotion_log.json`, and the FP matrix (`work/fp_matrix.json`)
records **no fires at all** for `Xorium_Suite`/`_Support` in either
direction — the full-corpus scan shows zero cross-family fires. The
suite header nonetheless demotes four anchors to the supporting rule as
**not family-exclusive**, and these are the heart of this family's
lineage story: `zalupa stealer` (shared with the unixstealer corpus —
the same branding as UnixStealer V2's cracked-Zalupa lineage),
`SOFTWARE\Google\CrashReports` and `cvls0` (the CvMega.Helper files are
byte-shared with the toxsteal corpus — that family is the same
Stealerv37 tree), and `Intelix.Targets` (the namespace family of the
whole Intelix lineage). Per the analysis: those markers are usable only
in a lineage rule, never a family rule. The discrimination within the
Stealerv37 tree rests on the placeholder format + branding strings —
hence the full-60-char placeholder literals as the primary identifiers.

## 5. Extractor — `toolsrc/xoriumextractor` (binary: `extractors/Xorium`)

```
Usage:   extractors/Xorium <sample-path>
Output:  [Xorium] progress lines on stdout
         Xorium_extractor_output.json in the CWD, announced with
         KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also for identified:false)
         2 = usage, 1 = operational failure
```

Go (grabberkit scaffold: PE → .NET → CLR metadata → `#US` dual walk).
Static only.

**Identification gate** (unique markers only; lineage markers never
suffice): either 60-char placeholder literal (matched in full — never by
prefix, see §4), the neverliet/UnAssembler banner, `push0push0`, or the
known live operator token constant.

**Branches:**

* **.NET PE:**
  * Placeholders intact → variant `unbuilt_stub`; fields carry the two
    60-char literals; note documents the same-length in-place patch
    design.
  * Live values → variant `built_sample`: token = `#US` entry matching
    `^\d{8,10}:[A-Za-z0-9_-]{30,45}$`; **chat id = the 7-10-digit
    entry immediately after the token in heap order** (adjacency beats
    the first candidate — the shipped binary also carries a decoy
    digit run); multiple chat-id candidates are emitted as
    `chat_id_candidates`; the `https://api.telegram.org/bot` literal
    cross-checks the config vector.
  * Branding IOCs: the neverliet banner, `t.me/neverliet_projects`,
    `t.me/push0push0` (re-brander), the known shipped-operator token
    (as `known_operator_token` threat-intel value when the sample's
    token differs); `--run-once` ⇒ `run_once_marker: crashreport.txt`.
  * A `Crypto` entry documents: config none; lineage C2 =
    `cvls0` repeating-key XOR + base64 and single-byte 0x42 XOR for the
    `HKLM\SOFTWARE\Google\CrashReports` registry plugin cache.
* **Text/source** (CvMega/Plugin.cs form): variant `source` —
  `"bot token"`/`"chat id"` plaintext placeholders reported, with the
  note that shipped binaries use the 60-char in-place-patchable
  literals.

**JSON output shape** (`grabberkit.Report`): `tool, version,
input{path,size,sha256}, family, identified, variant (unbuilt_stub |
built_sample | source), components[{type, detail}], config{fields{bot_token,
chat_id}, banner, chat_id_candidates[], run_once_marker, config_notes},
crypto[{scheme, notes}], iocs{telegram_tokens[], telegram_chats[],
other[]}`.

## 6. IOCs

| kind | value | source |
|---|---|---|
| **live TG bot token** | `8411431993:AAEfSmY06vKocYc98OuqgKAVox4ZvamireQ` — the **operator of the shipped Stealerv37.exe** | Stealerv37.exe #US |
| TG chat id | `8042562351` | Stealerv37.exe #US |
| actor channel | `https://t.me/neverliet_projects` | stub.exe #US |
| corpus re-brander | `https://t.me/push0push0` | CvMega/Plugin.cs |
| crack banner | `Code by @neverliet cracked by @UnAssembler` | stub.exe #US |
| IP/country lookups | `http://icanhazip.com`, `http://ip-api.com/line/?fields=countryCode` | both binaries |
| registry cache | `HKLM\SOFTWARE\Google\CrashReports` values `ao<name>` = base64(XOR-0x42(plugin)) | RegeditKey.cs |
| run-once marker | `crashreport.txt` | Plugin.cs + both binaries |

## 7. Validation record

From `work/validations/xorium.json`:

* **Target:** real shipped binary `obj/Release/Stealerv37.exe` —
  `identified: true`, exit 0, built: true, variant `built_sample`: live
  operator TG token + **adjacent** chat id `8042562351` (the adjacency
  heuristic picks it over the `00061561` decoy) extracted from the #US
  heap; api-base cross-check passed.
* **Template** `obj/Release/net48/stub.exe` → `unbuilt_stub` (full
  60-char placeholder literals matched in full, never prefix).
* **Different-operator path** validated on a synthetic same-length
  in-place-patch fixture (banner-gated; token/chat recovered +
  `t.me/neverliet_projects` IOC).
* **Source form** `CvMega/Plugin.cs` → `source` (push0push0 re-brand).
* **Negative tests (the lineage boundary):** the toxsteal corpus's
  `Stealerv37.exe` (lineage-shared CvMega/cvls0/Intelix markers) and the
  xorium **Debug** stub (lineage markers only, no unique anchors) —
  both `identified: false`, exit 0.
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **Source/binaries mismatch** — the corpus source ("bot token"/"chat
   id" placeholders, push0push0 caption) does not exactly match the
   built binaries (neverliet caption, 60-char placeholders, live token):
   two forks/generations of the same kit; the binaries are assumed the
   shipped artifact form.
2. **The in-place patcher builder is not in the corpus** — the 60-char
   layout strongly implies one exists in the wild; only the template
   and a patched output were observed.
3. **Multi-target builds unanalyzed** — net462/net472/net8.0-windows
   outputs exist in obj/; only the net48 pair was analyzed.
4. **Dead C2 code** — `CvMega.Helper.Client` (cvls0 channel,
   CrashReports registry cache) is unused by the corpus Program;
   inherited from the panel-based original, so the registry/key
   constants describe a capability this fork may never execute.
5. **Lineage ceiling:** identification inside the Stealerv37 tree rests
   on the placeholder format + branding; a fork that re-brands all five
   identifiers (or patches the template for a different corpus) would
   score only lineage-level (Intelix/cvls0/zalupa), like the toxsteal
   corpus binary — correctly not Xorium.
6. **Chat-id heuristic** — adjacency in heap order is a heuristic; the
   shipped binary's decoy digit run proves the need for the
   `chat_id_candidates` emission.
