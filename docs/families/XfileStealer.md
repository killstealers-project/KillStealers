# XFile Stealer — family reference

XFile Stealer is a **builder-only** corpus: `XFILES_builder.exe` (x86
.NET, Guna.UI2 UI, dnlib bundled) protected with **SmartAssembly**
(Red-Gate obfuscator) incl. the **HouseOfCards anti-tamper**, which
virtualizes `.text` into crafted sections named `.PPSPSPP` with zero
raw-size decoy headers. The victim stub is embedded as an **encrypted
managed resource named `stub`** (retrieved via
`GetManifestResourceStream` + `AssemblyResolve`, decrypted through the
SmartAssembly-encrypted code path with `AesCryptoServiceProvider` refs,
then patched with the buyer config — dnlib is bundled for the rewrite).
The builder is **HWID/licensed forum software** whose licensing template
(`BadHwid`/`SerialUnknown`, the serial-number termination message, the
`activation.php?code=` gate pattern) is byte-identical to the
Lunar Builder — a shared licensor lineage with lunar-stealer, different
packer. No stub, panel or source ships; config fields are not statically
recoverable (SmartAssembly string/flow encryption + HouseOfCards-stripped
metadata). The extractor identifies the builder, documents the encrypted
`stub` resource vector, and recovers a stub only if one is stored in the
clear.

## 1. Family overview

* **Lineage/brand:** "XFile Stealer"; the corpus builder shares its
  **licensing template with lunar-stealer's builder** (same
  seller/coder pool — see §4), while using a different packer
  (SmartAssembly vs lunar's `.lunar0/.lunar1` + SkidFuscator).
* **Language/runtime:** C#/.NET (x86), Guna.UI2 WinForms UI, dnlib module
  patching.
* **Packer:** SmartAssembly — namespaces
  `SmartAssembly.HouseOfCards`/`.Delegates`/`.Attributes`; HouseOfCards
  anti-tamper virtualizes `.text` into `.PPSPSPP` sections (2×, at PE
  offsets @416/@456) with zero raw-size decoy headers. An LZMA SDK +
  base64 assembly-ref marker decodes to
  `{695c5cfb-35a2-40c7-8454-381601e3587d}, Culture=neutral,
  PublicKeyToken=3e56350693f7355e` — the SmartAssembly HouseOfCards
  self-reference marker.
* **Licensing (builder-side gate):** #Strings `BadHwid`,
  `SerialUnknown`; #US literals 'This code requires valid serial number
  to run.\nProgram will be terminated.', 'BAD','BANNED','USED',
  'EXPIRED', `activation.php?code=`, `type=activation&code=`, `&hwid=`,
  `&hash=`, `deactivation.php?hash=`, 'OK','ERROR','UNKNOWN' — i.e.
  HWID-locked serial activation against a PHP licensing server.
* **Component inventory** (under `x/xfile-stealer/xfile-stealer-7z/
  XFile Stealer Builder/`):

| file | size | sha256 |
|---|---|---|
| `XFILES_builder.exe` (builder, SmartAssembly) | 2,390,528 | `75f0347dcda1b1956b9b793e140d40433e39640992dd8107d7bdb0bcb520f721` |
| `Guna.UI2.dll` (UI library, dep) | 2,338,248 | — (dep, not hashed) |
| `dnlib.dll` (module patching lib, dep) | 1,158,144 | — (dep) |

builder=true, stub=false (embedded but encrypted), panel=false, no
source. `w3wp.exe`/`aspnet_wp.exe` strings also appear — IIS-hosted
panel licensing vs anti-analysis process checks is unresolved (§8).

## 2. Kit provenance

The corpus is a single 7z distribution (builder + two third-party
libraries) that arrived in the Ultimate-Stealer-Collection batch. The
kit's market identity is known only through the licensing lineage and
the builder identity string: typical XFile Stealer sale pages advertise
webhook/Telegram exfil — recorded as **assumption, unverified** (no stub
in corpus). Attribution evidence:

* Builder identity `XFILES_builder` (+ `.Properties` suffixes) in
  #Strings at @2360986 / @2377149 / @2385296.
* HWID licensing template identical to the Lunar Builder — same
  licensor/coder pool, i.e. this is forum-sold licensed software
  (activation.php + serial + HWID-hash gates).
* SmartAssembly HouseOfCards self-reference marker
  `{695c5cfb-35a2-40c7-8454-381601e3587d}`.

No authored YARA/writeup shipped; all findings re-derived by fresh static
analysis (W5-c sweep).

## 3. Technical analysis

### Config storage

* The victim stub is an **embedded managed resource named `stub`**
  (#Strings @2376672). The builder retrieves it via
  `GetManifestResourceStream`, decrypts it (SmartAssembly-encrypted code
  path; `AesCryptoServiceProvider` refs present), then patches the stub
  with the buyer config.
* dnlib's presence ⇒ likely an in-place .NET metadata rewrite (like
  lunar's `UpdateResource` flow whose API names were visible; here
  hidden by the protection).
* Config fields: **unknown** — SmartAssembly string/flow encryption
  hides the builder's field list; no stub exists in the corpus to read
  slots from.

### Crypto

* AES (`AesCryptoServiceProvider`) is referenced for the stub decryptor
  path, plus SmartAssembly's own protections (HouseOfCards anti-tamper,
  LZMA SDK + base64 assembly-ref marker).
* **No key material is statically recoverable, and there are no shipped
  config bytes to run a decrypt test on** — crypto confidence LOW /
  documented, not proven (anchors.json records the family confidence as
  MEDIUM for this reason).

### Extraction vector (design, not corpus-exercised)

```
1. Detect builder: .PPSPSPP section pair + XFILES_builder strings +
   SmartAssembly namespaces + BadHwid/SerialUnknown.
2. Recover stub: parse the managed resources table; the 'stub'
   resource is an encrypted payload — SmartAssembly deprotection
   (de4dot-class tooling) must run first.
3. Shipped stubs (none in corpus): expect dnlib-patched .NET metadata —
   scan #US for webhook/token patterns post-deprotection.
```

## 4. YARA suite — `rules/xfilestealer_suite.yar`

2 public rules, `meta.family = "XFile Stealer"`, PE-guarded.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `XfileStealer_Suite` | 3 (high conf.) | `XFILES_builder` (#Strings identity, ascii) | PE and $a1 |
| `XfileStealer_Suite_Support` | 1 (low conf.) | 2-of-4: `.PPSPSPP` section name, `SmartAssembly.HouseOfCards`, `BadHwid`, serial-number termination message (wide) | PE and 2-of-4 |

Anchor table (from `work/analysis/xfile-stealer/anchors.json`; FP-checked
with 0 hits in 8 other family dirs except where noted):

| anchor | kind | context | weight |
|---|---|---|---|
| `XFILES_builder` (+`.Properties`) | string | #Strings @2360986/2377149/2385296 | 3 |
| `.PPSPSPP` (2× sections) | string/hex | PE section table @416/@456 — SmartAssembly HouseOfCards marker | 2 |
| `SmartAssembly.HouseOfCards` | string | #Strings @2361032+ — generic packer marker | 1 |
| `BadHwid` / `SerialUnknown` | string | #Strings licensing template — **shared with lunar** | 1 |
| `This code requires valid serial number to run.\nProgram will be terminated.` | wide | #US @2378707 — **shared with lunar** | 1 |
| `activation.php?code=` gate pattern | wide | #US — shared with lunar | 1 |

**Lineage notes:** no demotions are recorded for this family in
`work/demotion_log.json`, and the FP matrix (`work/fp_matrix.json`)
shows `XfileStealer_Suite`/`_Support` firing only on the family's own
`XFILES_builder.exe` — zero outgoing fires; nothing fires inbound on the
corpus. The suite header nonetheless demotes three anchors to
supporting-only because they are **not family-exclusive**:
`SmartAssembly.HouseOfCards` (any SmartAssembly-protected .NET binary
carries it), `BadHwid` and the serial-number termination message (both
**shared with the lunar-stealer builder's licensing template** — the
same licensor lineage). The lunar-shared markers are the heart of this
family's lineage story: they tie XFile's builder to the lunar coder
pool while the packers differ.

## 5. Extractor — `toolsrc/xfilestealerextractor` (binary: `extractors/XfileStealer`)

```
Usage:   extractors/XfileStealer <sample-path>
Output:  [XFileStealer] progress lines on stdout
         XFileStealer_extractor_output.json in the CWD, announced with
         KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also for identified:false)
         2 = usage, 1 = operational failure
```

Go (grabberkit scaffold: PE parse, section walk, CLR metadata + `#~`
table walk with a HouseOfCards-safety guard that verifies the table
stream is long enough for its row-count block before parsing, so
corrupted streams degrade gracefully instead of panicking). Static only.

**Identification gate:** `XFILES_builder` present; OR ≥2 `.PPSPSPP`
sections combined with SmartAssembly/licensing markers; OR one
`.PPSPSPP` + SmartAssembly + licensing template. Shared-lineage
licensing markers alone never identify.

**What it does after identification** (variant `builder`):

* Emits builder + packer components (SmartAssembly HouseOfCards with
  the section-name list) and a `Crypto` entry documenting the
  AES/SmartAssembly stub decryptor with "no key material statically
  recoverable".
* Attempts the managed-resource vector: walks the manifest resource
  table looking for the `stub` resource.
  * Resource blob recoverable and **MZ/PE in the clear** → component
    `stub`, then the embedded stub is parsed as .NET and its `#US` heap
    scanned for operator values (Telegram token/chat id, Discord
    webhook, URLs, `%placeholder%`-shaped slots); variant upgrades to
    `builder_with_stub`.
  * Blob encrypted → `stub_resource{encrypted: true}` + note that static
    recovery requires deprotection.
  * Manifest table row **stripped by HouseOfCards** (the shipped
    builder's case: the `stub` name survives in `#Strings` but no
    standalone manifest row) → `stub_resource{name: stub, encrypted:
    true, note: …}` documenting that de4dot-class deprotection is
    needed.
* Documents the lunar-lineage licensing-template note when the
  BadHwid/serial-message markers are present.

**JSON output shape** (`grabberkit.Report`): `tool, version,
input{path,size,sha256}, family, identified, variant, components[{type,
detail}], config{stub_resource{name,size,encrypted,note}, fields{},
config_notes}, crypto[{scheme, notes}], iocs{}`.

## 6. IOCs

**None live.** The licensing-server URL is constructed at runtime from
SmartAssembly-encrypted literals; no webhook/token values exist in
plaintext anywhere in the corpus (analysis §7: "None live"). Static
constants available for hunting only:

| kind | value | source |
|---|---|---|
| builder identity | `XFILES_builder` (+#Strings identity cluster) | XFILES_builder.exe |
| packer artifact | 2× `.PPSPSPP` sections (HouseOfCards) | PE section table |
| assembly-ref marker | `{695c5cfb-35a2-40c7-8454-381601e3587d}, PublicKeyToken=3e56350693f7355e` | LZMA+base64 marker |
| licensing lineage | `BadHwid`/`SerialUnknown`/serial message/`activation.php?code=` (shared with lunar) | #Strings / #US |
| process names | `w3wp.exe` / `aspnet_wp.exe` (purpose unresolved) | builder strings |

## 7. Validation record

From `work/validations/xfile-stealer.json`:

* **Target:** real corpus `XFILES_builder.exe` — `identified: true`,
  exit 0, built: true, variant `builder`: identified via
  `XFILES_builder` identity + 2× `.PPSPSPP` HouseOfCards sections +
  SmartAssembly + the lunar-lineage licensing template;
  `stub_resource` documented as encrypted / not statically reachable
  (name in #Strings, manifest row HouseOfCards-stripped).
* **Embedded-stub recovery path** validated on a synthetic .NET fixture:
  a manifest resource named `stub` holding a **clear PE blob** →
  token/chat/pastebin fields + IOCs extracted (variant
  `builder_with_stub` behavior proven).
* **Negative tests:** `dnlib.dll`, `Guna.UI2.dll`, and **`Lunar_Builder.exe`**
  (which shares the licensing template) — all `identified: false`,
  exit 0. The lunar negative is the important one: the shared licensing
  markers do not leak identification across the lineage boundary.
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **Stub absent from the corpus** — the config format, field set and
   injection mechanism (resource rewrite vs `UpdateResource`) are
   inferred from the sibling (lunar) builders, not proven; the
   webhook/Telegram exfil claim is sale-page assumption, unverified.
2. **SmartAssembly protection blocks static recovery** — the licensing
   URL and the stub decryptor are unreachable without de4dot-class
   deprotection tooling, which is out of scope for the static-only
   pipeline; the extractor documents the vector instead of recovering
   it.
3. **HouseOfCards-stripped metadata** — the shipped builder's `#~`
   stream/table rows are corrupted by design; the extractor's safety
   guard handles this gracefully but the `stub` payload bytes cannot be
   reached statically.
4. **`w3wp.exe`/`aspnet_wp.exe` strings unexplained** — IIS-hosted panel
   licensing vs anti-analysis process checks is unknown.
5. **Detection surface is one binary** — the whole family's YARA +
   extractor coverage is a single builder EXE; a rebuilt/rebranded
   builder or the victim stubs themselves (never observed) would rely
   on the post-deprotection `#US` patterns this pipeline cannot run.
6. **Confidence MEDIUM** (anchors.json) — builder-only, SmartAssembly-
   protected corpus; every config-layer claim is lineage inference.
