# Lunar Stealer — family reference

Lunar Stealer ships in this corpus as the **builder only**: `Lunar_Builder.exe`
(8.07 MB, VB.NET "Lunar Builder" v2.2.0.0, x86, assembly `Lunar_Builder`),
protected by **SkidFuscator** (AES/RijndaelManaged + PBKDF2 string-literal
encryption, per-method IL-embedded key — not recovered) *and* a custom PE
packer layer whose section names survive (`.lunar0` / `.lunar1`; real code
lives in `.lunar1`). The builder is **HWID-activated forum software** (the
classic VB.NET licensing stub: `BadHwid`/`activation.php?code=`/
`type=activation&code=&hwid=&hash=`), embeds the stealer stub as an
encrypted managed resource named `LunarStub`, and patches built stubs via
`BeginUpdateResource/UpdateResource/EndUpdateResource`
(`MyExtensions.PatchAsync`) — so a shipped stub's config is expected in a
PE RCDATA resource as JSON (Newtonsoft refs present). No stub, no panel, no
source exists in the corpus; no live IOC is recoverable in plaintext. The
extractor identifies the builder by its packer sections, the `LunarStub`
resource name and a unique 64-char `#US` constant, counts the
SkidFuscator-encrypted literals, and leaves the stub-resource decryption as
a documented, marker-gated, unverified leg.

## 1. Family overview

* **Corpus ships the builder only.** No stub, no panel, no source. The stub
  is **embedded as a managed resource named `LunarStub`** (ManifestResource
  name in `#Strings` @0x786D0D-relative off 22573; raw present at file
  offset 7 895 669, context `Culture/Logo/LunarStub/Default/5531398E`).
* **Language/runtime:** VB.NET, x86, .NET Framework, Newtonsoft.Json.
* **Packer — double-layered:**
  * **SkidFuscator**: brand string survives as the first `#US` literal
    `'SkidFuscator'`; string literals encrypted to base64 blobs decrypted
    via `RijndaelManaged` + `Rfc2898DeriveBytes`/`CreateDecryptor` refs.
  * **Custom PE packer layer**: sections `.lunar0` / `.lunar1` —
    `.text`+`.lunar0` are virtual-only (raw size 0); the real code lives in
    `.lunar1` @raw 0x400 (0x794200 bytes); the CLR data-dir RVA 0xFDC3D0 is
    unmapped — headers are rebuilt at runtime.
* **Builder is HWID-activated forum software:** `#Strings` names
  `BadHwid`, `MaxBuildExpired`, `SerialUnknown`, `GetTokenFor`,
  `get_AllKeys`; plaintext `#US` literals:
  `This code requires valid serial number to run.\nProgram will be
  terminated.`, `BAD`/`BANNED`/`USED`/`EXPIRED`/`OK`/`ERROR`/`UNKNOWN`,
  `activation.php?code=`, `type=activation&code=`, `&hwid=`, `&hash=`,
  `deactivation.php?hash=` — the classic VB.NET licensing stub.
* **Exfil (builder-side):** the builder itself talks to the Discord API
  (`https://discord.com/api/`, `Authorization`, `PATCH`, `recipients`,
  `avatar`, `discriminator` strings) — likely builder-side webhook testing;
  the stub carries the real per-build config.
* **Components inventory:**

| file | size | sha256 |
|---|---|---|
| `x/lunar-stealer/lunar-stealer-7z/Lunar_Builder.exe` | 8 068 096 | `9ad27fa8bb7d8258fb1e572c94d107181ba2314a4db4d3222c3e0dc407493b45` |

## 2. Kit provenance

Ultimate-Stealer-Collection batch, `x/lunar-stealer/lunar-stealer-7z/` —
one file, no authored YARA/writeup/extractor. Everything below was
re-derived by fresh static analysis (PE section parsing, `#Strings`/`#US`
heap dumps, managed-resource table walks, and a documented — failed —
700-combination brute-force attempt on the SkidFuscator key). Licensing
text ("valid serial number" strings, activation.php endpoints) shows this
was sold as activated forum software; no seller identity, channel or price
survives in the (encrypted) literals, so none is claimed. A lineage hint:
the `BadHwid` licensing template is shared with the XFile Stealer builder
(§4).

## 3. Technical analysis

### Builder→stub coupling (from `#Strings` method/API names)

```
GetManifestResourceStream ("LunarStub")  →  decrypt (RijndaelManaged)
→ CreateFileMapping / OpenFileMapping / VirtualProtect
→ BeginUpdateResource / UpdateResource / EndUpdateResource
→ MyExtensions.PatchAsync
```

The builder reads the encrypted stub resource, decrypts it, and writes the
config into the built stub's **PE resources (RCDATA-style)**, patching in
memory/disk. Config to inject lives in the WinForms UI
(MainForm/AccountInfoForm resources). Newtonsoft `SerializeObject` refs ⇒
JSON serialization. **NOT VERIFIED — no stub sample exists in the corpus**
(§8); the config-vector statement is inference from builder API usage.

### Crypto

* **String-literal encryption (SkidFuscator):** AES (`RijndaelManaged`)
  with PBKDF2 (`Rfc2898DeriveBytes`). Key material is **per-method
  random, embedded in IL** — not statically recovered. A brute force of
  700 password/salt/iteration combos produced no valid plaintext —
  **documented as a FAILED attempt; do not treat the string layer as
  verified.** Crypto confidence for the string layer is LOW.
* **Candidate key-string** `b8SrCdfl2f7xnUC6LHZlhCaPJUqEvl0Dsh5eqVEtBdvXhnAQSSPXQ2aUTWHMfhY7`
  (64 ASCII chars, plaintext `#US` literal right before `Admin` /
  `https://discord.com/api/`) — role unknown (licensing hash base or
  stub-resource AES key). Byte-verified unique.
* **No decrypt-and-verify test was possible:** the encrypted blobs' key is
  IL-embedded and the corpus has no shipped stub.

### HWID-licensing literals (plaintext, `#US`)

The classic VB.NET forum-licensing stub survives verbatim in the builder:

```
'This code requires valid serial number to run.\nProgram will be terminated.'
'BAD' 'BANNED' 'USED' 'EXPIRED' 'OK' 'ERROR' 'UNKNOWN'
'activation.php?code='  'type=activation&code='  '&hwid='  '&hash='
'deactivation.php?hash='
#Strings: BadHwid, MaxBuildExpired, SerialUnknown, GetTokenFor, get_AllKeys
```

The `#US` also holds the builder-side Discord API usage strings
(`https://discord.com/api/`, `Authorization`, `PATCH`, `recipients`,
`avatar`, `discriminator`) — likely webhook testing; the stub carries the
real per-build config.

### Extractor design (documented)

```
1. Detect builder: section names .lunar0/.lunar1, #Strings 'LunarStub'
   + 'Lunar_Builder'.
2. To recover the stub: parse managed resources via the
   GetManifestResourceStream table — resource 'LunarStub' (blob is an
   AES-encrypted payload; key must be recovered from the IL of the
   builder's decrypt method — needs an ILSpy-class step, NOT done here).
3. For shipped stubs (none in corpus): parse the PE .rsrc directory tree;
   locate resource entries written by UpdateResource; JSON-deserialize
   (Newtonsoft) the config (expect fields like webhook / TG token as
   chosen in MainForm).
```

## 4. YARA suite — `rules/lunarstealer_suite.yar`

2 public rules, PE-guarded (`uint16(0) == 0x5A4D`), `meta.family =
"Lunar Stealer"`.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `LunarStealer_Suite` | 3 (high conf.) | ascii `.lunar0` (custom packer section) OR `LunarStub` (embedded stub resource name) OR wide 64-char constant `b8SrCdfl2f7…fhY7` | MZ and 1-of-3 |
| `LunarStealer_Suite_Support` | 1 (low conf.) | 2-of-4: `Lunar_Builder`, `PatchAsync`, wide `SkidFuscator`, `BadHwid` | MZ and 2-of-4 |

Anchor table (byte-scanned across 9 family dirs for FP checks):

| anchor | kind | found in | weight | placement |
|---|---|---|---|---|
| `.lunar0` / `.lunar1` section names | string | @416/@456 (section table) | 3 | Suite — 1 hit corpus-wide (lunar only) |
| `LunarStub` | string | @7895669 (`#Strings`) | 3 | Suite — lunar only |
| `b8SrCdfl2f7…fhY7` (64-char constant) | wide | `#US` | 3 | Suite — 0 hits elsewhere, unique |
| `Lunar_Builder` / "Lunar Builder" v2.2.0.0 | string | `#Strings`+`#US` | 2 | Support |
| `PatchAsync` (MyExtensions) | string | `#Strings` | 2 | Support — builder→stub coupler |
| `SkidFuscator` | wide | `#US` first literal | 1 | Support — **public obfuscator**, never ID |
| `BadHwid` | string | `#Strings` | 1 | Support — **shared with XFILES_builder.exe** |
| `https://discord.com/api/` | wide | `#US` | 1 | Support — generic, lunar-only among checked |

Lineage notes (demotions / cross-family fires):

* **No entry for this family in `work/demotion_log.json`** — the
  weight-3 anchors were all byte-unique in the corpus scan. The suite
  header demotes two anchors by design: `SkidFuscator` (public
  obfuscator — can appear in any kit) and **`BadHwid` — shared with the
  XFile Stealer builder** (`xfile-stealer-7z/…/XFILES_builder.exe`): the
  two kits share the same VB.NET HWID-licensing template (a *licensor*
  lineage link, not shared stealer code).
* **FP matrix:** only self-hits — `Lunar_Builder.exe` →
  `LunarStealer_Suite` + `LunarStealer_Suite_Support`. No cross-family
  fires in either direction.
* Detection design: the section-name anchor also catches repacked
  variants while the `.lunar0/.lunar1` names survive (per the analysis
  recommendation).

## 5. Extractor — `toolsrc/lunarstealerextractor` (binary: `extractors/Lunar`)

```
Usage:   lunarstealerextractor <sample-path>
Output:  [Lunar] progress lines on stdout
         Lunar_extractor_output.json written to the CWD and announced
         with KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also for non-PE / not-family); non-zero
         only for operational failures
```

Go; static analysis only — the sample is never executed.

* **Identification gates (builder):** `.lunar0`/`.lunar1` PE section
  names + `LunarStub` / `Lunar_Builder` `#Strings` tokens + the unique
  64-char `#US` constant ⇒ variant `builder`. Components reported: the
  packer layer, the SkidFuscator string encryption (**593 base64
  literals counted**), the `UpdateResource` stub patcher, and the
  `BadHwid` licensing template noted as an xfile-shared non-ID marker.
* **Stub-resource decryption is deliberately NOT attempted** — the
  SkidFuscator key is per-method IL-embedded (documented unrecovered; the
  brute-force attempt failed). The stub RCDATA-JSON config leg is
  implemented **marker-gated best-effort**: walk the `.rsrc` tree for
  builder-written RCDATA entries, JSON-parse for config-shaped fields
  — unverified because no stub sample exists.
* **JSON output shape:** `tool, version, input, family, identified,
  components[], config{fields, encrypted_literals}, iocs{}`.

## 6. IOCs

**None live in plaintext.** The webhook would live inside the encrypted
literals / be typed by the operator at build time; no Telegram token, no
BTC wallet strings exist in the corpus. Recovered (structural) kit
indicators:

| value | kind | source |
|---|---|---|
| `SkidFuscator` | obfuscator brand (first `#US` literal) | Lunar_Builder.exe |
| `.lunar0` / `.lunar1` | custom packer section names | Lunar_Builder.exe section table |
| `LunarStub` | embedded stub resource name | Lunar_Builder.exe `#Strings` |
| `b8SrCdfl2f7…fhY7` | unique 64-char constant (role unknown: licensing hash base or stub-resource AES key) | Lunar_Builder.exe `#US` |
| `activation.php?code=`, `type=activation&code=&hwid=&hash=`, `deactivation.php?hash=` | HWID licensing endpoints (host unknown — URLs are relative) | Lunar_Builder.exe `#US` |
| `https://discord.com/api/` (+ `Authorization`, `PATCH`, `recipients`, `avatar`, `discriminator`) | builder-side Discord API usage | Lunar_Builder.exe `#US` |
| "Lunar Builder" v2.2.0.0 | assembly identity | `#Strings`+`#US` |

## 7. Validation record

From `work/validations/lunar-stealer.json` (extractor validation, real
corpus target):

* **Target:** `…/lunar-stealer-7z/Lunar_Builder.exe` — `identified:
  true`, `exit 0`, built: true; identified via the `.lunar0`/`.lunar1`
  sections + `LunarStub`/`Lunar_Builder` `#Strings` tokens + the unique
  64-char `#US` constant.
* Components reported: packer layer, SkidFuscator string encryption
  (**593 b64 literals counted**), `UpdateResource` stub patcher,
  `BadHwid` licensing template noted as xfile-shared non-ID marker.
* The SkidFuscator key is per-method IL-embedded (documented
  unrecovered) so the stub resource was **not** decrypted; the stub
  RCDATA-JSON config leg is implemented marker-gated but **unverified**
  (no stub sample; analysis MEDIUM confidence).
* **Negative control:** melt stub → `identified: false`, `exit 0`.
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **Stub absent** — the config vector (RCDATA resource + JSON) is
   inference from builder API usage, not verified against any stub bytes;
   the field list is unknown.
2. **SkidFuscator string layer not decrypted** — per-method IL-embedded
   key; the 700-combo brute force failed and the attempt is documented
   as such. All builder UI/config strings and possibly the stub-resource
   AES key remain inside the 593 encrypted literals.
3. **Stub-resource decryption needs an ILSpy-class step** (recover the
   decrypt method's key from IL) — explicitly not done; the shipped
   `LunarStub` resource cannot be recovered statically by this tooling.
4. **Builder-only corpus ⇒ no per-build IOCs**: no webhook/TG token/wallet
   can be recovered from the kit; only the structural identifiers above.
5. **XFile lineage link is licensing-only** — `BadHwid` sharing suggests
   the same licensor/template, not the same stealer code; the analysis
   flagged this for cross-checking but no deeper link was established.
6. **Runtime-rebuilt headers:** because the packer leaves the CLR
   data-dir unmapped (headers rebuilt at runtime), naive .NET parsers
   may mis-triage the builder; the YARA anchors deliberately live in
   the surviving section table and heap strings.
