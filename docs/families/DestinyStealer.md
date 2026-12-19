# Destiny Stealer — family reference

Destiny Stealer is a leaked/open-source GitHub project ("educational
purposes" README) shipping a .NET Framework 4.7.2 C# **builder** (WinForms
+ **DevExpress 24.2** FluentDesign UI) that uses **Mono.Cecil 0.11.6** to
inject the operator's config into one of two stub flavors:
`DestinyClientWebHook.exe` (Discord webhook) and `DestinyClientTelegram.exe`
(bot token + chat id). The mechanism is definitive from source:
`Destiny.Builder.Build` **removes the named EmbeddedResource and re-adds
it with raw UTF-8 bytes** — config = plaintext UTF-8 in managed embedded
resources named `DestinyClient.Resources.webhook.txt` /
`DestinyClient.Resources.token.txt` / `DestinyClient.Resources.chatid.txt`.
The shipped template stubs are metadata-obfuscated by an unnamed .NET
obfuscator (no `#US` heap, flooded `#Strings`, faked table Valid mask) and
carry empty config slots. Product links: destinystealer.com and
t.me/destinystealer. The stubs' credential-stealer core is
StormKitty-derived (shared lineage — §4).

## 1. Family overview

* **Lineage**: open/leaked GitHub project; product site
  `https://destinystealer.com/`, Telegram channel
  `https://t.me/destinystealer` (builder UI buttons, Form1.cs:152/157);
  stub core is StormKitty-derived.
* **Versions covered**: one compiled builder + both stub flavors + full
  builder source (Form1.cs 310 lines, csproj, README).
* **Language/runtime**: .NET Framework 4.7.2 C#; builder = WinForms +
  DevExpress 24.2 + Mono.Cecil 0.11.6 + Costura.Fody 6.0.0; stubs = C#
  compiled then metadata-obfuscated.
* **Packer/protector**: unnamed .NET obfuscator on the stubs (no `#US`
  stream, string heap flooded with concatenated tokens, fake/missing
  ManifestResource table bits); Costura.Fody 6.0.0 on the builder.
* **Components inventory**:

| Component | Path | Size | SHA-256 |
|---|---|---|---|
| Builder (compiled) | `x/destiny-stealer/destiny-stealer-compiled-zip-001/Destiny-Stealer Compiled/Destiny Stealer.exe` | 96 999 936 | `6c5ce50d8fb01b7e0b50a57e97767713fbf7e6778b04cf25a86d360e598cf353` |
| Webhook stub | `…Compiled/Stub/DestinyClientWebHook.exe` | 575 488 | `c79d654b3c791fca2de3df6bcae8ae1eefc18e0714f74ceeb9c9b05c7cd8d952` |
| Telegram stub | `…Compiled/Stub/DestinyClientTelegram.exe` | 577 536 | `f91593b8f7424561dd831e8bcd327483cfeeab9bb9540e1292b7478a836e5bc0` |
| Builder source | `x/source-codes/destiny-stealer-source-zip/Destiny-Stealer Source/` (Form1.cs, csproj, README.md) | — | — |
| PDB | `…Compiled/Destiny Stealer.pdb` | — | — |
| Vendor runtime libs | `…Compiled/*.dll` (DevExpress 24.2 suite, Newtonsoft.Json, MaxMind.GeoIP2, Humanizer…) | — | — |

## 2. Kit provenance

Two Ultimate-Stealer-Collection entries: the **compiled** kit
(`destiny-stealer-compiled-zip-001` — 97 MB builder + both stub templates +
DevExpress runtime DLLs + PDB) and the **builder source**
(`source-codes/destiny-stealer-source-zip`). The README is the usual
"educational purposes" GitHub-project framing; `bin/readme tutorial.txt`
documents the build flow (server port + Build.exe). No authored
YARA/writeup/extractor shipped — the config mechanism was documented
definitively from `Form1.cs`, and all anchors were byte-verified in the
real binaries (`#Strings`/`#US` heap reads, §3/§4).

## 3. Technical analysis

### Config storage (from source — definitive)

`Form1.cs` `Destiny.Builder.Build` (lines 230-308):

* Webhook variant: `UpdateResource("DestinyClient.Resources.webhook.txt",
  webhook, assembly)` (`ModifyAndSaveAssembly`, stub path
  `Stub\DestinyClientWebHook.exe`, output `Build.exe`).
* Telegram variant: `UpdateResource("DestinyClient.Resources.token.txt",
  token)` + `UpdateResource("DestinyClient.Resources.chatid.txt", chatid)`
  (`ModifytelegramAssembly`, stub `Stub\DestinyClientTelegram.exe`).
* Mechanism: **Mono.Cecil removes the existing EmbeddedResource by name
  and re-adds it with `Encoding.UTF8.GetBytes(newContent)`** → config =
  raw UTF-8 bytes in a managed embedded resource (NOT a `.resources`
  blob).

| Stub | Resource name | Content |
|---|---|---|
| WebHook | `DestinyClient.Resources.webhook.txt` | Discord webhook URL (UTF-8) |
| Telegram | `DestinyClient.Resources.token.txt` | Telegram bot token (UTF-8) |
| Telegram | `DestinyClient.Resources.chatid.txt` | Telegram chat id (UTF-8) |

Verified against the real stubs — resource names present in `#Strings`
heaps: `DestinyClient.Resources.webhook.txt` @0x87c5c (WebHook stub),
`DestinyClient.Resources.chatid.txt` @0x882de,
`DestinyClient.Resources.token.txt` @0x88301 (Telegram stub). Stub-side
usage corroborated by metadata tokens: `get_webhook`,
`<Discord>k__BackingField`, `<Telegram>k__BackingField`,
`ReadEmbeddedResource`, `DecryptConfig`, `DecryptValue`.

### Crypto

* **Stub-internal** (from #Strings tokens): `RijndaelManaged`,
  `Rfc2898DeriveBytes`, `CreateDecryptor`, `HMACSHA…`, `FromBase64String`,
  `DecryptPassword`, `DecryptValue`, `DecryptConfig` — the stub decrypts
  browser passwords (DPAPI-class) and possibly its own config resource
  via AES with a PBKDF2-derived key. **Key constants not recoverable
  statically** — string literals are gone (no `#US` heap; the obfuscator
  relocated/encrypted them, presumably inside the
  `DestinyClient.Properties.Resources.resources` blob at file offset
  0x5e170).
* **The injected config resources are plaintext UTF-8** — no crypto on
  injection (builder side). Whether the stub re-decrypts on read
  (`DecryptConfig`/`DecryptValue`) is unverified (§8).

### Notable behaviors

Stub target namespaces (from #Strings): `DestinyClient.Stub.Target.
Messengers/.VPN/.Gaming/.System` + `DestinyClient.Stub.Helpers` —
messengers/VPN/gaming/system credential collection; MaxMind.GeoIP2 in the
builder (geo enrichment); output binary named `Build.exe`; builder
success message `{ Build Success ! }`.

## 4. YARA suite — `rules/destinystealer_suite.yar`

Two rules, PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `DestinyStealer_Suite` | 3 | high | `DestinyClient.Stub.Target.Messengers` ∨ `DestinyClient.Resources.webhook.txt` ∨ `DestinyClient.Resources.token.txt` ∨ wide `https://destinystealer.com/` |
| `DestinyStealer_Suite_Support` | 1 | low | 2-of-3: `DestinyClient.exe`, `Destiny.Builder`, wide `https://t.me/destinystealer` |

Anchor table (analysis anchors.json):

| anchor | kind | context | weight |
|---|---|---|---|
| `DestinyClient.Stub.Target.Messengers` (tree incl. `.VPN`, `.Gaming`, `.System`, `DestinyClient.Stub.Helpers`) | #Strings | stub namespace tree | 3 |
| `DestinyClient.Resources.webhook.txt` | #Strings | ManifestResource name (config slot) | 3 |
| `DestinyClient.Resources.token.txt` | #Strings | TG token config slot (pair with chatid.txt) | 3 |
| `https://destinystealer.com/` | wide #US | builder UI button link | 3 |
| `DestinyClient.exe` | #Strings | stub self-name | 2 |
| `Destiny.Builder` | #Strings | builder namespace (Build class with ModifyAndSaveAssembly) | 2 |
| `https://t.me/destinystealer` | wide #US | product Telegram channel | 2 |

**Lineage notes.** `work/demotion_log.json` has **no destiny entry** — no
anchors were demoted. The stubs' obfuscated metadata (no `#US`) means
wide-string rules only fire on the builder — the `#Strings`-heap ascii
anchors are the reliable layer for stubs (reflected in the rule set). FP
matrix: `DestinyStealer_Suite` fires on all 5 family files (compiled
builder + both stubs + the source-tree builds) — **zero outgoing
cross-family fires**. Recorded incoming cross-family hits (other suites,
for the orchestrator): `MeltStealer_Suite_Support` and
`Pryntstealer_Suite_Support` fire on **both stubs** — the
**StormKitty-derived credential-stealer core** shared across the
Melt/Prynt/ Destiny .NET lineage (the extractor's own stub component is
annotated "StormKitty-derived credential stealer core"), all at
support/weight-1 level. Analysis FP scans (`_w1b/fpcheck.py`) across the
blackguard/vulturi/xfile/worldwind corpora: all anchors 0 hits.

## 5. Extractor — `toolsrc/destinystealerextractor` (binary: `extractors/DestinyStealer`)

```
Usage:   extractors/DestinyStealer <sample-path>
Output:  [DestinyStealer] progress lines on stdout
         DestinyStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib (`encoding/binary`) + `toolsrc/grabberkit`. Static byte-level
parsing only; the sample is never executed; no network; no writes outside
the CWD JSON artifact. Identification only via family-specific markers
(DestinyClient/Destiny.Builder metadata + destinystealer.com strings);
never via generic Stealerium-lineage constants.

* **Identification gate**: stub markers in `#Strings`
  (`DestinyClient.Stub.Target.` prefix ∨ any of the three resource names)
  ∨ builder markers (`Destiny.Builder` in #Strings ∨
  destinystealer.com/t.me/destinystealer in #US). Flavor classification:
  `webhook_stub` (webhook.txt resource), `telegram_stub` (token/chatid),
  `stub`, or `builder`. Miss → `identified:false`, exit 0.
* **Builder variant**: components `builder` (DevExpress UI, Cecil resource
  injection, output Build.exe); IOCs destinystealer.com +
  t.me/destinystealer; `build_output = Build.exe`; sweeps the builder's
  `#US` for live operator values (webhook/token/chatid shapes) left from
  the UI or previous builds.
* **Stub extraction — three ordered legs**:
  * **A. ManifestResource table walk** (Cecil-written builds): walks the
    ECMA-335 ManifestResource table, reads the managed resource blob per
    known resource name, UTF-8-decodes → fields `webhook` /
    `tg_token` / `tg_chatid` + IOCs.
  * **B. Obfuscated-template fallback**: sequential `[u32 len][data]`
    walk of the CLI Resources data region (the layout the faked Valid mask
    hides) with strict value patterns (webhook/token/chatid shapes only).
  * **C. Strict whole-file UTF-8 pattern scan** (the analysis §5
    fallback): regex `https://(?:discord|discordapp)\.com/api/webhooks/…`
    and `\b\d{8,10}:[A-Za-z0-9_\-]{35}\b`.
* Variants: `built_sample` (fields filled), `unbuilt_stub` (template with
  empty slots), `builder`.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{},
config_slots[], stub_flavor}, config_notes, iocs{}, notes`.

Worked example (validation target, the WebHook template stub):
identified as `unbuilt_stub`, slot `webhook` empty, config slots +
stub_flavor emitted.

## 6. IOCs

No live webhook/TG token values in the template stubs (config resources
empty at ship time) — no victim-facing IOC in corpus:

| kind | value | source |
|---|---|---|
| product site | `https://destinystealer.com/` | Form1.cs:152; builder #US @0x5c76ca4 |
| telegram channel | `https://t.me/destinystealer` | Form1.cs:157; builder #US |
| build output name | `Build.exe` | builder #US; tutorial txt |
| stub self-name | `DestinyClient.exe` | stub #Strings heap |

## 7. Validation record

`work/validations/destiny-stealer.json`:

* **Target**:
  `work/x/destiny-stealer/destiny-stealer-compiled-zip-001/Destiny-Stealer Compiled/Stub/DestinyClientWebHook.exe`
* **Exit 0, identified: true** — the WebHook template stub as
  `unbuilt_stub` (slot webhook empty); config keys: `fields`,
  `config_slots`, `stub_flavor`.
* Real corpus coverage from the record: Telegram stub identified
  (`telegram_stub`, tg_token/tg_chatid slots); the 96 MB builder
  identified (variant `builder`; IOCs destinystealer.com +
  t.me/destinystealer; build_output Build.exe).
* **Extraction paths B and C exercised on synthetic built copies**
  (webhook recovered, IOC emitted) — path A (ManifestResource walk) is
  the design for real Cecil builds.
* Negative tests: grabberbuilder `BinTrue.bin`, intelix `stub.exe`,
  intersel builder exe → `identified:false`, exit 0. `go build` +
  `go vet` clean.
* Suite matrix: `DestinyStealer_Suite` fires on all 5 family files (TP);
  incoming support-level fires from Melt/Prynt suites on the stubs
  (shared StormKitty lineage, §4); zero outgoing cross-family fires.

## 8. Limitations & known gaps

1. **Which obfuscator mangles the stubs is unidentified** — the faked
   Valid mask (bit 33 ManifestResource not set) means a naive
   ECMA-335 walk cannot read the template stub's resource table; the
   extractor's leg A applies to Cecil-written builds, legs B/C cover the
   obfuscated templates. A heavier post-build obfuscation could also strip
   the namespace anchors — then only structural rules (575 KB, 3
   sections, obfuscator signature) remain.
2. **Config-resource encryption unverified** — the `DecryptConfig`/
   `DecryptValue` tokens suggest the stub may AES-decrypt the injected
   resource on read; if a real build stores the resource encrypted
   (rather than the plaintext Cecil write), plaintext extraction would
   fail. No configured build exists in the corpus to decide this.
3. **No live operator values in corpus** — the template stubs ship empty
   slots; extraction legs were validated on synthetic built copies only.
4. The tutorial mentions an **IP/port + server variant** not present in
   this source drop (only webhook/telegram flavors).
5. The 96 MB builder embeds the full DevExpress 24.2 suite — third-party
   DLLs are correct negatives for the suite (none of the anchors appear
   in them).
