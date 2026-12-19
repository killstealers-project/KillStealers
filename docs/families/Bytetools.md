# ByteTools Token Stealer ("Token Stealer v1.1", "Powered by ByteTools") — family reference

ByteTools Token Stealer is a small, crypto-free C#/.NET Discord-token stealer
generator distributed as part of the **ByteTools "Discord Raider"** toolkit
(builder title "DISCORD TOKEN STEALER", credit "Discord Raider"). The
WinForms builder `ByteToolsTSC.exe` (TSC = Token Stealer Creator) takes the
operator's webhook from a `WebHookTxt` textbox and the builder's patcher
library `RaidAPI.dll` writes it — via **Mono.Cecil** — into the static
string field of class `StealerBin.API` inside the stub template
`GetToken.bin` (a .NET PE renamed to `.bin`). A shipped victim exe therefore
contains exactly one operator value: the plaintext webhook URL. The stub
scans Discord App / Chrome / Opera / Opera GX / Firefox leveldb and
Firefox `webappsstore.sqlite` for tokens (regex-based, MFA tokens included)
and posts them to the webhook. German-hosted brand assets
(`acurartm.bplaced.net` — bplaced.net is a German free host) suggest a
DACH-zone actor; kit file mtimes date it to 2020-05-01.

## 1. Family overview

* **Lineage**: part of the ByteTools Discord Raider multipurpose toolkit —
  `RaidAPI.dll` doubles as a token checker (output files
  `Verified.txt`/`Unverified.txt`/`Invalid.txt`) with hypesquad/invite/
  messages endpoints (`discordapp.com/api/v6/...`) plus the stealer-build
  path.
* **Versions covered**: "Token Stealer v1.1" (the stub's webhook
  `username` field); builder captioned "DISCORD TOKEN STEALER", dated
  2020-05-01 (file mtimes).
* **Language/runtime**: C# .NET Framework x86; builder `ByteToolsTSC.exe`
  (WinForms), stub template `GetToken.bin` (13.8 KB .NET WinExe, namespace
  `StealerBin`), patching lib `RaidAPI.dll` + `Mono.Cecil.dll`.
* **Packer**: none — plain .NET; Mono.Cecil is used builder-side only.
* **Components inventory** (4 files, 876 KB total):

| component | role | size | sha256 |
|---|---|---|---|
| `ByteToolsTSC.exe` | builder (WinForms raider UI, "CREATE TOKEN STEALER" + WebHookTxt) | 420 864 | `0e51ba0690515b3f95bbbb0ec17186448aa5cb6dc73fef2bbf0e7da335a5599e` |
| `GetToken.bin` | stub template (.NET x86 PE; namespace `StealerBin`; webhook field empty) | 13 824 | `2b8d9daf724a7b8ee2154de74abb97c1e157e75578835e23b42e741b3f1d64fe` |
| `RaidAPI.dll` | builder lib: Mono.Cecil patcher + Discord raiding API | 167 936 | `cc39b4bf0c717f2af67d20f477f0a82a59c6ce96403e4dfdb1d95bf9f1d14c51` |
| `Mono.Cecil.dll` | assembly-rewriter dependency (third-party) | 280 576 | `a3444dd5c83eebea15a807e4932ad4127ef33dc7c7c2d799f30ded930e1e1a74` |

* **Target set**: Discord App, Chrome, Opera, Opera GX, Firefox tokens from
  `Local Storage\leveldb` (`*.ldb`, `*.log`) + Firefox
  `webappsstore.sqlite`.

## 2. Kit provenance

Single Ultimate-Stealer-Collection kit entry
(`work/x/bytetools-token-stealer/bytetools-token-stealer-7z/`, 4 files).
No sale thread or README in corpus; provenance is embedded in the binaries:
builder UI strings (#US): "DISCORD TOKEN STEALER", "WebHook Here", "You
need to paste a Webhook first!", "Token Stealer Created :D", "CREATE TOKEN
STEALER", "Discord Raider"; stub credits "Powered by ByteTools", "Token
Stealer v1.1", "No Token found :c" (kaomoji); RaidAPI credits "Raiding
API", "Discord Raider". No authored YARA/writeup/extractor shipped — the
anchors and extractor were re-derived by fresh static analysis; the
token-validation endpoint style (`api/v6/invite/<code>` with 401/verify
handling) is shared with RaidAPI's invite endpoints.

## 3. Technical analysis

### Builder ↔ stub coupling

`RaidAPI.dll` reads `GetToken.bin` with **Mono.Cecil**
(`AssemblyDefinition.ReadAssembly`), sets the static string field in class
`StealerBin.API` (field name/value pair — `field_name`/`field_value`
#Strings; the API class exposes the webhook to the stub's `Send`/
`tokenReport` flow) to the operator's webhook URL taken from the
builder's `WebHookTxt` textbox ("WebHook Here" placeholder #US), then
**Writes** a new `.exe` (save dialog "Executable |*.exe", error "Cant
create .exe").

### Config storage (in a shipped victim exe)

Config = one value — the Discord webhook URL — stored as the initialized
value of the `StealerBin.API` static string field (in the template it is
**empty**; the template's managed-resource set has 2 empty entries, no
default webhook). No other config fields, no toggles: the stub always scans
the five targets and posts to the webhook. **No crypto at all in this
family** (no DPAPI, no browser password decryption — tokens only).

### Stub behavior

* Webhook message: `content` = `"PC Username: …\n✯ <browser> Token:
  <token>\n…"`, `username` = `"Token Stealer v1.1"`, `avatar_url` =
  `http://acurartm.bplaced.net/Bilder/Bytetools_Logo.png`, footer
  "Powered by ByteTools"; "No Token found :c" when empty.
* Token validation via `Authorization` header to
  `https://discordapp.com/api/v6/invite/jjPsxg` (401/verify handling — the
  actor's raid server invite doubles as validation endpoint).
* Machine fingerprint via registry
  `SOFTWARE\Microsoft\Cryptography\MachineGuid` + GUID constant
  `90059c37-1320-41a4-b58d-2b75a9850d2f`.
* Token discovery regexes (verified UTF-16 #US @0x21a8):
  `[\w-]{24}\.[\w-]{6}\.[\w-]{27}` and MFA regex `mfa\.[\w-]{84}`.

### Crypto

| purpose | algorithm | verification |
|---|---|---|
| config | none — plaintext field patched by Cecil | template verified: webhook field empty in `GetToken.bin` |
| token discovery | regex (above) | verified in real bytes |
| victim data | none (tokens are plaintext leveldb strings) | — |

## 4. YARA suite — `rules/bytetools_suite.yar`

Two rules, PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `Bytetools_Suite` | 3 | high | wide `Powered by ByteTools` ∨ wide `Token Stealer v1.1` ∨ wide avatar URL `http://acurartm.bplaced.net/Bilder/Bytetools_Logo.png` |
| `Bytetools_Suite_Support` | 1 | low | 2-of-5: GUID `90059c37-1320-41a4-b58d-2b75a9850d2f` (wide), `https://discordapp.com/api/v6/invite/jjPsxg` (wide), `mfa\.[\w-]{84}` (wide), `GetToken.bin` (wide), `ByteToolsTSC` (ascii) |

Anchor table (analysis anchors.json):

| anchor | kind | context | weight |
|---|---|---|---|
| `Powered by ByteTools` | wide | stub #US footer string (@0x244f) | 3 |
| `Token Stealer v1.1` | wide | stub webhook username (@0x248b) | 3 |
| `http://acurartm.bplaced.net/Bilder/Bytetools_Logo.png` | wide | stub webhook avatar_url (@0x24d5) — also IOC | 3 |
| `90059c37-1320-41a4-b58d-2b75a9850d2f` | wide | GUID near MachineGuid read (@0x23a7) | 2 |
| `https://discordapp.com/api/v6/invite/jjPsxg` | wide | actor Discord invite / token-validation endpoint (@0x2250) | 2 |
| `mfa\.[\w-]{84}` | wide | MFA token regex (@0x21a8) | 2 |
| `GetToken.bin` | wide | stub template filename inside RaidAPI (@0x26e95) | 2 — builder-side |
| `ByteToolsTSC` | ascii/wide | builder assembly/UI name (@0x251b/0x3576) | 2 — builder-side |

**Lineage notes.** No demotions: `work/demotion_log.json` has **no
bytetools entry** — no anchor was demoted, and the FP matrix shows the suite
firing only on the family's own `GetToken.bin` (both rules; TP). Zero
cross-family fires in either direction. Explicitly **not used as anchors**
(analysis §8): generic leveldb paths, `discordapp.com/api` alone, and
Mono.Cecil presence (shared with countless .NET tools — the kit's own
`Mono.Cecil.dll` is a correct negative).

## 5. Extractor — `toolsrc/bytetoolsextractor` (binary: `extractors/Bytetools`)

```
Usage:   extractors/Bytetools <sample-path>
Output:  [ByteTools] progress lines on stdout
         ByteTools_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static parse only, never executed, no
network, no writes outside the CWD JSON artifact.

* **Identification gate**: stub markers = wide `Powered by ByteTools` ∨
  wide `Token Stealer v1.1` ∨ wide avatar URL; builder markers =
  `ByteToolsTSC` (ascii or wide) ∨ (`GetToken.bin` wide ∧ any of
  `Cant create .exe` / ascii `field_name` / ascii `StealerBin`).
  No hit → `identified:false`, exit 0.
* **Stub branch** (`extractStub`): parses the .NET PE + CLI metadata, dumps
  the `#US` heap; the webhook = the first #US string that is a Discord
  webhook → `fields["webhook"]` + IOC. Template (no webhook found) →
  variant `unbuilt_stub_template` with `webhook=""` and the placeholder
  note (RaidAPI/Mono.Cecil patches it from the builder's WebHookTxt);
  webhook found → variant `built_sample`. Family constants recorded as
  IOCs (`api/v6/invite/…`, avatar URL, GUID). Corroborating token-regex
  component when the regexes are present. Crypto block: `none` (explicit —
  no crypto in this family).
* **Builder branch** (`extractBuilder`): RaidAPI.dll recognized via
  `GetToken.bin` wide + Cecil-patch strings → `patcher-lib` component with
  `stub_template`, `patched_class = StealerBin.API`, `write_error`;
  otherwise the `ByteToolsTSC.exe` UI builder component. `WebHook Here`
  wide → `webhook_placeholder`. Variant `builder`, config note that the
  operator value is patched at build time (no operator value present).

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,version,detail}],
config{fields{},placeholder_fields[]}, config_notes, crypto[{scheme,
notes}], iocs{discord_webhooks[],gates[],other[]}`. Variants ∈
{`unbuilt_stub_template`, `built_sample`, `builder`}.

Worked example — the template `GetToken.bin` (validation target):
identified via the three wide stub markers; `webhook` field **empty**
(placeholder note); IOCs `https://discordapp.com/api/v6/invite/jjPsxg`,
`http://acurartm.bplaced.net/Bilder/Bytetools_Logo.png`,
`90059c37-1320-41a4-b58d-2b75a9850d2f`; token-regex component present.

## 6. IOCs

From the kit material (no live operator webhook — template only):

| value | kind | source |
|---|---|---|
| `https://discordapp.com/api/v6/invite/jjPsxg` | Discord invite (actor raid server, used as token-validation endpoint) | `GetToken.bin` @0x2250 |
| `http://acurartm.bplaced.net/Bilder/Bytetools_Logo.png` | brand avatar (German free-host bplaced.net) | `GetToken.bin` @0x24d5 |
| `90059c37-1320-41a4-b58d-2b75a9850d2f` | GUID constant paired with the MachineGuid registry read (purpose unresolved) | `GetToken.bin` @0x23a7 |

Builder-side constants (every build): "Powered by ByteTools", "Token
Stealer v1.1", "No Token found :c", "WebHook Here", "Cant create .exe",
"Executable |*.exe", `StealerBin`.

## 7. Validation record

`work/validations/bytetools.json`:

* **Target**: `work/x/bytetools-token-stealer/bytetools-token-stealer-7z/GetToken.bin`
* **Exit 0, identified: true**; config keys: `webhook` (empty in the
  template, per the analysis — the Cecil patch vector); IOCs recorded:
  gates `https://discordapp.com/api/v6/invite/jjPsxg` +
  `http://acurartm.bplaced.net/Bilder/Bytetools_Logo.png`; other
  `90059c37-1320-41a4-b58d-2b75a9850d2f`.
* Notes from the record: the stub template was identified via
  `Powered by ByteTools`/`Token Stealer v1.1`/avatar URL in #US; the
  builder `ByteToolsTSC.exe` and the `RaidAPI.dll` patcher-lib **also
  identify** (extractor self-tests), and `Mono.Cecil.dll` is **correctly
  not identified** (third-party library — negative control).
* Suite matrix: `Bytetools_Suite` + `Bytetools_Suite_Support` fire on
  `GetToken.bin` (TP); no non-family file in the FP matrix fires either
  rule — zero cross-family fires (see §4).

## 8. Limitations & known gaps

1. **Exact Cecil-patched field name not byte-verified** — inferred from
   RaidAPI's `field_name`/`field_value` #Strings + `StealerBin.API` #US +
   the empty template resource set; confirming the field identity needs
   an IL parse of `API..cctor` (flagged MEDIUM in the analysis).
2. **No shipped victim build in corpus** — the webhook-in-stub read
   (plaintext #US literal) is implemented but unproven on a real operator
   output; the template's empty field is the only observed state.
3. **GUID purpose unresolved** (`90059c37-…` near the MachineGuid read —
   machine-fingerprint component suspected).
4. **Builder UI not fully reversed** — `ByteToolsTSC.exe` embeds further
   WinForms raider features (Voice Channel comboBox etc.); the full builder
   flow (save path, output name) was not reconstructed.
5. Mono.Cecil is deliberately not an anchor (shared with countless .NET
   tools); a Cecil-only artifact of this kit (the standalone
   `Mono.Cecil.dll`) is a correct negative by design.
