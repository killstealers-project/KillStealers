# CripStealer (CloudStealer v1 / crypter.cloud; cracked edition "Cracked By TROONIUM88") — family reference

CripStealer is a commercial "compile-time polymorphic stealer builder" sold
via **crypter.cloud / crypter.shop** with a tier system (Tier 1 free /
open-source MIT; Tier 2/3 premium: wallet extraction, drainer engines,
RSA+ChaCha). Tagline: *"Built for reliability. Designed for stealth."* The
kit material covers **two generations**: the open-source v1
("CloudStealer-v1") — a .NET 9 Roslyn builder with `{{MACRO}}` stub/server/
decrypter templates, raw-TCP C2 on 3 random high ports, AES-256-GCM log
containers, per-build RSA-2048 pair, per-build AES key and randomized class
prefixes — and a **cracked commercial edition**: a prebuilt victim-build
template `og.exe` carrying `%PLACEHOLDER%` config literals, patched by a
"TROONIUM88"-cracked WinForms+dnlib patcher GUI into `built.exe`. The
extractor recovers both: AES-CBC-decrypted string constants for v1 stubs and
the `%PLACEHOLDER%`-patched config values for cracked builds.

## 1. Family overview

* **Lineage**: vendor crypter.cloud / crypter.shop (tier sales); the corpus
  copy of the commercial edition is cracked by **TROONIUM88**
  ("CripStealer Builder — Cracked By TROONIUM88", taunts "TROONIUM88 WAS
  HERE", "troonium stfu").
* **Generations in corpus**:
  * **v1 (open-source Tier 1)**: `source-codes/cripstealer-v1-zip/
    CloudStealer-v1-master/` — full builder source (`Builder-v6`, .NET 9.0,
    Roslyn) + stub/server/decrypter templates (`.tmpl` with `{{MACRO}}`
    placeholders). 2025-era. Tier 1 features: file grabber, 130+ browsers,
    wallet-extension detection, raw-TCP C2 (3 random high ports), AES-256-GCM
    logs, per-build RSA-2048 pair, per-build AES key, randomized class
    prefixes.
  * **Cracked commercial build**: `crip-stealer/crip-steal-7z/` — `og.exe`
    (shipped victim-build template, .NET, May 2025, `%PLACEHOLDER%` config
    markers) + `PatcherGUI.exe/.dll` (".NET 8 WinForms, dnlib IL patching).
* **Language/runtime**: C# — v1 builder targets .NET 9; cracked toolchain
  .NET 8 (WinForms) / dnlib.
* **Packer**: none — polymorphism is by fresh Roslyn compilation plus
  per-build AES string encryption (v1).
* **Components inventory**:

| component | path | size | sha256 |
|---|---|---|---|
| v1 builder source | `CloudStealer-v1-master/Builder/` (Program.cs, CodeGenerator.cs, Compiler.cs, TemplateLoader.cs, BuildIdGenerator.cs, PortGenerator.cs, Polymorphism/StringEncryptor.cs) | — | — |
| v1 stub templates | `Templates/Stub/**` (Config, Engine, Program, C2/C2Sender, C2/Dispatch, Crypto/LogProtector, Grabbers/{Files,SystemInfo,Browsers,EmailScraper}) | — | — |
| v1 server/decrypter templates | `Templates/Server/**`, `Templates/Decrypter/**`, `Templates/Shared/SecureWipe.cs.tmpl` | — | — |
| cracked stub template | `crip-steal-7z/og.exe` (.NET x86) | 599 040 | `f5104a0468a6e93a3a3f29c85ca726a7b7be17da32f2c9ed559592623628d963` |
| cracked patcher GUI | `crip-steal-7z/PatcherGUI.exe` (native host) + `PatcherGUI.dll` (.NET 8) + runtimeconfig | 151 552 / 8 704 | `165fe373412150981eeae1490e4f5bb41de4e67aa04520f47f87f918185b9731` / `00e722e45193021e73295c2e13e85cf153bd29500a0752f4cd9f2ea0f5c1ca3e` |
| patch lib | `crip-steal-7z/dnlib.dll` | 1 182 720 | `3b88e0948e2a6c49e5372c7e7d27817f5d2fb7ffed949b40cc98a2e5037b73ef` |

## 2. Kit provenance

Two Ultimate-Stealer-Collection entries: the open-source v1 source tree
(`work/x/source-codes/cripstealer-v1-zip/`) and the cracked commercial
edition (`work/x/crip-stealer/crip-steal-7z/`). The v1 README (in corpus)
carries the full feature/tier table, the protocol spec (§Protocol,
§Encryption), build instructions
(`dotnet … Builder-v6.dll --server-ip 192.168.1.100 -o ../output`),
output files `stub_<buildId>.exe` / `server_<buildId>.exe` /
`decrypter_<buildId>.exe`, and an MIT LICENSE. PatcherGUI.dll UI strings:
"CripStealer Builder", "Cracked By TROONIUM88", "% disables it". The
cracked stub template contains the cracker's taunts. All anchors, both
crypto chains and the extractor were re-derived by fresh static analysis;
both crypto roundtrips were executed and verified.

## 3. Technical analysis

### Config storage — v1 (template builder, macros + Roslyn)

`Config.cs.tmpl` (class `{{CLASS_PREFIX}}Config`):

* `BuildId = "{{BUILD_ID}}"` (16-char crypto-random, BuildIdGenerator)
* `ServerIp = "{{C2_IP}}"`, `Ports = ParsePorts("{{C2_PORTS}}")`
  (3 random high ports, PortGenerator)
* `Tier = "{{TIER}}"`, `Stealth`/`Persist` from `ParseFlags("{{FLAGS}}")`
  — FLAGS byte: bit0 = Stealth, bit1 = Persist
* macros also: `{{CLASS_PREFIX}}` (3 random uppercase letters,
  CodeGenerator.GeneratePrefix), `{{AES_KEY_B64}}` (base64 of the per-build
  32-byte AES key), `{{RSA_PUB_BLOB_B64}}`/`{{RSA_PRIV_XML_B64}}`
  (RSA-2048 per-build pair; Tier 2/3 paths, free templates carry the macros
  but don't use them)
* every template string literal ≥ 5 chars is replaced by
  `<PREFIX>Strings.Dec("<b64 AES-CBC ct>")` by StringEncryptor (Roslyn
  syntax-tree walk; skips attributes, verbatim, backslash/slash-containing
  and lowercase-ish literals) — so in a **shipped v1 stub the C2 IP/ports/
  build-id are AES-256-CBC-encrypted literals**, decryptable only with the
  per-build key stored as base64 `_k`/`_i` constants inside the generated
  `Strings.cs`.

### Config storage — cracked edition (dnlib IL patching of prebuilt og.exe)

`PatcherGUI.dll` Form1: fields "TG Token:", "TG USERID:", "Discord hook:";
"put % if you dont use it. % disables it"; loads `og.exe` via
`ModuleDefMD`, patches IL string operands (`MethodDef`/`OpCode`/`Operand`
in #Strings), saves `built.exe`. Placeholder set in og.exe `#US` (all
UTF-16, verified):

```
%TGBOTTOKEN%  %TGCHATIDLOL%  %DISCORDWEBHOOKLOL%      (the PatcherGUI fields)
%DiscordBotToken_PLACEHOLDER____%  %DiscordChannelId_PLACEHOLDER____%
%GofileEnabled_PLACEHOLDER____%    %GofileToken_PLACEHOLDER____%
%CatboxEnabled_PLACEHOLDER____%     %CatboxUserHash_PLACEHOLDER____%
%CustomHttpUrl_PLACEHOLDER____%
%StealthMode_PLACEHOLDER troonium stfu____%
%Placeholder bc idk how this works lmao TROONIUM88 WAS HERE          (cracker taunt)
```

Config in a shipped cracked build = those literals replaced in the .NET
`#US` heap / ldstr operands; literal `%` = feature disabled.

### Crypto chain

| purpose | algorithm | key | verification |
|---|---|---|---|
| log container (v1) | DEFLATE(Optimal) → AES-256-GCM; container `[u32 LE 0xC5A73EF1][u8 0x01][nonce 12B][tag 16B][ct]` | per-build 32-byte key via `{{AES_KEY_B64}}` | **roundtrip run** (`_w2b/crip_crypto_check.py`): container layout + GCM verified; note magic endianness — LogProtector writes LE (`f1 3e a7 c5`) while C2Sender's on-wire magic is byte-ordered `{C5 A7 3E F1}` |
| on-wire protocol (v1) | raw TCP framing: `C5 A7 3E F1` + `01` + 16B buildId (ASCII null-padded) + `01 00 00 00` (cmd=upload) + `u64 LE length` + payload; 1-byte `00` ack; 3-port fallback, backoff {1s, 2s, 4s} ± 200 ms | none (payload is the AES-GCM container) | documented from C2Sender.cs.tmpl:10-105 |
| string obfuscation (v1) | AES-256-CBC/PKCS7 per-build random key (32 B) + IV (16 B), literals → `<PREFIX>Strings.Dec("<b64>")` | base64 `_k`/`_i` constants in generated Strings.cs | **roundtrip run** (AES-CBC/PKCS7 verified byte-exact) |
| RSA-2048 per-build pair | builder-generated (macros RSA_PUB/PRIV) | per-build | Tier 2/3 (README); not exercised in the free templates |
| cracked og.exe | AesGcm present (1 hit in #Strings); exfil via Telegram bot API / Discord webhook+bot / gofile / catbox / custom HTTP | config in `%PLACEHOLDER%` literals | placeholders verified in real og.exe bytes |

### Notable behaviors

* v1: polymorphic builds (fresh Roslyn compile + randomized class prefix +
  encrypted literals); raw-TCP C2 with 3-port fallback and backoff; 130+
  browsers, wallet-extension detection, file grabber, EmailScraper;
  Stealth/Persist flags.
* cracked og.exe: browser listening via Chrome DevTools
  `--remote-debugging-port={0}`, cold-wallet parsing, `ListenBrowser`
  (internal architecture not fully mapped — §8); multi-channel exfil
  (Telegram bot / Discord webhook + bot / gofile / catbox / custom HTTP).

## 4. YARA suite — `rules/cripstealer_suite.yar`

Two rules, PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `CripStealer_Suite` | 3 | high | hex `{c5 a7 3e f1}` (protocol magic, both forms) ∨ wide `%DISCORDWEBHOOKLOL%` ∨ wide `%TGBOTTOKEN%` ∨ wide `TROONIUM88` |
| `CripStealer_Suite_Support` | 1 | low | 2-of-4: `Strings.Dec(`, `crypter.cloud`, wide `CripStealer Builder`, `Built for reliability. Designed for stealth.` |

Anchor table (analysis anchors.json):

| anchor | kind | context | weight |
|---|---|---|---|
| `C5 A7 3E F1` (constant 0xC5A73EF1) | hex | v1 TCP protocol magic (on-wire BE) + log-container magic (LE `F1 3E A7 C5`) | 3 — verified in C2Sender.cs.tmpl:10, LogProtector.cs.tmpl:10 |
| `%DISCORDWEBHOOKLOL%` | wide | cracked-edition webhook placeholder in og.exe #US + PatcherGUI patch table | 3 |
| `%TGBOTTOKEN%` (with `%TGCHATIDLOL%`) | wide | TG bot token/chat placeholders | 3 |
| `TROONIUM88` | wide | cracker signature + taunts ("Cracked By TROONIUM88", "TROONIUM88 WAS HERE", "troonium stfu") | 3 — cracked-lineage |
| `Strings.Dec(` | string | polymorphic decryption-call signature in generated stubs (as `<PREFIX>Strings.Dec(b64)`) | 2 |
| `crypter.cloud` | string | vendor site (with crypter.shop) | 2 — README |
| `CripStealer Builder` | wide | PatcherGUI cracked builder title | 2 |
| `Built for reliability. Designed for stealth.` | string | README tagline | 1 — source-side |

**Lineage notes.** `work/demotion_log.json` has **no crip-stealer entry** —
no anchor was demoted. `work/fp_matrix.json` records **two cross-family
fires of `CripStealer_Suite` (weight 3)**: on
`x/kiev-stealer/kiev-7z/PatcherGUI.dll` and
`x/rahid-stealer/rahid-stealer-7z/PatcherGUI.dll`. The reason is the
**shared TROONIUM88 cracker toolchain**: the same actor cracked multiple
kits (CripStealer, KievStealer `!Crack By TROONIUM88`, RahidStealer
`TROONIUM88 KYG`) with the same WinForms+dnlib `PatcherGUI` patcher
front-end, so the `TROONIUM88` wide anchor identifies the *cracker*, not
exclusively this family. Mirror-image fire: `KievStealer_Suite_Support`
fires on crip's own `PatcherGUI.dll` (same lineage, weight 1). Within the
family corpus, both rules fire on `og.exe` (+ generic
`META_WALLET_EXTENSION_HUNT` on the wallet-extension lists) and
`PatcherGUI.dll` (TP); `dnlib.dll` and the v1 source tree score only via
the support markers if at all. Explicitly not used as anchors (analysis §8):
gofile/catbox/telegram endpoints alone, `ip-api.com`, dnlib presence
(shared with all dnlib patchers — the kit's own `dnlib.dll` is a correct
negative).

## 5. Extractor — `toolsrc/cripstealerextractor` (binary: `extractors/CripStealer`)

```
Usage:   extractors/CripStealer <sample-path>
Output:  [CripStealer] progress lines on stdout
         CripStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit` (incl. AES-CBC decrypt). Static parse
only, never executed, no network, no writes outside the CWD JSON artifact.
Dispatch: PE → `runPE`; source text → `runSource`.

* **Identification gate**: crackedStub = wide `%TGBOTTOKEN%` ∨
  wide `%TGCHATIDLOL%` ∨ wide `%DISCORDWEBHOOKLOL%` ∨ wide `TROONIUM88`;
  builderTool = wide `CripStealer Builder` ∨ wide `Cracked By TROONIUM88`;
  v1Magic = raw bytes contain `{C5 A7 3E F1}` or `{F1 3E A7 C5}`. A
  `*Strings`-suffixed type with a `Dec` method is noted as a component
  (`strings-decryptor`) but **never an ID gate** (dnlib itself contains the
  bare substrings). Miss → `identified:false`, exit 0.
* **Cracked-stub branch** (`extractCrackedStub`, og.exe / built.exe): dumps
  the `#US` heap; any `%…%` literal → placeholder field (name normalized
  via `^%([A-Za-z]+?)(?:_PLACEHOLDER.*)?%$`) — placeholders intact →
  variant `unbuilt_cracked_template` with the full field map (empty values)
  and placeholder list; no placeholders → variant `built_sample`, operator
  values classified against the documented field set (Telegram tokens /
  chat ids / Discord webhooks / channel ids / bot tokens / bool-ish /
  http URLs — `classifyValue`) and promoted to IOCs. Exfil endpoints
  (`api.telegram.org/bot`, `catbox.moe/user/api.php`,
  `store.gofile.io/contents`, `discord.com/api/v10/channels/`,
  `ip-api.com/json/`) and `TROONIUM88`-bearing strings are recorded as
  IOCs.
* **Builder-tool branch** (`extractBuilderTool`, PatcherGUI): variant
  `builder`; fields `tgbottoken_field`/`tgchatid_field`/
  `discordwebhook_field` = `%`; config note that the GUI values are
  dnlib-patched into the stub placeholders; `Cracked By TROONIUM88` IOC.
* **v1-stub branch** (`extractV1Stub`): variant `stub-v1`; collects all
  base64-shaped `#US` literals; 44-char candidates = 32-byte keys,
  24-char = 16-byte IVs; `tryStringsDecrypt` brute-pairs every key/IV
  against every ciphertext with AES-256-CBC/PKCS7, keeping printable
  plaintexts → `decrypted_strings` (≤ 40) + classified fields (ServerIp /
  ports / BuildId / Tier). If no pair decrypts: config note that the
  per-build key constants weren't recoverable.
* Crypto blocks reported: AES-256-GCM (logs) / per-build AES-256-CBC
  (strings, v1); log-container magic 0xC5A73EF1; wire magic C5A73EF1.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}],
config{fields{},placeholder_fields[],decrypted_strings[]}, config_notes,
crypto[], iocs{…}, notes`. Variants ∈ {`unbuilt_cracked_template`,
`built_sample`, `builder`, `stub-v1`} (+ source-side variants from
`runSource` for the v1 templates/README).

## 6. IOCs

From the kit material (unpatched template — no live operator tokens):

| value | kind | source |
|---|---|---|
| `https://crypter.cloud`, `https://crypter.shop`, `https://crypter.cloud/stealer` | vendor sites (tier sales) | README.md |
| `https://api.telegram.org/bot` | exfil endpoint (Telegram bot API) | og.exe #US |
| `https://catbox.moe/user/api.php` | exfil endpoint (catbox upload) | og.exe #US |
| `https://store.gofile.io/contents` | exfil endpoint (gofile upload) | og.exe #US |
| `https://discord.com/api/v10/channels/` | exfil endpoint (Discord bot) | og.exe #US |
| `https://ip-api.com/json/` | geo lookup | og.exe #US |
| `Cracked By TROONIUM88` | actor signature | PatcherGUI.dll #US |
| `%Placeholder bc idk how this works lmao TROONIUM88 WAS HERE` | cracker taunt (IOC-grade provenance) | og.exe |

Placeholder markers intact in the template → no live webhook/TG token in
corpus.

## 7. Validation record

`work/validations/crip-stealer.json`:

* **Target**: `work/x/crip-stealer/crip-steal-7z/og.exe`
* **Exit 0, identified: true** — via wide `%TGBOTTOKEN%`/`%TGCHATIDLOL%`/
  `%DISCORDWEBHOOKLOL%` + `TROONIUM88`.
* Config keys: the 11 `%PLACEHOLDER%` fields listed (`catboxenabled`,
  `catboxuserhash`, `customhttpurl`, `discordbottoken`, `discordchannelid`,
  `discordwebhooklol`, `gofileenabled`, `gofiletoken`, `stealthmode`,
  `tgbottoken`, `tgchatidlol`) — unbuilt template, dnlib-patch vector
  documented.
* IOCs: gates `catbox.moe`, `discord.com/api/v10`, `store.gofile.io`,
  `api.telegram.org/bot`, `ip-api.com`; other the TROONIUM88 taunt string.
* Notes from the record: `PatcherGUI.dll` identifies as builder; the v1
  sources (`{{MACRO}}` templates) identify; **`dnlib.dll` correctly not
  identified** (negative control); the v1-stub `Strings.Dec` AES-CBC
  vector is implemented but no v1 stub binary exists in corpus.
* Suite matrix: `CripStealer_Suite` fires on `og.exe` and
  `PatcherGUI.dll` (TP) — plus the two recorded cross-family fires on the
  kiev/rahid PatcherGUI.dll copies (shared TROONIUM88 cracker toolchain,
  §4).

## 8. Limitations & known gaps

1. **No v1 shipped-stub binary in corpus (source only)** — the
   `Strings.Dec` extraction vector is verified at algorithm level (AES-CBC
   roundtrip byte-exact) but never on a real Roslyn-compiled stub; the
   key/iv brute-pair heuristic in the extractor may miss a key stored
   elsewhere.
2. **`{{RSA_PUB/PRIV}}` usage unknown** — Tier-2/3 code paths are premium
   and absent from the free templates.
3. **og.exe internals not fully mapped** — Chrome DevTools
   `--remote-debugging-port={0}` browser listening, cold-wallet parsing,
   `ListenBrowser` are observed but only the config-layer extraction
   vector is proven.
4. **v1 ↔ cracked-edition relationship unresolved** — the cracked build
   uses a different exfil stack (webhook/TG/gofile/catbox/custom-HTTP, no
   `C5A73EF1` TCP); it is treated as a later generation of the same
   product family (same vendor branding implied by the crack naming), but
   the link is not byte-proven.
5. `Tier`/`FLAGS` semantics beyond Stealth/Persist bit0/1 unknown (Tier
   0–5 parsed in v1).
6. **Shared-cracker ceiling**: the weight-3 `TROONIUM88` anchor fires on
   the kiev/rahid PatcherGUI.dll copies (recorded cross-family fires); an
   operator build with all placeholders patched and TROONIUM88 taunts
   stripped would be identifiable only via the v1 magic (absent in the
   cracked edition) or `Strings.Dec` — i.e. effectively unscoreable at
   weight 3.
