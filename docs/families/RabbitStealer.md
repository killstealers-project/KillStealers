# Rabbit Stealer ("Rabbit — Advanced Stealer") — family reference

Rabbit is a *source-distributed* stealer kit whose stub is a native x64
C++ binary ("Ghost.NET" in name only — no CLR anywhere) that packages loot
into `ghostnet.zip` and uploads it over curl multipart to the operator's
panel at `http://<ip>:<port>/api/upload`. The kit mashes up open-source
parts: the browser-credential injection payload is xaitax's
Chrome-credential-extraction v0.15.0 (shared lineage with BH-Stealer and
Raven), obfuscation comes from public `obfusheader.h`/vmaware/anti-IDA
headers, and the operator side is a Next.js 15/TypeScript panel with a web
"builder" route. Config is three NUL-terminated ANSI strings in the stub
PE's RCDATA resources (IDs 1000/1001/1002 = server IP / port / API path);
the extractor recovers them plus decrypts the ChaCha20-encrypted
`PAYLOAD_DLL` resource to the `chrome_decrypt.dll` x64 PE.

## 1. Family overview

* **Name / marketing:** "Rabbit — Advanced Stealer"; panel `package.json`
  version **0.1.0**; README credits the public repo
  `github.com/luis22d/Rabbit-Stealer` (MIT badge).
* **Lineage:** mash-up of open-source components —
  * stub: native x64 C++ ("Ghost.NET" branding is cosmetic, there is no
    .NET/CLR in the binary);
  * browser-credential injection module: lifted verbatim from
    **xaitax/Chrome-credential-extraction v0.15.0** — same ChaCha20
    key/nonce as BH-Stealer and Raven (lineage cluster);
  * obfuscation: public **obfusheader.h**, **vmaware** anti-VM checks,
    direct-syscall stubs (`syscalls.cpp`), anti-IDA/anti-triage headers
    (`Break_IDA_x64.h`, `Anti_Triage`);
  * panel: Next.js 15 / TypeScript (login, 2FA, zip viewer, chat, builder
    API).
* **Language / toolchain:** C++ (stub) + TypeScript/Next.js 15 (panel).
  No compiled stub or builder PE ships — the corpus is a source tree plus
  one encrypted resource blob.
* **Packer:** none; compile-time obfuscation only (obfusheader.h +
  segment XOR, see §3).
* **Exfiltration:** zip of loot (`ghostnet.zip`) uploaded via curl
  multipart to `http://<ip>:<port>/api/upload` — the panel's
  `/api/upload` endpoint.
* **Actor hints (moderate):** panel chat logs in `data/chat-messages.json`
  are Bulgarian-flavored ("kak e brat ?"), user `stefanyosifov` — Balkan
  operator/author hint.
* **First-seen:** nothing in the kit is externally dateable; no claim.

Components inventory (under `Rabbit Stealer/`):

| component | path | size | sha256 | role |
|---|---|---|---|---|
| encrypted payload | `Stub/PAYLOAD_DLL` | 1 424 384 | `f96c3afd3952814bb91f139987a864a37543188a434a85b107bc804de74ea603` | ChaCha20-encrypted RCDATA payload; decrypts to x64 PE `chrome_decrypt.dll` (ReflectiveLoader export), sha256 of decrypted `862280578630f5fec9d81612e98bee96cd4ec91973935481b43d04296363b40f` |
| stub entry | `Stub/Ghost.NET.Stub.cpp` | 14 875 | `1aba00166eba0d5683c7b9a64a48f28df7b51c70ec62d3f01b1a29362ea7c8ca` | WinMain, RCDATA config reader, exfil |
| resource script | `Stub/Ghost.NET.Stub.rc` | — | `9aee01374179c57dbff7e16fb3d4c6bed0235fb9c8ed3c1256fbedad930e5d0a` | config resource defaults |
| injector source | `Stub/chrome_inject.cpp` | 48 283 | `882d786f5378b60fab0a046fdcefb2a263e57a49ea4abea733a51831a6b22e56` | xaitax v0.15.0 browser-cred injector |
| web builder | `src/app/api/builder/build/route.ts` | — | — | naive marker-replace "builder" (non-functional, §8) |
| panel | `src/` (Next.js 15) | — | — | login/2FA/zip viewer/chat/builder API |

## 2. Kit provenance

The material arrived in the Ultimate-Stealer-Collection batch under
`source-codes/rabbit-stealer-zip/` as a full *source* drop — C++ stub
sources, the encrypted `PAYLOAD_DLL` resource blob, and the Next.js panel
tree. Kit authorship is mixed open-source: the injector header carries
`v0.15.0 (c) Alexander 'xaitax' Hagenah, MIT`
(`Stub/chrome_inject.cpp:1-3`); the segment-XOR header credits
"c5hcker on github" (`Stub/Segment_Encryption.h`); the panel README points
at `github.com/luis22d/Rabbit-Stealer` (MIT badge). The panel chat logs
(`data/chat-messages.json`) are the only actor-side artifact (Bulgarian
flavor, user `stefanyosifov`).

All KillStealers deliverables (YARA suite, extractor, this doc) were
re-derived by fresh static analysis of the source tree and the encrypted
blob; the ChaCha20 payload decryption was re-verified on the real bytes
(`work/analysis/_w4a/chacha20.py`; decrypted output kept as
`work/analysis/_w4a/rabbit_payload_dec.bin`, a valid x64 PE).

## 3. Technical analysis

### Config storage — RCDATA resources (exact)

Location: PE **RCDATA resources** of the stub, numeric IDs
(`Ghost.NET.Stub.rc`):

```
1000 RCDATA "51.38.196.76\0"   // server IP    (kit default)
1001 RCDATA "3000\0"            // server port
1002 RCDATA "/api/upload\0"      // API path
```

Read at runtime by `ReadResourceString()` (Ghost.NET.Stub.cpp:48-89) via
`FindResource(hModule, MAKEINTRESOURCE(id), RT_RCDATA)`; values are
NUL-terminated ANSI strings, resource size = length incl. NUL.
`BuildServerUrl()` (Ghost.NET.Stub.cpp:92-98) composes
`http://<ip>:<port><path>`. **Hardcoded fallbacks identical to the .rc
defaults are compiled into `.rdata`**, so the default C2 is also visible as
the plain string `51.38.196.76` when resources are stripped. Fields
(exact): `server_ip` (1000), `server_port` (1001), `api_path` (1002) — no
other config fields. No config crypto.

### Crypto

1. **`PAYLOAD_DLL` resource** — the chrome-credential injection payload,
   shipped as an RCDATA resource encrypted with **ChaCha20** (addme
   single-header `chacha20_xor`), constants in `chrome_inject.cpp:44-52`:
   * key = `1b 27 55 64 73 8b 9f 4d 58 4a 7d 67 8c 79 77 46 be 6b 4e 0c 54 57 cd 95 18 de 7e 21 47 66 7c 94`
   * nonce = `4a 51 78 62 8d 2d 4a 54 88 e5 3c 50`, counter = 0
   * **VERIFIED:** decrypting `Stub/PAYLOAD_DLL` yields a valid x64 PE
     (`MZ`; sections `.text/.rdata/.data/.pdata/.fptable/.reloc`; export
     `ReflectiveLoader`; imports bcrypt/ole32/oleaut32/shell32/crypt32),
     sha256 `862280578630f5fec9d81612e98bee96cd4ec91973935481b43d04296363b40f`.
2. **Browser data decryption** (payload side, standard): DPAPI
   `CryptUnprotectData` for the Chrome v80 master key (`Crypto.cpp:12-25`);
   AES-256-GCM via libsodium with the `"v10"/"v11"` prefix check
   (`ciphertext[0]==118 && [1]==49 && [2]==48||49`, Crypto.cpp:79),
   12-byte nonce after the 3-byte prefix.
3. **Stub self-obfuscation:** segment XOR encryption
   (`Segment_Encryption.h`, key `YwAYwAonvsgHUbno…`, credit c5hcker) —
   compile-time, not config.

### Notable behaviors

* Staging/loot: `%APPDATA%\GhostNet` staging dir; loot archive
  `ghostnet.zip` (Stub.cpp:471); session banner
  `Ghost.NET Client Session Started` written to `client_logs.txt`
  (Stub.cpp:180).
* Anti-analysis: vmaware VM checks, direct syscalls (`syscalls.cpp`),
  anti-IDA / anti-triage headers, obfusheader.h compile-time string
  obfuscation.
* Builder↔stub coupling is *broken by design*: the Next.js builder route
  replaces a `SERVER_URL=...` ASCII marker that the C++ stub never reads
  (§8); real builds presumably recompile the `.rc` per target.

## 4. YARA suite — `rules/rabbitstealer_suite.yar`

Two rules, both PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Detects what |
|---|---|---|
| `RabbitStealer_Suite` | 3 | any of the family-unique anchors: `Ghost.NET Client Session Started` (log banner) / `ghostnet.zip` (loot archive) / `51.38.196.76` (default C2 IP) |
| `RabbitStealer_Suite_Support` | 1 | corroborating markers, `2 of them`: `GhostNet` staging dir, ChaCha20 key hex, `chrome_decrypt.dll`, `PAYLOAD_DLL` resource name |

Anchor table (anchor → context → weight):

| anchor | context | weight | exclusive? |
|---|---|---|---|
| `Ghost.NET Client Session Started` | client_logs.txt banner, Ghost.NET.Stub.cpp:180 | 3 | yes |
| `ghostnet.zip` | loot archive name, Ghost.NET.Stub.cpp:471 | 3 | yes |
| `51.38.196.76` | default C2 IP in `.rc` + code fallback | 3 | yes (0 FP corpus-wide) |
| `GhostNet` | staging dir `%APPDATA%\GhostNet` | 2 | substring must be paired |
| `chrome_decrypt.dll` | inside decrypted PAYLOAD_DLL PE | 2 | yes (0 plaintext hits corpus-wide; only present post-decryption) |
| `PAYLOAD_DLL` | RCDATA resource name (.rc:8, FindResourceW in chrome_inject.cpp:794) | 2 | generic-ish, paired |
| ChaCha20 key `1b 27 55 64 … 66 7c 94` | chrome_inject.cpp:44 | 1 (support) | **no — xaitax lineage, shared with BH-Stealer and Raven** |

**Lineage notes (why the ChaCha20 key is support-only).** The xaitax
Chrome-credential-extraction v0.15.0 module (key + nonce + injector code)
is shared across the BH-Stealer and Raven corpora as well. The FP matrix
shows the mirror side of this: the **bh-stealer suite's demotion log**
(`work/demotion_log.json`) explicitly demoted the key prefix
`1B 27 55 64 73 8B 9F 4D 58 4A 7D 67 8C` for cross-family fires — the
same constant lives in the Rabbit corpus. Hence the key appears only in
the weight-1 supporting rule and never identifies Rabbit alone; a
sample carrying only the xaitax constants is scored xaitax-lineage
(BH/Raven/Rabbit cluster), not RabbitStealer.

Cross-family hits on *our* corpus (other suites firing on our samples,
recorded for the orchestrator): the generic wallet-name meta rule
`REDLINE_WALLET_PARSER_CONFIG` fires on
`Rabbit Stealer/Stub/WalletData.h` — wallet target lists are cross-family
by nature and never used by this suite.

## 5. Extractor — `toolsrc/rabbitstealerextractor` (binary: `extractors/RabbitStealer`)

```
Usage:   extractors/RabbitStealer <sample-path>
Output:  [RabbitStealer] progress lines on stdout
         RabbitStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false), 1 = operational failure, 2 = usage
```

Go, stdlib + shared `grabberkit` (PE/resource walker, ChaCha20, report
envelope). Identification gates: anchor scoring over the anchors.json
table (w3 strings gate alone; weak/shared markers alone stay below the
gate). Three input branches:

* **PE branch (built stub):** walks the resource directory; RCDATA IDs
  1000/1001/1002 → `server_ip`/`server_port`/`api_path` (NUL-trimmed),
  composes `c2 = http://ip:port/path`; falls back to the compiled
  `.rdata` kit defaults when resources are absent (`config_form` records
  which form was seen). Decrypts the `PAYLOAD_DLL` RCDATA blob
  (ChaCha20 counter 0), verifies MZ + `ReflectiveLoader`, reports the
  decrypted payload's sha256 and flags a match against the corpus
  payload sha `862280578630f5…`. Variant: `built_sample`.
* **Encrypted-payload branch:** a sample that *is* the PAYLOAD_DLL
  resource blob (the shipped corpus artifact) — decrypts with the kit
  constants, requires a PE shape; variant `payload_resource_blob`.
* **Source branch (text):** scores the string anchors, parses the
  `Ghost.NET.Stub.rc` RCDATA literals (`{ "ip\0" }` style) for the
  config, plus any composed `http://…` URL; recognizes stub source
  (WinMain/BuildServerUrl) vs injector source (g_decryptionKey/
  ReflectiveLoader); variants `stub_source` / injector source.

JSON output shape (shared grabberkit envelope): `tool, version,
input{path,size,sha256}, family, identified, variant, components[],
config{fields{server_ip,server_port,api_path,c2,config_form,
payload_sha256,payload_form,…}, payload{resource,sha256,pe,size}},
crypto[{scheme,key_hex,iv_hex,notes}], iocs{c2[]}, notes`.

## 6. IOCs

| IOC | value | source file |
|---|---|---|
| C2 (default build) | `http://51.38.196.76:3000/api/upload` | `Stub/Ghost.NET.Stub.rc` (lines 11-25) + `Ghost.NET.Stub.cpp:93-95` |
| staging dir | `%APPDATA%\GhostNet` | `Stub/Ghost.NET.Stub.cpp` |
| loot archive | `ghostnet.zip` | `Stub/Ghost.NET.Stub.cpp:471` |
| session log | `client_logs.txt` (banner `Ghost.NET Client Session Started`) | `Stub/Ghost.NET.Stub.cpp:180` |
| decrypted payload sha256 | `862280578630f5fec9d81612e98bee96cd4ec91973935481b43d04296363b40f` (`chrome_decrypt.dll` x64 PE, `ReflectiveLoader` export) | `Stub/PAYLOAD_DLL` (decrypted) |
| encrypted resource blob sha256 | `f96c3afd3952814bb91f139987a864a37543188a434a85b107bc804de74ea603` | `Stub/PAYLOAD_DLL` |

No webhooks / Telegram tokens exist anywhere in the stub or panel source
(panel `env.example` is all placeholders). Per-build C2 is
operator-supplied via the RCDATA resources; the default IP is a kit
author demo endpoint.

## 7. Validation record

**Validation record pending** — no `work/validations/rabbit-stealer.json`
exists yet (the extractor validation pass has not been recorded for this
family). Analysis-side verification that *was* completed: ChaCha20
decrypt of the real `PAYLOAD_DLL` blob to a valid x64 PE
(`work/analysis/_w4a/`), and corpus-wide FP scans of every anchor
(`rg -F`, 0 hits outside family; the ChaCha20 key excluded as
lineage-shared). Do not treat the extractor as validated until the
validation JSON lands.

## 8. Limitations & known gaps

1. **No compiled stub PE in the corpus:** the resource-ID config vector
   (RCDATA 1000/1001/1002) is evidenced by `.rc` literals + code
   defaults only — it has never been exercised on a real shipped Rabbit
   stub binary. The PE branch of the extractor is validated on the source
   evidence, not a shipped PE.
2. **The web "builder" is non-functional:** `route.ts` replaces a
   `SERVER_URL=…` ASCII marker that the C++ stub never reads — placeholder
   code. Real per-target builds presumably recompile the `.rc`; the
   builder↔stub coupling could not be confirmed end-to-end.
3. **Shared-lineage ceiling on the payload:** the `PAYLOAD_DLL` blob uses
   the public xaitax key/nonce (BH-Stealer, Raven, Rabbit cluster). A
   payload-only sample is xaitax-lineage by content; the only
   Rabbit-specific bit is the exact decrypted-payload sha256 — a
   recompiled/rebuilt injector payload would not match it and cannot be
   proven Rabbit by the payload branch alone.
4. **Default C2 is a kit-author demo endpoint** (`51.38.196.76`) — good
   hunt anchor, but do not treat as live campaign infrastructure; real
   builds point at operator panels.
5. **Panel logs as actor evidence are weak:** the Bulgarian chat log is a
   hint, not attribution; nothing else actor-side is in the corpus.
6. **"Ghost.NET" is a misnomer:** despite the name, the stub is pure
   native x64 C++ with no CLR — do not expect .NET metadata in a shipped
   Rabbit sample.
