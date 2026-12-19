# Piratestealer — family reference

PirateStealer ("PirateMonster", v1.0 2021, by **Stanley-GF** — GitHub
`Stanley-GF/PirateStealer`, self-signature "stanleyisgod") is a
**Discord token-stealer injection kit** (not a browser stealer): a
WinForms builder + a small x86 .NET console injector stub. The stub has
exactly **one config field** — `PirateMonsterInjector.Settings.Webhook`,
set by a single `ldstr` in the type's `.cctor` (in the unpatched kit stub
that slot holds the author taunt `"come on noob there no virus."`); the
builder (Mono.Cecil via Costura) replaces the operand with the operator's
webhook. At runtime the stub downloads `injection.js` from the kit's own
GitHub repo, substitutes `%WEBHOOK_LINK%`, hooks Discord's
`discord_desktop_core` (folder `PirateStealerBTW`) and patches
`betterdiscord.asar` (anti-BetterDiscord token protection) using hex
byte-patch constants. There is **no crypto anywhere** in the kit. The
extractor recovers the webhook from the `.cctor` slot in shipped builds.
Intersel (same corpus) is a PirateStealer-derived kit sharing the
injection code — those markers are lineage-shared and support-only.

## 1. Family overview

* **Lineage**: Stanley-GF/PirateStealer GitHub kit (2021); builder UI
  says "Bonjour" (French author). **Intersel is a downstream
  derivative** — `Intersel Client/Resources/Stub.cs` embeds the same
  injection source (`PirateStealerBTW` dir + the
  `6170692f776562686f6f6b73` / `7374616e6c65796973676f64` hex
  constants) → shared markers down-weighted (§4).
* **Versions covered**: v1.0 (2021) — stub version-info
  `PirateStealer.exe` / `1.0.0.0` / `Copyright 2021`.
* **Language/runtime**: .NET C#; stub = x86 PE32 console (3 sections
  `.text/.rsrc/.reloc`, `e_lfanew=0x80`, machine `0x14c`, CLR dir
  present); builder = .NET WinForms + Mono.Cecil
  (`costura.mono.cecil…compressed`).
* **Packer**: none; no overlay on either file.
* **Components inventory** (corpus `x/piratestealer/piratestealer-7z/`):

| path | size | sha256 | role |
|---|---|---|---|
| `PirateMonsterBuilder.exe` | 635 392 B | `de7535f8c64d7a6ac8094146a02626ca6d2a008ead42a884dfeb1b56047ef5dd` | builder (asks "Webhook Link >", "File Name >") |
| `stub` (no ext) | 9 728 B | `cd0af5449628ed1360abd5ca833a868ce64d4a46144bec2c9f2b985dfe718a73` | injector stub (.NET console) |

## 2. Kit provenance

Ultimate-Stealer-Collection entry: the two-bin kit archive
(builder + unpatched stub). Builder UI strings: "Bonjour", "Webhook
Link >", "File Name > .exe", "Ok, file saved as",
"PirateMonsterInjector.Settings", ".cctor", "stub". The kit repo
(`github.com/Stanley-GF/PirateStealer`) is the runtime payload source —
the stub fetches `injection.js` from it live. No authored
YARA/writeup/extractor — all anchors re-derived by fresh static analysis
(wide-string FP scans executed corpus-wide in Python across the 17k-file
corpus; ASCII `rg -F` scans per anchor).

## 3. Technical analysis

### Config storage — the single-`ldstr` webhook slot

* **One field**: `PirateMonsterInjector.Settings.Webhook` (static
  string), initialized in the type's `.cctor` by exactly one `ldstr`.
* **Kit-stub default** (byte-verified): `.cctor` IL at file offset
  **0x259** is `2e 72 01 00 00 70 80 01 00 00 04 2a`
  (tiny-hdr / `ldstr` #US token `0x70000001` / `stsfld 0x04000180` /
  `ret`); token 1 decodes to the taunt
  **`"come on noob there no virus."`** (`#US` at file offset `0x175a`).
* **Builder coupling**: the builder (Mono.Cecil; its `#US` heap
  contains `PirateMonsterInjector.Settings`, `.cctor`, `stub`, the
  webhook/file prompts) **replaces the `ldstr` operand with the
  operator's webhook URL** and saves `<File Name>.exe`.

### Stub behavior at runtime

1. Downloads
   `https://raw.githubusercontent.com/Stanley-GF/PirateStealer/main/src/Injection/injection.js`.
2. Replaces `%WEBHOOK_LINK%` in the JS with `Settings.Webhook`; writes
   it as `<discord>\app-*\discord_desktop_core\PirateStealerBTW\index.js`
   and hooks Discord's `index.js` (shortcut dir traversal
   `\Microsoft\Windows\Start Menu\Programs\Discord Inc`).
3. Patches `%AppData%\betterdiscord\data\betterdiscord.asar`
   ("RemoveBetterDiscordProtection") via byte-patch constants:
   `6170692f776562686f6f6b73` (hex "api/webhooks") →
   `7374616e6c65796973676f64` (hex "stanleyisgod").

### Crypto

**None.** No encryption anywhere (byte search/replace only, plain HTTPS
download); no key material; nothing to decrypt-test (full stub
IL/string review).

## 4. YARA suite — `rules/piratestealer_suite.yar`

Two rules, PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `Piratestealer_Suite` | 3 | high | wide payload URL `https://raw.githubusercontent.com/Stanley-GF/PirateStealer/main/src/Injection/injection` — survives every shipped build (runtime constant, not replaced) |
| `Piratestealer_Suite_Support` | 1 | low | 2-of-6: wide taunt, wide `PirateMonsterInjector`, wide `PirateStealerBTW`, `7374616e6c65796973676f64`, `6170692f776562686f6f6b73`, `PirateStealer` version-info |

Anchor table (analysis anchors.json):

| anchor | kind | context | weight |
|---|---|---|---|
| `https://raw.githubusercontent.com/Stanley-GF/PirateStealer/main/src/Injection/injection` | wide | stub `#US`; runtime payload download; unique corpus-wide | 3 |
| `come on noob there no virus.` | wide | default Webhook value in `Settings..cctor` (#US token 1) | 2 (kit distribution only) |
| `PirateMonsterInjector` | wide | namespace token in stub+builder `#Strings` | 2 |
| `PirateStealerBTW` | wide | payload folder in `discord_desktop_core` — **shared with Intersel** | 2 → support |
| `7374616e6c65796973676f64` | string | hex "stanleyisgod" byte-patch constant — **shared with Intersel** | 2 → support |
| `6170692f776562686f6f6b73` | string | hex "api/webhooks" match constant — **shared (lineage)** | 1 |
| `PirateStealer` | string | `.rsrc` version-info ProductName/OriginalFilename (1.0.0.0) — sentinel mentions exist in other kits' READMEs | 2 (PE marker) |

**Lineage notes.** `work/demotion_log.json` has **no piratestealer
entry** — no anchor was demoted; the Intersel-shared markers
(`PirateStealerBTW`, both hex constants) were placed in the supporting
tier by design after the corpus-wide FP scan found them in
`Intersel Client/Resources/Stub.cs` (the downstream derivative).
Never used as anchors: `betterdiscord.asar` (generic),
`%WEBHOOK_LINK%` (generic). FP matrix (`work/fp_matrix.json`): the
suite fires on the family's own `stub` (Suite + Support); **one
outgoing cross-family fire**: `Piratestealer_Suite_Support` (weight 1)
on `Intersel Client/bin/Debug/Intersel Client.exe` — the Intersel
derivative carrying the same injection code, expected at support level
and recorded for the orchestrator. Zero other fires.

## 5. Extractor — `toolsrc/piratestealerextractor` (binary: `extractors/PirateStealer`)

```
Usage:   extractors/PirateStealer <sample-path>
Output:  [PirateStealer] progress lines on stdout
         PirateStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static byte-level parsing only; the
sample is never executed.

* **Identification gate**: the weight-3 wide payload URL, or the w2
  unique markers (taunt / `PirateMonsterInjector`); the lineage-shared
  markers (`PirateStealerBTW`, hex constants, bare `PirateStealer`)
  are supporting only and never identify (Intersel correctly negative).
* **Stub branch** (`.cctor` ldstr-slot scan): parses .NET metadata, finds
  type `PirateMonsterInjector.Settings` — or fallback, **any type whose
  `.cctor` is exactly `[tiny-hdr 0x2e][ldstr <tok>][stsfld][ret]** —
  resolves the `ldstr` token in `#US` → Webhook value
  (`^https?://discord(app)?\.com/api/webhooks/` or an attacker
  endpoint); corroborates with wide strings (payload URL,
  `\PirateStealerBTW`, `discord_desktop_core`) in the same binary.
  Variants: `kit_stub_unpatched` (slot = the taunt), `built_sample`
  (slot = a real webhook → IOC).
* **Builder branch**: coupling markers (`costura` Costura blobs,
  "Bonjour", `PirateMonsterInjector.Settings`/`.cctor`/`stub` strings)
  → variant `builder`.
* **Crypto**: none in the kit.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{Webhook}},
iocs{gates[], other[]}, notes`.

## 6. IOCs

No live webhook in the kit (placeholder replaced at build time). Kit-side:

| value | kind | source |
|---|---|---|
| `https://raw.githubusercontent.com/Stanley-GF/PirateStealer/main/src/Injection/injection.js` | payload download (live repo at kit time) | stub `#US` |
| `stanleyisgod` | author signature written into victim Discord files | stub hex constant |
| `%AppData%\betterdiscord\data\betterdiscord.asar` patching | victim-side | stub |
| `<discord>\app-*\discord_desktop_core\PirateStealerBTW\index.js` | injected payload path | stub |
| `\Microsoft\Windows\Start Menu\Programs\Discord Inc` | shortcut dir traversal | stub |

Per-build operator-controlled: the `Webhook` slot value only.

## 7. Validation record

`work/validations/piratestealer.json`:

* **Target**: `x/piratestealer/piratestealer-7z/stub` — **exit 0,
  identified: true**, variant `kit_stub_unpatched`: the `.cctor`
  ldstr-slot scan found the documented pattern @ `0x259` → token 1 →
  `"come on noob there no virus."` (Webhook default); gate IOC the
  payload URL; `stanleyisgod` noted as author-signature IOC.
* **Built-stub vector exercised**: a layout-preserving in-place patch
  of the slot on a copy of the real stub
  (`Webhook = http://1.2.3.4:8080/inject12`) → `built_sample` + IOC —
  the webhook-slot claim validated on real bytes (no shipped
  webhook-patched build exists in the corpus).
* **Builder** validated — variant `builder` (costura/Bonjour coupling
  markers).
* **Negative control**: Intersel `Stub.cs` (carries the
  `PirateStealerBTW` + hex-constant lineage shares) — **correctly
  `identified:false`** (exit 0).

## 8. Limitations & known gaps

1. **No shipped (webhook-patched) build in the corpus** — the
   webhook-slot claim is verified from both sides (kit stub default at
   the exact documented offset + builder strings), and the layout-
   preserving patch exercise, but the Mono.Cecil patch semantics were
   inferred (replace `ldstr` operand) rather than observed from a real
   builder run.
2. **Whether the builder rewrites version-info** (FileDescription
   "PirateStealer") is unknown — treated as a kit-side marker only.
3. **Lineage ceiling**: Intersel shares the injection code; a further
   derivative stripping the payload URL and namespace token would score
   support-only (lineage), not family.
4. **One-field config**: a repurposed build with a different injected
   payload URL (the repo is public) loses the w3 anchor entirely — only
   the taunt/namespace support tier remains.
5. The 9.7 KB stub is minimal — `discord_desktop_core` and Discord
   traversal paths are near-generic and deliberately not anchors.
