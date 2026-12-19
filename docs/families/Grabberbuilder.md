# grabberBuilder — family reference

grabberBuilder is a ~2020-era **Discord-injection token grabber builder
kit**: a C# .NET Framework 4.8 console builder (Mono.Cecil patcher,
FIGlet banner, wrapped in the public ".Beds Protector v1.4.1") plus two
unconfigured .NET 4.x stubs (`BinTrue.bin` / `BinFlase.bin`, two compiled
variants of one source differing by a boolean restart constant). The
builder rewrites a single `ldstr` operand — the C2 Discord webhook —
inside the stub's `#US` heap; the stub then injects an obfuscated JS
payload into the victim's `discord_desktop_core\index.js`. The extractor
walks the managed metadata and recovers the webhook (and the kit author's
live default webhook, which ships in the un-patched stubs) with no
decryption at all.

## 1. Family overview

* **Lineage:** classic 2020-era Discord `.asar`-injection grabber
  generation — same mechanics as the Blank-Grabber/Hawkish/Viro-era kits
  but a distinct codebase. The stub's root namespace is `nice` with
  sub-namespaces `nice.epic` (classes `epic.Injec`, `epic.Mod`), assembly
  name `nice.exe`.
* **Version covered:** unversioned single snapshot (~2020; builder
  assembly `Copyright © 2020`, GUID
  `cb84f6b2-9f75-45f8-a32c-03e25b3791d3`).
* **Language/runtime:** builder = C# .NET Framework 4.8 x86 console app
  (Colorful.Console FIGlet banner); stub = C# .NET Framework 4.x
  WinForms-capable console exe.
* **Packer/protector:** builder protected by **".Beds Protector" v1.4.1
  (public, GitHub)** — metadata stream `#Beds-Protector`, a PE section
  literally named `Bed`, and fake obfuscator attributes (`VMProtect`,
  `Reactor`, `de4fuckyou`, `BabelObfuscatorAttribute`, `CrytpoObfuscator`,
  `ObfuscatedByGoliath`, `OiCuntJollyGoodDayYeHavin______…`). The stub
  itself is NOT packed (readable metadata).
* **Components inventory** (no panel; kit ships no README):

| role | path (under `work/x/grabberbuilder/grabberbuilder-7z/`) | size | sha256 |
|---|---|---|---|
| builder | `grabberBuilder.exe` | 53 248 | `a23e5966e65c03694a97ad843bdaee0a8c125aa4542af7701ca7202d65d4fbe4` |
| stub (restart=True) | `BinTrue.bin` | 247 808 | `ad50cb7a93a906fced58855fa728f7b12c8735a1f34fad545577b29f66849731` |
| stub (restart=False) | `BinFlase.bin` | 247 808 | `2c9d86c94a41523908e0f009c71aaca90be7724440613b834ceb52802ce8d7ea` |
| dep (patcher) | `Mono.Cecil.dll` + Mdb/Pdb/Rocks | 357 376 | `96fa99d63cd84b76eb37505afc603d404e12fd5cb27e8caa1581aad97b74ae69` |
| dep | `Newtonsoft.Json.dll`, `System.*` | — | — |
| dep (banner) | `Colorful.Console.dll`, `cyberlarge.flf` (FIGlet font) | 90 624 / 3 837 | `6de7e078…` / `ba9b64f…` |

* `BinTrue.bin` vs `BinFlase.bin` differ in only 37 bytes (2-byte pairs
  at `0x88`/`0x1e188`, flag byte `0x260`: `0x17` vs `0x16`, GUID
  `0x26ec`, and a 16-byte block at `0x1e1a4`) — two compiled variants of
  one source differing by a boolean constant (the `BuildType` enum /
  restart behavior chosen at builder runtime).

## 2. Kit provenance

The kit material arrived under
`work/x/grabberbuilder/grabberbuilder-7z/` (Ultimate-Stealer-Collection
provenance per the YARA suite header). No README, no sale-thread
references and no channel credits ship with the kit — the only actor
surface is the protector credit string `.Beds Protector v1.4.1 | Public
Version @Github` (a tooling credit, not authorship) and the assembly
GUID/Copyright above. The kit is a small-time private build: every
deliverable below was re-derived by fresh static analysis of the shipped
binaries (PE/CLI metadata walks, heap reads, resource carving), since no
kit-authored logic existed. Notably, the un-patched stubs ship with the
**kit author's own live default Discord webhook** — every build made
without running the builder exfiltrates to the author (§6).

## 3. Technical analysis

### Builder ↔ stub coupling

```
grabberBuilder.exe ── Mono.Cecil: ReadAssembly → Types → Methods → Body → Instructions
                        find OpCodes.Ldstr → set_Operand(webhook) ──▶ BinTrue/BinFlase stub
stub (247 KB, ~180 KB of it JS payload) ──▶ victim:
   %localappdata%\Discord\app-1.x…\modules\discord_desktop_core\index.js
   written as `var webhookUrl = "<WEBHOOK>";` + JS payload
   (resources TextFile1/TextFile2 = nice.epic.Injec.resources / nice.epic.Mod.resources)
```

### Config storage + format (exact)

* **Location:** the stub's .NET **`#US` user-string heap** — a single
  `ldstr` operand holds the C2 webhook, at file offset **0x25A6** in
  both shipped stubs, UTF-16LE:
  `https://discord.com/api/webhooks/787688515436544021/n3meUqyN_iUu_pJQZCSqOMGDfYxG2G7ydBEauvc5jTQ_PuFdnRYzM39aiL3U3lwP-V-`
* **Format:** a single plaintext string. No other config fields exist;
  behavior flags (restart Discord, spread) are compile-time constants
  baked into the True/Flase stub variants.
* Secondary victim-side vector: the first line of the injected
  `index.js` is `var webhookUrl = "…"`.

### Crypto

**None.** The webhook is plaintext UTF-16LE in `#US`; the JS payloads are
plaintext javascript-obfuscator-style obfuscation (`\xNN` escapes +
`'a'+'b'` string splitting), which is trivially reversible. Verified by
direct byte reads of both stubs (`work/analysis/_w1c/gb_verify.py`).

### Notable behaviors (from the stub resources)

* Discord `index.js` injection with the webhook re-embedded as
  `var webhookUrl`.
* Discord start-menu `.lnk` patching and a `package.json` hijack.
* Optional `disableMfa` and **self-spread** (`process.env.spread`) in the
  injected JS — the spread DM link `https://plethora.uno/suck/cock` is
  sent through a `cors-anywhere.herokuapp.com` CORS shim.

## 4. YARA suite — `rules/grabberbuilder_suite.yar`

Two rules, both `meta.family = "grabberBuilder (Discord injection
grabber)"`, dated 2026-12-15, TLP AMBER, both PE-guarded
(`uint16(0) == 0x5A4D`).

| Rule | Weight | Detects what |
|---|---|---|
| `Grabberbuilder_Suite` | 3 | MZ + any family-unique anchor |
| `Grabberbuilder_Suite_Support` | 1 | MZ + 2 of 5 supporting/lineage markers |

Anchor table (anchor → context → weight):

| anchor | context | weight |
|---|---|---|
| `https://discord.com/api/webhooks/787688515436544021/n3meUqyN…lwP-V-` | `#US` heap default webhook (UTF-16LE); the exact `ldstr` the builder replaces | 3 |
| `https://plethora.uno/suck/cock` | self-spread URL inside the obfuscated JS payload resource | 3 |
| `const _0x72088d=function(){const _0x5316c5={` | first line of the obfuscated JS payload (ASCII in managed resources) | 3 |
| `nice.epic.Injec.resources` | `#Strings` heap resource-set name of the stub | 2 |
| `nice.epic.Mod.resources` | `#Strings` heap resource-set name of the stub | 2 |
| `removeEdShittery` | `#Strings` heap method name of the stub | 2 |
| `BuildGrabberAsync` | `#Strings` heap builder method | 2 |
| `module.exports = require('./core.asar');` | `#US` heap; injected into Discord index.js | 1 |
| `#Beds-Protector` | metadata stream name + `Bed` section of the public protector | 1 |

**Lineage notes (supporting-only anchors and why):**

* `#Beds-Protector` is **shared**: it also appears on
  `sircookie/BetterSocks.dll` and the vulturi-stealer builder
  (`VulturiBuilder.exe`) — it is a lineage marker of the *public
  protector*, not of this family, and never identifies alone. Same for
  `Jumped-Over-The-Lazy-Dog`, Beds-Protector name-mangle noise
  (builder-side).
* `module.exports = require('./core.asar');` is the **generic
  Discord-injection marker** shared across rose-, viro-, hawkish-,
  astral-stealer and intersel kits — supporting only.
* The FP matrix (`work/fp_matrix.json`) confirms the split behaves:
  `Grabberbuilder_Suite` fired on `BinTrue.bin`/`BinFlase.bin` only (the
  stubs carry the w3 anchors), `Grabberbuilder_Suite_Support` on both
  stubs *and* the builder exe (which lacks any w3 anchor — the builder
  identifies through `BuildGrabberAsync` + `#Beds-Protector` in support).
  Neither rule fired on any foreign file, and no foreign rule fired on
  the kit's three binaries. No grabberbuilder anchors were demoted in
  `work/demotion_log.json` — the two lineage-shared anchors were
  confined to the support rule at authoring time.

## 5. Extractor — `toolsrc/grabberbuilderextractor/`

Go, stdlib + the shared `grabberkit` envelope. Contract: `argv[1]` =
sample path; `[GrabberBuilder]` progress lines; JSON to the CWD
announced with `KSEXTRACT:JSONFILE:<path>`; exit 0 unless operationally
broken.

* **Identification gates (mirrors anchors.json weighting):** any
  weight-3 anchor (kit default webhook — matched both as UTF-16 `#US`
  entry and ASCII; the `plethora.uno` spread URL; the JS obfuscator seed
  line), **or** two weight-2 stub anchors (`nice.epic.*.resources`,
  `removeEdShittery`), **or** the builder anchor `BuildGrabberAsync`
  plus the shared `#Beds-Protector` marker (the Beds-faked `#Strings`
  heap is only 4 bytes, so the builder anchor is matched raw ASCII).
  `#Beds-Protector` / `module.exports … core.asar` alone never identify.
* **What it extracts:** the webhook by walking PE → CLR datadir[14] →
  COM+ metadata root (magic `0x424A5342`) → `#US` heap →
  length-prefixed UTF-16LE entries, returning the entry containing
  `discord.com/api/webhooks`; plus IOC harvesting (spread URL, kit
  default webhook comparison) from the managed resources.
* **Variant branches:** `unbuilt_stub` (author default webhook still
  present), `built_sample` (webhook differs from the kit default),
  `builder` (grabberBuilder.exe leg), `stub` (family-stub without a
  clear variant).
* **JSON output shape:** shared `grabberkit.Report` envelope — `tool,
  version, input{path,size,sha256}, family, identified, variant,
  components[], config{}, config_notes, crypto[], iocs{
  discord_webhooks[], gates[], other[]…}, artifacts[], notes`.
  Static byte-level parsing only; the sample is never executed.
* **Verified in analysis** (`work/analysis/_w1c/gb_verify.py`, real bytes
  from both stubs): both stubs yield the same author default webhook via
  the `#US` walk.

## 6. IOCs

Hard-coded / kit-default indicators recovered from the shipped material:

| kind | value | source file |
|---|---|---|
| discord-webhook (author default, live) | `https://discord.com/api/webhooks/787688515436544021/n3meUqyN_iUu_pJQZCSqOMGDfYxG2G7ydBEauvc5jTQ_PuFdnRYzM39aiL3U3lwP-V-` | `BinTrue.bin` / `BinFlase.bin` (`#US` @ `0x25A6`) |
| spread-url | `https://plethora.uno/suck/cock` (self-spread DM link) | `BinTrue.bin` JS resource |
| proxy | `https://cors-anywhere.herokuapp.com/` (CORS shim for exfil/spread requests) | `BinTrue.bin` JS resource |

The webhook is the **kit author's own endpoint** shipped as the un-patched
default: every build produced without a successful builder run — and any
lazy operator who shipped the stub as-is — exfiltrates to the author. A
webhook *different* from this default in a wild sample is operator
campaign infrastructure.

## 7. Validation record

From `work/validations/grabberbuilder.json`:

* **Target:** `work/x/grabberbuilder/grabberbuilder-7z/BinTrue.bin` —
  exit 0, `identified: true`, config recovered (webhook field), IOCs:
  the author-default Discord webhook and the `plethora.uno` spread URL.
* **Positive controls:** `BinFlase.bin` also identified (variant
  `unbuilt_stub`, same default webhook + spread URL);
  `grabberBuilder.exe` identified as `builder` via `BuildGrabberAsync` +
  `#Beds-Protector` (score 3).
* **Negative controls:** `DestinyClientWebHook.exe` and the intelix
  `stub.exe` — anchor score 0, `identified:false`, exit 0.
* **Build checks:** `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **Builder logic is inferred, not decoded:** method bodies are
   Beds-encrypted; the "replace default webhook `ldstr`" step is inferred
   from metadata identifiers (`CreateExe`, `BuildGrabberAsync`, `_Hook`,
   `Webhook`, `_Output`, `Restart`, Cecil `set_Operand` on `Ldstr`). The
   webhook *location* in the stub `#US` heap is byte-verified, so the
   inference only affects the description of the builder, not the
   extraction vector.
2. **True/Flase semantics unverified:** the exact meaning of the `0x260`
   flag byte (`0x17` vs `0x16`) is presumed to be the restart-Discord
   toggle; not confirmed.
3. **No builder output in the corpus:** only the two un-patched stubs
   shipped — the `built_sample` variant branch is exercised by design
   (webhook ≠ kit default) but has no corpus ground truth.
4. **Beds-protected builder cannot be body-scanned:** identification
   rests on `#Strings`/raw-ASCII identifiers that survived protection;
   a future Beds build that renames them would drop to the shared
   protector marker only.
5. **No cross-kit confusion expected but bounded:** the w3 anchors
   (webhook, spread URL, JS seed line) are whole-corpus unique; however a
   foreign kit that re-hosts the same JS payload verbatim (e.g. a re-use
   of the spread script) would trip the seed-line anchor — flagged as
   theoretical, zero corpus hits at validation time.
