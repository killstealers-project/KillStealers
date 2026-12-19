# Intersel — family reference

Intersel is a **stub-based Discord injector kit** by BanditWC
(`bandit#8773`): a C# WinForms builder gated behind **auth.gg licensing**
(app id `79248`), which compiles the victim stub **on the fly** via
`CSharpCodeProvider` after substituting the operator's Discord webhook
into an embedded `Stub.cs` template. The shipped stub kills Discord,
hex-patches the BetterDiscord asar (`api/webhooks` → `stanleyisgod`),
fetches the JS injection payload from pastebin, rewrites Discord's
`index.js`, and restarts Discord — the JS hook then exfiltrates logins,
password/email changes and credit cards to the webhook. Config storage is
a plain placeholder swap with **no crypto anywhere**; the extractor
recovers the webhook from the `#US` prefix+id literal pair of a built
stub, or dumps the whole template (placeholders, auth.gg credentials,
pastebin URL) out of the builder.

## 1. Family overview

* **Lineage:** "Intersel — a stub-based Discord injector" (README).
  Credits: **BanditWC** (`bandit#8773` in the JS payload footer). The
  builder is gated by **auth.gg** licensing
  (`OnProgramStart.Initialize("intersel", "79248",
  "l5eSecq7rYGQUuVDZpOBWYlxFGcRtrSb837", "1.0")`); vendor namespaces
  `AsteroidLLC_client` / `InterselClient_API` (AsteroidLLC = the auth.gg
  library boilerplate).
* **Language/runtime:** C# / .NET Framework 4.x. The stub is compiled at
  build time by the builder itself via `CSharpCodeProvider`
  (`/target:winexe /platform:anycpu /optimize+`).
* **Packer:** none.
* **Payload chain:** stub kills Discord → patches the BetterDiscord asar
  (hex replace `api/webhooks` → `stanleyisgod`) → downloads the JS
  injection payload from pastebin → substitutes the webhook → writes
  Discord `index.js` → restarts Discord → JS hook (login /
  password-change / email-change / credit-card exfil to the Discord
  webhook).
* **Components inventory** (under
  `work/x/source-codes/intersel-main-zip/Intersel-main/`; no shipped
  victim stub — builder output is produced on the buyer's PC):

| component | path | size | sha256 |
|---|---|---|---|
| stub template (C# source, builder resource) | `Intersel Client/Resources/Stub.cs` | 12 472 | (source) |
| builder (source) | `Intersel Client/*.cs` (Form1..4, Compiler.cs, API.cs, Program.cs, RevertStub.cs) | ~95 KB total | (source) |
| **builder (REAL built EXE)** | `Intersel Client/bin/Debug/Intersel Client.exe` | 193 536 | `381fd23e40e89026ee49badf36ed6878beb8830705ea3e82b74cbb5cee2d04e6` |
| JS injection payload | `Intersel Payload/index.js` | 18 427 | (source) |
| UI libs (shipped) | `bin/Debug/{Guna.UI2.dll, Guna.UI.dll, Anarchy.dll, Leaf.xNet.dll, Newtonsoft.Json.dll, websocket-sharp.dll, System.*.dll}` | 193 536+… | support deps |

## 2. Kit provenance

The kit arrived under
`work/x/source-codes/intersel-main-zip/Intersel-main/`
(Ultimate-Stealer-Collection provenance per the YARA suite header). It
is the leaked GitHub source ("Intersel-main") plus the developer's own
**real built builder EXE** left in `bin/Debug` — the single richest
artifact of the kit, since it embeds the entire stub template as ASCII
text and the auth.gg licensing constants in its `#US` heap. The README
carries an educational disclaimer, credits BanditWC, and references a
Discord server for distribution ("download from the discord server!");
the auth.gg app name is "intersel" — i.e. a licensed (paid-access)
product. The builder source's own third-party stack (Guna UI, Leaf.xNet,
websocket-sharp, Anarchy.dll) ships as support DLLs.

## 3. Technical analysis

### Config storage — two channels (exact)

1. **Stub template channel (builder side):** `Resources/Stub.cs` is
   embedded as a text resource in the builder EXE
   (`AsteroidLLC_client.Properties.Resources.resources`). Its `Settings`
   class (Stub.cs L12-17) holds:
   * `WebhookProtection = "https://discord.com/api/webhooks/"` —
     constant prefix
   * `Webhook = "intersel-webhook"` — the **placeholder replaced by the
     builder**
   * `Payload = "https://pastebin.com/raw/qNmtShd8"` — the JS payload
     fetch
2. **Shipped-stub channel (victim side):** builder `Form3.cs` L24-38:
   ```
   string interselinj  = Resources.Stub;
   string updtwebhook = webhookurl.Text.Replace("https://discord.com/api/webhooks/", "");
   string intinjection = interselinj.Replace("intersel-webhook", updtwebhook);
   new Compiler(intinjection, saveFile.FileName);   // CSharpCodeProvider
   ```
   ⇒ the built EXE contains the webhook as **two `ldstr` literals in
   the `#US` heap (UTF-16LE)**: `"https://discord.com/api/webhooks/"`
   plus `<id>/<token-part>`, plus the pastebin URL literal.

### Crypto

* **Config crypto: NONE** — plain placeholder swap + on-the-fly C#
  compile.
* Builder-side auth.gg session crypto (runtime-generated, not config):
  AES-CBC with SHA256(session key), session IV/salt; the API
  `EncryptService` appends `Security.Obfuscate(n)` junk from a fixed
  charset; cert pinning key `04D9F7C0C68DA3F…973135E6`.
* The stub's BetterDiscord patch is a **hex-string byte replace** (no
  crypto): `6170692f776562686f6f6b73` (`api/webhooks`) →
  `7374616e6c65796973676f64` (`stanleyisgod`).

### Verification on the real builder EXE (python, exact offsets)

`InterselStubVersion1` @`0x26900`, `intersel-webhook` @`0x269ba`
(count=1), `qNmtShd8` @`0x26a0f`, `PirateStealerBTW` @`0x283e9` (×2),
`%SCR%` @`0x28688`, `6170692f776562686f6f6b73` @`0x27311`,
`7374616e6c65796973676f64` @`0x27351`, `AsteroidLLC_client` @`0xb4dc`,
`InterselClient_API` @`0xa6b6`, and wide (`#US`) `intersel` / `79248` /
`l5eSecq7rYGQUuVDZpOBWYlxFGcRtrSb837` / `https://api.auth.gg/csharp/`.
The template channel is thereby verified end-to-end on real bytes; the
shipped-stub channel is documented from `Form3.cs`/`Compiler.cs` source
and standard ECMA-335 behavior (no shipped stub exists to test).

## 4. YARA suite — `rules/intersel_suite.yar`

Two rules, both `meta.family = "Intersel (stub-based Discord
injector)"`, dated 2026-12-15, TLP AMBER, both PE-guarded
(`uint16(0) == 0x5A4D`).

| Rule | Weight | Detects what |
|---|---|---|
| `Intersel_Suite` | 3 | MZ + any family-unique anchor |
| `Intersel_Suite_Support` | 1 | MZ + 2 of 6 supporting markers |

Anchor table (anchor → context → weight):

| anchor | context | weight |
|---|---|---|
| `InterselStubVersion1` | stub template namespace, Stub.cs L10; ASCII in the builder .resources @`0x26900`; in shipped stubs: `#Strings` heap — survives into every built stub | 3 |
| `intersel-webhook` | `Settings.Webhook` placeholder, Stub.cs L15; builder exe @`0x269ba` | 3 |
| `qNmtShd8` | pastebin payload id, Stub.cs L16; builder exe @`0x26a0f` | 3 |
| `PirateStealerBTW` | first-run marker dir, Stub.cs L195/243 + index.js | 2 |
| `AsteroidLLC_client` | builder namespace (auth.gg boilerplate) — builder-only | 2 |
| `6170692f776562686f6f6b73` | hex `api/webhooks` match string for the BetterDiscord patch | 2 |
| `7374616e6c65796973676f64` | hex `stanleyisgod` replacement | 2 |
| `Developed by bandit#8773` | JS payload embed footer (×4) | 2 |
| `%SCR%` | webhook placeholder inside the pastebin JS payload, index.js L19 | 1 |

Design rationale (from the analysis): shipped stubs are **freshly
compiled C# EXEs — no shared code bytes**, so string constants
(`#Strings` namespace + `#US` literals) are the only stable
identifiers; the builder EXE keeps the whole template as ASCII text
(easiest hit), and `InterselStubVersion1` survives into every built
stub.

**Lineage notes:** the single non-exclusive anchor is `%SCR%` — a
generic placeholder convention — confined to the weight-1 support rule
("never identify alone" per the suite header). No Intersel anchors were
demoted in `work/demotion_log.json`, and the FP matrix records **no
cross-family fires in either direction**: `Intersel_Suite` and
`Intersel_Suite_Support` fired only on the kit's own
`Intersel Client.exe`. FP spot-checks (`rg -F`, ASCII + wide) against
hazard-v2, kayzo, kematian, kry, krysa-mini (src+exe), intelix and kiev
corpora found all anchors absent. Note that the generic
Discord-injection marker set (`module.exports = require('./core.asar')`
etc.) that other suites must demote is deliberately **not** used by this
suite — the unique anchors suffice.

## 5. Extractor — `toolsrc/interselextractor/`

Go, stdlib + the shared `grabberkit` envelope (`NewPEFile` +
`CLIMetadata` for the PE/.NET/CLR gate). Contract: `argv[1]` = sample
path; `[Intersel]` progress lines; `Intersel_extractor_output.json` in
the CWD announced with `KSEXTRACT:JSONFILE:<path>`; exit 0 unless
operationally broken; static byte-level parsing only, never executed.

* **Identification gates:** PE + .NET assembly required, then
  family-specific markers only — `InterselStubVersion1`,
  `intersel-webhook`, `qNmtShd8`, `PirateStealerBTW`,
  `AsteroidLLC_client`, the BetterDiscord hex patch pair; the generic
  `%SCR%` placeholder is weight-1 and never identifies.
* **What it extracts:**
  * **Builder artifact leg:** find ASCII `InterselStubVersion1` → dump
    the ~12.5 KB embedded `Stub.cs` template text that follows (to the
    NUL resource end) → report the `intersel-webhook` placeholder
    (unpatched template), the `WebhookProtection` prefix constant and the
    pastebin payload URL; harvest the auth.gg constants (app id `79248`,
    secret, licensing API) from the wide `#US` heap.
  * **Shipped-stub leg:** parse the `#US` heap — find the UTF-16LE
    `"https://discord.com/api/webhooks/"` literal; the **adjacent `#US`
    entry** matching `[0-9A-Za-z/_-]{20,}` is the webhook id part; full
    webhook = prefix + id; also harvest the UTF-16LE
    `https://pastebin.com/raw/` literal.
* **Variant branches:** `builder` (template + licensing constants
  recovered), `built_sample`/shipped stub (webhook + payload URL
  recovered).
* **JSON output shape:** shared `grabberkit.Report` envelope — `tool,
  version, input{path,size,sha256}, family, identified, variant,
  components[], config{webhook, payload_url, webhook_prefix_const,
  authgg_id/secret…}, config_notes, crypto[], iocs{discord_webhooks[],
  gates[]…}, artifacts[], notes`.

## 6. IOCs

Hard-coded kit indicators (all live references; the kit ships a webhook
placeholder only):

| kind | value | source |
|---|---|---|
| payload-fetch URL | `https://pastebin.com/raw/qNmtShd8` | `Stub.cs` L16 (embedded in the builder exe @`0x26a0f`) |
| licensing API | `https://api.auth.gg/csharp/` | `API.cs` L62 (builder exe `#US` @`0xdca9`) |
| auth.gg application id | `79248` | `Program.cs` L17 |
| auth.gg secret | `l5eSecq7rYGQUuVDZpOBWYlxFGcRtrSb837` | `Program.cs` L17 |
| webhook prefix const | `https://discord.com/api/webhooks/` | `Stub.cs` L14 |
| actor | `bandit#8773` (BanditWC) | index.js footers + README |
| BetterDiscord patch pair | `api/webhooks` → `stanleyisgod` (hex constants) | `Stub.cs` L94-95 |

**No live webhook ships with the kit** — the placeholder is replaced at
build time; a webhook recovered from a wild built stub is the buyer's
campaign infrastructure.

## 7. Validation record

From `work/validations/intersel.json`:

* **Target:** the **real built builder EXE**
  (`…/Intersel Client/bin/Debug/Intersel Client.exe`) — exit 0,
  `identified: true` (variant `builder`, score 16): the
  `intersel-webhook` placeholder + `WebhookProtection` prefix + pastebin
  payload URL + auth.gg app id/secret/licensing API all recovered; IOC
  gates = pastebin URL + `https://api.auth.gg/csharp/`.
* **Positive control (shipped-stub channel; no shipped stub exists in
  the corpus — documented from `Form3.cs` source):** validated on a
  **synthetic fixture** — the webhook reconstructed from the `#US`
  prefix+id literal pair, pastebin URL extracted.
* **Negative controls:** Destiny WebHook stub, grabberbuilder
  `BinTrue.bin`, intelix `stub.exe`, the hannibal synthetic fixture —
  score 0, `identified:false`, exit 0.
* **Build checks:** `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No shipped victim stub in the corpus:** the `#US`
   webhook-extraction leg is documented from `Form3.cs`/`Compiler.cs`
   source and standard IL behavior, and exercised only on the synthetic
   fixture — not on a real Intersel build.
2. **Freshly compiled stubs share no code bytes:** detection of wild
   stubs rests entirely on string constants
   (`InterselStubVersion1`/`#US` literals); a buyer who renames the
   namespace and rebuilds from the template strips the last stable
   identifier.
3. **Dead UI:** Form4 ("Extras") is a `MessageBox "under development"`
   stub — features advertised there do not exist in code.
4. **Wide-only licensing constants:** `auth.gg`/`79248`/secret exist only
   as UTF-16 `#US` strings in the builder — the shipped YARA rules use
   the ASCII anchors; wide variants would be needed to target the
   licensing constants directly.
5. **Second-order payload channel:** the pastebin JS payload carries its
   own `%SCR%` webhook placeholder replaced at runtime — the pastebin
   content is live external (not fetched, static policy) and may rotate
   independently of the kit.
6. **Support DLLs not analyzed:** `Anarchy.dll` / `Leaf.xNet.dll` /
   `websocket-sharp.dll` in `bin/Debug` were not analyzed for embedded
   config — not required for the extraction vector, but a residual
   unknown for full kit triage.
