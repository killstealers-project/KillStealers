# SirCookie (Roblox .ROBLOSECURITY cookie stealer) — family reference

SirCookie is a **Roblox `.ROBLOSECURITY` cookie stealer** that hijacks the
Roblox player launcher: the stub impersonates
`RobloxPlayerLauncher.exe` (original renamed to `Launcher.exe`, an ASCII
`Infected` marker appended at EOF), performs the Roblox auth-ticket →
cookie negotiation (`RBXAuthenticationNegotiation`,
`Login/Negotiate.ashx`), and exfiltrates Username/IP/Cookie to a Discord
webhook posting as username "SirCookie". The corpus copy is the cracked
**"SirCookie NULLED | Made by ClickBait Cracked by TrustCode"** edition —
the builder (`SirTrust.exe`, C# WinForms + Bunifu/Newtonsoft) embeds the
*complete stub source* as a single ~8 KB `ldstr` in its `#US` heap and
**CodeDom-compiles it at runtime** after substituting the operator's
webhook for the `CustomHook` (player variant) / `DISCORD_WEBHOOK`
(studio variant) placeholders. Config is exactly **one field** (the
webhook), plaintext everywhere; the extractor recovers it from a built
stub's `#US` heap, the embedded source + placeholders from the builder,
and flags hijacked launchers by the EOF marker.

## 1. Family overview

* **Family / type:** Roblox `.ROBLOSECURITY` cookie stealer with
  **launcher hijack persistence**:
  * player variant — hijacks
    `%localappdata%\Roblox\Versions\<ver>\RobloxPlayerLauncher.exe`
    (original → `Launcher.exe`, self copied to the launcher name, ASCII
    marker **`Infected`** appended at EOF via seek `fs.Length + 1`);
  * studio variant — `RobloxStudioLauncherBeta.exe` ↔
    `StudioLauncher.exe`.
* **Edition / actors:** original author **ClickBait**; this corpus copy
  is the **"NULLED … Cracked by TrustCode"** edition (builder
  `SirTrust.exe`); "Credit to **Moltres**" for the cookie-browser UI.
* **Language / runtime:** C# .NET WinForms; stub compiled at runtime via
  **CodeDom** (references Microsoft.VisualBasic/System/System.Core/
  System.Data/System.Management/System.Windows.Forms/System.Xml/
  System.Xml.Linq/System.Net; `/optimize /target:winexe`).
* **Packer:** builder unprotected; a bundled helper `BetterSocks.dll`
  is **Beds-Protector-wrapped** (obfuscated; HWID-related strings —
  likely licensing/anti-debug of the null).
* **Config:** exactly one field — the Discord webhook URL. Webhook
  validated in the builder UI ("ERROR: Invalid webhook!"), substituted
  into the embedded source, then compiled → output `SirCookieStub.exe`
  ("Compiled stub successfully! Saved to …").
* **Exfil:** Discord webhook POST with username `SirCookie`, content =
  `Username/IP/Cookie`; IP via `http://api.ipify.org`.
* **First-seen:** nothing in the kit is externally dateable; no claim.

Components inventory (`sircookie-7z/`):

| role | path | size | sha256 |
|---|---|---|---|
| builder (null edition) | `SirTrust.exe` | 180 736 | `142cab442dbe13768bab17523a30158a873a98f42c462a36840afe00b601f404` |
| protected helper | `BetterSocks.dll` (Beds-Protector) | 258 048 | `8cc7d0fda7fa11d64fac3b8efd86852e680e4c89ff5ac27bd3ea0a9390a77972` |
| deps | `Bunifu_UI_v1.5.3.dll`, `Newtonsoft.Json.dll` | 330 752 / 652 288 | `76e1d3ec…` / `6cc0cbcd…` |
| clean reference binary | `RobloxPlayerLauncher.exe` (signed, native, Authenticode dir present) | 822 328 | `ffeeba0ecbe5093bb52d0e037eac8e94f44a68add6c492388e6b7414f2d28588` |

The **complete stub source is embedded as a single `ldstr` in the
builder** (#US[53], ~12 150 chars of C# source — `namespace SirCookie {
class Program … }`); the builder CodeDom-compiles it after substituting
the webhook.

## 2. Kit provenance

The kit arrived in the Ultimate-Stealer-Collection batch under
`sircookie/sircookie-7z/`. This is a **cracked ("nulled") edition** of a
paid tool: original by ClickBait, crack by TrustCode, UI credit to
Moltres. The bundled clean, signed `RobloxPlayerLauncher.exe` is
(probably, §8) the restore reference for the builder's "Fix (If ran
stub)" button. All KillStealers deliverables were re-derived by fresh
static analysis of the builder; the full stub source was read
byte-level from the embedded `ldstr`, so the hijack/marker logic is
source-verified directly.

## 3. Technical analysis

### Config storage (byte-verified from the embedded source)

* **Config = one field: the Discord webhook URL.** In the embedded
  source the stub calls `SendDiscordWebHook("CustomHook", …)` (player
  variant) and `SendDiscordWebHook("DISCORD_WEBHOOK", …)` (studio
  variant). The builder takes the operator's webhook (UI `webHookBox`,
  validated), substitutes it for those placeholders, and compiles.
* **In the built stub the webhook is a plaintext `ldstr` in the `#US`
  heap** — no other config exists (no options; the stub is fully
  hardcoded).

### Crypto

**None.** Webhook, markers and hijack logic are all plaintext
(byte-read of all strings); no decrypt-run needed.

### Steal chain (from the embedded source)

1. Sniff the Roblox process arguments for the `gameinfo:` auth ticket.
2. Exchange the ticket for the session cookie at
   `https://www.roblox.com/Login/Negotiate.ashx?suggest=<ticket>`
   (header `RBXAuthenticationNegotiation`) — yields `.ROBLOSECURITY`.
3. POST to the Discord webhook: username `SirCookie`, content
   `Username/IP/Cookie` (IP via `http://api.ipify.org`).
4. Launcher hijack persistence (§1); Roblox version discovery via
   `http://setup.roblox.com/version`.

## 4. YARA suite — `rules/sircookie_suite.yar`

Two rules, both PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Detects what |
|---|---|---|
| `Sircookie_Suite` | 3 | any of (wide): the nulled-edition title / `RBXAuthenticationNegotiation` / the spaced `RobloxStudio/0. 275. 0. 101727` UA |
| `Sircookie_Suite_Support` | 1 | `2 of them` (wide): `SirCookieStub.exe`, `Nom Nom Nom! :)`, `Negotiate.ashx?suggest=`, `Credit to Moltres`, `Infected` |

Anchor table (anchor → context → weight):

| anchor | context | weight | exclusive? |
|---|---|---|---|
| `SirCookie NULLED \| Made by ClickBait Cracked by TrustCode` | builder window title | 3 | yes |
| `RBXAuthenticationNegotiation` | HTTP header in the auth-ticket negotiation | 3 | yes (rare header name) |
| `RobloxStudio/0. 275. 0. 101727` | spoofed UA with odd spaces in the version | 3 | yes |
| `SirCookieStub.exe` | builder output name | 2 | yes |
| `Nom Nom Nom! :)` | cookie-browser UI string | 2 | yes |
| `Negotiate.ashx?suggest=` | Roblox auth endpoint in stub source | 2 | yes (in the `.ROBLOSECURITY` combo) |
| `Credit to Moltres` | credit line | 2 | yes |
| `.ROBLOSECURITY` | the stolen cookie name | 2 | **Roblox-generic — other Roblox kits could share; use only in the combo** |
| `Infected` | EOF marker appended to the hijacked launcher | 1 (support) | **no — generic word; only meaningful in a Roblox-path context** |

**Lineage notes.** The only demoted anchors are genericity demotions, not
cross-family fires: `Infected` is a plain English word (weight 1,
support-only, requires Roblox context) and `.ROBLOSECURITY` is the
Roblox cookie name shared by any Roblox-capable stealer — it only counts
combined with `Negotiate.ashx`. The FP matrix records **no cross-family
fires at all** for this suite: `SirTrust.exe` is hit by its own two
rules only, and no foreign suite fires anywhere on the SirCookie corpus
(the bundled clean, signed `RobloxPlayerLauncher.exe` correctly scores
nothing). No demotion-log entry exists for this family.

## 5. Extractor — `toolsrc/sircookieextractor` (binary: `extractors/SirCookie`)

```
Usage:   extractors/SirCookie <sample-path>
Output:  [SirCookie] progress lines on stdout
         SirCookie_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false), 1 = operational failure, 2 = usage
```

Go, stdlib + shared `grabberkit`. Identification gate (family-specific
markers only): a weight-3 anchor (title / `RBXAuthenticationNegotiation`
/ spaced UA — wide), or a w2 combo — with weak markers alone rejected
("weak marker without Roblox context"). Then:

* **Builder form:** walks the `#US` heap; recovers the **complete
  embedded CodeDom stub source** (the `namespace SirCookie` `ldstr`),
  extracts both webhook placeholders (`CustomHook` player variant +
  `DISCORD_WEBHOOK` studio variant), and confirms the builder UI
  (webhook validation string).
* **Built stub form:** the webhook is a plaintext `ldstr` — matched via
  the Discord-webhook shape and reported as the config field + IOC.
* **Victim-side form:** a file ending with the `Infected` marker (after
  the 0x00 gap) is flagged as a **hijacked launcher** (the real launcher
  is the sibling `Launcher.exe`).

JSON output shape (shared grabberkit envelope): `tool, version,
input{path,size,sha256}, family, identified, variant
(builder | built_stub | hijacked_launcher), components[]
{builder_ui, embedded_stub_source}, config{fields{webhook},
webhook_placeholders[]}, crypto[], iocs{discord_webhooks[],gates[]},
notes`.

## 6. IOCs

**No live webhook exists in the corpus** (placeholder only — the builder
is unbuilt). Hardcoded kit constants:

| kind | value | source |
|---|---|---|
| Roblox auth API | `https://www.roblox.com/Login/Negotiate.ashx?suggest=<ticket>` | embedded stub source |
| Roblox version API | `http://setup.roblox.com/version` | embedded stub source |
| IP lookup | `http://api.ipify.org` | embedded source / BetterSocks.dll |
| webhook POST shape | username `SirCookie`, content `Username/IP/Cookie` | embedded stub source |
| exfil content source | `gameinfo:` argument sniffing of the Roblox process | embedded stub source |
| hijack marker | ASCII `Infected` at EOF of the hijacked launcher | embedded stub source |
| builder output | `SirCookieStub.exe` | builder #US[57] |

Per-build value (operator-controlled): the single `webhook` field.

## 7. Validation record

`work/validations/sircookie.json` — real-binary validation on the
builder; `go build` + `go vet` clean:

* **Target:** `sircookie-7z/SirTrust.exe`; exit 0, `identified: true`
  (via the nulled-edition title + `RBXAuthenticationNegotiation` + the
  spaced RobloxStudio UA).
* **Config keys:** `fields`, `webhook_placeholders` — the complete
  12 150-char CodeDom stub source recovered from `#US[53]` with both
  webhook placeholders (`CustomHook` player + `DISCORD_WEBHOOK` studio)
  and the Roblox endpoints as IOCs.
* **Fixture legs (built-stub + hijacked-launcher paths):** validated on
  synthetic fixtures under `work/fix/sircookie/` — the built-stub
  webhook-`ldstr` extraction and the `Infected` EOF-marker detection
  (after the 0x00 gap) both exercised (source-verified only in the
  analysis, since no built stub ships in the corpus).
* **Negative controls:** the clean signed
  `RobloxPlayerLauncher.exe` and `AntarctidaStub.exe` → `identified:
  false`, exit 0.

## 8. Limitations & known gaps

1. **No built stub in the corpus:** the webhook-`ldstr` extraction is
   source-verified only — validated on a synthetic fixture, never on a
   real shipped `SirCookieStub.exe`.
2. **`BetterSocks.dll` internals unrecovered:** Beds-Protector-wrapped;
   assumed licensing/anti-debug for the original paid tool (digit-words
   + `win32_processor/processorID` suggest HWID licensing) — its actual
   function is unverified.
3. **"Fix" button relationship inferred:** the bundled clean signed
   `RobloxPlayerLauncher.exe` is *probably* the restore reference for
   the builder's "Fix (If ran stub)" button — not proven.
4. **Generic-marker ceiling:** `Infected` and `.ROBLOSECURITY` can
   never identify alone; a SirCookie build stripped of all SirCookie
   branding would be classified as a Roblox cookie stealer, not
   SirCookie — by design.
5. **Cracked-edition coverage only:** anchors target the ClickBait/
   TrustCode null; other SirCookie editions (original paid builds, other
   cracks) may carry different builder titles but should still hit the
   w3 Roblox-negotiation/UA anchors.
