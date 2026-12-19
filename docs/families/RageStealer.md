# Rage Stealer (a.k.a. "RAGE", alt banner "Sheet Rat Stealer") — family reference

Rage Stealer is a **plugin-style** .NET 4.0 credential stealer whose stub
is shipped in this corpus only as decompiled source (ILSpy output, 186
`.cs` files). It is not a self-contained builder kit: the entry point is
`Plugin.Run(string IP, string Hwid, string Pack)` — invoked by an external
loader that supplies the C2 at runtime — after which the plugin connects
by **raw TCP** to `host:port`, speaks a length-prefixed gzip-framed
protocol (first frame `"StartRecovery<@>" + hwid`), and uploads a zip of
the loot. The loot/report layout (Counter/`GetLValue`, emoji-markdown
`Info.txt`, Browsers/Wallets/Messenger/Grabber dirs) is shared
StormKitty/Stealerium-lineage, but the raw-TCP plugin transport and
`StartRecovery<@>` framing are unique to this family. The extractor
recovers the C2 `ip:port` + hwid from `#US` heap literals (or source), the
protocol shape, and the assembly Guid.

## 1. Family overview

* **Name:** "Rage Stealer" — ASCII banner `RAGE` plus a shark ASCII-art
  block (Rage.cs:208); alternate banner string `Sheet Rat Stealer`
  (Rage.cs:208, `water:false` branch) — a hint at the original/base kit
  name.
* **Language / runtime:** C#, **net40**, WinForms-style project
  (`Microsoft.NET.Sdk.WindowsDesktop`, `UseWindowsForms=True`,
  LangVersion 14). Corpus = decompiled stub source (ILSpy
  `//IL_xxxx` comments throughout); no builder, no panel, no compiled PE.
* **Architecture:** plugin stealer. `Plugin.Run(IP, Hwid, Pack)` invoked by
  an external loader; coordinates stored in statics `Plugin.host`
  (`"ip:port"`) and `Plugin.hwid`; `Client.cs:84` splits on `':'`.
* **Transport:** raw TCP to `host:port`; frames = 4-byte little-endian
  uncompressed-length prefix + gzip payload, chunked at 5000 bytes;
  first client message `"StartRecovery<@>" + hwid`; error frames prefixed
  `Error<@>Stealer: ` (Client.cs:147); loot = unpassworded zip of
  `%TEMP%\<random>` dir.
* **Lineage:** report/loot layout shared with the **StormKitty/Stealerium
  lineage** (PryntStealer, Stealerium v1/v2 and Phantom in this corpus all
  carry the same Counter/GetLValue code); the TCP-plugin transport +
  `StartRecovery<@>` framing is family-unique (0 corpus hits elsewhere).
* **Modules:** Chromium/Edge/Firefox creds+cards+cookies+autofill+history,
  Discord tokens, Pidgin/Outlook/Telegram/Skype/Element/Signal/Tox/ICQ,
  Steam/Uplay/BattleNet/Minecraft, wallet files, FileZilla, VPN configs
  (Proton/Open/Nord), file grabber, system info.
* **First-seen:** nothing in the kit is externally dateable; no claim.

Components inventory (under `Rage-Stealer/`, 1.6 MB total):

| component | path | size | sha256 | role |
|---|---|---|---|---|
| plugin entry | `Plugin/Plugin.cs` | 23 L | `c6aa72a01aa49dd2f6588c797010a99494a088a94517536f7917e514846d2eae` | `Run(IP, Hwid, Pack)` entry |
| TCP client | `Plugin/Client.cs` | 187 L | `5baf86d70c0a5e926c4ca175f832fbef86236e2851f71614f8b83115e6b20ecd` | TCP client, gzip frames |
| orchestration | `RageStealer.Target/Rage.cs` | 216 L | `9ded7eb4e7eb7aeb4e1f16690c80066679068512d5f2e5678f97c675c791349a` | module orchestration + banner |
| assembly info | `Properties/AssemblyInfo.cs` | — | `cc6a5d83cc3d445a7b28063e26c50496171953dc93586d761e64d3702a9cd0aa` | AssemblyName `Stealer`, **Guid `e178e007-d57b-40f4-b4bb-ea39e1394927`** |
| grabber knobs | `RageStealer.Helper/Config.cs` | 31 L | — | `FileSizeLimit 5120`, `GrabberSizeLimit 26214400`, file-type lists (Config.cs:7-29) |
| zip vendored | `Ionic.Zip/Ionic.Zlib/Ionic.BZip2` | — | — | unpassworded loot archive, BestCompression |

## 2. Kit provenance

The material arrived in the Ultimate-Stealer-Collection batch under
`source-codes/rage-stealer-zip/` as a **decompiled source tree only** —
no README, no sale thread, no credits, no builder, no panel, no compiled
PE. The alternate banner `Sheet Rat Stealer` is the only authorship hint
(base-kit credit). The StormKitty-lineage report code implies the kit was
built on the same public base as PryntStealer/Stealerium/Phantom.

All KillStealers deliverables were re-derived by fresh static analysis of
the decompiled tree; because the corpus has no shipped binary, config and
crypto claims are **source-verified only** (analysis confidence recorded as
MEDIUM for exactly this reason).

## 3. Technical analysis

### Config storage — none inside the assembly

There is **no stored config** in the plugin: C2 coordinates arrive as
**method arguments** `Plugin.Run(IP, Hwid, Pack)` (Plugin.cs:11-15) and
are stored in statics `Plugin.host` (`"ip:port"`), `Plugin.hwid`
(`Client.cs:84` splits on `':'`). In a shipped/self-contained build the
caller's `ldstr` constants land in the **#US metadata heap** (IP string,
hwid string) — the extraction target is the `#US` literals adjacent to
the `Plugin.Run` call.

Compiled-in behavior knobs (not per-build): `Config.FileSizeLimit = 5120`,
`Config.GrabberSizeLimit = 26214400`, grabber extension lists
(Config.cs:7-29). The third `Pack` argument of `Plugin.Run` is unused in
the decompiled code (dead parameter — probably a loader-protocol
leftover).

### Transport framing (not encryption)

`Compress()` = 4-byte little-endian uncompressed-length prefix +
`GZipStream` payload (Client.cs:49-67), chunked at 5000 bytes; wire shape:

```
frame = [int32 LE length][gzip data]
first client message (decompressed) = "StartRecovery<@>" + hwid
error frames = "Error<@>Stealer: " + message
```

No config crypto anywhere; loot zip is unpassworded (Ionic.Zip,
BestCompression).

### Victim-side browser crypto (standard, source-verified only)

Chromium v80+ master key via DPAPI (`Crypto.cs` GetMasterKey, Local State
`os_crypt.encrypted_key`), AES-GCM via BCrypt CNG (`CbCrypt.cs`
AuthenticatedCipherModeInfo + `CAesGcm.cs`), `v10/v11` prefix dispatch
(Crypto.cs:186,208); Firefox via the NSS `NSSBase64_DecodeBuffer` path
(`Nss3.cs`). Not verified by real-byte decryption — no shipped binary in
corpus.

## 4. YARA suite — `rules/ragestealer_suite.yar`

Two rules, both PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Detects what |
|---|---|---|
| `RageStealer_Suite` | 3 | any of: `StartRecovery<@>` (TCP protocol token) / `Sheet Rat Stealer` (alt banner) / `\| \|_/ /__ \|_|_` (RAGE ASCII banner line) |
| `RageStealer_Suite_Support` | 1 | corroborating markers, `2 of them`: `RageStealer` namespace, `Error<@>Stealer: ` error prefix, assembly Guid, `GetLValue` |

Anchor table (anchor → context → weight):

| anchor | context | weight | exclusive? |
|---|---|---|---|
| `StartRecovery<@>` | TCP greeting, Client.cs:96 | 3 | yes (0 corpus FP) |
| `Sheet Rat Stealer` | alternate banner, Rage.cs:208 | 3 | yes |
| `\| \|_/ /__ \|_|_ ` | RAGE ASCII banner line, Rage.cs:208 | 3 | yes |
| `RageStealer` | root namespace (#Strings heap of a shipped PE) | 2 | yes |
| `Error<@>Stealer: ` | error frame prefix, Client.cs:147 | 2 | yes |
| `e178e007-d57b-40f4-b4bb-ea39e1394927` | assembly Guid, AssemblyInfo.cs:20 | 2 | yes |
| `GetLValue` | Counter report formatter, Counter.cs | 1 (support) | **no — StormKitty/Stealerium lineage (PryntStealer, Stealerium v1/v2, Phantom)** |

**Lineage notes (why `GetLValue` is support-only).** The
Counter/`GetLValue` emoji report style is the classic StormKitty-lineage
report formatter, present in PryntStealer, Stealerium v1/v2 and the
Phantom corpus — it identifies a *lineage cluster*, never this family.
It therefore lives only in the weight-1 supporting rule (`2 of them`
gate). Identification rests exclusively on the family-unique protocol and
banner strings. The FP matrix records no Rage-suite hits anywhere outside
this corpus.

Cross-family hits on *our* corpus (other suites firing on our samples,
recorded for the orchestrator): the generic wallet-name meta rule
`REDLINE_WALLET_PARSER_CONFIG` fires on
`Rage-Stealer/RageStealer.Target.Crypto/Crypto.cs` — wallet target lists
are cross-family by nature and never used by this suite.

## 5. Extractor — `toolsrc/ragestealerextractor` (binary: `extractors/RageStealer`)

```
Usage:   extractors/RageStealer <sample-path>
Output:  [RageStealer] progress lines on stdout
         RageStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false), 1 = operational failure, 2 = usage
```

Go, stdlib + shared `grabberkit` (PE/CLI walker, report envelope).
Identification gates: the unique markers
(`StartRecovery<@>`, `Sheet Rat Stealer`, the banner line,
`Error<@>Stealer: `, assembly Guid — ASCII or UTF-16LE), or a .NET
assembly whose `#Strings` heap carries the `RageStealer` namespace
together with a `StartRecovery` literal. The lineage-shared
`GetLValue` is never a gate.

* **PE branch (shipped .NET build):** walks `#Strings`/`#US`; scans `#US`
  (UTF-16LE, length-prefixed) for `^\d{1,3}(\.\d{1,3}){3}:\d{2,5}$` →
  `c2_host` (also tolerates `host:port` DNS form), the neighboring short
  literal → `hwid`, the Guid from metadata. Reports the TCP protocol shape
  as a config field.
* **Source branch (text):** identifies on the protocol token / banner /
  Guid; parses `AssemblyInfo.cs` for the Guid, `Config.cs`-style int knobs
  (`public static int <name> = <value>;`), any `ip:port` literals; records
  the protocol fields.

JSON output shape (shared grabberkit envelope): `tool, version,
input{path,size,sha256}, family, identified, variant, components[],
config{fields{c2_host,hwid,assembly_guid,tcp_protocol,…}}, crypto[],
iocs{other[]}, notes`. The transport (gzip framing) is reported as
protocol info, not crypto.

## 6. IOCs

**No live IOCs exist** — no C2 IP, webhook or token literals anywhere in
the kit (all runtime-supplied by the missing loader). Static hunt
markers:

| marker | value | source file |
|---|---|---|
| TCP protocol token | `StartRecovery<@>` | `Plugin/Client.cs:96` |
| error frame prefix | `Error<@>Stealer: ` | `Plugin/Client.cs:147` |
| banners | `RAGE` + shark ASCII art; `Sheet Rat Stealer` | `RageStealer.Target/Rage.cs:208` |
| assembly Guid | `e178e007-d57b-40f4-b4bb-ea39e1394927` | `Properties/AssemblyInfo.cs:20` |
| loot archive | unpassworded zip (`%TEMP%\<random>` staging) | `RageStealer.Target/Rage.cs` |

## 7. Validation record

`work/validations/rage-stealer.json`:

* **Target:** the decompiled source
  (`source-codes/rage-stealer-zip/Rage-Stealer/Plugin/Client.cs`);
  exit 0, `identified: true`, config key `tcp_protocol`.
* **Cross-file coverage:** `AssemblyInfo.cs` → assembly Guid
  `e178e007-d57b-40f4-b4bb-ea39e1394927` recovered; `Rage.cs` →
  `Sheet Rat Stealer` banner.
* **PE `#US` path (synthetic fixture):** a synthetic .NET fixture carried
  the `Plugin.Run` vector — `c2_host 185.243.115.84:5555` + hwid
  recovered from `#US`, Guid from `#Strings`. (The `185.243.115.84:5555`
  value is the fixture's test IOC, **not** a real campaign C2.)
* **Correct negative inside the family:** knobs-only `Config.cs` (a
  namespace file without unique markers) correctly **not** identified.
* **Negative control:** unrelated file → exit 0, `identified: false`.

## 8. Limitations & known gaps

1. **No shipped binary in corpus:** every config/crypto claim is
   source-derived; the `Plugin.Run` → `#US` extraction vector is verified
   only on a synthetic fixture, never on a real Rage build. Analysis
   confidence is recorded MEDIUM for this reason.
2. **The real C2 lives in the missing loader/panel:** this kit ships only
   the plugin half; the loader that calls `Plugin.Run(IP,…)` and the
   receiving panel are absent, so no campaign infrastructure can be
   recovered from this material.
3. **Namespace renames unknown:** the corpus is a decompile that may
   preserve the original `RageStealer` namespace, or the shipped variant
   may be renamed/recompiled — namespace anchors could miss real builds
   (banner/protocol strings are the stronger gates).
4. **`Pack` argument is dead code** in the decompiled source — loader
   protocol leftover; its semantics are unrecoverable.
5. **Lineage ceiling:** a build stripped of the Rage banner/protocol
   strings but keeping the StormKitty report style scores
   StormKitty-lineage, not RageStealer, by design.
6. **Browser-decryption chain unverified on real bytes:** DPAPI/AES-GCM/
   NSS claims are from source only (§3).
