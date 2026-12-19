# Salsa Stealer ("Salsa", Sheet RAT v2.6 plugin) — family reference

Salsa is a **plugin module** — not a standalone stealer — for the **Sheet
RAT** ecosystem: the corpus ships the plugin as a C# .NET Framework 4.8
**class library** (`Stealer3.dll` / `Stealer.dll`, ILMerge'd with
BouncyCastle, DotNetZip and a LEB128 protocol lib), built into the RAT's
plugin folder (csproj OutputPaths point at `..\..\Cleaned Sheet rat
v2.6\Plugins\` and `..\LebRecode\Binary\Plugin\`). It carries **no
embedded config**: the C2 socket, the pinned operator certificate and the
HWID are passed at runtime by the parent RAT host via
`Plugin.Run(Socket, X509Certificate2, string Hwid, byte[] Pack)`. The
plugin speaks LEB128-serialized object arrays over TLS 1.2 with
server-cert pinning (first packet `("Recovery", hwid, files)`), and
implements a very broad grab set — browsers (incl. modern v20 app-bound
key), messengers, games, ~12 VPN configs, wallets, server tools (AnyDesk,
TeamViewer, RDP, WinSCP, PuTTY, FileZilla, tunneling), screenshot, WLAN,
sysinfo, file grabber and a "PaleFileProtocol" unpacker. The extractor
identifies the plugin, inventories its modules, and reports the
protocol/constant set (the C2 itself lives in the *parent RAT host*,
absent from the corpus).

## 1. Family overview

* **Name:** "Salsa" stealer — plugin ("Stealer3.dll"/"Stealer.dll") for
  the "Sheet RAT" ecosystem; **ecosystem sibling of rage-stealer**
  (whose alternate banner is "Sheet Rat Stealer").
* **Runtime:** C# .NET Framework **4.8**, compiled as a class library
  (ILMerge'd with BouncyCastle, DotNetZip, Leb128 protocol lib).
* **Protocol:** LEB128-serialized object arrays over **SSL/TLS socket**
  (`SslStream`, TLS 1.2 = `SslProtocols 3072`) with **server-cert
  pinning** (`Plugin.X509Certificate2` equality — the RAT operator's
  cert), 4-byte length framing; first message
  `("Recovery", hwid, LEB128(files[]))`.
* **Modules:** Chromium/Gecko/Yandex browsers (+ v20 app-bound key),
  Discord/Telegram/Signal/Viber/Pidgin/WhatsApp/MAX messengers,
  Steam/Riot/Epic/BattleNet/Roblox/XBox/Ubisoft/Minecraft games, ~12 VPN
  configs (Nord/OpenVPN/Proton/SoftEther/SurfShark/WireGuard/IPVanish/
  Cisco/HideMyName), wallets, server tools (AnyDesk, TeamViewer, **Rdp**,
  WinSCP, PuTTY, FileZilla, Cloud/CyberDuck, Ngrok/NoIP/Playit
  tunneling), screenshot, WLAN, sysinfo, file grabber, and the
  "PaleFileProtocol" unpacker.
* **Actor hint:** PDB source paths `D:\bb\sources\salsa\…` (developer
  machine drive path `D:\bb`).
* **First-seen:** nothing in the kit is externally dateable; no claim.

Components inventory:

| path | size | sha256 | role |
|---|---|---|---|
| `Salsa/obj/Debug/Stealer3.dll` | 175 616 | `a4a35c9c759d5dd56cadab0cd1a18acb0bf535d40ae9c86e461019c443fb465d` | **built plugin (Debug)**, MVID `add5b745-9603-423a-…` |
| `Salsa/obj/Release/Stealer.dll` | 166 912 | `a0daeccdbe0b73fef0b1f3b303ba91621a558001fabc9c7f50db796e1e5f2f59` | built plugin (Release) |
| `Salsa/obj/Debug/Stealer3.pdb` / `obj/Release/Stealer.pdb` | 566/552 KB | — | PDBs with `D:\bb\sources\salsa\` paths |
| `Salsa/**.cs` (~100 files) | — | — | full source |
| `Salsa/packages/` (ILMerge, DotNetZip) | — | — | build deps |

## 2. Kit provenance

The kit arrived in the Ultimate-Stealer-Collection batch under
`source-codes/salsastealer-zip/` as a **source project with built
artifacts**: the full `Salsa/` source tree (~100 `.cs`), both built plugin
DLLs (Debug + Release) and their PDBs. The csproj metadata ties it to the
parent ecosystem: ProjectGuid
`{E6BE4425-AF60-430F-A2F5-56B2E0773F34}`, AssemblyName `Stealer3`,
OutputPaths `..\LebRecode\Binary\Plugin\` (Debug) and
`..\..\Cleaned Sheet rat v2.6\Plugins\` (Release). The PDBs expose the
developer workspace `D:\bb\sources\salsa\`. No README or sale thread
ships with the kit; authorship is otherwise unattributed. All KillStealers
deliverables were re-derived by fresh static analysis of the source tree
and both DLLs (heap dumps: `work/analysis/_w4a/Stealer3.dll.heaps.json`).

## 3. Technical analysis

### Config storage — none inside the plugin

The C2 socket, server certificate and HWID are passed at runtime by the
RAT host:

```csharp
Plugin.Run(Socket TcpClient, X509Certificate2 cert, string Hwid, byte[] Pack)   // Plugin.cs:26-31
```

`Client.Connect` reuses the endpoint from `tcpClient.RemoteEndPoint`
(ip:port). **Therefore the extraction target for C2 config is the RAT
host stub** (Sheet RAT / "LebRecode" build), which embeds ip/port/cert;
the plugin itself is pure functionality. Per-behavior constants (not
per-build): `https://api.country.is/` (geolocation), `Servers\Rdp\…`
output paths, wallet lists.

### Crypto

* **Transport:** TLS 1.2 via `SslStream` with custom cert validation =
  **pinning against the operator's X509Certificate2** (Client.cs:49-50,
  65-68). Payload framing: `[int32 LE length][LEB128 object array]`.
* **Browser data:** Chromium `v10/v11` → AES-GCM (12-byte nonce after
  the 3-byte prefix, 16-byte trailing tag, SimpleAes.cs); **`v20` →
  AES-GCM with `chromium.AppbKey`** (app-bound key, Crypto.cs:17-19 —
  modern Chrome support); legacy DPAPI (`0x01 0x00 0x00` prefix).
  Firefox: NSS `PK11SDR_Decrypt` + SHA1-AAD AES variant for v75+
  (Crypto.cs AAD list). Yandex: "Ya Passman Data" +
  `local_encryptor_data` SQLite meta key.
* **No config crypto to verify** — no embedded config exists, and no
  real ciphertext samples are in the corpus (the plugin operates on
  victim browser DBs at runtime); the browser-crypto claims are
  source-read only.

## 4. YARA suite — `rules/salsastealer_suite.yar`

Two rules, both PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Detects what |
|---|---|---|
| `Salsastealer_Suite` | 3 | any of: `api.country.is` (#US literal) / `Collected Discord Tokens: {0}` (#US) / `PlayitGrabber` (#Strings class) |
| `Salsastealer_Suite_Support` | 1 | `2 of them`: `CyberDuckGrabber`, `HideMyNameGrabber`, `PaleFileProtocol`, `Stealer.Salsa`, `Ya Passman Data` |

Anchor table (anchor → context → weight):

| anchor | context | weight | exclusive? |
|---|---|---|---|
| `api.country.is` | #US geolocation literal, verified in the real built DLL | 3 | yes |
| `Collected Discord Tokens: {0}` | #US Discord report header | 3 | yes |
| `PlayitGrabber` | #Strings class (tunnel grabber) | 3 | yes |
| `CyberDuckGrabber` | #Strings class | 2 | yes |
| `HideMyNameGrabber` | #Strings class (VPN grabber) | 2 | yes |
| `PaleFileProtocol` | #Strings class (LOL-file unpacker) | 2 | yes |
| `Stealer.Salsa` | root namespace | 2 (support) | **no — also in the Antarctida stub source (Stealer.Salsa.Bouncy) — Salsa-derived code shared into Antarctida** |
| `Ya Passman Data` | #US Yandex password-store marker | 1 (support) | **no — also in ToxSteal and UnixStealerV2** |
| `Leb128` | protocol lib name | 1 | weak (Mono.Cecil.Mdb.dll hits in Umbral/Melt/Titan corpora) |

**Lineage notes.** `Stealer.Salsa` is confined to the supporting rule
because Antarctida's stub source carries the namespace
(`Stealer.Salsa.Bouncy`) — Salsa code was shared into that family, so the
namespace alone identifies the *lineage*, not this plugin. `Ya Passman
Data` is the standard Yandex passman marker shared with ToxSteal and
UnixStealerV2. Cross-family hits on *our* corpus (FP matrix, recorded for
the orchestrator): both built DLLs trip the generic wallet-name meta rule
`META_WALLET_EXTENSION_HUNT` (wallet-extension lists are cross-family by
nature) and `ZtraceWeb_Suite_Support` — the latter via the shared
Yandex-decryption constant `local_encryptor_data` plus the generic
"Results" substring that Salsa's strings also contain; neither is a
Salsa-suite FP.

## 5. Extractor — `toolsrc/salsastealerextractor` (binary: `extractors/SalsaStealer`)

```
Usage:   extractors/SalsaStealer <sample-path>
Output:  [SalsaStealer] progress lines on stdout
         SalsaStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false), 1 = operational failure, 2 = usage
```

Go, stdlib + shared `grabberkit`. Identification gates (corpus-unique,
ASCII or UTF-16LE): the `#US` literals `api.country.is` and
`Collected Discord Tokens: {0}` and the `#Strings` class names
`PlayitGrabber` / `CyberDuckGrabber` / `HideMyNameGrabber` /
`PaleFileProtocol`. The `Stealer.Salsa` namespace, `Ya Passman Data` and
`Leb128` are lineage markers and never gate.

* **PE branch (built plugin):** walks `#Strings`/`#US`; inventories the
  module classes found (`RdpGrabber`, `TeamViewerGrabber`,
  `AnyDeskGrabber`, `NgrokGrabber`, `NoIPGrabber`, `PuTTY`,
  `FileZillaGrabber`, …); extracts the MVID from metadata and the PDB
  dev-path from the debug directory; reports the protocol notes
  (TLS 1.2 + cert pinning, `[int32 len][LEB128[…]]` framing,
  "Recovery" first packet) and per-behavior constants
  (`api.country.is`, `Servers\Rdp` output path). The plugin is correctly
  reported **config-less**, with ConfigNotes pointing to the parent RAT
  host (Sheet RAT v2.6 / LebRecode) as the actual C2 carrier.
* **Source branch (text):** identifies on the same class/anchor names
  (e.g. `PaleFileProtocol.cs`), reporting the source-tree form.

JSON output shape (shared grabberkit envelope): `tool, version,
input{path,size,sha256}, family, identified, variant, components[],
config{fields{geolocation_endpoint,first_packet,mvid,pdb_path,
rdp_output_path}}, config_notes, crypto[], iocs{gates[],other[]},
notes`.

## 6. IOCs

**No live C2 exists in the plugin** — the connection is inherited from
the parent RAT host; no webhooks or tokens anywhere in the corpus.

| kind | value | source |
|---|---|---|
| geolocation endpoint (kit constant) | `https://api.country.is/` | `Salsa/Target/SysInfo.cs` / Stealer3.dll `#US` |
| developer workspace hint | `D:\bb\sources\salsa\…` | PDB source paths (Debug + Release) |
| module MVID | `add5b745-9603-423a-…` (Stealer3.dll) | assembly metadata |
| protocol token | first packet `("Recovery", hwid, files)` | Client.cs |
| ecosystem pointers | OutputPaths → `Cleaned Sheet rat v2.6\Plugins\`, `LebRecode\Binary\Plugin\` | csproj |

## 7. Validation record

`work/validations/salsastealer.json` — **real-binary validation** on the
kit's built plugin DLLs (Debug + Release):

* **Target:** `Salsa/obj/Debug/Stealer3.dll`; exit 0,
  `identified: true` via `api.country.is` + the
  PlayitGrabber/CyberDuckGrabber/HideMyNameGrabber/PaleFileProtocol
  class names.
* **Config keys:** `geolocation_endpoint, first_packet, mvid, pdb_path,
  rdp_output_path` — the plugin is correctly reported as config-less
  (C2/cert/hwid runtime-supplied by the parent Sheet RAT v2.6 /
  LebRecode host via `Plugin.Run`), with TLS1.2+cert-pinning/LEB128/
  "Recovery" protocol notes.
* **Module artifacts:** MVID `add5b745-9603-423a-981d-2a8e75c56e40`
  (same GUID bytes as the analysis anchor, .NET-conventional Data4
  rendering) and the embedded PDB dev-path
  `D:\Sources\Salsa\obj\Debug\Stealer3.pdb`.
* **Source form:** identified on `PaleFileProtocol.cs`.
* **Negative controls:** rahid `og.exe` and the salsa `Plugin.cs`
  (a source file without unique markers) → exit 0,
  `identified: false`.

## 8. Limitations & known gaps

1. **The parent RAT is not in the corpus:** "Cleaned Sheet rat v2.6" /
   the "LebRecode" host — the piece that carries the ip/port, the pinned
   certificate and the hwid builder — is absent, so **no C2 can ever be
   extracted from this family's material**. The extractor explicitly
   reports the plugin as config-less rather than inventing a vector.
2. **No real ciphertext samples:** the browser-decryption chain
   (v10/v11/v20/DPAPI/NSS) is source-read only; nothing was decrypt-run
   for this family (the plugin operates on victim DBs at runtime).
3. **Wild plugin name unknown:** whether the shipped plugin in the wild
   is `Stealer3.dll` (a Debug artifact) or a merged/renamed build — both
   obj/ forms are present.
4. **v20 AppbKey assumption:** the app-bound-key path assumes Chrome
   ≥127 app-bound key handling; not verifiable statically here.
5. **Shared-namespace ceiling:** the `Stealer.Salsa` namespace also
   lives in the Antarctida stub — a Salsa-derived module without the
   grabber class names would score lineage, not SalsaStealer (support
   rule design, §4).
6. **Confidence:** analysis confidence is recorded MEDIUM overall (high
   for detection anchors, limited for config — by the plugin
   architecture itself).
