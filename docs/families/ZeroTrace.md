# ZeroTrace Stealer — family reference

ZeroTrace Stealer (by "zerotrace / nevertrace", `t.me/NeverTrace`,
`mentality.cloud`) ships in **two generations** in the corpus. **v5.0.0.0**
is a DevExpress builder + two stubs — Discord-webhook (`ZeroWebhook`) and
Telegram (`ZeroTelegram`) — C# with **Mono.Cecil managed-resource
patching**; the resource names are inherited from **Destiny stealer**
(`DestinyClient.Resources.webhook.txt`). **v11** ("ZeroTrace Stealer
Official", 66 MB) is a builder + **manager with a TCP listener**
("Connection Settings" / "Start Listening") — a **back-connect
stealer/RAT**: the stub carries `ip.txt`/`port.txt` config resources
(template: `127.0.0.1:9000`, byte-verified) and connects back to the
manager; a native x64 helper `ZeroTraceDLLH.dll` and a
`world-administrative-boundaries.shp` client map ship alongside. The
builder also offers an AES-256 "crypter" (any exe → `enc.bin` +
`key.txt`) and icon injection. The config is **plaintext 4-byte-length
-prefixed UTF-8 blobs in the CLR managed-resources area**, rewritten by
Cecil at build; the extractor walks the resources area directly and
recovers the v11 back-connect C2 or the v5 token/chat-id values —
verified on real template bytes.

## 1. Family overview

* **Identity:** "ZeroTrace Stealer"; v11 author `t.me/NeverTrace`
  (runs mentality.cloud); v11 stub developer "NotCoder" (PDB path
  `C:\Users\NotCoder\source\repos\ZeroTraceOfficialStub\…`); v5
  contact `t.me/ZeroTraceDeveloper`.
* **Versions covered:** v5.0.0.0 and v11 (corpus zips
  `zerotrace-stealer-5-0-0-0-zip`, `zerotrace-stealer-11-zip-001`).
* **Language/runtime:** .NET C# throughout (DevExpress UI on the v5
  builder; v11 stub is an 11 MB managed assembly); native x64
  `ZeroTraceDLLH.dll` helper (no CLR).
* **Packer:** none on stubs; the v11 builder offers an AES-256 crypter
  feature (see §3).
* **Exfil:** v5 — Discord webhook or Telegram bot; v11 — **back-connect
  TCP to the manager** (README: spread the stub, keep the panel open or
  lose logs; default listener port 8888 per README, template `9000`).
* **Lineage:** v5's resource-name scheme (`DestinyClient.Resources.
  webhook.txt`) is inherited from **Destiny stealer** — also present in
  the compiled `x/destiny-stealer` stub ⇒ lineage marker (w1). The
  `ZeroStub.exe` filename + `ZeroTrace.Stub` namespace overlap with the
  nullpoint-stealer corpus (a StormKitty derivative) — see §4.
* **Component inventory:**

| file | size | sha256 |
|---|---|---|
| v5 `ZeroTrace Stealer.exe` (builder, DevExpress, Cecil) | 44,961,280 | `e8eb4cc313bad2ac2a27311b76fb7a787a5bd3eda91144567b50b125e93d88c7` |
| v5 `Stub/ZeroStub.exe` (telegram stub template) | 252,416 | `0aa4985cde166de4a3ff6d4d9a864dd589b64ae799de1c0a97ac9333846c04d5` |
| v11 `ZeroTrace Stealer Official.exe` (builder+manager) | 66,283,520 | `e9e2a3a0864e240f7078b4142c84c7792a545a1c4a2b110ee168afca06f1be62` |
| v11 `Stub/ZeroStub.exe` (back-connect stub template) | 11,236,352 | `715bb47c2a60942db2cebe81a02e8a8e86b2e6cfc42bde9ed2f19e20b9dd4498` |
| v11 `Stub/ZeroTraceDLLH.dll` (native x64 helper) | 312,320 | `cef7e391b0c6d6870a68010c62d2b230fa867bab50a2330042c366907b0fb75b` |
| v11 `READMEEE.txt` | 1,269 | `35e4cfebdf1cedf0702a63627beed64e534539a6254bee92abbb0e517c9c85c0` |
| v5 `Source/` (Form1.cs builder source w/ Cecil Build class) + `source-codes/zerotracestealer11-zip` (Form1.cs v11 source, 145 KB) | — | — |

builder=true, stub=true, panel=true (the v11 manager).

## 2. Kit provenance

Both versions arrived in the Ultimate-Stealer-Collection batch as full
kit zips (builder + stub template + sources; v11 additionally the
native helper DLL + map shapefile). Attribution:

* v11 `READMEEE.txt`: author "zerotrace / nevertrace", `t.me/NeverTrace`
  `mentality.cloud`; tutorial: default listener port 8888, VPS IP/DNS
  field, spread instructions ("keep panel open or lose logs").
* v5 README: ZeroTrace-Stealer repo text, features, updates 3.0/4.0,
  `t.me/ZeroTraceDeveloper`, TRC20 donation wallet.
* v11 stub PDB path: `C:\Users\NotCoder\source\repos\
  ZeroTraceOfficialStub\…` — the stub developer's build path.
* v5's webhook-build resource name is Destiny-inherited (the same
  `DestinyClient.Resources.webhook.txt` appears in the compiled destiny
  stub) — i.e. v5 is a fork/derivative of the Destiny builder lineage.

No authored YARA/writeup shipped; re-derived by fresh static analysis
(W5-c sweep), with the v11 template config bytes verified by direct
parse.

## 3. Technical analysis

### Config storage — Cecil-rewritten managed resources

**v5 (source-verified, Form1.cs:157-223):** Mono.Cecil `UpdateResource`
replaces embedded managed resources in the stub assembly:

* webhook build: `DestinyClient.Resources.webhook.txt` = webhook URL;
* telegram build: `DestinyClient.Resources.{token,chatid,sleep,
  stealcookies}.txt` = bot token / chat id / "true|false" / "true|false".

The shipped v5 stub template uses the same scheme with the names
`ZeroTrace.Resources.{token,chatid,sleep,stealcookies}.txt` — **all
empty in the template** (9 zero-length blobs in the resource area
@0x3c948+).

**v11 (source Form1.cs:2983-2991 + template bytes):** resources
`ZeroTraceOfficialStub.Resources.{ip,port,inj,uac,downloadexecute}.txt`.
**Verified template values** (real bytes, resource area @11233231,
4-byte-length-prefixed UTF-8 blobs):

```
ip = "127.0.0.1"  [len 9]    port = "9000" [len 4]
inj = "0"  uac = "0"  downloadexecute = "0"
```

**v11 crypter artifacts:** BINARY resource `enc.bin` = AES-256-encrypted
exe + TEXT resource `key.txt` = the key — i.e. the key ships beside the
ciphertext (self-defeating by design; note recorded in the analysis).

### Crypto

* **Config: none** — plaintext UTF-8 resource values (verified by direct
  parse of template bytes; no decrypt needed).
* Builder's credential decryption: standard browser DPAPI/AES classes in
  the stub (v5 stub: `ZeroPrivate.Cryptography.Hashing` namespace).
* v11 crypter: AES-256 (source: `byte[] key = new byte[32]`,
  `EncryptData`) — source-derived description, not byte-verified (no
  crypter output in corpus).

## 4. YARA suite — `rules/zerotrace_suite.yar`

2 public rules, `meta.family = "ZeroTrace Stealer"`, PE-guarded.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `ZeroTrace_Suite` | 3 (high conf.) | `ZeroTraceOfficialStub.Resources.ip.txt` (v11 config set) or `ZeroTrace.Resources.chatid.txt` (v5 telegram config set) — version discriminators | PE and 1-of-2 |
| `ZeroTrace_Suite_Support` | 1 (low conf.) | 2-of-5: `ZeroTrace_Stealer` (v5 builder namespace), `NotCoder` (PDB path), `NeverTrace` (wide, author handle), `TUuLGi3DaQQ3qQK1BtHFqJToac7bShKp5v` (TRC20 donation), `DestinyClient.Resources.webhook.txt` | PE and 2-of-5 |

Anchor table (from `work/analysis/zero-trace/anchors.json`; 0 hits in 8
other family dirs except where noted):

| anchor | kind | context | weight |
|---|---|---|---|
| `ZeroTraceOfficialStub.Resources.ip.txt` (+ port/inj/uac/downloadexecute) | string | v11 stub #Strings @38582 + wide @11196373 (ldstr) | 3 |
| `ZeroTrace.Resources.chatid.txt` (+ token/sleep/stealcookies) | string | v5 stub @179588+ | 3 |
| `ZeroTrace_Stealer` / `ZeroTrace.Builder` | string | v5 builder @44945781 | 2 |
| `NotCoder` | string | PDB path @11233373 (stub) + @66090613 (builder) | 2 |
| `NeverTrace` / `mentality.cloud` / `t.me/ZeroTraceDeveloper` | wide/string/README | author handles | 2 |
| `TUuLGi3DaQQ3qQK1BtHFqJToac7bShKp5v` | string | v5 README donation wallet (TRC20/USDT) | 2 |
| `ZeroStubTelegram.exe` / `ZeroStubWebHook.exe` | string | v5 stub drop names (%APPDATA%) | 2 |
| `DestinyClient.Resources.webhook.txt` | string | v5 builder source Form1.cs:160 — **SHARED with x/destiny-stealer DestinyClientWebHook.exe** | 1 |

**Lineage notes:** no demotions are recorded for this family in
`work/demotion_log.json`. Per the suite header, the demoted anchor is
**`DestinyClient.Resources.webhook.txt`** — the Destiny-lineage resource
name that appears in the destiny family's compiled stub too; it never
identifies alone. Two further lineage facts shape this family's rule
design:

* **nullpoint overlap:** the nullpoint-stealer corpus (a StormKitty
  derivative) also ships a `Stub/ZeroStub.exe` carrying the
  `ZeroTrace.Stub` namespace — `ZeroTrace.Stub` and
  `ZeroTrace.Resources.chatid.txt` were demoted **on the nullpoint
  side** after a direct FP check against this zero-trace corpus
  (nullpoint's demotion-log entry, 8 anchors). The zero-trace suite
  avoids that collision by using the **full version-specific resource
  names** as its weight-3 discriminators (verified:
  `ZeroTrace.Resources.chatid.txt` exists only in the zero-trace v5
  stub; the nullpoint stub does not carry it).
* **FP matrix** (`work/fp_matrix.json`): `ZeroTrace_Suite` fires on both
  stub templates (v5 + v11) and `_Support` on the v11 builder — nothing
  outside the corpus. **Incoming:** the v5 `ZeroStub.exe` also fires
  `MeltStealer_Suite_Support`, `Pryntstealer_Suite_Support` and the
  generic `META_WALLET_EXTENSION_HUNT` — the v5 stub is
  StormKitty-lineage .NET material that those support rules and the
  wallet-tactics meta rule legitimately detect; the weight-3 resource
  names keep identification unambiguous.

## 5. Extractor — `toolsrc/zerotraceextractor` (binary: `extractors/ZeroTrace`)

```
Usage:   extractors/ZeroTrace <sample-path>
Output:  [ZeroTraceStealer] progress lines on stdout
         ZeroTraceStealer_extractor_output.json in the CWD, announced
         with KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also for identified:false)
         2 = usage, 1 = operational failure
```

Go (grabberkit scaffold: PE → .NET → CLR metadata; requires a managed
PE). Static only.

**Identification gate:** the version-specific resource-set markers
(`ZeroTraceOfficialStub.Resources.{ip,port,downloadexecute}.txt`,
`ZeroTrace.Resources.{chatid,token}.txt`) or the builder identities
(`ZeroTrace_Stealer`, `NotCoder`, `NeverTrace`/`mentality.cloud`). The
Destiny-lineage `webhook.txt` name alone never identifies.

**Config walk (the family's signature move):** the stubs ship with the
manifest-resource table **stripped by the Cecil rewrite**, so the
extractor maps the CLR `ResourcesDirectory` (COR20 Resources RVA/size)
and walks `[4-byte len][UTF-8 value]` runs directly — 4-byte aligned
(Cecil writes aligned slots), tolerating the empty-slot runs of the v5
template — then classifies the slots by shape:

* **v11:** locates the ip/port pair by shape (`isIPOrHost` +
  `isPort`), then `inj`/`uac`/`downloadexecute` as "0"/"1" flags; the
  C2 is emitted as an IOC (`ip:port`). Template defaults intact
  (`127.0.0.1`/`9000`) ⇒ `unbuilt_stub`; operator values ⇒
  `built_sample`.
* **v5:** token/chatid/sleep/stealcookies slots (all empty ⇒ template);
  a webhook-shaped value in a single-slot run maps to the webhook
  field.
* **v11 crypter artifacts:** Win32 RCDATA resources named `enc.bin` /
  `key.txt` are detected and recorded as `crypter_resource`.
* Builders → variant `builder`; the `NotCoder` PDB path is recorded as
  a `buildpath` component; `NeverTrace`/`mentality.cloud` and the
  template-C2 default are emitted as IOCs.

**JSON output shape** (`grabberkit.Report`): `tool, version,
input{path,size,sha256}, family, identified, variant (unbuilt_stub |
built_sample | builder), components[{type, version, detail}],
config{fields{ip, port, inj, uac, downloadexecute | token, chatid,
sleep, stealcookies}, crypter_resource, config_notes}, crypto[{scheme,
notes}], iocs{c2[], other[]}`.

## 6. IOCs

| kind | value | source |
|---|---|---|
| actor handle (v11) | `https://t.me/NeverTrace`, `https://mentality.cloud/` | v11 READMEEE.txt + builder |
| actor handle (v5) | `https://t.me/ZeroTraceDeveloper` | v5 README.md |
| donation wallet | `TUuLGi3DaQQ3qQK1BtHFqJToac7bShKp5v` (TRC20/USDT) | v5 README.md |
| default C2 (template) | `127.0.0.1:9000` (v11 stub ip/port resources) | v11 Stub/ZeroStub.exe |
| PDB author | `C:\Users\NotCoder\source\repos\ZeroTraceOfficialStub` | v11 stub PDB path |
| manager UI markers | "Connection Settings" / "Start Listening" (TCP listener) | v11 builder wide @66070513/@66056680 |
| drop names (v5) | `%APPDATA%\ZeroStubTelegram.exe` / `ZeroStubWebHook.exe` | v5 builder Form1.cs |
| crypter artifacts | RCDATA `enc.bin` (AES-256 payload) + `key.txt` (key) | v11 crypter builds |

Operator values (v5 token/chatid/webhook; v11 VPS IP/port) are
builder-supplied per build — no patched build exists in the corpus.

## 7. Validation record

From `work/validations/zero-trace.json`:

* **Target:** real corpus v11 `Stub/ZeroStub.exe` — `identified: true`,
  exit 0, built: true, variant `unbuilt_stub`: template bytes recovered
  from the CLR resources area — `ip=127.0.0.1`, `port=9000`,
  `inj/uac/downloadexecute=0`, matching the analysis exactly (Cecil
  4-byte-aligned `[len][value]` slot walk with the stripped manifest
  table handled).
* **v5 ZeroStub.exe** → `unbuilt_stub` (token/chatid/sleep/
  stealcookies slots all empty, as in the template).
* **v5 + v11 builders** → `builder` (ZeroTrace_Stealer / NotCoder /
  NeverTrace markers).
* **Built-sample paths validated on synthetic in-place-patch fixtures:**
  v11 (operator C2 `11.2.3.44:8443` → `built_sample` + C2 IOC) and v5
  (token/chatid/sleep/stealcookies → `built_sample` + TG IOCs).
* **Negative tests:** `ZeroTraceDLLH.dll` (native) and **destiny's
  `DestinyClientWebHook.exe`** (shared DestinyClient lineage name) —
  both `identified: false`, exit 0.
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No shipped (patched) build in corpus** — the template + builder
   source prove the vector, but the Cecil rewrite direction was never
   observed on a real victim sample; built-sample legs are
   fixture-validated only.
2. **`ZeroTraceDLLH.dll` not reversed** — the native x64 helper's role is
   unknown (README: "build fails without it" — likely injection/defense
   helper for the stub).
3. **v11 client protocol unanalyzed** — the stub↔manager TCP protocol
   over ip/port was not reversed (the stub is an 11 MB .NET assembly;
   timeboxed).
4. **Crypter claims source-derived** — the AES-256 `enc.bin`/`key.txt`
   scheme is described from Form1.cs, not byte-verified (no crypter
   output in corpus).
5. **Namespace collision with nullpoint:** bare `ZeroTrace.Stub`/
   `ZeroStub` names cannot discriminate; only the full version-specific
   resource names do. A future v12+ that renames the resource set would
   need new discriminators.
