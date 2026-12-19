# NullpointStealer — family reference

NullpointStealer ("Nullpoint-Stealer", stub self-branded **"ZeroTrace
Stealer"**) is a **.NET Framework builder-kit** distributed as a GitHub
"leaked source" project ("educational purposes" README, actor contact
`https://t.me/PolarisD3V`). The builder is WinForms + DevExpress +
Mono.Cecil (`Nullpoint Stealer.exe`, 102 MB with the DevExpress runtime,
namespace token `Stealerium.Builder`); it injects the operator config into
the `ZeroStub.exe` stub as **raw UTF-8 managed resources** (`ip`, `port`,
`inj`). The stub connects to the operator IP:port over TCP and uploads
AES+HMAC-encrypted zipped logs; its metadata is obfuscated (no `#US`, faked
table mask) the same way as Destiny's stubs. Lineage: Nullpoint ← Destiny ←
Stealerium (identical `ModifyAndSaveAssembly`/`UpdateResource` code;
commented-out `DestinyClientObf.exe`; `ZeroTrace.Stub.Target.*` mirrors
`DestinyClient.Stub.Target.*`). The extractor recovers the ip/port/inj/hwid
config slots from the stub's resources (Cecil-injected or template blob) and
the builder's injection slots.

## 1. Family overview

* **Lineage**: Destiny-Stealer fork (itself a Stealerium derivative). The
  `Stealerium.Builder` namespace token is shared with the Stealerium/
  Destiny family corpus and is support-tier only (§4).
* **Versions covered**: the single shipped generation (one builder, one
  stub); no version strings beyond the About text.
* **Language/runtime**: builder = .NET Framework WinForms + DevExpress +
  Mono.Cecil; stub = obfuscated C# .NET (unnamed metadata obfuscator —
  no `#US` heap, faked table Valid mask).
* **Packer**: none beyond the .NET obfuscator on the stub.
* **Config**: 4 string slots — `ip` (IPv4/DNS), `port` (decimal), `inj`
  (injection target, `"NOTHING"` = disabled), `hwid` (4th slot; writer
  unknown — not the builder).
* **Components inventory** (corpus `x/nullpoint-stealer/
  nullpoint-stealer-zip/Nullpoint Stealer/`):

| component | path | size | sha256 |
|---|---|---|---|
| Builder | `Nullpoint Stealer.exe` | 102 265 344 | `0d7e0eb4c02e0209745a7f1391f6ad6531c34e20a2494da8ffdc020510524e74` |
| Stub (template) | `Stub/ZeroStub.exe` | 283 648 | `ffdd7cb1041469fa1ecbd3d0c599abc0619fee3e0d857c30883e539a0d380b45` |
| Builder source | `x/source-codes/nullpoint-stealer-main-zip/Nullpoint-Stealer-main/` (`Form1.cs` 4 051 lines, README.md) | — | — |
| Builder runtime | `Nullpoint Stealer.exe.config` | — | — |

No panel ships in the corpus (README: "Nullpoint Stealer Designed To Steal
Everything, And Send To Nullpoint Panel." — the panel is not included).

## 2. Kit provenance

Ultimate-Stealer-Collection entry in two parts: the binary kit
(builder + template stub, 102 MB) and the GitHub-style source leak
(`Nullpoint-Stealer-main`, "leaked source" framing). Actor contact
`t.me/PolarisD3V` (README). Brand assets `nullico1..4.png`, `nullico.ico`
in the source Resources/. No authored YARA/writeup/extractor — everything
re-derived by fresh static analysis (ECMA-335 walks + raw resource reads),
with a direct FP check against the zero-trace family corpus (§4). The
commented-out `DestinyClientObf.exe` path (`Form1.cs` L3800–3821) and the
`@DestinyDeveloper` builder IOC prove the Destiny fork lineage.

## 3. Technical analysis

### Builder ↔ stub coupling (Cecil raw-resource injection)

`Form1.cs` `Stealerium.Builder.Build.UpdateIPAndPort` (L3790–3797):

* `UpdateResource("ZeroTrace.Resources.ip.txt", newIP)` — C2 address
* `UpdateResource("ZeroTrace.Resources.port.txt", newPort)` — TCP port
* `UpdateResource("ZeroTrace.Resources.inj.txt", injValue)` — injection
  target, hard-coded `"NOTHING"` in the build button → injection disabled

Builder call `ModifyAndSaveAssembly(textEdit3.Text, textEdit4.Text,
"NOTHING", "Build.exe")` (L1715): Mono.Cecil EmbeddedResource
remove+re-add, raw UTF-8 bytes — **mechanically identical to Destiny
Stealer**. Output name `Build.exe`.

Verified in the shipped stub (`ZeroStub.exe`, `#Strings` heap, ASCII):
`ZeroTrace.Resources.inj.txt` @ `0x32014`, `…ip.txt` @ `0x32030`,
`…port.txt` @ `0x3204b`, `…hwid.txt` @ `0x3204b+` (4th slot — the builder
does **not** write it; probably stub-internal, writer unknown).

### Template defaults (binary-verified)

`ZeroTrace.Properties.Resources.resources` — BEEFCACE blob at file offset
`0x1d9fc` in `ZeroStub.exe`: UTF-16 names `hwid, inj, ip, port` with ASCII
values `ip = "127.0.0.1"` (@ `0x1db05`) and `port = "9000"` (@ `0x1db10`),
repeated in the v1 data section (`0x1db1c`/`0x1db29`). This is the
unconfigured template; a built stub gets its values from the
Cecil-injected raw resources.

### Crypto

| layer | algorithm | key material |
|---|---|---|
| config injection | **none** — plaintext UTF-8 | n/a (template values readable in clear) |
| stub report encryption | `RijndaelManaged` / `AesManaged`, `BCRYPT_AES_ALGORITHM`, HMACSHA1/HMACSHA256, SHA1Managed (tokens) | **not statically recoverable** — no `#US` heap, literals encrypted by the obfuscator |
| browser passwords | DPAPI-family (`DecryptPassword`, `GetPassword`, `FormatPassword`, `Base64Decode`, `Ciphertext` properties) | per-victim |

### C2 / delivery protocol

Stub connects to `ip:port` over TCP (`ConnectAsync`/`SendAsync`) and
uploads zipped (`ZipArchiveMode`), AES+HMAC-encrypted logs. The exact TCP
report framing was not reversed — only the tokens above were observed.

## 4. YARA suite — `rules/nullpointstealer_suite.yar`

Two rules, PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `NullpointStealer_Suite` | 3 | high | `ZeroTrace.Resources.ip.txt` (ascii) or wide `About ZeroTrace Stealer` (builder About text) |
| `NullpointStealer_Suite_Support` | 1 | low | 2-of-4: `ZeroTrace.Stub`, `Stealerium.Builder`, `nullico`, `Nullpoint Stealer.exe` |

Anchor table (analysis anchors.json):

| anchor | kind | context | weight |
|---|---|---|---|
| `ZeroTrace.Resources.ip.txt` (+ `.port.txt`/`.inj.txt`/`.hwid.txt`) | string | stub `#Strings` ManifestResource config slots | 3 |
| `About ZeroTrace Stealer` | wide | builder About text | 3 |
| `Stealerium.Builder` | string | builder namespace — **lineage marker** (Stealerium/Destiny) | 2 |
| `nullico` | string | brand token (`nullico*.png`) | 2 |
| `Nullpoint Stealer.exe` | string | builder self-name in `#Strings` | 2 |
| `ZeroTrace.Stub` | string | stub namespace tree | 1 — demoted |

**Lineage notes / demotions** (`work/demotion_log.json`, family
`nullpoint-stealer`): 8 anchors were demoted after a **direct FP check
against the zero-trace family corpus** (I2-b): `ZeroTrace.Stub`,
`ZeroTrace.Resources.chatid.txt`, `StormKitty`,
`https://github.com/LimerBoy/StormKitty` (the zero-trace family is a
StormKitty derivative and shares the ZeroTrace namespace + resource
scheme), the wide `--- Clip…` and `Coinbase…` prefixes, wide
`dQw4w9WgXcQ` (Discord-generic), and the hex constant
`FF 40 BF 6F 17 03 71 77 E7 79 FC 70 4F`. `Stealerium.Builder` is
lineage-shared with Stealerium/Destiny kits and lives in the support rule.
FP matrix: the suite fires on the family's own two files
(`NullpointStealer_Suite` on `ZeroStub.exe`, `_Support` on the builder);
**incoming** cross-family hits on `ZeroStub.exe` (recorded for the
orchestrator, not FPs of this suite): `MeltStealer_Suite_Support` +
`Pryntstealer_Suite_Support` (shared Destiny/Stealerium-lineage machinery)
and the generic `META_WALLET_EXTENSION_HUNT`. Zero outgoing fires.

## 5. Extractor — `toolsrc/nullpointstealerextractor` (binary: `extractors/NullPoint`)

```
Usage:   extractors/NullPoint <sample-path>
Output:  [NullPoint] progress lines on stdout
         NullPoint_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static byte-level parsing only; the
sample is never executed.

* **Identification gate**: family-specific anchors only — weight-3
  `ZeroTrace.Resources.ip.txt` (the Cecil config slot), weight-2 `nullico`
  and `Nullpoint Stealer.exe` are sufficient; `ZeroTrace.Stub` (also in
  the zero-trace family's stub) and `Stealerium.Builder` (lineage) are
  supporting and never identify.
* **Builder branch** (`variant = builder`, builder anchor present):
  reports the 3 Cecil injection slots (`injection_slots`), the build
  chain, and lifts Telegram-style handles (`@DestinyDeveloper` Destiny
  lineage IOC) via a `(telegram|channel|group|dev): @handle` regex as
  `builder_iocs`.
* **Stub branch**: scans for the resource-slot names; when the slot
  resources exist → variant `built_sample` (Cecil-injected values); falls
  back to the `ZeroTrace.Properties.Resources` BEEFCACE blob —
  `.resources` **v2 parser** (7-bit-length prefixed UTF-16 names, ASCII
  values) → template defaults, variant `stub_template`; else `stub`.
  Emits the recovered `c2 = ip:port` as IOC.
* **Built-stub Cecil-injection vector** (manifest-table walk + raw
  resource-heap walk) is design-verified — no built stub exists in the
  corpus.
* Crypto: none applied to the config (plaintext UTF-8); the stub-internal
  AES/HMAC keys are not recovered (obfuscated `#US`).

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{ip,port,inj,
hwid}, injection_slots[]}, iocs{other[], builder_iocs[]}, notes`.

## 6. IOCs

No live operator C2/webhook in the corpus (template defaults only):

| kind | value | source |
|---|---|---|
| actor telegram | `https://t.me/PolarisD3V` | source `README.md` |
| template C2 default | `127.0.0.1:9000` | `ZeroStub.exe` `.resources` blob @ `0x1d9fc` |
| build output name | `Build.exe` | `Form1.cs` / builder |
| brand assets | `nullico1..4.png`, `nullico.ico` | source `Resources/` |
| Destiny lineage credit | `@DestinyDeveloper` | builder (extractor `builder_iocs`) |

Per-build operator-controlled (do not block-list blanks): `ip`, `port`,
`inj` resource values.

## 7. Validation record

`work/validations/nullpoint-stealer.json`:

* **Target**: `…/nullpoint-stealer-zip/Nullpoint Stealer/Stub/ZeroStub.exe`
  — **exit 0, identified: true**, variant `stub_template`; the
  `.resources` v2 parser recovered `ip=127.0.0.1`, `port=9000`,
  `inj=0`, `hwid=''` (matching the analysis's binary-verified defaults);
  IOC `127.0.0.1:9000`.
* **Builder** (102 MB `Nullpoint Stealer.exe`) also validated — variant
  `builder` with the 3 Cecil injection slots + the Destiny-lineage IOC
  `@DestinyDeveloper`.
* **Negative control**: the zero-trace family's `ZeroStub.exe` —
  **identified:false** (correct: `ZeroTrace.Stub` was demoted to
  supporting after the direct FP check).
* Built-stub Cecil-injection vector: manifest-table + raw-blob walk,
  design-verified only (no built stub in corpus).

## 8. Limitations & known gaps

1. **No built stub in the corpus** — the Cecil-injection extraction
   vector (built-sample branch) is design-verified only; no real
   operator-configured stub has been run through it.
2. **Stub report crypto opaque** — AES/HMAC key material is not
   statically recoverable (no `#US`, literals encrypted); the extractor
   recovers the C2 address but cannot decrypt report traffic.
3. **TCP framing not reversed** — only `ConnectAsync`/`SendAsync`/
   `ZipArchiveMode` tokens observed; no protocol reconstruction.
4. **`hwid.txt` writer unknown** — the builder writes ip/port/inj only;
   the 4th slot's writer (possibly a stub self-update path) is unresolved.
5. **Obfuscator unidentified** — same mangling as Destiny's stubs (no
   `#US`, faked table mask), unnamed; a dnlib-grade parser is needed for
   the manifest-table walk on hostile samples (string-scan fallback
   documented).
6. **Shared-lineage ceiling**: a stripped build (no `ZeroTrace.*`
   names, no `nullico`) degrades to `Stealerium.Builder`/Destiny lineage
   scoring only.
