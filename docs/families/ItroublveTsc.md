# ItroublveTSC — family reference

ItroublveTSC ("Token Browser Password Stealer Creator") is a freeware
**two-generation Discord-token + browser-password stealer builder kit**
by "Itroublve Hacker" (sites `itroublvehacker.ml/.gq/.xyz`, GitHub repo
`Itroublve/Token-Browser-Password-Stealer-Creator`). The v5 chain builds
a batch/VBS dropper (NirSoft `WebBrowserPassView` + `curl` exfil) with
the webhook as a literal word inside the generated `.bat`; the v6 chain
text-patches C# source (`string license = @"<WEBHOOK>"`), compiles with
msbuild, and passes the webhook as a **process argument** to the dropped
`RtkBtManServ.exe` inner payload, then obfuscates the final stub with
ConfuserEx (constants protection disabled, so `#US` ldstrs stay
plaintext). No crypto anywhere in the config chain; the extractor
recovers the webhook, the five JSON feature flags and the AVOID-ME
download URLs from either generation.

## 1. Family overview

* **Family:** Itroublve's "Token Browser Password Stealer Creator"
  (ItroublveTSC / TSC), versions **5.0 and 6.x** present in the corpus.
* **Author/credits:** handle **"Itroublve Hacker"** (!㓐IchHackeNet㓐!
  credited as "Creator + Developer + Friend"); other credits: 𝖉𝖊𝖚𝖘,
  zFxbixn (ByteTools GUI), RuinedUser, Blaststar, avoidfx, Dextority,
  !Hunolog.
* **Language/runtime:** C# .NET Framework 4.8 (WinForms builders +
  compiled stubs); the final v5/v6 payload also uses batch/VBS
  (`WebBrowserPassView` + `curl` exfil).
* **Packer/protector:** the final v6 stub is obfuscated with
  **ConfuserEx** via `obf\CLI.exe ./o.crproj` (protections: anti-tamper,
  anti-debug, ctrl-flow, ref-proxy, rename-module, mutations,
  local-to-field — **no constants protection**, so `#US` ldstrs stay
  plaintext). The bundled ConfuserEx CLI itself is wrapped with "Beds
  Protector v1.4.1 (C) K019". The inner payload `RtkBtManServ.exe` is
  ConfuserEx-packed (koi runtime + LZMA decoder).
* **Actor hints:** `itroublvehacker.ml/.gq/.xyz` infrastructure; the
  GitHub repo hosts the "AVOID ME" tool files the payloads download.
* **Components inventory** (under `work/x/itroublvetsc/`; builder=true /
  stub=true / panel=false):

| role | path | size | sha256 |
|---|---|---|---|
| builder v6.1 | `itroublvetsc-7z/ItroublveTSC.exe` | 4 061 184 | `584bf67e7c8e93629e175733fe42907e60916047e68f1b4973d4cbf3dd2c22d6` |
| stub source v6 | `itroublvetsc-7z/bin/{Program.cs, vCk_resource.cs, Digitallity.cs, csproj}` | 6 901+2 983+502 | — |
| inner payload | `itroublvetsc-7z/bin/Binaries/RtkBtManServ.exe` | 2 960 896 | `f4fb42c8312a6002a8783e2a1ab4571eb89e92cd192b1a21e8c4582205c37312` |
| config sample | `itroublvetsc-7z/bin/Binaries/config` (JSON flags) | 108 | `68c4ec552c98f3b5a4744e4eefadd6364dc8075c2e718b7bcbfc76625aa60d03` |
| AV-kill bat | `itroublvetsc-7z/bin/Binaries/whysosad` → renamed `dav.bat` | 3 148 | `1637ce704a463bd3c91a38aa02d1030107670f91ee3f0dd4fa13d07a77ba2664` |
| builder v5 | `itroublvetsc-v5-7z/ItroublveTSC.exe` + `Mono.Cecil.dll` + `RaidAPI.dll` | 1 152 000 | `ac139e228adcad0a8fbf4d24e4a646985cbc1325c4673dbc8fca8d864d028672` |
| stub template v5 | `itroublvetsc-v5-7z/GetToken.bin` (namespace `sendhookfile`) | 15 360 | `f6e3c03b69912d6206b840186b966570ebcb40768ef22b8d7ac4029ae5d2a48b` |
| batch payload | `itroublvetsc-v5-7z/TokenStealer.bin` (webhook placeholder) | 3 696 | `b50bc66b8f4381e1eafe445f0eaae3479f7b5b96f4ac455b3eafb2bc55a76bf1` |
| built sample v5 | `itroublvetsc-v5-7z/Token Stealer.exe` (dropper) | 10 240 | `fe97ed374390a4cb3cd346bea8c31fe0bc59020e87aad8b852a8c9e6a04879f7` |
| obfuscator | `itroublvetsc-7z/bin/obf/*` ConfuserEx + `o.crproj` | — | — |

## 2. Kit provenance

The kit arrived under `work/x/itroublvetsc/` (two 7z snapshots, v5 and
v6; Ultimate-Stealer-Collection provenance per the YARA suite header).
It is freeware with a public GitHub distribution: the repo
`Itroublve/Token-Browser-Password-Stealer-Creator` hosts the "AVOID ME"
directory (`bin.zip`, `tokenstealer.vbs`, `tokenstealer2.vbs`,
`WebBrowserPassView.exe`, `curl.exe`, `curl-ca-bundle.crt`) that both
builders download at run time. The v5 builder's `#US` carries the
tutorial URL `https://itroublvehacker.ml/howtousev5`; the v6 builder
references `itroublvehacker.gq` endpoints (stealerupdate/info/
discord.php). No sale threads — freeware with a credits panel (§1). The
build recipe is reconstructable from the builder `#US`:
`C:/Windows/Microsoft.NET/Framework/v4.0.30319/msbuild.exe TSC.sln` →
`ren "bin\Debug\*.exe" "Token Stealer.exe"` → `obf\CLI.exe "./o.crproj"`.

## 3. Technical analysis

### Builder ↔ stub coupling (two generations, exact)

**v6.x** (source available): the builder copies `bin` → `bin_copy` and
**text-patches `bin_copy/Program.cs`**, then compiles with msbuild and
ConfuserEx-obfuscates:

* webhook: the source line `string license;` is replaced by
  `string license = @"<WEBHOOK>";` — the value is passed as the
  **`Process.Start` argument** to the dropped `RtkBtManServ.exe`
  (verified: `Program.cs` line 48
  `Process.Start(Temp+"RtkBtManServ.exe", license)`; builder
  `#US[240-242]` holds `string license` / `string license = @"` / `"`).
  In the shipped exe it is a plaintext `ldstr` in the `#US` heap
  (ConfuserEx constants protection not enabled per `o.crproj`).
* feature flags: `bin_copy\Binaries\config` JSON, embedded as a managed
  resource, fields (exact): `cam` (webcam), `files` (file stealer),
  `shutdown`, `restart`, `rd` — each patched `"x": false` → `"x": true`.
* optional source toggles: `//av();`→`av();` (Defender kill + startup),
  `bool sleep = false;`→`true`, `//Fork.fork();`→`Fork.fork();`,
  `//RemoveEXE`→`RemoveEXE`,
  `//Digitallity.Digitallify();`→uncommented.

**v5:** the webhook lives in the generated **batch**
`output/Token Stealer.bat` (copied from `TokenStealer.bin`, where the
literal word `Webhook` appears 3×: the `curl "INJECTION STARTED!"`
line, the JS `XMLHttpRequest` POST, and the final report POST). The
dropper exe (`Token Stealer.exe`, from `bin/Program.cs`) has
download-URL placeholders `finalresbatch`, `sendhookfile`,
`customexelink` replaced by the hosted AVOID-ME URLs.

### Crypto

**None for config.** Webhook = plaintext; config JSON = plaintext
resource; batch = plaintext. `RtkBtManServ.exe` is ConfuserEx-packed
(koi/LZMA runtime) but carries **no config** — the webhook arrives as a
process argument. Verified by direct byte reads of all listed files (no
encrypted blobs anywhere).

### Verification on real bytes (`work/analysis/_w1c`)

* `TokenStealer.bin` contains the literal placeholder `Webhook` at the
  two curl POST lines and inside the JS `O.open('POST','Webhook',…)`.
* `Token Stealer.exe` (built v5 sample) `#US` contains the GitHub
  "AVOID ME" download URLs (byte-verified at UTF-16LE offsets `0x1262`
  `finalres`, `0x1331` `AVOID`).

## 4. YARA suite — `rules/itroublvetsc_suite.yar`

Two rules, both `meta.family = "ItroublveTSC Token Browser Password
Stealer Creator"`, dated 2026-12-15, TLP AMBER, both PE-guarded
(`uint16(0) == 0x5A4D`).

| Rule | Weight | Detects what |
|---|---|---|
| `Itroublvetsc_Suite` | 3 | MZ + any family-unique anchor |
| `Itroublvetsc_Suite_Support` | 1 | MZ + 2 of 6 supporting markers |

Anchor table (anchor → context → weight):

| anchor | context | weight |
|---|---|---|
| `RtkBtManServ` | dropped payload filename (Realtek BT service disguise) | 3 |
| `Token-Browser-Password-Stealer-Creator` | GitHub repo name in builder + stub strings | 3 |
| `ItroublveTSC` | builder assembly/window title | 3 |
| `itroublvehacker` (wide) | author domain in builder `#US` | 3 |
| `whysosad` | AV-kill batch resource name (renamed `dav.bat`) | 2 |
| `sendhookfile` | v5 stub namespace + builder strings | 2 |
| `finalres.vbs` | v5 staging filename in dropper strings | 2 |
| `12:03:33:4A:04:AF` | anti-VM MAC constant (`vCk_resource.cs`) — source form only | 2 |
| `Digitallity` / `Digitallify` | file-stealer trigger class/file name | 2 |
| `discord_voice\index.js` (+ versions 0.0.306/0.0.266/0.0.52) | v5 batch injection target (classic 2020 Discord path) | 2 |
| `WebBrowserPassView`, `myexternalip.com`, `curl.exe`, ConfuserEx `koi` runtime | generic NirSoft/GeoIP/curl/packer strings | 1 (supporting only) |

Recommended identification condition (analysis): 1×w3 or 2×w2
(+1×w1). All weight≥2 anchors scored 0 hits outside the family across
the whole 17k-file corpus.

**Lineage notes:** no ItroublveTSC anchors were demoted in
`work/demotion_log.json`, and the FP matrix records no cross-family
fires in either direction — `Itroublvetsc_Suite` fired on exactly the
three corpus exes (v6 builder, `RtkBtManServ.exe`, v5 builder) and
nothing foreign. The weight-1 generic strings (NirSoft tool name, the
GeoIP endpoint, curl staging, the ConfuserEx koi runtime) are
deliberately excluded from the identifying rules — they are the kit's
tooling, not its identity. One caveat carried from the analysis: shipped
builds pass through ConfuserEx **renames** — identifier anchors may be
destroyed in the final stub; string anchors survive in `#US`/`#Strings`
only where "rename module" did not hit them (strings are not renamed).

## 5. Extractor — `toolsrc/itroublvetscextractor/`

Go, stdlib + the shared `grabberkit` envelope. Contract: `argv[1]` =
sample path; `[Itroublvetsc]` progress lines;
`Itroublvetsc_extractor_output.json` in the CWD announced with
`KSEXTRACT:JSONFILE:<path>`; exit 0 unless operationally broken; static
byte-level parsing only, never executed.

* **Identification gates:** the anchor table above (1×w3 or 2×w2
  corroboration); the generic NirSoft/GeoIP/curl strings are weight-1
  and never identify.
* **Legs / what it extracts:**
  * `.NET` PE — `#US` heap walk collecting ldstrs: webhook =
    `https?://(?:discord|discordapp)\.com/api/webhooks/\d+/[\w-]{20,}`;
    AVOID-ME download links =
    `github(?:usercontent)?\.com/Itroublve/…`; if the embedded managed
    resource `Binaries/config` is present, parse the JSON flags
    (`{"cam": …, "files": …, "shutdown": …, "restart": …, "rd": …}`).
  * `.bat`/`.bin` text (v5 `TokenStealer.bin` / generated batch) —
    regex the curl `--data` POST lines and `O.open('POST', '<url>')`
    for the webhook (3 occurrences of the same value).
  * Variants: `builder` (v5+v6 builders — AVOID ME bin.zip IOCs +
    dropper link placeholders), `dropper` (v5 built `Token Stealer.exe`
    — 5 repo download IOCs), `stub` template (`GetToken.bin`),
    `unbuilt_stub` (batch with literal `Webhook` placeholders +
    `myexternalip` IOC), `payload` (`RtkBtManServ.exe` — anchor-based).
* **JSON output shape:** shared `grabberkit.Report` envelope — `tool,
  version, input{path,size,sha256}, family, identified, variant,
  components[], config{generation, webhook, cam, files, shutdown,
  restart, rd, finalresbatch…}, config_notes, crypto[], iocs{
  discord_webhooks[], gates[]…}, artifacts[], notes`.

## 6. IOCs

Live infrastructure/download indicators (no live webhook exists in the
corpus — all webhook slots are placeholders):

| kind | value | source file |
|---|---|---|
| infra | `https://itroublvehacker.gq/stealerupdate`, `.gq/info`, `.gq/discord.php`, `itroublvehacker.ml`, `.xyz` | `ItroublveTSC.exe` (v6) |
| download | `https://raw.githubusercontent.com/Itroublve/Token-Browser-Password-Stealer-Creator/6.0/AVOID%20ME/bin.zip` | v6 builder `#US` |
| download | `https://github.com/Itroublve/Token-Browser-Password-Stealer-Creator/blob/5.0/AVOID%20ME/bin.zip?raw=true` | v5 builder `#US` |
| download | `…/master/AVOID%20ME/{tokenstealer.vbs, tokenstealer2.vbs, WebBrowserPassView.exe, curl.exe, curl-ca-bundle.crt}` | `Token Stealer.exe` / v5 `Program.cs` |
| ip-lookup | `https://myexternalip.com/raw` | `TokenStealer.bin` |
| tool | NirSoft `WebBrowserPassView.exe` staged to `C:/temp` | `Program.cs` / `TokenStealer.bin` |
| hwid | MAC `12:03:33:4A:04:AF` treated as sandbox marker | `vCk_resource.cs` |

## 7. Validation record

From `work/validations/itroublvetsc.json`:

* **Target:** the real built v5 dropper
  `work/x/itroublvetsc/itroublvetsc-v5-7z/Token Stealer.exe` — exit 0,
  `identified: true`, variant `dropper`, 5 repo download IOCs (gates)
  recovered.
* **Positive controls (all six corpus artifacts identified and
  classified):** v5+v6 builders (variant `builder`, AVOID ME bin.zip
  IOCs, dropper link placeholders); v5 built dropper (`dropper`, 5 repo
  download IOCs); `GetToken.bin` (stub template); `TokenStealer.bin`
  batch (`unbuilt_stub`, literal `Webhook` placeholders + myexternalip
  IOC); `RtkBtManServ.exe` (`payload`, `RtkBtManServ` anchor). The v6
  built-stub channel was validated on a **synthetic fixture** (webhook
  ldstr + config JSON flags cam/files/shutdown/restart/rd recovered);
  the generated-batch channel on a **patched copy** (webhook from
  curl/`O.open` lines).
* **Negative controls:** Destiny, grabberbuilder, intelix, intersel,
  and the hannibal fixture — score 0, `identified:false`, exit 0.
* **Build checks:** `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **v5 `.NET` stub webhook mechanism unverified:** `GetToken.bin`
   (`sendhookfile` stub template) has no webhook ldstr; the builder is
   expected to patch `_HookUrl` via the bundled Mono.Cecil, but no
   patched v5 .NET sample exists in the corpus — the mechanism is
   inferred, not byte-proven.
2. **Sample drift:** the shipped `Token Stealer.exe` was compiled from
   a slightly older `Program.cs` than `bin/Program.cs` (its `#US` lacks
   the `finalresbatch` placeholder) — treated as same family, but a
   reminder that kit snapshots drift.
3. **ConfuserEx renames:** identifier anchors may be destroyed in final
   wild stubs (strings survive; type/member names may not) — a
   fully-renamed build reduces to weight-2 string anchors at best.
4. **`RtkBtManServ.exe` internals not unpacked:** the ConfuserEx
   koi/LZMA runtime was not reversed (dynamic unpacking out of scope);
   the webhook flows in as a process argument, so it is not needed for
   extraction, but the payload's own capabilities are unevidenced.
5. **`RaidAPI.dll` (webhook spam helper) not fully reverse-engineered**
   — only strings were analyzed.
6. **Anti-VM MAC anchor is source-only:** `12:03:33:4A:04:AF` lives in
   `vCk_resource.cs` and compiles into code, not string heaps — it is
   not reliable for compiled-artifact detection.
