# BloodyStealer ("Win32.BloodyStealer") — family reference

BloodyStealer is a Russian-authored .NET credential stealer shipped as an
Agile.NET-obfuscated victim build: a .NET Framework 4.0 x86 WinExe whose
operator config (C2 URL, build Id, module lists) is baked into the
`Application.Settings` static constructor as XOR-encrypted string literals.
The kit corpus contains the dnSpy-style decompiled source of one real
shipped build (344 .cs files, no builder, no panel), whose config was fully
recovered statically: C2 `http://a0524310.xsph.ru/` with build id
`1397676851`, exfiltration by multipart HTTP POST of a country/IP-labelled
zip. The extractor decrypts the Agile.NET string layer (both on a .NET PE's
`#US` heap and on decompiled `.cs` text) and recovers the operator config.

## 1. Family overview

* **Lineage**: standalone "Win32.BloodyStealer" folder leak; no sale thread,
  README or panel in corpus. Attribution hints are geographic, not nominal:
  an **anti-CIS victim filter** (`Settings.AntiCis` skips machines in AM, AZ,
  BY, KZ, KG, RU, TJ, TM, UA, UZ) combined with free RU hosting for the C2
  (`xsph.ru`) and a RU-Minecraft `VimeWorld` grabber module — an RU-zone actor
  deliberately excluding CIS victims.
* **Versions covered**: one shipped build, build Id `1397676851` (epoch-style
  int ≈ 2014). Feature set is circa 2013–2015 (Origin/Bethesda/GOG/VimeWorld/
  uTorrent/Telegram tdata).
* **Language/runtime**: C# .NET Framework 4.0, WinExe, x86
  (`Application.csproj`: TargetFrameworkVersion v4.0, PlatformTarget x86,
  AssemblyName "Application", RootNamespace `Application`, ProjectGuid
  `{B0F5D822-B398-44FB-8C38-41CCB9CFEC79}`).
* **Protector**: **Agile.NET (SecureTeam)** — string-XOR protection
  (`c0000c0` decryptor class, `AgileDotNetRT.dll`/`AgileDotNetRT64.dll`
  DllImports), GUID-named GZip'd runtime resources
  `997a1167-7bb0-44ff-b365-068a78fb7e77` (x86) /
  `741fd376-58f5-42d1-99b8-479964e5844c` (x64), delegate-proxy indirection
  (`delegateNNNN.cs` + `c0000c6.dau(N)`, 344 files total), control-flow
  flattening (`delegate0da.f0000d7(-3)` switch dispatch in Program/Sender).
* **Modules**: Chromium_Edited, Firefox_Edited, Telegram (tdata), Steam,
  EpicGames, GOG, Origin, Bethesda, uTorrent, VimeWorld (RU Minecraft),
  Files (type-filtered grabber), Geo, Screenshot, NotRealPc (VM check),
  Anti-VT, Anti-Reverse; vendored DotNetZip + BouncyCastle
  (GcmBlockCipher/AesFastEngine) + JsonObject sources.
* **Components inventory** (source-only corpus, `work/x/source-codes/
  bloodystealer-zip/BloodyStealer/Win32.BloodyStealer/`):

| component | file | sha256 |
|---|---|---|
| stub main | `Program.cs` (378 lines incl. decompiler annotations) | `dd25217224b6650ac306061cc57920b7755e3d8cc9ca82dcb26f34b2af8d8413` |
| config | `Settings.cs` | `0fb6284667f6e3da2920fe7bfbb179037d738a1537ed08772001ab35c31b2bce` |
| string decryptor | `c0000c0.cs` | `0bddef27fc1797895d8645fd059944ccf3a1ce556cae1c605c21fa3101cfba79` |
| exfil | `Sender.cs` | `1cc7ed431579080c92bc8624be1e2a9c855c8a169e67729f8210587340059350` |
| MD5-AES | `AES.cs` | `37f3486556f81a7cea6133364233bb8d49d1e1939222273d70605c963f4a2050` |
| browser decryptor | `AesGcm256.cs` (+GcmBlockCipher/AesFastEngine/GcmUtilities, vendored BouncyCastle) | — |
| browser grabbers | `Chromium_Edited.cs`, `Firefox_Edited.cs` | `7246d6dbcbca7f27a75698a8bc31ae18f2123d4935f8fc3159f069a80f89b4c0` / `8079e5d9db31b55bf315ee37c49a24f2845f1ee3da4aab0bc5ec7e8b268b7fd6` |
| app grabbers | `Telegram.cs`, `Steam.cs`, `EpicGames.cs`, `GOG.cs`, `Origin.cs`, `Bethesda.cs`, `uTorrent.cs`, `VimeWorld.cs` | VimeWorld `cf4e176ca8636c2b0dc5ab20e4e00e74fdc00b3314fc97f902f31e07d81518bc` |
| anti-VM | `NotRealPc.cs`, `BadProcesses.cs` | NotRealPc `5da42e8f8b499c97de702ecc002f0966e76d89176f51c9b0b8d3a2c6f5834464` |
| misc | `Geo.cs`, `Archive.cs` (DotNetZip), `FileObject.cs`, `delegate*.cs` | Geo `c4fa301ef3a5079c4afbc4198dcd78fec97774612300f353055f1e66b25ac71c` |

No PE binaries in corpus — this is a source leak of a shipped build.

## 2. Kit provenance

The material is one entry of the Ultimate-Stealer-Collection source-code
corpus (`work/x/source-codes/bloodystealer-zip/`): a dnSpy-style decompiled
dump of a **shipped victim build** (decompiler `// Token: 0x… RVA … File
Offset …` annotations throughout). That means the embedded config is a *real
operator config*, not a kit template. No builder, panel, YARA, writeup or
extractor source shipped with the kit; identification anchors, the XOR
vector and the extractor were re-derived by fresh static analysis of the
344 source files. The decompilation is also what proves the Agile.NET
protection layer (GUID resources, `AgileDotNetRT` imports) and the exact
key bytes in `c0000c0.cs:22-129`.

## 3. Technical analysis

### Config storage

In a shipped binary, all operator values live in the
`Application.Settings` static constructor (`Settings.cs:102-172`) as
Agile.NET-XOR-encrypted string literals passed to
`c0000c0.m00000f("<cipher>")`. In the compiled PE these are `#US` heap
constants (IL `ldstr` + `call m00000f`) decrypted at runtime with the
byte-array key baked into `.text` (`c0000c0.f000088` initializer).

Field list (Settings.cs, in order):

```
Id ("1397676851")                       Domen (C2 base URL)
InformationDescription                  AntiCis (true)
AntiReverse (true)                      AntiVT (false)
FileTypes (["txt"])                     MaxFileSize (3145728 = 3 MB)
MaxCountFiles (10)                      AttemptsSend (10)
AttempsSendTimeout (1000 ms)            InformationFormat (report template)
ZipNameFormat ("[{0}] {1}.zip")         AntiRepeatDirectories (["Videos\\VegasVideos"])
VmNames (13)                            BadProcesses (14)
CisCountries (10)
```

`VmNames`: virtual, vmbox, vmware, virtualbox, box, thinapp, vmxh,
innotek gmbh, tpvcgateway, tpautoconnsvc, vbox, kvm, red hat.
`BadProcesses`: httpanalyzer, fiddler, firesheep, sniffer, dnspy,
debugger, iewatch, dumpcap, wireshark, sysinternalstcpview, networkminer,
networktrafficview, tcpdump, intercepter.
`CisCountries`: AM AZ BY KZ KG RU TJ TM UA UZ.

Serialization is individual typed constants — no JSON/struct blob.

### Crypto chain

| purpose | algorithm | key material | verification |
|---|---|---|---|
| Agile.NET string protection | XOR, `plain[i] = cipher[i] ⊕ key[i mod len]` over UTF-16 code units | **105-byte key** (analysis prose calls it "128-byte"; the shipped-build initializer is 105 bytes): `91 01 4d 64 a6 69 33 37 ac 72 4e 2c 08 97 4d 67 96 82 6e 66 2d c4 1a ad 53 be 77 de 17 b8 e3 b6 1d 37 4a 6c 98 8d 20 f0 3e 6d c8 95 9b 39 a2 35 f4 f8 19 d7 c0 35 16 cc e5 9e 10 e7 f0 53 20 f2 8e 96 0e d0 4c e0 cd 08 62 7c 28 bf fb 83 11 1a 1b 41 e9 1d 9f 0c f4 e7 21 7d 85 f8 7d 37 00 e9 4c d4 07 05 2a d0 e8 14 2b` | **verified** by decrypting the real config bytes (`_w2b/bloody_decrypt.py`): recovered `Domen='http://a0524310.xsph.ru/'`, `Id='1397676851'`, all VM/process lists; 317 strings total |
| exfil daily key | `AES.GetKey(pw)` = MD5(pw) (delegates 0128=`MD5.Create`, 0129=`ComputeHash`) → AES-128 `RijndaelManaged` with **Key = IV = MD5** (`AES.cs:11-27`) | password = machine/user string (`Program.cs:24`) + `DayOfYear` | documented from decompiled delegates; not run (needs full delegate resolution) |
| victim browser data | AES-256-GCM, BouncyCastle `GcmBlockCipher(AesFastEngine)`, MAC 128 (`AesGcm256.cs:11-21`) | victim DPAPI key | standard Chromium v10 blob handling |

### C2 / exfil protocol

`Sender.Execute(archive, fileName, caption)` builds multipart/form-data and
POSTs to `Domen + "?id=" + Id + caption`
(`Sender.cs:62: delegate0e0.f0000e0(Settings.Domen, "?id=", Settings.Id,
caption)` → WebClient POST). Report zip named `[{country}] {ip}.zip`;
caption = the `InformationFormat`-formatted report. No Telegram/Discord
delivery — direct HTTP POST C2 only. Geo module supplies country/IP.

### Notable behaviors

* **Anti-CIS victim filter** (10-country skip list, config `AntiCis=true`).
* **Anti-analysis**: `NotRealPc` VM detection via 13 VmNames strings;
  `BadProcesses` kill/avoid list (14 entries incl. dnspy, wireshark,
  fiddler); `AntiReverse` true, `AntiVT` false.
* Anti-repeat directory marker (`Videos\VegasVideos`), daily AES marker
  (MD5+DayOfYear password), retry loop (`AttemptsSend=10` ×
  `AttempsSendTimeout=1000 ms`), 3 MB / 10-file grabber limits on `.txt`.

## 4. YARA suite — `rules/bloodystealer_suite.yar`

Two rules, PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `Bloodystealer_Suite` | 3 | high | XOR-key byte sequence `$a1` (the 105-byte Agile.NET decryptor key in `.text`) OR `$a2 = "http://a0524310.xsph.ru/"` (this build lineage's C2) |
| `Bloodystealer_Suite_Support` | 1 | low | 2-of-5 supporting markers: `VimeWorld`, `➲  Bloody` (report header), `AgileDotNetRT`, `Videos\\VegasVideos`, `c0000c6.dau(` |

Anchor table (analysis anchors.json, post-demotion):

| anchor | kind | context | weight |
|---|---|---|---|
| 105-byte XOR key (hex above) | hex | Agile.NET string-decryptor key in `c0000c0` cctor (.text ldc.i4 sequence) | 3 — per-build key, verified by full decryption |
| `http://a0524310.xsph.ru/` | string | `Settings.Domen` C2 (XOR-encrypted at rest) | 3 — IOC + anchor for this build lineage |
| `➲  Bloody` | string | report template header in `InformationFormat` | 2 — post-XOR-decrypt anchor, carries family name |
| `AgileDotNetRT` (+ GUID resources `997a1167-…` / `741fd376-…`) | string | protector-family marker | 2 — Agile.NET-generic scoping |
| `VimeWorld` | string | RU-Minecraft grabber module | 1 — **supporting only** (demoted) |
| `[{0}] {1}.zip` | string | ZipNameFormat | 2 |
| `Videos\\VegasVideos` | string | anti-repeat directory | 1 — weak tie-breaker |
| `c0000c6.dau(` | string | Agile.NET delegate-resolution pattern | 1 — Agile.NET-generic |

**Lineage notes (demotions).** `work/demotion_log.json` records 9 demoted
anchors for this family: `VimeWorld`, wide `api.vimeworld…`, wide
`httpdebugger…`, wide `processhacker…`, wide `DisableT…`
(DisableTaskMgr), `UnixStealer`, `LoadConfigFromStub`, and the wide
`Unix Ste…` / `UnixStea…` literals. The reason: the BloodyStealer/
UnixStealer-V1 string cluster cross-fires — UnixStealer V1 (see
`docs/families/UnixStealer.md`) shares the VimeWorld module, the
`api.vimeworld.ru` API, the `httpdebugger`/`processhacker` kill-list
entries and the loader-style identifiers, so any of those strings alone
cannot distinguish a Bloody build from a UnixStealer V1 build. The shipped
suite therefore keeps only the build-unique XOR-key hex and the C2 URL at
weight 3; `VimeWorld` was demoted to the support rule (weight 1, needs a
second marker) and the entire UnixStealer-side cluster is not scored at
all. The FP matrix contains no bloody corpus entries (source-only corpus,
no PEs), so no cross-family fires are recorded beyond these demotions.

## 5. Extractor — `toolsrc/bloodystealerextractor` (binary: `extractors/Bloodystealer`)

```
Usage:   extractors/Bloodystealer <sample-path>
Output:  [BloodyStealer] progress lines on stdout
         BloodyStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static parse only; never executed; no
network; no writes outside the CWD JSON artifact (KillStealers extractor
contract, EXTRACTOR_SPEC.md §3). Accepts **both input forms** of this
family's corpus: a .NET PE (`M`+`Z` magic → `runPE`) and decompiled `.cs`
source text (→ `runSource`).

* **Identification gates** (`runPE`): `.NET` assembly + (kit XOR key
  present verbatim in the file ‖ `VimeWorld` in #Strings/ascii ‖ Agile.NET
  confirmed = GUID resource names AND `AgileDotNetRT` AND the #US
  decryption yielding `http://` or `Bloody` strings). Miss →
  `identified:false`, exit 0.
* **PE path**: walks the CLI metadata, grabs the `#US` stream and XORs it
  with the kit key (`decryptUSHeap`, UTF-16 code-unit walk +
  compressed-length parse); reports the crypto block (key hex, or a note
  that the per-assembly key differs when the kit key is absent verbatim).
* **Source path** (`runSource`): recovers the key from the
  `new byte[]{…}` initializer in `c0000c0.cs` when present (kit-key
  fallback otherwise), decrypts every `c0000c0.m00000f("…")` literal
  (C# escape-aware), and maps the decrypted values onto
  `Settings.*` assignments — scalars (`Id`, `Domen`,
  `InformationDescription`, `InformationFormat`, `ZipNameFormat`) and the
  string-array fields (`FileTypes`, `AntiRepeatDirectories`, `VmNames`,
  `BadProcesses`, `CisCountries`).
* **Config classification** (both paths): decrypted strings matching
  `http(s)://` → `domen` + C2 IOC; 8–12 digit strings → `id` +
  `build_id` IOC; strings containing `Bloody` → `report_header`;
  `[{0}] {1}.zip` → `zipnameformat`. Arrays land as `<name>_list` config
  entries.
* **Variants**: `built_sample` (config recovered), `protected_build`
  (identified but decryption yielded no recognizable values — key differs
  from this build's constant).

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{},
…_list[]}, config_notes, crypto[{scheme,key_hex,notes}], iocs{c2[],other[]},
notes`.

Worked example (validation target, `Settings.cs`):
`domen = http://a0524310.xsph.ru/`, `id = 1397676851`, `report_header =
"➲  Bloody"`, `zipnameformat = [{0}] {1}.zip`, plus the 13/14/10-element
VmNames/BadProcesses/CisCountries lists.

## 6. IOCs

Recovered from the shipped build in the corpus (real operator values):

| value | kind | source |
|---|---|---|
| `http://a0524310.xsph.ru/` | C2 gate (exfil POST `?id=<Id>`) | `Settings.cs:107` (XOR-decrypted) |
| `1397676851` | operator build Id (POSTed as `?id=`) | `Settings.cs:106` (decrypted) |
| `POST http://a0524310.xsph.ru/?id=1397676851` | full exfil URL shape | `Sender.cs:36-63` (decrypted) |
| multipart/form-data, field `document`, filename `[{country}] {ip}.zip` | exfil format | `Sender.cs` |

No Telegram tokens or Discord webhooks — direct HTTP POST C2 only. The C2
is on free RU hosting (xsph.ru subdomain), consistent with the actor's
geography but low-value infrastructure.

## 7. Validation record

**v1.1.0 (v0.4.2 double-check):** "VimeWorld" is shared RU-game
targeting across the Reborn-adjacent cluster (the UnixStealer V1 stub
ships it and identified by it alone). It now corroborates but never
identifies; the gate is the kit XOR key constant or the Agile.NET
resource GUIDs with decoded strings.

`work/validations/bloodystealer.json`:

* **Target**: `work/x/source-codes/bloodystealer-zip/BloodyStealer/Win32.BloodyStealer/Settings.cs`
* **Exit 0, identified: true**; config keys recovered: `domen`, `id`,
  `informationdescription`, `informationformat`, `report_header`,
  `zipnameformat`; IOC `c2: ["http://a0524310.xsph.ru/"]`.
* Notes from the record: source-only corpus (no PE); the real operator
  config was decrypted from the decompiled shipped build via the Agile.NET
  XOR (kit key recovered from the `c0000c0.cs` initializer); Domen/Id and
  the VmNames-13 / BadProcesses-14 / CisCountries-10 lists match the
  analysis; the PE `#US`-XOR path is implemented per the analysis
  pseudocode but is **not corpus-verifiable** (no PE in corpus).
* Negative controls: `identified:false` + exit 0 on non-.NET /
  non-Agile inputs is the documented gate behavior (kit key constant,
  VimeWorld, Agile.NET GUID resources all absent); the FP scans in the
  analysis (§6 of REPORT.md) show zero hits for all anchors across the
  blitzed/cstealer/crip/bytetools/blx FP sets.

## 8. Limitations & known gaps

1. **No PE binary in corpus** — the key location (ldc.i4 sequence in
   `.text`) is inferred from the decompiled cctor, never verified against a
   raw PE; the PE extraction path is implemented but unproven on real
   corpus material.
2. **Per-assembly key variance**: Agile.NET is expected to generate a
   fresh XOR key per protected build. The 105-byte kit-key hex anchor and
   the hardcoded extractor key apply to *this* build lineage only; the
   robust vector (recover the key from the `c0000c0..cctor` initializer)
   is implemented in the source path but cannot be exercised without a PE.
3. **Delegate resolution incomplete**: `delegate0d0.f0000ba` /
   `delegate0ce.f0000b6` (base64/hash of MD5 + DayOfYear) are unresolved —
   the daily anti-repeat marker generation is approximated, not proven.
4. **Builder/panel absent**: how `Domen`/`Id` are baked in (presumably a
   builder UI patching the Settings cctor literals) is unverified.
5. **Geo endpoint unresolved**: the Geo.cs IP/country source (few
   `m00000f` calls) didn't surface an HTTP geo endpoint in the decrypted
   output — the geo lookup origin (WMI vs HTTP) is unknown.
6. Family identification at weight 3 depends on build-unique constants
   (XOR key, this C2 URL). A different BloodyStealer build with a fresh key
   and a different Domen would score only weight 1 in the support rule
   unless it retains two of VimeWorld/Bloody-header/Agile.NET markers.
