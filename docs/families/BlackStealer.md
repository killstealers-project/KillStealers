# Black Stealer v2.3 [ Dark Edition ] — family reference

Black Stealer is a 2012-2013-era **Arabic-scene VB.NET stealer/RAT** by
**Black.Hacker** ("gift for WwW.Dev-Point.Com"), v2.3 "Dark Edition". A
WinForms builder patches the .NET stub's 18 bracketed `#US` placeholder
literals (`[Host]`, `[User]`, `[Password]`, `[Encryption Password]`,
`[ToolName]`, toggles…) via **Mono.Cecil** and writes `Stealer.exe`.
Exfiltration is FTP-only — the stub connects to the operator's FTP host
(LIST/MKD/STOR) and stores logs at `BlackStealer/Black Stealer -
<name>.txt`. Era markers: `checkip.dyndns.org` IP check, No-IP DUC
killing (`DUC30`/`DUC20`), WMI `root\SecurityCenter2` AV queries,
NirSoft-style dumps, USB/P2P/folder spreading, BSOD-protect, fake-error
message, startup via `.lnk`. Config crypto is a classic VB.NET
TripleDES(MD5(password)) idiom — **inferred, not decrypt-proven** (the
shipped stub is the unpatched template). The KillStealers extractor
recovers the 18-slot config from `#US` positionally and maps the FTP
exfil path.

## 1. Family overview

* **Name / version:** Black Stealer v2.3 "Dark Edition" (era ~2012-2013
  by its tooling markers).
* **Author / scene:** `Coded By : Black.Hacker`, `Logo By : Black.Hacker`,
  `Gift For : WwW.Dev-Point.Com`; Arabic rights file (CP1256): "جميع
  الحقوق محفوظة لـ Black.Hacker …" (redistribution only with
  attribution).
* **Language / toolchain:** VB.NET (Microsoft.VisualBasic.CompilerServices
  + WinForms). Builder = VB.NET WinForms GUI that patches the .NET stub
  with Mono.Cecil (shipped `Mono.Cecil.dll`).
* **Packer:** none — both binaries are plain PE32 .NET (CLR dir present),
  4 sections (.text/.sdata/.rsrc/.reloc), no overlay (verified with
  `_w5b/pedump.py`).
* **Exfil:** FTP — `ftp://` + `LIST`, `MKD`, `STOR`, remote dir
  `BlackStealer/Black Stealer - <name>.txt`.
* **Components:** builder + stub; no panel. No shipped/victim build — the
  Stub.exe in the corpus is the **unpatched template** (all 18
  placeholders intact).

Components (corpus root `black-stealer-7z/Black Stealer Builder.b/`):

| Component | Path | Size | sha256 |
|---|---|---|---|
| Stub (template, .NET) | `Stub.exe` | 497 664 | `501614903636307a355534b71d05d2a895c5c82d7c09a8b8c242fa19fc492542` |
| Builder (WinForms GUI) | `Black Stealer [ Dark Edition ].exe` | 414 208 | `fa381e9d82d7b1f5de974c2cf3bba2052de58f01ce672abb085ee207c5dc3180` |
| Cecil (patch lib) | `Mono.Cecil.dll` | 312 320 | `cdadc26c09f869e21053ee1a0acf3b2d11df8edd599fe9c377bd4d3ce1c9cda9` |
| Strings dump (pre-existing) | `Stub.exe.strings.txt` | 13 384 | `6e4d0b60…` |
| Rights note | `الحقوق مهم جداً.txt` | 90 | `b41ec965…` |

## 2. Kit provenance

Ultimate-Stealer-Collection batch: one 7z (`black-stealer-7z/Black Stealer
Builder.b/`) with stub + builder + Cecil + a pre-existing strings dump +
the Arabic rights note. The builder about box carries the full scene
attribution (`[ # ] Black Stealer [ Dark Edition ] Coded By : Black.Hacker
Logo By : Black.Hacker Gift For : WwW.Dev-Point.Com`). No kit-authored
YARA/writeup/extractor existed; deliverables re-derived by fresh static
analysis (hand PE parser + `#US` heap dumps of both binaries, python
byte-find verification of every anchor). The `Stub.exe.strings.txt` came
with the corpus (matches the analysis dumps where cross-checked). TLP:AMBER
per the suite header.

## 3. Technical analysis

### Config storage — 18 bracketed `#US` placeholders (Mono.Cecil patch)

* **Stub-side:** config values are `ldstr` literals in the stub's `#US`
  heap, shipped as bracketed placeholders. Verified canonical order in
  `Stub.exe` `#US`:
  `[Host]`, `[User]`, `[Password]`, `[Encryption Password]`, `[ToolName]`,
  `[USB]`, `[P2P]`, `[Folders]`, `[Shared]`, `[Cmd]`, `[FireWall]`,
  `[Startup]`, `[UAC]`, `[BSOD]`, `[HideAfterRun]`, `[Sleep]`,
  `[ErrorMsg]`, `[Kill No-IP]` — 18 tokens.
* **Field semantics** (builder UI + stub accessors `Host1/Username1/
  Password/EncryptionPassword/ToolName/USB/P2Pp/Folders/Shareda/CMD/
  FireWall/StartUP/UAC/BSOD1/HideRun/Sleep/ErrorMsg/KillNoIP` in
  `#Strings`): FTP host/user/password, TripleDES key password, dropper
  name, spread toggles (USB, P2P, Folders, Shared), Disable CMD, Firewall
  bypass, Startup add, UAC bypass, BSOD protect-process, hide-after-run,
  sleep ms, fake error message, kill No-IP DUC. Booleans as `True/False`
  per builder checkboxes.
* **Builder injection:** the builder loads `stub.exe` (needs it adjacent —
  `'\\stub.exe'`, `'Stub Not Found'` in builder `#US`), patches the
  placeholder ldstrs via Mono.Cecil (references `Mono.Cecil`,
  `Mono.Cecil.Cil`, `AssemblyDefinition`, `ModuleDefinition`,
  `MethodDefinition`, `Instruction`, `get_Instructions`, `ReadAllBytes`
  in builder metadata), writes output **`Stealer.exe`**; the icon changer
  replaces the stub icon (`[ Icon Changer ]`, `.ico` dialog).
* **Exfiltration:** FTP — remote dir `BlackStealer/Black Stealer -
  <name>.txt` (stub `#US`).

### Crypto

* **Config transport crypto:** the stub contains
  `TripleDES_Decrypt(pass, input)` — metadata shows
  `MD5CryptoServiceProvider`, `TripleDESCryptoServiceProvider`,
  `set_Key`, `CipherMode`, `CreateDecryptor`, `TransformFinalBlock`,
  `FromBase64String` (the classic VB pattern: key = MD5(ASCII(
  EncryptionPassword)) → 16 B, 3DES, base64 input).
* **Verified:** the `Encryption Password` field exists and the builder's
  `Gen` button randomizes it over a unique mixed-script alphabet
  (`123456789…!@#$%^&*()συγχαρητήρια…专家称恢复繁体字代价太大…
  Aslasigaraiç` — builder `#US`, byte-verified).
* **Unverified (marked inference):** no encrypted config blob exists in
  the template stub (placeholders only), so 3DES mode/IV/padding
  specifics are inferred from the standard idiom — likely design: FTP
  password stored as base64(3DES) in `[Password]`, decrypted at runtime
  with `[Encryption Password]`.

### Notable behaviors (era markers)

USB spread writes `BlackStealer.txt` on removable media; kills No-IP DUC
(`DUC30`/`DUC20`); `checkip.dyndns.org` IP check; WMI
`root\SecurityCenter2` AV enumeration; NirSoft-style `/stext` dumps;
BSOD-protect process; fake error `The application failed to initialize
properly (0x0000022)…`; startup via `WScript.Shell` `.lnk`
(`TargetPath`) — `[ToolName]` maps to the dropper name (partly inferred).

## 4. YARA suite — `rules/blackstealer_suite.yar`

Two rules (v1.0, 2026-12-15, TLP:AMBER), both PE-guarded:

| Rule | Weight | Anchors | Condition |
|---|---|---|---|
| `BlackStealer_Suite` | 3 | `$a1` banner `= = = = = = Black Stealer v2.3 [ Dark Edition ] \| Coded By : Black.Hacker = = = = = =` (wide), `$a2` Gen mixed-script alphabet (wide, builder-only) | either |
| `BlackStealer_Suite_Support` | 1 | `BlackStealer/Black Stealer - ` (wide), `[Kill No-IP]` (wide), `DUC30` (wide), `BlackStealer.txt` (wide), `Gift For : WwW.Dev-Point.Com` (wide), `http://checkip.dyndns.org/` (wide) | 2 of 6 |

Anchor table (from `work/analysis/black-stealer/anchors.json`; FP-checked
0-hit vs 44caliber, blackcap, cyberstealer, kudeta):

| Anchor | Context | Weight |
|---|---|---|
| banner `= = = = = = Black Stealer v2.3 [ Dark Edition ] \| Coded By : Black.Hacker = = = = = =` | `#US` report banner — in **every** built stub (log header) | 3 |
| mixed-script Gen alphabet `123456789…συγχαρητήρια…专家称恢复繁体字代价太大…Aslasigaraiç` | builder `#US` Gen password alphabet — builder-exclusive constant | 3 |
| `BlackStealer/Black Stealer - ` | FTP upload path prefix | 2 |
| `[Kill No-IP]` | placeholder token (stub + builder — unpatched templates enumerable) | 2 |
| `DUC30` (+`DUC20` pair) | No-IP DUC kill name | 2 |
| `BlackStealer.txt` | USB spread dump file name | 2 |
| `Gift For : WwW.Dev-Point.Com` | builder about text (scene attribution) | 2 |
| `http://checkip.dyndns.org/` | IP check — era-typical, shared with old kits | 1 — support only |

**Lineage notes:** `checkip.dyndns.org` is the one non-exclusive anchor
(era-typical, shared) — support-only per the suite header. There is no
black-stealer entry in `work/demotion_log.json`; the v0.3 FP matrix
records `BlackStealer_Suite` firing on `Stub.exe` and
`BlackStealer_Suite_Support` on both the stub and the builder
(`Black Stealer [ Dark Edition ].exe`) — zero cross-family fires either
direction. Caveat recorded for §8: the Gen-alphabet anchor is
byte-present in the builder (python UTF-16 find at offset 244 522 ✔)
yet the FP-matrix scan credits the builder only to the support rule —
treat the mixed-script (Greek/Chinese) wide literal as encoding-fragile
in YARA matching; the banner anchor carries stub identification.

## 5. Extractor — `toolsrc/blackstealerextractor`

KillStealers extractor contract: `argv[1]` = sample path;
`[BlackStealer]` progress lines; `BlackStealer_extractor_output.json` in
the CWD announced via `KSEXTRACT:JSONFILE:<path>`; exit 0 = ran to
completion (even when `identified:false`), non-zero only for operational
failures.

Identification gates: wide banner (w3) or the w2 group
(`BlackStealer/Black Stealer - ` FTP path, `[Kill No-IP]`,
DUC30/DUC20); the builder-only mixed-script Gen alphabet marks the
builder input. Extraction:

* Parse PE → confirm .NET (CLR data dir 14) → metadata root (BSJB) →
  `#US` stream → dump strings sequentially (blob-length-prefixed
  UTF-16LE).
* **Config = the first 18 `#US` entries in canonical order** (host,
  ftp_user, ftp_password, encryption_password, tool_name, usb, p2p,
  folders, shared, cmd, firewall, startup, uac, bsod, hiderun, sleep,
  errormsg, kill_noip) — positional mapping preserved by the Cecil
  patch. Entries still equal to `[Xxx]` ⇒ unpatched template slots
  (variant `unbuilt_template`); patched values ⇒ `built_sample`.
* FTP exfil target = `ftp://<host>/BlackStealer/Black Stealer -
  <toolname>.txt`; builder input ⇒ variant `builder` (no bogus fields
  emitted).

JSON output shape: shared `grabberkit.Report` — `tool, version,
input{path,size,sha256}, family, identified, components[],
config{fields — 18 slots + exfil_path, ip_check}, iocs{}, artifacts[],
notes`. Static parsing only; never executed; no network; no writes
outside the CWD JSON.

## 6. IOCs

**No live operator values** — the shipped Stub.exe is the unpatched
template (no operator host/user/password present). Kit infrastructure
only:

| IOC | Kind | Source |
|---|---|---|
| `ftp://<operator-host>/BlackStealer/Black Stealer - <name>.txt` | exfil path scheme | stub `#US` |
| `http://checkip.dyndns.org/` | IP check | stub `#US` |
| `The application failed to initialize properly (0x0000022). Click on OK to terminate the application.` | fake-error constant | stub `#US` |
| `DUC30` / `DUC20` | No-IP DUC process names killed | stub `#US` |
| `BlackStealer.txt` | USB spread dump file | stub `#US` |
| `Stealer.exe` | builder output name | builder metadata |
| `WwW.Dev-Point.Com` | scene attribution | builder `#US` |

Per-build operator-controlled values (do not block-list blanks): the 18
slots — FTP host/user/password, encryption password, tool name, toggles.

## 7. Validation record

From `work/validations/black-stealer.json` (target
`work/x/black-stealer/black-stealer-7z/Black Stealer Builder.b/Stub.exe`):

* **Result:** exit 0, `identified: true` — the real unpatched Stub.exe
  identified via banner + FTP-path + `[Kill No-IP]` + DUC30/20 wide
  anchors; the **full 18-slot bracketed placeholder run extracted in
  canonical order** (variant `unbuilt_template`).
* **Built-sample leg:** a synthetic built sample (placeholders patched
  with same-length values, per the Mono.Cecil slot-preservation vector)
  yields variant `built_sample` with positional field mapping + exfil
  path `ftp://<host>/BlackStealer/Black Stealer - <name>.txt` + FTP IOC.
* **Builder leg:** the builder exe identified via the w3 Gen-alphabet
  anchor (variant `builder`, no bogus fields).
* **Negative control:** abstealer stub fed to the extractor — correctly
  **not** identified.
* `built: true`.

## 8. Limitations & known gaps

1. **TripleDES specifics are INFERRED, not decrypt-proven** — no
   ciphertext sample exists in the corpus; mode/IV/padding follow the
   standard VB.NET idiom. The extractor does not implement a 3DES leg.
2. **Builder output equivalence unverified** — the Cecil patch may also
   rewrite assembly resources (icon change implies it); the builder was
   not executed per the static-only rule, so `Stealer.exe` equivalence
   rests on metadata reading.
3. **Mixed-script Gen-alphabet anchor is encoding-fragile** — the FP
   matrix credits the builder only to the support rule despite the
   anchor being byte-present (see §4); stub identification does not
   depend on it.
4. **Era assumptions:** the ~2012-2013 dating is inferred from tooling
   markers (checkip.dyndns.org, No-IP DUC, SecurityCenter2), not from
   any timestamp in the corpus.
5. `[ToolName]`→dropper-name semantics are partly inferred (startup
   `.lnk` creation) — noted by the analysis.
