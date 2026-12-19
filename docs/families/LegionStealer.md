# Legion Stealer — family reference

Legion Stealer ("Legion Stealer 1.1" / "l3gion" / "Hacker Legion") is a
C#/.NET Framework 4.7.2 WinForms builder kit with a .NET stub,
Mono.Cecil-based config injection and a build-time `Renamer` that
randomizes stub metadata. The leaked set (`My_Stealer_l3gion.rar`, Rar5,
2023-06-15) carries a KeyAuth-protected builder plus two stub templates:
the full stealer stub (`legion.stub` — browser passwords across ~13
Chromium browsers, Discord tokens, Telegram sessions, wallets, cookies,
games, system info, webcam snapshot, screenshot) and a dropper stub
(`setupstub.exe`) that WebClient-downloads a payload URL after adding a
Defender exclusion. The old-builder config lives in the `.cctor` of
`legion.stub.Settings` as an ldstr sequence — base64 AES-GCM key/IV plus
base64(ciphertext||tag) blobs for Webhook/Version/Mutex and plaintext
extras, then 23 boolean flags; the new-builder dropper carries a single
plaintext `payloadlink`. The extractor structurally locates the Settings
cctor (Renamer-proof), decrypts the AES-256-GCM blobs, and recovers
webhook/version/mutex + all flags.

## 1. Family overview

* **Identity:** "Legion Stealer 1.1" / "l3gion" / "Hacker Legion" (strings
  in the shipped builder). Distributed as the leaked set
  `My_Stealer_l3gion.rar` (Rar5, 2023-06-15); README "Leaked By Spear :)"
  with the leaker's Tox ID.
* **Actors:** contact `legion7667` (source) / `legion#9130` (builder UI);
  YouTube promos `UCH33Ws09U_PoK7-Z741i9GQ`, `@daulah_0995`. The builder
  is **KeyAuth-protected** (keyauth.win).
* **Language/runtime:** C#/.NET Framework 4.7.2 WinForms builder + .NET
  stub, Mono.Cecil config injection.
* **Packer:** builder = Costura.Fody (embedded deps, 6.3 MB); stubs plain.
  A `Renamer` obfuscates stub metadata at build time
  (namer.cs / NewRenamer.cs).
* **Steal scope (stub):** passwords (Chrome/Edge/Brave/Opera/OperaGX/
  Iridium/Vivaldi/Yandex/Ur/Slimjet/Comodo/Epic Privacy/Chromium),
  Discord tokens, Telegram sessions, wallets, cookies, games, system info,
  webcam snapshot, screenshot. Anti-VM, anti-process (`httpdebuggerui`
  etc.), Defender kill (base64 PowerShell), startup persistence, melt,
  block-AV-sites, fake error box.
* **Components inventory:**

| file | role | size | sha256 |
|---|---|---|---|
| `l3gion-zip/My_Stealer_l3gion/legionstealer.exe` | builder (GUI, KeyAuth) | 6 348 288 | `ec726f4d9f821c282198ab703a469e6f3eaa4e73517eef344b9aab6a3daacbbc` |
| `l3gion-zip/My_Stealer_l3gion/setupstub.exe` | "new builder" dropper stub template | 18 944 | `edc69392d35172f113b6ea0edb743383290acfa5df6e4d60aacd395d32a4e060` |
| `l3gion-zip/My_Stealer_l3gion/My_Stealer_l3gion.rar` | Rar5: builder + legion.stub | 4 034 689 | `423866541d02a9916587d34532c6a20dd4c6387e73c22410826656bc390770b3` |
| `My_Stealer_l3gion.rar → legion.stub` | "old builder" payload stub (full stealer) | 246 784 | `583951df0c7f72ae98a54fadbe149a0915d1cbc9c43a479b8ed665605ecf41fc` |
| `source-codes/legion-stealer-7z/Legion/*.cs` | builder full source (28 files) | ~500 KB | — |

`legion.stub` was extracted statically (7zz x) to
`analysis/_w3b/legion_extract/legion.stub` — never executed.

## 2. Kit provenance

Ultimate-Stealer-Collection batch, path `x/legion-stealer/l3gion-zip/`
plus the builder **full source** under
`x/source-codes/legion-stealer-7z/Legion/` (28 .cs files — Builder.cs,
NewBuilder.cs, keyauth.cs, namer.cs). This is a **leaked** commercial kit:
the README credits the leaker ("Leaked By Spear :)", Tox ID
`F014B808…EB06B12A7C2`), while the kit itself is sold/branded by "legion"
(Discord `legion#9130` / `legion7667`) and protected by KeyAuth licensing
(app name `hacker`, ownerid `IuAGrf01ls` — §6). The builder binary's
KeyAuth credentials differ from the source's Form1.cs (source shows name
`adminlegion`; ownerid/secret not in cleartext in the binary) — the
source creds may be stale. All deliverables were re-derived by fresh
static analysis (metadata tables, IL ldstr dumps, IL disassembly,
pycryptodome round-trip).

## 3. Technical analysis

### Config storage — old-builder path (main stealer)

Config lives in the **`.cctor` of type `legion.stub.Settings`** of the
stub, as a sequence of `ldstr` operands + boolean `ldc.i4.0/1` operands
(Mono.Cecil rewrites them at build time — `Builder.cs:41-209`):

* `ldstr[1]` = base64 AES-GCM key (32 random ASCII chars → 32 bytes)
* `ldstr[2]` = base64 IV (12 random ASCII chars → 12 bytes)
* `ldstr[3]` = base64(ciphertext||tag) of **Webhook**
* `ldstr[4]` = same for **Version**
* `ldstr[5]` = same for **Mutex**
* `ldstr[6..12]` = plaintext MessageBoxOption, MessageBoxText,
  MessageBoxName, MessageBoxIcon, DropURL, DropFilename, Shellcodertext
* 23 bools patched in order: Ping, Startup, AntiVm, Melt, BlockAvSites,
  StealDiscordTokens, StealPasswords, StealCookies, StealGames,
  StealTelegramSessions, StealSystemInfo, StealWallets,
  TakeWebcamSnapshot, TakeScreenshot, messageboxer, DropURLCHECK,
  disableanticheck, DisableTskmgr, RestartPcer, ShellCoderExecutCheck,
  SPAMTHEPCtCheck, fakercmd, antiproceses
* then `Renamer.Perform()` renames types/members; version info spoofed
  via Vestris.ResourceLib; icon injected.

**Template shape (verified):** legion.stub `.cctor` at **rva 0x2560**
(file 0x760, fat header `13 30`, code 441 bytes @0x76C) contains **11
empty `ldstr` placeholders + 25 `ldc.i4` bools** (extracted with the
hand-written metadata/IL walker `_w3b/il_ldstr.py`; the two extra bools
over the documented 23 are hardcoded flags). Template `setupstub.exe`
`setupstub.NewSettngs` (sic) `.cctor` holds 1 empty ldstr =
`payloadlink`.

### Config storage — new-builder path (dropper)

`NewBuilder.cs` replaces ldstr #1 of `setupstub.NewSettngs.cctor` with
`NewSettings.payloadlink` (a plain URL) — **no crypto**. The stub then
WebClient-downloads the URL, drops to file, adds the Defender exclusion
`Add-MpPreference -ExclusionPath '<path>'`, and runs it.

### Crypto — AES-256-GCM (per-build random)

`AesGcm.Encrypt(key, iv, null, plain)` (Jose JWT library port,
`Builder.cs:263-269`):

* key: 32 bytes random ASCII (builder side:
  `GenerateRandomString(32)`)
* IV: 12 bytes random ASCII
* AAD: null
* output: `base64(ciphertext || tag)` with 16-byte tag
* **no static key constants — per-build random.**

Decryption verified two ways on real bytes:

1. **IL-level:** the stub's own `Decrypt` (legion.stub, MethodDef rva
   0x2728, IL disassembled with `_w3b/ildsm.py`) does:
   `ct = data[0 : len-16]`, `tag = data[len-16 : len]`, custom AesGcm
   instance method (key, iv, null, ct, tag), then UTF8 `GetString` — the
   exact inverse of the builder.
2. **Round-trip test:** pycryptodome AES-GCM nonce=12/mac_len=16,
   b64(ct+tag) → `decrypt_and_verify` succeeded (output identical to
   input).

### Stub behaviors (from IL + strings)

Report title `l3gion - New Login - `; Defender-kill PowerShell (base64 in
`#US`, decoded from real bytes — §6); IP check
`http://ip-api.com/line/?fields=hosting`; anti-VM; anti-process
(`httpdebuggerui` etc.); startup persistence; melt; block-AV-sites; fake
error box; dropper leg (DropURL/DropFilename + Defender exclusion).

## 4. YARA suite — `rules/legionstealer_suite.yar`

2 public rules, PE-guarded (`uint16(0) == 0x5A4D`), `meta.family =
"Legion Stealer (l3gion)"`.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `LegionStealer_Suite` | 3 (high conf.) | wide `legion.stub.Settings` (builder `#US`; Cecil patch target) OR `NewSettngs` (dropper stub `#Strings`, sic typo) OR `SPAMTHEPCtCheck` (legion.stub `#Strings` Settings property) | MZ and 1-of-3 |
| `LegionStealer_Suite_Support` | 1 (low conf.) | 2-of-5: `legionantiprocesses`, `donloadkarewala`, wide `thisisunabletostartstarthelp`, wide `Webhook Is Working. - l3gion`, `DecryptTokenMethodB` | MZ and 2-of-5 |

Anchor table (corpus-wide `rg -F` FP checks):

| anchor | kind | found in | weight | placement |
|---|---|---|---|---|
| `legion.stub.Settings` | wide | legionstealer.exe `#US`; Builder.cs | 3 | Suite |
| `NewSettngs` | string | setupstub.exe `#Strings` @0xea2 | 3 | Suite |
| `SPAMTHEPCtCheck` | string | legion.stub `#Strings` | 3 | Suite |
| `legionantiprocesses` | string | legion.stub `#Strings` | 2 | Support |
| `donloadkarewala` | string | legion.stub + setupstub.exe (Hinglish junk identifier) | 2 | Support |
| `thisisunabletostartstarthelp` | wide | setupstub.exe `#US` (7 mangled decoy variants present) | 2 | Support |
| `Webhook Is Working. - l3gion` | wide | legionstealer.exe `#US` | 2 | Support |
| `DecryptTokenMethodB` | string | legion.stub `#Strings` | 1 | Support — **shared lineage** |

Lineage notes (demotions / cross-family fires):

* **No entry for this family in `work/demotion_log.json`.** The suite
  header demotes one anchor by design: `DecryptTokenMethodB` is **shared
  with umbral-stealer and hannibal-stealer** (TokenStealer.cs lineage) —
  it identifies the shared token-stealer module lineage, never Legion
  alone, so it lives only in the supporting rule.
* UTF-16 note: builder/stub strings sit in the `#US` heap — YARA uses
  wide/ascii pairs.
* **FP matrix:** only self-hits — `legionstealer.exe` →
  `LegionStealer_Suite`; `setupstub.exe` → `LegionStealer_Suite` +
  `_Support`. No cross-family fires in either direction. (The
  Rar5-internal `legion.stub` is not directly in the YARA scan set; it
  was extracted to the analysis dir for static parsing.)

## 5. Extractor — `toolsrc/legionstealerextractor` (binary: `extractors/Legion`)

```
Usage:   legionstealerextractor <sample-path>
Output:  [Legion] progress lines on stdout
         Legion_extractor_output.json written to the CWD and announced
         with KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also when not family); non-zero only for
         operational failures
```

Go; static analysis only — the sample is never executed. Crypto via
`grabberkit.AESGCMDecrypt`.

Identification gates and branches:

1. **Parse PE; find BSJB (CLR); enumerate streams.**
2. **Structural Settings-cctor scan** — because the build-time `Renamer`
   randomizes type/method names, the `.cctor` is matched structurally:
   a fat-header cctor whose IL contains ≥ 8 `ldstr` followed by ≥ 20
   `ldc.i4.0/1` (also matched by name when not renamed).
3. **Config decode** — collect the ldstr sequence in IL order:
   `s[0]=b64key, s[1]=b64iv, s[2]=b64(webhook), s[3]=b64(version),
   s[4]=b64(mutex), s[5..]=plaintext extras`; bools[] = the 23 documented
   flags in order (the IL run may carry extra hardcoded bools). For
   `s[2..4]`: `raw=b64decode; ct=raw[:-16]; tag=raw[-16:];
   key=b64decode(s[0]) (32B); iv=b64decode(s[1]) (12B)` → AES-256-GCM
   `decrypt_and_verify` with AAD=None.
4. **New-builder dropper leg:** `NewSettngs` cctor ldstr[0] =
   `payloadlink` URL (plaintext), reconstructed from the mangled decoy
   literals in setupstub.exe.
5. **Variant branches:** empty placeholders ⇒ `unbuilt_stub`;
   decryptable blobs ⇒ `built_sample` (webhook/version/mutex + flags);
   builder markers (`legion.stub.Settings` in `#US`,
   `Webhook Is Working. - l3gion`, `l3gion - New Login - ` report title)
   ⇒ `builder`.

JSON output shape: `tool, version, input, family, identified, components[],
config{fields{}, flags{}, slot_count, bool_count}, iocs{}`.

## 6. IOCs

| value | kind | source |
|---|---|---|
| `https://cdn.discordapp.com/attachments/1114828614035324988/1118110238722232382/dropper.exe` | dropper URL (default payloadlink in setupstub.exe `#US`; 4 mangled decoy variants also present) | setupstub.exe |
| KeyAuth app `hacker`, ownerid `IuAGrf01ls`, secret `488fe5d05425b51478950aacdd04b8759da6a083256c98b3de272a84bc3b15a1`, ver 1.0, endpoint `https://keyauth.win/api/1.2/` | licensing credentials of the actor's license panel | Form1.cs + keyauth.cs |
| `Discord: legion#9130`, "Please Contact legion7667 on discord" | actor contact | legionstealer.exe / Form1.cs |
| Tox `F014B808…EB06B12A7C2` (leaker "Spear") | actor contact | README.txt |
| `http://ip-api.com/line/?fields=hosting` | IP check (functional) | legion.stub |
| Defender-kill PS (base64 in `#US`, decoded): `Set-MpPreference -DisableIntrusionPreventionSystem $true -DisableIOAVProtection $true -DisableRealtimeMonitoring $true -DisableScriptScanning $true -EnableControlledFolderAccess Disabled -EnableNetworkProtection AuditMode -Force -MAPSReporting Disabled -SubmitSamplesConsent NeverSend && powershell Set-MpPreference -SubmitSamplesConsent 2` | behavior IOC | legion.stub |

## 7. Validation record

From `work/validations/legion-stealer.json` (extractor validation, real
corpus targets):

* **Target:** `analysis/_w3b/legion_extract/legion.stub` (extracted from
  `My_Stealer_l3gion.rar` by the W3-b analysis) — `identified: true`,
  `exit 0`, built: true; identified as `unbuilt_stub` via the structural
  Settings-`.cctor` scan (**12 empty ldstr slots + 23 bools decoded**;
  AES-GCM key/iv/webhook/version/mutex slots empty).
* `setupstub.exe` identified as `dropper_stub` with payloadlink
  `https://cdn.discordapp.com/…/dropper.exe` reconstructed from the
  mangled decoy literals.
* `legionstealer.exe` identified as `builder` (+ `legion#9130` actor
  contacts).
* **No built stub with a real config exists in the corpus**, so the
  AES-GCM leg was exercised on a **synthetic copy** (key/iv/ct blobs
  injected into `#US` + cctor ldstr re-pointed): `built_sample` with
  webhook/version/mutex decrypted and the webhook IOC emitted.
* **Negative controls:** melt stub and kudeta builder → `identified:
  false`, `exit 0`.
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No real built stub in corpus** — both stubs are templates with empty
   placeholders; the AES-GCM extraction vector is verified on template
   shape + source + IL + pycryptodome round-trip, and the final
   decrypt-a-real-webhook step only on a synthetic copy.
2. **Post-Renamer blindness:** after `Renamer.Perform()`, all type/member
   names are randomized per build — name-based anchors
   (`legion.stub.Settings`, `SPAMTHEPCtCheck`) disappear from built
   samples; only the structural cctor match and the dropper's
   `NewSettngs`/decoy markers survive. A Legion build with renamed
   settings AND stripped junk identifiers would be hard to attribute.
3. **Shared token-stealer lineage:** `DecryptTokenMethodB` ties legion to
   umbral/hannibal (TokenStealer.cs) — useful as a lineage tag, useless
   for family attribution.
4. **Builder Costura blob not unpacked** — the 6.3 MB
   Costura.Fody-embedded dependency blob was not unpacked (builder-side
   only; not needed for stub extraction).
5. **KeyAuth credential drift:** the shipped builder's KeyAuth creds
   differ from the source's Form1.cs (name `adminlegion` in `#Strings`;
   ownerid/secret not in cleartext) — the source creds may be stale; the
   listed KeyAuth app creds are from the source tree.
6. **Dropper decoys:** setupstub.exe ships 7 mangled decoy variants of
   `thisisunabletostartstarthelp`; the default payloadlink CDN URL is a
   kit default (dropper.exe) — treat as kit-author infrastructure, not
   necessarily a live campaign.
