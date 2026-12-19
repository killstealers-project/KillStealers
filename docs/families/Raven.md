# Raven (Raven Stealer v1.3 kit) — family integration notes

Family label: `Raven` · Suite: `rules/raven_suite.yar` (v1.0, 9 public + 2 private rules)
Extractor: `toolsrc/ravenextractor` (Go stdlib, linux/amd64 + windows/amd64)
Analyst: Malware Analysis Agent (KillStealers pipeline, task 4-raven-resume, 2026-12-15)
TLP: AMBER — kit binary provenance: ZAI extractor kit sample suite; analysis, rules,
extractor and this document are GLM-authored (the kit shipped no writeup/rules).

## 1. Family overview

"Raven" here denotes the Raven Stealer v1.3 builder kit: a Delphi-built stealer
constructor that packages a MSVC x64 stub around an encrypted Chromium-core
payload DLL and exfiltrates through **Telegram** (bot token + chat id configured
per build) or optionally **GoFile** ("Get Logs By  GoFile.IO ~ No File Size
Limit!"). Capabilities of the final stub+payload pair:

- Chrome/Edge/Brave **v139+ credential theft using the APPB (app-bound
  encryption, `app_bound_encrypted_key`, "APPBv20") path**: IElevator COM
  decryption + BCrypt AES-GCM (`ChainingModeGCM`), followed by direct SQLite
  extraction of `cookies`, `logins` and `credit_cards`.
- Classic stealer grab table (8-aligned ASCII probe list in the stub):
  IM/services (Telegram, Viber, QTox), gaming (Minecraft, Epic Games, Ubisoft,
  Electronic Arts, Growtopia, Battle.net, Steam), VPN clients (ProtonVPN,
  Surfshark, OpenVPN), wallets — reported in a "RavenStealer Report for …"
  text report.
- Screenshot capability (stub imports GDI+/BitBlt) and staging under
  `C:\Users\Public\RavenStealer`, `C:\Windows\Temp\RavenStealer` and
  `\AppData\Local\RavenStealer`.
- Evasion: whole-`.text` **opaque-predicate mutation** (9017 `xor edx,edx; div
  ecx` pairs fed by `mov al,imm8; ret; int3` constant stubs), **Tartarus
  Gate**-style indirect syscalls (`ZwAllocateVirtualMemory`,
  `ZwCreateThreadEx`), **reflective DLL injection** of the core payload
  (`ReflectiveLoader` export), optional **UPX 5.0.1** packing, and stub↔payload
  IPC over the named pipe `\\.\pipe\ChromeDecryptIPC_` (with
  `__DLL_PIPE_COMPLETION_SIGNAL__` as the completion marker).

Lineages covered by this integration:

| ID | Component | Notes |
|----|-----------|-------|
| A | Raven Stealer v1.3 Delphi builder (x86) | embeds the stub template, patches config, optional UPX pack |
| B | MSVC x64 stub/loader ("NORMAL.exe" class) | ChaCha20-encrypted `PAYLOAD_DLL` RCDATA, config in RCDATA 102/103 |
| C | UPX-packed delivery form of B | resources survive packing verbatim |
| D | Chromium core payload DLL | decrypted from `PAYLOAD_DLL`; ReflectiveLoader + `.fptable` + APPB |

MaaS context: this arrived as a cracked/handed-around kit suite (builder +
prebuilt sample + packer tool) inside the ZAI extractor collection; the
builder's icon/campaign marker is "Raven Botnet (1)" / "Raven Botnet - 1".
First-seen dates we can substantiate are only the kit's own file timestamps
(builder zip members dated 2025-08-05, upx.exe 2025-05-06, prebuilt stubs
2026-11-01 — the latter likely re-zipped by the collector, so treat dates as
kit-provenance, not wild first-seen).

## 2. Kit provenance

The ZAI extractor ZIP tree for this family (`ZAI_Extractors - Stealers_only/
Raven_Extractor_Work/`) contained **exactly one artifact**: `suite/Raven
Suite.zip` (11,028,794 bytes), holding:

| File | Size | sha256 | What it is |
|------|------|--------|------------|
| `Raven Suite/NORMAL.exe` | 4,144,128 | `a326937d838aeb3eb3344765e8a1e93859e1e1048e783c1f4a5710576af39f23` | MSVC x64 stub/loader, unpacked, live operator config (TP, extractor dev, key recovery) |
| `Raven Suite/Raven Stealer v1.3.exe` | 9,513,984 | `fff53d4340f5b3355a0aa7916952bb0fba0a0528f65ed08e03024a86df98bb1e` | Delphi x86 builder with embedded stub template (TP) |
| `Raven Suite/UPX_PACKED.exe` | 3,800,576 | `b90c671f5224f0b1e1d401cb80a33d081393a740743000013a43cbcb0136b5aa` | UPX 5.0.1-packed delivery form of the stub (TP; re-keyed build, see §8) |
| `Raven Suite/upx.exe` | 599,040 | `8def9daba0817636962e60878e117ee1dcba6c3f64fb4bc13449d447385f1b5b` | stock **UPX 5.0.1 (2025-05-06)** packer tool ("UPX executable packer", The UPX Team) — legit tool, kept as negative control |

No kit-authored YARA, extractor source or writeup existed for Raven; everything
below was derived from the binaries by static analysis. What we did with each
artifact: builder → rule 5 + extractor lineage-A path (embedded template
parsing); NORMAL.exe → rules 1/2/3/7/8/9 + extractor key recovery + payload
decryption; UPX_PACKED.exe → rule 6 + extractor packed-form path; upx.exe →
verified as stock UPX 5.0.1 and used as a deliberate non-hit negative control.
The analysis scripts used (PE triage, resource dumping, ChaCha verification,
disassembly aid) live in `work/raven_analysis/` (previous agent's scratch
area, kept for provenance).

## 3. Technical analysis

### Component layout

```
Delphi builder (x86, TPF0/AlphaControls)
 └─ RCDATA "RESOURCE_1" = embedded stub template (4,144,128 B, MZ)
     ├─ RCDATA 102 = "YOUR_CHAT_ID "  (13 B placeholder)   [swapped vs built!]
     ├─ RCDATA 103 = "YOUR_BOT_TOKEN " (15 B placeholder)
     ├─ RCDATA "PAYLOAD_DLL" = ChaCha20(IETF)-encrypted core DLL (1,419,264 B)
     └─ 44-byte key||nonce blob in the template .rdata (file offset 0x284608)
 builder output "RavenStealer.exe": template with 102 = bot token,
 103 = chat id patched in (UpdateResourceW); optional "Pack With (UPX)"
 → UPX 5.0.1 pass (UPX0/UPX1/.rsrc; .rsrc copied verbatim)
```

### Stub (lineage B) — MSVC x64, PE32+, 7 sections
`.text .rdata .data .pdata .fptable .rsrc .reloc` — `.fptable` is a kit-internal
RW function-pointer table (0x100 virtual / 0x200 raw, zero entropy) present in
stub AND payload, not a standard toolchain section name (good structural
marker). Timestamp zeroed (1970), Rich header intact, subsystem GUI.

Config format (cleartext resources, builder-written):

- `RCDATA/102` — Telegram bot token, ASCII, no NUL: `7429105836:AAE-q8Z3XvM2kL_p9WnRt4jYxS7bC1dEfGh` (46 B in this kit run)
- `RCDATA/103` — Telegram chat id, ASCII, no NUL: `-1001948573620` (14 B)

Crypto: the `PAYLOAD_DLL` resource is **ChaCha20 in the IETF/RFC 7539
construction** (96-bit nonce, block counter starting at 0). The 32-byte key and
12-byte nonce sit **as one contiguous 44-byte blob** in the stub `.rdata`
(file offset `0x284608`, rva `0x285A08`). The template default is the djb
ChaCha20 test-vector pair: key
`1b275564738b9f4d584a7d678c797746be6b4e0c5457cd9518de7e2147667c94`, nonce
`4a5178628d2d4a5488e53c50`. Decryption of the shipped NORMAL.exe payload yields
a valid x64 DLL, sha256
`95b04300d363b18bb8bcc48b621987a67fe0d2e4203ae6fb8964dcb1175344d3`.

Loader flow (from log strings + imports, static): "Loading payload DLL from
embedded resource." → "Decrypting payload in-memory with ChaCha20..." →
reflective injection of the decrypted DLL via its `ReflectiveLoader` export
("Reflective DLL Injection failed." on error), with "Successfully initialized
all syscall stubs via Tartarus Gate." covering the indirect-syscall layer
(`ZwAllocateVirtualMemory`, `ZwCreateThreadEx`). The stub then serves
`\\.\pipe\ChromeDecryptIPC_<...>` for the payload's Chromium work and waits
for `__DLL_PIPE_COMPLETION_SIGNAL__`.

Anti-analysis: the entire stub `.text` is mutated with div-based opaque
predicates — 9017 `xor edx,edx; div ecx` (`33 D2 F7 F1`) sites in 4.1 MB,
resolved through ~8 `mov al,imm8; ret; int3 int3` constant stubs. This is a
shared engine family: the octalyn kit carries the same machinery at ~1/8 the
density (1038–1054 sites), which is why `RAVEN_Mutation_Opaque_Div` thresholds
at >5000.

### Payload DLL (lineage D) — MSVC x64, 6 sections
`.text .rdata .data .pdata .fptable .reloc`, single export `ReflectiveLoader`.
Chromium APPB chain: reads `"app_bound_encrypted_key":"` from the Local State
file, validates ("app_bound_encrypted_key not found." / "Malformed
app_bound_encrypted_key."), decrypts via IElevator COM
("IElevator->DecryptData failed. HRESULT: 0x…", "APPBv20" path), then
AES-GCM (`ChainingModeGCM`) with a host check ("Unsupported host process: ")
on `chrome.exe`/`brave.exe`/`msedge.exe`. Then SQLite extraction:

```sql
SELECT host_key, name, encrypted_value FROM cookies;
SELECT origin_url, username_value, password_value FROM logins;
SELECT guid, name_on_card, expiration_month, expiration_year, card_number_encrypted FROM credit_cards;
```

### Report / staging
Stub-side strings: "RavenStealer Report for ", "Gaming Services Found (",
"IM Services Found (", "VPN Services Found (", "Wallets Found (" — note
`"RavenStealer execution completed\n"` is stored with a **literal backslash-n**
(two bytes `5C 6E`), a kit quirk preserved byte-exactly in rule 8. Staging:
`C:\Users\Public\RavenStealer` and `C:\Windows\Temp\RavenStealer` (UTF-16) and
`\AppData\Local\RavenStealer` (ASCII table entry).

### Per-version differences
- **Builder (A)**: x86 Delphi (VS_VERSION_INFO: FileDescription/FileVersion
  `RavenStealer 1.0.0.0`, ProgramID `com.embarcadero.RavenStealer`), exports
  `__dbk_fcall_wrapper`/`dbkFCallWrapperAddr` (Delphi debugger helpers), icon
  set named "Raven Botnet (1)"/"Raven Botnet - 1", captions incl.
  "Build Payload [ Telegram ]", "Pack With (UPX)",
  "Get Logs By  GoFile.IO ~ No File Size Limit!" (double space as shipped),
  "Chrome v139+ [ Cookies, Passwords, Payments ]", "Edge v138+
  [ Cookies,Passwords, Payments ]", component names MemoBotToken/MemoChatID.
- **Stub (B)**: as above; template's placeholder resources are shipped
  **swapped** relative to the built convention (102="YOUR_CHAT_ID ",
  103="YOUR_BOT_TOKEN " in the template, but the builder writes token→102,
  chat→103 in its output).
- **UPX form (C)**: UPX 5.0.1 rebuild (UPX0/UPX1 + verbatim `.rsrc`);
  config + encrypted payload remain scannable pre-unpack, but `.rdata` (the
  key) is compressed. The shipped `UPX_PACKED.exe` is a **re-keyed** build —
  its PAYLOAD_DLL ciphertext (`2961772966f6672351974b174963bc34596e6be039da885a1c1d3d3ce1ce5f32`)
  differs from NORMAL.exe's (`252fb240726d9590e55402cebbb19417b9085f08fc24c3846fc4d088e79c9da9`)
  and does not decrypt with the template constant — see §8.

## 4. YARA suite

File `rules/raven_suite.yar`, meta.family = `Raven` everywhere, PE guards on
all PE rules, private helpers for shared logic, no global rules. Weights per
KillStealers semantics (score = Σ matched weights; aim ≥6 on TPs).

| Rule | W | Detects | Validated against |
|------|---|---------|-------------------|
| `RAVEN_Stub_Loader` | 5 | stub structural set: `.fptable` + wide `PAYLOAD_DLL` + wide `\\.\pipe\ChromeDecryptIPC_` + 3 loader-log strings + Zw* syscall names + `ReflectiveLoader` | NORMAL.exe (hit), builder (via embedded template only, no hit — outer PE lacks sections), UPX_PACKED.exe (no hit — packed `.text`) |
| `RAVEN_Stub_Chacha20_Keyblob` | 4 | the fixed 44-byte djb-test-vector key\|\|nonce blob, anchored to kit context (`.fptable` or config-resource helper) | NORMAL.exe (hit at file offset 0x284608); builder raw blob present but correctly NOT hit (outer PE lacks anchor) |
| `RAVEN_Telegram_Config` | 4 | RCDATA 102+103 config pair + large RCDATA container + wide `PAYLOAD_DLL` | NORMAL.exe, UPX_PACKED.exe |
| `RAVEN_Payload_Core_DLL` | 5 | decrypted core DLL: `.fptable` + `ReflectiveLoader` + APPB string set + SQLite queries + wide browser names + `ChainingModeGCM` | decrypted payload `95b04300d…` (hit, w5) |
| `RAVEN_Builder_Delphi_GUI` | 5 | Delphi builder: TPF0 + "Build Payload [ Telegram ]" + "Pack With (UPX)" + memo/placeholder strings + captions (i386 guard) | Raven Stealer v1.3.exe |
| `RAVEN_UPX_Packed_Stub` | 3 | UPX0/UPX1 + config-resource helper + wide `PAYLOAD_DLL` (pre-unpack form) | UPX_PACKED.exe |
| `RAVEN_Mutation_Opaque_Div` | 3 | div-opaque-predicate mutation at Raven density (>5000 sites + const stubs) | NORMAL.exe, builder (embedded template); octalyn's low-density mode correctly excluded (see §7) |
| `RAVEN_Report_Strings_Cluster` | 3 | report headers + staging dirs (mixed encodings, byte-verified) + service probes | NORMAL.exe, builder (embedded template) |
| `RAVEN_Campaign_IOCs` | 2 | kit-run operator config: token prefix `7429105836:AAE-`, chat id `-1001948573620`, "Raven Botnet" markers | NORMAL.exe, UPX_PACKED.exe, builder |

Private helpers: `RAVEN_Fptable_PE` (AMD64 + `.fptable` section),
`RAVEN_Config_Resources` (RCDATA 102 ≥10B + 103 ≥10B + any RCDATA ≥256KiB).

All wide strings were verified byte-wise against the samples (no UTF-16
homoglyph issues). Compile checks: `yara --fail-on-warnings` exits 0 on all
four kit files; `yarac` compiles the suite cleanly.

## 5. Extractor

`toolsrc/ravenextractor/main.go` — package main, Go stdlib only, cross-builds
for linux/amd64 and windows/amd64, no cgo.

```
extractors/Raven.exe <sample-path>
  → Raven_extractor_output.json in the CWD
  → prints "KSEXTRACT:JSONFILE:<abs path>"
  exit 0 = completed (identified may be false); 2 = unreadable input; 3 = JSON failure
```

What it does (static only): manual PE parse (sections, exports, full 3-level
resource-tree walk with correct section-relative offsets), stub/builder/payload
classification, RCDATA 102/103 config extraction, PAYLOAD_DLL hashing, and
**ChaCha20-IETF key recovery + decryption** with three strategies:
(1) find the kit's 44-byte keyblob in the file; (2) generic 8-byte-aligned
44-byte window scan of low-entropy data sections, MZ-validated — recovers
re-keyed builds; (3) for UPX-packed forms (key compressed away) fall back to
the kit template constant, attempt, and honestly report success or
`key_derivable:false` with the documented key location (unpacked stub `.rdata`
file offset 0x284608 / rva 0x285A08, builder's embedded RESOURCE_1).

JSON schema (top level): `tool`, `version`, `input{path,size,sha256}`,
`family:"Raven"`, `identified`, `form`
(`stub_loader|upx_packed_stub|delphi_builder|payload_core_dll|unknown`),
`components[]`, `config{telegram_bot_token, telegram_chat_id, …}`,
`payload{resource_*, encrypted{sha256,size,entropy_head}, cipher, key_derivable,
key_hex, nonce_hex, key_provenance, key_file_offset, key_rva, decrypted,
mz_verified, sha256, inner_pe{machine,sections,exports,traits}, suite_rules[]}`,
`builder{captions_found, embedded_stub_template, …}` (builder form),
`iocs{c2[], campaign[], other[]}`, `artifacts[]`, `notes`. No loose files; the
decrypted payload is hashed + classified in the JSON, never written out.

Worked example (trimmed real output, NORMAL.exe):

```json
{
  "family": "Raven", "identified": true, "form": "stub_loader",
  "config": {
    "telegram_bot_token": "7429105836:AAE-q8Z3XvM2kL_p9WnRt4jYxS7bC1dEfGh",
    "telegram_bot_token_resource": { "resource": "RCDATA/102", "size": 46 },
    "telegram_chat_id": "-1001948573620",
    "telegram_chat_id_resource": { "resource": "RCDATA/103", "size": 14 }
  },
  "payload": {
    "resource_size": 1419264,
    "encrypted": { "sha256": "252fb240726d9590…", "size": 1419264 },
    "key_derivable": true,
    "key_file_offset": "0x284608", "key_rva": "0x285A08",
    "decrypted": true, "mz_verified": true,
    "sha256": "95b04300d363b18bb8bcc48b621987a67fe0d2e4203ae6fb8964dcb1175344d3",
    "inner_pe": { "machine": "0x8664", "sections": ["…",".fptable","…"],
                   "exports": ["ReflectiveLoader"] },
    "suite_rules": ["RAVEN_Payload_Core_DLL (weight 5)"]
  },
  "iocs": { "c2": [], "campaign": ["telegram_bot_token:… (config-supplied per build, RCDATA 102)", "…"],
            "other": ["staging_path:C:\\Windows\\Temp\\RavenStealer", "named_pipe:\\\\.\\pipe\\ChromeDecryptIPC_", "…"] }
}
```

Full self-test: 9 cases (4 forms + 3 negatives + 50 MB budget + synthetic
re-keyed stub), all exit 0, 50 MB processed in 0.092 s (budget 120 s).

## 6. IOCs

Hard-coded (kit constants — same across operator builds):

- Named pipe prefix: `\\.\pipe\ChromeDecryptIPC_` (UTF-16 in stub)
- Completion marker: `__DLL_PIPE_COMPLETION_SIGNAL__`
- Staging dirs: `C:\Users\Public\RavenStealer`, `C:\Windows\Temp\RavenStealer`,
  `\AppData\Local\RavenStealer`
- Report markers: `RavenStealer Report for `, `RavenStealer execution completed\n` (literal `\n`)
- Service probe table (ASCII, 8-aligned): Viber, QTox, Telegram, Minecraft,
  Epic Games, Ubisoft, Electronic Arts, Growtopia, Battle.net, Steam,
  ProtonVPN, Surfshark, OpenVPN
- Sections: `.fptable` (stub + payload); embedded template resource name
  `RESOURCE_1` (builder); output filename `RavenStealer.exe`; icon set
  "Raven Botnet (1)" / "Raven Botnet - 1"

Config-supplied per build (this kit run's values — campaign IOCs for the
shipped builds only):

- Telegram bot token `7429105836:AAE-q8Z3XvM2kL_p9WnRt4jYxS7bC1dEfGh` (RCDATA 102)
- Telegram chat id `-1001948573620` (RCDATA 103)

No hard-coded C2 hosts/URLs: exfil goes through api.telegram.org / gofile.io
endpoints assembled at runtime from the config; nothing to fetch, nothing to
blocklist. No persistence mechanism observed in the static set (no run-key or
service strings in stub/payload).

## 7. Validation record

TP matrix (suite, `yara --fail-on-warnings`, weight sum):

| File | sha256 | Rules hit | Score |
|------|--------|-----------|-------|
| NORMAL.exe | a326937d838aeb3eb3344765e8a1e93859e1e1048e783c1f4a5710576af39f23 | Stub_Loader(5)+Chacha20_Keyblob(4)+Telegram_Config(4)+Mutation_Opaque_Div(3)+Report_Strings_Cluster(3)+Campaign_IOCs(2) | **21** |
| Raven Stealer v1.3.exe | fff53d4340f5b3355a0aa7916952bb0fba0a0528f65ed08e03024a86df98bb1e | Builder_Delphi_GUI(5)+Mutation_Opaque_Div(3)+Report_Strings_Cluster(3)+Campaign_IOCs(2) (mutation/report via the embedded 4.1 MB stub template in RESOURCE_1) | **13** |
| UPX_PACKED.exe | b90c671f5224f0b1e1d401cb80a33d081393a740743000013a43cbcb0136b5aa | Telegram_Config(4)+UPX_Packed_Stub(3)+Campaign_IOCs(2) (generic UPX detection is the pipeline's stage-2 job) | **9** |
| decrypted payload DLL | 95b04300d363b18bb8bcc48b621987a67fe0d2e4203ae6fb8964dcb1175344d3 | Payload_Core_DLL(5) | **5** |
| upx.exe (stock UPX 5.0.1 tool) | 8def9daba0817636962e60878e117ee1dcba6c3f64fb4bc13449d447385f1b5b | — | **0** (deliberate non-hit, verified) |

FP corpus (all scanned recursively, zero hits after the mutation-rule
tightening): `work/samples/aesthetic` (567 files incl. `.cs` sources),
`work/samples/octalyn` (4), `work/samples/phantom` (75), `work/samples/unix`
(15), `testdata/fixtures` (16), Titan analysis artifacts (30) — 707 files total.
The only pre-tightening hits were `RAVEN_Mutation_Opaque_Div` on
`samples/octalyn/Build.exe` (1038 div-pairs, same engine, also has `.fptable`)
and `octalyn/Suite/Panel/Octalyn.exe` (1054 pairs); the >1000 threshold was
raised to >5000 (Raven density 9017) and the corpus re-scanned clean. This is
a genuine cross-kit engine sharing with the octalyn kit — recorded here so
future agents don't re-derive it.

Extractor self-test: 9/9 pass (see §5 and
`work/family_briefs/Raven/validation.txt` for the full matrix + raw JSONs).

## 8. Limitations & known gaps

- **UPX form payload decryption**: `UPX_PACKED.exe` is a re-keyed build (its
  PAYLOAD_DLL ciphertext differs from the template-keyed NORMAL.exe and fails
  the MZ check with the kit constant). The key is not statically derivable
  from the packed file; the extractor reports exactly that and documents the
  key location. Once the pipeline's generic UPX unpacker (stage 4) produces the
  unpacked stub, re-running the extractor will recover the re-keyed 44-byte
  blob via the MZ-validated generic scan (proven by the synthetic re-keyed
  self-test, case 9).
- No live-traffic ground truth: all analysis is static; Telegram/GoFile
  endpoints are inferred from the builder GUI and config resources — no
  requests were made, no C2 hosts exist to corroborate.
- The 102/103 placeholder swap in the builder's embedded template is a kit
  quirk; the extractor reports contents verbatim instead of guessing intent.
- Builder-detection fallback requires ≥3 captions when `RESOURCE_1` is absent;
  heavily re-skinned Delphi builds of the builder could evade that path (the
  stub template inside would still match mutation/report rules).
- No persistence mechanism found in the shipped stub/payload pair; if later
  Raven builds add persistence, new rules may be needed.
- Dates: kit zip timestamps (2025-08-05 builder, 2025-05-06 upx.exe,
  2026-11-01 stubs) reflect the kit artifact set, not real-world first-seen.
