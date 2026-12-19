# Penumbra — Info Stealer (family integration report)

**Family label:** `Penumbra` · **Suite:** `rules/penumbra_suite.yar` ·
**Extractor:** `toolsrc/penumbraextractor/` · **Version:** 1.0.0 (2026-12-15)

> **Sample-less family — read this first.** The ZAI extractor kit shipped
> Penumbra as compiled extractor binaries + documentation **without any
> source code and without any malware samples**. All true-positive
> validation for this integration is therefore **synthetic-only**: an
> inert 9-member synthetic bundle was rebuilt from the kit's documented
> marker bytes (`work/family_briefs/Penumbra/gensynth/`) and every TP
> claim in this document keys on it. The underlying string/byte anchors
> were validated by the kit author against the real nine-file bundle
> (their `yara_validation.txt`: 9 positives with exact hit sets, 16
> cross-family negatives with zero hits).

## 1. Family overview

Penumbra is a native **C++/MSVC x64 information stealer** distributed as a
**nine-file deployment bundle** rather than a single binary. The builder
emits every delivery shape at once:

| Bundle member | Size | Role |
|---|---|---|
| `Penumbra.exe` | 2 363 904 | **Loader-packaged build** (loader code + payload as RCDATA + 44-byte key handoff resource) |
| `Penumbra.loader.exe` | 191 488 | Loader only (payload/key resources absent) |
| `Penumbra.exe.payload` | 2 172 416 | **Final stealer payload, built** (key embedded in config blob) |
| `Penumbra.payload` | 2 171 392 | Payload **template** — config slot fully zeroed (unbuilt) |
| `PenumbraHost.exe` | 3 584 | .NET ClickOnce host stub (hidden launch of `Penumbra.exe`) |
| `Penumbra.lnk` | 712 | Shell link → `.\Penumbra.exe` |
| `Penumbra.exe.vbs` | 77 | `WScript.Shell` hidden launcher |
| `Penumbra.application` | 1 464 | ClickOnce deployment manifest (→ PenumbraHost) |
| `Penumbra.manifest` | 1 917 | ClickOnce application manifest (entry point PenumbraHost) |

**Deployment chain:** victim opens the `.lnk` / `.vbs` / ClickOnce
`.application` → `PenumbraHost.exe` (.NET stub: `AppDomain.CurrentDomain
.BaseDirectory` + `ProcessStartInfo{UseShellExecute, CreateNoWindow=true,
WindowStyle=Hidden}` of `<base>\Penumbra.exe`) → the native loader
elevates itself (`ShellExecuteW "runas"`), does a BIOS-registry VM/sandbox
check (`HARDWARE\DESCRIPTION\System\BIOS`: SystemManufacturer / VendorName
/ SystemFamily / BaseBoardManufacturer), performs a best-effort
**AV-first real-time-protection stop** (skipped when a VM is detected — a
documented "guardrail"), carves the RCDATA payload to
`%LOCALAPPDATA%\Temp\Pen%08x.exe` and the 44-byte key to
`%LOCALAPPDATA%\Temp\PenK%08x.k`, exports `PENUMBRA_KEYFILE`, and spawns
the payload → the final stealer decrypts its `UMRBLCFG` config with
**AES-256-GCM** and exfiltrates to **Discord webhooks** (primary +
automatic `webhook2` failover; aborts with `Process: webhook is empty,
exit` when unconfigured).

**Capability surface** (payload strings/imports per the kit's static
reversal): Chromium/Gecko credential + cookie + credit-card harvesting
(`password_value`, `encrypted_value`, `card_holder_name`,
`encryptedUsername/encryptedPassword`), browser **session-restore token
kits** (`# Session-restore tokens (open these URLs to restore the browser
session)`), crypto wallets (AtomicWallet, LedgerLive, MetaMask Desk /
Chrome / Edge with a `wallet: skip oversized` size guard), screenshots
(GDI `BitBlt` + GDI+ PNG), clipboard, WiFi keys, device/disk/RAM/locale
probing, DPAPI `CryptUnprotectData`, legacy CryptoAPI and CNG `NCrypt*`
private-key decryption (modern Chrome app-bound paths), `BCrypt*`
AES-GCM for the config, and an **embedded SQLite amalgamation** for
in-process browser database parsing. UA `Mozilla/5.0`.

**Key dates:** the kit's reference bundle carries a payload build
timestamp of 2026-09-06 21:08:44Z and a loader timestamp of 2026-09-06
20:40:50Z; kit task completed 2026-10-26. First-seen outside the kit is
not substantiated by any material available to this integration (no
samples, no external reporting in the kit) — honest gap.

**Defining engineering trick — key-provisioning split:** the standalone
payload carries its AES-256 key *inside* the config blob; the
loader-packaged build ships the key slot **zeroed** and carries the
44-byte key as a separate PE resource instead, written at runtime to the
`PenK%08x.k` handoff file and passed via the `PENUMBRA_KEYFILE`
environment variable. A defender who only sees the packaged exe cannot
recover the config without knowing to look for the handoff resource.

## 2. Kit provenance

**What arrived in the ZAI extractor ZIP** (`ZAI_Extractors -
Stealers_only/Penumbra_Extractor_Work/`):

| Artifact | Size | Contents | What we did with it |
|---|---|---|---|
| `writeup.md` | 13.9 KB | Kit author's full static reversal: bundle inventory, chain, UMRBLCFG layout + slot map + recovered config, capability surface, tool usage, IOC table | Primary format spec — re-implemented from it verbatim (slot offsets, key-resolution order, exit codes) |
| `progress.md` | 13.6 KB | Session checkpoint with confirmed findings (GCM layout, resource walk `(type,id)=(10,1)` payload / `(11,1)` key, ref-block disambiguation via printable-fraction, reorderArgs lesson) | Primary spec for extractor internals + the resource-ID correction |
| `exit_code_matrix.txt` | 23 lines | Kit extractor exit codes over the real bundle + negatives | Exit-code semantics re-implemented behind `--strict`; mapped onto the KillStealers contract (see §5) |
| `extract_default_exe_payload.txt`, `extract_json_exe_payload.json`, `extract_verbose_exe_payload.txt`, `extract_verbose_packaged_exe.txt`, `extract_packaged_exe.txt`, `extract_template_unbuilt.txt`, `extract_host.txt`, `extract_lnk.txt`, `extract_carved_with_keyfile.txt`, `unbind_run.txt` | ~0.4-1.4 KB | Captured CLI runs of `penumbraextractor` / `penumbraunbind` on the real bundle: exact flags, report shape, field labels, role texts | Mined line-by-line: human report format, `--json` JSON shape, role wording, key-source labels (`blob`, `resource11`) reproduced exactly |
| `penumbraextractor.exe` / `_linux` | 2.2-2.4 MB | Compiled extractor (kit shipped NO source) | Usage text captured only (no-args run); binaries **not redistributed** — logic re-derived from docs/transcripts |
| `penumbraunbind.exe` / `_linux` | 1.9-2 MB | Compiled carver (embedded payload + keyfile) | Usage text captured only; carving folded into the extractor as JSON artifact reporting (contract forbids loose writes) |
| `penumbra.yara` | 5.4 KB | Kit YARA (5 rules, validated 25/25 against the real bundle) | Adapted to house style: renamed to `Penumbra_Pascal_Case`, contract meta fields (weights/confidence), added private sentinel helper + one supporting rule; **conditions of the 5 core rules kept verbatim** |
| `penumbra_yara_validate.py` + `yara_validation.txt` | — | Kit's exact hit-set validation approach | Mirrored in `work/family_briefs/Penumbra/yara_validate.py` (yara CLI instead of yara-python) |

**Authorship:** per the kit's own progress.md header, this is an "old
family" kit authored by an **earlier GLM version** in the ZAI extractor
kit (malware-lab task 9, completed 2026-10-26). The kit shipped without
source — `toolsrc/penumbraextractor/` is therefore a **fresh
re-derivation** from the kit documentation and captured run transcripts,
written for this toolkit. The file split (pe.go / cfg.go / chain.go /
report.go) intentionally mirrors the kit author's own module layout as
recorded in the writeup's method appendix. The original kit binaries are
**not redistributed** by this toolkit; the toolkit ships only the
re-derived source and builds from it.

## 3. Technical analysis

### 3.1 UMRBLCFG config blob (payload `.rdata`)

Documented layout (853-byte struct; sentinel at file offset `0x1C6310`
in the reference `Penumbra.exe.payload`):

```
+0x000  16-byte sentinel   "UMRBLCFG" DE AD BE EF 01 02 03 04
+0x010  32-byte AES-256 key              (zeroed in loader-embedded builds)
+0x030  12-byte GCM nonce                (zeroed in loader-embedded builds)
+0x03C  fields: [1-byte len][ciphertext][16-byte GCM tag]
        len counts ct+tag; plaintext length = len-16;
        ALL fields share the single key/nonce pair
```

Field slot map (offsets relative to the sentinel; roles √ value-verified,
roles ? tentative from LoadSettings log-string pairings):

| Slot | Field | Reference value / role |
|---|---|---|
| +0x3C | `webhook` √ | primary Discord webhook (exfil) |
| +0x13C | `version` ? | `10.0.19041.5794` (fake OS build string) |
| +0x17C | `mutex` ? | `Local\{3F2504E0-4F89-11D3-9A0C-0305E82C3301}` |
| +0x1D1 | `killurl` ? | empty; pairs with the `"killurl set"` log |
| +0x251 | `webhook2` √ | failover Discord webhook |
| +0x3B4 | `delay` ? | empty; pairs with the `"delay="` log |

Decoded example (kit-recovered reference config, from the kit's
transcripts — this is the *kit author's* recovered data, not our
synthetic):

```
webhook : https://discord.com/api/webhooks/1563299127767626728/zWE0RxHnrroELlkT0DNkfTOojHIPduiK4E895-nEDS5dcjlI6_RUpXol_HvKFqhBNUmg
webhook2: https://discord.com/api/webhooks/1463299167168626728/zWE0RxHmrroELlkR0DNkfTOojHIPduiK4E895-nEJS5dcjlI6_RUpXol_HvKFqhBNUmg
mutex   : Local\{3F2504E0-4F89-11D3-9A0C-0305E82C3301}
version : 10.0.19041.5794
killurl : (unset)      delay: (unset)
```

Kit-reported key material of the reference build (byte-identical in the
standalone blob and the handoff resource):
`AES-256 key a1678129d08b4d9c0f4c261efa491beae39ec1170c6fec5e380be16bb0d5002f`,
`GCM nonce d9ffa87aec5d1c5a000bfade`.

Crypto: AES-256-GCM (Go stdlib `crypto/aes` + `cipher.NewGCM`, 12-byte
nonce, 16-byte tag appended after the ciphertext). **Tag-authenticated
scan**: every reported field passed GCM `Open` — extraction is
self-checking; a wrong key or a non-builder blob cannot produce a
hallucinated value. A second **reference sentinel constant block** exists
in the payload's `.rdata` (≈`0x1D8` before the config struct); its "key
slot" is ASCII text and is rejected by the printable-fraction heuristic
(real random keys < 0.5 printable, text ≥ 0.5).

### 3.2 Key resolution order (loader → payload protocol)

`GetEnvironmentVariableW("PENUMBRA_KEYFILE")` → 44-byte handoff file
(32-byte key + 12-byte nonce) → fallback: the blob's own +0x10 key slot
→ neither present: fatal `LoadSettings: no key material (blob key zeroed,
no loader key file)`. The static extractor mirrors this as:
CLI `--keyfile` / `--key-hex` → 44-byte RT handoff resource
(`(type,id)=(11,1)`; id-11-under-RCDATA accepted as fallback) → blob key.

Loader → payload environment protocol (all `PENUMBRA_*`, a private
namespace unique to this builder): `PENUMBRA_KEYFILE`, `PENUMBRA_AV_DONE`,
`PENUMBRA_SI_{NAME,OS,MEM,GPU,CPU,UUID,TIME,LOGON,DISK,PROCCNT,PROCS}`
(pre-collected system inventory), `PENUMBRA_ANTIVM_{UUID,COMPUTERNAME,
USERNAME,HOSTING,CPUMAC}` (anti-VM verdict inputs). The split keeps the
payload itself free of host-fingerprinting code paths.

### 3.3 Components, anti-analysis, persistence

- **Loader**: UAC `runas` relaunch; BIOS-registry VM check with an
  AV-stop **guardrail** (loud actions skipped on VMs); RCDATA carve of
  payload + key; `CreateProcessW` with inherited env.
- **Payload**: mutex `Local\{3F2504E0-...}` (CreateMutexW);
  anti-VM inputs via env vars; no persistence mechanism documented in the
  kit beyond the ClickOnce deployment shell.
- **Compiler fingerprints**: MSVCP140/VCRUNTIME140_1 imports; a small
  `.fptable` section in the loader build; both payload builds share one
  timestamp, and `Penumbra.exe` differs from `Penumbra.loader.exe` only
  by its 2.17 MB RCDATA payload + key resource.
- **Version info** (loader): CompanyName/ProductName `Penumbra`,
  FileDescription `Penumbra Loader`, `(c) 2026`.

## 4. YARA suite — `rules/penumbra_suite.yar`

7 rules (5 adapted verbatim from the kit's validated `penumbra.yara`, 1
private helper, 1 supporting rule added for house-style scoring). All
meta.family = `Penumbra`; PE-targeting rules carry the
`uint16(0) == 0x5A4D` guard; wide strings derive from the kit docs
(builder stores its strings wide; LNK StringData is counted UTF-16) and
are byte-verified against the synthetic bundle.

| Rule | Weight | Detects what | Validated against |
|---|---|---|---|
| `Penumbra_Loader_Stage` | 5 | Loader (standalone or packaged): env-namespace + drop-name format strings `Pen%08x.exe` / `PenK%08x.k` | synth packaged exe + loader (exact hit sets) |
| `Penumbra_Loader_Log_Strings` (supporting, new) | 2 | Kit-documented wide loader build logs (UAC/AV/handoff/run) | synth packaged exe + loader |
| `Penumbra_Payload_Stage` | 4 | Final stealer payload incl. embedded copy: `PENUMBRA_SI_*`/`PENUMBRA_ANTIVM_*` readers + webhook/LoadSettings logs or sentinel | synth built/template payload, packaged exe, carved blob |
| `Penumbra_Config_Blob` | 5 | 16-byte UMRBLCFG magic in a PE + LoadSettings context (built **and** zeroed template) | synth built/template payload, packaged exe, carved blob |
| `Penumbra_ClickOnce_Host` | 4 | `PenumbraHost` + BaseDirectory + ProcessStartInfo + wide `Penumbra.exe` | synth host |
| `Penumbra_Deployment_Files` | 3 | non-PE chain: LNK header at 0 + wide name; WScript.Shell / ClickOnce XML < 64 KB naming Penumbra | synth .lnk/.vbs/.application/.manifest |
| `Penumbra_Sentinel_Marker` (private helper) | — | shared 16-byte sentinel logic | via the public rules |

**Score totals on bundle members** (sum of matched weights): packaged exe
**16**, built standalone payload **9**, template **9**, loader **7**,
host **4**, chain files **3**. The PE primary stages all exceed the ≥ 6
winner threshold; host/deployment chain members are intentionally
component-evidence rules (single-member scores 3-4, above the pipeline
default `--min-score` 1 but below the winner threshold — a shortcut to a
`Penumbra.exe` on disk should not outrank a full PE-stage match).

## 5. Extractor — `toolsrc/penumbraextractor/`

**CLI usage** (kit flags preserved; flags may appear before or after the
sample path — the kit's own reorderArgs lesson):

```
penumbraextractor <sample> [--json] [--verbose] [--strict]
                            [--keyfile <handoff.k>] [--key-hex <88 hex chars>]
```

**Contract mapping** (EXTRACTOR_SPEC §3): `argv[1]` = sample; progress
lines prefixed `[penumbra]`; writes `Penumbra_extractor_output.json` to
the CWD and prints `KSEXTRACT:JSONFILE:<path>`; **default exit codes**
`0` = ran to completion (identified or not), `2` = usage/IO operational
failure — the KillStealers mapping of the kit matrix. `--strict`
reproduces the **original kit exit codes** exactly
(0 = config recovered · 1 = family recognized, no config · 2 = usage/IO
· 3 = not-Penumbra/parse failure), which lets the port be validated
against the kit's `exit_code_matrix.txt` semantics (done — identical).

**Detected component types** (per the assignment's list): default exe
payload (built standalone), packaged exe, carved blob with keyfile,
unbuilt template, host stub, LNK, VBS, `.application`, `.manifest`,
standalone loader, plus the kit's `--json` payload output mode. The
`penumbraunbind` carving is folded into the extractor as JSON artifact
reporting (embedded payload offset/size/sha256 + key handoff metadata),
because the KillStealers contract forbids loose file writes.

**Worked example** (synthetic packaged exe; trimmed real output):

```
$ extractor_linux synth_penumbra_packaged.exe
[penumbra] Penumbra config extractor v1.0.0 (static analysis only)
[penumbra] sample: synth_penumbra_packaged.exe (7168 bytes)
-- Penumbra Config --
Webhook     : https://discord.com/api/webhooks/1234567890123456789/SynthInViTe-aabb...
Webhook2    : https://discord.com/api/webhooks/9876543210987654321/fAiLoVeR9-9988...
Mutex       : Local\{3F2504E0-4F89-11D3-9A0C-0305E82C3301}
Version     : 10.0.19041.5794
---
Role        : loader-packaged build (Penumbra loader + embedded payload + key handoff)
Embedded    : RCDATA payload @ 0xAA0 (4096 bytes, MZ), sha256 6f06d7d7ccc9c6a9…
Key handoff : RT_RCDATA type 11 id 1 @ 0x1AA0 (44 bytes = AES-256 key + GCM nonce)
Runtime     : UAC runas relaunch -> BIOS VM check -> AV real-time stop (best effort)
              -> drops Pen%08x.exe + PenK%08x.k to %LOCALAPPDATA%\Temp -> PENUMBRA_KEYFILE -> CreateProcess
[penumbra] warning: reference sentinel block ignored at 0x1400 (ASCII key slot, printable fraction 1.00)
KSEXTRACT:JSONFILE:<cwd>/Penumbra_extractor_output.json
```

**JSON artifact schema** (`Penumbra_extractor_output.json`, contract
shape; middle adapted to the family):

```jsonc
{
  "tool": "PenumbraExtractor", "version": "1.0.0",
  "input": {"path": "...", "sha256": "...", "size": 7168},
  "family": "Penumbra",
  "identified": true,            // bundle member recognized (any component)
  "kind": "loader-packaged exe",  // loader | payload | payload template |
                                  // carved blob | clickonce host stub | shell link |
                                  // vbs launcher | clickonce ... manifest | unknown
  "components": [ {"kind": "loader strings", "detail": "..."} ],
  "config": {"webhook": "...", "webhook2": "...", "mutex": "...", "version": "..."},
  "config_detail": {"config_version": "UMRBLCFG-1", "struct_size": 853,
      "sentinel_offset": 5592, "key_source": "resource11", "aes256_key": "...",
      "gcm_nonce": "...", "auth_attempts": 325, "fields": [ {"role": "webhook",
      "offset": 5652, "relative_offset": 60, "tentative": false, "plaintext": "..."} ]},
  "iocs": {"c2": ["https://discord.com/api/webhooks/..."],
           "campaign": [], "other": ["config mutex: Local\\{...}", "drop path: ..."]},
  "artifacts": [ {"type": "embedded_payload", "resource": "RT_RCDATA id 1",
                  "offset": 2720, "size": 4096, "sha256": "..."},
                 {"type": "key_handoff", "resource": "RT_RCDATA type 11 id 1",
                  "offset": 6816, "size": 44, "sha256": "..."} ],
  "warnings": ["reference sentinel block ignored at 0x1400 (ASCII key slot, ...)"],
  "notes": "UMRBLCFG config recovered via tag-authenticated AES-256-GCM scan; ..."
}
```

`--json` additionally prints the **kit-shaped** JSON on stdout (family,
tool_version "1.0", sha256, config_version "UMRBLCFG-1", kind, fields,
offsets with `<role>.tentative` flags, keys{aes256_key, gcm_nonce,
key_source}, warnings) — byte-shape-matched to the kit's captured
`extract_json_exe_payload.json`.

## 6. IOCs

Kit-reported reference-build values (config-supplied per build unless
noted; **not observed in any sample by this integration** — the kit
shipped none):

| Type | Value | Source |
|---|---|---|
| Discord webhook (primary) | `https://discord.com/api/webhooks/1563299127767626728/zWE0RxHnrroELlkT0DNkfTOojHIPduiK4E895-nEDS5dcjlI6_RUpXol_HvKFqhBNUmg` | kit writeup §8 (config-decrypted, tag-authenticated) |
| Discord webhook (failover) | `https://discord.com/api/webhooks/1463299167168626728/zWE0RxHmrroELlkR0DNkfTOojHIPduiK4E895-nEJS5dcjlI6_RUpXol_HvKFqhBNUmg` | kit writeup §8 |
| Mutex | `Local\{3F2504E0-4F89-11D3-9A0C-0305E82C3301}` | config field (per build) |
| Fake version string | `10.0.19041.5794` | config field (per build) |
| Dropped payload | `%LOCALAPPDATA%\Temp\Pen%08x.exe` | hard-coded builder format string |
| Key handoff file | `%LOCALAPPDATA%\Temp\PenK%08x.k` | hard-coded builder format string |
| Env namespace | `PENUMBRA_KEYFILE`, `PENUMBRA_AV_DONE`, `PENUMBRA_SI_*` (11), `PENUMBRA_ANTIVM_*` (5) | hard-coded |
| Version-info stamp | CompanyName/Product `Penumbra`, FileDescription `Penumbra Loader`, `(c) 2026` | hard-coded |
| Builder artifact (LNK) | working dir `C:\Users\wutiw\Downloads\penumbra 1.0` | build-host leak |
| 16-byte config magic | `55 4D 52 42 4C 43 46 47 DE AD BE EF 01 02 03 04` | hard-coded |

The `discord.com` webhook IDs/tokens are **config-supplied per build**
(the builder's "real looking (but fake)" values per the kit's own
progress notes); the drop-name format strings, env-var namespace,
sentinel and version-info strings are **hard-coded** family markers.

## 7. Validation record

**TP matrix (synthetic-only — kit shipped no samples).** Generator:
`work/family_briefs/Penumbra/gensynth/` (deterministic; SHA-derived
synthetic keys; synthetic webhook invites; documented mutex GUID and
fake version string). Manifest with full sha256 values:
`work/family_briefs/Penumbra/synth/synth_manifest.csv`.

| Synthetic file | sha256 (16) | Rules hit | Score | Extractor |
|---|---|---|---|---|
| synth_penumbra_packaged.exe | `722055c86b048b0f` | Loader_Stage, Loader_Log_Strings, Payload_Stage, Config_Blob | 16 | identified, config via resource11 key, strict exit 0 |
| synth_penumbra_loader.exe | `bbcff299433c3c3d` | Loader_Stage, Loader_Log_Strings | 7 | identified, strict exit 1 |
| synth_penumbra_payload_built.exe | `fbf4a53bb7234b6a` | Payload_Stage, Config_Blob | 9 | identified, config via blob key, strict exit 0 |
| synth_penumbra_payload_template.exe | `8ead2172e95a7282` | Payload_Stage, Config_Blob | 9 | identified as unbuilt template, strict exit 1 |
| synth_penumbra_host.exe | `5abccca379f86f2b` | ClickOnce_Host | 4 | identified, strict exit 1 |
| synth_penumbra.lnk | `51a0aaad40d3b337` | Deployment_Files | 3 | Target/LocalBase/WorkDir parsed exactly like the kit transcript, strict exit 1 |
| synth_penumbra.exe.vbs | `ff974995621d58a5` | Deployment_Files | 3 | identified, strict exit 1 — **first 16 sha256 hex chars equal the kit's documented hash of the real 77-byte VBS: byte-identical reconstruction** |
| synth_penumbra.application | `e34bb21504d818f3` | Deployment_Files | 3 | identified, strict exit 1 |
| synth_penumbra.manifest | `17930fd7e198dbd1` | Deployment_Files | 3 | identified, strict exit 1 |
| synth_penumbra_carved_payload.bin | `6f06d7d7ccc9c6a9` | Payload_Stage, Config_Blob | 9 | keyless → strict 1; `--keyfile`/`--key-hex` → config, strict 0 (mirrors the kit's unbind→extract flow) |
| synth_penumbra_keyfile.bin | `2148034875c0423c` | none | 0 | identified:false (44 raw bytes are not a family member) |

The `--strict` exit-code vector of the synthetic bundle is **identical to
the kit's documented matrix** for every analogous member (0/1/2/3 cases
all match; see `work/family_briefs/Penumbra/validation.txt` §4.6).

**FP corpus scans** (suite must be zero; it is):

| Corpus | Files | Hits |
|---|---|---|
| `work/samples/` (aesthetic, octalyn, phantom, raven, unix; includes .cs sources) | 665 | **0** |
| `killstealers/testdata/fixtures/` | 16 | **0** |
| Titan_Extractor_Work "Titan Stealer Analysis" artifacts | 30 | **0** |

**Extractor self-tests** (full log: `work/family_briefs/Penumbra/validation.txt`):
- Both GOOS builds clean (`GOOS=linux` ELF x86-64 static, `GOOS=windows`
  PE32+ console); `go vet` clean, gofmt'd.
- Synthetic positives: 9 bundle members → `identified:true`, correct
  `kind`, config recovered exactly where expected (packaged via resource
  key, standalone via blob key, carved via `--keyfile`/`--key-hex`),
  contract JSON + `KSEXTRACT:JSONFILE:` marker present on every run.
- Non-family negatives (clean MSVC/Go fixtures + real cross-family
  samples raven/octalyn/unix/phantom/aesthetic): `identified:false`,
  contract exit 0 (strict exit 3) on all.

**YARA compile checks:** `yara --fail-on-warnings` exit 0; `yarac`
compiled ruleset written. TP hit-set matrix via the kit-mirroring
validator: **18/18** (11 bundle files + 7 negative spot checks).

## 8. Limitations & known gaps

1. **No real samples** — the dominant constraint. Every TP claim is
   synthetic-only; the synthetic bundle reproduces the kit's documented
   bytes exactly (down to a byte-identical VBS reconstruction, hash-16
   verified), but real-world build diversity (packers, compilers, other
   builder versions) is untested. The kit author's own 25/25 validation
   against the real bundle backs the anchors, not this port's behavior
   on new builds.
2. **Kit doc quirk:** the writeup states an 853-byte struct but maps the
   `delay` slot at +0x3B4 (= 948) — past 853. The extractor reports the
   documented 853-byte struct size and scans a 0x400-byte window (which
   covers all documented slots, matching the kit's own scan design).
3. **Wide strings are doc-derived**: the kit documented the builder's
   wide-string storage and the LNK's counted-UTF-16 StringData; we
   byte-verified wide anchors against the synthetic bundle, not against
   real samples. If a future real bundle stores any anchor ANSI-only
   where we expect wide (or vice-versa), the extractor's detectors accept
   both spellings, but the YARA host/deployment rules require the wide
   forms exactly as the kit rule did.
4. **Name-anchored rules** (`Penumbra_Deployment_Files`, and the
   extractor's VBS/XML/LNK family checks) can in principle fire on a
   non-malware file that genuinely names `Penumbra.exe` (e.g., a
   legitimate game shortcut). Corpus FP scans are clean; treat
   single-rule chain-member hits as supporting evidence, not verdicts.
5. **`penumbraunbind` semantics folded in, not replicated**: the kit's
   second tool wrote carved payload/keyfile to disk; the KillStealers
   contract forbids loose writes, so carving is reported as JSON
   artifact metadata (offset/size/sha256) instead. Operators wanting the
   raw carved bytes can extract them at the reported offsets.
6. **Slot-role tentativeness**: `mutex`/`version`/`killurl`/`delay` roles
   are offset-mapped and flagged tentative (kit inferred them from
   log-string pairings); `webhook`/`webhook2` are value-verified. The
   JSON preserves the distinction.
7. **No first-seen/telemetry**: the kit materials contain no external
   campaign data (no C2 fetches were attempted; webhooks are documented
   values only), so no dates beyond the kit's build timestamps can be
   substantiated.
