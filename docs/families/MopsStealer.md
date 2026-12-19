# MopsStealer

## 1. Overview

Mops Stealer is the Windows modular botnet/stealer toolkit MalwareBazaar
tags `MopsStealer` (its Stealer module self-identifies as **"Mops Stealer
V3"** in its own log header); STEALINT tracks the family as **RedHive
Stealer**, the name that appears in its strings and in ETPRO Suricata
signatures. Active since July 2026, it has been delivered through
trojanized Claude Code / coding-agent skills (AIR Security's "TrojanPony"
research), a fake `libcurl.dll` side-loaded by a renamed, validly signed
Notepad++ updater, and — in its largest wave — more than 3,500 malicious
GitHub repositories across 350+ aged accounts (Socket, Nov 2026) whose
GitHub Actions workflows re-pull a fresh build from the operator's
staging host every hour. The kit's monetization is unusual among
infostealers: alongside the stealer module it ships a **miner module**
(Ravencoin via a public pool, XMRig through a C2-hosted proxy) and a
**rootkit hook DLL** (Microsoft Detours) that hides the operation from
process-manager tooling. The Stealer module is also one of the few
families collecting AI coding-agent configuration folders
(`%USERPROFILE%\.claude`, `.codex`, `.gemini`).

The 9-sample corpus analyzed here (MalwareBazaar pulls, 2026-12) spans
the whole toolchain, from dropper to rootkit:

| Build | Role | Masquerade identity | sha256 (first 12) |
|---|---|---|---|
| `bf3b28bb` | PowerShell dropper: repeating-key XOR-veiled hex payload; decodes to a two-stage downloader | (plain .ps1) | bf3b28bbf5c8 |
| `fa294a9c` | UAC-bypass loader: CMSTPLUA COM moniker + auto-elevate CLSID, `.strenc` section, registry chunk-staging formats | "RuntimeBroker.exe" / "Windows System Component" / Microsoft Corporation | fa294a9c80d8 |
| `40896ad7` | packed delivery build: PEB-walk bootstrap, junk-spray pool, encrypted stage-2 section | "cliphist.exe" / "Credential Vault Proxy" / Litware Devices | 40896ad71294 |
| `b5033b47` | packed delivery build (same architecture, own per-build keys/fillers) | "splhost.exe" / "Sync Engine Client" / Lucerne Publishing | b5033b47201b |
| `cc7021e3` | packed delivery build, later generation (normal code sections, deliberately broken import dir) | none | cc7021e39dee |
| `bc9bf28` | overlay carrier: 22 KB stub + 12.4 MB overlay (decoy MZ-records + shift-hex pool); stub strings golden-ratio XORed | "SessionHost.exe" / "Client Session Host" / Northwind Host Tools | bc9bf28fc87a |
| `ef41981` | overlay carrier, sibling stub (murmur3-keystream string layer) | "SessionHost.exe" / "Northwind Host Tools" | ef419815ce94 |
| `7061b5bc` | miner module manager: XMRig + kawpow/GPU module downloads, WinRing0x64.sys, embeds the rootkit DLL as RCDATA 101 | none (masquerades at runtime as RuntimeBroker/dllhost/winlogon) | 7061b5bc6792 |
| `5ab89c7` | rootkit hook DLL (Detours): Nt* hooks hide files/processes/registry; MalwareBazaar tag `rootkit` | (injected DLL, no exports) | 5ab89c7cb05b |

All builds are x64. The masquerade identities reuse Microsoft's fictional
sample companies (Litware, Lucerne, Northwind) — a builder template
shared across the packed rounds (`Client runtime module` FileDescription
appears in both packed builds).

## 2. Provenance

- Samples: 9 sha256-named MalwareBazaar pulls (AES zips, password
  `infected`), collected 2026-12; one sample additionally carries the
  `rootkit` tag.
- The miner (`7061b5bc`) and rootkit DLL (`5ab89c7`) hashes match,
  byte-for-byte, the "miner" and "rootkit dll" IOCs in the independent
  razecrs case-003 writeup (2026-12-08), and the rootkit DLL is
  embedded verbatim in the miner's RCDATA 101 (carved here statically;
  sha256 equality verified in-session).
- The dropper's staging host (`1egrbt[.]com`, `storage1.zip` →
  `vlc.exe`) matches MalwareBazaar-tagged downloads observed for this
  campaign; the same host also served the v0.3.8 Warden corpus's
  delivery chain, which is noted here as infrastructure overlap, not a
  builder relationship.
- Public references: Socket, "Mops Stealer and the AI Coding Agent
  Folder as Credential Prize" (B. Baskin, 2026-12); AIR Security
  TrojanPony research (Nov 2026); StepSecurity detection playbook
  (2026-12-08, with STEALINT/f4n6 IOCs); razecrs case-003 static
  analysis (2026-12-08). This round's findings were derived
  independently from the corpus bytes; the public writeups were used to
  cross-check the C2 protocol details that require live sockets (ports
  406/408/1488) and the wallet's chain activity.

## 3. Technical analysis (all findings static-verified)

**Dropper (PowerShell).** `bf3b28bb` is a one-liner: `$key='...'`,
`$hexblob='...'`, a decode loop XORing each hex byte with the
repeating 16-char key `KQpqOY8mmQIOfPha`, then `iex`. Decoded
statically: stage 1 writes a GUID-named `.ps1` to `%APPDATA%` and
relaunches hidden PowerShell (`-NoProfile -NonInteractive -WindowStyle
Hidden -ExecutionPolicy Bypass`); stage 2 logs to
`%APPDATA%\cache_log_816.log`, downloads
`https://1egrbt.com/storage1.zip` via `Net.WebClient`, extracts it,
runs `vlc.exe` (or the first `*.exe`) hidden, and self-deletes.

**UAC-bypass loader.** `fa294a9c` masquerades as
`RuntimeBroker.exe` ("Windows System Component", fake Microsoft
version `3.3.10489.620`) and carries the COM-moniker elevation pair
`Elevation:Administrator!new:` + CLSID
`{3E5FC7F9-9A51-4367-9063-A120244FBEC7}` (CMSTPLUA), plus the
registry chunk-staging format strings `%s_%s_chunk_` /
`%s_%s_tempchunk_%d` (the bot stores C2 modules as `HKCU\Software\
WinRAR\Libs` chunks per public reporting) and a `.strenc` section for
the rest of its strings.

**Packed delivery builds.** `40896ad7`, `b5033b47` and `cc7021e3`
carry a hand-crafted bootstrap (random-named sections; `cc7021e3`
keeps normal code-section names but breaks its import directory on
purpose). The bootstrap walks PEB → InMemoryOrderModuleList, finds a
section by 8-byte name comparison, and decrypts a stage-2 loader in
place: the encrypted section holds `N`-byte records of which only the
first 4 bytes are data (per-build record period), and the compacted
stream is XORed with a 16-byte rolling key. Both the key and the
target section name sit in plaintext in the pool —
`[16-byte key][8-byte own-section-name]` — which makes the whole
layer statically reversible:

| build | target section | key (hex) | record period | recovered stage-2 | sha256 (first 16) |
|---|---|---|---|---|---|
| 40896ad7 | `vhxdotnl` | f05b6469abb4633371e042c9daf7e72b | 76 | 23,040 B, `sub rsp,0x88` prologue | 828566a9a3560c20 |
| b5033b47 | `agtaqnfv` | d247a2bfcb04d3f6f77e3d2e282b8361 | 106 | 13,056 B | 81d0faecd02c5013 |
| cc7021e3 | `qholnbpd` | 8877e4d2d2d4a732993664c5ec1d8c11 | 144 | 6,456 B | 0c68b8ae5902ff9f |

The stage-2 loaders are hand-crafted x64 with per-build dword keys,
ROR-13 API hashing, and SHA-256 module verification. The remaining
11-13 MB "spray pool" section is a junk-spray encoding: per-region
fixed filler blocks (`q wzja` + `w rsnz ufgjw zbvv wqbasgo` in
40896ad7; `tqxexs eiiid zbhzmn` in b5033b47; three generations per
file) with 2-3 real data bytes embedded per 34-35-byte block. The
extractor recovers filler period and data positions by byte variance
and carves each region's interleaved stream (~228 KB per region;
three regions per build).

**Overlay carrier builds.** `bc9bf28` and `ef41981` are 22 KB stubs
("SessionHost.exe" / Northwind Host Tools) with 12-15 MB appended
overlays that begin with a **decoy MZ-record spray** — 24,811 and
32,439 records of `MZ\x90\x00` + 0xCC padding at a fixed 128-byte
stride — an anti-carving/anti-signature filler. Behind the spray sit
one or two shift-hex encoded pools (866,096 printable chars in
bc9bf28): a 16-char core alphabet (ASCII 0x2E..0x3D, i.e. nibble =
char − 0x2E) carries ~69% of the volume, interleaved with a ~79-char
secondary stream. The stub's command surface is stored as
golden-ratio-XORed UTF-16 — `plain[i] = cipher[i] ^
((0x9E3779B9 >> ((i%4)*8)) & 0xFFFF) ^ ((i*0x11 + 0x168) & 0xFFFF)`
— and the extractor brute-scans every even file offset to recover
the strings in the clear:

```
kernel32.dll, advapi32.dll, shell32.dll, runas,
C:\ProgramData\Windows\Microsoft
-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -Command "
Add-MpPreference -ExclusionPath <path>  (x2)
C:\Program Files\Windows Defender\MpCmdRun.exe
-AddExclusion -ExclusionPath <path>
SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths
SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths
\WindowsPowerShell\v1.0\powershell.exe
RuntimeBroker.exe, C:\Windows\System32\kernel32.dll
```

That is the whole evasion chain in one list: `runas` elevation, the
fake `RuntimeBroker.exe` install path, and **three** Defender
exclusion mechanisms (PowerShell `Add-MpPreference`, the Defender
registry keys, and `MpCmdRun -AddExclusion`). The sibling stub
`ef41981` replaces the golden-ratio layer with a **murmur3-finalizer
keystream expander** (counter += 0x9E3779B9, mixed with
`0x85ebca6b`/`0xC2B2AE35`, unrolled to emit bytes) — detected by its
code constants, not decoded by this extractor version.

**Miner module manager.** `7061b5bc` downloads its three components
over plain HTTP from the C2 — `GET /task/miner/cpumodule`,
`/task/miner/gpumodule`, `/task/miner/driver` — validates them,
drops everything into `C:\ProgramData\Microsoft\Network\wd\`
(wdhelper), and runs them with system-process names: XMRig as
`winlogon.exe` through the operator's proxy on the C2 IP, the GPU
miner as `dllhost.exe` with `--algo kawpow --server
rvn.2miners.com:3333 --user RPHLMPuJVxrvyfH9JVQg6stvGsdvMbppxL.AzureBotNet
--pass AzureBotNet -w 0 --intensity 40|60|100`, plus
`\WinRing0x64.sys` (the signed driver XMRig uses for MSR access). A
"game mode" (`[GPU] Game mode`) backs off when the foreground uses
>50% CPU for 20 seconds. The module embeds the rootkit DLL as
RCDATA 101 — carved here; sha256-equal to corpus sample `5ab89c7`.
On-chain, the wallet received 1,607 payouts totalling ~44,972 RVN
between 2026-07-16 and 2026-12-07 (public reporting).

**Rootkit hook DLL.** `5ab89c7` is an x64 DLL with Microsoft Detours
sections (`.detourc`/`.detourd`), a `.fptable` CFI table and a
310 KB unnamed high-entropy section that only gates startup. Its hook
set is plain code: `NtQueryDirectoryFile` (hides
dllhost.exe/winlogon.exe/WinRing0x64.sys/wdhelper/RuntimeBroker.exe
and any folder named `Windows`), `NtQuerySystemInformation` (hides
RuntimeBroker.exe/dllhost.exe/winlogon.exe/notepad.exe) and
`NtEnumerateKey`/`NtEnumerateValueKey` (hide the `Libs` module cache,
the `System` C2-override value and the `EventSystem` key). The miner
maps this DLL into Taskmgr.exe, perfmon.exe, regedit.exe,
explorer.exe, ProcessHacker.exe, SystemInformer.exe and windows
titled "process hacker"/"process monitor"/"system informer" — which
is why MalwareBazaar tags the sample `rootkit`: inside those tools
the real `C:\Windows` folder disappears. It also imports
`DisableThreadLibraryCalls` and the Suspend/Get/Set/Resume
ThreadContext quartet used for thread-hijacking injection into
dllhost.exe/RuntimeBroker.exe.

**C2 protocol (per public reporting; consistent with this corpus's
strings).** WebSocket over raw TCP 406 with the RFC 6455 *example*
key `dGhlIHNhbXBsZSBub25jZQ==`, plugin fetches `GET /task/<module>`
on TCP 408, stealer exfil as a plain ZIP over TCP 1488 after a
`stealer;<hwid>` banner; one IP (196.251.122[.]57, AS214351) has
served C2, modules, exfil, the XMRig proxy and miner downloads since
November. Domains seen for the family: `mops.to`, `mopsikimilie.cc`,
`mopsteam.cc`, `moooooooooooops.cv`, `msicenterservice.com`,
`votefortrump.info`, `intelij.cv`, with the
`^(lav|ini){6}\.duckdns\.org` fallback set.

## 4. YARA suite

`rules/mopsstealer_suite.yar` — three rules:

- `MopsStealer_Kit_ID` (weight 3): any single decisive anchor — the
  mining credentials/paths/C2 (wide), the Detours + Nt-hook shape,
  the `Elevation:Administrator!new:` + CMSTPLUA pair, the
  masquerade identity pairs, the decoy MZ-record spray
  (`#records >= 300`), or the junk-spray pool
  (`/[a-z]{2,8} /` token blocks, `#spray >= 2000` with
  `filesize > 900KB`; corpus 89,682-229,586 matches vs 79-148 on
  every negative, a 3-orders-of-magnitude margin).
- `MopsStealer_Dropper_ID` (weight 3): non-PE companion for the
  PowerShell dropper generation (XOR key literal + the
  `-bxor[int][char]` decoder tail).
- `MopsStealer_Kit_Support` (weight 1): 4-of lineage constants — the
  PEB-walk / ROR-13 / golden-ratio / murmur3 code signatures, the
  masquerade name battery (RuntimeBroker/dllhost/winlogon), the
  victim-tool watchdog (Taskmgr/ProcessHacker/SystemInformer/
  perfmon/regedit), the miner's wd-path and WinRing0 markers, and
  the chunk-staging format.

Two cross-family guards were added to `rules/wardenstealer_suite.yar`
this round: the `$pool` clause now requires `pe.overlay.size == 0`
(the Mops overlay stubs' 866 KB shift-hex pools would otherwise score
as Warden pools; every Warden pool fires inside sections), and the
`.fptable` clause now requires the Warden morphed-generation shape
(`.fptable` + `.tls` + no `.rsrc`) because `.fptable` is a generic
modern-Rust CFI artifact — also carried by this family's miner and
rootkit DLL. Warden corpus regression: 12/12 still firing.

## 5. Extractor

`toolsrc/mopsstealerextractor` (ships as `extractors/MopsStealer` +
`.exe`): standalone stdlib-only Go. Components: masquerade-identity
scan (wide), miner-anchor scan (mining credentials, module paths,
tool list), rootkit hook-DLL shape, UAC-bypass pair, decoy-MZ spray
census, junk-spray pool de-interleaving (dominant-filler discovery,
period detection, variance-based data-byte extraction, per-region
carve + sha256), **packed stage-2 recovery** (own-section-name key
table hunt, record-period brute force 60..146, x64-code-likeness
scoring — recovers all three packed builds' stage-2 in place),
golden-ratio wide-string brute-scan with a decisive-marker whitelist
(recovers the SessionHost stubs' Defender/UAC/masquerade commands),
murmur3-keystream detection, embedded-PE resource carving (RCDATA
101 → the rootkit DLL), shift-hex pool inventory, PS1 dropper
decoding, and the hand-crafted-loader lineage check. All anchor
literals are stored hex+XOR-0xA7-veiled so the compiled binaries are
invisible to the suite (repo FP-matrix standard; the golden-ratio
constant itself is pulled from the veiled table, not a Go literal).

## 6. IOCs (recovered statically from this corpus)

| type | value |
|---|---|
| download URL | `https://1egrbt.com/storage1.zip` (dropper, decoded stage 2) |
| masquerade file | `vlc.exe` (first `*.exe` from the zip) |
| dropper log | `%APPDATA%\cache_log_816.log` |
| dropper XOR key | `KQpqOY8mmQIOfPha` (this build generation) |
| C2 IP | `196.251.122[.]57` (wide string in the miner) |
| module paths | `/task/miner/cpumodule`, `/task/miner/gpumodule`, `/task/miner/driver` |
| miner drop dir | `C:\ProgramData\Microsoft\Network\wd\` (wdhelper) |
| kernel driver | `\WinRing0x64.sys` |
| mining pool | `rvn.2miners.com` (kawpow/RVN) |
| RVN wallet | `RPHLMPuJVxrvyfH9JVQg6stvGsdvMbppxL` (worker/pass `AzureBotNet`) |
| miner masquerades | `winlogon.exe` (XMRig), `dllhost.exe` (GPU), `RuntimeBroker.exe` |
| bot install path | `C:\ProgramData\Windows\Microsoft` (stubs' recovered strings; RuntimeBroker.exe) |
| Defender tampering | `Add-MpPreference -ExclusionPath`, `MpCmdRun.exe -AddExclusion`, `SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths`, `SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths` |
| UAC bypass | `Elevation:Administrator!new:` + CLSID `{3E5FC7F9-9A51-4367-9063-A120244FBEC7}` |
| hook set | `NtQueryDirectoryFile`, `NtQuerySystemInformation`, `NtEnumerateKey`, `NtEnumerateValueKey` |
| injection targets | `dllhost.exe`, `RuntimeBroker.exe` (+ explorer/task tools per reporting) |
| watchdog targets | `Taskmgr.exe`, `ProcessHacker.exe`, `SystemInformer.exe`, `perfmon.exe`, `regedit.exe` |
| masquerade identities | cliphist.exe/"Credential Vault Proxy"/Litware Devices; splhost.exe/"Sync Engine Client"/Lucerne Publishing; SessionHost.exe/"Northwind Host Tools"; RuntimeBroker.exe/"System Configuration Utility" |
| packed-build keys | 40896ad7: `f05b…e72b`/period 76; b5033b47: `d247…8361`/106; cc7021e3: `8877…8c11`/144 |
| embedded DLL | RCDATA 101 in the miner = the rootkit hook DLL (sha256 `5ab89c7cb05b9e8f2a5ec4b95bf982580de10012f11d17f385b8aac797a0428f`) |
| wire (per public reporting) | TCP 406/408/1488; WebSocket key `dGhlIHNhbXBsZSBub25jZQ==` |

## 7. Validation record

`work/validations/mops-stealer.json` — extractor positives 9/9 with
the expected component sets (miner+rootkit+embedded-DLL for the
miner; rootkit shape for the DLL; masquerade+spray+stage-2 for each
packed build; masquerade+MZ-spray+golden-ratio-strings+shift-hex for
the overlay stubs; UAC-pair for the loader; decoded PS1 for the
dropper); negatives 38/38 clean (the 10-build Warden corpus + the
unpacked Warden form, the mystic/oksi/remus/rusty/stealc/warden
extractor binaries, the compiled MopsStealer extractors themselves,
both pipeline binaries and all 16 fixtures), exit 0,
`identified:false` everywhere. YARA: `Kit_ID` fires 9/9
(8 PEs + the PS1 via `Dropper_ID`), `Support` adds context on 5
builds; 0 fires on the 137-file negative set; 0 cross-fires of the
Mops suite on the Warden corpus and 0 of the Warden suite on the
Mops corpus after the two v0.3.9 guards.

## 8. Limitations

- The packed builds' spray data streams and the overlay pools' second
  layer are encrypted with per-build ciphers (public reporting:
  FNV-1a-64-seeded xorshift keystream + a tweaked AES-256-CTR for the
  installer blob; per-build dword keys in the morphed stage-2 code).
  This round decrypts the stage-2 loaders themselves, and inventories,
  de-interleaves, carves and hashes the spray data streams — it does
  not decrypt the embedded payload.
- The murmur3-keystream string layer (ef41981) is detected but not
  decoded: its per-build seed is materialized by code this round does
  not emulate.
- The dropper rule keys on this generation's literal XOR key and
  decoder tail; new dropper generations will need their key recovered
  (the extractor decodes any repeating-key hex veil generically).
- C2 ports/protocol details (406/408/1488, WebSocket handshake) are
  taken from public reporting of live C2 sessions; this corpus's
  binaries carry the C2 IP and the module paths, not the full wire
  protocol, statically.
- The rootkit DLL's unnamed 310 KB section gates startup and (per
  reporting) decrypts nothing; it is inventoried as opaque.
