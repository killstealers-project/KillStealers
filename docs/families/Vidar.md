# Vidar (1.9.4 "vidar 194" cracked kit lineage)

**Family label:** `Vidar` · **Suite:** `rules/vidar_suite.yar` · **Extractor:**
`toolsrc/vidarextractor/` · **Version of record:** kit "vidar 194" (leak
THREAD-20261201-072343-8WSOOG, 2026-12-01), targeting the genuine Vidar
Stealer Pro 1.9.4 lineage it was rebuilt from.

> TLP:AMBER. All analysis below is static. No sample, builder, stub or panel
> binary was ever executed; the kit shipped no binaries to this workspace and
> true-positive validation is **synthetic-only** (see §7).

---

## 1. Family overview

Vidar is a long-running MaaS info-stealer for Windows. The material analyzed
here is the *"vidar 194"* release: a 315-file archive leaked on
thread-community on 1 December 2026 and advertised as a cracked copy of the
**Vidar Stealer Pro operation kit, version 1.9.4** (outer archive
WinZip-AES-256, password `THREAD_INFECTED`, HMAC-SHA256 signed manifest,
ArchiveId THREAD-20261201-072343-8WSOOG). It is a three-layer rebuild, not the
original source:

1. **RE artifacts of a genuine packed Vidar 1.9.4 sample** — an unpacked dump
   (`junk_bytes_unpacked/unpacked.exe`, 948,773 B, sha256
   `d300a53db8c9edb9c739103bc5b2fa7d1832499eec90fd5e941446f77ed5a916`), an IDA
   database, 197 recovered plaintext strings and a recovered 8×32-byte
   master-key ring.
2. **A clean-room C11 reconstruction of the client** (14 sources + 13 headers,
   CMake + MSVC 2022) that compiles to the shipped 66,048-byte console-PE stub
   template (`panel/stub/stub.exe`, sha256
   `338fbf5e84649caca63f1ed34e65d484f978352c31d1b49dcf7e40b51925ff58`, link
   2026-11-19 19:46:54Z, unsigned).
3. **A Python replacement panel** (stdlib-only `server.py`, 1,492 lines)
   serving the captured genuine Vidar Pro web frontend — a 1,075,398-byte Vue
   runtime-core 3.5.27 SPA (`assets/index-BnIHw2Ma.js`, ru locale, disguised as
   a "V-LAN" ISP subscriber cabinet) — with gate, SQLite indexing and builder
   functions, plus open `register` action and default credentials
   `admin/admin` (owner) / `worker/worker` (staff).

Byte-level lineage between the reconstruction and the genuine sample is
provable: all three 256-byte S-box tables and all eight 615-byte bytecode
programs of the original crypter's key-generation VM are present,
**byte-identical**, in both binaries (kit report Table 2). The release is
brand-patched with `cracked by t.me/europoldogs`.

Capabilities (client): recon report of the host; environment scoring with
early exit; Chromium credential/cookie theft across 5 roots incl. Chrome v20
App-Bound Encryption (InteliX-derived SYSTEM-impersonation bypass via
winlogon.exe); Discord token scraping (dQw4w9WgXcQ-prefixed leveldb values);
Steam ssfn/config/JWT theft with DPAPI; Telegram `tdata` copy; crypto-wallet
copies (Exodus/Ethereum/Electrum); removable-drive sweep; a hard-coded
3-rule file grabber (browsers/wallets/documents); a downloader+loader
(not invoked by `run()`); staging into `%TEMP%\vidar_<8 hex>` and 1 MiB-block
chunked upload to the gate. The genuine 1.9.4 sample additionally had
(recovered strings): headless-browser relaunch for ABE, direct NT syscalls,
WinSCP/cloud-token theft, a dead-drop resolver, Restart-Manager file-lock
awareness, self-delete, and a wider browser matrix — none present in the
reconstruction.

The client has **no mutex**; the persistent staging directory
`%TEMP%\vidar_<8 lowercase hex>` is the host execution marker (dry runs leave
it in place — there is no self-cleanup).

## 2. Kit provenance (ZAI extractor kit)

The ZAI `Vidar_(194)_Extractor_Work` directory contains exactly:

| File | Size | Contents / what we did with it |
|---|---|---|
| `Vidar_194_Cracked_Kit_Analysis_Report.pdf` | 1,038,878 B (16 pp.) | Full static-analysis report (primary source). Read in full; all §1/§3/§6 facts, the marker list and the crypto constants below derive from it. |
| `iocs.json` | 4.3 KB | IOC quick-ref (hashes, overlay format, marker strings, staging layout, network indicators, master-key ring, panel facts). Used verbatim for §6 and the extractor's fixed IOC facts. |
| `vidar_kit.yar` | 3.3 KB | 5 kit-internal rules (stub hash, stub markers, VD01 overlay, VM tables, panel backend). Ported/restructured into the house-style suite; provenance noted per rule. |
| `vidar_config_extractor.py` | 8.5 KB | Overlay reader + 34-entry marker table with module attribution. Ported to Go (`readOverlay`, `markers`). |
| `vidar_bundle_parser.py` | 10.5 KB | Gate-bundle parser (`u16 \| u64 \| name \| data`), `_recon.txt` indexer, panel-dir/SQLite mode. Ported the bundle+recon logic to Go (in-memory; panel-dir mode is out of the single-file extractor contract). |
| `vidar_vm_crypto.py` | 10.4 KB | Bytecode-VM keygen + string stream cipher, `--verify` reproduces the 8 master keys + 2 check strings. Ported to Go (`runVMProgram`, `streamDecrypt`); verified 8/8 + both check strings on every extractor run. |
| `vm_tables.json` | 11.7 KB | The three S-boxes, eight 615-byte VM programs, two verification blobs. **Embedded as generated Go source** (`tables.go`, generated by `gen/gen_tables.py` in the brief dir) — the extractor never reads the JSON from disk and runs standalone. |
| `fig1_architecture.png`, `fig2_c2flow.png` | — | Architecture/C2-flow diagrams (kit figures 1-2; not viewable in this environment). |

**Authorship:** per the kit owner, this family's kit materials were authored by
**GLM-5.x** (a "pretty new" family in the ZAI extractor kit set). The PDF
itself is branded "Prepared by Z.ai · Threat Analysis". The tables inside the
kit are recovered verbatim from the genuine Vidar 1.9.4 sample (the kit's own
lineage proof), so rule bytes key on the malware's constants, not on the
repackager's code style.

The kit shipped **no sample binaries** — neither the stub template nor the
unpacked original was provided to KillStealers; both exist only as documented
hashes. Consequence for validation: §7.

## 3. Technical analysis

### 3.1 Client flow and launch gate

`main.c` dispatches: `--selftest` (crypto self-check + environment report),
`--v20-disp/com/test` (ABE diagnostics); the normal branch requires the exact
argument **`--puiyxdrpf9`** (recovered from the original's `sub_142312A9C`,
which reads `GetCommandLineA`) and exits with code 1 otherwise. Normal run:
build `%TEMP%\vidar_<GetTickCount hex>` → print recon → score environment →
early-return at score ≥ 4 → stealer + grabber into staging → write
`_recon.txt` → load C2 config (overlay, else `config.ini` beside the exe) →
upload staging tree only if a config exists (no config = harmless dry run).

### 3.2 String-cipher VM (the lineage anchor)

The genuine 1.9.4 protects its ~198 strings with a custom interpreter
(vm_crypto.c): **eight 615-byte bytecode programs**, 13 opcodes, two
accumulators seeded `0x3B`/159, two chained S-boxes `g_box_a`/`g_box_b`,
byte rotates/multiplies; each program emits exactly 32 bytes — the key ring
(recovered: `byte_1423845D0..byte_1423846B0`). Strings use a stream cipher:
16-byte key + 8-byte nonce (`salt[i] ^ key[16+i]`) drive four 32-bit mixers
(FNV-1a prime 0x01000193, golden ratio 0x9E3779B9, multipliers
0x21022083/0xA93ED997/0xECBD86B5, constants 0x687F35BE/0x01EADC2F/0x4C4F192C/
0x399D282E, seeds 0xD52E7E83/0x740CE757/0xDA673023/0x2129E8AB) folded through
the third S-box `g_box_c`. The kit reproduces all 8 keys and decrypts two
recovered verification blobs: key 4 → `--puiyxdrpf9` (launch flag site
`sub_142337B18`), key 3 → `"\nLogin: "` (log line site `sub_1422FAE04`).
Our Go port reproduces both on every run (`vm_crypto_selftest` in the output
JSON: `keys_match: "8/8"`, `check_strings_ok: true`).

Table placement (byte-identical in both binaries):

| Blob | Size | Offset in unpacked.exe | Offset in stub.exe |
|---|---|---|---|
| g_box_a / g_box_b / g_box_c | 3×256 B | 0x82420 / 0x82520 / 0x826e0 | 0x9d30 / 0x9e30 / 0x9f30 |
| g_vm_blobs[0..7] | 8×615 B | 0x82950 … 0x83a70 | 0xa030 … 0xb101 |

### 3.3 Recon report (`_recon.txt`)

Fixed 11-line key:value text: `HWID:` (first 16 hex chars of MD5(volume
serial | MachineGuid | CPU name), grouped 8-8), `MD5:` (full digest),
`Windows:` (build ≥ 22000 ⇒ "Windows 11"), `Local Time:` (time-of-day only —
**no date, no timezone**), `computer:` (`HOST\user`), `cpu:`, `cores: %u
threads`, `ram:` (bytes >> 20), `gpu:`, `antivirus:`. ⚠ The AV line is
**mis-mapped**: an 11-entry process list is mapped through a vendors array
indexed `i % 10`, so Defender's `MsMpEng.exe` is reported as "Kaspersky" —
treat the AV field as unreliable when reading panel data.

### 3.4 Anti-analysis (evasion.c)

Seven heuristic checks sum to a score; ≥4 aborts before collection: CPUID leaf
1 ECX bit 31 (hypervisor); CPUID 0x40000000 vendor strings (VMware, KVM,
TCG/QEMU, Microsoft Hv); >2 of ten VM registry keys + `SystemBiosVersion`
containing VBOX/QEMU/VMware; twelve VM drivers under `System32\drivers`
(incl. `vmmouse.sys`); 16-process analyst blacklist (incl. `x64dbg.exe`,
`wireshark.exe`); six virtualisation OUI prefixes; rdtsc delta around
`Sleep(50)` (< 1M cycles ⇒ hooked). Registry probe keys include
`SOFTWARE\Oracle\VirtualBox Guest Additions`.

### 3.5 Credential theft

- **Chromium** (Chrome/Edge/Brave/Vivaldi/Yandex): copies `Login Data`,
  `Cookies`, `Web Data`, `Local State`, `History` per profile (profile-prefixed
  names), resolves `winsqlite3.dll` at runtime and reads live DBs with
  `SELECT origin_url, username_value, password_value FROM logins` /
  `SELECT host_key, name, value, encrypted_value FROM cookies`; decrypted rows
  go to `passwords.txt` / `cookies.txt` as `url|login|password` triplets.
- **v10 envelope**: base64 DPAPI blob from Local State `encrypted_key` +
  AES-256-GCM (12-byte nonce, 16-byte tag).
- **v20 (App-Bound Encryption, Chrome 127+)**: `app_bound_encrypted_key`
  unwrap via SeDebugPrivilege → `winlogon.exe` SYSTEM-token impersonation →
  DPAPI as SYSTEM, then as user; blob parsed by flag with fixed InteliX keys
  (flag 1 AES-GCM K1, flag 2 ChaCha20-Poly1305 K2, flags 3/4 NCryptDecrypt
  via CNG storage keys `Google Chromekey1-3`, optionally XOR K3); plus two COM
  paths to Chrome's elevation service (IElevator CLSID
  708860E0-F641-4611-8895-7D86-7DD3675B). Requires elevation; silently
  degrades to v10 otherwise.
- **Discord** (+Canary/PTB): `.log/.ldb/.sqlite` scan for `mfa.<80+>` /
  `(MT|OD)<22-24>.<6>.<25-110>` tokens; `dQw4w9WgXcQ`-prefixed values decrypted
  with the browser v10 key; dedup, cap 512 → `discord.txt`.
- **Steam**: `ssfn*`, `config\*.vdf`, `loginusers.vdf` accounts; hex blobs
  ≥500 chars in `local.vdf` DPAPI-decrypted with the account name as entropy →
  `steam_jwt.txt` (`account|jwt`).
- **Telegram**: `%APPDATA%\Telegram Desktop\tdata` copy (depth 1, 32 MB cap).
- **Wallets**: `Exodus\exodus.wallet`, `Electrum\wallets`, `Ethereum\keystore`
  (depth 2, 32 MB each). **Removable drives**: D..Z `DRIVE_REMOVABLE` sweep
  (depth 1, 16 MB; `VIDAR_NO_REMOVABLE` disables).
- **File grabber** (hard-coded rules, panel editor not propagated):
  `%LOCALAPPDATA%` browser DBs (8 MB/file, 64 MB, depth 5); `%APPDATA%`
  `wallet.dat|*.ldb|*.sqlite|keys.json` (4 MB, 32 MB, depth 6);
  `Desktop` `*.txt|*.pdf|*.docx|*.xlsx|*.kdbx` (16 MB, 32 MB, depth 2).
- **Loader** (present, never called by `run()`): URL download + hidden
  `powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden` launch.

### 3.6 C2 protocol and build configuration

The builder appends a fixed-size overlay to the stub: **`url[256] | build[64]
| token[64] | u32 length | "VD01"`** (magic u32 LE 0x31304456; length 0x188 =
392 for the standard 384-byte config + 8). The client reads it from the file
tail; no resource, registry or hardcoded domain. If absent, it falls back to
`config.ini` next to the executable (`[c2]` `url`/`build`/`token`).

Exfiltration packs the staging tree: per file **`u16 name_len | u64 data_size
| utf-8 relative path | raw bytes`** (empty files skipped, 64 MB cap), POSTed
in 1 MiB blocks to the gate (`POST /api/gate`, `Content-Type:
application/octet-stream`, headers `X-Build`, `X-Token`, `X-Block: i/total`).
Kit-build user agent: **`reconstructed/1.0`** (genuine 1.9.4 uses a
browser-like UA); TLS certificate errors are ignored (unknown CA + CN mismatch
accepted). Ack quirk: a block counts as delivered when the response body
merely contains the substring "ok" — the panel's `bad_token` reply embeds
"token" (contains "ok"), so **rejected uploads can be reported as success
client-side**; the server's SQLite rows are the authoritative record.

Decoded overlay example (from the kit's validation matrix, mirrored by our
synthetic construct):

```
url    = https://<gate host>/api/gate      (256-byte field, NUL padded)
build  = <profile name>                     (64-byte field)  -> campaign ID
token  = <32-byte hex>                     (64-byte field)  -> X-Token
len    = 0x188                              (u32 LE)
magic  = "VD01"                             (u32 LE 0x31304456)
```

### 3.7 Panel (server.py replacement)

ThreadingHTTPServer, stdlib only; serves the captured Vue 3.5.27 SPA +
`/api/*` endpoints keyed by a JSON `action` field; sessions follow the SPA's
`uuid36_hex24` grammar; software TOTP (HMAC-SHA1, 30 s step, ±1 window);
`register` action creates owner accounts with no invite check. Gate ingest
(`_parse_bundle`): tolerant bundle parse (truncated final entry silently
dropped — "processed" status never guarantees completeness), token checked
against the builds table only when ≥1 build exists, log IDs from 1001, entries
written under `data/logs/<id>/`, `_recon.txt` parsed by first-colon key:value
split. SQLite tables: `logs`, `passwords`, `cookies`, `files`, `tokens`,
`builds`. Data-quality traps for investigators: UI card counts (`_log_row`
counts `ST["cards"]` which is never populated — always zero), wallet counts
hard-coded zero, version string hard-coded "v1.9.4", dashboard chart synthetic
(`max(1, len % 3)` per day), country filter fixed NL/DE/US, screenshot endpoint
static SVG, subscription expiry always now+333 days, password rows include
empty-decryption records, token buckets re-appended on every ingest
(duplicated in UI), favourite/archive not persisted, aggregate ZIP export
raises KeyError when any cookie row exists (per-log ZIPs are the correct
export path).

### 3.8 Version differences (genuine 1.9.4 vs kit reconstruction)

| Property | Genuine 1.9.4 | Kit reconstruction / builds |
|---|---|---|
| Subsystem | GUI | **console** |
| Packing | "junk bytes" crypter, packed | unpacked |
| Strings | 198 VM-encrypted | cleartext literals |
| Config | recovered 37-byte overlay, dead-drop resolver | VD01 overlay / config.ini |
| Extras | headless-browser ABE relaunch, NT syscalls, WinSCP/cloud tokens, self-delete, Restart Manager, wide browser matrix | none of these |
| User agent | browser-like | `reconstructed/1.0` |

## 4. YARA suite (`rules/vidar_suite.yar`)

All rules set `meta.family = "Vidar"`. PE-targeting rules carry the
`uint16(0) == 0x5A4D` guard; non-PE artifacts use `uint16(0) != 0x5A4D` +
size bounds (and a first-entry length guard for bundles). No wide strings
(all kit markers are ASCII). Score = sum of matched weights.

| Rule | W | Detects what | Validated against |
|---|---|---|---|
| `VIDAR_Stub_Template_Hash` | 5 | exact SHA-256 pin of the 66,048 B kit stub template | compile-validated only (kit shipped no binaries; hash from kit report/iocs.json) |
| `VIDAR_Kit_Stub_Markers` | 5 | client fingerprint: `--puiyxdrpf9` + ≥2 recon templates + stealer summary + ≥2 of SQL/ABE/winsqlite + ≥1 wallet path | `vidar_built_sample.bin`, `vidar_stub_nooverlay.bin` (synthetic) |
| `VIDAR_VD01_Overlay` | 4 | PE ending in `VD01` magic + plausible u32 length (≥384, <4096) | `vidar_built_sample.bin` (synthetic) |
| `VIDAR_VM_Keygen_Tables` | 5 | both keygen S-box heads + shared VM-program prologue (byte-identical in genuine unpacked 1.9.4 and all kit builds) | both PE synthetics (rule bytes verified against kit `vm_tables.json`) |
| `VIDAR_KBuilt_Sample` | 4 | cluster: stub strings **and** (VM tables **or** VD01 overlay) = a builder-produced sample | both PE synthetics |
| `VIDAR_Gate_Bundle` | 3 | non-PE exfil bundle: sane first u16 entry length + ≥4 staging entry names + `HWID: ` format | `vidar_gate_bundle.bin` (synthetic) |
| `VIDAR_Panel_Backend` | 3 | non-PE panel backend: ≥3 of `"/api/gate"` / brand patch / `_parse_bundle` / `b"VD01"` / default admin creds | `vidar_panel_server_synthetic.txt` (synthetic) |
| `VIDAR_Config_INI_Fallback` | 2 | small non-PE INI with the exact `[c2]` url/build/token keys | `vidar_config_ini.txt` (synthetic) |

Private helpers: `Vidar_Kit_Stub_Strings` (16-string combination),
`Vidar_VM_Table_Bytes` (S-box heads + VM prologue). FP discipline: the
generic Chromium-theft strings `app_bound_encrypted_key`, `dQw4w9WgXcQ`,
"Google Chromekey" and `winsqlite3` DO occur in the cross-family corpus
(InteliX-derived Aesthetic `.cs` files, `Microsoft.Data.Sqlite.dll`) and are
therefore never used as standalone conditions — only inside the 8-string
combination of `VIDAR_Kit_Stub_Markers`.

A kit-built sample scores **18** (5+4+5+4); a pristine-shape stub **14**;
capture artifacts score 3, sidecar INI 2 (context; pipeline family scoring
relies on the PE rules).

## 5. Extractor (`toolsrc/vidarextractor/`)

Package `main`, Go stdlib only, cross-compiles for windows/amd64 and
linux/amd64 (no cgo). Implements the KillStealers extractor contract
(EXTRACTOR_SPEC.md §3): `argv[1]` = sample; writes
`Vidar_extractor_output.json` to the CWD; prints
`KSEXTRACT:JSONFILE:<path>`; exit 0 on completion even when
`identified:false`. Logic ported from the kit's three Python tools (provenance
in the file header); VM tables embedded via generated `tables.go` (binary is
standalone, never reads `vm_tables.json`).

Recognized components: `vd01-overlay` (gate URL / build ID / panel token /
overlay offset+length), `kit-stub-strings` (34-entry marker table with module
attribution + offsets), `vm-keygen-tables` (full-table + full-blob search for
the three S-boxes and 8 programs; offsets reported; requires box_a + box_b +
≥1 blob), `gate-bundle` (in-memory parse + `_recon.txt` indexing + row counts
+ sensitive-file flagging; no loose files written), `panel-backend`,
`config-ini-fallback` (support evidence, never sets `identified` alone).
Every run also performs the VM crypto self-check (reproduces the 8-key ring
and both verification strings) and reports it as `vm_crypto_selftest`.

CLI:

```
extractors/Vidar.exe <sample>
  -> stdout: [Vidar] progress lines + KSEXTRACT:JSONFILE:Vidar_extractor_output.json
```

Worked example (Linux build against the synthetic kit-built sample,
`extractor_output_vidar_built_sample.bin.json`, trimmed):

```json
{
  "tool": "VidarExtractor", "version": "1.0.0", "family": "Vidar",
  "identified": true,
  "components": ["vd01-overlay", "kit-stub-strings", "vm-keygen-tables"],
  "input": { "sha256": "ab0863c2...", "size": 8072 },
  "pe": { "is_pe": true, "machine": "0x8664", "subsystem": 3,
          "timestamp_utc": "2026-11-19T19:46:54Z",
          "sections": [{ "name": ".rdata", "raw_size": 6656, "entropy": 5.15 }] },
  "config": {
    "gate_url": "http://vidar-kit-synthetic.invalid/api/gate",
    "build_id": "SYNTH-PROFILE-194",
    "panel_token": "deadbeefcafe0123456789abcdef00112233",
    "overlay_offset": 7680, "overlay_len": 384,
    "launch_flag": "--puiyxdrpf9",
    "staging_dir": "%TEMP%\\vidar_<8 hex>",
    "user_agent": "reconstructed/1.0",
    "version": "1.9.4 (VM tables byte-identical with genuine lineage)"
  },
  "vm_crypto_selftest": { "keys_match": "8/8", "check_strings_ok": true, "programs": 8 },
  "markers": [ { "marker": "--puiyxdrpf9", "offset": "0x400", "meaning": "mandatory launch flag (original sub_142312A9C / main.c gate)" }, "...33 more..." ],
  "iocs": { "c2": ["http://vidar-kit-synthetic.invalid/api/gate"],
            "campaign": ["SYNTH-PROFILE-194"],
            "other": ["panel token (X-Token): deadbeef...", "mandatory launch argument: --puiyxdrpf9", "staging directory: %TEMP%\\vidar_<8 lowercase hex> (persists...)", "kit-build user agent: reconstructed/1.0", "exfil: POST /api/gate ... X-Build/X-Token/X-Block, 1 MiB blocks", "TLS: certificate errors ignored by the client", "no mutex is used by this family; the staging directory is the execution marker"] },
  "artifacts": [ { "type": "vd01-build-config", "detail": { "url": "...", "build": "...", "token": "...", "offset": 7680, "len": 384 } },
                 { "type": "kit-stub-markers", "count": 34 },
                 { "type": "vm-keygen-tables", "offsets": { "g_box_a": 1723, "g_box_b": 1979, "g_box_c": 2235, "g_vm_blobs_first": 2491, "g_vm_blobs_identical": 8 } } ],
  "notes": "verdict: Vidar component identified; ..."
}
```

## 6. IOCs

Config-supplied **per build** (from the VD01 overlay / `config.ini`): gate URL,
build/profile name (campaign ID), panel token. Fixed for the family/kit:

- Launch argument: **`--puiyxdrpf9`** (mandatory, recovered from the genuine
  1.9.4 binary)
- Overlay magic: **`VD01`** (u32 LE 0x31304456) preceded by u32 length
  (standard 0x188 = 392)
- Staging directory: **`%TEMP%\vidar_<8 lowercase hex>`** (+ fixed staging
  set: `_recon.txt`, `passwords.txt`, `cookies.txt`, `discord.txt`,
  `steam_jwt.txt`, `chromium\`, `firefox\`, `wallets\`, `telegram\tdata\`,
  `steam\`, `removable\`)
- Gate: `POST /api/gate`, `Content-Type: application/octet-stream`, headers
  `X-Build` / `X-Token` / `X-Block: n/total`, 1 MiB blocks; kit-build UA
  **`reconstructed/1.0`**; client accepts any TLS certificate
- Fallback config sidecar: `config.ini` with `[c2]` `url`/`build`/`token`
- Kit stub template: sha256
  `338fbf5e84649caca63f1ed34e65d484f978352c31d1b49dcf7e40b51925ff58`
  (66,048 B, AMD64 console, 2026-11-19 19:46:54Z, unsigned)
- Genuine unpacked 1.9.4: sha256
  `d300a53db8c9edb9c739103bc5b2fa7d1832499eec90fd5e941446f77ed5a916`
  (948,773 B, GUI, 37-byte trailing overlay)
- VM S-box heads: `39 7c 2b f1 b3 fd 07 c0 b8 9b b9 90 11 10 31 c3` (box_a),
  `94 d5 e9 26 01 05 f1 e6 e5 04 ee 2c bb 91 60 03` (box_b); master-key ring:
  8×32 bytes (`590b22a7…`, `cc9a1910…`, `c12ea3e6…`, `d4a38f39…`,
  `dad9f067…`, `aa293780…`, `1fd7b445…`, `baf8b65b…` — full hex in
  `iocs.json`/extractor output)
- Panel: brand string **`cracked by t.me/europoldogs`**; default credentials
  `admin/admin` (owner), `worker/worker` (staff); open `register` action on
  `/api/user`; SPA bundle `assets/index-BnIHw2Ma.js` (1,075,398 B, Vue
  runtime-core 3.5.27, ru locale) disguised as a "V-LAN ISP subscriber
  cabinet" (Личный кабинет абонента)
- Evasion artifacts: `SystemBiosVersion` probes, `vmmouse.sys`,
  `SOFTWARE\Oracle\VirtualBox Guest Additions`, `x64dbg.exe`,
  `wireshark.exe` blacklisting
- **No mutex** exists in this family (common Vidar mutex IOCs like
  `VIDAR`/`{F54A7A41-...}` from older public samples do not apply to 1.9.4);
  the staging directory is the execution marker.

No live C2 host is shipped with the kit (the panel is a replacement backend;
the leak contains no victim logs, no panel/data directory, no operation
history). All C2 values observed during our validation are synthetic
`.invalid` URLs.

## 7. Validation record

**TP validation is synthetic-only for this family** — the kit arrived with no
binaries (neither the stub template nor the genuine sample was provided).
Synthetic constructs (in `work/family_briefs/Vidar/`, built by
`gen/gen_synthetic.py` from the kit's own documented marker bytes; all C2
values use the reserved `.invalid` TLD; nothing executes):

| File | sha256 | Rules hit | Score |
|---|---|---|---|
| `vidar_built_sample.bin` (valid PE64, 34 markers + VM tables + VD01 overlay) | `ab0863c27566e0a818ab15d93334ce6a2eec4eb7c1f958990a2046006f4c2023` | Kit_Stub_Markers 5, VD01_Overlay 4, VM_Keygen_Tables 5, KBuilt_Sample 4 | **18** |
| `vidar_stub_nooverlay.bin` (same, pristine-template shape) | `60fedadc040ab36c997888226afb09de1b8a64fc65195f4f35533382d2d9ace4` | Kit_Stub_Markers 5, VM_Keygen_Tables 5, KBuilt_Sample 4 | **14** |
| `vidar_gate_bundle.bin` (7-entry exfil bundle incl. `_recon.txt`) | `814367977fd6a48b455997d77b9f311ef1205547e1914cbd532d2ddb71a3c0d4` | Gate_Bundle 3 | 3 |
| `vidar_panel_server_synthetic.txt` | `aba778f343385d48def48df7bbed944aa72c4c048123d14213336793e84e9eed` | Panel_Backend 3 | 3 |
| `vidar_config_ini.txt` | `ef03134cd7b7e966b9a3825e324f938ed85233c1fd78a8413b2227ae8d72a56b` | Config_INI_Fallback 2 | 2 |

FP scans (`yara --fail-on-warnings -r rules/vidar_suite.yar …`): cross-family
corpus `/home/z/my-project/work/samples/` (aesthetic, octalyn, phantom, raven,
unix — binaries and `.cs` sources) **0 hits**; `testdata/fixtures/` **0 hits**;
Titan analysis artifacts **0 hits**. Known-colliding generic strings
(`app_bound_encrypted_key`, `dQw4w9WgXcQ`, "Google Chromekey", `winsqlite3`)
occur in the corpus but are never standalone rule conditions.

Suite compiles clean: `yara --fail-on-warnings` exit 0, `yarac` exit 0.

Extractor: both GOOS builds succeed (`go build` linux/amd64 + windows/amd64,
go vet/gofmt clean). Self-tests: all five synthetics produce the expected
component sets and exit 0 (outputs saved as `extractor_output_*.json`);
negatives — `clean_msvc_hello.bin` fixture and a live Aesthetic stealer sample
— return `identified:false`, exit 0. Robustness: 50 MB random file → 0.5 s,
exit 0; truncated 2-byte PE → exit 0. VM crypto port reproduces the recovered
8-key ring and both verification strings on every run (8/8).

Full command log: `work/family_briefs/Vidar/validation.txt`.

## 8. Limitations & known gaps

1. **Sample-less TP validation.** No real Vidar binary exists in this
   workspace; all positives are synthetic constructs. Rules key on bytes
   documented by the kit (marker strings, VM table heads, overlay layout,
   staging names), so fidelity to the real artifacts is high but not proven
   against the binaries themselves. When a genuine kit-built sample is
   obtained, re-run the TP matrix.
2. **`VIDAR_Stub_Template_Hash`** can never fire on anything we possess (the
   template binary was not shipped). Compile-validated only; retained as an
   exact pin for seized template copies.
3. **Packed genuine 1.9.4 has no signature.** Wild genuine samples are packed
   by the "junk bytes" crypter; their VM tables and strings are invisible
   until unpacked. The suite detects the unpacked inner image
   (`VIDAR_VM_Keygen_Tables`) and kit builds (unpacked by design). There is no
   known outer-layer signature — a generic-packer workflow (DIE + packer YARA
   + unpacker) is required before Vidar rules can see a packed genuine sample.
4. **Other Vidar versions.** `--puiyxdrpf9` and the VM tables are 1.9.4-lineage
   constants; older/newer Vidar versions (different crypter generations,
   different launch flags, no VD01 overlay) will not match the kit-lineage
   rules. Extending to other versions needs their own recovered constants.
5. **Gate-bundle rule is format-based** (weight 3, medium): a non-bundle file
   that opens with a low u16 and lists ≥4 staging names + the `HWID: `
   format could fire (e.g. an analyst's writeup laid out that way). The
   structural first-entry guard removed the kit's own `iocs.json` hit; residual
   risk is documented and accepted for a hunting rule.
6. **Panel-dir mode not ported.** The kit's `--panel-dir`/SQLite inventory mode
   operates on a directory tree, not a single sample file, and is outside the
   extractor contract; responders should keep using the kit's Python tool for
   seized-panel triage.
7. **Client-side success detection is unreliable** (substring "ok" ack): when
   correlating client and server logs, trust the panel's SQLite rows.
8. **config.ini alone is not identification** (weight 2, extractor reports
   `identified:false` with component `config-ini-fallback`) — it is a support
   artifact next to a binary, and the pipeline never feeds it as the working
   sample.
