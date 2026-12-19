# Pony — family reference

Pony (a.k.a. **FareIT**) is the **classic forum-sold FTP/password
stealer** (2012-era), present in the corpus in two generations: **v1.9**
(full MASM32 source + Delphi builder + PHP panel, TrojanForge leak —
"Leaked for TrojanForge.com", official thread
`http://trojanforge.com/showthread.php?t=1977`) and **v2.2** (VB6
builder + DJGPP/DOS packer + prebuilt stub template + PHP panel). The
stub is pure MASM32 Win32 (no CRT) with ~90 password-grabber modules
(FTP clients, browsers, mail clients, RDP, wallets via CERT module) and
per-user impersonation. The exfil chain is verified end-to-end:
collect → optional aPLib (`PKDFILE0`) → CRC32 (hidden polynomial
`0xFCA99231`) → optional RC4 with report password (`CRYPTED0`) → CRC32 →
always RC4 with a random 4-byte key **prepended to the payload** → HTTP
POST to each gate URL until the response contains `STATUS-IMPORT-OK`.
The extractor recovers gate/loader URLs and the report password from
both generations' config forms and decodes captured report blobs.

## 1. Family overview

* **Lineage**: classic native kit, two generations (1.9 source-leak,
  2.2 binary kit); no shared-code lineage with other corpus families
  (all anchors zero-FP across 11+ family dirs incl. redline/azorult/
  poulight).
* **Versions covered**: v1.9 (PonySrc) and v2.2 (stub template
  `PirateStealer.exe`-style version block absent — the v2.2 stub is
  unversioned). Era: 2012 leak.
* **Language/toolchain**: stub = native x86 MASM32 Win32 (no CRT);
  v1.9 builder = Delphi (UPX-packed, `UPX0/UPX1/.rsrc`); v2.2 builder =
  VB6 ("P0NY 2.2 builder", `MSVBVM60.DLL`), packer = DJGPP/DOS
  (`go32stub` + CWSDPMI); panels = PHP.
* **Packer**: UPX optional for v1.9-built samples (`USE_UPX=1` default);
  the v2.2 stub template itself is unpacked.
* **Steal scope** (~90 modules): FTP clients, browsers (Chrome fixed key
  `yA36zA48dEhfrvghGRg57h5UlDv3`, Firefox master `'DefaultPassword'`),
  mail clients, RDP, wallets (CERT module); per-user impersonation
  (enumerate local users, impersonate each).
* **Components inventory** (corpus `x/pony/`):

| file | size | sha256 |
|---|---|---|
| `pony-1-9-7z/Pony 1.9/Builder/PonyBuilder.exe` (Delphi, UPX) | 2 184 192 | `f20b1ced29f3cf81aa561423363691b2cfc0c48903e0ea2689b230e65b175833` |
| `pony-1-9-7z/Pony 1.9/Panel.zip` (PHP panel) | 2 455 825 | `99c867bc560c8605664af98e53c9b869835104ff5c0ba484945e21ca9cf8eb7d` |
| `pony-1-9-7z/…/PonySrc/{Pony,Utils,Crypto,NetCode,PasswordModules,WordList}.asm` + 3DES | source | — |
| `pony-1-9-7z/Builder/{Config.inc, Pony.ini, build.bat, masm32 toolchain}` | — | — |
| `pony-2-2-panel-builder-7z/builder/Builder.exe` (VB6) | 32 768 | `9ee9c06c0ac2d053cbae65167513e1ad241a6d952d7672f923bfd9b221f48538` |
| `pony-2-2-panel-builder-7z/builder/packer.exe` (DJGPP/DOS) | 393 240 | `af2a69732883c4cf3205a2e56d9f576b53785b539929c162c72d9e4e8679aa59` |
| `pony-2-2-panel-builder-7z/builder/stub` (prebuilt stub template, PE32, 3 sec) | 92 672 | `7efdf3b1f7013680f3eff1aad5a2c5931c9efa41f6f2289d42c5046a6fa85000` |
| `pony-2-2-panel-builder-7z/panel/gate.php` (+admin/config/setup/redirect) | — | gate.php `bf08d45b8e744dab6f51d67a33aef77226a0ccb17be28ebfda4ff63a738cfa36` |

## 2. Kit provenance

Ultimate-Stealer-Collection carries both leaks. v1.9: MASM32 source +
Delphi builder + PHP panel (`Read Me.txt` TrojanForge leak note; RU
builder manual `Help.txt` — URL list, pack, encrypt, out.bin, icon,
UPX, loader, self-delete, anti-KAV). v2.2: binary kit with the
"Contjes Short Tutorial.txt" panel setup (gate url + Bin url + output
filename). Provenance framing: "Leaked for TrojanForge.com" (2012-era
sale/leak culture). No authored YARA/writeup/extractor — everything
re-derived by fresh static analysis; crypto chain round-trip verified
in Python (`_w5c/pony_verify.py`) and Pony.ini hex config decoded with
output.

## 3. Technical analysis

### Config storage

**v1.9 (source-authoritative)**: the Delphi `PonyBuilder.exe` writes
`PonySrc/Config.inc`:

* ~99 `COMPILE_MODULE_<NAME> EQU 1` lines (module inclusion);
* options `SELF_DELETE / GRAB_HTTP / GRAB_EMAIL / USE_UPX /
  UPLOAD_RETRIES`;
* `szDomainList db "http://…/gate.php",0 db 0` — NUL-separated gate
  URL list;
* optional report RC4 password (`CReportPassword` in `Pony.asm`
  `.data`, stored **+2 per byte**, runtime-decoded by
  `DecodeReportPassword` which DEC's each byte twice).

`build.bat` → `ml.exe` (MASM32) compiles `Pony.asm` → `polink.exe`
links → UPX optional. Config is **compile-time baked into the built
Pony.exe `.data` at label offsets**. Builder settings ini
(`Pony.ini`): `domain_list`/`loader_list` stored as **hex-encoded
ASCII**; `PasswordEdit=TrojanForge.com`.

**v2.2**: the VB6 builder takes {gate url, bin url (loader URL list),
report password (**limited to 4 characters** in this leaked build),
output filename} and shells `packer.exe` to patch the shipped `stub`
template. The template has **zero-padded pools in `.data`** —
`0x12593` len 550, `0x1546c` len 388, `0x15fa3` len 421, `0x168d4`
len 300 — the config targets (the exact packer patch map was not
statically recovered; see §8).

### Crypto / exfil chain (all verified round-trip)

| layer | algorithm | key material |
|---|---|---|
| report password (optional `ENCRYPT_REPORT`) | RC4 | buyer-chosen (e.g. `TrojanForge.com`); stream = `CRYPTED0 + RC4(ct) + obf-CRC32` |
| random layer (**always**) | RC4 | `key4 = rol(GetTickCount(),11) NOT` (4 bytes), **prepended to payload** — trivially removable |
| integrity | CRC32, standard PKZIP poly **hidden**: `0xEDB88320 xor 0x11111111 = 0xFCA99231` (immediate `31 92 a9 fc` at stub `0x4014`); stored CRC byte-shuffled via `obf_crc32` (rotate+NOT) | — |
| packing (optional) | aPLib (header `PKDFILE0`) | — |
| module credentials | 3DES (`3DES/d3des.c`), MD5/SHA1 (`Crypto.asm`); Chrome fixed key `yA36zA48dEhfrvghGRg57h5UlDv3` (panel `password_modules.php:1809`); Firefox master `'DefaultPassword'` (`:3041`) | per-app fixed keys |

Report stream layout:
`[4B RC4 key][maybe CRYPTED0+RC4(pw)+obfCRC][PWDFILE0 | PKDFILE0 aPLib]
[module stream: 02 00 "MODU" 01 01 + NUL-separated strings][obfCRC]`.
Gate response ack: `STATUS-IMPORT-OK`.

## 4. YARA suite — `rules/pony_suite.yar`

Two rules, PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `Pony_Suite` | 3 | high | any-of: `YUIPWDFILE0`, `PWDFILE0`, `STATUS-IMPORT-OK`, hex `02 00 4d 4f 44 55 01 01` (MODU), hex `31 92 a9 fc` (hidden CRC poly) |
| `Pony_Suite_Support` | 1 | low | 2-of-2: `Client Hash`, `Software\WinRAR` |

Anchor table (analysis anchors.json):

| anchor | kind | context | weight |
|---|---|---|---|
| `YUIPWDFILE0` (+ `YUIPKDFILE0`, `YUICRYPTED0`, "YUI" AV-fix pads) | string | 2.2 stub @ 75 705; `Utils.asm:7-17` | 3 |
| `PWDFILE0` / `PKDFILE0` / `CRYPTED0` | string | stub @ 75 708/75 719/75 730; Utils.asm; `password_modules.php:10-12` | 3 |
| `STATUS-IMPORT-OK` | string | stub @ 86 969; `Pony.asm:95` — gate ack | 3 |
| `02 00 4d 4f 44 55 01 01` | hex | module-stream header (`\x02\x00 MODU \x01\x01`), `Utils.asm:21` | 3 |
| `31 92 a9 fc` | hex | hidden CRC32 poly `0xFCA99231` immediate in `CRC32BuildTable`, stub @ `0x4014` | 3 |
| `Client Hash` | string | report-hash registry value name, `Pony.asm:84`, stub @ 86 957 | 2 |
| `Software\WinRAR` | string | decoy registry path `szAppMainRegPath`, `Utils.asm:36` — **shared/generic** (also in redline tools) | 1 |

**Lineage notes.** `work/demotion_log.json` has **no pony entry** — no
anchor was demoted; `Software\WinRAR` (decoy registry path, also seen in
redline tools) and the generic aPLib marker
(`http://www.ibsensoftware.com/`, stub @ 73 358) are support-tier/generic
by design. FP matrix (`work/fp_matrix.json`): `Pony_Suite` +
`Pony_Suite_Support` fire on the family's own v2.2 `builder/stub` —
zero cross-family fires in either direction. Note (from the analysis
recommendation): UPX-packed v1.9-built samples hide the string anchors
(sections packed); `$crcpoly` sits in code and also does not survive
packing — YARA coverage of packed Pony samples relies on unpacked or
runtime-annotated material.

## 5. Extractor — `toolsrc/ponyextractor` (binary: `extractors/Pony`)

```
Usage:   extractors/Pony <sample-path>
Output:  [Pony] progress lines on stdout
         Pony_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit` (RC4, CRC32). Static parse only;
never executed; no network; no writes outside the CWD JSON artifact.
Dispatch: PE → `handlePE`; report-shaped blob (headers
`PWDFILE0`/`PKDFILE0`/`CRYPTED0`) → `handleReportBlob`; text →
`handleText` (Config.inc / Pony.ini / panel php).

* **PE branch**: v2.2 template identified by the w3 anchor set; reads
  the **four documented `.data` pools** (`0x12593/0x1546c/0x15fa3/
  0x168d4`) — all-zero → variant `unbuilt_stub`; URL-bearing pools →
  `built_sample` (gate/loader URLs; `classifyPooled` splits gates vs
  loaders; `minus2` decodes the +2-per-byte report-password pool).
  `Builder.exe` VB6 strings → variant `builder_v2_2` (UI defaults,
  4-char password limit note).
* **Report-blob branch** (variant `report_payload`): removes the outer
  4-byte-key RC4 layer (`grabberkit.RC4Crypt`), the `CRYPTED0` layer
  (panel default password `1234` for the leaked lite version), walks
  the `PWDFILE0` module stream (MODU modules, NUL-separated strings),
  and verifies the **obfuscated CRC32** (hidden poly `0xFCA99231`,
  `obf_crc32` involution).
* **Text branch**: `Config.inc` → variant `stub_config` (`szDomainList`
  gates + ~95 module flags); `Pony.ini` → hex-decoded
  `domain_list`/`loader_list` + `PasswordEdit`; `gate.php` → panel.
* UPX-packed `PonyBuilder.exe` is correctly **not** identified (its
  strings are packed away) — documented non-match.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{},
config_pools[]}, iocs{c2[], other[]}, notes`.

## 6. IOCs

All historical (2012-era leak) — do not treat as live:

| kind | value | source |
|---|---|---|
| gate URL | `http://pkingfools.hostzi.com/Panel/gate.php` | `Config.inc` (1.9 source default) |
| gate URL | `http://fatfucker.web44.net/Panel/gate.php` | `Pony.ini` domain_list (hex-decoded, verified) |
| loader URLs | `http://magic-skid.com/shit.exe`, `http://skid.com/calculator.exe` | `Pony.ini` loader_list (hex-decoded, verified) |
| builder defaults | `http://myp0nysite.ru/gate.php`, `http://myp0nysite.ru/shit.exe` | 2.2 `Builder.exe` UI defaults |
| report password | `TrojanForge.com` | `Pony.ini` PasswordEdit |
| release thread | `http://trojanforge.com/showthread.php?t=1977` | `Read Me.txt` |

## 7. Validation record

`work/validations/pony.json`:

* **Target**: `…/pony-2-2-panel-builder-7z/…/builder/stub` — **exit 0,
  identified: true**, variant `unbuilt_stub` (w3 anchors
  YUIPWDFILE0/PWDFILE0/STATUS-IMPORT-OK/MODU/hidden-CRC-poly, score
  19) with all four documented `.data` pools reported zero.
* Also validated: v2.2 `Builder.exe` → `builder_v2_2` (UI defaults
  `myp0nysite.ru` gate/bin, `P4$$` password, 4-char limit); v1.9
  `Config.inc` → `szDomainList` gate `http://pkingfools.hostzi.com/
  Panel/gate.php` + 95 module flags; `Pony.ini` → hex-decoded
  `domain_list`/`loader_list` + `PasswordEdit TrojanForge.com`;
  `gate.php` → panel.
* **Built-stub vector**: `work/fix/pony/built_2_2_stub.exe` (template
  with pools patched) → `built_sample`: gate URL + 2 loader URLs +
  report password decoded from the +2-per-byte pool.
* **Exfil-chain decode** validated on synthetic report blobs: outer
  RC4 layer removed, `CRYPTED0` layer with the panel default password
  `1234`, `PWDFILE0` module stream walked (3 MODU modules), obfuscated
  CRC32 verified (hidden poly `0xFCA99231`, `obf_crc32` involution).
* **Negative controls**: UPX-packed `PonyBuilder.exe` correctly not
  identified (strings packed); necro fixture PE → exit 0,
  `identified:false`. Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **v2.2 `packer.exe` patch map not recovered** — the DJGPP DOS
   real-mode binary was timeboxed out; the four zero-pool offsets are
   the likely targets but unproven. The extractor reads the pools
   directly (offset-documented), which works regardless of how they
   got filled.
2. **UPX-blindness**: `USE_UPX=1` default in v1.9-built samples packs
   the sections — string anchors and the CRC-poly code anchor do not
   survive in the packed file; such samples need unpacking first
   (documented; the corpus's own UPX-packed PonyBuilder.exe is the
   worked example of the non-match).
3. **4-char report password limit** (leaked v2.2 lite build) —
   confirmed from builder text for this copy; other v2.2 builds may
   differ.
4. **v1.9 built-sample vector** is source-derived only (no built v1.9
   Pony.exe in the corpus) — the `.data` label-offset layout is
   authoritative from source but unexercised on a real v1.9 build.
5. Fixed per-app credential keys (Chrome `yA36zA48dEhfrvghGRg57h5UlDv3`,
   Firefox `'DefaultPassword'`) are era-typical and now-defunct; they
   identify the kit's age, not live capability.
6. All recovered gate/loader URLs are 2012-era dead infrastructure —
   historical IOCs only.
