# Mars Stealer — family reference

Mars Stealer is a native **x86 assembly (FASM `format PE GUI`)** stealer
sold on Russian forums, shipped here as three generations (v3 / v6 / v8)
cracked by **LLCPPC** — each kit directory contains the full
builder + stub + PHP panel plus the FASM sources. The panel gate refuses
CIS victims (RU/BY/KZ/AZ/UZ exit). Crypto is RC4/XOR only; every stub
ships **unbuilt** (config slots zeroed, `.text` plain). Config lives at
**fixed absolute file offsets** in the stub PE: v3 uses
`base64(RC4(host/gate, fixed password))` slots; v6 uses XOR with a fixed
128-byte keystone; v8 uses a single 352-byte record with per-field 32-byte
keys stored in cleartext. The `.text` section itself is encrypted with the
user's code key at build time. The extractor identifies the generation by
file-size fingerprint (0x17C00 / 0x1AE00 / 0x27E00) and recovers host +
gate (the panel C2); the layouts were round-trip verified on copies of the
real stubs.

## 1. Family overview

* **Lineage:** Mars Stealer — native x86 MASM (FASM) stealer sold on RU
  forums; the corpus contains three generations cracked by "LLCPPC"
  (cracker tag `LLCPPC` / `(=LLCPPC=)` appears in section names and
  dialog titles).
* **Language/runtime:** 32-bit x86 assembly (FASM); PE with 5-6 sections;
  RC4/XOR-only crypto. No .NET, no packer beyond its own build-time
  encryption.
* **Panel:** PHP + SQL panel (`gate.php`, `mars.sql`, `panel/`); gate
  refuses CIS victims (RU/BY/KZ/AZ/UZ) — behavioral IOC, not
  infrastructure.
* **Actor hints:** kit manuals show example infra `194.87.234.156` (nginx
  proxy) → `195.133.144.71` (panel) — LLCPPC demo boxes
  (`manual_gate.txt`); low-confidence IOC, likely dead demo boxes.
* **Components inventory:**

| version | role | path | size | sha256 |
|---|---|---|---|---|
| v3 | stub (unbuilt) | `marsstealer3-7z/MarsStealer3/Test/Mars_Stealer_cracked_by_LLCPPC.exe` | 97 280 (0x17C00) | `2d6bd362e2db48ffcc87b5d408b788becf7ba0205834e036002f25e6f5a81e8a` |
| v3 | builder/menu | `marsstealer3-7z/MarsStealer3/Test/MarsStealer_Menu.exe` | 4 608 | `9cf6b83e15c9b24c935ead9ea86286c740f9ecac18d3677dca8f75642dc05378` |
| v3 | builder asm source | `MarsStealer_Menu.asm` (+ MarsShellcode.asm, MarsDecryptor.asm) | 9 113 | — |
| v3 | panel PHP + SQL | `marsstealer3-7z/…/Test/mars_panel_v3/` (gate.php, mars.sql, panel/) | ~1 500 files | — |
| v6 | stub (unbuilt) | `marsstealer6-7z/…/LLCPPC_Builder/MarsStealer6_cracked_by_LLCPPC.exe` | 110 080 (0x1AE00) | `f335705b83540e68ddd17c68232c2f5ca67b0479cdc3ad8ff11931db6c134764` |
| v6 | builder/menu | `…/LLCPPC_Builder/MarsStealer_Menu.exe` | 4 096 | `84858a03a3138502f57a2ae5b206db65076b14bbcece3528e43fe439aacdcd22` |
| v6 | builder asm source | `marsstealer6-7z/MarsStealer6/MarsStealer_Menu.asm` + MarsShellcode.asm | — | — |
| v6 | panel PHP | `…/Panel/` (gate.php, mars.sql) | — | — |
| v8 | stub (unbuilt) | `marsstealer8-7z/MarsStealer8/Completed/MarsStealer8_cracked_by_LLCPPC.exe` | 163 328 (0x27E00) | `fcec85746f0f2a92b1268830d6d0b075eb9080707358b93ba5fbd917b1a0a8ea` |
| v8 | builder/menu | `…/Completed/MarsStealer_Menu.exe` | 3 584 | `ba6bd4091ef2b54306221cf1de239ee49cd4e0fa169a35d04451888550a76b8d` |
| v8 | builder asm source | `marsstealer8-7z/MarsStealer8/MarsStealer_Menu.asm` + MarsShellcode.asm | — | — |
| v8 | panel zip | `marsstealer8-7z/MarsStealer8/mars_panel_v8.zip` | 10 041 415 | — |

All stubs ship UNBUILT (config slots zeroed, `.text` plain); builders are
the cracked Menu PEs with full FASM sources shipped alongside.

## 2. Kit provenance

Ultimate-Stealer-Collection batch, `x/mars-stealer/marsstealer{3,6,8}-7z/`
— three full cracked kits (builder + stub + panel + FASM sources + PHP
panel trees + manuals). The FASM sources made every offset below
*source-verifiable* against the shipped binaries. Distribution history
visible in the material: the kits are RU-forum sales cracked by LLCPPC and
re-distributed with the cracker's tag in section names
(`LLCPPC`×2 sections in v3, ×1 in v6) and dialog titles
(`(=LLCPPC=)`); the manuals (`manual_gate.txt`, `instruction.html` PDF
manual, `grab_manual.txt`, `plugins_manual.txt`) show the LLCPPC demo
infrastructure chain (nginx proxy → panel). No seller identity survives
beyond the forum-sale context.

## 3. Technical analysis

### Config storage — per version, exact record layouts

**v3** (stub 0x17C00; sections `.text/.rdata/.data/.reloc/LLCPPC×2`) —
absolute FILE offsets from `MarsStealer_Menu.asm` consts, verified against
stub bytes:

| offset | size | content |
|---|---|---|
| 0x15740 | 0x50 (80) | HOST slot: ASCII `base64(RC4(host, pw))`, NUL-padded |
| 0x15790 | 0x70 (112) | GATE slot: ASCII `base64(RC4(gate, pw))`, NUL-padded |
| 0x17A26 | 21 | code key: 20 user chars + NUL (unbuilt = `90`×21) |
| 0x11A50 | 21 (in .rdata) | fixed RC4 password `85297062256884302049` (runtime key) |
| 0x400 | 0x11600 | `.text`: RC4(code key) — CODE_ENCRYPT_START=0x400, LENGTH=0x11600 |
| 0x4BCF | 9 | CIS check `e8 ?? ?? ?? ?? 85 c0 74 ??` — NOP×9 disables |

**v6** (stub 0x1AE00; sections `.text/.rdata/.data/.reloc/LLCPPC`):

| offset | size | content |
|---|---|---|
| 0x1AC00 | 128 | HOST slot: XOR with fixed 128-byte keystone, NUL-terminated |
| 0x1AC80 | 128 | GATE slot: XOR with same keystone |
| 0x1AD00 | 128 | fixed XOR keystone `94 a1 d8 09 36 67 94 c5 f3 24 51 82 af df 0e 3d 6a 9b ca fa 27 58 85 b6 e3 15 42 73 a0 d1 fe 2e df 10 3d 6e 9b cc fa 2b 58 87 b6 e5 13 44 71 a2 cf 00 2e 5f 8c bd ea 1a 47 7a a5 d6 03 35 62 93 c0 f1 1e 4e 7d ac db 0c 3a 69 96 c7 f4 25 53 82 b1 e2 0f 3e 6c 9d ca fb 28 59 87 b8 e5 16 43 73 a0 d1 fe 2f 5c 8e bb ec 19 4a 77 a7 d4 05 32 63 91 c0 ef 1e 4d 7e ac db 0a 39 68 97 c5 f6 23 54` |
| 0x1AD80 | 32 | code key (user ≤32 chars, NUL-terminated) |
| 0x400 | 0x12E00 | `.text`: XOR code key cycling 32 B (TEXT_SECTION_SIZE) |
| 0x60E8 | 9 | CIS check NOP×9 target |

**v8** (stub 0x27E00; sections `.text/.rdata/.data/.reloc`) — single
352-byte config record at **0x27C00** (fixed, no alignment):

```
+0x000 host[128]    = host_str XOR host_key (32B key cycling; NUL-pad XORed too)
+0x080 gate[128]    = gate_str XOR gate_key (32B cycling)
+0x100 host_key[32] = ASCII (user-typed, NUL-padded)   <- key in clear
+0x120 gate_key[32] = ASCII
+0x140 code_key[32] = ASCII                            <- .text XOR key
```

`.text` at 0x400, size 0x1C800: XOR with code_key cycling 32 B. CIS
check at 0x7867 (9 bytes). Unused vestigial consts in the v8 menu asm
(`GATE_OFFSET=0x1AC80`, `HOST_KEY_OFFSET=0x1AD00`, `GATE_KEY_OFFSET=
0x1AD20`, `CODE_KEY_OFFSET=0x1AD40`) — the builder writes only the
0x27C00 record (verified: only `CIS_CHECK_OFFSET` and `HOST_OFFSET` are
ever `push`ed).

**Stride/align rules:** all slots are fixed absolute file offsets (no
records to iterate); strings inside slots are NUL-terminated byte
strings; v8 keys sit at record +0x100/+0x120/+0x140 with 32-byte stride;
v3 host/gate slots are full 0x50/0x70 buffers (base64 + NULs); v6/v8 use
NUL-terminated encrypted strings; keystreams cycle with period 32 (v8) /
128 (v6) / full (v3 RC4).

### Crypto

* **v3:** RC4 (standard S-box KSA/PRGA). Host/gate encrypted with the
  **fixed password `85297062256884302049`** (hex
  `38 35 32 39 37 30 36 32 32 35 36 38 38 34 33 30 32 30 34 39`,
  embedded in the stub at 0x11A50 — real bytes verified), then base64.
  `.text` encrypted with the user 20-char code key (stored in clear at
  0x17A26).
* **v6:** XOR with the fixed 128-byte keystone at 0x1AD00 (byte-identical
  to the asm `key:` table — verified). `.text` XOR with the user key at
  0x1AD80.
* **v8:** XOR with per-field 32-byte user keys, **all three keys stored
  in cleartext inside the config record**. `.text` XOR with code_key.
* MarsDecryptor.asm (v3 helper): `DATA_KEY=0xF2` single-byte XOR for a
  separate data blob, `rdtsc` anti-emulation — an analysis-side tool
  shipped in the kit.

### Verification (analysis-side, `_w1a/verify_mars.py`)

Inject+extract round-trips on **copies of the real stubs** for all three
versions — **all PASS** (host/gate/key recovered exactly). Worked example
(v8 copy round-trip): host `194.87.234.156`, gate `gate.php`, key
`CODEKEY________________` recovered exactly; same for v3/v6.

## 4. YARA suite — `rules/marsstealer_suite.yar`

2 public rules, PE-guarded (`uint16(0) == 0x5A4D`), `meta.family = "Mars
Stealer (v3/v6/v8)"`.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `MarsStealer_Suite` | 3 (high conf.) | ascii `85297062256884302049` (v3 fixed RC4 pw) OR hex `94 a1 d8 09 36 67 94 c5 f3 24 51 82 af df 0e 3d` (first 16 B of the v6 keystone) | MZ and 1-of-2 |
| `MarsStealer_Suite_Support` | 1 (low conf.) | 2-of-3: `LLCPPC`, `Mars Stealer \| MENU` (dialog title; v8 variant `MarsStealer 8 \| MENU`), `Builded.exe` | MZ and 2-of-3 |

Anchor table (FP scan set: redline, azorult, pony, lunar-stealer,
knight-stealer, itroublvetsc, phantom, raven, sircookie, zerotrace,
octalyn-stealer — **no hits for any anchor**):

| anchor | kind | found in | weight | placement |
|---|---|---|---|---|
| `85297062256884302049` | string | v3 stub @0x11A50; v3 Menu.asm `password:` | 3 | Suite |
| `94 a1 d8 09 36 67 94 c5 …` (keystone head) | hex | v6 stub @0x1AD00 (128 B) | 3 | Suite |
| `LLCPPC` | string | v3 stub (×2 sections), v6 stub (×1), all Menu.exe, asm sources, dialog titles `(=LLCPPC=)` | 2 | Support — cracker tag |
| `Mars Stealer \| MENU` / `MarsStealer 8 \| MENU` | string | v3/v6/v8 Menu.exe dialogs | 2 | Support |
| `Builded.exe` | string | all three Menu.asm generations (builder output filename) | 1 | Support — common misspelling |
| CIS byte pattern `e8 ?? ?? ?? ?? 85 c0 74 ??` @ fixed offsets | hex | v3@0x4BCF, v6@0x60E8, v8@0x7867 | — | too generic as a free pattern; offset+size used only in combination |

Lineage notes (demotions / cross-family fires):

* **No entry for mars-stealer in `work/demotion_log.json`** — both
  weight-3 anchors were family-unique in the FP scan; the support rule
  holds the cracker tag and weak filename strings by design (the LLCPPC
  tag identifies the *cracked lineage circulating in the wild*, not the
  original author's builds).
* **FP matrix (self-hits only, no cross-family fires either direction):**
  v3 `MarsStealer_Menu.exe` → Suite + Support; v3 stub → Suite; v6 stub →
  Suite; v6 `MarsStealer_Menu.exe` → Suite + Support; v8
  `MarsStealer_Menu.exe` → **Support only** (the v8 menu lacks both
  weight-3 anchors).
* **Notable gap:** the **v8 stub
  (`MarsStealer8_cracked_by_LLCPPC.exe`) does not appear in the FP
  matrix at all** — i.e. it produced no rule hits in the cross-family
  scan (unbuilt slots, standard section names, neither crypto constant).
  See §8.

## 5. Extractor — `toolsrc/marsextractor` (binary: `extractors/Mars`)

```
Usage:   marsextractor <sample-path>
Output:  [Mars] progress lines on stdout
         Mars_extractor_output.json written to the CWD and announced with
         KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also for non-family); non-zero only for
         operational failures
```

Go; static analysis only — the sample is never executed.

* **Version gate = file-size fingerprint:** 0x17C00 → v3, 0x1AE00 → v6,
  0x27E00 → v8 (v3/v6 additionally carry the `LLCPPC` section marker; v8
  builds use standard section names). No size match ⇒ not this family.
* **v1.1.0 (v0.4.2 double-check):** the bare 0x27E00 size gate alone is
  NOT sufficient — the corpus carries two unrelated MSVC `.pyd` builds at
  exactly 0x27E00 (win32gui.pyd, numpy bit_generator.pyd), one of which
  crashed the v8 extractor's empty-key XOR path (divide-by-zero on the
  all-NUL record). v8 now additionally requires four byte-verified
  template-image anchors (16-byte windows at 0x1000/0x15000/0x20000/0x27000,
  unique to the v8 stub across the whole corpus; operator builds are
  patched copies of the fixed image, so the anchors survive every build),
  and the extractor reports the shipped all-NUL record as "unconfigured
  v8 template stub" instead of decoding it.
* **Config extraction (per version):**

```
v3: k    = bytes[0x17A26:0x17A26+21] until NUL            // code RC4 key
    host = RC4(b64decode(bytes[0x15740:+0x50] until NUL), pw='85297062256884302049')
    gate = RC4(b64decode(bytes[0x15790:+0x70] until NUL), same pw)
    text = RC4(k, bytes[0x400 : 0x400+0x11600])
v6: ks   = bytes[0x1AD00:+128]
    host = XOR(bytes[0x1AC00: …until NUL], ks);  gate = XOR(bytes[0x1AC80: …], ks)
    text = XOR(bytes[0x400:+0x12E00], code key @0x1AD80 cycling)
v8: rec  = bytes[0x27C00:+352]
    hkey,gkey,ckey = rec[0x100:0x120], rec[0x120:0x140], rec[0x140:0x160]
    host = XOR(rec[0x00:0x80], hkey cycling 32) until NUL; gate likewise at 0x80
    text = XOR(bytes[0x400:+0x1C800], ckey cycling 32)
```

* **IOC = host + gate (panel C2); `.text` decryption optional** (for
  downstream analysis). String-table records: u32 length + bytes, with a
  resilient walk using NUL-pad resynchronization (mid-stream records
  begin right after a zero pad byte).
* **JSON output shape:** `tool, version, input, family, identified,
  components[{type,version,detail}], config{version, storage, fields{host,
  gate, code_key, cis_check}, crypto{}}, iocs{}`.

## 6. IOCs

No live gate exists in the shipped stubs (slots zero — unbuilt).
Recovered kit indicators:

| value | kind | source |
|---|---|---|
| `194.87.234.156` → `195.133.144.71` (nginx proxy → panel) | LLCPPC demo infra — **low-confidence**, likely dead demo boxes, recorded for reference only | `manual_gate.txt` (v6 kit) |
| `85297062256884302049` | v3 fixed RC4 password (family-unique constant) | v3 stub @0x11A50 |
| keystone `94 a1 d8 09 …` (128 B) | v6 fixed XOR keystone | v6 stub @0x1AD00 |
| gate.php CIS country block (RU/BY/KZ/AZ/UZ exit) | behavioral IOC | panel `gate.php` |
| `LLCPPC` / `(=LLCPPC=)` | cracker tag (section names, dialog titles) | v3/v6 stubs, all Menu.exe |
| `Builded.exe` | builder output filename | all three Menu.asm |
| file-size fingerprints `0x17C00` / `0x1AE00` / `0x27E00` | per-generation stub sizes | stub binaries |

## 7. Validation record

**Validation record pending** — `work/validations/mars-stealer.json`
does not exist for this key (nothing to quote; no record was invented).

What *is* verified, analysis-side (from the REPORT): inject+extract
round-trips on copies of the real stubs for all three generations via
`_w1a/verify_mars.py` — **all PASS** (host/gate/key recovered exactly,
including the v8 example host `194.87.234.156`, gate `gate.php`, key
`CODEKEY________________`). YARA anchor bytes were verified in the real
binaries, and the FP scan set (11 family dirs) produced no hits. The
implementation agent's extractor-validation record (target/exit/
negatives) is simply absent for this family.

## 8. Limitations & known gaps

1. **Validation record missing** — no `work/validations/mars-stealer.json`
   exists, so the shipped extractor has no recorded validation run
   (target, exit codes, negative controls) for this family.
2. **v8 stub is invisible to the YARA suite:** the unbuilt v8 stub
   (zeroed slots, standard section names, neither crypto constant)
   produced no rule hits in the cross-family scan — only the v8 *builder*
   fires (support rule). A v8 stub sample in the wild would be missed by
   YARA; the size-fingerprint extractor is the only net for it.
3. **Unbuilt corpus:** all stubs ship unbuilt, so no real gate URLs were
   recovered; the extraction vector was proven on injected copies, not on
   a real operator build.
4. **v8 vestigial constants** (`GATE_OFFSET=0x1AC80` etc.) suggest
   alternate v8 builds with a split layout — unproven; the 0x27C00
   352-byte record is treated as primary (verified from the only writer
   code path).
5. **v3 slot contents in real builds** may be shorter than the slot size
   if base64 NUL-terminates early — the extractor splits at NUL
   (implemented in the round-trip).
6. **Size-fingerprint fragility:** version identification relies on
   exact file sizes (0x17C00/0x1AE00/0x27E00); a rebuilt or padded Mars
   stub of a different size would fail the version gate.
7. **MarsDecryptor.asm blob target not identified** in shipped files —
   it is a tool for live-dumped stage-2 data, not exercised here.
