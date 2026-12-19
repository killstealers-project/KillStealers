/*
 * Vidar — YARA rule suite v1.0
 * Family : Vidar
 * Lineages covered:
 *   [A] Genuine Vidar 1.9.4 "junk bytes" crypter build, UNPACKED inner image —
 *       byte-identical VM keygen tables (3 x 256-byte S-boxes, 8 x 615-byte
 *       bytecode programs) at fixed offsets (g_box_a @0x82420, g_box_b @0x82520,
 *       g_box_c @0x826e0, g_vm_blobs @0x82950..0x83a70 in the RE dump)
 *   [B] "vidar 194" cracked-kit C11 reconstruction stub (thread-community leak
 *       THREAD-20261201-072343-8WSOOG, brand "cracked by t.me/europoldogs"):
 *       AMD64 console PE, unpacked, embeds the same tables verbatim; kit builds
 *       carry the appended VD01 config overlay [url[256]|build[64]|token[64]|
 *       u32 len|"VD01"]
 *   [C] Captured Vidar Pro panel — Python replacement backend (server.py,
 *       stdlib-only re-implementation serving the captured Vue 3.5.27 SPA)
 *   [D] Host / network artifacts: gate exfil bundles (u16 name_len | u64 size |
 *       utf8 relpath | raw bytes) with _recon.txt / passwords.txt / cookies.txt
 *       staging names, and the config.ini [c2] fallback file
 * Author  : Malware Analysis Agent (KillStealers pipeline)
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: ZAI extractor kit, GLM-authored)
 * Validation: TP verified against synthetic constructs built from the kit's
 *   own documented marker bytes (vidar_kit.yar + analysis report §7.2): the
 *   ZAI kit shipped NO sample binaries, so TP validation is synthetic-only —
 *   see docs/families/Vidar.md §7. FP spot-checked against the cross-family
 *   corpus (/home/z/my-project/work/samples: aesthetic, octalyn, phantom,
 *   raven, unix incl. .cs sources) and KillStealers testdata/fixtures — zero
 *   hits (single-string Chromium-theft markers such as app_bound_encrypted_key
 *   and dQw4w9WgXcQ DO occur in InteliX-derived .cs files and are therefore
 *   never used as standalone conditions).
 */

import "hash"

/* ------------------------------------------------------------------ */
/* Private helper: kit stub string combination                          */
/* (reconstruction ships unpacked; genuine 1.9.4 keeps its 198 strings  */
/*  VM-encrypted, so these fire on kit builds + the recovered string   */
/*  table artifact only — they are a per-module fingerprint, see §7.2   */
/*  of the kit analysis report)                                        */
/* ------------------------------------------------------------------ */
private rule Vidar_Kit_Stub_Strings
{
    meta:
        description = "Vidar 194 client string set: launch gate + recon report format + stealer summary + live SQLite queries + ABE key names + wallet paths"
        note = "all strings from the kit's vidar_config_extractor.py MARKERS list (module-attributed); none used elsewhere as single conditions"
    strings:
        $flag  = "--puiyxdrpf9" ascii          // mandatory launch arg, recovered from original sub_142312A9C (main.c gate)
        $rec1  = "HWID: %s" ascii               // recon.c recon_format()
        $rec2  = "Local Time: %s" ascii         // recon.c (time-of-day only, no date)
        $rec3  = "cores: %u threads" ascii      // recon.c
        $rec4  = "antivirus: %s" ascii          // recon.c (AV mapping is misaligned - MsMpEng reported as Kaspersky)
        $steal = "[stealer] %u files, %.1f MB" ascii // stealer.c summary line
        $ev    = "[sandbox score too high" ascii // evasion.c early-exit (main.c run)
        $sql1  = "SELECT origin_url, username_value, password_value FROM logins" ascii // chromium.c
        $sql2  = "SELECT host_key, name, value, encrypted_value FROM cookies" ascii   // chromium.c
        $abe   = "app_bound_encrypted_key" ascii // v20.c (Chrome 127+ App-Bound Encryption)
        $cng   = "Google Chromekey1" ascii      // v20.c flag 3/4 CNG storage key (InteliX bypass set)
        $sqld  = "winsqlite3.dll" ascii         // chromium.c sq_load runtime resolve
        $tdata = "Telegram Desktop\\tdata" ascii // stealer.c telegram copy
        $exe   = "Exodus\\exodus.wallet" ascii  // stealer.c wallet copy
        $eth   = "Ethereum\\keystore" ascii     // stealer.c wallet copy
        $elec  = "Electrum\\wallets" ascii      // stealer.c wallet copy
    condition:
        $flag and 2 of ($rec*) and $steal and
        2 of ($sql*,$abe,$cng,$sqld) and 1 of ($tdata,$exe,$eth,$elec) and
        1 of ($ev,$sql2,$abe)
}

/* ------------------------------------------------------------------ */
/* Private helper: recovered string-cipher VM tables                   */
/* (byte-identical in the genuine unpacked 1.9.4 sample and the kit    */
/*  reconstruction — the kit report's lineage proof, Table 2)          */
/* ------------------------------------------------------------------ */
private rule Vidar_VM_Table_Bytes
{
    meta:
        description = "S-box heads of the Vidar keygen VM + shared header of its 615-byte bytecode programs"
        note = "g_box_a/g_box_b heads match kit report Table 2; all 8 VM programs share the e5 40 95 95 .. opcode prologue"
    strings:
        $boxa = { 39 7C 2B F1 B3 FD 07 C0 B8 9B B9 90 11 10 31 C3 } // g_box_a[0..15] @ .rdata
        $boxb = { 94 D5 E9 26 01 05 F1 E6 E5 04 EE 2C BB 91 60 03 } // g_box_b[0..15]
        $vm   = { E5 40 95 95 77 77 CB 95 77 95 95 20 20 03 ?? 20 31 } // g_vm_blobs[*][0..16] shared prologue
    condition:
        $boxa and $boxb and $vm
}

/* ------------------------------------------------------------------ */
/* Rule 1: exact kit stub template (panel/stub/stub.exe)               */
/* ------------------------------------------------------------------ */
rule VIDAR_Stub_Template_Hash
{
    meta:
        family      = "Vidar"
        weight      = 5
        confidence = "high"
        description = "Exact SHA-256 pin of the 66048-byte stub template shipped in the vidar 194 kit (AMD64 console PE, link 2026-11-19 19:46:54Z, no overlay, unsigned)"
        reference   = "sha256 338fbf5e84649caca63f1ed34e65d484f978352c31d1b49dcf7e40b51925ff58 (kit artifact, not shipped to KillStealers; compile-validated only)"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    condition:
        filesize == 66048 and
        hash.sha256(0, filesize) == "338fbf5e84649caca63f1ed34e65d484f978352c31d1b49dcf7e40b51925ff58"
}

/* ------------------------------------------------------------------ */
/* Rule 2: kit reconstruction / any build from the template             */
/* ------------------------------------------------------------------ */
rule VIDAR_Kit_Stub_Markers
{
    meta:
        family      = "Vidar"
        weight      = 5
        confidence = "high"
        description = "Vidar 194 client fingerprint: mandatory launch flag + recon report format + stealer summary + live-cookie SQL + ABE key names + wallet paths (8 independent per-module strings required)"
        reference   = "synthetic vidar_built_sample.bin (see docs/families/Vidar.md - kit shipped no binaries)"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    condition:
        uint16(0) == 0x5A4D and Vidar_Kit_Stub_Strings
}

/* ------------------------------------------------------------------ */
/* Rule 3: kit builder VD01 config overlay at EOF                      */
/* (genuine wild 1.9.4 samples do NOT carry it - kit-built only)       */
/* ------------------------------------------------------------------ */
rule VIDAR_VD01_Overlay
{
    meta:
        family      = "Vidar"
        weight      = 4
        confidence = "high"
        description = "PE ending in the kit builder's overlay magic 'VD01' (u32 LE 0x31304456) preceded by a plausible u32 config length (>= 384 = url[256]+build[64]+token[64])"
        reference   = "synthetic vidar_built_sample.bin (see docs/families/Vidar.md)"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    condition:
        uint16(0) == 0x5A4D and filesize > 1024 and
        uint32(filesize - 4) == 0x31304456 and
        uint32(filesize - 8) >= 384 and uint32(filesize - 8) < 4096
}

/* ------------------------------------------------------------------ */
/* Rule 4: recovered VM keygen tables (genuine unpacked + kit stub)    */
/* ------------------------------------------------------------------ */
rule VIDAR_VM_Keygen_Tables
{
    meta:
        family      = "Vidar"
        weight      = 5
        confidence = "high"
        description = "String-cipher VM constants: both S-box heads plus the shared bytecode-program prologue — byte-identical in the genuine unpacked Vidar 1.9.4 (junk_bytes_unpacked/unpacked.exe) and every kit-reconstructed build"
        reference   = "sha256 d300a53db8c9edb9c739103bc5b2fa7d1832499eec90fd5e941446f77ed5a916 (genuine unpacked 1.9.4, kit artifact - not shipped to KillStealers; rule bytes verified against the kit's vm_tables.json)"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    condition:
        uint16(0) == 0x5A4D and Vidar_VM_Table_Bytes
}

/* ------------------------------------------------------------------ */
/* Rule 5: cluster — a fully built kit sample                          */
/* ------------------------------------------------------------------ */
rule VIDAR_KBuilt_Sample
{
    meta:
        family      = "Vidar"
        weight      = 4
        confidence = "high"
        description = "Cluster: client string fingerprint together with the VD01 build overlay and/or the byte-identical VM tables — i.e. a sample produced by the vidar 194 kit builder (stub + appended config)"
        reference   = "synthetic vidar_built_sample.bin (see docs/families/Vidar.md)"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    condition:
        uint16(0) == 0x5A4D and
        Vidar_Kit_Stub_Strings and
        (Vidar_VM_Table_Bytes or
         (uint32(filesize - 4) == 0x31304456 and uint32(filesize - 8) >= 384))
}

/* ------------------------------------------------------------------ */
/* Rule 6: gate exfil bundle / staging-tree stream                     */
/* (non-PE artifact: u16 name_len | u64 size | utf8 path | raw bytes;  */
/*  entry names of the fixed staging set are visible mid-stream)       */
/* ------------------------------------------------------------------ */
rule VIDAR_Gate_Bundle
{
    meta:
        family      = "Vidar"
        weight      = 3
        confidence = "medium"
        description = "Exfiltration bundle of the %TEMP%\\vidar_<hex> staging tree as POSTed to /api/gate in 1 MiB blocks: >= 4 of the fixed staging entry names plus the recon HWID line format"
        reference   = "synthetic vidar_gate_bundle.bin (see docs/families/Vidar.md)"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $recon = "_recon.txt" ascii        // staging layout, kit iocs.json host_indicators
        $pw    = "passwords.txt" ascii
        $ck    = "cookies.txt" ascii
        $dc    = "discord.txt" ascii
        $st    = "steam_jwt.txt" ascii     // steam.c jwt output name
        $hwid  = "HWID: " ascii            // recon.c line prefix inside _recon.txt payload
    condition:
        uint16(0) != 0x5A4D and
        uint16(0) >= 1 and uint16(0) <= 260 and   // bundle opens with a sane u16 first-entry name_len
        filesize < 64MB and
        4 of ($recon,$pw,$ck,$dc,$st) and $hwid
}

/* ------------------------------------------------------------------ */
/* Rule 7: Python panel backend replacement (server.py)                */
/* ------------------------------------------------------------------ */
rule VIDAR_Panel_Backend
{
    meta:
        family      = "Vidar"
        weight      = 3
        confidence = "medium"
        description = "Kit's stdlib-only Python panel backend: gate endpoint + brand patch + bundle parser + VD01 builder magic + default admin credentials"
        reference   = "synthetic vidar_panel_server.py.txt (see docs/families/Vidar.md)"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $gate  = "\"/api/gate\"" ascii                     // server.py route
        $brand = "cracked by t.me/europoldogs" ascii       // release brand patch
        $ing   = "_parse_bundle" ascii                     // server.py ingest helper
        $ovl   = "b\"VD01\"" ascii                         // _make_build overlay magic
        $acct  = "\"admin\": {\"password\": \"admin\"" ascii // default owner account
    condition:
        uint16(0) != 0x5A4D and
        filesize < 200000 and
        3 of them
}

/* ------------------------------------------------------------------ */
/* Rule 8: config.ini fallback artifact                                */
/* (client reads [c2] url/build/token next to the exe when no overlay) */
/* ------------------------------------------------------------------ */
rule VIDAR_Config_INI_Fallback
{
    meta:
        family      = "Vidar"
        weight      = 2
        confidence = "low"
        description = "Small INI with the kit client's exact [c2] fallback section keys (url / build / token) — contextual support rule, corroborates a Vidar find on the host"
        reference   = "synthetic vidar_config.ini.txt (see docs/families/Vidar.md)"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $sec   = "[c2]" ascii
        $url   = "url=" ascii
        $bld   = "build=" ascii
        $tok   = "token=" ascii
    condition:
        uint16(0) != 0x5A4D and
        filesize < 4096 and
        all of them
}
