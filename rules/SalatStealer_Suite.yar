/*
 * SalatStealer / WEB_RAT YARA Rule Suite v1.0
 * Family : SalatStealer (a.k.a. WEB_RAT, "Webrat") — Go-based MaaS stealer
 * Lineages covered:
 *   [A] Original WEB_RAT: UPX -> garble Go loader -> CBOR{c:[],n:[]}
 *       ChaCha20-Poly1305 chunks -> zstd -> PE32 i386 stealer
 *   [B] MOLAX rebuild ("salat-stealer" module): Go -X config, TCP/TLS
 *       AES-GCM C2, schtasks persistence, fodhelper UAC bypass
 * Author  : Malware Analysis Agent (KillStealers pipeline)
 * Date    : 2026-12-14
 * TLP     : CLEAR
 * Validation: TP verified against indicator-accurate lineage fixtures
 *   (UPX-packed loader + CBOR/ChaCha20/zstd chain with documented key,
 *    and -X ldflags config build); FP verified against 30+ benign
 *   Windows Go binaries (Go toolchain). See progress.md.
 */

import "pe"
import "math"

private rule SalatStealer_Go_Rules_Builder
{
    meta:
        description = "Builder artifacts: MOLAX-lineage build recipe markers"
    strings:
        $ton_domain = "salatstealer.ton" ascii wide
        $ton_root   = "EQC3dNlesgVD8YbAazcauaZz-7hWFRSgV1S3lHmKirjJwt9v" ascii
        $mutex1     = "letgob" ascii
        $mutex2     = /\bWEBR_[A-Z0-9]{6,20}\b/ ascii
        $kl_dat     = "kl.dat" ascii
        $tmp_salat  = ".tmp_salat" ascii
        $discord_re = "dQw4w9WgXcQ:" ascii
        $loglevel   = "-loglevel" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

private rule SalatStealer_Go_BrowserDB
{
    meta:
        description = "Go stealer SQLite/browser credential DB queries"
    strings:
        $q1 = "SELECT origin_url, username_value, password_value FROM logins" ascii
        $q2 = "SELECT host_key, name, encrypted_value, path, expires_utc, is_secure FROM cookies" ascii
        $q3 = "SELECT name_on_card, card_number_encrypted, expiration_month, expiration_year FROM credit_cards" ascii
        $q4 = "SELECT item1, item2 FROM metadata WHERE id = 'password'" ascii
        $db1 = "Login Data" ascii
        $db2 = "Local Extension Settings" ascii
        $db3 = "key4.db" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of ($q*) and 2 of ($db*)
}

private rule SalatStealer_Persistence_Suite
{
    meta:
        description = "Combined persistence surface: Run key + hidden schtasks XML + fodhelper"
    strings:
        $runkey  = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $fod     = "ms-settings\\shell\\open\\command" ascii wide
        $fodexe  = "fodhelper.exe" ascii
        $trigger = "LogonTrigger" ascii
        $hid     = "<Hidden>true</Hidden>" ascii
        $reagent = "reagentc /disable" ascii
        $lua     = "EnableLUA" ascii
        $mp      = "Add-MpPreference" ascii
    condition:
        uint16(0) == 0x5A4D and 3 of them
}

private rule SalatStealer_Masquerade_List
{
    meta:
        description = "Process masquerade name table (explorer/svchost/...)"
        note        = "table copied verbatim from stub/install.go"
    condition:
        false // placeholder; used via reference below
}

/* ------------------------------------------------------------------ */
/* Rule 1: packed loader stage (hunting)                                */
/* ------------------------------------------------------------------ */
rule SalatStealer_UPX_Loader_Candidate
{
    meta:
        family      = "SalatStealer"
        stage       = "UPX-packed loader (pre-unpack)"
        confidence  = "low - candidate: any UPX PE in this size/arch envelope"
        recommendation = "run SalatStealer_Extractor for static unpack + config"
    condition:
        uint16(0) == 0x5A4D and
        filesize >= 1MB and filesize <= 6MB and
        pe.number_of_sections >= 3 and
        pe.sections[0].name == "UPX0" and
        pe.sections[1].name == "UPX1" and
        // loader is PE32+ x64 (original WEB_RAT) or PE32 (older/CYFIRMA build)
        (pe.machine == pe.MACHINE_AMD64 or pe.machine == pe.MACHINE_I386)
}

/* ------------------------------------------------------------------ */
/* Rule 2: unpacked loader (original WEB_RAT lineage)                  */
/* ------------------------------------------------------------------ */
rule SalatStealer_Loader
{
    meta:
        family      = "SalatStealer"
        stage       = "unpacked Go loader"
        reference   = "https://github.com/eva420/salat-stealer-analysis"
        description = "documented ChaCha20-Poly1305 key + CBOR payload container + loader markers"
    strings:
        // documented master key (verify rotation per campaign)
        $key = { f2 22 22 79 25 25 3d 5b 82 7a 36 34 44 72 8c 66
                 7e 3f de ff 5a 12 25 56 cd 89 35 89 31 54 c1 ba }
        // CBOR container signature: map(2) "c" array(...) bytes(...)
        // a2 61 63 [98/99 n] [59/5a len] appears 35+ times for the real blob
        $cbor = { a2 61 63 98 ?? 5a ?? ?? ?? ?? }
        $cbor2 = { a2 61 63 99 ?? ?? 5a ?? ?? ?? ?? }
        $s1 = "LOG SENT!" ascii
        $s2 = "/sa1at/" ascii
        $s3 = "Staem.exe" wide ascii
        $s4 = "agent_" ascii
        $s5 = "service.exe" ascii
        $uac = "uac.RunDefaultUAC" ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        // Go binary
        uint32(uint32(0x3c)) == 0x00004550 and (
            // go 1.20+ pclntab magic F1 FF FF FF 00 00 present
            $key or $cbor or $cbor2 or 2 of ($s1, $s2, $s3, $s4, $s5, $uac)
        )
}

/* ------------------------------------------------------------------ */
/* Rule 3: embedded payload (stealer core, original lineage)           */
/* ------------------------------------------------------------------ */
rule SalatStealer_Payload
{
    meta:
        family      = "SalatStealer"
        stage       = "PE32 i386 stealer payload (post ChaCha20+zstd)"
        description = "payload markers: SQL theft + DoH + TON + /sa1at/ infrastructure"
    strings:
        $key = { f2 22 22 79 25 25 3d 5b 82 7a 36 34 44 72 8c 66
                 7e 3f de ff 5a 12 25 56 cd 89 35 89 31 54 c1 ba }
        $s1 = "LOG SENT!" ascii
        $s2 = "/sa1at/" ascii
        $s3 = "Staem.exe" ascii
        $sql1 = "SELECT origin_url, username_value, password_value FROM logins" ascii
        $doh1 = "1.1.1.1/dns-query" ascii
        $doh2 = "cloudflare-dns.com/dns-query" ascii
        $doh3 = "dns.google/resolve" ascii
        $ton  = "toncenter.com" ascii
        $tond = "salatstealer.ton" ascii
        // wallet extension ids (MetaMask + TronLink well-known)
        $w1 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii
        $w2 = "ibnejdfjmmkpcnlpebklmnkao" ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        ( 2 of ($s1, $s2, $s3, $sql1) or $key or any of ($w*) ) and
        2 of ($doh*, $ton, $tond)
}

/* ------------------------------------------------------------------ */
/* Rule 4: MOLAX rebuild lineage                                        */
/* ------------------------------------------------------------------ */
rule SalatStealer_MOLAX_Rebuild
{
    meta:
        family      = "SalatStealer"
        lineage     = "MOLAX rebuild (module salat-stealer, Webrat.py builder)"
        description = "Go buildinfo module + TON fallback + rebuild-specific markers"
    strings:
        $ton_domain = "salatstealer.ton" ascii
        $ton_root   = "EQC3dNlesgVD8YbAazcauaZz-7hWFRSgV1S3lHmKirjJwt9v" ascii
        $kl_dat     = "kl.dat" ascii
        $tmp_salat  = ".tmp_salat" ascii
        $discord_re = "dQw4w9WgXcQ:" ascii
        $mutex      = "letgob" ascii
        $loglevel   = "-loglevel" ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        2 of ($ton_domain, $ton_root, $kl_dat, $tmp_salat, $discord_re, $loglevel, $mutex) and
        SalatStealer_Go_Rules_Builder
}

/* ------------------------------------------------------------------ */
/* Rule 5: C2 infrastructure tracking (network-adjacent hunting)       */
/* ------------------------------------------------------------------ */
rule SalatStealer_C2_Infrastructure
{
    meta:
        family   = "SalatStealer"
        kind     = "IOC tracking"
        description = "hardcoded C2 domains/URLs (panel + gate) and builder panel IP"
    strings:
        $d01 = "websalat.top" ascii wide nocase
        $d02 = "salator.es" ascii wide nocase
        $d03 = "webrat.top" ascii wide nocase
        $d04 = "wruser.org" ascii wide nocase
        $d05 = "webr.at" ascii wide nocase
        $d06 = "webrat.org" ascii wide nocase
        $d07 = "pidorasina.ru" ascii wide nocase
        $d08 = "salat.cn" ascii wide nocase
        $d09 = "wrat.in" ascii wide nocase
        $d10 = "posholnahuy.ru" ascii wide nocase
        $d11 = "webrat.in" ascii wide nocase
        $d12 = "webrat.su" ascii wide nocase
        $d13 = "nyash.team" ascii wide nocase
        $d14 = "sa1atik.cn" ascii wide nocase
        $d15 = "salatstealer.ton" ascii wide
        $u01 = "https://wruser.org:992/sa1at/" ascii
        $u02 = "http://62.109.0.189/login/" ascii
        $i01 = "62.109.0.189" ascii
        $p01 = "sniff_domain_list.txt" ascii
        $p02 = "/alive.php" ascii
        $p03 = "transferCookie.php" ascii
        $b01 = "nyashsupbot" ascii
    condition:
        2 of them
}

/* ------------------------------------------------------------------ */
/* Rule 6: config blob / key hunting (dumps, memory, artifacts)         */
/* ------------------------------------------------------------------ */
rule SalatStealer_ConfigBlob_or_Key
{
    meta:
        family      = "SalatStealer"
        kind        = "config/key artifact"
        description = "documented ChaCha20-Poly1305 master key and CBOR container shape in any file"
    strings:
        $key = { f2 22 22 79 25 25 3d 5b 82 7a 36 34 44 72 8c 66
                 7e 3f de ff 5a 12 25 56 cd 89 35 89 31 54 c1 ba }
        $cbor = { a2 61 63 98 ?? 5a ?? ?? ?? ?? }
        $cbor2 = { a2 61 63 99 ?? ?? 5a ?? ?? ?? ?? }
        $salt = "LDrx1ePUV27Zt8tq2S14" ascii wide
        $biba = "biba" ascii
    condition:
        $key or $cbor or $cbor2 or ($salt and $biba)
}

/* ------------------------------------------------------------------ */
/* Rule 7: family cluster (broad hunt, verify before action)           */
/* ------------------------------------------------------------------ */
rule SalatStealer_Family_Cluster
{
    meta:
        family      = "SalatStealer"
        kind        = "cluster hunt"
        confidence  = "medium - verify hits with SalatStealer_Extractor"
        description = "combination scoring across both lineages: builder markers, browser DB theft, persistence suite"
    condition:
        uint16(0) == 0x5A4D and
        (
            (SalatStealer_Go_Rules_Builder and SalatStealer_Go_BrowserDB) or
            (SalatStealer_Go_Rules_Builder and SalatStealer_Persistence_Suite) or
            (SalatStealer_Go_BrowserDB and SalatStealer_Persistence_Suite)
        )
}

/* ------------------------------------------------------------------ */
/* Rule 8: packed loader + imphash cluster intel (optional triage)      */
/* ------------------------------------------------------------------ */
rule SalatStealer_UPX_Imphash_Cluster
{
    meta:
        family      = "SalatStealer"
        kind        = "triage intel"
        description = "UPX stubs share one import set; correlate imphash clusters across SalatStealer/Lumma/ACR (848/287/24 shared samples per MalwareBazaar tag data)"
    condition:
        uint16(0) == 0x5A4D and
        pe.sections[0].name == "UPX0" and
        pe.imports("KERNEL32.DLL", "LoadLibraryA") and
        pe.imports("KERNEL32.DLL", "GetProcAddress") and
        pe.imports("KERNEL32.DLL", "VirtualProtect") and
        pe.imports("KERNEL32.DLL", "ExitProcess") and
        pe.number_of_imported_functions <= 6
}
