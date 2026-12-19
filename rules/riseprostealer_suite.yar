/*
 * RisePro Stealer — YARA rule suite v1.0
 * Family : RisePro Stealer (native MSVC x86 rewrite, 2023+; PrivateLoader
 *   PPI distribution chain — FlashPoint/Sekoia 2023-01 lineage)
 * Lineages covered:
 *   Language: native C++ (MSVC x86, post-mid-2023 rewrite of the .NET
 *   generation); components: unpacked stub. The VMProtect-packed delivery
 *   form is identified by the supporting markers only when they survive.
 *   Rule derived by fresh static analysis of the malware-zoo corpus (two
 *   distinct MaxLoonaFest131 builds, sha256 80b247b5… and 9df2f69c…, both
 *   byte-verified; see docs/families/RiseProStealer.md).
 * Author  : KillStealers v0.3.2 analysis agent
 * Date    : 2026-12-17
 * TLP     : AMBER (kit sample provenance: honeypot sample collection,
 *   password-protected archive)
 * Validation: anchors byte-verified against both builds — 831 pxor eggs in
 *   the first section of each; plain-text bare-IPv4 C2 194.49.94.152 at
 *   .rdata+0x1b870 (build 1); UTF-16 geolocation endpoints
 *   "https://ipinfo.io/" and "https://www.maxmind.com/en/locate-my-ip-
 *   address" at .rdata+0x1b1fc/0x1b228; compiled-in SQLite amalgamation and
 *   Gilles Vollant minizip copyright. The UA string is deliberately NOT
 *   sufficient alone — it is the documented PrivateLoader overlap
 *   (openanalysis.net 2023-06: the Malpedia PrivateLoader rule fired on
 *   RisePro with 100% overlap) and lives in the supporting rule.
 */
rule RiseProStealer_Suite
{
    meta:
        family      = "RisePro Stealer"
        description = "RisePro Stealer identification: xorstr pxor density + embedded SQLite + minizip toolchain + geolocation UA context"
        weight      = 3
        confidence = "high"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.2 analysis agent"
        tlp         = "amber"

    strings:
        $pxor    = {66 0F EF}         // pxor xmm,xmm - the inlined xorstr runtime decryptor; 831 occurrences per build
        $sqlite  = "SQLite format 3" // compiled-in SQLite amalgamation (browser credential DB reader)
        $vollant = "unzip 1.01 Copyright 1998-2004 Gilles Vollant"   // minizip copyright (log archive builder)
        $geo1    = "https://ipinfo.io/" wide          // UTF-16LE geolocation endpoint
        $geo2    = "https://www.maxmind.com/en/locate-my-ip-address" wide
        $ua      = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"    // PrivateLoader-lineage request UA

    condition:
        uint16(0) == 0x5A4D and
        #pxor >= 200 and
        $sqlite and
        $vollant and
        any of ($geo1, $geo2, $ua)
}
rule RiseProStealer_Suite_Support
{
    meta:
        family      = "RisePro Stealer"
        description = "RisePro Stealer supporting markers - combine with context; the UA is the documented PrivateLoader lineage overlap and never identifies alone"
        weight      = 1
        confidence = "low"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.2 analysis agent"
        tlp         = "amber"

    strings:
        $pxor    = {66 0F EF}         // low-density pxor alone (generic xorstr/ConfuserEx-era obfuscation marker)
        $sqlite  = "SQLite format 3"  // embedded SQLite alone (any SQLite-consuming binary)
        $vollant = "unzip 1.01 Copyright 1998-2004 Gilles Vollant"    // minizip copyright alone
        $ua      = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/74.0.3729.169 Safari/537.36"    // PrivateLoader/RisePro shared UA (Malpedia win_privateloader_w0 fires on both)
        $geo1    = "https://ipinfo.io/" wide

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
