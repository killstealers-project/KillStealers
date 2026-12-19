/*
 * Lumma Stealer — YARA rule suite v1.0
 * Family : Lumma Stealer (LummaC2) — MaaS commodity stealer, 2022–2026
 * Lineages covered:
 *   Language: native C/C++ x86; components: crypter-packed delivery form +
 *   memory-resident reflective core (the 2026 generation hands the C2 to the
 *   core at runtime through the crypter's config/key buffer).
 *   Rule derived by fresh static analysis of the R00-K/Lumma-MultiStage-
 *   Malware-Analysis recovery corpus (original crypter form sha256
 *   e7fb2837… + recovered core 1ec23927…, both byte-verified; see
 *   docs/families/LummaStealer.md).
 * Author  : KillStealers v0.3.2 analysis agent
 * Date    : 2026-12-17
 * TLP     : AMBER (kit sample provenance: public research corpus, recovered
 *   in-memory stages; no live malware redistributed in this repo)
 * Validation: anchors byte-verified against the corpus — core:
 *   hex-pair table + base-36 alphabet at file+0x4c9e1/0x4cc58, uid/cid
 *   32-hex literals at 0x4cc7d/0x4ccce, API-name cluster at 0x4ceea+;
 *   crypter: API-hash dwords 0x1BC2C88A/0x5337DD3C/0xFD08D565 at
 *   0x19c10/0x19c56/0x1a1b2, "App.exe" at 0x1b3c2, 245-name decoy
 *   export-name table at 0x1b3ca+.
 * Cross-family lineage note: single API-hash dwords, single decoy names and
 * the base-36 alphabet are NOT family-exclusive and live only in the
 * supporting rule (combine with context; the hash trio identifies together).
 */
rule LummaStealer_Suite
{
    meta:
        family      = "Lumma Stealer"
        description = "Lumma Stealer identification: core-form anchors (hex-pair table + base-36 alphabet + runtime-hash API cluster) or crypter-form anchors (API-hash dword pair + decoy export-name table)"
        weight      = 3
        confidence = "high"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.2 analysis agent"
        tlp         = "amber"

    strings:
        // ---- native core form ------------------------------------------------
        $hex    = {30 30 30 31 30 32 30 33 30 34 30 35 30 36 30 37 30 38 30 39 30 41 30 42 30 43 30 44 30 45 30 46 31 30 31 31 31 32 31 33 31 34 31 35 31 36 31 37 31 38 31 39 31 41 31 42 31 43 31 44 31 45 31 46}   // byte-pair hex table "000102...1F" (runtime hex encoding, file+0x4c9e1)
        $b36    = {30 31 32 33 34 35 36 37 38 39 41 42 43 44 45 46 47 48 49 4A 4B 4C 4D 4E 4F 50 51 52 53 54 55 56 57 58 59 5A}   // base-36 alphabet (HWID/uid construction, file+0x4cc58)
        $api1   = "GetDiskFreeSpaceExA"
        $api2   = "CreateDIBSection"
        $api3   = "CoInitializeSecurity"
        $api4   = "GetClipboardData"
        $api5   = "SHGetFileInfoW"
        $api6   = "GetCurrentObject"
        $api7   = "CreateCompatibleBitmap"
        $api8   = "CoSetProxyBlanket"
        $api9   = "GetObjectW"
        $api10  = "GlobalUnlock"
        // ---- crypter-packed delivery form ------------------------------------
        $ha     = {8A C8 C2 1B}        // API-hash dword 0x1BC2C88A (VirtualAlloc), file+0x19c10
        $hb     = {3C DD 37 53}        // API-hash dword 0x5337DD3C (VirtualProtect), file+0x19c56
        $hc     = {65 D5 08 FD}        // API-hash dword 0xFD08D565 (VirtualFree), file+0x1a1b2
        $dec1   = "_AcceptDispatcher@12"      // decoy export-name table, file+0x1b3ca
        $dec2   = "CacheBindConfig"            // decoy export-name table, file+0x1b65e
        $dec3   = "ArchiveCorrectSetting"

    condition:
        uint16(0) == 0x5A4D and
        (
            ($hex and $b36 and 8 of ($api*)) or
            (2 of ($ha, $hb, $hc) and 2 of ($dec*))
        )
}
rule LummaStealer_Suite_Support
{
    meta:
        family      = "Lumma Stealer"
        description = "Lumma Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.2 analysis agent"
        tlp         = "amber"

    strings:
        $b36   = {30 31 32 33 34 35 36 37 38 39 41 42 43 44 45 46 47 48 49 4A 4B 4C 4D 4E 4F 50 51 52 53 54 55 56 57 58 59 5A}   // base-36 alphabet alone (shared with any base-36 encoder)
        $ha    = {8A C8 C2 1B}        // single API-hash dword alone
        $dec1  = "_AcceptDispatcher@12"
        $dec2  = "CacheBindConfig"
        $app   = "App.exe"            // module name of the crypter form

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
