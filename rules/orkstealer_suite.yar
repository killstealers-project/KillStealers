/*
 * Ork Password Stealer (ORK - OffensiveWare Remote Keylogger) — YARA rule suite v1.0
 * Family : Ork Password Stealer (ORK - OffensiveWare Remote Keylogger)
 * Lineages covered:
 *   Language: native x86 Pascal/Lazarus (Free Pascal + Synapse); components: builder
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule OrkStealer_Suite
{
    meta:
        family      = "Ork Password Stealer (ORK - OffensiveWare Remote Keylogger)"
        description = "Ork Password Stealer (ORK - OffensiveWare Remote Keylogger) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "ORK - OffensiveWare Remote Keylogger"    // ORK.exe @2803112 (title string)
        $a2 = "offensivereports.xyz/ork/"    // ORK.exe @2800863 (initAuth.php/install.zip/stub.php/xls.php/

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2)
}
rule OrkStealer_Suite_Support
{
    meta:
        family      = "Ork Password Stealer (ORK - OffensiveWare Remote Keylogger)"
        description = "Ork Password Stealer (ORK - OffensiveWare Remote Keylogger) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "stub1.dat"    // ORK.exe @2802549
        $a2 = "Ancalog cant connect to server"    // ORK.exe @2800704
        $a3 = "%%HAXX%%"    // fg.dll whole file + ORK.exe @2802796 (template marker)
        $a4 = "ORK Routines successfully removed"    // UninstallORK.exe @2462932
        $a5 = "report@offensiveware.com"    // ORK.exe (default report sender)

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
