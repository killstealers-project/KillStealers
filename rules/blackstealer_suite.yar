/*
 * Black Stealer v2.3 Dark Edition — YARA rule suite v1.0
 * Family : Black Stealer v2.3 Dark Edition
 * Lineages covered:
 *   Language: VB.NET (.NET Framework, WinForms); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "http://checkip.dyndns.org/"
 */
rule BlackStealer_Suite
{
    meta:
        family      = "Black Stealer v2.3 Dark Edition"
        description = "Black Stealer v2.3 Dark Edition identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "= = = = = = Black Stealer v2.3 [ Dark Edition ] | Coded By : Black.Hacker = = = = = =" wide    // #US report banner in Stub.exe
        $a2 = "123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*()συγχαρητήριαδιαβάζωΧαμογέλασαεναβιβλιομερικές专家称恢复繁体字代价太大 新规范汉字表将公布Aslasigaraiç" wide    // #US Gen password alphabet in builder

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2)
}
rule BlackStealer_Suite_Support
{
    meta:
        family      = "Black Stealer v2.3 Dark Edition"
        description = "Black Stealer v2.3 Dark Edition supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "BlackStealer/Black Stealer - " wide    // #US FTP upload path prefix in Stub.exe
        $a2 = "[Kill No-IP]" wide    // #US placeholder token in Stub.exe and builder
        $a3 = "DUC30" wide    // #US No-IP DUC process kill name
        $a4 = "BlackStealer.txt" wide    // #US stolen-data file name on USB
        $a5 = "Gift For : WwW.Dev-Point.Com" wide    // #US builder about text
        $a6 = "http://checkip.dyndns.org/" wide    // #US IP check URL

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
