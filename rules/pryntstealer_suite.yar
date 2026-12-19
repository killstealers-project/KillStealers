/*
 * PryntStealer — YARA rule suite v1.0
 * Family : PryntStealer
 * Lineages covered:
 *   Language: C# / .NET Framework (decompiled stub source); components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "https://github.com/LimerBoy/StormKitty"; "ff 40 bf 6f 17 03 71 77 e7 79 fc 70 4f 2"; "ENCRYPTED:"; "StormKitty"
 */
rule Pryntstealer_Suite
{
    meta:
        family      = "PryntStealer"
        description = "PryntStealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "officialpryntsoftware"    // t.me actor channel in report footer (Filemanager.cs:67, Tele
        $a2 = "Prynt Stealer Developed By @FlatLineStealerUpdated And @youhacker55"    // report header Filemanager.cs:67

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2)
}
rule Pryntstealer_Suite_Support
{
    meta:
        family      = "PryntStealer"
        description = "PryntStealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "YIVWWG5VTRE6P5VEJHLF"    // Config.Mutex template value Config.cs:50
        $a2 = "https://cdn.discordapp.com/attachments/976450031387283498/977205432772857926/DotNetZip.dll"    // remote zip library URL, Libs.cs:35
        $a3 = "https://github.com/LimerBoy/StormKitty"    // PBKDF2 password bytes in StringsCrypt.cs:114-154 (also #US l
        $a4 = {ff 40 bf 6f 17 03 71 77 e7 79 fc 70 4f 20 72 9c}    // PBKDF2 salt bytes StringsCrypt.cs:93-111
        $a5 = "ENCRYPTED:"    // encrypted config value prefix StringsCrypt.cs:82
        $a6 = "?token=0429cbf2316b8e33"    // AnonApiToken constant StringsCrypt.cs:160
        $a7 = "StormKitty"    // #Strings heap namespace of all modules

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
