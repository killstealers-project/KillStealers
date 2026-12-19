/*
 * Legion Stealer (l3gion) — YARA rule suite v1.0
 * Family : Legion Stealer (l3gion)
 * Lineages covered:
 *   Language: .NET Framework 4.7.2 C# (WinForms builder; Mono.Cecil-injected stubs); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "DecryptTokenMethodB"
 */
rule LegionStealer_Suite
{
    meta:
        family      = "Legion Stealer (l3gion)"
        description = "Legion Stealer (l3gion) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "legion.stub.Settings" wide    // builder #US heap; Cecil patch target
        $a2 = "NewSettngs"    // setupstub.exe #Strings type name (sic: typo)
        $a3 = "SPAMTHEPCtCheck"    // legion.stub #Strings Settings property

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule LegionStealer_Suite_Support
{
    meta:
        family      = "Legion Stealer (l3gion)"
        description = "Legion Stealer (l3gion) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "legionantiprocesses"    // legion.stub #Strings
        $a2 = "donloadkarewala"    // both stubs #Strings
        $a3 = "thisisunabletostartstarthelp" wide    // setupstub.exe #US decoy strings
        $a4 = "Webhook Is Working. - l3gion" wide    // builder #US UI string
        $a5 = "DecryptTokenMethodB"    // legion.stub #Strings

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
