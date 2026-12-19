/*
 * Rage Stealer — YARA rule suite v1.0
 * Family : Rage Stealer
 * Lineages covered:
 *   Language: .NET 4.0 C# (decompiled stub source); components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "GetLValue"
 */
rule RageStealer_Suite
{
    meta:
        family      = "Rage Stealer"
        description = "Rage Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "StartRecovery<@>"    // TCP greeting Client.cs:96
        $a2 = "Sheet Rat Stealer"    // alternate banner Rage.cs:208
        $a3 = "| |_/ /__ _| |_ "    // RAGE ASCII banner line (Rage.cs:208)

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule RageStealer_Suite_Support
{
    meta:
        family      = "Rage Stealer"
        description = "Rage Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "RageStealer"    // root namespace (in #Strings heap of shipped PE)
        $a2 = "Error<@>Stealer: "    // error frame prefix Client.cs:147
        $a3 = "e178e007-d57b-40f4-b4bb-ea39e1394927"    // assembly Guid
        $a4 = "GetLValue"    // Counter report formatter

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
