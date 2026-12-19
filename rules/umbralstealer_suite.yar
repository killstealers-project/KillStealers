/*
 * Umbral Stealer v1.3 (Blank-c) — YARA rule suite v1.0
 * Family : Umbral Stealer v1.3 (Blank-c)
 * Lineages covered:
 *   Language: C# .NET Framework 4.x (WinForms builder, console payload); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "Umbral.payload"; ".ligma"
 */
rule UmbralStealer_Suite
{
    meta:
        family      = "Umbral Stealer v1.3 (Blank-c)"
        description = "Umbral Stealer v1.3 (Blank-c) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "==================Umbral Stealer==================" wide    // report banner in #US of payload template
        $a2 = "https://github.com/Blank-c/Umbral-Stealer"    // embedded credit URL in payload #US + builder
        $a3 = "Opera/9.80 (Windows NT 6.1; YB/4.0.0) Presto/2.12.388 Version/12.17"    // HTTP UA used by Sender/TokenStealer (distinctive, whole-corp

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule UmbralStealer_Suite_Support
{
    meta:
        family      = "Umbral Stealer v1.3 (Blank-c)"
        description = "Umbral Stealer v1.3 (Blank-c) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Umbral.payload"    // #Strings heap namespace of template
        $a2 = "Umbral.builder"    // builder assembly name
        $a3 = ".ligma"    // temp archive extension {random15}.ligma

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
