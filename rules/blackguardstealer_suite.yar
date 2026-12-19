/*
 * BlackGuard Stealer — YARA rule suite v1.0
 * Family : BlackGuard Stealer
 * Lineages covered:
 *   Language: .NET Framework 4.x C# (builder + stub) with native x86/x64 protect runtimes; components: builder, stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule BlackguardStealer_Suite
{
    meta:
        family      = "BlackGuard Stealer"
        description = "BlackGuard Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "BlackGuard_v3.0" wide    // stub #US heap log banner
        $a2 = "BrusnikaSHOP"    // stub #Strings heap namespace (assembly BrusnikaSHOP / Brusni
        $a3 = "files/upgrade.php?user=" wide    // stub #US heap report URL

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule BlackguardStealer_Suite_Support
{
    meta:
        family      = "BlackGuard Stealer"
        description = "BlackGuard Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "bregloiuy"    // stub #Strings heap obfuscated identifier cluster (bregloiuy/
        $a2 = "StringHuing"    // builder #Strings heap assembly name
        $a3 = "VikaRT32.dll"    // builder #US heap protector runtime names
        $a4 = "Awatronix"    // stub #Strings heap obfuscated token
        $a5 = "http://h163153.srv12.test-hf.su/" wide    // stub template default gate URL in #US heap

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
