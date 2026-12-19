/*
 * Lunar Stealer — YARA rule suite v1.0
 * Family : Lunar Stealer
 * Lineages covered:
 *   Language: VB.NET (x86, .NET Framework, Newtonsoft.Json); components: builder
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "SkidFuscator"; "BadHwid"
 */
rule LunarStealer_Suite
{
    meta:
        family      = "Lunar Stealer"
        description = "Lunar Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = ".lunar0"    // PE section name (also .lunar1) @file offset 416/456
        $a2 = "LunarStub"    // #Strings heap ManifestResource name
        $a3 = "b8SrCdfl2f7xnUC6LHZlhCaPJUqEvl0Dsh5eqVEtBdvXhnAQSSPXQ2aUTWHMfhY7" wide    // #US plaintext literal, likely key/hash constant

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule LunarStealer_Suite_Support
{
    meta:
        family      = "Lunar Stealer"
        description = "Lunar Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Lunar_Builder"    // #Strings assembly/type namespace
        $a2 = "PatchAsync"    // #Strings, MyExtensions.PatchAsync (stub patch routine)
        $a3 = "SkidFuscator" wide    // #US first literal (obfuscator brand)
        $a4 = "BadHwid"    // #Strings licensing names

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
