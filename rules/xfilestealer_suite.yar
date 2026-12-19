/*
 * XFile Stealer — YARA rule suite v1.0
 * Family : XFile Stealer
 * Lineages covered:
 *   Language: .NET C# (builder, Guna.UI2 UI, dnlib patching lib); components: builder
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "SmartAssembly.HouseOfCards"; "BadHwid"; "This code requires valid serial number t"
 */
rule XfileStealer_Suite
{
    meta:
        family      = "XFile Stealer"
        description = "XFile Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "XFILES_builder"    // #Strings assembly/type names (@2360986, 2377149, 2385296)

    condition:
        uint16(0) == 0x5A4D and $a1
}
rule XfileStealer_Suite_Support
{
    meta:
        family      = "XFile Stealer"
        description = "XFile Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = ".PPSPSPP"    // PE section names @416,@456 (SmartAssembly HouseOfCards virtu
        $a2 = "SmartAssembly.HouseOfCards"    // #Strings @2361032 (obfuscator namespaces)
        $a3 = "BadHwid"    // #Strings licensing template
        $a4 = "This code requires valid serial number to run.\\nProgram will be terminated." wide    // #US @2378707

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
