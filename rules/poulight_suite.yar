/*
 * Poulight Stealer — YARA rule suite v1.0
 * Family : Poulight Stealer
 * Lineages covered:
 *   Language: .NET Framework C# (x86 PE32 stub; WinForms builder 'WindowsFormsApp6' with LZMA-packed logic + Mono.Cecil 0.11.x); components: builder, stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "zipx"; "D877F783D5D3EF8C"
 */
rule Poulight_Suite
{
    meta:
        family      = "Poulight Stealer"
        description = "Poulight Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Poullight.Properties.Resources" wide    // #US heap ResourceManager base name @0x71561 + #Strings type 
        $a2 = "EntryLoader.EntryPoint"    // #Strings namespace/type of entry class (Main, activate_check
        $a3 = "ishi_pidor"    // #Strings method name of Information class (Russian authorshi

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule Poulight_Suite_Support
{
    meta:
        family      = "Poulight Stealer"
        description = "Poulight Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Program has been crashed" wide    // #US FailFast message in Main (token 0x7000255e)
        $a2 = "zipx"    // #US POST param (token 0x70002590, ldstr ref @0x493c) + gate.
        $a3 = "pll_test" wide    // #US leftover test/mutex string @0x114e7
        $a4 = "$_POST[\"zipx\"] base64_decode logs/ gate"    // gate.php server-side signature
        $a5 = "D877F783D5D3EF8C" wide    // tdata directory magic strings

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
