/*
 * Azorult 3.3 (cracked) — YARA rule suite v1.0
 * Family : Azorult 3.3 (cracked)
 * Lineages covered:
 *   Language: native x86 stub (absent from corpus) + obfuscated .NET builder + PHP panel; components: builder, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule Azorult_Suite
{
    meta:
        family      = "Azorult 3.3 (cracked)"
        description = "Azorult 3.3 (cracked) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Azorult 3.3 Cracked skales007 [XakFor.Net]"    // builder resource/title string
        $a2 = "Azorult_3._3_Cracked_skales007__XakFor.Net_.Properties"    // builder #Strings heap namespace @0x13b78

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2)
}
rule Azorult_Suite_Support
{
    meta:
        family      = "Azorult 3.3 (cracked)"
        description = "Azorult 3.3 (cracked) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "CB_XORm"    // AU331/index.php gate XOR function name
        $a2 = {03 55 ae}    // CB_XORm transport key bytes chr(03).chr(85).chr(174)
        $a3 = "PANELVERSION"    // index.php define('PANELVERSION', '3.3.1')

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
