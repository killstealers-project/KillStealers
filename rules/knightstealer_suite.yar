/*
 * KnightStealer — YARA rule suite v1.0
 * Family : KnightStealer
 * Lineages covered:
 *   Language: Go (garble-obfuscated), x64 PE + x64 ELF twins; components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule KnightStealer_Suite
{
    meta:
        family      = "KnightStealer"
        description = "KnightStealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "PackPrefixName"    // Go type metadata / config.json field
        $a2 = "FileSplitSize"    // Go type metadata / config.json field

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2)
}
rule KnightStealer_Suite_Support
{
    meta:
        family      = "KnightStealer"
        description = "KnightStealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "FileExtensionList"    // Go type metadata / config.json field
        $a2 = "json:\"downloadPage\""    // GoFile-API struct tags in type metadata (set with autoDelete
        $a3 = "json:\"autoDelete\""    // GoFile-API struct tag
        $a4 = "knight_result.txt"    // config.json ResultFile default

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
