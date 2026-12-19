/*
 * RDP Stealer (RL Shop) — YARA rule suite v1.0
 * Family : RDP Stealer (RL Shop)
 * Lineages covered:
 *   Language: .NET 4.x VB.NET outer + runtime-compiled C# inner stub (CodeDom); components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "rdpgrabber"
 */
rule RdpStealer_Suite
{
    meta:
        family      = "RDP Stealer (RL Shop)"
        description = "RDP Stealer (RL Shop) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "RL-admin2023/add"    // hardcoded victim password in stub C# source
        $a2 = "@RL_Shop"    // operator branding in exfil message
        $a3 = "====[Rezlt information]===="    // exfil message header

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule RdpStealer_Suite_Support
{
    meta:
        family      = "RDP Stealer (RL Shop)"
        description = "RDP Stealer (RL Shop) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "This Not RDP"    // negative-detect telegram message
        $a2 = "%token%"    // builder placeholder pair with %ID% in embedded stub
        $a3 = "rdpgrabber"    // method name

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
