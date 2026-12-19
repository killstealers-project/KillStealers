/*
 * Ab-Stealer (AbBuild v.1.0) — YARA rule suite v1.0
 * Family : Ab-Stealer (AbBuild v.1.0)
 * Lineages covered:
 *   Language: VB.NET (.NET Framework 2.0-era, VS2013); components: builder, stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   e1decc2f7b00ca0ae9055a28d3e3a464d95158a2bed01bebae28bd6658870074, 0bcbcc726a52aa98cd469766461bacf1ef4865a02719630755bfad7c8ed54d91, 80e2a2ab43164f2ef40271c85ac5f67cd57cf08d40eabcfaf7830bfeaa7a51fb
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "HHHH"
 */
rule Abstealer_Suite
{
    meta:
        family      = "Ab-Stealer (AbBuild v.1.0)"
        description = "Ab-Stealer (AbBuild v.1.0) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "KingDomSc"    // author signature in builder #US + Panel/ps.php
        $a2 = "POST.php?online"    // stub #US beacon endpoint; Panel/POST.php

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2)
}
rule Abstealer_Suite_Support
{
    meta:
        family      = "Ab-Stealer (AbBuild v.1.0)"
        description = "Ab-Stealer (AbBuild v.1.0) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "POST.php?passwordenter"    // stub #US exfil endpoint; Panel/POST.php:17
        $a2 = "WindowsApplication710"    // stub assembly/namespace + builder .resources entry name (My.
        $a3 = "Users\\kingdom\\Documents\\Visual Studio 2013\\Projects\\WindowsApplication710"    // stub CodeView PDB path (author dev machine, user 'kingdom')
        $a4 = "pswdata"    // gate directory for password dumps (Panel/POST.php:21)
        $a5 = "HHHH"    // gate-URL placeholder in stub #US offset 1; builder ldstr com
        $a6 = "Ab Builder v.1.0"    // builder Form title in #US

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
