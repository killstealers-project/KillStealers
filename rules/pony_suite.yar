/*
 * Pony (FareIT) — YARA rule suite v1.0
 * Family : Pony (FareIT)
 * Lineages covered:
 *   Language: native x86 MASM32 (stub), Delphi builder (1.9), VB6 builder + DJGPP packer (2.2), PHP panel; components: builder, stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "Software\WinRAR"
 */
rule Pony_Suite
{
    meta:
        family      = "Pony (FareIT)"
        description = "Pony (FareIT) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "YUIPWDFILE0"    // 2.2 stub @75705 (YUI-padded report header set with YUIPKDFIL
        $a2 = "PWDFILE0"    // report magic; also PKDFILE0/CRYPTED0
        $a3 = "STATUS-IMPORT-OK"    // gate response magic; Pony.asm:95
        $a4 = {02 00 4d 4f 44 55 01 01}    // module stream header (\\x02\\x00 MODU \\x01\\x01), Utils.asm:21
        $a5 = {31 92 a9 fc}    // hidden CRC32 poly 0xFCA99231 immediate in CRC32BuildTable, s

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4 or $a5)
}
rule Pony_Suite_Support
{
    meta:
        family      = "Pony (FareIT)"
        description = "Pony (FareIT) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Client Hash"    // report hash reg value name, Pony.asm:84, stub @86957
        $a2 = "Software\\WinRAR"    // decoy registry path szAppMainRegPath, Utils.asm:36

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
