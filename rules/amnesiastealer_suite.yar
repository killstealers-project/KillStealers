/*
 * AmnesiaStealer — YARA rule suite v1.0
 * Family : AmnesiaStealer
 * Lineages covered:
 *   Language: Python 3.10 (customtkinter builder; PyInstaller 5.1 onefile stub; RAR SFX wrapper); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   c8e6e4259da486553559e9e88f844634ee872f4f5288f5920e557bf71fb2f535, af1d423638172fb5f977dd91c9de0f802aa5ce6a57b3df635034e9be326096d7, 700518f0179ca25ce879cf0aaf486a132b772c5d9fed2069f8766542821fb6ff, 156d91e994004fbe639c00cc4d88a980120580201a224927f24274131bd7afe5, 4ec04cea76aad4606b1ea966ff4019441ebf64837ede1ee0b44635f3c125223c, 19cdd336591f79fa5b391a3995e11c2d5538999c368c952c716d3ec77a734bcf
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "PyInstallem:"
 */
rule Amnesiastealer_Suite
{
    meta:
        family      = "AmnesiaStealer"
        description = "AmnesiaStealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "MQAZWERPASDZXW"    // extractor.py:10 embed marker (start=marker, end=reversed)
        $a2 = "RAMRANCHREALLYROCKS"    // extractor.py:11 default embed password; key=sha256(pwd)

    condition:
        ($a1 or $a2)
}
rule Amnesiastealer_Suite_Support
{
    meta:
        family      = "AmnesiaStealer"
        description = "AmnesiaStealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "amnesia.aes"    // PyInstaller data member name for the GCM container (run.bat:
        $a2 = "beznogym"    // RAR SFX header password (run.bat:40: rar a -sfx -hpbeznogym)
        $a3 = "amnesiavxcz.com"    // builder update-check server (gui.py:75)
        $a4 = "t.me/Shadunabus"    // author telegram channel (dist/main.py:1)
        $a5 = "hacn.conf"    // SFX stub runtime names (run.bat:38-39: start hacn.conf; copy
        $a6 = "bound.amnesia"    // bound executable container name (run.bat:29, process.py:70) 
        $a7 = "PyInstallem:"    // postprocess.py:11 PyInstaller metadata patch
        $a8 = "# Amnesia Stealer"    // AmnesiaX.py:76,100 comment in obfuscated stub output

    condition:
        2 of them
}
