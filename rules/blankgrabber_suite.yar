/*
 * Blank Grabber — YARA rule suite v1.0
 * Family : Blank Grabber
 * Lineages covered:
 *   Language: Python 3.10+ (PyInstaller --onefile); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "blank.aes"; "PyInstallem:"; "bye-runtime-tmpdir"; "UID=e7ae0ee11c8703113d95"
 */
rule Blankgrabber_Suite
{
    meta:
        family      = "Blank Grabber"
        description = "Blank Grabber identification (combined supporting anchors)"
        weight      = 2
        confidence = "medium"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "blank.aes"    // PyInstaller data member name + loader.py:5 constant, shipped
        $a2 = "PyInstallem:"    // postprocess.py RemoveMetaData patch of 'PyInstaller:' magic
        $a3 = "bye-runtime-tmpdir"    // postprocess.py patch of 'pyi-runtime-tmpdir'
        $a4 = "UID=e7ae0ee11c8703113d95"    // cracked WinRAR license 'Blank-c / Stealer License' bundled v
        $a5 = "Grabbed by Blank Grabber"    // webhook embed footer (stub.py:1692) - present in stub pyc / 
        $a6 = "BlankOBF"    // obfuscator credit string in generated stub-o source

    condition:
        2 of them
}
