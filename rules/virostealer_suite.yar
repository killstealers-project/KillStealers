/*
 * VIRO Grabber — YARA rule suite v1.0
 * Family : VIRO Grabber
 * Lineages covered:
 *   Language: Python 3.11 (PyInstaller onefile / Nuitka); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "viro.aes"; "Viro-Logged-"; "bound.viro"; "bye-runtime-tmpdir"; "PyInstallem:"; "https://raw.githubusercontent.com/BenzoX"
 */
rule ViroStealer_Suite
{
    meta:
        family      = "VIRO Grabber"
        description = "VIRO Grabber identification (combined supporting anchors)"
        weight      = 2
        confidence = "medium"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "viro.aes"    // PyInstaller --add-data payload blob name; CArchive TOC entry
        $a2 = "Viro-Logged-"    // exfil zip filename Viro-Logged-{user}.zip built under locala
        $a3 = "bound.viro"    // bound (appended) file carrier name, zlib+reversed, dropped a
        $a4 = "viro-o"    // zipimport module name (viro-o.pyc inside viro.aes)
        $a5 = "bye-runtime-tmpdir"    // PostProcessing tampers PyInstaller runtime string pyi-runtim
        $a6 = "PyInstallem:"    // tampered 'PyInstaller:' magic in shipped EXEs

    condition:
        2 of them
}
