/*
 * DoofiStealer v3.0 — YARA rule suite v1.0
 * Family : DoofiStealer v3.0
 * Lineages covered:
 *   Language: Python 3.12 (PyInstaller) builder, PyArmor-obfuscated; Rust x64 crypter; components: builder
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "__pyarmor__"
 */
rule DoofiStealer_Suite
{
    meta:
        family      = "DoofiStealer v3.0"
        description = "DoofiStealer v3.0 identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "DoofiStealer v3.0"    // PyInstaller CArchive TOC entry name of main script (raw byte
        $a2 = "[+] Self-extracting EXE created as output.exe"    // obf.exe crypter success message
        $a3 = "file_encrypter.pdb"    // PDB name of Rust crypter
        $a4 = "DohanyZoe"    // crypter build machine user (C:\\Users\\DohanyZoe\\.cargo paths)

    condition:
        ($a1 or $a2 or $a3 or $a4)
}
rule DoofiStealer_Suite_Support
{
    meta:
        family      = "DoofiStealer v3.0"
        description = "DoofiStealer v3.0 supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "elusiiive"    // kit GitHub author (github.com/elusiiive/DoofiStealer)
        $a2 = "UnknownExploit"    // team credited in README
        $a3 = {89 50 4e 47 0d 0a 1a 0a 00 00 00 0d 49 48 44 52 00 00 01 b8 00 00 03 7d 08 06 00 00 00 e1}    // doofi_sidebar.png header (566627 B asset, sha256 9a014bc2...
        $a4 = "__pyarmor__"    // PyArmor bootstrap marker in main pyc

    condition:
        2 of them
}
