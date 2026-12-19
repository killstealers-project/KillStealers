/*
 * Empyrean — YARA rule suite v1.0
 * Family : Empyrean
 * Lineages covered:
 *   Language: Python 3.10 (PyInstaller onefile, UPX 3.96); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "addi00000"; "WEBHOOK_URL"; "%WEBHOOK%"; "dQw4w9WgXcQ:"
 */
rule Empyrean_Suite
{
    meta:
        family      = "Empyrean"
        description = "Empyrean identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Empyrean /// Google Chrome Passwords"    // main.py:338 chrome-passwords.txt header
        $a2 = "600 lines of gay code made by https://github.com/addi00000"    // main.py EOF comment
        $a3 = "Empyrean"    // registry Run value name, embed author, webhook username

    condition:
        ($a1 or $a2 or $a3)
}
rule Empyrean_Suite_Support
{
    meta:
        family      = "Empyrean"
        description = "Empyrean supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "ihzoAWl"    // main.py:45,48 imgur avatar id
        $a2 = "addi00000"    // embed footer credit
        $a3 = "WEBHOOK_URL"    // builder placeholder in main.py/built.py
        $a4 = "%WEBHOOK%"    // discord index.js injection placeholder
        $a5 = "dQw4w9WgXcQ:"    // encrypted discord token regex

    condition:
        2 of them
}
