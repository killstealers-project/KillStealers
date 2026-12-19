/*
 * Dark-Stealer — YARA rule suite v1.0
 * Family : Dark-Stealer
 * Lineages covered:
 *   Language: Python 3.13 (PyInstaller onefile) + PySide6/Qt6 GUI; main script PyArmor-obfuscated (BCC); components: builder
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "pyarmor_runtime_000000"; "PY000000"
 */
rule Darkstealer_Suite
{
    meta:
        family      = "Dark-Stealer"
        description = "Dark-Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "ailurophilepy_prepared"    // PyInstaller CArchive TOC main-script name (PyArmor-protected

    condition:
        $a1
}
rule Darkstealer_Suite_Support
{
    meta:
        family      = "Dark-Stealer"
        description = "Dark-Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "ailurophile"    // TOC script name substring
        $a2 = "pyarmor_runtime_000000"    // TOC entry name of PyArmor runtime
        $a3 = "PY000000"    // PyArmor BCC marker in obfuscated script head

    condition:
        2 of them
}
