/*
 * Soran Stiller Builder (Soran Stealer) — YARA rule suite v1.0
 * Family : Soran Stiller Builder (Soran Stealer)
 * Lineages covered:
 *   Language: Python 3.12 / PyInstaller onefile (tkinter GUI), VMProtect-wrapped PE; components: builder
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "MEI\x0c\x0b\x0a\x0b\x0e + .fptable secti"
 */
rule SoranStealer_Suite
{
    meta:
        family      = "Soran Stiller Builder (Soran Stealer)"
        description = "Soran Stiller Builder (Soran Stealer) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "SoranStiller"    // PyInstaller CArchive TOC entry name (raw, uncompressed bytes

    condition:
        $a1
}
rule SoranStealer_Suite_Support
{
    meta:
        family      = "Soran Stiller Builder (Soran Stealer)"
        description = "Soran Stiller Builder (Soran Stealer) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Sdelano, Если у тебя есть python скомпирируй прогу через Pyinstaller и укажи noconsole"    // success messagebox text; inside zlib-compressed CArchive ent
        $a2 = "# Добавьте сюда логику сбора и отправки данных"    // scam-marker comment appended to generated stealer.py (post-e
        $a3 = "ayugramdata"    // rare target name in TARGETS tuple (post-extraction)

    condition:
        2 of them
}
