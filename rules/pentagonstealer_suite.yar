/*
 * Pentagon Stealer — YARA rule suite v1.0
 * Family : Pentagon Stealer
 * Lineages covered:
 *   Language: Python 3 (single-file source; shipped as .py / presumed PyInstaller); components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "13355861278849698"
 */
rule PentagonStealer_Suite
{
    meta:
        family      = "Pentagon Stealer"
        description = "Pentagon Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "https://stealer.cy"    // MAIN_URL gate base URL, main.py:35
        $a2 = "HD Realtek Audio Player"    // LOCALAPPDATA mutex-marker directory, main.py:41-44

    condition:
        ($a1 or $a2)
}
rule PentagonStealer_Suite_Support
{
    meta:
        family      = "Pentagon Stealer"
        description = "Pentagon Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "X-User-Identifier"    // HTTP header carrying operator userid, main.py:624
        $a2 = "X-Trace-ID"    // HTTP header carrying log_uuid, main.py:297/644
        $a3 = "13355861278849698"    // hardcoded cookie expiry constant in Netscape cookie lines

    condition:
        2 of them
}
