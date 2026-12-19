/*
 * Rose Stealer (Rose-Stealer_old v2.3) — YARA rule suite v1.0
 * Family : Rose Stealer (Rose-Stealer_old v2.3)
 * Lineages covered:
 *   Language: Python 3 / PyInstaller onefile; components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "%WEBHOOK%"
 */
rule RoseStealer_Suite
{
    meta:
        family      = "Rose Stealer (Rose-Stealer_old v2.3)"
        description = "Rose Stealer (Rose-Stealer_old v2.3) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Rose-Stealer | t.me/rosegrabber"    // webhook name/footer + builder embeds
        $a2 = "KNIGHT_DISCORD_RAT_BOT_TOKEN"    // builder placeholder (rose.py:73)
        $a3 = "RANS0MWARE_EMAIL"    // ransomware email placeholder (rose.py:78)
        $a4 = "SPRMALWARE_MSFG"    // spread-message placeholder (rose.py:100)

    condition:
        ($a1 or $a2 or $a3 or $a4)
}
rule RoseStealer_Suite_Support
{
    meta:
        family      = "Rose Stealer (Rose-Stealer_old v2.3)"
        description = "Rose Stealer (Rose-Stealer_old v2.3) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = ".rose.encrypted"    // ransomware file extension
        $a2 = "rose-dll/Rose-Stealer"    // GitHub raw asset URLs (avatar, obf-injection.js)
        $a3 = "%WEBHOOK%"    // Discord injection placeholder

    condition:
        2 of them
}
