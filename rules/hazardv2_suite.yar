/*
 * Hazard Token Grabber v2 — YARA rule suite v1.0
 * Family : Hazard Token Grabber v2
 * Lineages covered:
 *   Language: Python 3.10 (PyInstaller onefile stub); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "Hazard_Token_Grabber_V2"; "Just ran Hazard Token Grabber-v2"; "Grabber By Rdimo"; "auto_buy__TRUE__injection.js"; "dQw4w9WgXcQ"; "WEBHOOK_URL"
 */
rule HazardV2_Suite
{
    meta:
        family      = "Hazard Token Grabber v2"
        description = "Hazard Token Grabber v2 identification (combined supporting anchors)"
        weight      = 2
        confidence = "medium"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Hazard_Token_Grabber_V2"    // class name in hazard.py L196; survives as pyc code name
        $a2 = "Just ran Hazard Token Grabber-v2"    // discord embed author.name, hazard.py L585
        $a3 = "Grabber By Rdimo"    // loot-file header/footer + embed footer, L543/546/632 (prefix
        $a4 = "Rdmo1TheGoat"    // BetterDiscord asar api/webhooks replace string, L331
        $a5 = "auto_buy__TRUE__injection.js"    // fetch URL path from DamagingRose/Rose-Injector, L147
        $a6 = "Hazard-v2-["    // loot zip filename pattern 'Hazard-v2-[<victim>].zip', L563

    condition:
        2 of them
}
