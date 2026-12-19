/*
 * Vare Stealer — YARA rule suite v1.0
 * Family : Vare Stealer
 * Lineages covered:
 *   Language: NodeJS/Electron 24 (JS payload); components: builder, stub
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
rule VareStealer_Suite
{
    meta:
        family      = "Vare Stealer"
        description = "Vare Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Vare$tealer"    // webhook embed username/footer in vare.js and decoded injecti
        $a2 = "vareontop"    // vare.js BETTERBROKE(): replaces 'api/webhooks' in BetterDisc
        $a3 = "https://raw.githubusercontent.com/saintdaddy/Vare-Stealer/main/injection/index.js"    // vare.js line 20 INJURLL stager

    condition:
        ($a1 or $a2 or $a3)
}
rule VareStealer_Suite_Support
{
    meta:
        family      = "Vare Stealer"
        description = "Vare Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "REPLACE_YOUR_WEBHOOK"    // vare.js line 19 webhook placeholder
        $a2 = "[VARE] "    // exfil staging dir names [VARE] Passwords/Cookies/Cards/AutoF
        $a3 = "%WEBHOOK%"    // literal placeholder in obfuscated injection payload; replace
        $a4 = "saintdaddy"    // author handle in URLs/embeds
        $a5 = "adventurous-gold-leopard.cyclic.app"    // backup exfil webhook assembled at runtime from string-array 
        $a6 = "vareapi"    // npm dependency name (require('vareapi'))
        $a7 = "~|~|~ Vare$tealer ~|~|~"    // User Data.txt header written by VAREUSERDATA()

    condition:
        2 of them
}
