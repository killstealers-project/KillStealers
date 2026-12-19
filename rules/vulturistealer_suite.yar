/*
 * Vulturi Stealer — YARA rule suite v1.0
 * Family : Vulturi Stealer
 * Lineages covered:
 *   Language: .NET Framework 4.x C# (builder + stub; stub strings AES-GCM obfuscated via BouncyCastle); panel = Python 3.8 Flask/uwsgi; components: builder, stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "https://discordapp.com/api/v6/users/@me"
 */
rule VulturiStealer_Suite
{
    meta:
        family      = "Vulturi Stealer"
        description = "Vulturi Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "VulturiBuilder"    // builder #Strings heap @0x65bd6 (assembly/module name)
        $a2 = ":5050/gate" wide    // builder #US @0x129181, gate URL suffix used with 'http://' c
        $a3 = "Vulturi_YCMTgsBLMsQBcQYDfnjkuUXXorST"    // default RC4 key template: builder #US @0x62d51 + stub ASCII 

    condition:
        ($a1 or $a2 or $a3)
}
rule VulturiStealer_Suite_Support
{
    meta:
        family      = "Vulturi Stealer"
        description = "Vulturi Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Vulturi_LoEMQKJQyNFiuMCohAatfAPkBQFAA"    // first of 1193 obfuscated type names in stub #Strings (repres
        $a2 = "fetch_options" wide    // stub #US @0x3a4aa; gate function 1 (panel public.py handler)
        $a3 = "send_report" wide    // stub #US @0x3a502; gate function 2 (RC4-encrypted ZIP report
        $a4 = "Cracked by: Trouble and Eshelon Mayskih" wide    // builder #US @0x1292fd, cracked-build credit
        $a5 = "L1ghtM3n@protonmail.com"    // panel source header comment in 4 templates (dashboard/conver
        $a6 = "https://discordapp.com/api/v6/users/@me" wide    // stub #US @0x3bbc4, Discord token validation

    condition:
        2 of them
}
