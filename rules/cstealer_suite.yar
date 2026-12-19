/*
 * CStealer — YARA rule suite v1.0
 * Family : CStealer
 * Lineages covered:
 *   Language: Python 3 (PyInstaller --noconsole --onefile); builder customtkinter; components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule Cstealer_Suite
{
    meta:
        family      = "CStealer"
        description = "CStealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "stealer.to"    // webhook-protection C2 service (create/post endpoints)
        $a2 = "L04DUr118"    // leet-named uploader function
        $a3 = "G108411NF0"    // leet-named sysinfo function (with D3CrYP7V41U3, Z1PF01D3r, G
        $a4 = "https://media.discordapp.net/attachments/1111364024408494140/1111364181032177766/cs.png"    // webhook avatar_url constant in embed payloads

    condition:
        ($a1 or $a2 or $a3 or $a4)
}
rule Cstealer_Suite_Support
{
    meta:
        family      = "CStealer"
        description = "CStealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "rentry.co/u4tup/raw"    // remote config paste (with 5crcu/dfghg/5uu99/discord-injectio
        $a2 = "t.me/cstealerr"    // TG channel (with t.me/creal_stealer)
        $a3 = "eee7b6f6"    // template stealer.to uniqueid
        $a4 = "injeCTmED0cT0r_cont"    // leet injection variable

    condition:
        2 of them
}
