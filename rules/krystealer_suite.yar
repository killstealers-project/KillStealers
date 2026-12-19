/*
 * KRY Stealer — YARA rule suite v1.0
 * Family : KRY Stealer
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
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "yeah it was ME ALL ALONG NYE NYE"; "B31C6E241AC846728DA9C1FAC4936651CFFB944D"; "Google(x86)"; "WEBHOOK_HERE"; "api.gofile.io/servers"
 */
rule KryStealer_Suite
{
    meta:
        family      = "KRY Stealer"
        description = "KRY Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "KRY Stealer | 新的受害者"    // webhook embed title, babababa.py:837
        $a2 = "<:keyy:1343298302837526528>"    // Discord custom-emoji field markup, babababa.py:468,851
        $a3 = "https://cdn.discordapp.com/attachments/1408813846013149314/1441806217281409116/asd23.jpg"    // webhook avatar_url, babababa.py:478,875,943

    condition:
        ($a1 or $a2 or $a3)
}
rule KryStealer_Suite_Support
{
    meta:
        family      = "KRY Stealer"
        description = "KRY Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "yeah it was ME ALL ALONG NYE NYE"    // debug print inside zip_to_storage(), babababa.py:316
        $a2 = "B31C6E241AC846728DA9C1FAC4936651CFFB944D143AB816276BCC6DA0284787"    // Chrome ABE v20 AES-GCM debug master key, main.py:54
        $a3 = "Google(x86)"    // browser User Data path typo, babababa.py:55,63
        $a4 = "WEBHOOK_HERE"    // builder placeholder token, builder.py:44 / babababa.py:47
        $a5 = "api.gofile.io/servers"    // gofile exfil endpoint, babababa.py:884

    condition:
        2 of them
}
