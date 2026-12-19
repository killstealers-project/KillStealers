/*
 * Muck Stealer — YARA rule suite v1.0
 * Family : Muck Stealer
 * Lineages covered:
 *   Language: Python 3 / PyInstaller onefile (auto_py_to_exe); components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "/HougaBouga/"; ""2895667": 14406413"; "geolocation-db.com"; "api.gofile.io/getServer"
 */
rule MuckStealer_Suite
{
    meta:
        family      = "Muck Stealer"
        description = "Muck Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Muck | https://github.com/frankxrs"    // webhook embed footer, muck-stealer.py:1224
        $a2 = "https://i.imgur.com/Npe8QuD.png"    // embed footer icon_url, muck-stealer.py:1226
        $a3 = "https://cdn.discordapp.com/attachments/1135684724585681039/1143224080603037827/app.asar"    // Exodus trojanization droplet URL, muck-stealer.py:1034
        $a4 = "https://cdn.discordapp.com/attachments/1086668425797058691/1113770559688413245/app.asar"    // Atomic wallet trojanization droplet URL, muck-stealer.py:107
        $a5 = "ngstealer"    // NationsGlory account scraper function, muck-stealer.py:1090

    condition:
        ($a1 or $a2 or $a3 or $a4 or $a5)
}
rule MuckStealer_Suite_Support
{
    meta:
        family      = "Muck Stealer"
        description = "Muck Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "/HougaBouga/"    // Yandex wallet-extension path marker, muck-stealer.py:1274,13
        $a2 = "\"2895667\": 14406413"    // embed color-key typo ('color' misspelled as 2895667), muck-s
        $a3 = "geolocation-db.com"    // geo lookup API, muck-stealer.py:160
        $a4 = "api.gofile.io/getServer"    // gofile server discovery + hard fallback 'store4', muck-steal

    condition:
        2 of them
}
