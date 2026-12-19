/*
 * Evil Stealer — YARA rule suite v1.0
 * Family : Evil Stealer
 * Lineages covered:
 *   Language: Node.js / Electron 23 (electron-builder portable win x64); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "new Function('require', decrypted)(requi"
 */
rule EvilStealer_Suite
{
    meta:
        family      = "Evil Stealer"
        description = "Evil Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "REPLACE_ME_WEBHOOK"    // config.js:2 webhook placeholder
        $a2 = "evil-stealer v1.0"    // README.md:2 title
        $a3 = "t.me/evil_stealer"    // README.md:8 actor telegram
        $a4 = "Evil559"    // README screenshot URLs (github repo owner)
        $a5 = "coreAES.js"    // encryption.js:89 output runner; main.js:6 loads it
        $a6 = "2145, 32, 'sha512'"    // encryption.js:56,69 KDF constants

    condition:
        ($a1 or $a2 or $a3 or $a4 or $a5 or $a6)
}
rule EvilStealer_Suite_Support
{
    meta:
        family      = "Evil Stealer"
        description = "Evil Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "bData.slice(0, 64)"    // encryption.js:65 blob slicing
        $a2 = "new Function('require', decrypted)(require)"    // encryption.js:87 runner idiom

    condition:
        2 of them
}
