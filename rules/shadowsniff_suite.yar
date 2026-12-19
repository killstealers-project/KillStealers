/*
 * ShadowSniff — YARA rule suite v1.0
 * Family : ShadowSniff
 * Lineages covered:
 *   Language: Rust (no_std native x64 PE); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "https://api.telegram.org/bot{}/{}"; "\output"
 */
rule Shadowsniff_Suite
{
    meta:
        family      = "ShadowSniff"
        description = "ShadowSniff identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "shadowsniff0123456789"    // ZIP password charset, plain literal in src/release.rs:67 (NO
        $a2 = ".shadowsniff.zip"    // log filename suffix format!() literal, src/release.rs:104
        $a3 = "SnadowSniff"    // Telegram caption footer typo 'SnadowSniff' (sic) sender/src/

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule Shadowsniff_Suite_Support
{
    meta:
        family      = "ShadowSniff"
        description = "ShadowSniff supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "https://api.telegram.org/bot{}/{}"    // format literal at sender/src/telegram_bot.rs:312 (not obfusc
        $a2 = "https://github.com/sqlerrorthing/ShadowSniff"    // Discord webhook embed 'url' field + TG footer href (discord_
        $a3 = "\\output" wide    // VirtualFileSystem output dir Path::new(\"\\\\output\") src/relea

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
