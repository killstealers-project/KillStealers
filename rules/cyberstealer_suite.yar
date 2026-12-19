/*
 * CyberStealer — YARA rule suite v1.0
 * Family : CyberStealer
 * Lineages covered:
 *   Language: C# 12 / .NET Framework 4.8 (net48, WinExe, Prefer32Bit), Fody/Costura embedded BouncyCastle; components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "chrome_v20_decryption_CSharp"; "149.154.167.220"
 */
rule Cyberstealer_Suite
{
    meta:
        family      = "CyberStealer"
        description = "CyberStealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "https://t.me/SentinelLinks"    // watermark comment on every ~26th line of all sources (101 oc
        $a2 = "AAAPANEL_URL_PLACEHOLDER_64_CHARS_AAAAAAAAAAAAAAAAAAAAAAAAAAAA"    // Program.cs:189 const declaration; replaced in #US by null-pa
        $a3 = "AAABUILD_TAG_PLACEHOLDER_64_CHARS_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"    // Program.cs:185
        $a4 = "AAALICENSE_DATE_PLACEHOLDER_64_CHARS_AAAAAAAAAAAAAAAAAAAAAAAAAAA"    // Program.cs:177

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4)
}
rule Cyberstealer_Suite_Support
{
    meta:
        family      = "CyberStealer"
        description = "CyberStealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "X-Build-Tag"    // panel upload header Program.cs:2471 (with 15 sibling X- head
        $a2 = ".~msvc_cache.dat"    // seen-before marker file Program.cs:195
        $a3 = "chrome_v20_decryption_CSharp"    // namespace of all modules (public project lineage)
        $a4 = "149.154.167.220"    // TELEGRAM_API_IPS Program.cs:224

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
