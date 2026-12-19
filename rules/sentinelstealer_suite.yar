/*
 * Sentinel Stealer (Sentinel Grabber) — YARA rule suite v1.0
 * Family : Sentinel Stealer (Sentinel Grabber)
 * Lineages covered:
 *   Language: .NET C# stub + native C++ ChromiumDecryptor.dll; .NET 10 WPF builder; components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "%BotToken%"; "Confuser.Core 1.6.0+447341964f"
 */
rule SentinelStealer_Suite
{
    meta:
        family      = "Sentinel Stealer (Sentinel Grabber)"
        description = "Sentinel Stealer (Sentinel Grabber) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "SentinelStealer"    // #Strings namespace (6 ascii + 4 wide occurrences in stub)
        $a2 = "SentinelPipe" wide    // native ChromiumDecryptor.dll @267202 + BrowserInjector.cs:92
        $a3 = "tuff_stealer_made_by_byt3d4sh"    // mutex string hex-encoded in MutexControl.cs (hex 747566665F7

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule SentinelStealer_Suite_Support
{
    meta:
        family      = "Sentinel Stealer (Sentinel Grabber)"
        description = "Sentinel Stealer (Sentinel Grabber) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "%BotToken%" wide    // stub template #US @753872 (with %ChatID%@753894)
        $a2 = "*.mafile" wide    // stub #US FilePatterns set with *seed* and *.dat
        $a3 = "Confuser.Core 1.6.0+447341964f"    // stub @753951 obfuscator marker

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
