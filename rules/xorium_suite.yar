/*
 * Xorium / CvMega Stealerv37 fork (cracked by UnAssembler) — YARA rule suite v1.0
 * Family : Xorium / CvMega Stealerv37 fork (cracked by UnAssembler)
 * Lineages covered:
 *   Language: C# 12 / .NET Framework 4.8 WinExe x64 (multi-target net462/472/net8); components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "zalupa stealer"; "SOFTWARE\Google\CrashReports"; "cvls0"; "Intelix.Targets"
 */
rule Xorium_Suite
{
    meta:
        family      = "Xorium / CvMega Stealerv37 fork (cracked by UnAssembler)"
        description = "Xorium / CvMega Stealerv37 fork (cracked by UnAssembler) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "BOT_TOKEN_PLACEHOLDER_123456789012345678901234567890"    // fixed-width 60-char #US placeholder in builder-template stub
        $a2 = "CHAT_ID_PLACEHOLDER_123456789012345678901234567890"    // companion chat-id placeholder in #US
        $a3 = "8411431993:AAEfSmY06vKocYc98OuqgKAVox4ZvamireQ"    // live operator TG bot token recovered from shipped Stealerv37
        $a4 = "push0push0"    // corpus source caption 'Developer: https://t.me/push0push0' i
        $a5 = "Code by @neverliet cracked by @UnAssembler"    // build banner in stub.exe #US (also screenshot jpeg caption)

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4 or $a5)
}
rule Xorium_Suite_Support
{
    meta:
        family      = "Xorium / CvMega Stealerv37 fork (cracked by UnAssembler)"
        description = "Xorium / CvMega Stealerv37 fork (cracked by UnAssembler) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "aoStealerv35_c6"    // project/solution file names
        $a2 = "zalupa stealer"    // internal build name in stub.exe #US + SystemInfo.cs
        $a3 = "SOFTWARE\\Google\\CrashReports"    // HKLM registry plugin cache key (values 'ao'+name, b64 XOR 0x
        $a4 = "cvls0"    // SimpleEncryptor XOR key literal in #US of both binaries + so
        $a5 = "Intelix.Targets"    // namespace family across 180 source files + built binaries

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
