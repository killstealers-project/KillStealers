/*
 * ToxSteal (Standalone) — YARA rule suite v1.0
 * Family : ToxSteal (Standalone)
 * Lineages covered:
 *   Language: .NET C# payload (CvMega/Intelix source) + batch builder; components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "CvMega"; "crashreport.txt"; "Stealerv37"
 */
rule Toxsteal_Suite
{
    meta:
        family      = "ToxSteal (Standalone)"
        description = "ToxSteal (Standalone) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "tcixt" wide    // developer handle in Stealerv37.exe @959091/959576/999254 + b
        $a2 = "BOT_TOKEN_PLACEHOLDER_DO_NOT_CHANGE_THIS_STRING_12345"    // builder_config.json + build_payload.bat (with CHAT_ID_...678
        $a3 = "cSRqToYxDDt5P5KK0" wide    // as-shipped botToken literal @999458

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule Toxsteal_Suite_Support
{
    meta:
        family      = "ToxSteal (Standalone)"
        description = "ToxSteal (Standalone) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "aoStealerv35_c6"    // solution/project name of payload source
        $a2 = "CvMega"    // payload program namespace @926055+
        $a3 = "crashreport.txt" wide    // run-once marker @999540 with --run-once
        $a4 = "Stealerv37"    // build name markers in exe @924965+

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
