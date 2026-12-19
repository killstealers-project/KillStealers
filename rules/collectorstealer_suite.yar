/*
 * Collector Stealer v2.0.0 (cracked by NCP) — YARA rule suite v1.0
 * Family : Collector Stealer v2.0.0 (cracked by NCP)
 * Lineages covered:
 *   Language: C# .NET WinForms builder (.NET Reactor-packed) + PHP gate/panel; components: builder, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "73 6f 73 61 74 62 30"; "System hash: "
 */
rule CollectorStealer_Suite
{
    meta:
        family      = "Collector Stealer v2.0.0 (cracked by NCP)"
        description = "Collector Stealer v2.0.0 (cracked by NCP) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "qwertyuioapeyrhdnfq2ordjf.ru"    // hex-ASCII Ldstr '71 77 65 72 74 79 ...' in builder #US (defa
        $a2 = "CollectorCrack"    // cracked-build namespace + panel template branding
        $a3 = "Cracked by NCP"    // builder title/#US

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule CollectorStealer_Suite_Support
{
    meta:
        family      = "Collector Stealer v2.0.0 (cracked by NCP)"
        description = "Collector Stealer v2.0.0 (cracked by NCP) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "lolz.guru/ncpdevelopment"    // cracker forum thread link
        $a2 = "t.me/getmineteam"    // cracker Telegram
        $a3 = "Collector Stealer" wide    // UTF-16 #US builder title
        $a4 = {73 6f 73 61 74 62 30}    // .NET Reactor section name .sosatb0
        $a5 = "System hash: "    // log format marker consumed by collect.php regex; expected in

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
