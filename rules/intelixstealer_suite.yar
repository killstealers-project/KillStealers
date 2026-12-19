/*
 * Intelix Stealer (by t.me/junk_code) — YARA rule suite v1.0
 * Family : Intelix Stealer (by t.me/junk_code)
 * Lineages covered:
 *   Language: .NET (C#) — stub AnyCPU/x64 PE32+, builder PE32; components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "CvMega"; "Intelix.Targets"; "Stealerv37"
 */
rule IntelixStealer_Suite
{
    meta:
        family      = "Intelix Stealer (by t.me/junk_code)"
        description = "Intelix Stealer (by t.me/junk_code) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "TOKENNNNNNNNNNNN" wide    // UTF-16LE in stub #US @0x3991c; builder search string @0x1475
        $a2 = "IDDDDDDDDDDD" wide    // UTF-16LE in stub #US @0x3993e; builder search string @0x1475
        $a3 = "intelix builder by t.me/junk_code" wide    // builder WinForms title, #US @0x147710

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule IntelixStealer_Suite_Support
{
    meta:
        family      = "Intelix Stealer (by t.me/junk_code)"
        description = "Intelix Stealer (by t.me/junk_code) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "CvMega"    // ascii #Strings heap @0x274ec; also '#CvMega.Program+<SendToT
        $a2 = "Intelix.Targets"    // ascii #Strings heap @0x28083; namespaces Targets.{Vpn,Crypto
        $a3 = "t.me/junk_code" wide    // stub #US @0x2ee6d and builder @0x147736
        $a4 = "Stealerv37"    // stub #Strings heap @0x270b4
        $a5 = "telegram_error.log" wide    // stub #US @0x3a1cb

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
