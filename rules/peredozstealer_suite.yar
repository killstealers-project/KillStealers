/*
 * Peredoz Stealer — YARA rule suite v1.0
 * Family : Peredoz Stealer
 * Lineages covered:
 *   Language: .NET 8 C# (stub, PublishSingleFile+Trimmed) / .NET Framework 4.x WinForms C# (builder); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "wtfismyip.com/text"; "key_datas"
 */
rule PeredozStealer_Suite
{
    meta:
        family      = "Peredoz Stealer"
        description = "Peredoz Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "kryyaasoft"    // actor handle in stub comments, builder #US/#Strings, caption
        $a2 = "[NEW TDATA]" wide    // telegram upload caption Program.cs:135
        $a3 = "tiktok.zip"    // loot archive filename Program.cs:128

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule PeredozStealer_Suite_Support
{
    meta:
        family      = "Peredoz Stealer"
        description = "Peredoz Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "https://t.me/kryyaasoft"    // stub header comment + builder link
        $a2 = "https://github.com/kryyyaaaa/peredoz-stealer" wide    // builder #US heap (GitHub link label)
        $a3 = "wtfismyip.com/text"    // IP lookup Program.cs:52
        $a4 = "key_datas"    // tdata file pick list Program.cs:84

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
