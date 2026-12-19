/*
 * WorldWind Stealer — YARA rule suite v1.0
 * Family : WorldWind Stealer
 * Lineages covered:
 *   Language: .NET C# (v0.3 StormKitty-derived stub.dll + v3.1.1 AsyncRAT-style Stub.exe + manager); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "LimerBoy/StormKitty"; "%Serversignature%"
 */
rule WorldwindStealer_Suite
{
    meta:
        family      = "WorldWind Stealer"
        description = "WorldWind Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "%TelegramToken%" wide    // #US placeholder block in stub template @129958 (+%TelegramCh
        $a2 = "WorldWindClient" wide    // assembly/type name in manager @5672682 and v0.3 stub.dll @11
        $a3 = "1119746739:AAGMhvpUjXI4CzIfizRC--VXilxnkJlhaf8" wide    // hardcoded telegram bot token in Stub.exe /send URL @132437
        $a4 = "https://pastebin.com/raw/7B75u64B" wide    // v0.3 stub.dll gate URL @139885

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4)
}
rule WorldwindStealer_Suite_Support
{
    meta:
        family      = "WorldWind Stealer"
        description = "WorldWind Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "zxc4we" wide    // author credits in manager @5668918 x3
        $a2 = "Stub\\Stub.exe" wide    // builder stub path @5660142
        $a3 = "@FlatLineStealer" wide    // developer handle in stub @134878 and manager @5666917
        $a4 = "LimerBoy/StormKitty"    // DotNetZip URL referencing StormKitty repo; stub @165067, stu
        $a5 = "%Serversignature%" wide    // AsyncRAT-shared placeholder set

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
