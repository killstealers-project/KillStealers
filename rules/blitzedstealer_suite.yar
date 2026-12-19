/*
 * Blitzed Grabber (Blitzed Stealer) — YARA rule suite v1.0
 * Family : Blitzed Grabber (Blitzed Stealer)
 * Lineages covered:
 *   Language: C# .NET Framework (builders+stubs); V13 loader .NET 4.8 x64 + packed native x86 payload; components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "//INSERT_WEBHOOK//"; "SussyBaka"; "Niggerified"; "Entry.WindowsTelemetry.exe"
 */
rule BlitzedStealer_Suite
{
    meta:
        family      = "Blitzed Grabber (Blitzed Stealer)"
        description = "Blitzed Grabber (Blitzed Stealer) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "A Kyanite Production" wide    // #US builder banner (V9/V10)

    condition:
        uint16(0) == 0x5A4D and $a1
}
rule BlitzedStealer_Suite_Support
{
    meta:
        family      = "Blitzed Grabber (Blitzed Stealer)"
        description = "Blitzed Grabber (Blitzed Stealer) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "//INSERT_WEBHOOK//"    // webhook injection marker in stub source; ascii+UTF-16 in bui
        $a2 = "SussyBaka"    // base64 decode helper in SnowGrabber-lineage stub source (V7/
        $a3 = "Niggerified"    // Crypter.Niggerified AES class name (V11/V12 stub+builder)
        $a4 = "Entry.WindowsTelemetry.exe"    // V13 stub dropped payload name
        $a5 = "//CONFIG//" wide    // V13 config marker in Entry.exe #US heap (UTF-16)
        $a6 = "BlitzedConfuser"    // V1/V2 obfuscator namespace
        $a7 = "SnowGrabber"    // stub source namespace V7/V9/V10
        $a8 = "BlitzedConfig.config" wide    // V13 config file name

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
