/*
 * Nullpoint Stealer (ZeroTrace stub) — YARA rule suite v1.0
 * Family : Nullpoint Stealer (ZeroTrace stub)
 * Lineages covered:
 *   Language: .NET Framework C# (builder: WinForms+DevExpress+Mono.Cecil; stub: C# obfuscated, Stealerium/Destiny lineage); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "ZeroTrace.Stub"; "Stealerium.Builder"
 */
rule NullpointStealer_Suite
{
    meta:
        family      = "Nullpoint Stealer (ZeroTrace stub)"
        description = "Nullpoint Stealer (ZeroTrace stub) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "ZeroTrace.Resources.ip.txt"    // stub #Strings heap ManifestResource name (config slot; pair 
        $a2 = "About ZeroTrace Stealer" wide    // builder UTF-16 About text

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2)
}
rule NullpointStealer_Suite_Support
{
    meta:
        family      = "Nullpoint Stealer (ZeroTrace stub)"
        description = "Nullpoint Stealer (ZeroTrace stub) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "ZeroTrace.Stub"    // stub #Strings heap namespace (ZeroTrace.Stub.Target.VPN etc.
        $a2 = "Stealerium.Builder"    // builder #Strings heap namespace
        $a3 = "nullico"    // builder token + source Resources/nullico*.png brand
        $a4 = "Nullpoint Stealer.exe"    // builder self-name in #Strings heap

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
