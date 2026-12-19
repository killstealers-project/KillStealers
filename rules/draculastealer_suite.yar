/*
 * Dracula Stealer — YARA rule suite v1.0
 * Family : Dracula Stealer
 * Lineages covered:
 *   Language: C# .NET Framework 4.0 (plugin DLL, decompiled source; dnSpy token comments); components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "KeepPing"; "LEB128Coding"
 */
rule DraculaStealer_Suite
{
    meta:
        family      = "Dracula Stealer"
        description = "Dracula Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Dracula Stealer"    // Rage.cs:225 report banner
        $a2 = "@Quqwaq"    // Rage.cs:227 contact telegram
        $a3 = "#satanazastalina"    // Rage.cs:228 contact discord
        $a4 = "Recovery1"    // Plugin.cs:33 first packet header

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4)
}
rule DraculaStealer_Suite_Support
{
    meta:
        family      = "Dracula Stealer"
        description = "Dracula Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "sSjEKAAoACgAKAAoACgAKAAoACjAKCAoJCgkKOQoJCgkKAQowCgAKAAoACgAKAAoACjAKEAofCggAA=="    // Rage.cs:205 braille-art banner, base64 UTF-16LE
        $a2 = "DynamicFiles.DumpFiles"    // Plugin.cs:35 dump call
        $a3 = "KeepPing"    // Plugin/KeepPing.cs keepalive class
        $a4 = "LEB128Coding"    // Leb128/LEB128Coding.cs

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
