/*
 * Phemedrone Stealer — YARA rule suite v1.0
 * Family : Phemedrone Stealer
 * Lineages covered:
 *   Language: .NET Framework 4.0 C# (stub, WinExe AssemblyName=system); Tools/Panel .NET C# with dnlib 3.6.0; components: builder, stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "get.geojs.io/v1/ip/geo.json"
 */
rule Phemedrone_Suite
{
    meta:
        family      = "Phemedrone Stealer"
        description = "Phemedrone Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "CiAgICAsZDg4Yi5kODhiLCAgICAK"    // base64 of family banner ZIP comment (Information.cs:90), emb
        $a2 = "Phemedrone-Report.zip"    // log filename '[CC]IP-Phemedrone-Report.zip' (Information.cs:
        $a3 = "webster480"    // developer handle in report banner/caption
        $a4 = "freakcodingspot"    // channel handle in caption '@freakcodingspot' and tools title

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4)
}
rule Phemedrone_Suite_Support
{
    meta:
        family      = "Phemedrone Stealer"
        description = "Phemedrone Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "TheDyer"    // developer handle
        $a2 = "https://t.me/+TQtP-r0B6XY0ODI6"    // chat invite inside base64 zip comment
        $a3 = "get.geojs.io/v1/ip/geo.json"    // geo lookup
        $a4 = "BestStealer"    // source-default mutex value Config.cs:37

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
