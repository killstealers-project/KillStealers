/*
 * Salsa Stealer (Sheet RAT plugin) — YARA rule suite v1.0
 * Family : Salsa Stealer (Sheet RAT plugin)
 * Lineages covered:
 *   Language: .NET Framework 4.8 C# class library (ILMerge: BouncyCastle, DotNetZip, Leb128); components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "Stealer.Salsa"; "Ya Passman Data"
 */
rule Salsastealer_Suite
{
    meta:
        family      = "Salsa Stealer (Sheet RAT plugin)"
        description = "Salsa Stealer (Sheet RAT plugin) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "api.country.is"    // #US literal of Stealer3.dll (geolocation service)
        $a2 = "Collected Discord Tokens: {0}"    // #US literal (Discord report header)
        $a3 = "PlayitGrabber"    // class name in #Strings (tunnel grabber)

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule Salsastealer_Suite_Support
{
    meta:
        family      = "Salsa Stealer (Sheet RAT plugin)"
        description = "Salsa Stealer (Sheet RAT plugin) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "CyberDuckGrabber"    // class name in #Strings
        $a2 = "HideMyNameGrabber"    // class name in #Strings (VPN grabber)
        $a3 = "PaleFileProtocol"    // class name in #Strings (LOL-file unpacker)
        $a4 = "Stealer.Salsa"    // root namespace
        $a5 = "Ya Passman Data"    // #US literal (Yandex password store)

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
