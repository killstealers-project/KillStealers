/*
 * ItroublveTSC Token Browser Password Stealer Creator — YARA rule suite v1.0
 * Family : ItroublveTSC Token Browser Password Stealer Creator
 * Lineages covered:
 *   Language: C# .NET Framework 4.8 (builder + stubs) + batch/VBS payload chain; components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule Itroublvetsc_Suite
{
    meta:
        family      = "ItroublveTSC Token Browser Password Stealer Creator"
        description = "ItroublveTSC Token Browser Password Stealer Creator identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "RtkBtManServ"    // dropped payload filename (Realtek BT service disguise) in so
        $a2 = "Token-Browser-Password-Stealer-Creator"    // GitHub repo name in builder + stub strings (UTF-16LE in exes
        $a3 = "ItroublveTSC"    // builder assembly/window title
        $a4 = "itroublvehacker"    // author domain (wide string in builder)

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4)
}
rule Itroublvetsc_Suite_Support
{
    meta:
        family      = "ItroublveTSC Token Browser Password Stealer Creator"
        description = "ItroublveTSC Token Browser Password Stealer Creator supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "whysosad"    // AV-kill batch resource name (renamed dav.bat)
        $a2 = "sendhookfile"    // v5 stub namespace + builder strings
        $a3 = "finalres.vbs"    // v5 staging filename in dropper strings
        $a4 = "12:03:33:4A:04:AF"    // anti-VM MAC constant in vCk_resource.cs
        $a5 = "Digitallity"    // class/file name of file-stealer trigger
        $a6 = "discord_voice\\index.js"    // v5 batch injection target with hardcoded versions 0.0.306/0.

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
