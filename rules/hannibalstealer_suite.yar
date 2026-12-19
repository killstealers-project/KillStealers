/*
 * Hannibal Stealer (paid source) — YARA rule suite v1.0
 * Family : Hannibal Stealer (paid source)
 * Lineages covered:
 *   Language: C# .NET Framework 4.8 WinExe (decompiled-to-project export of hannibal1.exe), namespace SHARP; components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "CefSharp.BrowsersSubprocess"
 */
rule HannibalStealer_Suite
{
    meta:
        family      = "Hannibal Stealer (paid source)"
        description = "Hannibal Stealer (paid source) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "gggf980fd98f98fd980fd890f98f09f08fd980fd909uitu94U098089U4TJ908ERGJ098R089GAR09G90ADRG098AR089GR908GAD90RG"    // SenderAPI.cs:17 apiKey check + Otstuk.cs:46
        $a2 = "SCef.WindowsAdapter"    // Help.cs:25 staging dir %LOCALAPPDATA%\\SCef.WindowsAdapter
        $a3 = "t.me/CoderSharp"    // SenderAPI.cs:59 subscription contact

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule HannibalStealer_Suite_Support
{
    meta:
        family      = "Hannibal Stealer (paid source)"
        description = "Hannibal Stealer (paid source) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "hannibal-Stealer-Paid-Source"    // desktop.ini LocalizedResourceName
        $a2 = "http://127.0.0.1/uploads"    // Config.cs myPrivateServer default
        $a3 = "PathsCV20"    // V20Collect.cs / PathsCV20.cs v20 devtools cookie-theft launc
        $a4 = "CefSharp.BrowsersSubprocess"    // AssemblyInfo/csproj masquerade identity + Help.cs staging di
        $a5 = "hannibal1.exe"    // hannibal1.csproj:1 export provenance comment (C:\\Users\\pitsc

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
