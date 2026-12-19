/*
 * Astral Stealer — YARA rule suite v1.0
 * Family : Astral Stealer
 * Lineages covered:
 *   Language: .NET 8 C# builder producing Python (PyInstaller) payloads; components: builder
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "dQw4w9WgXcQ"
 */
rule AstralStealer_Suite
{
    meta:
        family      = "Astral Stealer"
        description = "Astral Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Astral_Stealer.Form1"    // #Strings heap + .resources of builder DLL
        $a2 = "hooking_hawk"    // #US heap json_confg key
        $a3 = "A8666ACLLLL"    // #US heap json_confg BTC-replace key
        $a4 = "AstralStealer"    // compile(src,'AstralStealer','exec') in obfuscation.py; marsh

    condition:
        ($a1 or $a2 or $a3 or $a4)
}
rule AstralStealer_Suite_Support
{
    meta:
        family      = "Astral Stealer"
        description = "Astral Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "SAEZRTYRES1"    // #US heap anti-debug config key
        $a2 = "eco_baby"    // #US heap: self.eco_baby = decoded webhook
        $a3 = "w1f1_found"    // #US heap wifi toggle key
        $a4 = "GenerateCustomPythonScript"    // #Strings heap + PDB/cso.dat method
        $a5 = "B64_WBH_STR"    // builder-side template token for base64 webhook
        $a6 = "thiefcat_TelegramSessions"    // #US heap method name
        $a7 = "dQw4w9WgXcQ"    // #US heap rgx_thiefcat token regex

    condition:
        2 of them
}
