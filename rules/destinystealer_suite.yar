/*
 * Destiny Stealer — YARA rule suite v1.0
 * Family : Destiny Stealer
 * Lineages covered:
 *   Language: .NET Framework 4.7.2 C# (builder: WinForms+DevExpress 24.2 + Mono.Cecil 0.11.6; stubs: C# obfuscated); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule DestinyStealer_Suite
{
    meta:
        family      = "Destiny Stealer"
        description = "Destiny Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "DestinyClient.Stub.Target.Messengers"    // stub #Strings heap namespace (also DestinyClient.Stub.Target
        $a2 = "DestinyClient.Resources.webhook.txt"    // stub #Strings heap ManifestResource name (config slot)
        $a3 = "DestinyClient.Resources.token.txt"    // stub #Strings heap ManifestResource name (config slot)
        $a4 = "https://destinystealer.com/" wide    // builder #US heap (UI button link)

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4)
}
rule DestinyStealer_Suite_Support
{
    meta:
        family      = "Destiny Stealer"
        description = "Destiny Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "DestinyClient.exe"    // stub #Strings heap self-name
        $a2 = "Destiny.Builder"    // builder #Strings heap namespace (Build class with ModifyAndS
        $a3 = "https://t.me/destinystealer" wide    // builder #US heap

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
