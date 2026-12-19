/*
 * Antarctida Stealer — YARA rule suite v1.0
 * Family : Antarctida Stealer
 * Lineages covered:
 *   Language: .NET Framework (C#), x86; components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule Antarctida_Suite
{
    meta:
        family      = "Antarctida Stealer"
        description = "Antarctida Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "AntarctidaStub"    // #Strings heap namespace AntarctidaStub.Stealer.* (17 namespa
        $a2 = "antarctida_pack_" wide    // #US 0x110c - temp dir prefix for stolen data zip

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2)
}
rule Antarctida_Suite_Support
{
    meta:
        family      = "Antarctida Stealer"
        description = "Antarctida Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "6Y831/Th+kM9GTBNwiWAQgkOLR1+6nZw1B9zjQhylmA=" wide    // #US 0xe6c - dead-code ChaCha20 class key (decodes to e98f37d
        $a2 = "Stealer1.Stealer.Steal.Decrypt"    // #Strings 0x3e00 leftover decompiler namespace
        $a3 = "%ProcessDump%" wide    // #US placeholder set member (with %Netstat%, %WebCam%, %Watch
        $a4 = "❄ Netstat ❄" wide    // #US 0x15a2 report section header with snowflake decor

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
