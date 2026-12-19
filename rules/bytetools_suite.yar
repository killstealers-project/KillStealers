/*
 * ByteTools Token Stealer — YARA rule suite v1.0
 * Family : ByteTools Token Stealer
 * Lineages covered:
 *   Language: C# .NET Framework x86 (builder + stub template); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule Bytetools_Suite
{
    meta:
        family      = "ByteTools Token Stealer"
        description = "ByteTools Token Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Powered by ByteTools" wide    // stub #US footer string
        $a2 = "Token Stealer v1.1" wide    // stub webhook username
        $a3 = "http://acurartm.bplaced.net/Bilder/Bytetools_Logo.png" wide    // stub webhook avatar_url

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule Bytetools_Suite_Support
{
    meta:
        family      = "ByteTools Token Stealer"
        description = "ByteTools Token Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "90059c37-1320-41a4-b58d-2b75a9850d2f" wide    // GUID constant near MachineGuid registry read
        $a2 = "https://discordapp.com/api/v6/invite/jjPsxg" wide    // actor Discord invite used as token-validation endpoint
        $a3 = "mfa\\.[\\w-]{84}" wide    // MFA Discord token regex in stub
        $a4 = "GetToken.bin" wide    // stub template filename inside RaidAPI builder lib
        $a5 = "ByteToolsTSC"    // builder assembly/UI name

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
