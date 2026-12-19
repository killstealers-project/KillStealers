/*
 * CripStealer (CloudStealer v1 / crypter.cloud) — YARA rule suite v1.0
 * Family : CripStealer (CloudStealer v1 / crypter.cloud)
 * Lineages covered:
 *   Language: C# (.NET 9 builder + Roslyn stubs; cracked edition .NET 8 + dnlib IL patching); components: builder, stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule CripStealer_Suite
{
    meta:
        family      = "CripStealer (CloudStealer v1 / crypter.cloud)"
        description = "CripStealer (CloudStealer v1 / crypter.cloud) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = {c5 a7 3e f1}    // v1 TCP protocol magic (on-wire BE) + log container magic (LE
        $a2 = "%DISCORDWEBHOOKLOL%" wide    // cracked-edition webhook placeholder in og.exe #US + PatcherG
        $a3 = "%TGBOTTOKEN%" wide    // TG bot token placeholder
        $a4 = "TROONIUM88" wide    // cracker signature + taunts in og.exe template and PatcherGUI

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4)
}
rule CripStealer_Suite_Support
{
    meta:
        family      = "CripStealer (CloudStealer v1 / crypter.cloud)"
        description = "CripStealer (CloudStealer v1 / crypter.cloud) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Strings.Dec("    // polymorphic decryption call signature in generated stubs
        $a2 = "crypter.cloud"    // vendor site (with crypter.shop)
        $a3 = "CripStealer Builder" wide    // PatcherGUI cracked builder title
        $a4 = "Built for reliability. Designed for stealth."    // README tagline

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
