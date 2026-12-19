/*
 * MeltStealer — YARA rule suite v1.0
 * Family : MeltStealer
 * Lineages covered:
 *   Language: .NET Framework 4.7.2 C# (rebranded StormKitty-2025, x86); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "https://github.com/LimerBoy/StormKitty"; "ff 40 bf 6f 17 03 71 77 e7 79 fc 70 4f 2"; "--- ClipperBTC ---"; "ENCRYPTED:"
 */
rule MeltStealer_Suite
{
    meta:
        family      = "MeltStealer"
        description = "MeltStealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "MeltStealer - Report:" wide    // stub #US 0x21a77, Telegram report header
        $a2 = "MeltStealer Log" wide    // stub #US 0x2218f, archive/report title
        $a3 = "✅ *MeltStealer* builder connected successfully!"    // builder #US 0x3a22, Telegram test message
        $a4 = "--- Telegram API ---" wide    // stub Config..cctor placeholder, #US 0x1e325
        $a5 = "StormKitty-2025-builder\\StormKittyBuilder\\obj\\Debug"    // builder #Strings 0x4550 PDB path leak

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4 or $a5)
}
rule MeltStealer_Suite_Support
{
    meta:
        family      = "MeltStealer"
        description = "MeltStealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "https://github.com/LimerBoy/StormKitty"    // AES password bytes themselves, stub 0x269e0 + builder; also 
        $a2 = {ff 40 bf 6f 17 03 71 77 e7 79 fc 70 4f 20 72 9c}    // PBKDF2 salt, stub 0x26f58; destiny/nullpoint same
        $a3 = "--- ClipperBTC ---" wide    // stub Config..cctor clipper placeholder
        $a4 = "ENCRYPTED:" wide    // stub #US 0x23d66, DecryptConfig prefix marker

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
