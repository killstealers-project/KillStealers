/*
 * BloodyStealer — YARA rule suite v1.0
 * Family : BloodyStealer
 * Lineages covered:
 *   Language: C# .NET Framework 4.0 WinExe x86 (decompiled source of shipped build); components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "VimeWorld"; "AgileDotNetRT"; "c0000c6.dau("
 */
rule Bloodystealer_Suite
{
    meta:
        family      = "BloodyStealer"
        description = "BloodyStealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = {91 01 4d 64 a6 69 33 37 ac 72 4e 2c 08 97 4d 67 96 82 6e 66 2d c4 1a ad 53 be 77 de 17 b8 e3 b6 1d 37 4a 6c 98 8d 20 f0 3e 6d c8 95 9b 39 a2 35 f4 f8 19 d7 c0 35 16 cc e5 9e 10 e7 f0 53 20 f2 8e 96 0e d0 4c e0 cd 08 62 7c 28 bf fb 83 11 1a 1b 41 e9 1d 9f 0c f4 e7 21 7d 85 f8 7d 37 00 e9 4c d4 07 05 2a d0 e8 14 2b}    // Agile.NET string-decryptor key in c0000c0 cctor (.text ldc.i
        $a2 = "http://a0524310.xsph.ru/"    // Settings.Domen C2 URL (XOR-encrypted at rest)

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2)
}
rule Bloodystealer_Suite_Support
{
    meta:
        family      = "BloodyStealer"
        description = "BloodyStealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "VimeWorld"    // RU-Minecraft VimeWorld session grabber module (VimeWorld.cs)
        $a2 = "➲  Bloody"    // report template header in InformationFormat
        $a3 = "AgileDotNetRT"    // Agile.NET runtime DLL name + GUID resources 997a1167-7bb0-44
        $a4 = "Videos\\\\VegasVideos"    // anti-repeat marker directory (decrypted)
        $a5 = "c0000c6.dau("    // Agile.NET delegate-resolution call pattern

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
