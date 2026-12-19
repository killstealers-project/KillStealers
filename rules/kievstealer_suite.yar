/*
 * Kiev Stealer (cracked kit by TROONIUM88) — YARA rule suite v1.0
 * Family : Kiev Stealer (cracked kit by TROONIUM88)
 * Lineages covered:
 *   Language: .NET C# — stub is .NET Framework PE32 (obfuscated IRoveroll.* namespaces), patcher is .NET 8.0 WinForms (dnlib); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "ZipArchiveMemory"
 */
rule KievStealer_Suite
{
    meta:
        family      = "Kiev Stealer (cracked kit by TROONIUM88)"
        description = "Kiev Stealer (cracked kit by TROONIUM88) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "LOLREPLACEMETOO" wide    // CHAT_ID placeholder, og.exe #US @0x26136 + PatcherGUI.dll @0
        $a2 = "REPLACEMELOLXDD" wide    // BOT_TOKEN placeholder, og.exe #US @0x26156 + PatcherGUI.dll 
        $a3 = "IRoveroll"    // obfuscated root namespace (IRoveroll.Tar_gets.*, IRoveroll.C
        $a4 = "Kiev Patcher" wide    // patcher window title, PatcherGUI.dll @0x132c
        $a5 = "!Crack By TROONIUM88" wide    // patcher credit string @0x1302

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4 or $a5)
}
rule KievStealer_Suite_Support
{
    meta:
        family      = "Kiev Stealer (cracked kit by TROONIUM88)"
        description = "Kiev Stealer (cracked kit by TROONIUM88) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "__________GO-DESTORY-KIEV_________" wide    // loot zip entry name prefix, og.exe @0x2ce8e near ZipArchiveM
        $a2 = "built.exe" wide    // patcher output filename, PatcherGUI.dll @0x13f4
        $a3 = "og.exe" wide    // template input filename @0x13e6
        $a4 = "ZipArchiveMemory" wide    // in-memory zip class name in og.exe

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
