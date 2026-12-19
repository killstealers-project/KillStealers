/*
 * Rabbit Stealer — YARA rule suite v1.0
 * Family : Rabbit Stealer
 * Lineages covered:
 *   Language: native x64 C++ (stub) + TypeScript/Next.js 15 (panel); components: builder, stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "1b 27 55 64 73 8b 9f 4d 58 4a 7d 67 8c 7"
 */
rule RabbitStealer_Suite
{
    meta:
        family      = "Rabbit Stealer"
        description = "Rabbit Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Ghost.NET Client Session Started"    // logger banner written to client_logs.txt (Ghost.NET.Stub.cpp
        $a2 = "ghostnet.zip"    // loot archive name (Ghost.NET.Stub.cpp:471)
        $a3 = "51.38.196.76"    // default C2 IP in .rc and code default

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule RabbitStealer_Suite_Support
{
    meta:
        family      = "Rabbit Stealer"
        description = "Rabbit Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "GhostNet"    // staging dir %APPDATA%\\GhostNet
        $a2 = {1b 27 55 64 73 8b 9f 4d 58 4a 7d 67 8c 79 77 46 be 6b 4e 0c 54 57 cd 95 18 de 7e 21 47 66 7c 94}    // ChaCha20 key for PAYLOAD_DLL resource (chrome_inject.cpp:44)
        $a3 = "chrome_decrypt.dll"    // inside decrypted PAYLOAD_DLL PE (ReflectiveLoader export)
        $a4 = "PAYLOAD_DLL"    // RCDATA resource name (Ghost.NET.Stub.rc:8, FindResourceW in 

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
