/*
 * BH-Stealer — YARA rule suite v1.0
 * Family : BH-Stealer
 * Lineages covered:
 *   Language: native x64 C++ (MSVC vc143); components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "1b 27 55 64 73 8b 9f 4d 58 4a 7d 67 8c 7"; "ReflectiveLoader"; "6560547276"
 */
rule BhStealer_Suite
{
    meta:
        family      = "BH-Stealer"
        description = "BH-Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "7443616110:AAFQrILmHSfiXb-Xvi49lUv-dm54cC78NlA"    // BOT_TOKEN #define; found in compiled BHStealer.obj
        $a2 = "ChromeDecryptIPC_" wide    // named pipe prefix L'\\\\\\\\.\\\\pipe\\\\ChromeDecryptIPC_'
        $a3 = "PAYLOAD_DLL" wide    // RCDATA resource name (FindResourceW name, type RT_RCDATA)

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule BhStealer_Suite_Support
{
    meta:
        family      = "BH-Stealer"
        description = "BH-Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = {1b 27 55 64 73 8b 9f 4d 58 4a 7d 67 8c 79 77 46 be 6b 4e 0c 54 57 cd 95 18 de 7e 21 47 66 7c 94}    // g_decryptionKey[32] in Injector.cpp:33
        $a2 = "__DLL_PIPE_COMPLETION_SIGNAL__"    // pipe completion sentinel in payload DLL + injector + pdb
        $a3 = "_BHStealer.zip" wide    // exfil zip name %TEMP%\\<user>_BHStealer.zip
        $a4 = "chrome_decrypt.enc"    // encrypted payload filename in resource.rc
        $a5 = "ReflectiveLoader"    // RDI export lookup
        $a6 = "6560547276"    // CHAT_ID #define

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
