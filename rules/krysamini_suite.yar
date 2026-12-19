/*
 * Krysa Mini Stealer — YARA rule suite v1.0
 * Family : Krysa Mini Stealer
 * Lineages covered:
 *   Language: Rust (edition 2024) native x64, windows_subsystem=windows; components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "e8 00 00 00 00 59 49 89 c8 56 48 89 e6 4"; "ipwho.is"; "ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMN"
 */
rule KrysaMini_Suite
{
    meta:
        family      = "Krysa Mini Stealer"
        description = "Krysa Mini Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "GofileUploader/1.0"    // WinInet user agent for gofile upload, http_req_s.rs:26; exe 
        $a2 = "TelegramUploader/1.0"    // WinInet user agent for telegram upload, http_req_s.rs:248; e
        $a3 = "-----------------------------TelegramBoundary"    // multipart boundary constant, http_req_s.rs:283; exe offset 0
        $a4 = "File uploaded via Windows API"    // telegram sendDocument caption, http_req_s.rs:295; exe offset
        $a5 = "Failed to serialize target package: "    // error-format constant, extractors_motherboard_s.rs:187; exe 

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4 or $a5)
}
rule KrysaMini_Suite_Support
{
    meta:
        family      = "Krysa Mini Stealer"
        description = "Krysa Mini Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = {e8 00 00 00 00 59 49 89 c8 56 48 89 e6 48 83 e4 f0 48 83 ec 30 48 89 4c 24 20 48 83 6c 24 20 05}    // first 32 bytes of ABE elevation shellcode chromium_shellcode
        $a2 = "gofile_folder_id"    // serde JSON field literal, exe offset 0x896d53
        $a3 = "ipwho.is"    // raw TcpStream country lookup, extractors_motherboard_s.rs:20
        $a4 = "ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZ"    // stock config-slot placeholder (x64 total, 1664 B) at exe off

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
