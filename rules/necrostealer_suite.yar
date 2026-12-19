/*
 * Necro Stealer — YARA rule suite v1.0
 * Family : Necro Stealer
 * Lineages covered:
 *   Language: native x86 C++ (MSVC, Win32, custom CRT msvcrt/wcrt libs); components: stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmn"; "GAME.Steam\loginusers.vdf"
 */
rule NecroStealer_Suite
{
    meta:
        family      = "Necro Stealer"
        description = "Necro Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "{ \"log\":\"%s\", \"screenshot\":\"%s\", \"passwords\":\"%ld\", \"autofill\":\"%ld\", \"cookies\":\"%ld\", \"crypto\":\"%ld\", \"steam\":\"%ld\", \"ftp\":\"%ld\", \"battlenet\":\"%ld\", \"jabber\":\"%ld\", \"cc\":\"%ld\" }"    // coForm wnsprintfA template Source.cpp:73

    condition:
        uint16(0) == 0x5A4D and $a1
}
rule NecroStealer_Suite_Support
{
    meta:
        family      = "Necro Stealer"
        description = "Necro Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"    // .rdata literal in custom_base64Encode (DevApi.cpp:61)
        $a2 = "PHOTO.WebCam.bmp" wide    // ZipAdd entry name Source.cpp:105
        $a3 = "PHOTO.Screen.bmp" wide    // ZipAdd entry name Source.cpp:111
        $a4 = "S.IExplore.txt" wide    // IE vault credentials output name IEImpl.cpp
        $a5 = "PIDGIN.Jabber\\pidgin.txt" wide    // jabber grab zip entry FileStealer.cpp
        $a6 = "GAME.Steam\\loginusers.vdf" wide    // steam grab zip entry FileStealer.cpp
        $a7 = "xmr.news"    // demo C2 host Source.cpp:31 (xorstr-obfuscated in binary)

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
