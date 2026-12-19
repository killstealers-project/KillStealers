/*
 * Sryxen Stealer (Rewrite) — YARA rule suite v1.0
 * Family : Sryxen Stealer (Rewrite)
 * Lineages covered:
 *   Language: native x64 C++ (MSVC 2022) stub + Go web panel/builder; components: builder, stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule Sryxen_Suite
{
    meta:
        family      = "Sryxen Stealer (Rewrite)"
        description = "Sryxen Stealer (Rewrite) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "EndSED"    // dllexport'd SED terminator function name in export table (Se
        $a2 = {59 77 41 59 77 41 6f 6e 76 73 67 48 55 62 6e 6f 59 77 41 6f 6e 76 73 67 48 55 62 6e 6e 76 73 67 48 55 62 6e}    // 36-byte SED xor_key char[] in .data (Segment_Encryption.h:10

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2)
}
rule Sryxen_Suite_Support
{
    meta:
        family      = "Sryxen Stealer (Rewrite)"
        description = "Sryxen Stealer (Rewrite) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "temp_login_data.sqlite"    // Browser_Paths.cpp:111 (compiled) browser DB staging filename
        $a2 = "temp_cookies.sqlite"    // Browser_Paths.cpp:112
        $a3 = "Sryxen"    // plain literal find(\"Sryxen\") in GetDirectoryStructure (Sryxe
        $a4 = "%HAT%"    // CHAT_ID template placeholder (Sryxen.cpp:30 + build.go)
        $a5 = "Grabber Passed"    // DEBUG_PRINT strings ('Discord Token Grabber Passed' etc.) - 

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
