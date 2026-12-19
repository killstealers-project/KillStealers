/*
 * Predator The Stealer (Predator The Thief v3.3.4) — YARA rule suite v1.0
 * Family : Predator The Stealer (Predator The Thief v3.3.4)
 * Lineages covered:
 *   Language: native C++ (Win32/x64; EXE + DLL targets, VS solution); components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "~draGon~"
 */
rule Predator_Suite
{
    meta:
        family      = "Predator The Stealer (Predator The Thief v3.3.4)"
        description = "Predator The Stealer (Predator The Thief v3.3.4) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = {6a 7a 04 41 d4 f4 08 82 be 8e 0c c3 df ef 60 df}    // first 4 LE dwords of the custom CRC32 constexpr table in Has
        $a2 = "Predator The Thief"    // VERSION macro 'Predator The Thief : v3.3.4 Release' (Stealin
        $a3 = "Alexuiop1337"    // WATERMARK macro '| Developed by Alexuiop1337 |' (Stealing.h)
        $a4 = "t.me/sett9"    // WATERMARK '| Buy Predator at t.me/sett9 |'

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4)
}
rule Predator_Suite_Support
{
    meta:
        family      = "Predator The Stealer (Predator The Thief v3.3.4)"
        description = "Predator The Stealer (Predator The Thief v3.3.4) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "api/check.get"    // remote settings endpoint (Main.cpp)
        $a2 = "-----------------------------228"    // multipart upload boundary (Stealing.cpp Release() + mini/net
        $a3 = "panellink"    // PANEL placeholder in Shared.h/Defines.h
        $a4 = "~draGon~"    // Foxmail password-decode salt (Stealing.cpp)

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
