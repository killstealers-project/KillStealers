/*
 * SVC Stealer — YARA rule suite v1.0
 * Family : SVC Stealer
 * Lineages covered:
 *   Language: native x64 C++ (MSVC-1700) stub; Win32 dialog builder (x86); PHP gate; components: builder, stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule SvcStealer_Suite
{
    meta:
        family      = "SVC Stealer"
        description = "SVC Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "/svcstealer/get.php"    // fixed gate URI path in every build (builder + stub)
        $a2 = "----7d82751e2bc0858"    // hardcoded multipart/form-data boundary for log upload (winin
        $a3 = "SVC STEALER | BUILDER (@LLCPPC_REVERSE)" wide    // builder dialog title (RT_DIALOG id 37, file 0x12A1F0)

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule SvcStealer_Suite_Support
{
    meta:
        family      = "SVC Stealer"
        description = "SVC Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "185.81.68.156"    // default gate IP slot #1 in stub template (builder-absolute 0
        $a2 = "176.113.115.149"    // default gate IP slot #2 (0xF39EC)
        $a3 = "uid=%s&ver=%s"    // stub POST body format to gate
        $a4 = "tsk=%s"    // task POST format
        $a5 = "SVC_build.exe.llcppc"    // builder output filename strings ('Build generated:'/'Can't c
        $a6 = "GENERATE BUILD SVC STEALER" wide    // builder button label (RT_DIALOG 37)

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
