/*
 * Mars Stealer (v3/v6/v8) — YARA rule suite v1.0
 * Family : Mars Stealer (v3/v6/v8)
 * Lineages covered:
 *   Language: native x86 assembly (FASM), PE32; components: builder, stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule MarsStealer_Suite
{
    meta:
        family      = "Mars Stealer (v3/v6/v8)"
        description = "Mars Stealer (v3/v6/v8) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "85297062256884302049"    // fixed RC4 password for v3 host/gate; embedded in stub .rdata
        $a2 = {94 a1 d8 09 36 67 94 c5 f3 24 51 82 af df 0e 3d}    // first 16 bytes of v6 fixed XOR keystone at stub offset 0x1AD

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2)
}
rule MarsStealer_Suite_Support
{
    meta:
        family      = "Mars Stealer (v3/v6/v8)"
        description = "Mars Stealer (v3/v6/v8) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "LLCPPC"    // PE section names in v3/v6 stubs + all Menu.exe builders + di
        $a2 = "Mars Stealer | MENU"    // builder dialog title (v3/v6); v8 variant 'MarsStealer 8 | ME
        $a3 = "Builded.exe"    // builder output filename in all three Menu.asm generations

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
