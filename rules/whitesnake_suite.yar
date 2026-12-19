/*
 * WhiteSnake Stealer — YARA rule suite v1.0
 * Family : WhiteSnake Stealer
 * Lineages covered:
 *   Language: .NET 2.0/4.7 C# victim stub + Python 3.9 PyArmor builder + Python Linux stub + Python C2; components: builder, stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "pyarmor_runtimes"
 */
rule Whitesnake_Suite
{
    meta:
        family      = "WhiteSnake Stealer"
        description = "WhiteSnake Stealer identification: family-unique anchors from static analysis. QA guard (v0.4.6 round): the 4-byte WSR$ magic alone never identifies (a random 4-byte collision occurs inside a 13.5 MB mutated crypter payload section of another family's corpus build) - a lone $a2 hit requires one corroborating anchor; the three long anchors still identify alone"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "WhiteSnake"    // brand across install.cmd, server.zip, cert CN/O, CLR-Builder
        $a2 = "WSR$"    // .NET stub report magic (US heap); Linux stub uses LWSR$ (Stu
        $a3 = "[C2_LIST]"    // placeholder in #US heap of both .NET stubs and Stub.py L34
        $a4 = "Enrico Pucci"    // self-signed cert subject CN embedded in dumper.exe tail (0x7

    condition:
        ($a1 or $a3 or $a4) or 2 of them
}
rule Whitesnake_Suite_Support
{
    meta:
        family      = "WhiteSnake Stealer"
        description = "WhiteSnake Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "http://127.0.0.1:18772/handleOpenWSR?r="    // local report-open handler URL in #US heap + Stub.py L97
        $a2 = "https://github.com/matinrco/tor/releases/download/v0.4.5.10/tor-expert-bundle-v0.4.5.10.zip"    // Tor hidden-service C2 staging download in #US heap
        $a3 = "4644D25C296EA1EDD5CA2B89F2032ACB2831E8D6D2BB65F379E56AE3E993AD27"    // one of three 64-hex constants in Stub-20/47 string heaps (32
        $a4 = "CLR Hosting builder for WhiteSnake by Tr0uble"    // CLR-Builder.exe banner
        $a5 = "http://37.252.188.127:8080"    // first of 37 hardcoded C2 nodes in lib/nodes.txt ([C2_LIST] d
        $a6 = "pyarmor_runtimes"    // PyArmor marker in dumper.exe s_main entry

    condition:
        2 of them
}
