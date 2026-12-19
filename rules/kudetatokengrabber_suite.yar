/*
 * Kudeta Token Grabber — YARA rule suite v1.0
 * Family : Kudeta Token Grabber
 * Lineages covered:
 *   Language: .NET Framework 4.x C# (WinForms + MetroUI), CodeDom-compiled stubs; components: builder
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "%INSERT_WEBHOOK%"; "made by NightfallGT | github.com/Nightfa"; "ip4.seeip.org"
 */
rule KudetaTokenGrabber_Suite
{
    meta:
        family      = "Kudeta Token Grabber"
        description = "Kudeta Token Grabber identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "GrabberBuilderCODE"    // stub source namespace, embedded resource stringSource @0x92A
        $a2 = "K.T.G | Kudeta Token Grabber"    // builder Form title (#US)

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2)
}
rule KudetaTokenGrabber_Suite_Support
{
    meta:
        family      = "Kudeta Token Grabber"
        description = "Kudeta Token Grabber supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "%INSERT_WEBHOOK%"    // builder #US placeholder @0x3e6a
        $a2 = "%CODE_BLOCK_1%"    // builder #US placeholder
        $a3 = "GrabberBuilder.Resources.stringSource.txt"    // #Strings heap resource name @0x3D62
        $a4 = "made by NightfallGT | github.com/NightfallGT"    // stub webhook footer constant
        $a5 = "ip4.seeip.org"    // stub GetIP() endpoint

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
