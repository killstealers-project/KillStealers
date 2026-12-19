/*
 * ZeroTrace Stealer — YARA rule suite v1.0
 * Family : ZeroTrace Stealer
 * Lineages covered:
 *   Language: .NET C# (v5 DevExpress builder + stubs; v11 builder/manager + back-connect stub + native x64 ZeroTraceDLLH.dll helper); components: builder, stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "DestinyClient.Resources.webhook.txt"
 */
rule ZeroTrace_Suite
{
    meta:
        family      = "ZeroTrace Stealer"
        description = "ZeroTrace Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "ZeroTraceOfficialStub.Resources.ip.txt"    // v11 stub #Strings @38582 + ldstr wide @11196373 (with port/i
        $a2 = "ZeroTrace.Resources.chatid.txt"    // v5 stub @179588 (with token/sleep/stealcookies siblings)

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2)
}
rule ZeroTrace_Suite_Support
{
    meta:
        family      = "ZeroTrace Stealer"
        description = "ZeroTrace Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "ZeroTrace_Stealer"    // v5 builder namespace @44945781 (with ZeroTrace.Builder)
        $a2 = "NotCoder"    // PDB path C:\\Users\\NotCoder\\source\\repos\\ZeroTraceOfficialStu
        $a3 = "NeverTrace" wide    // v11 builder @66074268 (author handle)
        $a4 = "TUuLGi3DaQQ3qQK1BtHFqJToac7bShKp5v"    // v5 README donation wallet (TRC20)
        $a5 = "DestinyClient.Resources.webhook.txt"    // v5 builder source Form1.cs:160 webhook stub resource

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
