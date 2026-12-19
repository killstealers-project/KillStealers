/*
 * Intersel (stub-based Discord injector) — YARA rule suite v1.0
 * Family : Intersel (stub-based Discord injector)
 * Lineages covered:
 *   Language: .NET C# (builder WinForms .NET 4.x; stub compiled on-the-fly via CSharpCodeProvider); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "%SCR%"
 */
rule Intersel_Suite
{
    meta:
        family      = "Intersel (stub-based Discord injector)"
        description = "Intersel (stub-based Discord injector) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "InterselStubVersion1"    // stub template namespace, Stub.cs L10; ASCII inside builder .
        $a2 = "intersel-webhook"    // Settings.Webhook placeholder, Stub.cs L15; builder exe @0x26
        $a3 = "qNmtShd8"    // pastebin payload id, Stub.cs L16; builder exe @0x26a0f

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule Intersel_Suite_Support
{
    meta:
        family      = "Intersel (stub-based Discord injector)"
        description = "Intersel (stub-based Discord injector) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "PirateStealerBTW"    // marker dir in Stub.cs L195/243 + index.js FirstTime() marker
        $a2 = "AsteroidLLC_client"    // builder namespace (auth.gg boilerplate)
        $a3 = "6170692f776562686f6f6b73"    // hex 'api/webhooks' match string for BetterDiscord patch, Stu
        $a4 = "7374616e6c65796973676f64"    // hex 'stanleyisgod' replacement, Stub.cs L95
        $a5 = "Developed by bandit#8773"    // payload JS embed footer (x4)
        $a6 = "%SCR%"    // webhook placeholder inside pastebin JS payload, index.js L19

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
