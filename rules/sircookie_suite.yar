/*
 * SirCookie (Roblox .ROBLOSECURITY cookie stealer) — YARA rule suite v1.0
 * Family : SirCookie (Roblox .ROBLOSECURITY cookie stealer)
 * Lineages covered:
 *   Language: C# .NET WinForms builder (CodeDom-compiled stub); components: builder
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "Infected"
 */
rule Sircookie_Suite
{
    meta:
        family      = "SirCookie (Roblox .ROBLOSECURITY cookie stealer)"
        description = "SirCookie (Roblox .ROBLOSECURITY cookie stealer) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "SirCookie NULLED | Made by ClickBait Cracked by TrustCode" wide    // builder window title
        $a2 = "RBXAuthenticationNegotiation" wide    // HTTP header used in Roblox auth-ticket negotiation inside st
        $a3 = "RobloxStudio/0. 275. 0. 101727" wide    // spoofed UA with odd spacing inside stub source

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule Sircookie_Suite_Support
{
    meta:
        family      = "SirCookie (Roblox .ROBLOSECURITY cookie stealer)"
        description = "SirCookie (Roblox .ROBLOSECURITY cookie stealer) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "SirCookieStub.exe" wide    // builder output name
        $a2 = "Nom Nom Nom! :)" wide    // cookie-browser UI string
        $a3 = "Negotiate.ashx?suggest=" wide    // Roblox auth endpoint in stub source
        $a4 = "Credit to Moltres" wide    // credit line
        $a5 = "Infected"    // EOF marker appended to hijacked RobloxPlayerLauncher.exe (fs

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
