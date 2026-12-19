/*
 * OXIL Stealer — YARA rule suite v1.0
 * Family : OXIL Stealer
 * Lineages covered:
 *   Language: Go (windows amd64) + Python/Tkinter builder; components: builder
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "https://i.ibb.co/GFZ2tHJ/shakabaiano-167"; "https://raw.githubusercontent.com/Mimar5"
 */
rule OxilStealer_Suite
{
    meta:
        family      = "OXIL Stealer"
        description = "OXIL Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "oxil - made by benzoXdev"    // webhook embed footer, utils/requests/requests.go:180; presen
        $a2 = "github.com/benzoXdev/oxil/"    // Go import paths retained in pclntab of built binaries even w

    condition:
        ($a1 or $a2)
}
rule OxilStealer_Suite_Support
{
    meta:
        family      = "OXIL Stealer"
        description = "OXIL Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "https://i.ibb.co/GFZ2tHJ/shakabaiano-1674282487.jpg"    // webhook avatar_url, requests.go:175
        $a2 = "Too many friends to display."    // tokens.go:407 token-count embed text
        $a3 = "Too many servers to display."    // tokens.go:447
        $a4 = "https://raw.githubusercontent.com/Mimar5513R/discord-injection/refs/heads/main/injection.js"    // discordinjection payload URL, main.go:72
        $a5 = "https://is.gd/pSMzx0"    // walletsinjection payload shortlink, main.go:76
        $a6 = "https://avatars.githubusercontent.com/u/145487845?v=4"    // embed footer icon, requests.go:181

    condition:
        2 of them
}
