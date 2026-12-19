/*
 * Skuld Stealer — YARA rule suite v1.0
 * Family : Skuld Stealer
 * Lineages covered:
 *   Language: Go (Windows); components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "https://api.ipify.org"
 */
rule Skuld_Suite
{
    meta:
        family      = "Skuld Stealer"
        description = "Skuld Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "skuld - made by hackirby"    // Discord webhook embed footer.text (requests.go:180)
        $a2 = "https://raw.githubusercontent.com/hackirby/discord-injection/main/injection.js"    // runtime-fetched discord injection payload (main.go:61)
        $a3 = "https://github.com/hackirby/wallets-injection/raw/main/atomic.asar"    // wallet injection payload (main.go:65)
        $a4 = "https://github.com/hackirby/wallets-injection/raw/main/exodus.asar"    // wallet injection payload (main.go:66)
        $a5 = "3575651c-bb47-448e-a514-22865732bbc" wide    // Global\\%s CreateMutex single-instance GUID (program.go:60) -

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4 or $a5)
}
rule Skuld_Suite_Support
{
    meta:
        family      = "Skuld Stealer"
        description = "Skuld Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "https://i.ibb.co/GFZ2tHJ/shakabaiano-1674282487.jpg"    // webhook avatar_url (requests.go:175)
        $a2 = "https://avatars.githubusercontent.com/u/145487845?v=4"    // embed footer icon_url = hackirby GitHub avatar (requests.go:
        $a3 = "https://api.ipify.org"    // IP lookup (requests.go:39)

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
