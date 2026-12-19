/*
 * PirateStealer (PirateMonster) — YARA rule suite v1.0
 * Family : PirateStealer (PirateMonster)
 * Lineages covered:
 *   Language: .NET C# (x86 PE32 console stub; WinForms builder with Mono.Cecil via Costura); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "PirateStealerBTW"; "7374616e6c65796973676f64"; "6170692f776562686f6f6b73"
 */
rule Piratestealer_Suite
{
    meta:
        family      = "PirateStealer (PirateMonster)"
        description = "PirateStealer (PirateMonster) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "https://raw.githubusercontent.com/Stanley-GF/PirateStealer/main/src/Injection/injection" wide    // #US heap of stub; runtime payload download (kit .js appended

    condition:
        uint16(0) == 0x5A4D and $a1
}
rule Piratestealer_Suite_Support
{
    meta:
        family      = "PirateStealer (PirateMonster)"
        description = "PirateStealer (PirateMonster) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "come on noob there no virus." wide    // default Webhook value in Settings..cctor (#US token 1, file 
        $a2 = "PirateMonsterInjector" wide    // namespace token in stub+builder #Strings
        $a3 = "PirateStealerBTW" wide    // payload folder name written into discord_desktop_core (stub 
        $a4 = "7374616e6c65796973676f64"    // hex-encoded 'stanleyisgod' byte-patch replacement constant
        $a5 = "6170692f776562686f6f6b73"    // hex-encoded 'api/webhooks' byte-patch match constant
        $a6 = "PirateStealer"    // .rsrc version-info ProductName/OriginalFilename 'PirateSteal

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
