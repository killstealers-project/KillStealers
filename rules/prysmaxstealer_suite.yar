/*
 * Prysmax Stealer — YARA rule suite v1.0
 * Family : Prysmax Stealer
 * Lineages covered:
 *   Language: unknown (no code in corpus; commercial closed-source product); components: kit
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule PrysmaxStealer_Suite
{
    meta:
        family      = "Prysmax Stealer"
        description = "Prysmax Stealer identification (combined supporting anchors)"
        weight      = 2
        confidence = "medium"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "prysmaxsoftware.cloud"    // vendor site, README.md:3
        $a2 = "t.me/prysmax"    // vendor telegram channel, README.md:5,29
        $a3 = "Lawxsz"    // owner handle t.me/Lawxsz, README.md:8,31
        $a4 = "fud-grabber"    // repo/kit marketing name, README.md:1
        $a5 = "discord.gg/sVBSgFEkCU"    // vendor discord invite README.md:7,30

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
