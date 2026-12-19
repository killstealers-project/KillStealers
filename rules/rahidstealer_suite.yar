/*
 * Rahid Stealer / Rahid RAT v2.0 (Umbral fork, TG C2) — YARA rule suite v1.0
 * Family : Rahid Stealer / Rahid RAT v2.0 (Umbral fork, TG C2)
 * Lineages covered:
 *   Language: C# .NET 9 patcher (dnlib) + .NET Framework 4.x payload (Umbral.payload fork); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "UmbralMutex"
 */
rule RahidStealer_Suite
{
    meta:
        family      = "Rahid Stealer / Rahid RAT v2.0 (Umbral fork, TG C2)"
        description = "Rahid Stealer / Rahid RAT v2.0 (Umbral fork, TG C2) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "BOTTOKENHERENIGGA" wide    // payload template Ldstr placeholder replaced by patcher
        $a2 = "CHATIDPLSNIGGA" wide    // payload template Ldstr placeholder replaced by patcher
        $a3 = "Rahid RAT v2.0" wide    // RAT help banner with full command list (survives build)
        $a4 = "TROONIUM88 KYG"    // patcher window title (distributor handle)
        $a5 = "Raxid's Stealer" wide    // stealer report banner in payload

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4 or $a5)
}
rule RahidStealer_Suite_Support
{
    meta:
        family      = "Rahid Stealer / Rahid RAT v2.0 (Umbral fork, TG C2)"
        description = "Rahid Stealer / Rahid RAT v2.0 (Umbral fork, TG C2) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Rahid Stealer PATCHER"    // patcher UI title
        $a2 = "RahidShutdownHook" wide    // RunOnce persistence key name
        $a3 = "pool.supportxmr.com:3333"    // default XMR miner pool in /miner command
        $a4 = "UmbralMutex"    // inherited Umbral mutex naming

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
