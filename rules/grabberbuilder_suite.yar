/*
 * grabberBuilder (Discord injection grabber) — YARA rule suite v1.0
 * Family : grabberBuilder (Discord injection grabber)
 * Lineages covered:
 *   Language: C# .NET Framework 4.8 (builder console) / .NET 4.x stub; components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "module.exports = require('./core.asar');"; "#Beds-Protector"
 */
rule Grabberbuilder_Suite
{
    meta:
        family      = "grabberBuilder (Discord injection grabber)"
        description = "grabberBuilder (Discord injection grabber) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "https://discord.com/api/webhooks/787688515436544021/n3meUqyqN_iUu_pJQZCSqOMGDfYxG2G7ydBEauvc5jTQ_PuFdnRYzM39aiL3U3lwP-V-"    // #US heap default webhook (UTF-16LE); builder replaces this e
        $a2 = "https://plethora.uno/suck/cock"    // self-spread URL inside obfuscated JS payload resource
        $a3 = "const _0x72088d=function(){const _0x5316c5={}"    // first line of obfuscated JS payload (ASCII in managed resour

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule Grabberbuilder_Suite_Support
{
    meta:
        family      = "grabberBuilder (Discord injection grabber)"
        description = "grabberBuilder (Discord injection grabber) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "nice.epic.Injec.resources"    // #Strings heap resource-set name of stub
        $a2 = "removeEdShittery"    // #Strings heap method name of stub
        $a3 = "BuildGrabberAsync"    // #Strings heap builder method
        $a4 = "module.exports = require('./core.asar');"    // #US heap; injected into Discord index.js
        $a5 = "#Beds-Protector"    // metadata stream name + section 'Bed' of Beds Protector

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
