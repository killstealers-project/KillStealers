/*
 * Luna Token Grabber (Luna Grabber) — YARA rule suite v1.0
 * Family : Luna Token Grabber (Luna Grabber)
 * Lineages covered:
 *   Language: Python 3.11+ / PyInstaller onefile (customtkinter builder GUI); components: builder
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "Luna-Logged-"; "Luna Grabber | Created By Smug"; "a_0949440b832bda90a3b95dc43feb9fb7.gif?s"; "iterations_iv"; "dQw4w9WgXcQ"
 */
rule LunaGrabber_Suite
{
    meta:
        family      = "Luna Token Grabber (Luna Grabber)"
        description = "Luna Token Grabber (Luna Grabber) identification (combined supporting anchors)"
        weight      = 2
        confidence = "medium"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Luna-Logged-"    // victim zip filename in luna.py
        $a2 = "Luna Grabber | Created By Smug"    // embed footer
        $a3 = "a_0949440b832bda90a3b95dc43feb9fb7.gif?size=4096"    // webhook avatar URL (discord server 958782767255158876)
        $a4 = "https://raw.githubusercontent.com/Smug246/luna-injection/main/obfuscated-injection.js"    // runtime-fetched Discord injection script
        $a5 = "Luna Logger"    // embed title
        $a6 = "iterations_iv"    // DiscordTokenProtector config nulling

    condition:
        2 of them
}
