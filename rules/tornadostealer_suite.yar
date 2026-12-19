/*
 * Tornado Stealer / Soul Stealer (Blank-Grabber lineage) — YARA rule suite v1.0
 * Family : Tornado Stealer / Soul Stealer (Blank-Grabber lineage)
 * Lineages covered:
 *   Language: Python 3.11 (PyInstaller --onefile) payload; customtkinter builder GUI; components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "bye-runtime-tmpdir"; "blank.aes"; "Tornado.aes"; "PyInstallem:"; "bee7370c-8c0c-4"
 */
rule TornadoStealer_Suite
{
    meta:
        family      = "Tornado Stealer / Soul Stealer (Blank-Grabber lineage)"
        description = "Tornado Stealer / Soul Stealer (Blank-Grabber lineage) identification (combined supporting anchors)"
        weight      = 2
        confidence = "medium"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "bye-runtime-tmpdir"    // postprocess.py anti-forensic patch of pyi-runtime-tmpdir (pr
        $a2 = "blank.aes"    // encrypted payload blob filename in loader.py template + load
        $a3 = "Tornado.aes"    // Tornado-Grabber variant blob filename (loader.py/process.py/
        $a4 = "PyInstallem:"    // postprocess string patch of 'PyInstaller:'
        $a5 = "BLACKLISTED_COMPUTERNAMES"    // stub.py analyst-host blacklist identifier (32 names)
        $a6 = "Blank-c/Discord-Injection-BG"    // build-time injection payload fetch URL (process.py Injection

    condition:
        2 of them
}
