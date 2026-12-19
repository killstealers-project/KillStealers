/*
 * Kayzo Grabber — YARA rule suite v1.0
 * Family : Kayzo Grabber
 * Lineages covered:
 *   Language: Python 3.10-3.14 (PyInstaller onefile; builder BuilderK.exe is PyInstaller 3.14); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule KayzoGrabber_Suite
{
    meta:
        family      = "Kayzo Grabber"
        description = "Kayzo Grabber identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "kayzoGrabber"    // module prefix kayzoGrabber.Steal*/SendData in stub.py and in
        $a2 = "Grabbed by kayzo Grabber | https://github.com/kayzo-c/kayzo-Grabber"    // loot footer in stub.py + marshal
        $a3 = "kayzo Grabber</b> got a new victim: <b>"    // telegram/webhook embed caption
        $a4 = "https://raw.githubusercontent.com/kayzo-c/Discord-Injection-BG/main/injection-obfuscated.js"    // process.py InjectionURL (builder fetch at build time)

    condition:
        ($a1 or $a2 or $a3 or $a4)
}
rule KayzoGrabber_Suite_Support
{
    meta:
        family      = "Kayzo Grabber"
        description = "Kayzo Grabber supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "blank.aes"    // PyInstaller TOC 'b' entry + loader.py _MEIPASS path; encrypt
        $a2 = "%WEBHOOKHEREBASE64ENCODED%"    // webhook placeholder inside fetched injection JS, replaced at
        $a3 = "a2F5em8xMjM="    // base64 of 'kayzo123' archivePassword in shipped stub marshal
        $a4 = "https://kayzo-"    // VM-check URL https://kayzo-{random}.in (stub.py L110)
        $a5 = "kayzo123"    // builder login password in top-level config.json

    condition:
        2 of them
}
