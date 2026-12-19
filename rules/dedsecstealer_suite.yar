/*
 * Dedsec Stealer 2025 — YARA rule suite v1.0
 * Family : Dedsec Stealer 2025
 * Lineages covered:
 *   Language: JavaScript (Node.js 14, packaged with pkg; Electron builder GUI); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "ProgramData/Steam/Launcher"; "doenerium6969/wallet-injection"
 */
rule DedsecStealer_Suite
{
    meta:
        family      = "Dedsec Stealer 2025"
        description = "Dedsec Stealer 2025 identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "REMPLACE_ME"    // stub.js:30 webhook placeholder replaced by crypter.js
        $a2 = "BINDER-LINK-HERE"    // stub.js:27 bind url placeholder
        $a3 = "t.me/dedsecstealer"    // exfil embed footer + GUI credits
        $a4 = "dedsec1313"    // GitHub org for stub reset + dropper repo

    condition:
        ($a1 or $a2 or $a3 or $a4)
}
rule DedsecStealer_Suite_Support
{
    meta:
        family      = "Dedsec Stealer 2025"
        description = "Dedsec Stealer 2025 supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "imYD7uep15"    // 2nd-stage dropper exe name in install.bat/start.bat
        $a2 = "Dedsec Builder"    // gui/package.json name
        $a3 = "ProgramData/Steam/Launcher"    // stub.js:22 staging dir
        $a4 = "doenerium6969/wallet-injection"    // fake-wallet asar URLs stub.js:25-26

    condition:
        2 of them
}
