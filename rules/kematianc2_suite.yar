/*
 * Kematian Stealer/C2 (Kematian-Standalone) — YARA rule suite v1.0
 * Family : Kematian Stealer/C2 (Kematian-Standalone)
 * Lineages covered:
 *   Language: Go agent (windowsgui) + Rust reflective DLL + Python Flask panel; components: builder, stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "44 6c 6c 4d 61 69 6e ... (export pair)"
 */
rule Kematianc2_Suite
{
    meta:
        family      = "Kematian Stealer/C2 (Kematian-Standalone)"
        description = "Kematian Stealer/C2 (Kematian-Standalone) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "kematian-e2ee-salt"    // HKDF salt constant, panel.go L39 + crypto.py L25; plaintext 
        $a2 = "kematian-e2ee-v1"    // HKDF info constant, panel.go L40 + crypto.py L26
        $a3 = "kematian.log"    // agent log filename, main.go L25

    condition:
        ($a1 or $a2 or $a3)
}
rule Kematianc2_Suite_Support
{
    meta:
        family      = "Kematian Stealer/C2 (Kematian-Standalone)"
        description = "Kematian Stealer/C2 (Kematian-Standalone) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "PANEL_INGEST_KEY"    // panel env var name, panel.env/README/setup.md
        $a2 = "kematian-ingest-key-CHANGE-ME"    // documented default ingest key, README L19
        $a3 = "YOUR_BOT_TOKEN_HERE"    // telegram template placeholder, main.go L21 (pair with YOUR_C
        $a4 = "KEY:"    // pipe protocol 'KEY:%s:%s' (pipe.go L258) and DLL fragment @0
        $a5 = "kmtn-"    // live ingest key prefix in panel.env (kmtn-a7f3b9c1e5d2f8a4b6
        $a6 = "kematian-build-"    // builder.py L302 tempdir prefix

    condition:
        2 of them
}
