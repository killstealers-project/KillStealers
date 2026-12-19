/*
 * Tonya (collector C2 + agent) — YARA rule suite v1.0
 * Family : Tonya (collector C2 + agent)
 * Lineages covered:
 *   Language: Go agent (windowsgui, -s -w, -trimpath) + Rust polymorphic DLL + Python Flask panel + .NET/native crypters + PowerShell loaders; components: builder, stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "t.me/electronic_sex"
 */
rule Tonyac2_Suite
{
    meta:
        family      = "Tonya (collector C2 + agent)"
        description = "Tonya (collector C2 + agent) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "relay-e2ee-salt"    // HKDF salt in agent E2EE (panel.go:46) and panel (crypto.py:2
        $a2 = "relay-e2ee-v1"    // HKDF info (panel.go:47, crypto.py:26)

    condition:
        ($a1 or $a2)
}
rule Tonyac2_Suite_Support
{
    meta:
        family      = "Tonya (collector C2 + agent)"
        description = "Tonya (collector C2 + agent) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "t.me/electronic_sex"    // author promo URL in file headers (11 files)
        $a2 = "cfgDecode"    // config decoder function name (panel.go, main.go)
        $a3 = "PANEL_INGEST_KEY"    // panel env var / builder form (8 files)
        $a4 = "tonya_e2ee.key"    // panel X25519 private key filename
        $a5 = "recovery-key-extractor.dll"    // Rust anti-analysis DLL build output name
        $a6 = "compat-layer.bin"    // XOR-encrypted embedded Rust DLL (go:embed'ed into agent)
        $a7 = "YOUR_BOT_TOKEN_HERE"    // main.go placeholder (leak detector)

    condition:
        2 of them
}
