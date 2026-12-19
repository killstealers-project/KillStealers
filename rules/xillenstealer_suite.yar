/*
 * XillenStealer V4.0 — YARA rule suite v1.0
 * Family : XillenStealer V4.0
 * Lineages covered:
 *   Language: Python 3.11 (PyInstaller+UPX) + Electron builder; components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "8474305805:AAHZ98s7nr9IAFQehnqh0x3iGV1Om"
 */
rule Xillenstealer_Suite
{
    meta:
        family      = "XillenStealer V4.0"
        description = "XillenStealer V4.0 identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "XillenStealer"    // brand in README, AntiDot signature list, repo names
        $a2 = "Xillen Killers (t.me/XillenAdapter)"    // caption signature appended to every Telegram report (ru+en v
        $a3 = "@xillenadapter"    // builder_backend.py L14 PASSWORD (sha256 gate for the Electro

    condition:
        ($a1 or $a2 or $a3)
}
rule Xillenstealer_Suite_Support
{
    meta:
        family      = "XillenStealer V4.0"
        description = "XillenStealer V4.0 supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "8474305805:AAHZ98s7nr9IAFQehnqh0x3iGV1OmVhTq9I"    // hardcoded default TG bot token in AdvancedConfig (author's b
        $a2 = "xillen_crash.log"    // stealer.py L4846 crash handler output file
        $a3 = "system@xillen.com"    // fake SMS-from address in MultiFactorAuth SMS-email gateways 
        $a4 = "XillenKernel"    // fake kernel-driver service name (CreateServiceA 'XillenKerne
        $a5 = "MODULES_CONFIG"    // dict injected by builder before 'class AdvancedConfig:' (bui
        $a6 = "XillenAntidote"    // XillenStealerAntiDot.py class (self-cleaner tool shipped alo
        $a7 = "BengaminButton"    // actor GitHub account in README/signature URLs

    condition:
        2 of them
}
