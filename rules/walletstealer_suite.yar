/*
 * Fancy Wallet Monitor & Recovery (Wallet-Stealer) — YARA rule suite v1.0
 * Family : Fancy Wallet Monitor & Recovery (Wallet-Stealer)
 * Lineages covered:
 *   Language: native x86/x64 C++ (MSVC, WinMainCRTStartup, winhttp); components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "x.log"
 */
rule WalletStealer_Suite
{
    meta:
        family      = "Fancy Wallet Monitor & Recovery (Wallet-Stealer)"
        description = "Fancy Wallet Monitor & Recovery (Wallet-Stealer) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "super_secret_key_123"    // main.cpp L676+ repeating-key XOR key used to obfuscate walle
        $a2 = "main.cpp v3.0 - DCBot Integration"    // main.cpp L643 boot log message written to x.log on every run

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2)
}
rule WalletStealer_Suite_Support
{
    meta:
        family      = "Fancy Wallet Monitor & Recovery (Wallet-Stealer)"
        description = "Fancy Wallet Monitor & Recovery (Wallet-Stealer) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Aplikacja uruchomiona (v8.0 - Spectre)."    // exouds.cpp L84 legacy variant boot log
        $a2 = "[Wuncrypt|SECO]"    // wuncrypt.cpp log tags for Exodus vault decryptor
        $a3 = "distraction1_calculateSum"    // exouds.cpp/main.cpp anti-analysis dead-code function names
        $a4 = {2f 30 08 0a 16 2a 00 39 06 0a 0a 10 2a 18 4b 0e}    // first 16 bytes of XOR('\\Exodus\\exodus.wallet','super_secret_
        $a5 = "Fancy Wallet Monitor & Recovery"    // README.md branding
        $a6 = "x.log"    // runtime log filename written next to exe

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
