/*
 * RL Stealer (RLStealer) — YARA rule suite v1.0
 * Family : RL Stealer (RLStealer)
 * Lineages covered:
 *   Language: .NET Framework 4.8 C#; components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "zxczxczxc"; "youknowcaliber"; "Ql9.9e"; "68 74 74 70 73 3a 2f 2f 67 69 74 68 75 6"
 */
rule Rlstealer_Suite
{
    meta:
        family      = "RL Stealer (RLStealer)"
        description = "RL Stealer (RLStealer) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "================== RL STEALER ================="    // zip comment + telegram caption (Program.cs:82,172)
        $a2 = "2S3sXywQY8Ej39E4U8irlCn6m1QcQbX5ZYz/N6dZlMojuf+lsPzwXPI4yVhirDD1"    // encrypted Token ciphertext literal in Config.cs:7 (unique to

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2)
}
rule Rlstealer_Suite_Support
{
    meta:
        family      = "RL Stealer (RLStealer)"
        description = "RL Stealer (RLStealer) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Scarletta's Lounge"    // leak credits (credits.txt files)
        $a2 = "zxczxczxc"    // staging dir field Help.cs:66
        $a3 = "youknowcaliber"    // root namespace
        $a4 = "Ql9.9e"    // AES sharedSecret for Vime data (Config.cs:15)
        $a5 = {68 74 74 70 73 3a 2f 2f 67 69 74 68 75 62 2e 63 6f 6d 2f 4c 69 6d 65 72 42 6f 79 2f 53 74 6f 72 6d 4b 69 74 74 79}    // PBKDF2 password bytes in Crypt.cs:77 (in #US? no - byte arra

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
