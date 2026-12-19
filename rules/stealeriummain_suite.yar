/*
 * Stealerium (v1 main) — YARA rule suite v1.0
 * Family : Stealerium (v1 main)
 * Lineages covered:
 *   Language: C# .NET Framework (source-only corpus); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "Stealerium"; "f3o3K-11=G-N7VJtozOWRr=(tNZBfK+bS7Fy"; "ENCRYPTED:"
 */
rule StealeriumMain_Suite
{
    meta:
        family      = "Stealerium (v1 main)"
        description = "Stealerium (v1 main) identification (combined supporting anchors)"
        weight      = 2
        confidence = "medium"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Stealerium"    // namespace Stealerium + Config/Program; also Phantom fork stu
        $a2 = "f3o3K-11=G-N7VJtozOWRr=(tNZBfK+bS7Fy"    // PBKDF2 salt in StringsCrypt.cs + Builder crypt.cs (and Phant
        $a3 = "--- Webhook ---"    // Config.cs RELEASE placeholder set (--- Debug ---, --- Mutex 
        $a4 = "ENCRYPTED:"    // value prefix for webhook/clipper addresses
        $a5 = "builder connected successfully"    // Builder/Program.cs CLI banner '✅ *Stealerium* builder connec

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
