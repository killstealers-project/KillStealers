/*
 * Stealerium v2 (Telegram) — YARA rule suite v1.0
 * Family : Stealerium v2 (Telegram)
 * Lineages covered:
 *   Language: C# .NET Framework stub + WPF builder (source-only corpus); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "--- TelegramAPI ---"; "f3o3K-11=G-N7VJtozOWRr=(tNZBfK+bS7Fy"; "Stealerium.Stub"
 */
rule Stealeriumv2Main_Suite
{
    meta:
        family      = "Stealerium v2 (Telegram)"
        description = "Stealerium v2 (Telegram) identification (combined supporting anchors)"
        weight      = 2
        confidence = "medium"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "--- TelegramAPI ---"    // Config.cs RELEASE placeholders (with --- TelegramID ---)
        $a2 = "f3o3K-11=G-N7VJtozOWRr=(tNZBfK+bS7Fy"    // PBKDF2 salt (StringsCrypt.cs + Builder Crypt.cs)
        $a3 = "Resources.SVC_START"    // Build.cs AddStealthResources fake Windows service resource n
        $a4 = "Stealerium.Stub"    // stub root namespace + csproj name
        $a5 = "816786760:AAEuascASCwq54ZqfAxe9vcsg"    // Config.cs DEBUG default Telegram token (unconfirmed live)

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
