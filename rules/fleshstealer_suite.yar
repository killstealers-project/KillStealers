/*
 * FleshStealer (MISLABELED — actually BIBORAN-Cryptor prankware / fake-ransomware screen locker) — YARA rule suite v1.0
 * Family : FleshStealer (MISLABELED — actually BIBORAN-Cryptor prankware / fake-ransomware screen locker)
 * Lineages covered:
 *   Language: VB.NET -> .NET Framework 4.0 WinExe (corpus = dnSpy decompile to C#), ConfuserEx-style protected; components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule Fleshstealer_Suite
{
    meta:
        family      = "FleshStealer (MISLABELED — actually BIBORAN-Cryptor prankware / fake-ransomware screen locker)"
        description = "FleshStealer (MISLABELED — actually BIBORAN-Cryptor prankware / fake-ransomware screen locker) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "BIBORAN-Cryptor"    // GForm2.cs:878 loader form text
        $a2 = "$unlocker_id.ux-cryptobytes"    // GForm1.cs:48 marker file
        $a3 = "Ваши файлы зашифрованы!" wide    // GForm2 lock screen title
        $a4 = "info-Locker.txt"    // GForm1.cs:247 fake ransom note filename
        $a5 = "BIBORAN.com"    // GForm1.cs:122 RunMRU taunt value

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4 or $a5)
}
rule Fleshstealer_Suite_Support
{
    meta:
        family      = "FleshStealer (MISLABELED — actually BIBORAN-Cryptor prankware / fake-ransomware screen locker)"
        description = "FleshStealer (MISLABELED — actually BIBORAN-Cryptor prankware / fake-ransomware screen locker) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "ux-cryptor.exe"    // GForm1.cs:46 fake startup process name (also crypt0rsx.exe)
        $a2 = "CtrlAltAllowed"    // GForm2.cs:897 bypass string
        $a3 = "Ooops! Your files are encrypted! Telegram for contact"    // GForm1.cs:247 info-Locker.txt content

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
