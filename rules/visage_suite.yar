/*
 * Visage Stealer — YARA rule suite v1.0
 * Family : Visage Stealer
 * Lineages covered:
 *   Language: Go 1.22 stub + PyQt6 Python builder; components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "FuckRAT_Client_Default_Mutex_Placeholder"; "Service Host.exe"
 */
rule Visage_Suite
{
    meta:
        family      = "Visage Stealer"
        description = "Visage Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "@visage24wr.zip"    // main.go L399 combined exfil archive filename
        $a2 = "made by @visage24wr"    // main.go L202 Telegram sendDocument caption footer
        $a3 = "Stealer by @visage24wr"    // gui.py L134/L169 builder window title

    condition:
        ($a1 or $a2 or $a3)
}
rule Visage_Suite_Support
{
    meta:
        family      = "Visage Stealer"
        description = "Visage Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "FuckRAT_Client_Default_Mutex_Placeholder452"    // main.go L30 MUTEX_NAME 'Global\\\\FuckRAT_Client_Default_Mutex
        $a2 = "discord.gg/un1x"    // gui.py L173 seller community label
        $a3 = "USB Audio Driver.exe"    // startup.go L62 settings.ServerFile — persistence payload nam
        $a4 = "Service Host.exe"    // startup.go L64 settings.WatchDogFile
        $a5 = "CoreMonitorTask"    // startup.go L66 schtasks scheduled-task name for watchdog
        $a6 = "telegram_extract_temp_"    // main.go L335 temp dir prefixes telegram_extract_temp_ / comb
        $a7 = "YOUR_TELEGRAM_BOT_TOKEN_PLACEHOLDER"    // gui.py L282 builder placeholder replaced with operator bot t

    condition:
        2 of them
}
