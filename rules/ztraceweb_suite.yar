/*
 * ZTrace Web Stealer (ZeroTrace Panel) — YARA rule suite v1.0
 * Family : ZTrace Web Stealer (ZeroTrace Panel)
 * Lineages covered:
 *   Language: Go 1.24 (stub: -H=windowsgui; panel: Gin); components: stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "08 01 12 20"; "local_encryptor_data"; "Results"
 */
rule ZtraceWeb_Suite
{
    meta:
        family      = "ZTrace Web Stealer (ZeroTrace Panel)"
        description = "ZTrace Web Stealer (ZeroTrace Panel) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "securePa$$word123"    // default panel credential hardcoded in BOTH stub (login calls
        $a2 = "http://51.38.196.118:8080"    // default C2 panel endpoint in stub/main.go continuewithme() L
        $a3 = "ZeroTrace Panel"    // panel HTML templates branding (login/home/index/checker)

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule ZtraceWeb_Suite_Support
{
    meta:
        family      = "ZTrace Web Stealer (ZeroTrace Panel)"
        description = "ZTrace Web Stealer (ZeroTrace Panel) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "continuewithme"    // stub/main.go L592 function holding C2 URL; README documents 
        $a2 = "ZeroTraceDevOfficial"    // actor Telegram channel in README
        $a3 = {08 01 12 20}    // yandexSignature constant in yandex_decrypt.go L27 (Yandex br
        $a4 = "local_encryptor_data"    // SQLite meta key queried by yandex_decrypt.go
        $a5 = "Results"    // victim-side staging folder next to EXE + random 16-char zip 

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
