/*
 * Hawkish-Eyes (No-Dual-Hook fork by SystemVll; orig. Hawkishx/Nolay/M4T) — YARA rule suite v1.0
 * Family : Hawkish-Eyes (No-Dual-Hook fork by SystemVll; orig. Hawkishx/Nolay/M4T)
 * Lineages covered:
 *   Language: Python 3.10 (customtkinter GUI builder; PyInstaller onefile + UPX 3.96; Py-Fuscate-style obfuscation); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "buff[3:15]"
 */
rule HawkishEyes_Suite
{
    meta:
        family      = "Hawkish-Eyes (No-Dual-Hook fork by SystemVll; orig. Hawkishx/Nolay/M4T)"
        description = "Hawkish-Eyes (No-Dual-Hook fork by SystemVll; orig. Hawkishx/Nolay/M4T) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "%_config_4888%"    // main.py:86 webhook b64 placeholder
        $a2 = "webh_secret"    // main.py:86,338,2187 json_confg key
        $a3 = "SystemVll/Hawkish-Eyes/main/inject.js"    // main.py:102 url_srdl + inject.js injection_url
        $a4 = "Hawkish Compagny"    // version.txt CompanyName (with InternalName 'Sordeal', Produc

    condition:
        ($a1 or $a2 or $a3 or $a4)
}
rule HawkishEyes_Suite_Support
{
    meta:
        family      = "Hawkish-Eyes (No-Dual-Hook fork by SystemVll; orig. Hawkishx/Nolay/M4T)"
        description = "Hawkish-Eyes (No-Dual-Hook fork by SystemVll; orig. Hawkishx/Nolay/M4T) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Hawkish Eyes - Builder"    // builder.py:80 GUI title
        $a2 = "rentry.co/shitonyourAV/raw"    // main.py:74 anti-AV regex fetch (+rh234,fcrza,qnvic)
        $a3 = "Build Some Eyes"    // builder.py:47 Discord RPC state
        $a4 = "buff[3:15]"    // main.py:247,1209,2222 chrome v10 slicing

    condition:
        2 of them
}
