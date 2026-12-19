/*
 * BLX Stealer — YARA rule suite v1.0
 * Family : BLX Stealer
 * Lineages covered:
 *   Language: Python 3.12 compiled with Nuitka (native), custom LLCPPC packer (PE32 x86 single-section); components: builder, stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "LLCPPC"; "yeah it was ME ALL ALONG NYE NYE"; "NUITKA_PACKAGE_certifi"
 */
rule BlxStealer_Suite
{
    meta:
        family      = "BLX Stealer"
        description = "BLX Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "<b>BLX Stealer | New Victim</b>"    // TG report template in Nuitka constants blob
        $a2 = "http://94.154.34.249/tgproxy/"    // TG proxy base in stub constants (IOC)

    condition:
        ($a1 or $a2)
}
rule BlxStealer_Suite_Support
{
    meta:
        family      = "BLX Stealer"
        description = "BLX Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "LLCPPC"    // PE section name (single custom section) + 'BLLCPPC' section-
        $a2 = "yeah it was ME ALL ALONG NYE NYE"    // taunt constant in AES/DPAPI decrypt module
        $a3 = "/tgproxy/1186869425/track"    // execution tracking URL
        $a4 = "yorsan program bitti toz ol"    // Turkish taunt in stub
        $a5 = "LLC7P7PC"    // gate handshake (server sends; stub replies CP7P7CLL)
        $a6 = "BLX STEALER by LLCPPC"    // gate TG captions
        $a7 = "13355861278849698"    // standalone numeric constant near cookie handling
        $a8 = "NUITKA_PACKAGE_certifi"    // Nuitka compile marker

    condition:
        2 of them
}
