/*
 * Gremlin Stealer — YARA rule suite v1.0
 * Family : Gremlin Stealer
 * Lineages covered:
 *   Language: native PE32 i386 dialog builder (FASM-style, Mars Stealer lineage by @LLCPPC_REVERSE) + PHP gate/panel; generated stub Gremlin_build.exe.llcppc (masquerades as CefSharp.BrowsersSubprocess.exe); components: builder, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "4c 4c 43 50 50 43"; "CefSharp.BrowsersSubprocess"
 */
rule GremlinStealer_Suite
{
    meta:
        family      = "Gremlin Stealer"
        description = "Gremlin Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "GREMLIN STEALER | BUILDER (@LLCPPC_REVERSE)" wide    // Gremlin_Builder.exe resource @0x47006 dialog title
        $a2 = "GENERATE BUILD GREMLIN STEALER" wide    // Gremlin_Builder.exe @0x4712e button caption
        $a3 = "Address to the gate (ex.: http://127.0.0.1/i.php): " wide    // Gremlin_Builder.exe @0x47092 dialog label

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3)
}
rule GremlinStealer_Suite_Support
{
    meta:
        family      = "Gremlin Stealer"
        description = "Gremlin Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Gremlin (LLCPPC)"    // i.php:66 panel <title>
        $a2 = "Gremlin_build.exe.llcppc"    // manual.txt:4 generated stub filename
        $a3 = {4c 4c 43 50 50 43}    // PE section name 'LLCPPC' (both sections of builder; also stu
        $a4 = "CefSharp.BrowsersSubprocess"    // builder template version-info @0x437ef (stub masquerade)
        $a5 = "request_log.txt"    // i.php:4 gate debug log

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
