/*
 * BlackCap-Grabber — YARA rule suite v1.0
 * Family : BlackCap-Grabber
 * Lineages covered:
 *   Language: Python 3.10 (PyInstaller onefile stub) + Python console builder; components: builder
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "%WEBHOOK_HERE%"
 */
rule BlackcapGrabber_Suite
{
    meta:
        family      = "BlackCap-Grabber"
        description = "BlackCap-Grabber identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "auoiwhgoawhg"    // filename= argument in zlib eval wrapper, builder.py:356; pre
        $a2 = "0x4c305D9d4CdF740FF4f2166ecF65c1DF73e93472"    // author default ETH wallet, builder.py:85
        $a3 = "login.blackcap-grabber.com:3000"    // dual-hook exfil gate, README.md:4-8; hex-encoded in stub inj

    condition:
        ($a1 or $a2 or $a3)
}
rule BlackcapGrabber_Suite_Support
{
    meta:
        family      = "BlackCap-Grabber"
        description = "BlackCap-Grabber supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "dezdmeqazl"    // builder.py:435 trailing print
        $a2 = "fcpckk"    // obfuscation.py:89 trailing print
        $a3 = "CapingTeam"    // README.md:205 team credits
        $a4 = "%WEBHOOK_HERE%"    // builder.py:288 placeholder

    condition:
        2 of them
}
