/*
 * Berserk Grabber — YARA rule suite v1.0
 * Family : Berserk Grabber
 * Lineages covered:
 *   Language: Python (builder customtkinter GUI; victim PyInstaller onefile); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "cG93ZXJzaGVsbC5leGUgU2V0LU1wUHJlZmVyZW5j"; "Mimar5513R"; "__CONFIG__"; "blackListedHWIDS"
 */
rule BerserkGrabber_Suite
{
    meta:
        family      = "Berserk Grabber"
        description = "Berserk Grabber identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Berserk-Logged-"    // exfil zip name prefix f'Berserk-Logged-{username}.zip' in %L

    condition:
        $a1
}
rule BerserkGrabber_Suite_Support
{
    meta:
        family      = "Berserk Grabber"
        description = "Berserk Grabber supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "cG93ZXJzaGVsbC5leGUgU2V0LU1wUHJlZmVyZW5jZS"    // base64 prefix of embedded Defender-disable powershell (928 b
        $a2 = "Mimar5513R"    // runtime injection.js fetch URL github repo path
        $a3 = "dd_setup.txt"    // anti-spam timestamp file in %TEMP%
        $a4 = "updated_dictionary"    // builder config staging dict (builder.pyw x10)
        $a5 = "Berserk Grabber Builder"    // builder window title
        $a6 = "__CONFIG__"    // config dict marker (33 refs in stub, 2 in builder)
        $a7 = "blackListedHWIDS"    // anti-VM hwid blacklist attribute (contents are shared skid l
        $a8 = "BenzoXdev/Berserk-Grabber"    // self-updater repo url in tools/update.py

    condition:
        2 of them
}
