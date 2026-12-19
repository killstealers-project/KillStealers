/*
 * Kudeta Token Grabber — YARA rule suite v1.0
 * Family : Kudeta Token Grabber
 * Lineages covered:
 *   Language: C# / .NET Framework (Metro WinForms builder; CodeDom in-memory compiled stub); components: builder
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "mfa\.[\w-]{84}"
 */
rule Kudeta_Suite
{
    meta:
        family      = "Kudeta Token Grabber"
        description = "Kudeta Token Grabber identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "GrabberBuilderCODE"    // stub namespace token; in builder resource + #Strings of ever
        $a2 = "K.T.G | Kudeta Token Grabber" wide    // builder Form1.Text (UTF-16 #US)

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2)
}
rule Kudeta_Suite_Support
{
    meta:
        family      = "Kudeta Token Grabber"
        description = "Kudeta Token Grabber supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "%INSERT_WEBHOOK%"    // stub template placeholder in stringSource resource
        $a2 = "Discord Token Grabber"    // HKCU Run persistence value name in StartUp()
        $a3 = "https://ip4.seeip.org"    // stub IP service
        $a4 = "Compiling Tokengrabber.." wide    // builder status label
        $a5 = "The Kudeta"    // EULA text in managed resource entry 1
        $a6 = "mfa\\.[\\w-]{84}"    // MFA token regex in stub Grab()

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
