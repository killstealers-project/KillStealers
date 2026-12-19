/*
 * Mercurial Grabber — YARA rule suite v1.0
 * Family : Mercurial Grabber
 * Lineages covered:
 *   Language: .NET Framework C# (WinForms+Bunifu builder; CodeDom-compiled console stubs); components: builder
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "%INSERT_WEBHOOK%"; "ip4.seeip.org"
 */
rule Mercurial_Suite
{
    meta:
        family      = "Mercurial Grabber"
        description = "Mercurial Grabber identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "Mercurial Grabber | github.com/nightfallgt/mercurial-grabber"    // webhook embed footer, stub_source.cs:1802,1807,1812,1817,182
        $a2 = "https://i.imgur.com/vgxBhmx.png"    // fixed webhook avatar_url on every exfil embed, stub_source.c
        $a3 = "discord.gg/e8Qy8JKbUK"    // operator Discord server: readme.txt + builder About (#US 0x3
        $a4 = "%CHECKBOX8%"    // feature splice marker in stub Main() ('Grab IP')

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4)
}
rule Mercurial_Suite_Support
{
    meta:
        family      = "Mercurial Grabber"
        description = "Mercurial Grabber supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "%CHECK_REGISTRY%"    // anti-VM splice marker in stub Main()
        $a2 = "%HIDE_CONSOLE%"    // console-hide splice marker
        $a3 = "%INSERT_WEBHOOK%"    // webhook placeholder, builder #US 0x315e98 + stub_source.cs:9
        $a4 = "ip4.seeip.org"    // stub GetIP endpoint, stub_source.cs:1203

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
