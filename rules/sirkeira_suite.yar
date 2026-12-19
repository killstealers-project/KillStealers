/*
 * Sirkeira Stealer (SK-Builder) — YARA rule suite v1.0
 * Family : Sirkeira Stealer (SK-Builder)
 * Lineages covered:
 *   Language: Python 3.11 (PyQt5 builder; payload optionally PyInstaller --onefile); components: builder, stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule Sirkeira_Suite
{
    meta:
        family      = "Sirkeira Stealer (SK-Builder)"
        description = "Sirkeira Stealer (SK-Builder) identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "CirqueiraAmaOEstadoDeSaoPaulo"    // webhook XOR key, default arg of de_webhook / Tools.protect_w
        $a2 = "https://github.com/CirqueiraDev | @CirqueiraDev"    // Discord embed footer.text in both builder validation and pay
        $a3 = "Sirkeira Stealer"    // stub malware_name (skstealer.py:29) + both READMEs

    condition:
        ($a1 or $a2 or $a3)
}
rule Sirkeira_Suite_Support
{
    meta:
        family      = "Sirkeira Stealer (SK-Builder)"
        description = "Sirkeira Stealer (SK-Builder) supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "c=marshal.loads(b)"    // loader template line present in EVERY builder-produced .py/.
        $a2 = "CirqueiraLover"    // generated payload class name
        $a3 = "We got him >:D"    // random exfil message list in send_discord
        $a4 = "de_webhook"    // CirqueiraLover static method name
        $a5 = "disk_conn"    // sqlite3 backup idiom local var used 9x in stub browser steal

    condition:
        2 of them
}
