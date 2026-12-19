/*
 * SantaStealer (Blueline-derived, panel by 'Unix') — YARA rule suite v1.0
 * Family : SantaStealer (Blueline-derived, panel by 'Unix')
 * Lineages covered:
 *   Language: native x64 C (MinGW64, static SQLite) + Python FastAPI panel; components: builder, stub, panel
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   corpus files (see analysis report)
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 */
rule Santastealer_Suite
{
    meta:
        family      = "SantaStealer (Blueline-derived, panel by 'Unix')"
        description = "SantaStealer (Blueline-derived, panel by 'Unix') identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "t.me/SantaStealer"    // watermark in stub JSON config + panel templates
        $a2 = "3eb81cc2b6ec0658e13798532a05514210d64f0488c7e5771175f5974325bae8"    // auth token (stub .rdata 0x190098, panel EXPECTED_AUTH)
        $a3 = "@BluelineStealer"    // auth header value + panel EXPECTED_W

    condition:
        ($a1 or $a2 or $a3)
}
rule Santastealer_Suite_Support
{
    meta:
        family      = "SantaStealer (Blueline-derived, panel by 'Unix')"
        description = "SantaStealer (Blueline-derived, panel by 'Unix') supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "discord.gg/uniz"    // panel FastAPI title
        $a2 = "\"anti_cis\": false"    // module config JSON key (stub .rdata 0x192120)
        $a3 = "D:\\W\\B\\src\\build-MINGW64"    // MinGW debug build paths in stub.exe + payload1
        $a4 = "GetPayloadModuleHandle"    // loader export/name in stub .rdata

    condition:
        2 of them
}
