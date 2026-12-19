/*
 * 44CALIBER Stealer — YARA rule suite v1.0
 * Family : 44CALIBER Stealer
 * Lineages covered:
 *   Language: .NET Framework C# (source-only kit); components: stub
 *   Rule derived by fresh static analysis of the Ultimate-Stealer-Collection
 *   kit material (byte-verified anchors; see docs/families/).
 * Author  : KillStealers v0.3 analysis agents
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: Ultimate-Stealer-Collection)
 * Validation: anchors byte-verified against the family corpus
 *   cb9780fa62b4ec1d5130889fb17324d4c3d4b215ddb450ce19aa33c840baba55, 381afac993263991295f147dd3cb6b1e698a9abb2d80d384af0bd1bdbc701d91, eadd90e763701b5aa9639907f76a5f4386f0befbb99a5e24c7cfabcbce736463, 533964edabe189729079412818c39aeea508126bf2fb186383aa3348a81e20d5, d34f5ef320dacc6ef0ee2b0dc1af42d4a306ae3227b00ae96cd869555ad10dd7, f894e69e5c2cb99d433a41f5b6442b7b0e9c7884a61d97c7e1333e078a33ef3d
 *   FP cross-checked against the cross-family corpus in the v0.3 FP matrix.
 * Cross-family lineage note: the following anchors are NOT family-exclusive and appear only in the supporting rule (never identify alone): "youknowcaliber"; "Ql9.9e"; "o6806642kbM7c5"; "freegeoip.app/xml/"
 */
rule X44caliber_Suite
{
    meta:
        family      = "44CALIBER Stealer"
        description = "44CALIBER Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "44 CALIBER STEALER"    // zip comment banner in Program.cs:67; wide string in #US heap
        $a2 = "ChaosInsurgency"    // actor banner 'Maded by ChaosInsurgency | lolz.guru/thanatoph

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2)
}
rule X44caliber_Suite_Support
{
    meta:
        family      = "44CALIBER Stealer"
        description = "44CALIBER Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-15"
        author      = "KillStealers v0.3 analysis agents"
        tlp         = "amber"

    strings:
        $a1 = "youknowcaliber"    // C# namespace -> #Strings heap
        $a2 = "api.vimeworld.ru/user/name/"    // Help.cs:38 VimeAPI
        $a3 = "Ql9.9e"    // Config.cs:10 AES shared secret
        $a4 = "o6806642kbM7c5"    // AES.cs:10 Rfc2898 salt
        $a5 = "freegeoip.app/xml/"    // Help.cs:39 GeoIP
        $a6 = "48f3giiLzUxNawqSb46ZWpMMyFFsSpvepQ4dHcVH1wS4jYNteUSom1k1RU4moDERpdF9mDNfZgUzQXrtsZa2ajWA4LfTe4w"    // README.md:36 XMR donation

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
