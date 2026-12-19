/*
 * .NET protector / obfuscator signatures (rules/generic/)
 *
 * Sources / attribution:
 *   - ConfuserEx lineage markers, Dotfuscator, Babel, KoiVM, Spices.Net,
 *     .NET Reactor banner: adapted from ditekshen/detection
 *     yara/indicator_packed.yar (BSD-2-Clause, (c) 2021 ditekSHen -
 *     https://github.com/ditekshen/detection), rewritten into
 *     KillStealers conventions.
 *
 * TLP: CLEAR
 */

import "pe"

private rule KS_IS_DOTNET
{
    condition:
        // non-zero CLR runtime header directory (index 14)
        uint16(0) == 0x5A4D and
        (
            (uint16(uint32(0x3C) + 0x18) == 0x10B and uint32(uint32(0x3C) + 0x18 + 96 + 112) != 0) or
            (uint16(uint32(0x3C) + 0x18) == 0x20B and uint32(uint32(0x3C) + 0x18 + 112 + 112) != 0)
        )
}

/* ------------------------------------------------------------------ */
/* ConfuserEx 1.x - the ConfusedByAttribute lineage marker, or the     */
/* plain "ConfuserEx " attribution string in older builds.             */
/* ------------------------------------------------------------------ */
rule ConfuserEx
{
    meta:
        kind        = "protector"
        packer      = "ConfuserEx"
        confidence  = "high"
        reference   = "https://github.com/yck1509/ConfuserEx"
        source      = "marker set adapted from INDICATOR_EXE_Packed_ConfuserEx (BSD-2-Clause, (c) 2021 ditekSHen)"
        author      = "KillStealers project"
    strings:
        $s1 = "ConfuserEx " ascii
        $s2 = "ConfusedByAttribute" fullword ascii
        $c1 = "Confuser.Core " ascii wide
    condition:
        uint16(0) == 0x5A4D and
        (all of ($s*) or all of ($c*))
}

/* ------------------------------------------------------------------ */
/* ConfuserEx2 / neo-ConfuserEx - the maintained forks keep the         */
/* ConfusedByAttribute lineage artifact and the ConfuserEx version     */
/* banner. This is the rule the KillStealers stage-4 demo maps to      */
/* tools/CE2-Unpacker.exe (config/unpackers.json).                      */
/* ------------------------------------------------------------------ */
rule ConfuserEx2
{
    meta:
        kind        = "protector"
        packer      = "ConfuserEx2 / neo-ConfuserEx lineage"
        confidence  = "medium"
        reference   = "https://github.com/darmado/neo-ConfuserEx"
        note        = "forks of ConfuserEx retain the ConfusedByAttribute assembly artifact; verify hits before unpacker dispatch"
        source      = "lineage marker per ditekshen/detection ConfuserEx rules (BSD-2-Clause) + fork documentation"
        author      = "KillStealers project"
    strings:
        $marker  = "ConfusedByAttribute" fullword ascii
        $banner  = "ConfuserEx " ascii
        $core2   = "Confuser.Core " ascii wide
    condition:
        uint16(0) == 0x5A4D and
        KS_IS_DOTNET and
        $marker and (1 of ($banner, $core2))
}

/* ------------------------------------------------------------------ */
/* .NET Reactor - unregistered builds carry the Eziriz banner.         */
/* Registered builds are harder; treat a hit as strong, an absence     */
/* as silence. Mapped unpacker: tools/NetReactorSlayer.exe.           */
/* ------------------------------------------------------------------ */
rule DotNetReactor
{
    meta:
        kind        = "protector"
        packer      = ".NET Reactor (Eziriz)"
        confidence  = "medium"
        reference   = "https://www.eziriz.com/"
        note        = "banner marker only appears in unregistered builds; add structural markers as you observe them"
        source      = "marker observed in ditekshen/detection (BSD-2-Clause, (c) 2021 ditekSHen)"
        author      = "KillStealers project"
    strings:
        $banner = "is protected by an unregistered version of Eziriz" wide ascii
        $eziriz = "Eziriz" wide ascii
        $reactor = ".NET Reactor" wide ascii
    condition:
        uint16(0) == 0x5A4D and KS_IS_DOTNET and $banner or ($eziriz and $reactor)
}

/* ------------------------------------------------------------------ */
/* Dotfuscator - community edition leaves the attribute behind.        */
/* ------------------------------------------------------------------ */
rule Dotfuscator
{
    meta:
        kind        = "obfuscator"
        packer      = "Dotfuscator"
        confidence  = "high"
        source      = "adapted from INDICATOR_EXE_Packed_Dotfuscator (BSD-2-Clause, (c) 2021 ditekSHen)"
        author      = "KillStealers project"
    strings:
        $s1 = "DotfuscatorAttribute" fullword ascii
    condition:
        uint16(0) == 0x5A4D and $s1
}

/* ------------------------------------------------------------------ */
/* Babel obfuscator.                                                    */
/* ------------------------------------------------------------------ */
rule BabelObfuscator
{
    meta:
        kind        = "obfuscator"
        packer      = "Babel"
        confidence  = "high"
        source      = "adapted from INDICATOR_EXE_Packed_Babel (BSD-2-Clause, (c) 2021 ditekSHen)"
        author      = "KillStealers project"
    strings:
        $s1 = "BabelObfuscatorAttribute" fullword ascii
        $m3 = "babelvm" wide
        $m4 = "smoketest" wide
    condition:
        uint16(0) == 0x5A4D and $s1 or 2 of ($m*)
}

/* ------------------------------------------------------------------ */
/* KoiVM - ConfuserEx add-on virtualizer.                               */
/* ------------------------------------------------------------------ */
rule KoiVM
{
    meta:
        kind        = "protector"
        packer      = "KoiVM / DarksVM"
        confidence  = "high"
        source      = "adapted from INDICATOR_EXE_Packed_KoiVM (BSD-2-Clause, (c) 2021 ditekSHen)"
        author      = "KillStealers project"
    strings:
        $s1 = "KoiVM v" ascii wide
        $s2 = "DarksVM " ascii wide
        $s3 = "Koi.NG" ascii wide
        $s4 = "KoiVM." ascii wide
    condition:
        uint16(0) == 0x5A4D and 1 of them
}

/* ------------------------------------------------------------------ */
/* Spices.Net obfuscator.                                               */
/* ------------------------------------------------------------------ */
rule SpicesDotNet
{
    meta:
        kind        = "obfuscator"
        packer      = "9Rays Spices.Net"
        confidence  = "high"
        source      = "adapted from INDICATOR_EXE_Packed_Spices (BSD-2-Clause, (c) 2021 ditekSHen)"
        author      = "KillStealers project"
    strings:
        $s1 = "9Rays.Net Spices.Net" ascii
        $s2 = "protected by 9Rays.Net Spices.Net Obfuscator" ascii
    condition:
        uint16(0) == 0x5A4D and 1 of them
}

/* ------------------------------------------------------------------ */
/* Generic packed/encrypted .NET tell - runtime-decrypted assemblies.   */
/* Higher FP budget: hunting rule, verify before action.                */
/* ------------------------------------------------------------------ */
rule DotNetPacked
{
    meta:
        kind        = "heuristic"
        packer      = "unknown .NET crypter/packer"
        confidence  = "low"
        note        = "Base64+reflection bootstrap typical of .NET crypters (AgentTesla-style loaders); combine with family rules"
        source      = "adapted from INDICATOR_EXE_DotNET_Encrypted (BSD-2-Clause, (c) 2021 ditekSHen)"
        author      = "KillStealers project"
    strings:
        $s1 = "FromBase64String" fullword ascii
        $s2 = "ToCharArray" fullword ascii
        $s3 = "ReadBytes" fullword ascii
        $s4 = "add_AssemblyResolve" fullword ascii
        $s5 = "MemoryStream" fullword ascii
        $s6 = "CreateDecryptor" fullword ascii
    condition:
        uint16(0) == 0x5A4D and KS_IS_DOTNET and all of them and filesize < 3MB
}
