/*
 * Commercial protector flags (rules/generic/)
 *
 * KillStealers scope decision (per the project spec): VMProtect/Themida
 * are commercial protectors that this tool deliberately does NOT try to
 * unpack. These rules exist so the operator sees the protector and can
 * stop or hand the sample off - visibility only, no unpacker dispatch,
 * and config/unpackers.json intentionally carries no mapping for them.
 *
 * Attribution: section-name markers adapted from ditekshen/detection
 * yara/indicator_packed.yar (BSD-2-Clause, (c) 2021 ditekSHen -
 * https://github.com/ditekshen/detection).
 *
 * TLP: CLEAR
 */

import "pe"

rule VMProtect
{
    meta:
        kind        = "commercial-protector"
        packer      = "VMProtect"
        confidence  = "high"
        dispatch    = "none-by-design: out of KillStealers unpacking scope"
        source      = "adapted from INDICATOR_EXE_Packed_VMProtect (BSD-2-Clause, (c) 2021 ditekSHen)"
        author      = "KillStealers project"
    strings:
        $banner = "VMProtect begin" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        (
            for any i in (0 .. pe.number_of_sections - 1) :
                (pe.sections[i].name == ".vmp0" or pe.sections[i].name == ".vmp1")
            or $banner
        )
}

rule Themida
{
    meta:
        kind        = "commercial-protector"
        packer      = "Themida / WinLicense"
        confidence  = "high"
        dispatch    = "none-by-design: out of KillStealers unpacking scope"
        source      = "adapted from INDICATOR_EXE_Packed_Themida (BSD-2-Clause, (c) 2021 ditekSHen)"
        author      = "KillStealers project"
    strings:
        $s2 = "WinLic" ascii
        $s3 = "Themida" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        (
            for any i in (0 .. pe.number_of_sections - 1) :
                (pe.sections[i].name == ".themida" or pe.sections[i].name == "WinLic")
            or 1 of ($s2, $s3)
        )
}
