/*
 * Generic native packer signatures (rules/generic/)
 * KillStealers stage 3: "what protection is on this binary?"
 *
 * Sources / attribution:
 *   - UPX, PECompact: curated from the packers' own on-disk artifacts
 *     (UPX section naming and $Info banner; PECompact marker string).
 *   - ASPack, MPRESS, MEW, RLPack, Enigma: adapted from
 *     ditekshen/detection yara/indicator_packed.yar (BSD-2-Clause,
 *     (c) 2021 ditekSHen - https://github.com/ditekshen/detection),
 *     rewritten into KillStealers conventions and tightened.
 *
 * TLP: CLEAR
 * Note: these rules answer the *packer* layer only. Family rules live
 * in rules/*.yar and are scored separately (stage 5).
 */

import "pe"

/* ------------------------------------------------------------------ */
/* UPX - the classic. Sections UPX0/UPX1(/UPX2) + the UPX! magic and    */
/* the $Info banner UPX leaves in the rich of packed binaries.         */
/* Mapped unpacker: tools/UPX-Unpacker.exe (or real `upx -d`).         */
/* ------------------------------------------------------------------ */
rule UPX
{
    meta:
        kind        = "packer"
        packer      = "UPX"
        confidence  = "high"
        reference   = "https://github.com/upx/upx"
        note        = "real UPX stubs import only LoadLibraryA/GetProcAddress/VirtualProtect/ExitProcess and often share one imphash across families (see SalatStealer_UPX_Imphash_Cluster)"
        author      = "KillStealers project (curated)"
    strings:
        $upx_magic  = "UPX!" ascii
        $info_banner = "$Info: This file is packed with the UPX executable packer http://upx.sf.net $" ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.number_of_sections >= 2 and
        pe.sections[0].name == "UPX0" and
        pe.sections[1].name == "UPX1" and
        (
            // "UPX!" magic near the entry stub ...
            $upx_magic or
            // ... or the $Info banner in the DOS-stub/rich region
            $info_banner
        )
}

/* ------------------------------------------------------------------ */
/* ASPack - .aspack section name (adapted from ditekshen/detection).   */
/* ------------------------------------------------------------------ */
rule ASPack
{
    meta:
        kind        = "packer"
        packer      = "ASPack"
        confidence  = "high"
        reference   = "https://github.com/ditekshen/detection"
        source      = "adapted from INDICATOR_EXE_Packed_ASPack (BSD-2-Clause, (c) 2021 ditekSHen)"
        author      = "KillStealers project"
    condition:
        uint16(0) == 0x5A4D and
        for any i in (0 .. pe.number_of_sections - 1) : (
            pe.sections[i].name == ".aspack"
        )
}

/* ------------------------------------------------------------------ */
/* PECompact - marker string + typical section layout.                 */
/* ------------------------------------------------------------------ */
rule PECompact
{
    meta:
        kind        = "packer"
        packer      = "PECompact"
        confidence  = "high"
        reference   = "https://bitsum.com/"
        author      = "KillStealers project (curated)"
    strings:
        $marker = "PECompact2" ascii wide
        $sig    = { 50 45 43 6F 6D 70 61 63 74 }   // "PECompact"
    condition:
        uint16(0) == 0x5A4D and 1 of them
}

/* ------------------------------------------------------------------ */
/* MPRESS - .MPRESS1/.MPRESS2 sections (adapted from ditekshen).      */
/* ------------------------------------------------------------------ */
rule MPRESS
{
    meta:
        kind        = "packer"
        packer      = "MPRESS"
        confidence  = "high"
        source      = "adapted from INDICATOR_EXE_Packed_MPress (BSD-2-Clause, (c) 2021 ditekSHen)"
        author      = "KillStealers project"
    condition:
        uint16(0) == 0x5A4D and
        for any i in (0 .. pe.number_of_sections - 1) : (
            pe.sections[i].name == ".MPRESS1" or
            pe.sections[i].name == ".MPRESS2"
        )
}

/* ------------------------------------------------------------------ */
/* Enigma - .enigma0..3 sections (adapted from ditekshen).             */
/* ------------------------------------------------------------------ */
rule Enigma
{
    meta:
        kind        = "packer"
        packer      = "Enigma Protector"
        confidence  = "high"
        source      = "adapted from INDICATOR_EXE_Packed_Enigma (BSD-2-Clause, (c) 2021 ditekSHen)"
        author      = "KillStealers project"
    condition:
        uint16(0) == 0x5A4D and
        for any i in (0 .. pe.number_of_sections - 1) : (
            pe.sections[i].name == ".enigma0" or
            pe.sections[i].name == ".enigma1" or
            pe.sections[i].name == ".enigma2" or
            pe.sections[i].name == ".enigma3"
        )
}

/* ------------------------------------------------------------------ */
/* MEW - MEW section name (adapted from ditekshen).                    */
/* ------------------------------------------------------------------ */
rule MEW
{
    meta:
        kind        = "packer"
        packer      = "MEW"
        confidence  = "medium"
        source      = "adapted from INDICATOR_EXE_Packed_MEW (BSD-2-Clause, (c) 2021 ditekSHen)"
        author      = "KillStealers project"
    condition:
        uint16(0) == 0x5A4D and
        for any i in (0 .. pe.number_of_sections - 1) : (
            pe.sections[i].name == "MEW"
        )
}

/* ------------------------------------------------------------------ */
/* RLPack - .RLPack section (adapted from ditekshen).                  */
/* ------------------------------------------------------------------ */
rule RLPack
{
    meta:
        kind        = "packer"
        packer      = "RLPack"
        confidence  = "medium"
        source      = "adapted from INDICATOR_EXE_Packed_RLPack (BSD-2-Clause, (c) 2021 ditekSHen)"
        author      = "KillStealers project"
    condition:
        uint16(0) == 0x5A4D and
        for any i in (0 .. pe.number_of_sections - 1) : (
            pe.sections[i].name == ".RLPack"
        )
}
