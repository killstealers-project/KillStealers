/*
 * Installer / joiner / embedded-runtime signatures (rules/generic/)
 *
 * Stealer relevance: first-stage droppers are very often PyInstaller
 * onefile bundles (e.g. SalatStealer stage A carrying a ChaCha20 stage),
 * NSIS or Inno Setup installers carrying the actual stealer. Knowing
 * the *wrapper* changes how you extract, even when no unpacker mapping
 * exists yet.
 *
 * Sources: curated from the installers' own on-disk artifacts
 * (PyInstaller MEI magic + bootloader strings; NSIS/Inno Setup banner
 * strings and section tells).
 *
 * TLP: CLEAR
 */

import "pe"

/* ------------------------------------------------------------------ */
/* PyInstaller onefile bootstrap: MEI cookie + bootloader strings.      */
/* ------------------------------------------------------------------ */
rule PyInstaller
{
    meta:
        kind        = "installer"
        packer      = "PyInstaller"
        confidence  = "high"
        reference   = "https://pyinstaller.org/"
        note        = "extract with pyinstxtractor; then decompile .pyc"
        author      = "KillStealers project (curated)"
    strings:
        $mei    = "MEI\x0c\x0b\x0a\x0b\x0e" ascii
        $boot   = "Could not load PyInstaller's embedded PKG archive" ascii
        $pyi    = "pyi-" ascii
        $pyver  = /python3\d{1,2}\.dll/ ascii
    condition:
        uint16(0) == 0x5A4D and $mei and 1 of ($boot, $pyi, $pyver)
}

/* ------------------------------------------------------------------ */
/* Nullsoft NSIS installer.                                            */
/* ------------------------------------------------------------------ */
rule NSIS
{
    meta:
        kind        = "installer"
        packer      = "NSIS"
        confidence  = "high"
        reference   = "https://nsis.sourceforge.io/"
        author      = "KillStealers project (curated)"
    strings:
        $nullsoft = "Nullsoft" ascii wide
        $nsis     = "Nullsoft Install System" ascii wide
        $badge    = "NSIS_Error" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

/* ------------------------------------------------------------------ */
/* Inno Setup installer.                                               */
/* ------------------------------------------------------------------ */
rule InnoSetup
{
    meta:
        kind        = "installer"
        packer      = "Inno Setup"
        confidence  = "high"
        reference   = "https://jrsoftware.org/isinfo.php"
        author      = "KillStealers project (curated)"
    strings:
        $s1 = "Inno Setup" ascii wide
        $s2 = "InnoSetupVersion" ascii
        $s3 = "jrsoftware.org" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}
