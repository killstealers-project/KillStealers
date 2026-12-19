/*
 * Go toolchain obfuscation heuristics (rules/generic/)
 *
 * Stealer relevance: Go-based stealers (SalatStealer/WEB_RAT lineage,
 * their MOLAX rebuilds) are frequently shipped through `garble`
 * (symbol/name obfuscation) or `gobfuscate` (older, heavier renaming).
 * Both strip or mangle the runtime symbol surface that normally makes
 * Go binaries easy to fingerprint.
 *
 * Attribution:
 *   - Gobfuscate byte patterns adapted from Neo23x0/signature-base
 *     yara/gen_gobfuscate.yar (Detection Rule License 1.1, original
 *     authors James Quinn, Paul Hager - https://github.com/Neo23x0/signature-base).
 *   - Garble heuristic: curated from garble's documented behavior
 *     (https://github.com/burrowers/garble: obfuscated names, stripped
 *     buildinfo flags).
 *
 * TLP: CLEAR
 */

import "pe"

/* ------------------------------------------------------------------ */
/* Garble - Go buildinfo/pclntab present, but the usual runtime        */
/* symbol names are gone. Hunt rule: expect false positives on        */
/* tiny or heavily stripped (go build -ldflags "-s -w") binaries;      */
/* verify with a family rule before dispatch.                          */
/* ------------------------------------------------------------------ */
rule Garble
{
    meta:
        kind        = "obfuscator"
        packer      = "garble (Go obfuscator)"
        confidence  = "low"
        reference   = "https://github.com/burrowers/garble"
        note        = "heuristic: Go markers present + runtime symbol names absent; verify before action"
        author      = "KillStealers project (curated)"
    strings:
        $buildinf = "\xff Go buildinf:" ascii
        // pclntab magic, go 1.20+
        $pclntab = { F1 FF FF FF 00 00 }
        // runtime symbols every un-garbled Go binary carries
        $rt1 = "runtime.gopanic" ascii
        $rt2 = "runtime.goexit" ascii
        $rt3 = "main.main" ascii
        $rt4 = "go:buildid" ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize < 40MB and
        $buildinf and $pclntab and
        none of ($rt*)
}

/* ------------------------------------------------------------------ */
/* Gobfuscate - decoder-loop byte patterns (adapted from               */
/* signature-base SUSP_GObfuscate_May21, DRL 1.1).                    */
/* ------------------------------------------------------------------ */
rule Gobfuscate
{
    meta:
        kind        = "obfuscator"
        packer      = "gobfuscate"
        confidence  = "medium"
        reference   = "https://github.com/unixpickle/gobfuscate"
        source      = "adapted from SUSP_GObfuscate_May21 (Detection Rule License 1.1, (c) James Quinn, Paul Hager / Neo23x0/signature-base)"
        author      = "KillStealers project"
    strings:
        $s1 = { 0F B6 ?? ?? ?? 0F B6 ?? ?? ?? 31 D? [0-1] 88 ?? ?? ?? 48 FF C? 48 83 F? ?? 7C E6 48 }
        $s2 = { 0F B6 ?? ?? ?? 31 DA 88 ?? ?? ?? 40 83 ?? ?? 7D 09 0F B6 }
    condition:
        filesize < 50MB and any of them
}
