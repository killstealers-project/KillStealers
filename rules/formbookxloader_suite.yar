import "pe"
import "math"

/*
 * FormBook/XLoader — YARA rule suite v1.0
 * Family : FormBook (form-grabbing infostealer MaaS since 2016; rebranded
 *   XLoader in 2020; the 8.x generation is the current one - Zscaler
 *   ThreatLabz documents v8.7, egg-based function obfuscation since 8.1)
 * Forms covered by this round's corpus (2020-2023 delivery chain):
 *   1. the NATIVE CORE ENVELOPE - the classic self-decrypting one-section
 *      payload: single .text section with uniform 8.00 entropy across every
 *      block, zero imports, a 512-byte all-zero overlay, and the unpacked-
 *      core config patterns (JPCERTCC MalConfScan anchors) provably absent
 *      from the bytes. Byte-verified on the 2022-12 dropped core
 *      (sha256 d0b843d4…426f5f2a, 189 440 B).
 *   2. the DELPHI INSTALLER - the 2020 corpus delivery (sha256 b721bab0…
 *      1ffe99): Delphi RTL dropper whose FormBook core is split across a
 *      run of fake bitmap resources of constant size (35 x 5 660 B,
 *      IDs 264-298, contiguous, chunk entropies ~7.3).
 * The ConfuserEx .NET dropper stage of the 2022 chain is handled by the
 *   repo's generic layer (rules/generic + unpacker mapping), deliberately
 *   not by this family suite.
 * Rule derived by fresh static analysis of the 2020-2023 corpus plus the
 *   public follow-on anchors (JPCERTCC MalConfScan / tildedennis for the
 *   unpacked-core config code shapes; Zscaler ThreatLabz for the 8.x
 *   network protocol); see docs/families/FormBookXLoader.md).
 * Author  : KillStealers v0.3.4 analysis agent
 * Date    : 2026-12-17
 * TLP     : AMBER (sample provenance: the jstrosch/malware-samples and
 *   darama22/Cybersight-Security public research corpora; no live malware
 *   redistributed in this repo)
 * Validation: envelope identification fires on the dropped core (score
 *   6/6 in the extractor); installer identification fires on the 2020
 *   delivery (Delphi cluster + 35-chunk train); 0 fires on the repo's own
 *   corpus (extractors + tools + fixtures) and the negative corpus
 *   (AgentTesla theZoo build, .NET chain stages, clean binaries).
 */

private rule FormBookUnpackedCoreAnchors
{
    meta:
        family      = "FormBookXLoader"
        description = "JPCERTCC MalConfScan config-location anchors for UNPACKED FormBook cores - present only after the envelope self-decrypts (used as the negative proof on envelopes, and as identification on dumped cores)"

    strings:
        // public anchors, adapted from JPCERTCC/MalConfScan (utils/formbookscan.py)
        // under its upstream license - see docs/RULES_SOURCES.md
        $cfgpat  = { 83 C4 0C 6A 14 E8 ?? ?? ?? ?? 83 C0 02 50 8D ?? ?? 51 E8 }
        $strpat  = { 6A 00 50 C6 85 ?? ?? ?? ?? 00 E8 ?? ?? ?? ?? 83 C4 0C 68 ?? ?? 00 00 E8 }
        $hashpat = { 68 ?? ?? 00 00 8D ?? ?? ?? 00 00 E8 }

    condition:
        uint16(0) == 0x5A4D and $cfgpat and $strpat and $hashpat
}

private rule FormBookEnvelope
{
    meta:
        family      = "FormBookXLoader"
        description = "the classic FormBook one-section core envelope, structural traits all byte-verified on the 2022-12 corpus core"

    condition:
        // PE32 i386 native, single section, no imports, no .NET
        uint16(0) == 0x5A4D and
        pe.machine == pe.MACHINE_I386 and
        pe.number_of_sections == 1 and
        pe.number_of_imports == 0 and
        // the whole section is encrypted: uniform high entropy
        math.entropy(pe.sections[0].raw_data_offset, pe.sections[0].raw_data_size) >= 7.3 and
        // the 512-byte all-zero overlay (rounded file padding of the envelope)
        pe.overlay.size >= 128 and pe.overlay.size <= 2048 and
        uint32(pe.overlay.offset) == 0 and
        // and the unpacked-core config patterns are absent from the bytes
        not FormBookUnpackedCoreAnchors
}

private rule FormBookInstaller
{
    meta:
        family      = "FormBookXLoader"
        description = "the Delphi installer delivery form: Delphi RTL cluster + resource-API cluster + the constant-size fake-bitmap chunk train"

    strings:
        $delphi1 = "SOFTWARE\\Borland\\Delphi\\RTL"
        $delphi2 = "Software\\Borland\\Delphi\\Locales"
        $delphi3 = "This program must be run under Win32"
        $resapi1 = "EnumResourceNamesA"
        $resapi2 = "SizeofResource"
        $resapi3 = "LockResource"
        $resapi4 = "FindResourceA"
        $resapi5 = "LoadResource"
        // the constant-size chunk train of the corpus build: the resource
        // data-entry size field 0x161C (5 660 B) repeats across the 35-entry
        // run in .rsrc (IDs 264-298, contiguous 0x161C spacing)
        $chunksz = { 1C 16 00 00 }

    condition:
        uint16(0) == 0x5A4D and
        2 of ($delphi*) and
        4 of ($resapi*) and
        #chunksz >= 30
}

rule FormBookXLoader_Suite
{
    meta:
        family      = "FormBookXLoader"
        description = "FormBook/XLoader native core envelope (one-section uniform-entropy, zero-import, zero-overlay self-decrypting stub) or Delphi installer chunk-train delivery form"
        weight      = 3
        confidence = "high"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.4 analysis agent"
        tlp         = "amber"

    condition:
        uint16(0) == 0x5A4D and (FormBookEnvelope or FormBookInstaller)
}

rule FormBookXLoader_Suite_Support
{
    meta:
        family      = "FormBookXLoader"
        description = "FormBook/XLoader supporting markers - unpacked-core public anchors and 8.x-generation published constants; combine with context"
        weight      = 1
        confidence = "low"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.4 analysis agent"
        tlp         = "amber"

    strings:
        // unpacked-core public anchors (JPCERTCC MalConfScan / tildedennis)
        $cfg1 = { 83 C4 0C 6A 14 E8 }
        $cfg2 = { 6A 00 50 C6 85 }
        // the 8.x-generation magics and published scheme constants
        // (Zscaler ThreatLabz: XLNG packet/command magic, PKT2 beacon prefix)
        $xlng = "XLNG"
        $pkt2 = "PKT2"
        // the .NET dropper chain stage marker (generic ConfuserEx; context only)
        $confex = "ConfusedByAttribute"

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
