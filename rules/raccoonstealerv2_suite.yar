/*
 * RaccoonStealerV2 — YARA rule suite v1.0
 * Family : Raccoon Stealer v2 ("Record Breaker" / "Marksman") - the
 *   C-language rewrite of the Raccoon MaaS, first seen 2022-07-03 after
 *   the v1 takedown; base64+RC4 string literals, dynamic WinAPI
 *   resolution, hardcoded initial C2 list, full feature config delivered
 *   by the C2 (per Zscaler ThreatLabz July 2022 and Sekoia June 2022).
 * Form   : the v0.3.5 corpus is four delivery forms around the same
 *   generation: a MSG_NET .NET crypter (static arrays via the FieldRVA
 *   table: [blob][16-byte RC4 key] adjacency decrypting straight to an
 *   unpacked 82 KB native build), two native crypters with unnamed
 *   high-entropy sections, and a VB6 crypter. The identification anchors
 *   are the unpacked build's marker set (feature flags, beacon format)
 *   and the MSG_NET loader's CLR shape.
 * Rule derived by fresh static analysis of the v0.3.5 corpus; the inner
 *   payload (sha256 56e5bf81da8dcea83b9b34352d67428e602ee199feaa58162de
 *   3e2eef22188c1) was unpacked cryptographically from the .NET crypter
 *   and every anchor below byte-verified on it (see
 *   docs/families/RaccoonStealerV2.md).
 * Author  : KillStealers v0.3.5 analysis agent
 * Date    : 2026-12-17
 * TLP     : AMBER (no live malware redistributed in this repo)
 * Validation: identification fires on the .NET crypter form and on
 *   unpacked native builds; 0 fires on the repo's own corpus (extractors
 *   + tools + fixtures) and cross-family negatives. The two native
 *   crypters and the VB6 crypter are packed wrappers without a
 *   Raccoon-specific static anchor and are deliberately not claimed -
 *   documented boundaries.
 */
rule RaccoonStealerV2_Suite
{
    meta:
        family      = "RaccoonStealerV2"
        description = "Raccoon Stealer v2 (Record Breaker): the unpacked-native marker set (feature flags sgnl_/tlgrm_/ews_/grbr_/dscrd_/wlts_/scrnsht_/sstmnfo_/xtntns_ + machineId=/&configId= beacon + application/x-object) or the MSG_NET .NET crypter carrying the stealer as RC4 static arrays"
        weight      = 3
        confidence = "high"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.5 analysis agent"
        tlp         = "amber"

    strings:
        // ---- feature flags of the C2-delivered config (2022-2023
        //      generations; all verified on the unpacked Nov-2023 build) ----
        $f1 = "sgnl_"
        $f2 = "tlgrm_"
        $f3 = "ews_"
        $f4 = "grbr_"
        $f5 = "dscrd_"
        $f6 = "wlts_"
        $f7 = "scrnsht_"
        $f8 = "sstmnfo_"
        $f9 = "xtntns_"

        // ---- the initial-beacon format and C2 transport markers ----
        $b1 = "machineId="
        $b2 = "&configId="
        $b3 = "application/x-object"

        // ---- the MSG_NET .NET crypter form (loader type names + the
        //      static-array container that carries the RC4 payload) ----
        $n1 = "MSG_NET"
        $n2 = "__StaticArrayInitTypeSize"
        $n3 = "RemoteObjects"

    condition:
        uint16(0) == 0x5A4D and (
            // the unpacked native marker set: a quorum of feature flags
            4 of ($f*) or
            // the beacon format with any flag
            ($b1 and $b2 and 1 of ($f*)) or
            ($b3 and 2 of ($f*)) or
            // the MSG_NET crypter shape
            (all of ($n*))
        )
}
rule RaccoonStealerV2_Suite_Support
{
    meta:
        family      = "RaccoonStealerV2"
        description = "Raccoon Stealer v2 supporting markers - the 2022-generation RC4/deobfuscation opcodes (after Sekoia's infostealer_win_raccoon_v2_rc4), the per-build named-object table shape and generic credential-theft context; combine with context"
        weight      = 1
        confidence = "low"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.5 analysis agent"
        tlp         = "amber"
        reference   = "RC4/deobfuscation opcodes adapted from SEKOIA.IO (infostealer_win_raccoon_v2_rc4, 2022-06-16, DRL 1.1)"

    strings:
        // ---- 2022-generation opcodes (adapted from SEKOIA.IO's public
        //      rule; the Nov-2023 corpus build compiles differently) ----
        $rc4_opcode = { 99 F7 7D FC 8B 45 10 0F BE 04 02 03 C1 03 F0 81 E6 ?? ?? ?? ?? 79 08 4E 81 CE ?? ?? ?? ?? 46 }
        $deobf = { 8D 4D ?? 51 50 8B CE E8 ?? ?? 00 00 8D 55 ?? A3 ?? ?? ?? ?? B9 ?? ?? ?? ?? E8 ?? ?? FF FF 57 }

        // ---- the per-build random named-object table shape (mutexes,
        //      semaphores, waitable timers, events, registry values) ----
        $mtx    = /MTX[a-z0-9]{4,12}/
        $smphr  = /SMPHR_[a-z0-9]{4,12}/
        $wtmr   = /WTMR_[a-z0-9]{4,12}/

        // ---- generic credential-theft context (never alone) ----
        $c1 = "S-1-5-18"
        $c2 = "MachineGuid"
        $c3 = "PK11SDR_Decrypt"
        $c4 = "Login Data"
        $c5 = "Network\\Cookies"

    condition:
        uint16(0) == 0x5A4D and filesize < 200KB and (
            ($rc4_opcode and #deobf > 20) or
            (#mtx > 3 and #smphr > 3 and #wtmr > 3) or
            (2 of ($c*) and ($rc4_opcode or #deobf > 10))
        )
}
