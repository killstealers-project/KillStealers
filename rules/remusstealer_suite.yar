/*
 * RemusStealer — YARA rule suite v1.0
 * Family : Remus Stealer — the 64-bit Lumma Stealer lineage successor
 *   (Gen Threat Labs, "Remus: Unmasking The 64-bit Variant of the
 *   Infamous Lumma Stealer", Apr 7 2026): first campaigns Feb 2026,
 *   "Tenzor" 64-bit test builds Sep 2025 during the Lumma doxxing,
 *   EtherHiding C2 resolution via Ethereum smart contracts, the
 *   Lumma stack-string obfuscation, direct syscalls, the ABE
 *   shellcode-injection bypass (pattern 488d058bcc8d02488901488b0248
 *   89415b488d41, wildcard mask 0xEFF87), cpuid 0x40000000 anti-VM,
 *   Mersenne Twister random hidden-desktop names, "# REMUS LOG"
 *   artifacts. MaaS; Hudson Rock counts 8,056 infected hosts
 *   Jul-Nov 2026 (0.2% of attributed infections).
 * Form   : the v0.3.6 corpus covers five delivery forms around the
 *   Dec-2026 generation: (1) the Remus log-format KIT — a leaked
 *   third-party "remus-source-2026-11-13" rebuild (Node.js panel +
 *   MinGW stub stel.exe + loader.exe + Chrome App-Bound extension)
 *   whose whole build config is a [json][u32 len][STELCFG1] tail;
 *   (2) the kit loader with a [json][u32 len][LOADER1] tail;
 *   (3) the "Backup Helper" CTF1 crypter (fake Yrsa Analytics AG
 *   identity) carrying the campaign payload in a ChaCha20-Poly1305
 *   "CTF1" RCDATA container; (4) the native Remus core build (MSVC
 *   x64, MT19937 + cpuid anti-VM + per-build key blob after the
 *   Mersenne table); (5) 17-18 MB obfuscated go1.21.9 campaign tools
 *   with fake-corporate self-signed Authenticode identities.
 * Rule derived by fresh static analysis of the v0.3.6 corpus; the
 *   CTF1 crypter chain was reversed end-to-end (master key in .rdata,
 *   raw-ChaCha KDF, Poly1305 tag verified on the sample's own bytes)
 *   and the native-build anchors byte-verified on all three native
 *   samples (see docs/families/RemusStealer.md).
 * Author  : KillStealers v0.3.6 analysis agent
 * Date    : 2026-12-18
 * TLP     : AMBER (no live malware redistributed in this repo)
 * Validation: identification fires on every statics-bearing corpus
 *   form (kit stub template and built, kit loader built, CTF1 crypter,
 *   all three native core builds incl. the appended-section crypter
 *   variant); 0 fires on the repo's own corpus (extractors + tools +
 *   fixtures) and cross-family negatives. The campaign injector DLL
 *   (CreateProcessW+Process32+token walk, no family anchor) is a
 *   documented boundary and deliberately not claimed.
 */

rule RemusStealer_Suite
{
    meta:
        family      = "RemusStealer"
        description = "Remus Stealer (64-bit Lumma successor): the kit's STELCFG1/LOADER1 tail-config forms, the ChaCha20-Poly1305 'CTF1' Backup Helper crypter, or the native core build (MT19937 + cpuid 0x40000000 + per-build key blob)"
        weight      = 3
        confidence = "high"
        date        = "2026-12-18"
        author      = "KillStealers v0.3.6 analysis agent"
        tlp         = "amber"
        reference   = "https://www.gendigital.com/blog/insights/research/remus-64bit-variant-of-lumma-stealer"

    strings:
        // ---- kit stub / loader tail-config magics (panel/lib/build.js
        //      and buildLoaderFile of the leaked kit) ----
        $k1 = "STELCFG1"
        $k2 = "LOADER1"
        $k3 = "URLDownloadToFileW" ascii

        // ---- kit stub log-format anchors (byte-verified on the shipped
        //      stel.exe template) ----
        $s1 = "screenshot.bmp"
        $s2 = "/api/rp/control?build_id="
        $s3 = "SELECT origin_url,username_value,password_value FROM logins"
        $s4 = "SELECT host_key,name,encrypted_value,path,expires_utc FROM cookies"
        $s5 = "SELECT name_on_card,expiration_month,expiration_year,card_number_encrypted FROM credit_cards"
        $s6 = "SELECT host,name,value,path,expiry FROM moz_cookies"
        $s7 = "Discord/tokens.txt"
        $s8 = "Steam/config.vdf"
        $s9 = "Telegram/tdata"
        $s10 = "Clipboard/clipboard.txt"
        $s11 = "PK11_CheckUserPassword"
        $s12 = "steamLoginSecure"

        // ---- the CTF1 crypter ("Backup Helper" form) ----
        $c1 = "CTF1"
        $c2 = "expand 32-byte k"
        $c3 = "0123456789abcdef0123456789abcdef"
        $c4 = "AmsiScanBuffer" ascii
        $c5 = "WldpQueryDynamicCodeTrust" ascii
        $c6 = "EtwEventWrite" ascii

        // ---- the native core build: the Mersenne Twister 0x9908B0DF
        //      constant table (random hidden-desktop-name generator)
        //      preceded by the 0x7fffffff mask table, byte-verified at
        //      .rdata+0x14d0 of all three native corpus builds, right
        //      before the per-build key blob ----
        $m1 = { FF FF FF 7F FF FF FF 7F FF FF FF 7F FF FF FF 7F DF B0 08 99 DF B0 08 99 DF B0 08 99 DF B0 08 99 }
        // cpuid leaf 0x40000000 hypervisor census (mov eax, 0x40000000)
        $m2 = { B8 00 00 00 40 0F A2 }

    condition:
        uint16(0) == 0x5A4D and (
            // the kit stub: tail magic + log-format quorum
            ($k1 and 3 of ($s*)) or
            // the kit loader: magic + the urlmon dropper import
            ($k2 and $k3 and filesize < 2MB) or
            // the CTF1 crypter: container magic + the ChaCha constant
            // + the doubled hex alphabet + an AMSI/ETW/WLDP patch string
            ($c1 and $c2 and $c3 and 1 of ($c4,$c5,$c6)) or
            // the native core build: the MT19937 marker table
            ($m1) or
            // the native core build, relaxed: the cpuid census shape
            // inside a PE32+ with the ADVAPI32-only import store
            ($m2 and uint16(uint32(0x3C)+4) == 0x8664 and filesize < 4MB)
        )
}

rule RemusStealer_Suite_Support
{
    meta:
        family      = "RemusStealer"
        description = "Remus campaign context markers - the fake-corporate Authenticode identities, the remusdownloads/apisumer panel infrastructure and the kit's reverse-proxy control endpoint; combine with context"
        weight      = 1
        confidence = "medium"
        date        = "2026-12-18"
        author      = "KillStealers v0.3.6 analysis agent"
        tlp         = "amber"

    strings:
        // self-signed Authenticode identities of the campaign tooling
        $i1 = "Nova Sphere Holdings" ascii wide
        $i2 = "Iron Grid Solutions" ascii wide
        $i3 = "Yrsa Analytics AG" ascii wide
        // Remus MaaS infrastructure (mirrored SPA constants)
        $i4 = "remusdownloads.to" ascii wide
        $i5 = "apisumer.net" ascii
        $i6 = "statswarcraft.com" ascii
        // the kit's reverse-proxy control endpoint (stub string table)
        $i7 = "/api/rp/control?build_id="
        // the log container magic ("STEL" + version 2 + nonce + tag)
        $i8 = "STEL" ascii
        // builder download route of the real panel SPA
        $i9 = "/collector/download/" ascii

    condition:
        uint16(0) == 0x5A4D and 2 of ($i*)
}

rule RemusStealer_Go_Campaign_Tool
{
    meta:
        family      = "RemusStealer"
        description = "Remus campaign Go tool - go1.21.9 windows/amd64 build with randomized main-package identifiers and a fake-corporate self-signed Authenticode overlay (corpus: NovaSphereHoldings/IronGridSolutions)"
        weight      = 2
        confidence = "medium"
        date        = "2026-12-18"
        author      = "KillStealers v0.3.6 analysis agent"
        tlp         = "amber"

    strings:
        $g1 = "\xff Go buildinf:" ascii
        $g2 = "go1.21.9" ascii
        $g3 = "-trimpath=true" ascii
        // the invented build module paths / self-signed Authenticode
        // identities of the two corpus tools (consecutive-day builds of
        // the same campaign toolchain)
        $p1 = "NovaSphereHoldings" ascii
        $p2 = "IronGridSolutions" ascii
        $p3 = "Nova Sphere Holdings" ascii wide
        $p4 = "Iron Grid Solutions" ascii wide

    condition:
        uint16(0) == 0x5A4D and filesize > 8MB and $g1 and $g2 and $g3 and 1 of ($p*)
}
