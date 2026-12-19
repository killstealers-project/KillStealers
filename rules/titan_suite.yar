/*
 * TitanStealer — YARA rule suite v1.0
 * Family : TitanStealer
 * Lineages covered:
 *   [A] Built victim payload — Mono.Cecil re-emit of the "IClrStrongName.exe"
 *       stub with per-victim config substituted into the .NET #US heap
 *       (219,648-byte build class, e.g. sha256 e0aec7cf...18a652f dead-config
 *       build and 66c0964b...7ff68fa7 clipper build from the kit writeups).
 *   [B] Stealer stub template — the pre-compiled C# .NET Framework 4.x stub
 *       embedded in the builder as ManifestResource
 *       "TITAN_Stealer.Resources.resources" and impersonating the legitimate
 *       System.Runtime.InteropServices.IClrStrongName interface
 *       (sha256 5b2875f1cb248ea66d1f6362c88c21a2855eed562c2ce59622cb7427e741c364).
 *   [C] Builder — VB.NET WinForms "TITAN Stealer (Free)" v1.5.0.0 panel/builder
 *       (sha256 e97823736f203d635a044b6e14a727f35f87969e693621387b680acaddf696b9,
 *       ConfuserEx2-wrapped; 46f8aed18dc9d7c660cd29cc5a4053eddb73f458544471ad4e4dba917ead2c4f
 *       unpacked), carries the decoy "198-Protector-V2" TypeDef watermark.
 *   [D] Clipper module — 9 bundled crypto-address regex literals; the builder
 *       substitutes attacker wallet addresses into the BTC/ETH/DASH slots.
 *
 * Author  : Malware Analysis Agent (KillStealers pipeline)
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: ZAI extractor kit, GLM-authored)
 * Validation: TP verified against the real kit artifacts (stub/IClrStrongName
 *   sha256 5b2875f1..., builder_embedded_stub.bin sha256 5b2875f1...,
 *   IClrStrongName_Unpacked sha256 21232cce...); FP spot-checked against the
 *   cross-family corpus (aesthetic/octalyn/phantom/raven/unix + KillStealers
 *   fixtures) — zero hits (see docs/families/TitanStealer.md §7).
 *
 * Notes on the source kit (ZAI_Extractors - Stealers_only / Titan_Extractor_Work):
 *   - Ported/adapted from the kit's titan_stealer.yar (TITAN_Stealer_Built_Payload,
 *     TITAN_Stealer_Authorship_Only) plus rules re-derived from the stage
 *     transcripts (01_pe_recon .. 18_stub_in_builder) and the two analysis
 *     writeups (TitanStealer_analysis.md, analysis_report (1).md), all
 *     authored by GLM-5.x in the ZAI extractor kit.
 *   - All wide-string literals were byte-verified against the real stub
 *     artifact (UTF-16LE in the #US heap; ASCII "ONAUTO" bytes appear
 *     incidentally in sqlite3/e_sqlite3 native libs, so family markers are
 *     wide-only by design).
 *   - The "198-Protector-V2" watermark is a BUILDER-ONLY decoy: the real
 *     protector is ConfuserEx2 (confirms ConfuserEx2Unpacker on both builder
 *     and stub). The decoy is NOT present in the stub or built payloads
 *     (verified across all 6 kit reference files). Packer-level rules for
 *     the decoy live in rules/generic/protector_198.yar; this suite carries
 *     the family-attributed builder rule.
 */

import "pe"
import "dotnet"

/* ------------------------------------------------------------------ */
/* Helper: a managed PE (MZ guard + CLR data directory + dotnet flag). */
/* ------------------------------------------------------------------ */
private rule TITANSTEALER_Is_Managed_PE
{
    condition:
        uint16(0) == 0x5A4D and          // PE guard on every PE-targeting rule
        pe.is_pe and
        pe.data_directories[14].virtual_address != 0 and
        dotnet.is_dotnet
}

/* ------------------------------------------------------------------ */
/* Helper: TITAN branding — report template / RT_VERSION authorship     */
/* strings ("TITAN Stealer", author Telegram t.me/titanadminsecure).    */
/* These survive ConfuserEx2 wrapping because the Win32 RT_VERSION      */
/* resource is not encrypted by the protector.                          */
/* ------------------------------------------------------------------ */
private rule TITANSTEALER_Has_Branding
{
    strings:
        $brand_template = "TITAN Stealer" wide          // #US report template (wide=1 in stub)
        $brand_product  = "TITAN Stealer (Free)" wide  // builder RT_VERSION ProductName
        $brand_author   = "titanadminsecure" wide      // author Telegram handle in report template
        $brand_tm       = "t.me/titanadminsecure" wide
        $brand_copyright = "Copyright Titan Admin" wide // builder RT_VERSION LegalCopyright
    condition:
        TITANSTEALER_Is_Managed_PE and 1 of ($brand_*)
}

/* ------------------------------------------------------------------ */
/* [A] Built victim payload — the kit's TITAN_Stealer_Built_Payload     */
/* ported to house style. Builder-unique template strings in the #US    */
/* heap + stealer categories + theft indicators + the analysis-tool     */
/* process blocklist the builder bakes into every build.                */
/* Fires on: built payloads, the raw/embedded stub, unpacked builders    */
/* (which embed the stub as a resource).                                 */
/* ------------------------------------------------------------------ */
rule TITANSTEALER_Built_Payload
{
    meta:
        family      = "TitanStealer"
        description = "Builder-output .NET payload: authorship + config-slot template markers + stealer categories + theft indicators + anti-analysis blocklist (ported from kit titan_stealer.yar TITAN_Stealer_Built_Payload)"
        weight      = 5
        confidence = "high"
        reference   = "e0aec7cff6ad2bdacfe1c395b17a251570d6133a95df4154610a5473718a652f"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // ---- Config-slot template markers (UTF-16LE #US literals; wide-only:
        //      bare ASCII "ONAUTO" occurs in sqlite3/e_sqlite3 native blobs) ----
        $cfg_client_tag   = "[ CLIENT TAG ]" wide     // report header label, #US off 0xe10/0xe0f
        $cfg_startup_name = "[ STARTUP NAME ]" wide   // persistence name label, #US off 0xeb2/0xe93
        $cfg_onclip       = "ONCLIP" wide             // clipboard-monitoring toggle (template keeps both)
        $cfg_offclip      = "OFFCLIP" wide            // selected per builder checkbox in built payloads
        $cfg_onauto       = "ONAUTO" wide             // auto-start toggle pair
        $cfg_offauto      = "OFFAUTO" wide
        // ---- Stealer category labels (exfil report sections) ----
        $cat_passwords = "Passwords:" wide
        $cat_cookies   = "Cookies:" wide
        $cat_cards     = "Credit Cards:" wide
        $cat_autofills = "AutoFills:" wide
        $cat_wallets   = "Wallets:" wide
        $cat_files     = "Files:" wide
        $cat_av        = "Antivirus products:" wide
        $cat_ext       = "Extensions" wide            // browser-extension (wallet) theft section
        // ---- Supporting theft indicators (shared across .NET stealers:
        //      supporting evidence only, never sufficient) ----
        $sup_enc_key   = "encrypted_key" wide         // Chromium Local State key field
        $sup_dpapi     = "dQw4w9WgXcQ:" wide          // Chromium DPAPI prefix
        $sup_telegram  = "Messengers/Telegram/" wide  // tdata session theft
        $sup_tdata     = "tdata" wide
        $sup_ssfn      = "*ssfn*" wide                // Steam machine-auth token glob
        $sup_wallet    = "wallet.dat" wide            // Bitcoin Core wallet glob
        $sup_beacon    = "https://ipinfo.io/json" wide // geolocation beacon
        // ---- Anti-analysis process blocklist (baked in by the builder) ----
        $anti_dnspy    = "dnspy" wide
        $anti_pebear   = "PE-bear" wide
        $anti_de4dot   = "de4dotmodded" wide
        $anti_scylla   = "Scylla" wide
        $anti_fakenet  = "Fakenet-NG" wide
        $anti_procexp  = "ProcessExplorer" wide
        $anti_softice  = "SoftICE" wide
        $anti_ilspy    = "ILSpy" wide
        $anti_dump     = "Mega Dumper" wide
        $anti_stripped = "StringDecryptor" wide
    condition:
        TITANSTEALER_Is_Managed_PE and
        TITANSTEALER_Has_Branding and
        2 of ($cfg_*) and                              // >=2 of 6 config markers
        3 of ($cat_*) and                              // >=3 of 8 category labels
        1 of ($sup_*) and                              // >=1 theft indicator
        1 of ($anti_*)                                 // >=1 analysis-tool blocklist entry
}

/* ------------------------------------------------------------------ */
/* [B] Stub template markers — "[ CLIENT IP ]" and "[ CLIENT PORT ]" are */
/* placeholder literals the builder REPLACES when emitting a payload,   */
/* so they only survive in the pre-compiled stub (embedded resource or   */
/* loose file), never in built payloads. Strongest stub-side signal.     */
/* ------------------------------------------------------------------ */
rule TITANSTEALER_Stub_Template
{
    meta:
        family      = "TitanStealer"
        description = "Pre-compiled stub template (embedded 'IClrStrongName.exe' resource): builder-replaced placeholder literals [ CLIENT IP ] / [ CLIENT PORT ] next to the config-slot labels"
        weight      = 5
        confidence = "high"
        reference   = "5b2875f1cb248ea66d1f6362c88c21a2855eed562c2ce59622cb7427e741c364"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $cfg_client_ip   = "[ CLIENT IP ]" wide       // stub #US off 0xe4e (replaced by C2 IP at build)
        $cfg_client_port = "[ CLIENT PORT ]" wide     // stub #US off 0xe2e (replaced by C2 port)
        $cfg_client_tag  = "[ CLIENT TAG ]" wide      // adjacent slot label (kept in builds)
        $cfg_startup     = "[ STARTUP NAME ]" wide    // adjacent persistence-slot label
        // stub template ships ALL toggle variants; built payloads keep one of each pair
        $cfg_onclip      = "ONCLIP" wide
        $cfg_offclip     = "OFFCLIP" wide
        // supporting theft indicators present in the stub's #US heap
        $sup_enc_key   = "encrypted_key" wide
        $sup_tdata     = "tdata" wide
        $sup_ssfn      = "*ssfn*" wide
        $sup_wallet    = "wallet.dat" wide
        $sup_telegram  = "Messengers/Telegram/" wide
    condition:
        TITANSTEALER_Is_Managed_PE and
        $cfg_client_ip and
        $cfg_client_port and
        1 of ($cfg_client_tag, $cfg_startup, $cfg_onclip, $cfg_offclip) and
        2 of ($sup_*)
}

/* ------------------------------------------------------------------ */
/* [D] Clipper regex pack — the stub bundles 9 crypto-address regexes   */
/* as plain #US literals (byte-verified against the real stub). The     */
/* exact typo/prefix pattern of this pack is builder-generated and       */
/* present in every TITAN build, clipper enabled or not.                 */
/* ------------------------------------------------------------------ */
rule TITANSTEALER_Clipper_Regex_Pack
{
    meta:
        family      = "TitanStealer"
        description = "The 9-literal clipper detection-regex pack emitted by the TITAN builder into every build (BTC/ETH/XMR/XLM/XRP/LTC/NEC/BCH/DASH); requires >=5 of 9 exact literals"
        weight      = 4
        confidence = "high"
        reference   = "5b2875f1cb248ea66d1f6362c88c21a2855eed562c2ce59622cb7427e741c364"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $re_btc  = "(?:^(bc1|[13])[a-zA-HJ-NP-Z0-9]{26,35}$)" wide  // #US off 0xb88 in stub
        $re_eth  = "(?:^0x[a-fA-F0-9]{40}$)" wide
        $re_xmr  = "(?:^4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}$)" wide
        $re_xlm  = "(?:^G[0-9a-zA-Z]{55}$)" wide
        $re_xrp  = "(?:^r[0-9a-zA-Z]{24,34}$)" wide
        $re_ltc  = "(?:^[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}$)" wide
        $re_nec  = "(?:^A[0-9a-zA-Z]{33}$)" wide
        $re_bch  = "^((bitcoincash:)?(q|p)[a-z0-9]{41})" wide
        $re_dash = "(?:^X[1-9A-HJ-NP-Za-km-z]{33}$)" wide
    condition:
        TITANSTEALER_Is_Managed_PE and
        5 of ($re_*)
}

/* ------------------------------------------------------------------ */
/* [B] Stub naming trick — the stub's .NET module is literally named    */
/* "IClrStrongName.exe" to impersonate the undocumented mscoree          */
/* interface System.Runtime.InteropServices.IClrStrongName. Module      */
/* name is ASCII in the #Strings heap; also wide in the stub RT_VERSION. */
/* Mono.Cecil re-emission preserves it into built payloads.              */
/* ------------------------------------------------------------------ */
rule TITANSTEALER_Stub_Module_Name
{
    meta:
        family      = "TitanStealer"
        description = "Stealer assembly whose module is named IClrStrongName(.exe) impersonating the legitimate CLR strong-name interface, combined with stealer support literals"
        weight      = 4
        confidence = "high"
        reference   = "5b2875f1cb248ea66d1f6362c88c21a2855eed562c2ce59622cb7427e741c364"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $mod_name   = "IClrStrongName.exe" wide ascii  // Module table name, #Strings (ascii=1 in stub) + RT_VERSION (wide)
        $iface_ref  = "IClrStrongName" wide            // #Strings/RT_VERSION occurrences
        $sup1 = "encrypted_key" wide                   // Chromium Local State key
        $sup2 = "tdata" wide                           // Telegram session dir
        $sup3 = "*ssfn*" wide                          // Steam auth token glob
        $sup4 = "wallet.dat" wide
        $sup5 = "Messengers/Telegram/" wide
        $sup6 = "NetworkStream" ascii                  // #Strings: TCP exfil via System.Net.Sockets
        $sup7 = "AesManaged" ascii                     // #Strings: config/crypto use of AES
    condition:
        TITANSTEALER_Is_Managed_PE and
        1 of ($mod_name, $iface_ref) and
        2 of ($sup*)
}

/* ------------------------------------------------------------------ */
/* [C] Builder panel — VB.NET WinForms builder ("TITAN Stealer (Free)") */
/* method/resource names from the #Strings heap of the unpacked         */
/* builder (HWID licensing, stub loader, icon injection, TCP receiver). */
/* Wrapped builders hide these inside the encrypted blob; authorship     */
/* rule + ConfuserEx2 unpacker chain recovers them.                      */
/* ------------------------------------------------------------------ */
rule TITANSTEALER_Builder_Panel
{
    meta:
        family      = "TitanStealer"
        description = "TITAN builder (VB.NET WinForms panel): HWID check, Mono.Cecil stub rewriting, UpdateResource icon injection, ReceiveZipFile C2 listener, Guna2 UI"
        weight      = 5
        confidence = "high"
        reference   = "46f8aed18dc9d7c660cd29cc5a4053eddb73f458544471ad4e4dba917ead2c4f"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // #Strings heap identifiers of the unpacked builder (16_builder_analysis /
        // 18_stub_in_builder transcripts)
        $bld_hwid     = "PerformHWIDCheck" ascii       // PerformHWIDCheckAsync licensing check
        $bld_ziprecv  = "ReceiveZipFile" ascii        // builder-as-C2 TCP ZIP receiver
        $bld_inject   = "InjectIcon" ascii            // UpdateResource-based icon injector
        $bld_getstub  = "get_IClrStrongName" ascii    // property getter loading the embedded stub
        $bld_res      = "TITAN_Stealer.Resources.resources" ascii // stub carrier resource
        $bld_guna     = "Guna.UI2.WinForms" ascii      // commercial WinForms UI library
        $bld_mono     = "SaveMetadata" ascii           // Mono.Cecil re-emit of the configured stub
        $bld_updres   = "BeginUpdateResource" ascii    // Win32 UpdateResource icon swap
        $bld_ns       = "TITAN_Stealer.BlurBehind" ascii // acrylic-blur helper namespace
        // RT_VERSION strings of the builder (survive ConfuserEx2 wrapping)
        $ver_product  = "TITAN Stealer (Free)" wide
        $ver_copyright = "Copyright Titan Admin" wide
        $ver_desc     = "TITAN Stealer" wide
    condition:
        TITANSTEALER_Is_Managed_PE and
        4 of ($bld_*) and
        1 of ($ver_*)
}

/* ------------------------------------------------------------------ */
/* [C] Builder decoy watermark — TypeDef "198-Protector-V2" + the        */
/* CustomAttribute SerString blob "198 Protector V2" are decoy marks in  */
/* the builder ONLY (absent from stub/built payloads per kit            */
/* verification across all 6 reference files). Real protector:          */
/* ConfuserEx2. Family attribution requires a supporting indicator.      */
/* ------------------------------------------------------------------ */
rule TITANSTEALER_Builder_Decoy_Watermark
{
    meta:
        family      = "TitanStealer"
        description = "Builder-only '198-Protector-V2' decoy watermark (TypeDef name / CustomAttribute blob) with protector-infrastructure or TITAN-branding support"
        weight      = 3
        confidence = "medium"
        reference   = "e97823736f203d635a044b6e14a727f35f87969e693621387b680acaddf696b9"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $typedef_198  = "198-Protector-V2" ascii       // TypeDef row 12 name in #Strings
        // CustomAttribute blob: prolog 0x0001 + SerString len 0x10 +
        // "198 Protector V2" + terminator/pad (05_raw_metadata CA row 1)
        $ca_blob      = { 01 00 10 31 39 38 20 50 72 6f 74 65 63 74 6f 72 20 56 32 00 00 }
        $decoy_file   = "What_A_Fucking_Joke_Am_I_Right" ascii // .NET File-table payload name
        $lzma_decoder = "LzmaDecoder" ascii           // bundled 7-Zip LZMA SDK class
        $lzma_bittree = "BitTreeDecoder" ascii
        $lzma_outwin  = "OutWindow" ascii
        $brand_wide   = "TITAN Stealer" wide
        $brand_ascii  = "TITAN Stealer" ascii
    condition:
        TITANSTEALER_Is_Managed_PE and
        1 of ($typedef_198, $ca_blob) and
        1 of ($decoy_file, $lzma_decoder, $lzma_bittree, $lzma_outwin, $brand_wide, $brand_ascii)
}

/* ------------------------------------------------------------------ */
/* [A/C] Loose authorship marker — any TITAN-branded string in a         */
/* managed PE. Catches the ConfuserEx2-wrapped builder whose #US/#Strings */
/* heaps are encrypted but whose Win32 RT_VERSION resource is not.      */
/* Ported from kit TITAN_Stealer_Authorship_Only (reweighted: branding   */
/* constants are family-unique).                                        */
/* ------------------------------------------------------------------ */
rule TITANSTEALER_Authorship_Marker
{
    meta:
        family      = "TitanStealer"
        description = "Loose authorship: any TITAN-branded string (report template, Telegram author handle, RT_VERSION product strings) in a managed PE"
        weight      = 4
        confidence = "medium"
        reference   = "e97823736f203d635a044b6e14a727f35f87969e693621387b680acaddf696b9"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $brand_template  = "TITAN Stealer" wide
        $brand_product   = "TITAN Stealer (Free)" wide
        $brand_author    = "titanadminsecure" wide
        $brand_tm        = "t.me/titanadminsecure" wide
        $brand_copyright = "Copyright Titan Admin" wide
        $brand_developed = "Developed by https://t.me/titanadminsecure" wide
    condition:
        TITANSTEALER_Is_Managed_PE and
        1 of ($brand_*)
}

/* ------------------------------------------------------------------ */
/* [A] Anti-analysis blocklist — the builder bakes a 60+-entry           */
/* analysis-tool process list into every build. The list is shared       */
/* copy-paste across "free" .NET stealer builders, so this is a          */
/* supporting rule: it requires the typo'd entries that travel with the  */
/* TITAN copy of the list.                                              */
/* ------------------------------------------------------------------ */
rule TITANSTEALER_AntiAnalysis_Blocklist
{
    meta:
        family      = "TitanStealer"
        description = "Builder-baked analysis-tool process blocklist (>=8 of 14 wide literals incl. the typo'd 'disk pluse' / 'httpdebbugerui' entries that travel with the TITAN copy of the shared list)"
        weight      = 2
        confidence = "medium"
        reference   = "5b2875f1cb248ea66d1f6362c88c21a2855eed562c2ce59622cb7427e741c364"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $t01 = "dnspy" wide
        $t02 = "PE-bear" wide
        $t03 = "de4dotmodded" wide
        $t04 = "Scylla" wide
        $t05 = "Fakenet-NG" wide
        $t06 = "ProcessExplorer" wide
        $t07 = "SoftICE" wide
        $t08 = "Mega Dumper" wide
        $t09 = "StringDecryptor" wide
        $t10 = "disk pluse" wide               // typo'd entry, verbatim from the blocklist
        $t11 = "httpdebbugerui" wide           // typo'd entry, verbatim
        $t12 = "simpleassembly" wide
        $t13 = "exeinfope" wide
        $t14 = "codecracker" wide
    condition:
        TITANSTEALER_Is_Managed_PE and
        8 of ($t*)
}

/* ------------------------------------------------------------------ */
/* [A] Exfil report pack — the "[<hostname>].zip" archive naming, the   */
/* ]-[ separator and the exfil file names of the report ZIP the stub    */
/* streams to the builder over TCP.                                    */
/* ------------------------------------------------------------------ */
rule TITANSTEALER_Exfil_Report_Pack
{
    meta:
        family      = "TitanStealer"
        description = "Exfiltration archive/report file-name pack: '].zip' host-zip naming, ']-[' separator, per-category exfil file names (>=4 of 6)"
        weight      = 2
        confidence = "medium"
        reference   = "5b2875f1cb248ea66d1f6362c88c21a2855eed562c2ce59622cb7427e741c364"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $x1 = "].zip" wide                        // "[<hostname>].zip" exfil archive name (stub #US off 0x207)
        $x2 = "]-[" wide                          // adjacent separator literal
        $x3 = "Password.txt" wide                 // exfil report file (builder run GUID region)
        $x4 = "Messengers/Discord Tokens.txt" wide
        $x5 = "Wallets/" wide                     // wallet exfil directory
        $x6 = "Browser Data/Cookies_" wide        // browser exfil sub-path (14_find_clipper)
    condition:
        TITANSTEALER_Is_Managed_PE and
        $x1 and
        3 of ($x2, $x3, $x4, $x5, $x6)
}
