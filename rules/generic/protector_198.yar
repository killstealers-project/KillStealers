/*
 * "198-Protector-V2" .NET protector signature (rules/generic/)
 *
 * Ported from the ZAI extractor kit's 198_protector_v2.yar (Titan_Extractor_Work,
 * "Titan Stealer Analysis" package), authored by GLM-5.x in the ZAI extractor
 * kit, rewritten into KillStealers generic-rule conventions.
 *
 * IMPORTANT (carried over from the kit's own correction):
 *   "198 Protector V2" is NOT a real protector name. The TypeDef
 *   "198-Protector-V2" and the matching "198 Protector V2" CustomAttribute
 *   are decoy watermarks baked into the TITAN Stealer builder to mislead
 *   static analysts. The real protector on both the builder and the stub
 *   is ConfuserEx2 (confirmed by ConfuserEx2Unpacker; constants-encryption
 *   seed 0x82098CDA, 785,436-byte encrypted blob, LZMA-compressed payload).
 *   The decoy survives in builder samples only - the stub and built
 *   payloads do NOT carry it (verified against all 6 kit reference files).
 *   See also rules/titan_suite.yar (TITANSTEALER_Builder_Decoy_Watermark)
 *   for the family-attributed variant of this signature.
 *
 * TLP: AMBER (kit source/binary provenance: ZAI extractor kit, GLM-authored)
 */

import "pe"
import "dotnet"

private rule KS_198_IS_DOTNET
{
    condition:
        // managed PE: MZ guard + non-zero CLR runtime header directory (index 14)
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.data_directories[14].virtual_address != 0 and
        dotnet.is_dotnet
}

/* ------------------------------------------------------------------ */
/* Strong rule - the protector watermark (TypeDef name or the literal   */
/* CustomAttribute SerString blob) plus at least one supporting          */
/* indicator of the protector's runtime infrastructure (bundled 7-Zip     */
/* LZMA SDK decoder classes, the File-table decoy name, or the           */
/* Decrypt/Decompress/Resolve loader method names).                      */
/* ------------------------------------------------------------------ */
rule Protector_198_Watermark_Strong
{
    meta:
        kind        = "protector"
        packer      = "198-Protector-V2 decoy watermark (real protection: ConfuserEx2)"
        description = ".NET assembly carrying the '198-Protector-V2' TypeDef name or the '198 Protector V2' CustomAttribute blob, plus protector-infrastructure support (LZMA SDK classes, File-table decoy name, Decrypt/Decompress/Resolve loaders)"
        weight      = 4
        confidence = "high"
        reference   = "e97823736f203d635a044b6e14a727f35f87969e693621387b680acaddf696b9"
        note        = "builder-side decoy of the TITAN Stealer kit; treat any hit as TITAN builder-adjacent and confirm with the family suite"
        source      = "ported from the ZAI extractor kit's 198_protector_v2.yar (_198_Protector_V2_Strong), GLM-5.x authored"
        author      = "KillStealers project"
        date        = "2026-12-15"
        tlp         = "amber"
    strings:
        // #Strings heap entry: the TypeDef is literally named "198-Protector-V2"
        $typedef_name = "198-Protector-V2" ascii
        // CustomAttribute value blob (applied to the Module):
        //   01 00       = CustomAttribute prolog (0x0001)
        //   10          = SerString length 0x10 (16)
        //   "198 Protector V2" (16 ASCII bytes)
        //   00 00       = SerString terminator + 4-byte-alignment pad
        $ca_blob = { 01 00 10 31 39 38 20 50 72 6f 74 65 63 74 6f 72 20 56 32 00 00 }
        // supporting: File-table decoy name of the encrypted payload "assembly"
        $decoy_file = "What_A_Fucking_Joke_Am_I_Right" ascii
        // supporting: bundled 7-Zip LZMA SDK class names (also seen in other
        // ConfuserEx-derivative / 7-Zip-SDK consumers - supporting evidence only)
        $lzma_class    = "LzmaDecoder" ascii
        $bittree       = "BitTreeDecoder" ascii
        $range_decoder = "BitDecoder" ascii
        $out_window    = "OutWindow" ascii
        $decoder2      = "Decoder2" ascii
        // supporting: protector loader method names
        $method_decrypt   = "Decrypt" ascii
        $method_decompress = "Decompress" ascii
        $method_resolve    = "Resolve" ascii
    condition:
        KS_198_IS_DOTNET and
        1 of ($typedef_name, $ca_blob) and
        1 of ($decoy_file, $lzma_class, $bittree, $range_decoder, $out_window, $decoder2,
              $method_decrypt, $method_decompress, $method_resolve)
}

/* ------------------------------------------------------------------ */
/* Loose rule - any single strong watermark indicator, no support       */
/* required. Catches trivial variants that rename the TypeDef but keep   */
/* the watermark string.                                                */
/* ------------------------------------------------------------------ */
rule Protector_198_Watermark_Loose
{
    meta:
        kind        = "protector"
        packer      = "198-Protector-V2 decoy watermark (real protection: ConfuserEx2)"
        description = "Any bare '198 Protector V2' watermark indicator (TypeDef name, CustomAttribute blob, or plain string) inside a managed PE"
        weight      = 2
        confidence = "medium"
        reference   = "e97823736f203d635a044b6e14a727f35f87969e693621387b680acaddf696b9"
        note        = "hunting rule; verify hits before attributing - the watermark is a decoy planted by the TITAN Stealer builder"
        source      = "ported from the ZAI extractor kit's 198_protector_v2.yar (_198_Protector_V2_Loose), GLM-5.x authored"
        author      = "KillStealers project"
        date        = "2026-12-15"
        tlp         = "amber"
    strings:
        $typedef_name   = "198-Protector-V2" ascii
        $ca_blob        = { 01 00 10 31 39 38 20 50 72 6f 74 65 63 74 6f 72 20 56 32 00 00 }
        $ca_string_only = "198 Protector V2" ascii
    condition:
        KS_198_IS_DOTNET and
        1 of ($typedef_name, $ca_blob, $ca_string_only)
}
