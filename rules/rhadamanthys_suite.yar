/*
 * Rhadamanthys — YARA rule suite v1.0
 * Family : Rhadamanthys (C++ MaaS stealer sold since September 2022;
 *   Hidden Bee-lineage custom executable formats; OLLVM/Q3VM-era
 *   obfuscation; ecosystem hit by the May 2025 Operation Endgame wave;
 *   v0.9.x generation current since 2025, "RHAD security" /
 *   "Mythical Origin Labs" branding)
 * Lineages covered: the multi-stage chain's statically verifiable forms.
 *   The C2 configuration (!RHY-keyed since the family's beginning,
 *   0xBEEF-marked in 0.9.2) is assembled at runtime through the FS block
 *   scatter -> XOR-LFSR package (poly 0xB400) -> XS modules -> core RC4
 *   decrypt chain and never appears as data in shipped bytes — proven
 *   across this round's corpus. The rules therefore anchor on:
 *     1. the Stage-2 core's config-parser code: the '!RHY' dword
 *        (0x59485221) as a cmp immediate (81 BD disp32), byte-verified at
 *        two sites in the corpus core + one in the unpacked shellcode;
 *     2. the raw XS custom-executable module magic ('XS' + the PE
 *        optional-header magic as nt_magic — the Hidden Bee lineage),
 *        byte-verified at file+0 of the corpus XS dump;
 *     3. the Stage-1 native impostor build: the ASCII-safe encoded
 *        string table — three 74..82-byte literals from the corpus
 *        build's 272 KB table at +0x1000 (template-stable per kit
 *        generation; verified against this build, cross-build
 *        verification pending further samples) — plus the Stage-2
 *        string-crypt constant 0x3779E9B from the public v0.5-era
 *        decoder (16-byte key, 4 mix-rounds, then XOR).
 * Rule derived by fresh static analysis of the 2023-generation corpus
 *   (AutoIt chain 34b129b8…: wrapper, Stage-1 impostor build c75e2333…,
 *   XS module dump 9ffe353d…, core .pe 5e52e460…, core shellcode
 *   5502c0fe…, mapped-image dump f11eb84b…; see
 *   docs/families/Rhadamanthys.md).
 * Author  : KillStealers v0.3.3 analysis agent
 * Date    : 2026-12-17
 * TLP     : AMBER (kit/sample provenance: public research corpus; no
 *   live malware redistributed in this repo)
 * Cross-family lineage note: a single 0x3779E9B constant or a single
 *   encoded-string literal is NOT family-exclusive and lives only in
 *   the supporting rule (combine with context). The '!RHY' cmp sites
 *   and the file-offset-0 XS header identify alone.
 */
rule Rhadamanthys_Suite
{
    meta:
        family      = "Rhadamanthys"
        description = "Rhadamanthys identification: the !RHY config-parser cmp code (core/dump forms), the XS custom-executable module header at file offset 0 (raw module dumps), or the Stage-1 impostor build's encoded string-table literals (+ the 0x3779E9B string-crypt constant)"
        weight      = 3
        confidence = "high"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.3 analysis agent"
        tlp         = "amber"

    strings:
        // ---- Stage-2 core: config-parser code (byte-verified: corpus core x2
        //      strict sites; the junk-mixed shellcode dump carries a shifted
        //      2-byte window — hence the [2-4] jump) ----
        $rhy1   = { 81 BD [2-4] 21 52 48 59 }         // cmp dword [ebp-x], '!RHY' — config validation, core+0x6c5c / +0x762b
        $rhy2   = { 81 3D [2-4] 21 52 48 59 }         // cmp dword [addr], '!RHY' — alternative mem form
        $crypt  = { 9B 9E 77 03 }                     // 0x3779E9B: the v0.5-era Stage-2 string-crypt constant (corpus core+0x4019)
        // ---- raw XS custom-executable module (Hidden Bee lineage) ----
        $xs     = { 58 53 ( 0B 01 | 0B 02 ) }         // 'XS' magic + PE optional-header magic as nt_magic (corpus XS dump, file+0)
        // ---- Stage-1 native impostor build: encoded string-table literals
        //      (corpus build +0x1018 / +0x10a0 / +0x4a0; identical at -0x400 in
        //      the mapped-image dump) ----
        $enc1   = { 61 20 6C 20 6B 5F 74 39 59 72 79 2E 66 20 76 73 5F 53 33 5F 50 5F 5A 2E 51 67 53 5F 55 5F 57 5F 63 20 64 2E 57 2E 32 5F 4A 5C 2E 58 2E 41 2E 57 2E 54 3A 20 77 20 76 72 6E 20 53 20 75 20 6C 2E 69 20 57 5F 4C 57 52 3E 5F 64 }
        $enc2   = { 7D 5F 68 39 20 58 2E 54 29 2E 71 30 2E 7A 5F 76 20 67 2E 5A 31 5A 2E 68 2E 5A 20 4C 79 2E 38 2E 4B 7D 2E 69 5F 56 20 72 4F 5F 5A 20 59 46 5F 44 20 72 39 20 4E 4D 75 0A 5F 41 2E 45 3E 36 2E 70 56 4E 2C 2E 72 7D 2E 56 20 42 2E 6B 2E 59 5E 71 2E 59 }
        $enc3   = { 64 5F 76 5F 65 7B 2E 4F 6A 2E 72 7A 20 67 2E 39 37 2E 66 20 78 2E 52 5F 6C 5F 6F 2E 4B 20 61 5F 76 20 66 2E 4D 2E 46 6C 5F 53 2D 6F 2E 41 2E 35 2E 66 2E 52 2E 66 5B 5F 4D 2E 66 26 20 47 56 20 7A 2E 39 2E 73 67 6A 2E 79 5F 78 46 20 67 2E 35 }

    condition:
        $rhy1 or $rhy2 or
        ($xs at 0) or
        3 of ($enc*) or
        ( $crypt and 1 of ($enc*) )
}
rule Rhadamanthys_Suite_Support
{
    meta:
        family      = "Rhadamanthys"
        description = "Rhadamanthys supporting markers - combine with context; single lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.3 analysis agent"
        tlp         = "amber"

    strings:
        $crypt = { 9B 9E 77 03 }      // the 0x3779E9B string-crypt constant alone
        $enc1  = { 61 20 6C 20 6B 5F 74 39 59 72 79 2E 66 20 76 73 5F 53 33 5F 50 5F 5A 2E 51 67 53 5F 55 5F 57 5F 63 20 64 2E 57 2E 32 5F 4A 5C 2E 58 2E 41 2E 57 2E 54 3A 20 77 20 76 72 6E 20 53 20 75 20 6C 2E 69 20 57 5F 4C 57 52 3E 5F 64 }   // one encoded-string literal alone

    condition:
        uint16(0) == 0x5A4D and 1 of them
}
