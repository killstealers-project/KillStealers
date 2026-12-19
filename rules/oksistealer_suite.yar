/*
 * OksiStealer — YARA rule suite v1.0
 * Family : Oksi Stealer (low-profile Russian-market infostealer; the
 *   campaign's own C2 path is ".../oski/" on the "de4mon" panel - corpus
 *   gate "de4mon-p4nel.site/oski/", upload endpoint "%s/main.php",
 *   ru-RU Accept-Language, build token "1BEF0A57BE110FD467A")
 * Form   : native MSVC C++ core (July-2020 generation). Every config
 *   string (300+) is base64 + RC4; the key is an embedded plaintext
 *   C-string (corpus "056139954853430408") and a single decryptor fills a
 *   global config-pointer table through the repeated motif
 *   push <str> ; call decrypt ; add esp,4 ; mov [slot], eax.
 *   The corpus also ships the campaign's delivery/wrapper forms: an
 *   IExpress SFX (deliberately corrupted CAB header), a VB6 crypter
 *   (MSVBVM60 + CryptDeriveKey), a Getrix-virtualizer .NET form
 *   (Getrix.VM/Opcodes runtime + ATM-themed forms) and an obfuscated
 *   .NET "YoutubeDesktop"/RangeManag application (Noesis.Javascript +
 *   Google OAuth/YouTube gdata).
 * Rule derived by fresh static analysis of the v0.3.5 corpus (5 unique
 *   samples); the RC4 chain byte-verified by decrypting 311/312 config
 *   strings on the core's own bytes (see docs/families/OksiStealer.md).
 * Author  : KillStealers v0.3.5 analysis agent
 * Date    : 2026-12-17
 * TLP     : AMBER (no live malware redistributed in this repo)
 * Validation: identification fires on the native core; 0 fires on the
 *   repo's own corpus (extractors + tools + fixtures) and cross-family
 *   negatives. The wrapper forms (VB6 crypter, IExpress SFX) are shared
 *   campaign tooling without an Oksi-specific static anchor and are
 *   deliberately not claimed - documented boundaries.
 */
rule OksiStealer_Suite
{
    meta:
        family      = "OksiStealer"
        description = "Oksi Stealer native core: the base64+RC4 config chain - the config-table init motif (push str; call decrypt; add esp,4; mov [slot],eax repeated dozens of times) with the compiler's signed-modulo RC4 KSA idiom, or the brute-force-verifiable b64 corpus shape"
        weight      = 3
        confidence = "high"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.5 analysis agent"
        tlp         = "amber"

    strings:
        // ---- config-table init motif (byte-verified, 100+ occurrences in
        //      the corpus core): push imm32 ; call rel32 ; add esp,4 ;
        //      mov dword [imm32], eax ----
        $cfginit = { 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 A3 ?? ?? ?? ?? }

        // ---- the RC4 KSA's signed-modulo-256 compiler idiom from the
        //      corpus decryptor, byte-verified at .text+0x21e7f:
        //      and edx,0x800000ff ; jns+8 ; dec edx ; or edx,0xffffff00 ;
        //      inc edx ----
        $rc4mod  = { 81 E2 ?? ?? ?? ?? 79 08 4A 81 CA ?? ?? ?? ?? 42 }

        // ---- the decryptor's KSA S[i]=i loop shape, byte-verified:
        //      mov [ebp+ecx*4+disp32], edx ; ... ; cmp [ebp-0x40c],0x100 ----
        $ksa     = { 89 94 8D ?? ?? ?? ?? 81 BD ?? ?? ?? ?? 00 01 00 00 }

    condition:
        uint16(0) == 0x5A4D and
        // the config-table init census + the RC4 KSA material
        (#cfginit > 40 and $rc4mod) or
        (#cfginit > 20 and $rc4mod and $ksa)
}
rule OksiStealer_Suite_Support
{
    meta:
        family      = "OksiStealer"
        description = "Oksi campaign supporting markers - the Getrix virtualizer .NET form, the obfuscated YoutubeDesktop/RangeManag .NET application and the shared VB6/IExpress wrapper lineage; combine with context"
        weight      = 1
        confidence = "low"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.5 analysis agent"
        tlp         = "amber"

    strings:
        // ---- the Getrix code-virtualizer .NET form (corpus 03c7d0b8…) ----
        $gx1 = "Getrix"
        $gx2 = "VirtualMachine"
        $gx3 = "frmATMLogin"
        $gx4 = "frmCentralBank"
        $gx5 = "InternalsVisibleToAttribu"
        // ---- the obfuscated .NET application form (corpus 6e41fff4…) ----
        $yt1 = "YoutubeDesktop"
        $yt2 = "Noesis.Javascript"
        $yt3 = "gdata.youtube.com"
        // ---- shared campaign wrapper lineage (context only - the VB6
        //      crypter and the IExpress packager also wrap other
        //      families' payloads in the wild) ----
        $vb6 = "MSVBVM60"
        $crd = "CryptDeriveKey"
        $iex = "IExpress"

    condition:
        uint16(0) == 0x5A4D and (
            // the Getrix VM runtime with ATM-themed forms
            ($gx1 and 2 of ($gx*)) or
            // the YoutubeDesktop application lineage
            (2 of ($yt*)) or
            // wrapper lineage, never alone at this weight
            ($vb6 and $crd and $iex)
        )
}
