/*
 * StealC — YARA rule suite v1.0
 * Family : StealC (MaaS stealer, 2023–2026; v3.x builder-template stubs,
 *   MSVC-built x86/x64; ecosystem disrupted in the May 2025 Operation
 *   Endgame wave and the 2026 Microsoft/Europol/Bitsight actions)
 * Lineages covered: the v3.x builder-template stub generation (this round:
 *   the v3.6.0 kit, x86 + x64). The stub keeps NO config string in
 *   plaintext: the build name is a 27-byte space-padded anchor and every
 *   other config value (gate URL, expiry quad, bot<->panel traffic RC4 key,
 *   the ~400-slot dynamic-resolution API table and C2 protocol vocabulary)
 *   is a base64(RC4(token, value)) NUL-padded slot keyed by the embedded
 *   per-template token. Two anchor classes:
 *     1. template-constant literals — the kit patcher only rewrites
 *        name/expiry/gate URL, so the token and the slot bytes are
 *        identical in every build produced from this template (verified
 *        across the template pair + two operator test builds);
 *     2. a token-agnostic structural shape — the expiry block: five
 *        8-byte-aligned base64 slots (the dd/mm/yy/yy quad, four 4-char
 *        slots ending '=', followed by the 12-char '%d/%m/%Y' format
 *        slot), all NUL-padded to 8 bytes, which survives a template-token
 *        rotation.
 * Rule derived by fresh static analysis of the v3.6.0 kit corpus
 *   (templates 3919cddf… / ebc7e83f…, operator test builds 0a18d25e… /
 *   2a30ad4a…, all byte-verified; see docs/families/StealC.md).
 * Author  : KillStealers v0.3.3 analysis agent
 * Date    : 2026-12-17
 * TLP     : AMBER (kit provenance: operator-supplied cracked panel + a
 *   config-less test build; no live malware redistributed in this repo)
 * Validation: anchors byte-verified against the 4-file corpus —
 *   config token 'Tk0alMrJECJQRvhMor' at x86 cfg+0x1C / x64 cfg+0x20;
 *   traffic-key slot 'SNp6+9rcXwUIPtaYGCpRemfn0kgyNg==' at x86+0x62f60 /
 *   x64+0x7fc30 (-> 'xOd4wMqTVDQ4EvHfTWUkEI', the panel's RC4_KEY
 *   envelope const); expiry-format slot 'FfEx6sC+Cwg=' at +0x62fa4 /
 *   +0x7fc78 (-> '%d/%m/%Y'); Discord-marker slot 'VMRp+9qoeTYGGdY=' at
 *   +0x64fdc/+0x81f40 (-> 'dQw4w9WgXcQ'); browser 'Local State' slot
 *   'fPp9rsGxfSU/DuI=' at +0x6408c/+0x80eb8; expiry block shape at
 *   cfg+0x4C (x86) / cfg+0x54 (x64).
 * Cross-family lineage note: the '.fptable' section name is shared with
 *   the BhStealer/Kayzo/Octalyn/Soran/Raven/Penumbra/RabbitStealer
 *   lineage and lives ONLY in the supporting rule (combine with context;
 *   it never identifies alone).
 */
rule StealC_Suite
{
    meta:
        family      = "StealC"
        description = "StealC v3.x identification: template-constant RC4+base64 config literals (token + slot values), or the token-agnostic 5-slot expiry block shape"
        weight      = 3
        confidence = "high"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.3 analysis agent"
        tlp         = "amber"

    strings:
        // ---- template-constant literals (identical in every build from the v3.6.0 template) ----
        $slot_token   = "Tk0alMrJECJQRvhMor"                    // the per-template RC4 config token (the key every slot decrypts with), x86 cfg+0x1C / x64 cfg+0x20
        $slot_traffic = "SNp6+9rcXwUIPtaYGCpRemfn0kgyNg=="      // -> "xOd4wMqTVDQ4EvHfTWUkEI": the bot<->panel traffic RC4 key (panel RC4_KEY const), x86+0x62f60 / x64+0x7fc30
        $slot_fmt     = "FfEx6sC+Cwg="                          // -> "%d/%m/%Y": the expiry format, x86+0x62fa4 / x64+0x7fc78
        $slot_discord = "VMRp+9qoeTYGGdY="                      // -> "dQw4w9WgXcQ": Discord token marker, x86+0x64fdc / x64+0x81f40
        $slot_lstate  = "fPp9rsGxfSU/DuI="                      // -> "Local State": Chrome os_crypt key file, x86+0x6408c / x64+0x80eb8
        // ---- token-agnostic structural shape ---------------------------------
        $expiry = {
            ?? ?? 3d 3d 00 00 00 00    // slot 1: 1-byte value, b64 always 'xx==' (byte 2 AND 3 are '=')
            ?? ?? ?? 3d 00 00 00 00    // expiry day, 2-digit b64 slot
            ?? ?? ?? 3d 00 00 00 00    // expiry month, 2-digit b64 slot
            ?? ?? ?? 3d 00 00 00 00    // expiry year hi, 2-digit b64 slot
            ?? ?? ?? 3d 00 00 00 00    // expiry year lo, 2-digit b64 slot
            ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 3d 00 00 00 00    // the 12-char '%d/%m/%Y' format slot
        }   // x86 cfg+0x4C / x64 cfg+0x54; the 'xx==' lead slot separates the
            // shape from enum-label tables (Qt 'xx =' style), byte-checked
            // against the Qt6Gui.dll cross-fire observed in FP validation

    condition:
        uint16(0) == 0x5A4D and
        (
            2 of ($slot_*) or
            $expiry
        )
}
rule StealC_Suite_Support
{
    meta:
        family      = "StealC"
        description = "StealC supporting markers - combine with context; lineage-shared material lives here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.3 analysis agent"
        tlp         = "amber"

    strings:
        $fp    = ".fptable"                                   // fingerprint-table section name; shared with the BhStealer/Kayzo/Octalyn/Soran/Raven/Penumbra/RabbitStealer lineage
        $quad  = { ?? ?? ?? 3d 00 00 00 00 ?? ?? ?? 3d 00 00 00 00 ?? ?? ?? 3d 00 00 00 00 ?? ?? ?? 3d 00 00 00 00 }   // the expiry quad shape alone
        $slot_traffic = "SNp6+9rcXwUIPtaYGCpRemfn0kgyNg=="     // a single slot literal alone

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
