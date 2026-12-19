/*
 * Octalyn — YARA rule suite v1.0
 * Family : Octalyn
 * Lineages covered:
 *   [A] Native MSVC x64 stealer/RAT stub builds — Chromium cookie theft +
 *       Steam token dumper, custom zeroed ".fptable" section, build-time
 *       config in RT_RCDATA slots 101..110 (UTF-16LE), channel per template
 *       (panel: host/port, telegram: bot token/chat id; discord/smtp
 *       schemas inferred from kit strings, no builds in corpus)
 *   [B] Pristine stub template images — the unconfigured template PE as
 *       shipped inside the kit (no RT_RCDATA config slots yet); also what
 *       gets dropped/carved from kit components
 *   [C] FreePascal/Lazarus C2-side kit components — Panel (C2 listener,
 *       panel-channel stub builder) and OctalynTelegram.exe (TG bot handler +
 *       telegram-channel stub builder); embed the [B] template bytes and
 *       patch its config slots via the Win32 resource-update API
 * Author  : Malware Analysis Agent (KillStealers pipeline)
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: ZAI extractor kit, GLM-authored)
 * Validation: TP verified against Build.exe (cc6a2cd4...4ec950),
 *   TelegramBuild.exe (fd39dc74...6c67), Suite/Panel/Octalyn.exe
 *   (d61806d1...29af2), Suite/Telegram/OctalynTelegram.exe (e2faacb5...0cff);
 *   FP spot-checked against the whole cross-family corpus (aesthetic,
 *   octalyn, phantom, raven, unix sample trees, KillStealers fixtures and
 *   Titan analysis artifacts) - zero hits.
 */

import "pe"

/* ------------------------------------------------------------------ */
/* Private helper: Octalyn stub template image evidence.                */
/* Structural core shared by every native stub artifact: the custom     */
/* zero-filled ".fptable" section (512-byte function-pointer table) +  */
/* the kit template watermark strings. Verified present (ASCII) in both */
/* stub builds and in both embedded templates of the Lazarus kit tools. */
/* ------------------------------------------------------------------ */
private rule Octalyn_Stub_Image
{
    meta:
        description = "internal: native Octalyn stub template image evidence (.fptable section + template anchors)"
    strings:
        // stub's Chromium cookie drop path (writeup: %APPDATA%\Octalyn\all_browsers_cookies.txt)
        $cookies_path = "\\Octalyn\\all_browsers_cookies.txt" ascii
        // 32-byte template id, ASCII in every stub + embedded template; prefixed by
        // build stamp "2025-02-18 13:38:58" (kit-level anchor)
        $watermark    = "873d4e274b4988d260ba8354a9718324a1c26187a4ab4c1cc0227c03d0f10e70" ascii
        // "Steam Token Dumper" stored UTF-16LE only (verified against real bytes)
        $steam_wide   = { 53 00 74 00 65 00 61 00 6D 00 20 00 54 00 6F 00 6B 00 65 00 6E 00 20 00 44 00 75 00 6D 00 70 00 65 00 72 00 }
        // brand directory fragment used by every stub output path
        $brand_path   = "\\Octalyn" ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.machine == pe.MACHINE_AMD64 and
        (for any i in (0 .. pe.number_of_sections - 1) : (pe.sections[i].name == ".fptable")) and
        2 of ($cookies_path, $watermark, $steam_wide, $brand_path)
}

/* ------------------------------------------------------------------ */
/* Private helper: builder-patched config slots present.                */
/* Configured builds carry RT_RCDATA (type 10) resources with decimal   */
/* ids 101..110 holding UTF-16LE strings (slot 101/102 observed: host+  */
/* port or bot token + chat id). Absent from the pristine template.    */
/* ------------------------------------------------------------------ */
private rule Octalyn_Configured_Slots
{
    meta:
        description = "internal: RT_RCDATA config slot pair (ids 101..110) patched in by the Octalyn builder"
    condition:
        uint16(0) == 0x5A4D and
        for any r in pe.resources : (r.type == 10 and r.id >= 101 and r.id <= 110)
}

/* ------------------------------------------------------------------ */
/* Configured stub build, channel-agnostic.                            */
/* Unique structural combination: custom ".fptable" section +           */
/* builder-patched RT_RCDATA slot pair + kit watermark anchors.        */
/* ------------------------------------------------------------------ */
rule Octalyn_Stub_Build
{
    meta:
        family      = "Octalyn"
        description = "Configured Octalyn stealer/RAT stub build (exfil channel set at build time via RT_RCDATA slots 101..110)"
        weight      = 5
        confidence = "high"
        reference   = "cc6a2cd4588ab6b9f7295d30ef0e109001de324cc1228174196989dc5d4ec950"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    condition:
        Octalyn_Stub_Image and Octalyn_Configured_Slots
}

/* ------------------------------------------------------------------ */
/* Panel-channel stub build (HTTP beacon C2).                          */
/* Only the panel template statically imports WINHTTP (single           */
/* WinHttpCloseHandle entry; the rest is resolved at runtime),         */
/* verified in Build.exe and absent from the Telegram build.           */
/* ------------------------------------------------------------------ */
rule Octalyn_Stub_Panel_Channel
{
    meta:
        family      = "Octalyn"
        description = "Panel-channel Octalyn stub: slot 101=host, slot 102=port, WINHTTP beacon template"
        weight      = 4
        confidence = "high"
        reference   = "cc6a2cd4588ab6b9f7295d30ef0e109001de324cc1228174196989dc5d4ec950"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    condition:
        Octalyn_Stub_Image and
        Octalyn_Configured_Slots and
        pe.imports("WINHTTP.dll", "WinHttpCloseHandle")
}

/* ------------------------------------------------------------------ */
/* Telegram-channel stub build.                                         */
/* Slot 101 holds a wide-form bot token (verified against the real      */
/* resource bytes of TelegramBuild.exe: "5829104753:..."), slot 102     */
/* the chat id.                                                        */
/* ------------------------------------------------------------------ */
rule Octalyn_Stub_Telegram_Channel
{
    meta:
        family      = "Octalyn"
        description = "Telegram-channel Octalyn stub: slot 101=bot token, slot 102=chat id (RT_RCDATA, UTF-16LE)"
        weight      = 4
        confidence = "high"
        reference   = "fd39dc74317be176b2b6247665365551c710d60ad078cf8b490657ad913c6c67"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // UTF-16LE "<id>:<35-char secret>" bot token inside slot 101, encoded
        // byte-wise (explicit \x00 interleave instead of the wide modifier so
        // YARA keeps a fast 3-byte atom and does not warn). Matches the last
        // id digit, the colon and the exactly-35-char secret of the real
        // TelegramBuild.exe token; verified NOT to fire on the panel build.
        $bot_token_w = /[0-9]\x00:\x00([0-9A-Za-z_\-]\x00){35}/
    condition:
        Octalyn_Stub_Image and
        Octalyn_Configured_Slots and
        $bot_token_w
}

/* ------------------------------------------------------------------ */
/* Discord-channel stub build (schema inferred, no corpus builds).     */
/* Kept conservative: requires the full stub image so the generic       */
/* webhook strings alone cannot fire.                                  */
/* ------------------------------------------------------------------ */
rule Octalyn_Stub_Discord_Channel
{
    meta:
        family      = "Octalyn"
        description = "Discord-channel Octalyn stub (inferred schema: slot 101=webhook URL; no Discord build in corpus)"
        weight      = 3
        confidence = "medium"
        reference   = "fd39dc74317be176b2b6247665365551c710d60ad078cf8b490657ad913c6c67"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // Discord exfil endpoint path used by the inferred webhook template
        $webhook = "/api/webhooks/" ascii wide nocase
        $discord = "discord" ascii wide nocase
    condition:
        Octalyn_Stub_Image and
        Octalyn_Configured_Slots and
        $webhook and $discord
}

/* ------------------------------------------------------------------ */
/* Pristine stub template image (unconfigured).                         */
/* Same image as [A] minus the builder-patched config slots; found      */
/* embedded in kit components (a carve would hit this rule) or dropped  */
/* as the builder's working file \OctalynStub_temp.exe.                */
/* ------------------------------------------------------------------ */
rule Octalyn_Stub_Template
{
    meta:
        family      = "Octalyn"
        description = "Unconfigured Octalyn stub template image (.fptable + watermark anchors, no RT_RCDATA config slots yet)"
        weight      = 3
        confidence = "high"
        reference   = "641e1ad00a8094a73d535ece579d5291afa47374ff59b9a6486798a3eb3b6124"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    condition:
        Octalyn_Stub_Image and not Octalyn_Configured_Slots
}

/* ------------------------------------------------------------------ */
/* Lazarus C2-side kit component embedding the stub template.          */
/* Panel / Telegram-handler binaries carry the full template bytes     */
/* (verified: embedded MZ image with identical section table at        */
/* Panel+0x3f6bd4 and TGHandler+0x2e0044); their own section tables     */
/* never contain ".fptable".                                           */
/* ------------------------------------------------------------------ */
rule Octalyn_Kit_Component
{
    meta:
        family      = "Octalyn"
        description = "FreePascal/Lazarus kit component (C2 panel or Telegram handler) embedding the Octalyn stub template bytes"
        weight      = 4
        confidence = "high"
        reference   = "d61806d1a950940b21014131532fc0b99e6b090f40dabbe5cc5dc30018f29af2"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // identical anchors to the stub image, but here they live inside
        // the embedded template copy, not the host's own code
        $cookies_path = "\\Octalyn\\all_browsers_cookies.txt" ascii
        $watermark    = "873d4e274b4988d260ba8354a9718324a1c26187a4ab4c1cc0227c03d0f10e70" ascii
        $steam_wide   = { 53 00 74 00 65 00 61 00 6D 00 20 00 54 00 6F 00 6B 00 65 00 6E 00 20 00 44 00 75 00 6D 00 70 00 65 00 72 00 }
        $brand_path   = "\\Octalyn" ascii
        // shipped Telegram handler binary name (ASCII, TG handler only)
        $tg_handler   = "OctalynTelegram.exe" ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.number_of_sections > 0 and
        // host itself is NOT a stub build - the anchors come from the
        // embedded template
        (for all i in (0 .. pe.number_of_sections - 1) : (pe.sections[i].name != ".fptable")) and
        $watermark and $cookies_path and 1 of ($steam_wide, $brand_path, $tg_handler)
}

/* ------------------------------------------------------------------ */
/* Kit builder artefacts: stub-patching machinery.                      */
/* Both kit components write the operator config into the template via  */
/* the Win32 resource-update API and stage the result as               */
/* \OctalynStub_temp.exe (UTF-16LE, verified) before renaming.         */
/* ------------------------------------------------------------------ */
rule Octalyn_Kit_Builder
{
    meta:
        family      = "Octalyn"
        description = "Octalyn kit component carrying stub-building machinery: resource-update API strings + OctalynStub_temp.exe working path + template anchors"
        weight      = 3
        confidence = "high"
        reference   = "e2faacb59b8fc74ddaa773a3c2c591cd1f8cc83c9e1076cad37328dee8e70cff"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // builder working file for the patched stub (UTF-16LE in both kit
        // components)
        $stub_temp_w = "\\OctalynStub_temp.exe" wide
        // Win32 resource-update API names resolved by the Lazarus builder
        $resupd1     = "BeginUpdateResource" ascii
        $resupd2     = "UpdateResource" ascii
        // embedded template anchors
        $cookies_path = "\\Octalyn\\all_browsers_cookies.txt" ascii
        $watermark    = "873d4e274b4988d260ba8354a9718324a1c26187a4ab4c1cc0227c03d0f10e70" ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        $stub_temp_w and 1 of ($resupd1, $resupd2) and $cookies_path and $watermark
}

/* ------------------------------------------------------------------ */
/* Telegram handler / telegram-channel builder specifically.            */
/* Contextual tier: names the kit component (shipped as                */
/* OctalynTelegram.exe, output stub TelegramBuild.exe).               */
/* ------------------------------------------------------------------ */
rule Octalyn_Kit_Telegram_Handler
{
    meta:
        family      = "Octalyn"
        description = "Octalyn Telegram handler + telegram-channel stub builder (UI labels 'Telegram Token'/'Chat ID', output name TelegramBuild.exe)"
        weight      = 2
        confidence = "high"
        reference   = "e2faacb59b8fc74ddaa773a3c2c591cd1f8cc83c9e1076cad37328dee8e70cff"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // shipped handler file name (ASCII)
        $tg_handler  = "OctalynTelegram.exe" ascii
        // builder UI labels (ASCII + UTF-16LE both present in the handler)
        $tok_label   = "Telegram Token" ascii wide
        $chat_label  = "Chat ID" ascii wide
        // stub output file name (UTF-16LE)
        $tgbuild_w   = "TelegramBuild.exe" wide
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        $tg_handler and 2 of ($tok_label, $chat_label, $tgbuild_w)
}
