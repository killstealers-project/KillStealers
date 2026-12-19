/*
 * UnixStealer — YARA rule suite v1.0
 * Family : UnixStealer
 * Lineages covered:
 *   [V1] "Unix Stealer" v1.6.2 — 32-bit .NET stub (Ionic.Zip exfil, plaintext
 *        ###CONFIG_START### block appended by UnixStealerBuilder.exe) and the
 *        WinForms builder itself; Telegram / Discord delivery.
 *   [V2] "UnixStealerV2" — 64-bit .NET stub patched via Mono.Cecil by a
 *        Spectre.Console builder (Builder.dll + native .NET 6 apphost
 *        Builder.exe); config stored as "ENCRYPTED:" AES-256-CBC literals in
 *        the Config.Config::.cctor, key/IV derived with PBKDF2-HMAC-SHA1
 *        from two fixed byte arrays (CryptKey/SaltBytes).
 *   Kit shipped NO authored YARA/docs/extractor for this family; every rule
 *   below was derived by fresh static analysis of the six kit binaries.
 * Author  : Malware Analysis Agent (KillStealers pipeline)
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: ZAI extractor kit, GLM batch)
 * Validation: TP verified against
 *   502108915cea00aae19e599144e535a0922adc283ccf7755d4fcca99e4f95dc1 (V1 stub)
 *   ec08bd776394d3c125cf3d798d00fa5eab2dbbc0e075687533a27893de5e255b (V1 builder)
 *   0d15dce4120d78cfb121825a250c0f95dcf85ceb91e177ad46b260fb5c400e91 (V1 Build.exe)
 *   c2e899feca32e6caf6b239503c5008d85b78d6351f2e3556acca77ce8f74ece5 (V1 TGBot.exe)
 *   59b20774e811849ca7a4f333045604e1517b72a0b47373a7328422c84012c03e (V2 stub)
 *   b4edb97989656a186d499cc04821497c3cebe36927f56460bb80d18694b7605f (V2 Unix.exe)
 *   3ba937c60ebb6a47149f3f17ed26f8d7926f51c4fd665be7af5c1b6bcfbf44a3 (V2 Builder.dll)
 * FP spot-checked against the cross-family corpus (aesthetic, octalyn,
 *   phantom, raven, unix) and KillStealers fixtures (zero hits).
 *
 * Cross-family lineage note: the V2 CryptKey/SaltBytes arrays and the
 * '--- Field ---' .cctor patch scheme are shared with the Phantom kit
 * present in the same corpus (Phantom/Stub/stub.exe contains byte-identical
 * arrays). The constants are therefore used only inside rules that also
 * require Unix-specific strings, never as a standalone scorer rule.
 */

import "pe"

/* ------------------------------------------------------------------ */
/* Private helper — the two fixed V2 crypto constants.                  */
/* CryptKey and SaltBytes are <PrivateImplementationDetails> static     */
/* byte arrays (35 and 36 bytes) used by Config.Config::DecryptConfig:  */
/* dk = Rfc2898DeriveBytes(CryptKey, SaltBytes) (PBKDF2-HMAC-SHA1,      */
/* 1000 iters); aes.Key = dk.GetBytes(32); aes.IV = dk.GetBytes(16).    */
/* The arrays are identical in stub, built sample and builder DLL of    */
/* this generation, which makes them unique family constants.           */
/* ------------------------------------------------------------------ */
private rule UnixStealer_V2_KDF_Constants
{
    meta:
        family      = "UnixStealer"
        description = "Fixed PBKDF2 password/salt arrays of the V2 ENCRYPTED: config cipher"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"

    strings:
        /* CryptKey (35 B): ";&KF!M!h8^iT:)<a?~mXeN*~o?gN[v@rQ=B" */
        $ckey = { 3B 26 4B 46 21 4D 21 68 38 5E 69 54 3A 3C 29 61 3F 7E 6D 58 65 4E 2A 7E 6F 3F 67 4E 5B 76 40 72 51 3D 42 }
        /* SaltBytes (36 B): "f3o3K-11=G-N7VJtozOWRr=(tNZBfK+bS7Fy" */
        $salt = { 66 33 6F 33 4B 2D 31 31 3D 47 2D 4E 37 56 4A 74 6F 7A 4F 57 52 72 3D 28 74 4E 5A 42 66 4B 2B 62 53 37 46 79 }

    condition:
        $ckey and $salt
}

/* ------------------------------------------------------------------ */
/* V1 builder panel (WinForms, "Unix Stealer Builder v1.0.1").           */
/* ------------------------------------------------------------------ */
rule UnixStealer_V1_Builder_Panel
{
    meta:
        family      = "UnixStealer"
        description = "V1 WinForms builder: embeds the ###CONFIG_START### template, GrabX={0} substitution lines and its own advertising channels"
        weight      = 4
        confidence = "high"
        reference   = "ec08bd776394d3c125cf3d798d00fa5eab2dbbc0e075687533a27893de5e255b"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"

    strings:
        $ver     = "Unix Stealer Builder v1.0.1" wide    // builder caption + About text
        $tpl1    = "GrabPasswords={0}" wide             // config substitution template
        $tpl2    = "BlockAVSites={0}" wide
        $marker  = "###CONFIG_START###" wide            // template markers
        $chan1   = "discord.gg/unix" wide               // kit advertising channel
        $chan2   = "t.me/unix_discord" wide
        $stubref = "stub.exe not found in Stub folder!" wide

    condition:
        uint16(0) == 0x5A4D and
        $ver and 2 of ($tpl*) and $marker and
        1 of ($chan*) and $stubref
}

/* ------------------------------------------------------------------ */
/* V1 built sample — plaintext config appended to the stub overlay.      */
/* ------------------------------------------------------------------ */
rule UnixStealer_V1_Built_Config_Append
{
    meta:
        family      = "UnixStealer"
        description = "Built V1 sample: UnixStealerBuilder appends '###CONFIG_START###' + CRLF key=value pairs + '###CONFIG_END###' after the last PE section"
        weight      = 5
        confidence = "high"
        reference   = "0d15dce4120d78cfb121825a250c0f95dcf85ceb91e177ad46b260fb5c400e91"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"

    strings:
        $start   = "###CONFIG_START###" ascii          // appended plaintext marker
        $end     = "###CONFIG_END###" ascii
        $k_pass  = "GrabPasswords=True" ascii          // builder writes fixed True/False values
        $k_fake  = "FakeError=True" ascii
        $k_av    = "BlockAVSites=True" ascii
        $k_zip   = "zipPass=" ascii
        $k_tg    = "telegramBotToken=" ascii
        $k_wh    = "discordWebhook=" ascii

    condition:
        uint16(0) == 0x5A4D and
        $start and $end and 3 of ($k_*) and
        /* the config block sits in the overlay (after the last raw section) */
        pe.overlay.size > 100 and @start >= pe.overlay.offset
}

/* ------------------------------------------------------------------ */
/* V1 stub behavior markers (also present in built V1 samples).         */
/* ------------------------------------------------------------------ */
rule UnixStealer_V1_Stub_Behavior
{
    meta:
        family      = "UnixStealer"
        description = "V1 stub: self-reading config loader, kill-list/anti-debug strings, VimeWorld session grab, Ionic.Zip (DotNetZip) exfil packaging"
        weight      = 4
        confidence = "high"
        reference   = "502108915cea00aae19e599144e535a0922adc283ccf7755d4fcca99e4f95dc1"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"

    strings:
        $loader  = "LoadConfigFromStub" ascii          // UnixStealer.Config method name (#Strings heap)
        $brand   = "Unix Stealer" wide                 // TG report banner
        $kill1   = "httpdebugger" wide                 // analysis tool kill-list
        $kill2   = "processhacker" wide
        $anti1   = "DisableTaskMgr" wide               // registry policy tampering
        $vime    = "api.vimeworld.ru" wide             // VimeWorld game token grab
        $brand2  = "UnixStealer.exe" wide              // version-info OriginalFilename

    condition:
        uint16(0) == 0x5A4D and
        $loader and $brand and
        1 of ($kill*) and 1 of ($anti1, $vime, $brand2)
}

/* ------------------------------------------------------------------ */
/* V2 stub — unconfigured Config.Config::.cctor with '--- K ---'         */
/* placeholder literals (Mono.Cecil patch targets).                     */
/* ------------------------------------------------------------------ */
rule UnixStealer_V2_Stub_Placeholder_Cctor
{
    meta:
        family      = "UnixStealer"
        description = "V2 stub ships Config.Config static fields pre-filled with '--- Field ---' placeholder strings that the Cecil-based builder replaces at build time"
        weight      = 4
        confidence = "high"
        reference   = "59b20774e811849ca7a4f333045604e1517b72a0b47373a7328422c03e"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"

    strings:
        $ph1 = "--- DeliveryMethod ---" wide           // .cctor placeholder set (stub only)
        $ph2 = "--- TelegramToken ---" wide
        $ph3 = "--- ClipperLTC ---" wide
        $ph4 = "--- Mutex ---" wide
        $enc = "ENCRYPTED:" wide                       // stub knows the prefix scheme
        $aes = "AesManaged" wide                       // decryptor creates AesManaged by name

    condition:
        uint16(0) == 0x5A4D and
        3 of ($ph*) and $enc and $aes and
        UnixStealer_V2_KDF_Constants
}

/* ------------------------------------------------------------------ */
/* V2 Telegram exfil + GoFile fallback reporting chain.                 */
/* ------------------------------------------------------------------ */
rule UnixStealer_V2_Telegram_Reporting
{
    meta:
        family      = "UnixStealer"
        description = "V2 HTML Telegram report templates signed by the developer handle (@klim0ri / Un1x) plus GoFile fallback upload when Telegram send fails"
        weight      = 3
        confidence = "medium"
        reference   = "b4edb97989656a186d499cc04821497c3cebe36927f56460bb80d18694b7605f"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"

    strings:
        $dev1  = "@klim0ri" wide                       // developer credit in every report
        $dev2  = "Un1x" wide
        $tpl   = "New Log Received" wide               // report banner
        $gf1   = "api.gofile.io/servers" wide          // GoFile fallback
        $gf2   = "Telegram send failed, uploading to GoFile..." wide

    condition:
        uint16(0) == 0x5A4D and
        2 of ($dev*, $tpl) and 1 of ($gf*)
}

/* ------------------------------------------------------------------ */
/* V2 built sample — ENCRYPTED: literals patched into the .cctor.       */
/* ------------------------------------------------------------------ */
rule UnixStealer_V2_Built_Encrypted_Cctor
{
    meta:
        family      = "UnixStealer"
        description = "Built V2 sample: multiple 'ENCRYPTED:' AES-256-CBC base64 literals in the user-string heap plus the Config accessor identifiers patched in by the builder"
        weight      = 4
        confidence = "high"
        reference   = "b4edb97989656a186d499cc04821497c3cebe36927f56460bb80d18694b7605f"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"

    strings:
        $enc   = "ENCRYPTED:" wide                     // one per patched field
        $aes   = "AesManaged" wide
        $get1  = "GetTelegramToken" ascii              // Config.Config accessor (#Strings heap)
        $get2  = "GetClipperBTC" ascii
        $fld   = "TelegramChatId" ascii
        $fld2  = "ClipperLTC" ascii

    condition:
        uint16(0) == 0x5A4D and
        #enc >= 3 and $aes and
        2 of ($get*, $fld*) and
        UnixStealer_V2_KDF_Constants
}

/* ------------------------------------------------------------------ */
/* V2 builder DLL (Spectre.Console CLI patched via Mono.Cecil).         */
/* ------------------------------------------------------------------ */
rule UnixStealer_V2_Builder_DLL
{
    meta:
        family      = "UnixStealer"
        description = "V2 builder managed DLL: 'UNIX/STEALER' banner, Telegram delivery tab strings, AES config patcher and Russian 'stub file not found' diagnostics"
        weight      = 4
        confidence = "high"
        reference   = "3ba937c60ebb6a47149f3f17ed26f8d7926f51c4fd665be7af5c1b6bcfbf44a3"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"

    strings:
        $cfgtg  = "Configure Telegram Bot in Delivery tab!" wide
        $build  = "Build Stealer" wide
        $brand  = "STEALER" wide
        $enc    = "ENCRYPTED:" wide                    // builder emits the prefix
        $aes    = "AesManaged" wide
        $err_ru = { 24 04 30 04 39 04 3B 04 20 00 41 04 42 04 30 04 31 04 30 04 }  // UTF-16LE "Файл стаба" (stub file not found)

    condition:
        uint16(0) == 0x5A4D and
        $cfgtg and $build and $enc and $aes and 1 of ($brand, $err_ru)
}

/* ------------------------------------------------------------------ */
/* Family-wide cluster: namespace identifier + version anchors.         */
/* ------------------------------------------------------------------ */
rule UnixStealer_Generic_Cluster
{
    meta:
        family      = "UnixStealer"
        description = "Cluster anchor: 'UnixStealer' namespace/type names in the #Strings heap plus one of the version-specific loaders/decryptors"
        weight      = 3
        confidence = "medium"
        reference   = "59b20774e811849ca7a4f333045604e1517b72a0b47373a7328422c84012c03e"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"

    strings:
        $ns    = "UnixStealer" ascii                   // namespace in every component's #Strings heap
        $load1 = "LoadConfigFromStub" ascii           // V1
        $load2 = "DecryptConfig" ascii                // V2
        $brand = "Unix Stealer" wide                   // V1+V2 banner

    condition:
        uint16(0) == 0x5A4D and   // PE guard: #Strings/#US heap identifiers only
        $ns and 1 of ($load1, $load2, $brand)
}
