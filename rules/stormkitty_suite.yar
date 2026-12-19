/*
    StormKitty suite - the open-source LimerBoy lineage round (v0.4.5).

    StormKitty (github.com/LimerBoy/StormKitty, author-marked
    "Author : LimerBoy", stub project folder "Neko", version 1.5) is a
    C#/.NET stealer + clipper + keylogger that exfiltrates to a Telegram
    bot. This corpus round covers three generations with real wild
    samples plus the public source:

      - the classic "Neko"-era stub build (sample 4b25fa16, 109 KB):
        namespaces StormKitty.Implant / StormKitty.Telegram.Report /
        Stealer.*, the StringsCrypt AES-256-CBC config chain
        (PBKDF2-HMAC-SHA1, 1000 iterations, password = the ASCII URL
        "https://github.com/LimerBoy/StormKitty" itself, salt =
        ff 40 bf 6f 17 03 71 77 e7 79 fc 70 4f 20 72 9c), CRYPTED:-
        prefixed #US literals, the clipper/keylogger window-title
        trigger tables (KeyloggerServices / BankingServices /
        CryptoServices / PornServices), "logs\\nsfw\\" staging,
        "Clipper replaced to " report line, msgid.dat/history.dat
        keylog archives, Telegram sendDocument/sendMessage/editMessage
        reporting, AnonFile upload, the StartDelay/SelfDestruct(Melt)/
        Startup(HideFile/Install via the Run key) battery and the
        RemoteControl stage-2 loader. Sample 4b25fa16 decrypts to a
        live BTC clipper address (bc1qpdlv8aa0gzl2xrkwr08l289yx4zyx2
        zaqqwlhv) - full IOC set in docs/families/StormKitty.md.

      - the StormKitty-2025 generation: built stubs carry the same
        PBKDF2 chain and the StormKitty.Implant/StormKitty.Telegram
        namespaces with the msgid.dat/history.dat editable-message
        keylog archives. The 2025 rebrand lineage is already covered
        as its own families (MeltStealer = StormKitty-2025 rebrand,
        builder PDB StormKitty-2025-builder; PryntStealer = StormKitty
        fork); this suite's Stub2025 rule explicitly excludes their
        branding so unbranded upstream builds are attributed here
        without stealing their samples.

      - the AppHelper successor generation (samples 167088d8 and
        7eef7f97, AppCore.exe, 185 KB each): LimerBoy's private-source
        successor (repo removed; the samples still fetch
        raw.githubusercontent.com/LimerBoy/AppHelper AnonFileApi.dll
        at runtime). Namespaces Collector.* / Swapper.* / KeyLog.* /
        AppHelper.* / AppHelper.Core.* / AppHelper.Telegram.Report,
        the rekeyed AppHelper.Core.StringsCrypt (password recovered
        statically via the FieldRVA static-array walk:
        "AppHelper/3f91261f7b4b4f6a948e", salt 8e452674fc6c3d5afb3a
        1859821fc6db), the Add-MpPreference exclusion drops +
        stage2.exe second stage, httpdebugger/httpdebuggerui cookie
        lifters, the IElevator app-bound-encryption battery, KeePass
        dumping, CredentialManager, webcam/desktop screenshots, the
        Discord users/@me token check and the anonfilesnew.com upload
        key. Both samples decrypt to a live Telegram bot token
        (8813953757:AAHbLwK_...), chat id -5360484904 and a live
        BTC clipper address (bc1qq60adlr3hgkhtrdtfssyhtc3le2nnzyl
        0ttsfn) - statically, with nothing executed.

      - the C# source form (MLX15/StormKitty public mirror): the
        config placeholder set, StringsCrypt constants and module
        surface as plain text.

    Lineage policy (mirrors the MeltStealer/PryntStealer suites): the
    cryptKey URL + salt + CRYPTED:/ENCRYPTED: prefixes are
    StormKitty-LINEAGE markers shared with the covered fork families
    and never identify alone; the family-decisive anchors are the
    generation-specific namespaces and objects documented above.
    Two corpus members are honest non-targets and must NOT identify:
    the tiny .NET dropper d96d55fb (a generic stage-1 with no
    StormKitty bytes) and the two protector-packed natives 2e6bcea6 /
    f7571dba (masquerading as Microsoft Sync Center, payloads not
    recoverable statically) - documented in the validation record.
*/

import "pe"

rule StormKitty_Stub_NekoGen_ID
{
    meta:
        family = "StormKitty"
        weight = 3
        author = "killstealers static analysis"
        description = "the classic Neko-era StormKitty stub - the StringsCrypt PBKDF2 chain (salt + the ASCII URL password bytes) co-occurring with the old-generation project name 'Neko' (wide) and the stub's namespace/report battery; the salt+URL pair is lineage-shared with MeltStealer/PryntStealer and never identifies alone, the 'Neko' wide string plus 2-of the namespace set is the family-decisive conjunction"
        reference = "docs/families/StormKitty.md"

    strings:
        $salt  = { ff 40 bf 6f 17 03 71 77 e7 79 fc 70 4f 20 72 9c }
        $url   = "https://github.com/LimerBoy/StormKitty"
        $neko  = "Neko" wide
        $tg_ns  = "StormKitty.Telegram" ascii
        $imp_ns = "StormKitty.Implant" ascii
        $nsfw   = "logs\\nsfw\\" wide
        $cliprepl = "Clipper replaced to " wide
        $crypted = "CRYPTED:" wide
        $startdelay = "StartDelay" wide

    condition:
        uint16(0) == 0x5A4D and
        pe.data_directories[14].size > 0 and
        $salt and $url and $neko and
        2 of ($tg_ns, $imp_ns, $nsfw, $cliprepl, $crypted, $startdelay)
}

rule StormKitty_Stub2025_ID
{
    meta:
        family = "StormKitty"
        weight = 3
        author = "killstealers static analysis"
        description = "the StormKitty-2025 upstream generation - the PBKDF2 chain with both StormKitty namespaces and the editable-message keylog archives (msgid.dat/history.dat), explicitly excluding the already-covered rebrand families' branding (MeltStealer report headers, the MeltStealer builder PDB leak, PryntStealer report footer/header) so unbranded upstream 2025 builds are attributed to StormKitty without stealing Melt/Prynt samples"
        reference = "docs/families/StormKitty.md"

    strings:
        $salt  = { ff 40 bf 6f 17 03 71 77 e7 79 fc 70 4f 20 72 9c }
        $url   = "https://github.com/LimerBoy/StormKitty"
        $tg_ns  = "StormKitty.Telegram.Report" ascii
        $imp_ns = "StormKitty.Implant.StringsCrypt" ascii
        $msgid    = "msgid.dat" wide
        $history  = "history.dat" wide
        // covered fork families' branding - excluded
        $melt_rep   = "MeltStealer - Report:" wide
        $melt_log   = "MeltStealer Log" wide
        $melt_pdb   = "StormKitty-2025-builder"
        $prynt_sig  = "Prynt Stealer Developed By"
        $prynt_chan = "officialpryntsoftware"

    condition:
        uint16(0) == 0x5A4D and
        pe.data_directories[14].size > 0 and
        $salt and $url and
        $tg_ns and $imp_ns and
        1 of ($msgid, $history) and
        not any of ($melt_rep, $melt_log, $melt_pdb, $prynt_sig, $prynt_chan)
}

rule StormKitty_AppHelper_ID
{
    meta:
        family = "StormKitty"
        weight = 3
        author = "killstealers static analysis"
        description = "the AppHelper successor generation (LimerBoy's private-source follow-up; samples named AppCore.exe) - the AppHelper identity together with the Collector/Swapper/KeyLog module battery, the Add-MpPreference exclusion drops, stage2.exe, the httpdebugger cookie lifters and the rekeyed StringsCrypt; 6 of 15 required"
        reference = "docs/families/StormKitty.md"

    strings:
        $apphelper = "AppHelper" wide
        $core      = "AppHelper.Core" ascii
        $telegram  = "AppHelper.Telegram.Report" ascii
        $collector = "Collector.Banking" ascii
        $swapper   = "Swapper" ascii
        $keylog    = "KeyLog" ascii
        $httpdbg   = "httpdebugger" wide
        $httpdbgui = "httpdebuggerui" wide
        $stage2    = "stage2.exe" wide
        $mpref     = "Add-MpPreference -ExclusionPath " wide
        $mpproc    = "Add-MpPreference -ExclusionProcess " wide
        $keepass   = "KeePassDump" ascii
        $remote    = "RemoteControl" ascii
        $second    = "SecondStage" ascii
        $stayawake = "StayAwake" ascii
        $msgid     = "msgid.dat" wide
        $anonnew   = "api.anonfilesnew.com/upload?key="

    condition:
        uint16(0) == 0x5A4D and
        pe.data_directories[14].size > 0 and
        $apphelper and
        6 of ($core, $telegram, $collector, $swapper, $keylog, $httpdbg,
              $httpdbgui, $stage2, $mpref, $mpproc, $keepass, $remote,
              $second, $stayawake, $msgid, $anonnew)
}

rule StormKitty_Stub_Support
{
    meta:
        family = "StormKitty"
        weight = 1
        author = "killstealers static analysis"
        description = "lineage support battery - the cryptKey URL/salt (lineage-shared with the covered Melt/Prynt fork families, never identify alone), the CRYPTED: config prefix, the keylog archives, the nsfw staging and the Telegram exfil base; 4 of 8 required, never decisive alone"
        reference = "docs/families/StormKitty.md"

    strings:
        $salt  = { ff 40 bf 6f 17 03 71 77 e7 79 fc 70 4f 20 72 9c }
        $url   = "https://github.com/LimerBoy/StormKitty"
        $crypted = "CRYPTED:" wide
        $msgid    = "msgid.dat" wide
        $history  = "history.dat" wide
        $nsfw   = "logs\\nsfw\\" wide
        $tgbase = "https://api.telegram.org/bot" wide
        $anon   = "anonfiles" wide

    condition:
        uint16(0) == 0x5A4D and
        pe.data_directories[14].size > 0 and
        4 of them
}

rule StormKitty_Source
{
    meta:
        family = "StormKitty"
        weight = 1
        author = "killstealers static analysis"
        description = "the public C# source form (MLX15/StormKitty mirror and decompiled stubs) - the author header, the StringsCrypt constants, the config placeholder set and the module surface as plain source text; 4 of 10 required, non-PE informational"
        reference = "docs/families/StormKitty.md"

    strings:
        $author   = "Author : LimerBoy"
        $github   = "github.com/LimerBoy/StormKitty"
        $stringscrypt = "StringsCrypt.DecryptConfig"
        $cfg_api  = "--- Telegram API ---"
        $cfg_clip = "--- ClipperBTC ---"
        $cfg_mut  = "--- Mutex ---"
        $decrypt  = "DecryptConfig(string value)"
        $tgapi    = "TelegramAPI = StringsCrypt.DecryptConfig(TelegramAPI)"
        $version  = "Version = \"1.5\""
        $melt     = "Implant.SelfDestruct.Melt()"
        $ns       = "namespace StormKitty"
        $mutexcheck = "Implant.MutexControl.Check()"
        $tokenvalid = "Telegram.Report.TokenIsValid()"
        $rfc      = "Rfc2898DeriveBytes(cryptKey, saltBytes, 1000)"
        $rijndael = "RijndaelManaged"
        $cryptprefix = "CRYPTED:"
        $githubline = "Encoding.UTF8.GetString(cryptKey)"

    condition:
        filesize < 2MB and
        not pe.is_pe and
        4 of them
}
