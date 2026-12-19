/*
    ThunderKitty suite - the TaxMachine Go builder round (v0.4.5).

    ThunderKitty (github.com/TaxMachine/ThunderKitty, a fork of
    EvilBytecode's ThunderKitty - itself built on hackirby's browser
    base; the go.mod module is "ThunderKitty-Grabber") is an open-source
    Go stealer kit: a Fyne GUI builder that generates a stub from an
    embedded template, stamps the Telegram bot token / chat id
    constants in, and compiles with plain "go build main.go". No
    MalwareBazaar samples exist for it; the analysis material is the
    public source (static only - nothing was executed).

    The generated stub imports ThunderKitty-Grabber/utils/* and:
      - browsers: 37 Chromium + 10 Gecko targets (GetChromiumBrowsers /
        GetGeckoBrowsers path maps), SQLite over
        "file:%s?mode=ro&immutable=1", logins/cookies/credit cards/
        history/downloads/autofill, the Local State masterkey read with
        CryptUnprotectData and an NSS PBE decryptor for Gecko, then
        browsers.ThunderKittyGrab(botToken, chatID) zips and sends.
      - telegramsend: https://api.telegram.org/bot + sendDocument
        (multipart document upload); a developer fallback
        http://localhost:6969/yoink ("description" + file fields).
      - antidbgandvm: the EvilBytecode/GoDefender battery
        (IsDebuggerPresent, CheckBlacklistedWindowsNames, RemoteDebugger,
        ParentAntiDebug, pcuptime, VMWareDetection, KVMCheck,
        USBCheck, MonitorMetrics, UsernameCheck, TriageDetection -
        the tria.ge sandbox check) under the wrapper
        AntiDebugVMAnalysis.ThunderKitty().
      - defender: downloads and iex-runs the operator's
        powershellstuff/defenderstuff.ps1 from
        raw.githubusercontent.com/EvilBytecode/ThunderKitty/main/
        (a live delivery URL still under the operator's control);
        exclude adds an Add-MpPreference -ExclusionPath drop.
      - powershellpatcher: the in-process AMSI + ETW patcher
        (PatchAmsi writes 31 C0 C3 over AmsiScanBuffer;
        PatchEtwEventWrite over ntdll EtwEventWrite).
      - trollware: FakeError shows a MessageBoxW titled
        "Missing Dependencies - Fatal Error" with the
        VCRUNTIME140_1.dll message, TTS speak, mouse-button swap,
        open-URL, hide console, DisableTaskMgr registry value,
        reagentc.exe /disable factory-reset kill, plus a zero-pad
        file pumper (builder side).

    The compiled stub carries the module path ThunderKitty-Grabber in
    its pclntab function names, and the trollware/fake-error strings
    as UTF-16 MessageBoxW literals - both survive plain go builds. The
    builder binary additionally carries the Fyne widget labels
    (Enter Telegram Bot Token / ThunderKitty Builder / ThunderKitty
    Configuration / Trollware Configuration / File Pumper
    Configuration). Anchors validated against the source bytes; the
    PE-form rules are additionally validated against an inert
    synthetic PE built for the round's validation record only
    (marker strings only, no code - see work/validations/).
*/

import "pe"

rule ThunderKitty_Stub_ID
{
    meta:
        family = "ThunderKitty"
        weight = 3
        author = "killstealers static analysis"
        description = "the generated Go stub - the module path ThunderKitty-Grabber (survives in pclntab function names) co-occurring with the ThunderKittyGrab/anti-VM wrapper names and the kit's own literal battery (bot-token constants, the EvilBytecode defender-script URL, the fake-error MessageBoxW text pair, the localhost:6969/yoink dev endpoint, the AMSI/ETW patcher, DisableTaskMgr, reagentc)"
        reference = "docs/families/ThunderKitty.md"

    strings:
        $module  = "ThunderKitty-Grabber"
        $grab    = "ThunderKittyGrab"
        $antidbg = "AntiDebugVMAnalysis.ThunderKitty"
        $bottoken = "telebottoken"
        $chatid   = "telechatid"
        $defender = "raw.githubusercontent.com/EvilBytecode/ThunderKitty/main/powershellstuff/defenderstuff.ps1"
        $fake_t   = "Missing Dependencies - Fatal Error"
        $fake_x   = "The code execution cannot proceed because VCRUNTIME140_1.dll was not found. Reinstalling the program may fix this problem."
        $yoink    = "http://localhost:6969"
        $amsi     = "PatchAmsi"
        $etw      = "PatchEtwEventWrite"
        $taskmgr  = "DisableTaskMgr"
        $reagentc = "reagentc.exe"
        $mppref   = "Add-MpPreference -ExclusionPath"

    condition:
        pe.is_pe and
        $module and
        1 of ($grab, $antidbg) and
        3 of ($bottoken, $chatid, $defender, $fake_t, $fake_x, $yoink,
              $amsi, $etw, $taskmgr, $reagentc, $mppref)
}

rule ThunderKitty_Support
{
    meta:
        family = "ThunderKitty"
        weight = 1
        author = "killstealers static analysis"
        description = "stub support battery - the unique literal set that survives plain builds and survives garble -literals=false: the fake-error MessageBoxW text pair, the EvilBytecode delivery URL, the yoink dev endpoint, the AMSI/ETW patcher names and the trollware registry/reagentc constants; 4 of 9 required, never decisive alone"
        reference = "docs/families/ThunderKitty.md"

    strings:
        $fake_t   = "Missing Dependencies - Fatal Error"
        $fake_x   = "The code execution cannot proceed because VCRUNTIME140_1.dll was not found. Reinstalling the program may fix this problem."
        $defender = "raw.githubusercontent.com/EvilBytecode/ThunderKitty/main/powershellstuff/defenderstuff.ps1"
        $yoink_ep = "/yoink"
        $amsi     = "PatchAmsi"
        $etw      = "PatchEtwEventWrite"
        $reagentc = "reagentc.exe"
        $mppref   = "Add-MpPreference -ExclusionPath"
        $godef    = "github.com/EvilBytecode/GoDefender"

    condition:
        pe.is_pe and
        4 of them
}

rule ThunderKitty_Builder_Source
{
    meta:
        family = "ThunderKitty"
        weight = 1
        author = "killstealers static analysis"
        description = "the builder/stub source form (main_gui.go, the generated-stub template inside it, the utils/ packages) - the Fyne widget labels, the template constants and the utils surface as plain source text; 3 of 10 required, non-PE informational"
        reference = "docs/families/ThunderKitty.md"

    strings:
        $module   = "ThunderKitty-Grabber"
        $title    = "ThunderKitty Builder"
        $cfg      = "ThunderKitty Configuration"
        $troll    = "Trollware Configuration"
        $pumper   = "File Pumper Configuration"
        $tokph    = "Enter Telegram Bot Token"
        $idph     = "Enter Telegram Chat ID"
        $template = "package main"
        $pump     = "pumpAmount"
        $grab     = "browsers.ThunderKittyGrab(telebottoken, telechatid)"
        $importreq = "ThunderKitty-Grabber/utils/telegramsend"
        $grabfn   = "func ThunderKittyGrab("
        $setcreds = "SetTelegramCredentials"

    condition:
        filesize < 2MB and
        not pe.is_pe and
        3 of them
}
