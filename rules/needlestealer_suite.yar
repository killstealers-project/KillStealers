/*
    NeedleStealer suite - the operator-supplied five-sample corpus round
    (v0.4.4; collected from the wild December 2026, MalwareBazaar-tagged
    uploads, AES archives with the standard `infected` password).

    NeedleStealer is a modular stealer framework publicly documented by
    Malwarebytes (April 2026, the tradingclaw.pro campaign: the Go core
    with functions in the `ext` package, the extension module that
    controls browsers / redirects traffic / injects scripts / replaces
    downloads, the malicious browser extensions that call home with
    API keys, and the Rust desktop wallet spoofers - Ledger, Trezor,
    Exodus) and by Arctic Wolf Labs (July 2026, the CastleLoader /
    Noidret chain with the Rust desktop wallet spoofer and the Go
    ad-blocker-extension installer). This corpus is a December 2026
    generation with three needle-branded payload components plus two
    delivery stages:

      - the Go core (module `needle-app`, go1.25.0, -trimpath,
        CGO_ENABLED=0, modernc.org/sqlite statically linked): the full
        offline harvester - Chromium (Login Data / Web Data / Local
        State over the app_bound_encrypted_key with the v10/v20 key
        derivation, the IElevator COM battery through runtime-built
        x64 shellcode injected into a browser process to call
        IElevator::DecryptData on the COM vtable, dpapi fallback),
        Firefox (key4.db/logins.json master key, 3DES-CBC / AES-CBC /
        PBES2 fields), Telegram Desktop tdata, WinSCP (password
        decrypt) + FileZilla, wallet directories (Exodus, Electrum,
        Monero, BitcoinCore, Armory, Atomic + the SeCo wallet GCM
        attempt + `needle-all-wallets` txt grabs), the doc grabber,
        screenshots, system inventory (HWID, GPU, process list,
        installed apps, ip-api.com geo), browser kill + self delete,
        zip packaging and the session API
        (/api/v2/needle-core/data/{config,upload,session/init,
        session/progress} with keepalive, retry and
        harvest-terminated reporting) authenticated with the panel
        API key format `alk_<64 hex>`.

      - the Go extension interceptor (module `text`, go1.24.0,
        -trimpath, the Malwarebytes-documented `ext` package): drives
        a genuine browser with an injected extension pinned through
        the Secure Preferences shape (creation_flags, from_webstore
        false, declarativeNetRequest static ruleset, dnr
        checksum), harvests two-factor codes, intercepts original
        passwords, skips autostart, waits for browser close, builds
        cfg.json/base.zip/ctrl.zip/meta.zip harvest bundles, serves a
        local API on localhost:9642 and uploads with HWID/deviceId/
        uploadId %05d.zip naming - the alk_ key format and the
        needling string set (needle-all-wallets,
        --needle-wallet-dbg-watch) are shared with the core.

      - the Rust remote agent (`needle_client`, PDB
        needle_client.pdb, ~672 crates, rustls): the hidden-desktop
        module - spawns a hidden desktop + hidden input thread
        (needle-hidden-capture / needle-hidden-input), opens the
        victim's real browsers in a hidden profile
        (Chrome/Edge/Brave/Firefox NeedleHidden*Profile under the
        AppData Roaming NeedleHidden tree, Local\NeedleRemoteAgent
        named objects), D3D11/DXGI screen capture, taskkill cleanup,
        autostart, an embedded cfg.json contract with the
        needle_server/needle_secret/auto_start/debug/agent_id config
        (the build-time embedded copy points at
        http://136.244.100.54:9643 with a 64-hex needle_secret), a
        zero-filled builder-patchable 512-byte `.cfg` section and a
        7168-byte `.meta` position-independent blob carrying an
        KERNEL32.DLL/NTDLL.DLL import prologue (VirtualProtect,
        FlushInstructionCache, NtProtectVirtualMemory) ahead of
        MSVC-object x64 code (`.text$mn` / `.rdata$voltmd` /
        `.rdata$zzzdbg` markers).

      - the `aethsync` loader: a .NET Native AOT amd64 binary
        (assembly Peridot.DesktopUtility 3.2.0.0, Moonshine.Core
        runtime shim, System.Private.CoreLib/TypeLoader
        NativeAOT markers, version resource CompanyName
        aethsync, OriginalFilename aethsync.dll, PE timestamp
        2026-07-02) with a 10.5 MB entropy-8.0 `.gfx` section
        (encrypted payload container) and a 2 MB repeating
        4-byte-pattern junk overlay (size-padding / AV-scoring
        evasion); known from public UnpacMe analyses as a
        Needle-campaign loader with random startup names.

      - the signed crypter stage: an MSVC-lineage x64 PE with a
        wiped import table (runtime resolution), 8.0-entropy body,
        German-typo Config* string cluster (ConfigVerifyer,
        ConfigGenerator, ConfigOpenReader, CompressDecodeConfig,
        EvaluateConfig, InterpreterReceiveConfig,
        SerializerEstimateConfig, LockConfig) and an Authenticode
        signature from an operator-run fake CA -
        "Ruecker and Sons Autorite de Certification" ->
        "Ruecker and Sons Intermediate CA 1" -> leaf
        "Ruecker and Sons / Windler - Goldner Worldwide"
        (support@rueckerandsons.io, C=FR/ST=Oregon synthetic
        identity, sha384WithRSA, RFC3161-timestamped by the real
        DigiCert responder); the matching corporate web presence is
        a fabricated LinkedIn persona set.

    Component rules: the three payload components are family-decisive
    each through their own structural conjunctions; the two delivery
    stages are advisory-weight component identifications for the
    corpus forms (their encrypted bodies carry no needle bytes, so
    attribution rides on the corpus co-occurrence documented in
    docs/families/NeedleStealer.md).
*/

import "pe"

rule NeedleStealer_GoCore_ID
{
    meta:
        family = "NeedleStealer"
        weight = 3
        author = "killstealers static analysis"
        description = "the needle-app Go core build - the /api/v2/needle-core/data session-API battery co-occurring with the module name and the main-package run battery (runChromium/runFirefox/runTelegram/runWallets/runFTPs/packAndUpload/killBrowsers/withMetaLock); 2 of 4 API paths and 4 of 8 run anchors required"
        reference = "docs/families/NeedleStealer.md"

    strings:
        $needle_app = "needle-app"
        $api_config = "/api/v2/needle-core/data/config"
        $api_upload = "/api/v2/needle-core/data/upload"
        $api_sinit  = "/api/v2/needle-core/data/session/init"
        $api_sprog  = "/api/v2/needle-core/data/session/progress"
        $run_chromium  = "main.runChromium"
        $run_firefox   = "main.runFirefox"
        $run_telegram  = "main.runTelegram"
        $run_wallets   = "main.runWallets"
        $run_ftps      = "main.runFTPs"
        $pack_upload   = "main.packAndUpload"
        $kill_browsers = "main.killBrowsers"
        $meta_lock     = "main.withMetaLock"

    condition:
        pe.is_pe and
        filesize < 48MB and
        $needle_app and
        2 of ($api_*) and
        4 of ($run_chromium, $run_firefox, $run_telegram, $run_wallets,
              $run_ftps, $pack_upload, $kill_browsers, $meta_lock)
}

rule NeedleStealer_GoExt_ID
{
    meta:
        family = "NeedleStealer"
        weight = 3
        author = "killstealers static analysis"
        description = "the Go extension-interceptor build (module text, the Malwarebytes-documented ext package) - the Secure-Preferences interception config tags (harvest_two_factor, intercept_original_password, intercept_skip_autostart, pin/smart_pin_replaced_extensions, wait_for_browser_close, ext_manifest, extension_host) with the base.zip/ctrl.zip/meta.zip harvest bundles and the alk_ panel-key format; 4 of 8 tags, 2 of 3 zips and 2 of 6 supports required"
        reference = "docs/families/NeedleStealer.md"

    strings:
        $j_harvest   = "json:\"harvest_two_factor\""
        $j_intercept = "json:\"intercept_original_password\""
        $j_skipauto  = "json:\"intercept_skip_autostart\""
        $j_pinrep    = "json:\"pin_replaced_extensions\""
        $j_smartpin  = "json:\"smart_pin_replaced_extensions\""
        $j_waitclose = "json:\"wait_for_browser_close\""
        $j_extman    = "json:\"ext_manifest\""
        $j_exthost   = "json:\"extension_host\""
        $z_base = "base.zip"
        $z_ctrl = "ctrl.zip"
        $z_meta = "meta.zip"
        $alk        = /alk_[0-9a-fA-F]{32,80}/
        $ext_pkg    = "ext/internal/chromium"
        $manifest   = "CreateManifestForPath"
        $local_9642 = "http://localhost:9642"
        $allwallets = "needle-all-wallets"
        $walletdbg  = "--needle-wallet-dbg-watch"

    condition:
        pe.is_pe and
        filesize < 48MB and
        4 of ($j_*) and
        2 of ($z_*) and
        2 of ($alk, $ext_pkg, $manifest, $local_9642, $allwallets, $walletdbg)
}

rule NeedleStealer_RustAgent_ID
{
    meta:
        family = "NeedleStealer"
        weight = 3
        author = "killstealers static analysis"
        description = "the needle_client Rust remote agent (hidden desktop) - the needle_secret/needle_server embedded-cfg.json JSON keys together with the hidden-desktop object battery (NeedleRemoteAgent, the Local\\NeedleRemoteAgentSingle named object, needle_client.pdb, needle-hidden-capture/-input, NeedleHidden* profiles, needle_client::hidden_* module paths, the embedded cfg.json contract string); 3 of 9 object anchors required"
        reference = "docs/families/NeedleStealer.md"

    strings:
        $secret_key = "\"needle_secret\""
        $server_key = "\"needle_server\""
        $cfg_must    = "must be valid JSON with needle_server and needle_secret"
        $remote      = "NeedleRemoteAgent"
        $mutex       = "Local\\NeedleRemoteAgentSingle"
        $pdb         = "needle_client.pdb"
        $capture     = "needle-hidden-capture"
        $input       = "needle-hidden-input"
        $hidden_prof = "NeedleHidden"
        $ns_mod      = "needle_client::hidden_"
        $spawn       = "spawn hidden-input thread"
        $legacy      = "legacy\\client.rs"

    condition:
        pe.is_pe and
        filesize < 48MB and
        $secret_key and $server_key and
        3 of ($cfg_must, $remote, $mutex, $pdb, $capture, $input,
              $hidden_prof, $ns_mod, $spawn, $legacy)
}

rule NeedleStealer_GoCore_Support
{
    meta:
        family = "NeedleStealer"
        weight = 1
        author = "killstealers static analysis"
        description = "the core's capability battery - the IElevator::DecryptData injection path, the v20 no-elevator fallback, the ABE key, the Telegram/WinSCP/FileZilla/wallet doc tables, the runtime x64 assembler (x64asm/buildShellcode/decryptViaInjection) and the harvest-session reporting; 6 of 15 required, never decisive alone"
        reference = "docs/families/NeedleStealer.md"

    strings:
        $ielevator  = "IElevator::DecryptData: 0x"
        $v20        = "v20 decrypt: no elevator config"
        $abe_key    = "app_bound_encrypted_key"
        $json_tg    = "json:\"telegram\""
        $json_tgf   = "json:\"telegram_files\""
        $tg_desktop = "Telegram Desktop"
        $winscp_txt = "winscp.txt"
        $winscp_pw  = "decryptWinSCPPass"
        $seco       = "tryDecryptSeco"
        $exodus     = "dumpExodus"
        $monero     = "dumpMonero"
        $x64asm     = "x64asm"
        $shellcode  = "buildShellcode"
        $decryptinj = "decryptViaInjection"
        $terminated = "ReportHarvestTerminated"

    condition:
        pe.is_pe and
        filesize < 48MB and
        6 of them
}

rule NeedleStealer_RustAgent_Support
{
    meta:
        family = "NeedleStealer"
        weight = 1
        author = "killstealers static analysis"
        description = "the remote agent's structural battery - the hidden-desktop Rust source files (hidden_desktop.rs / hidden_input.rs / client::legacy), the agent_id/auto_start config cluster, the embedded cfg.json contract, the .meta shellcode import prologue (VirtualProtect + FlushInstructionCache + NtProtectVirtualMemory) and the builder-patchable .cfg / .meta custom sections; 5 of 12 plus the section shape required, never decisive alone"
        reference = "docs/families/NeedleStealer.md"

    strings:
        $cfg_json   = "cfg.json"
        $auto_start = "auto_start"
        $agent_id   = "agent_id"
        $svc_exe    = "svc.exe"
        $taskkill   = "taskkill"
        $hd_rs      = "hidden_desktop.rs"
        $hi_rs      = "hidden_input.rs"
        $legacy     = "legacy\\client.rs"
        $vprotect   = "VirtualProtect"
        $flush      = "FlushInstructionCache"
        $ntprotect  = "NtProtectVirtualMemory"
        $debug_key  = "needle_serverneedle_secret"

    condition:
        pe.is_pe and
        filesize < 48MB and
        5 of them and
        for any i in (0 .. pe.number_of_sections - 1) :
            (pe.sections[i].name == ".cfg" or pe.sections[i].name == ".meta")
}

rule NeedleStealer_Loader_Aethsync
{
    meta:
        family = "NeedleStealer"
        weight = 2
        author = "killstealers static analysis"
        description = "the aethsync .NET Native AOT loader - the custom .gfx section (the encrypted payload container) together with the aethsync identity battery (aethsync.dll/exe version-resource names, the Peridot.DesktopUtility assembly, the Moonshine.Core shim, the NativeAOT TypeLoader marker); advisory weight: the encrypted body carries no needle bytes, attribution rides on the corpus co-occurrence and the public UnpacMe campaign analyses"
        reference = "docs/families/NeedleStealer.md"

    strings:
        $aeth_dll  = "aethsync.dll"
        $aeth_exe  = "aethsync.exe"
        $peridot   = "Peridot.DesktopUtility"
        $moonshine = "Moonshine.Core"
        $typeloader = "System.Private.TypeLoader"
        $junk      = { 2D 2C 2F 2E 2D 2C 2F 2E 2D 2C 2F 2E 2D 2C 2F 2E
                      2D 2C 2F 2E 2D 2C 2F 2E 2D 2C 2F 2E 2D 2C 2F 2E }

    condition:
        pe.is_pe and
        filesize > 4MB and
        for any i in (0 .. pe.number_of_sections - 1) :
            (pe.sections[i].name == ".gfx") and
        3 of ($aeth_dll, $aeth_exe, $peridot, $moonshine, $typeloader, $junk)
}

rule NeedleStealer_Crypter_Signed
{
    meta:
        family = "NeedleStealer"
        weight = 2
        author = "killstealers static analysis"
        description = "the Ruecker-and-Sons signed crypter stage - the German-typo Config* class cluster (ConfigVerifyer/ConfigGenerator/ConfigOpenReader/CompressDecodeConfig/EvaluateConfig/InterpreterReceiveConfig/SerializerEstimateConfig/LockConfig) with the operator-run fake-CA identity (rueckerandsons) and an Authenticode signature present; advisory weight: the encrypted body carries no needle bytes, attribution rides on the corpus co-occurrence documented in the family reference"
        reference = "docs/families/NeedleStealer.md"

    strings:
        $cfgv     = "ConfigVerifyer"
        $cfggen   = "ConfigGenerator"
        $cfgor    = "ConfigOpenReader"
        $compd    = "CompressDecodeConfig"
        $evalc    = "EvaluateConfig"
        $interpc  = "InterpreterReceiveConfig"
        $serest   = "SerializerEstimateConfig"
        $lockc    = "LockConfig"
        $ruecker  = "rueckerandsons"
        $mapvk    = "MapVirtualKeyA"

    condition:
        pe.is_pe and
        filesize < 48MB and
        4 of ($cfgv, $cfggen, $cfgor, $compd, $evalc, $interpc, $serest,
              $lockc, $mapvk) and
        $ruecker and
        pe.data_directories[4].size > 0
}
