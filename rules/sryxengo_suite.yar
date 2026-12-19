/*
    SryxenGo suite - the original Go generation of Sryxen (v0.4.5).

    The repo already covers the newer C++ rewrite as "Sryxen Stealer
    (Rewrite)" (rules/sryxen_suite.yar, MSVC 2022 stub, EndSED export
    + the 36-byte SED xor_key). This round adds the ORIGINAL generation:
    github.com/BenjiTrapp/Sryxen, fully written in Go, with its own C2
    panel - a distinct codebase with zero byte-level overlap with the
    C++ rewrite. Family name: SryxenGo.

    The kit is both the panel and the payload:

      - the panel (root module, go.mod "SryxenStealerC2" per init.bat):
        gorilla/mux routes /agents /clients /builder /logAgent and
        /generate-payload; AgentHandler/acceptor.go takes the victim
        upload (multipart "file" + OS/Name/MAC_Address fields,
        X-API-Key header validation, 1-hour per-IP rate limiting,
        25 MB cap, uploads/ dir); api-key/api-key.go mints
        "SRYXEN_" + base64(scrypt) panel keys persisted to
        api_key.json; LocalServer/Server/Router serve the builder.html
        / clients.html / home.html operator UI; Database/db.go is
        the storage.

      - the Go harvester (src/, module "sryxen"): gecko + chromium
        browsers (GetGeckoPasswords/Cookies/History/AutoFill/
        Downloads/CreditCards over key4.db/logins.json with
        CryptUnprotectData), banking/cryptowallets.go (Armory, Atomic,
        Bitcoin, Bytecoin, Coinomi, Dash, Electrum, Exodus, Litecoin,
        Monero GUI, Zephyr local wallets + the browser-extension set
        incl. Binance Chain Wallet, ExodusWeb3), socials/discord.go
        (the classic dQw4w9WgXcQ: token regex over leveldb Local
        Storage, DPAPI + AES-GCM decrypt), games (Minecraft, Epic
        Games, Ubisoft, Electronic Arts, Growtopia), vpn (ProtonVPN,
        Surfshark, OpenVPN), target/hardware.go (CPU/GPU/disks/
        motherboard/UUID/MAC into pc_specifications.json) and
        target/cfg_ws_chromium.go - the kit's signature technique:
        it launches chrome/edge/brave/opera with
        --remote-debugging-port=9222 --remote-allow-origins=*
        --headless --user-data-dir=..., reads the WebSocket debugger
        URL from http://localhost:9222/json and lifts cookies through
        the DevTools protocol. Persistence: the hardcoded
        Global\3575659c-bb47-448e-a514-22865732bbc mutex, the Run-key
        value "Microsoft Display Driver Manager" and a scheduled task
        "Microsoft Defender Threat Intelligence Handler" (schtasks
        /sc ONLOGON /rl HIGHEST).

      - the dropper template (client-stealer/template.go): constants
        botToken = "%YOUR_BOT_TOKEN%", chatID = "%YOUR_CHAT_ID%",
        serverURL = "%SERVER_URL_HERE%" + "/logAgent",
        apiKey = "%SRYXEN_API_KEY_GENERATED%" - patched by the panel's
        GeneratePayload; it refuses to run under Sysmon
        (CreateToolhelp32Snapshot walk), downloads and iex-runs the
        loader https://github.com/EvilBytecode/Sryxen/releases/
        download/v1.0.0/sryxen_loader.ps1, Compress-Archive's
        %TEMP%\<username> and uploads the zip to the panel with a
        Telegram SendDocument fallback; client-stealer/pump.go is the
        zero-pad pumper (sryxen-built.exe -> srxen-pumped.exe).

    No wild samples; the round is source-only (the repo's established
    source-kit scope). The PE-form rules are validated against inert
    synthetic PEs built for the validation record only (marker
    strings, no code); everything else validates against the source
    bytes. Nothing was ever executed.
*/

import "pe"

rule SryxenGo_Harvester_ID
{
    meta:
        family = "SryxenGo"
        weight = 3
        author = "killstealers static analysis"
        description = "the sryxen Go harvester build - the module-path function names (sryxen/games, sryxen/banking, sryxen/vpn, GetGeckoPasswords) co-occurring with the kit's signature battery: the DevTools cookie-lift flags, the hardcoded mutex GUID, the Microsoft-Display-Driver-Manager Run key, the Defender-Threat-Intelligence-Handler scheduled task, the dQw4w9WgXcQ Discord token regex and the per-module stealer names"
        reference = "docs/families/SryxenGo.md"

    strings:
        $mod_games  = "sryxen/games"
        $mod_bank   = "sryxen/banking"
        $mod_vpn    = "sryxen/vpn"
        $gecko_pw   = "GetGeckoPasswords"
        $dbgport    = "--remote-debugging-port="
        $alloworig  = "--remote-allow-origins="
        $mutex      = "3575659c-bb47-448e-a514-22865732bbc"
        $runkey     = "Microsoft Display Driver Manager"
        $schtask    = "Microsoft Defender Threat Intelligence Handler"
        $rickroll   = "dQw4w9WgXcQ:"
        $minecraft  = "minecraftstealer"
        $epic       = "epicgames_stealer"
        $growtopia  = "growtopiastealer"
        $proton     = "protonvpnStealer"
        $surfshark  = "surfsharkvpnStealer"
        $pcspec     = "pc_specifications.json"

    condition:
        pe.is_pe and
        1 of ($mod_games, $mod_bank, $mod_vpn, $gecko_pw) and
        3 of ($dbgport, $alloworig, $mutex, $runkey, $schtask, $rickroll,
              $minecraft, $epic, $growtopia, $proton, $surfshark, $pcspec)
}

rule SryxenGo_Dropper_ID
{
    meta:
        family = "SryxenGo"
        weight = 2
        author = "killstealers static analysis"
        description = "the built dropper form (the panel-patched client-stealer template) - the /logAgent upload path with the EvilBytecode sryxen_loader.ps1 delivery URL, the Sysmon check and the Compress-Archive staging; the %...% template placeholders appear only in unbuilt templates, so either 2 of the placeholders or the battery is accepted"
        reference = "docs/families/SryxenGo.md"

    strings:
        $logagent = "/logAgent"
        $loader   = "github.com/EvilBytecode/Sryxen/releases/download/v1.0.0/sryxen_loader.ps1"
        $sysmon   = "CheckForSysmon"
        $compress = "Compress-Archive"
        $ph_token = "%YOUR_BOT_TOKEN%"
        $ph_chat  = "%YOUR_CHAT_ID%"
        $ph_srv   = "%SERVER_URL_HERE%"
        $ph_key   = "%SRYXEN_API_KEY_GENERATED%"
        $apikey   = "X-API-Key"

    condition:
        pe.is_pe and
        $logagent and $loader and
        (2 of ($ph_token, $ph_chat, $ph_srv, $ph_key) or
         2 of ($sysmon, $compress, $apikey))
}

rule SryxenGo_Panel_Source
{
    meta:
        family = "SryxenGo"
        weight = 1
        author = "killstealers static analysis"
        description = "the SryxenStealerC2 panel source - the module name with the /generate-payload builder route and the panel API-key machinery (api_key.json, the SRYXEN_ key prefix, the X-API-Key header validation, the /logAgent collector); 3 of 7 required, non-PE informational"
        reference = "docs/families/SryxenGo.md"

    strings:
        $c2       = "SryxenStealerC2"
        $genpay   = "/generate-payload"
        $logagent = "/logAgent"
        $keyfile  = "api_key.json"
        $prefix   = "SRYXEN_"
        $header   = "X-API-Key"
        $acceptor = "HandleLogAgent"

    condition:
        filesize < 2MB and
        not pe.is_pe and
        3 of them
}

rule SryxenGo_Source
{
    meta:
        family = "SryxenGo"
        weight = 1
        author = "killstealers static analysis"
        description = "the Go harvester source form (src/ tree and decompiled builds) - the per-module stealer function names, the DevTools flags, the persistence identities and the Discord token regex as plain source text; 3 of 12 required, non-PE informational"
        reference = "docs/families/SryxenGo.md"

    strings:
        $games    = "minecraftstealer"
        $epic     = "epicgames_stealer"
        $growtop  = "growtopiastealer"
        $proton   = "protonvpnStealer"
        $surfsh   = "surfsharkvpnStealer"
        $gecko    = "GetGeckoPasswords"
        $dbgport  = "--remote-debugging-port="
        $jsondbg  = "http://localhost:9222/json"
        $mutex    = "3575659c-bb47-448e-a514-22865732bbc"
        $runkey   = "Microsoft Display Driver Manager"
        $schtask  = "Microsoft Defender Threat Intelligence Handler"
        $rickroll = "dQw4w9WgXcQ:"
        $wallets  = "LocalCryptoWallets"
        $browserw = "BrowserWallets"
        $binance  = "fhbohimaelbohpjbbldcngcnapndodjp"
        $canary   = "discordcanary"
        $dpapid   = "DecryptWithDPAPI"

    condition:
        filesize < 2MB and
        not pe.is_pe and
        3 of them
}
