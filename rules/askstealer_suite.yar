/*
    ASK Stealer suite - the thread-community.net cracked kit round
    (operator-supplied 620 MB archive, April 2026 build generation;
    builder-manager Docker image timestamped 2026-04-12, payload builds
    2026-04-21 / 2026-04-30, victim log captured in the shipped C2
    output directory).

    The kit is a five-component Chromium-credential stealer stack:

      - payload.dll (mingw-w64 C++17, x64, exports Run): browser-process
        self-gating (chrome.exe / brave.exe / msedge.exe via
        GetModuleFileNameA), the Local State app_bound_encrypted_key
        read, the IElevator COM elevation-service ABE bypass with a
        seven-IID battery (Chrome {708860E0-F641-4611-8895-7D867DD3675B},
        Brave {576B31AF-6369-4B6B-8560-E4B203A97A8B}, Edge
        {1FCBE96C-1697-43AF-9140-2897C7C69767}, IIDs
        {463ABECF-410D-407F-8AF5-0DF35A005CC8} /
        {1BF5208B-295F-4992-B5F4-3A9BB6494838} /
        {C9C2B807-7731-4F34-81B7-44FF7779522B} and the Edge-144+
        {8F7B6792-784D-4047-845D-1782EFBEF205}, all as UTF-16 BSTRs fed
        to CLSIDFromString/IIDFromString), bcrypt AES-256-GCM "v20"
        envelope decryption, per-profile SQLite collection over the
        nolock=1 URI trick (logins / cookies with the 32-byte domain-
        hash prefix strip / credit_cards + local_stored_cvc CVC pairing
        / local_ibans / token_service with binding_key), the NT
        handle-duplication locked-file fallback (NtQuerySystemInformation
        class 64 -> NtDuplicateObject -> NtQueryObject "\user data\"
        suffix match -> NtReadFile out of the live browser process),
        MetaMask + Phantom extension LevelDB/IndexedDB harvest, and
        %TEMP%\browser_data\<Browser>\<Profile>\{Passwords,Cookies,
        Cards,Ibans,Tokens}.json + info.txt staging.

      - shellcode.bin: the payload DLL converted to position-independent
        shellcode with the public sRDI 0.1.0 (bootstrap
        E8 00 00 00 00 59 ... queue, ReflectiveLoader from
        reflective_loader.dll, function Run, flags 1); the payload DLL
        is embedded raw and byte-exact at the tail (MZ at +0x364f in
        the shipped build).

      - DWrite.dll (Rust x86_64-pc-windows-gnu cdylib, exports
        DWriteCreateFactory + bz_internal_error from the zip crate):
        the DLL-sideloading loader. On load it stages
        %TEMP%\browser_data + systeminfo.json (MachineGuid HWID, OS,
        http://ip-api.com geolocation), APC-injects the embedded
        shellcode.bin (include_bytes!) into suspended genuine browser
        processes (CreateProcessA suspended -> VirtualAllocEx ->
        WriteProcessMemory -> VirtualProtectEx RX -> QueueUserAPC ->
        ResumeThread), waits ten seconds, zips %TEMP%\browser_data to
        browser_data_<HWID>.zip, uploads it to the build-configured
        Discord webhook (7 MB split into browser_data_<hwid>.partN_M.zip
        parts, "Browser data exfiltration [HWID: ...]" messages) and
        deletes the staging directory. The shipped build carries the
        hardcoded operator webhook
        discord.com/api/webhooks/1495262158852849787/Dyur5V32YgjulY16...
        (full IOC in docs/families/AskStealer.md).

      - the panel: Next.js + Prisma + Postgres five-service stack
        (docker-compose network ask_network), builder queue
        (/api/builder/{create,list,status,result,download}), the
        /api/gate log collector (AdmZip, systeminfo.json parse,
        credential counts, raw zip bytes into the Logs table),
        Discord-token registry (one discord.py bot per token in
        stealer_c2 reassembles the part uploads, forwards them to
        the gate and deletes the Discord evidence), builder_manager
        (Rust ELF; patches the {WEBHOOK_URL}/{browsers} template,
        drives x86_64-w64-mingw32-g++ and cargo, wraps with sRDI,
        zips sideloading/ and posts it back to the panel).

      - the delivery form: sideloading.zip = genuine signed Notion.exe
        (Electron host, 214 MB) + malicious DWrite.dll + icudtl.dat +
        v8_context_snapshot.bin. The kit also carries the XSS.AC
        DLL-sideloading demo (msgbox crate) it was taught with.

    Component rules: the payload is family-decisive through the
    seven-IID wide battery plus the unique ABE/SQLite conjunction; the
    loader is family-decisive through the dual-export shape
    (DWriteCreateFactory + bz_internal_error) with the webhook/exfil
    battery; the sRDI form requires the ASK payload marker inside so
    generic sRDI use by other families cannot fire. See
    docs/families/AskStealer.md for the full reference.
*/

import "pe"

rule AskStealer_Payload_ID
{
    meta:
        family = "ASK Stealer"
        weight = 3
        author = "killstealers static analysis"
        description = "native mingw C++ payload identification - the IElevator COM ABE-bypass seven-IID battery (Chrome/Brave/Edge elevator CLSIDs and v1/v2 IIDs, UTF-16 for CLSIDFromString) co-occurring with the Local State app_bound_encrypted_key read and the kit's exact collection-SQL set; 3 of 7 GUIDs, the ABE key and profiles_order, and 2 of 6 queries all required"
        reference = "docs/families/AskStealer.md"

    strings:
        // Chrome / Brave / Edge elevation-service CLSIDs (COM class 3)
        $clsid_chrome = "708860E0-F641-4611-8895-7D867DD3675B" wide
        $clsid_brave  = "576B31AF-6369-4B6B-8560-E4B203A97A8B" wide
        $clsid_edge   = "1FCBE96C-1697-43AF-9140-2897C7C69767" wide
        // Chrome/Brave IElevator v1 and v2, Edge IElevator + Edge-144 v2
        $iid_chromium_v1 = "463ABECF-410D-407F-8AF5-0DF35A005CC8" wide
        $iid_chromium_v2 = "1BF5208B-295F-4992-B5F4-3A9BB6494838" wide
        $iid_edge_v1     = "C9C2B807-7731-4F34-81B7-44FF7779522B" wide
        $iid_edge_v2     = "8F7B6792-784D-4047-845D-1782EFBEF205" wide
        // the Local State key this battery is built to unwrap
        $abe_key        = "app_bound_encrypted_key"
        $profiles_order = "profiles_order"
        // the kit's exact six collection queries
        $sql_logins = "SELECT origin_url, username_value, password_value FROM logins"
        $sql_cookies = "SELECT host_key, name, path, is_secure, is_httponly, expires_utc, encrypted_value FROM cookies"
        $sql_cvc = "SELECT guid, value_encrypted FROM local_stored_cvc"
        $sql_cards = "SELECT guid, name_on_card, expiration_month, expiration_year, card_number_encrypted FROM credit_cards"
        $sql_ibans = "SELECT value_encrypted, nickname FROM local_ibans"
        $sql_tokens = "SELECT service, encrypted_token, binding_key FROM token_service"

    condition:
        pe.is_pe and
        filesize < 32MB and
        3 of ($clsid_*, $iid_*) and
        all of ($abe_key, $profiles_order) and
        2 of ($sql_*)
}

rule AskStealer_Payload_Support
{
    meta:
        family = "ASK Stealer"
        weight = 1
        author = "killstealers static analysis"
        description = "payload structural battery - the info.txt staging formats, the nolock=1 SQLite URI trick, the NT handle-duplication battery, the MetaMask/Phantom extension IDs, the LevelDB harvest paths and the mingw section+export shape; 8 of 12 required, never decisive alone"
        reference = "docs/families/AskStealer.md"

    strings:
        $mk    = "Master Key: "
        $ud    = "User Data Dir: "
        $prof  = "Profiles:"
        $bdata = "browser_data"
        $exts  = "Extensions_Data"
        $nolock2 = "?nolock=1"
        $ntsys  = "NtQuerySystemInformation"
        $ntdup  = "NtDuplicateObject"
        $ntread = "NtReadFile"
        $ntobj  = "NtQueryObject"
        $userdata = "\\user data\\" wide
        $metamask  = "nkbihfbeogaeaoehlefnkodbefgpgknn"
        $phantom   = "bfnaelmomeimhlpmgjnjophhpkkoljpa"
        $extset    = "Local Extension Settings"
        $leveldb   = "indexeddb.leveldb"
        $extprefix = "chrome-extension_"
        $sqlite    = "3.49.1"
        $gcm       = "ChainingModeGCM" wide
        $v20       = "v20" ascii

    condition:
        pe.is_pe and
        filesize < 32MB and
        8 of ($mk, $ud, $prof, $bdata, $exts, $nolock2, $ntsys,
              $ntdup, $ntread, $ntobj, $userdata, $metamask, $phantom,
              $extset, $leveldb, $extprefix, $sqlite, $gcm, $v20)
}

rule AskStealer_Payload_Source
{
    meta:
        family = "ASK Stealer"
        weight = 1
        author = "killstealers static analysis"
        description = "the kit's C++/Rust source form (main.cpp / recon.cpp / abe_decrypt.cpp / data_collector.cpp / unlock.cpp / loader lib.rs and lib_template.rs) - the GUID battery, the ABE master-key call chain, the collection-SQL/URI/NT fragments, the loader template placeholders and the staging formats as plain source text; 3 of 12 required, non-PE informational (the compiled binaries hit the binary rules above)"
        reference = "docs/families/AskStealer.md"

    strings:
        $s_guid1 = "463ABECF-410D-407F-8AF5-0DF35A005CC8"
        $s_guid2 = "708860E0-F641-4611-8895-7D867DD3675B"
        $s_guid3 = "1FCBE96C-1697-43AF-9140-2897C7C69767"
        $s_abe   = "app_bound_encrypted_key"
        $s_dmk   = "DecryptMasterKey"
        $s_exjson = "ExtractJsonString"
        $s_dall  = "DecryptAllPasswords"
        $s_logins = "FROM logins"
        $s_nolock = "?nolock=1"
        $s_userdat = "\\user data\\"
        $s_nt    = "NtQuerySystemInformation"
        $s_dwrite = "DWriteCreateFactory"
        $s_tmpl  = "{WEBHOOK_URL}"
        $s_sysinfo = "systeminfo.json"
        $s_mk    = "Master Key: "
        $s_bdata = "browser_data"
        $s_exfil = "exfiltrate_data"
        $s_exfilmsg = "Browser data exfiltration"
        $s_ipapi = "ip-api"
        $s_mguid = "MachineGuid"

    condition:
        filesize < 2MB and
        not pe.is_pe and
        3 of them
}

rule AskStealer_Loader_ID
{
    meta:
        family = "ASK Stealer"
        weight = 3
        author = "killstealers static analysis"
        description = "Rust DWrite.dll sideloading loader identification - the dual-export shape (the hijacked DirectWrite export DWriteCreateFactory plus bz_internal_error from the statically linked zip crate's bzip2) together with the Discord webhook exfil channel or the 'Browser data exfiltration' message battery and the \\browser_data staging path"
        reference = "docs/families/AskStealer.md"

    strings:
        $webhook = /https:\/\/discord[.]com\/api\/webhooks\/[0-9]{15,}\/[A-Za-z0-9_-]{40,}/ ascii
        $exfil1  = "Browser data exfiltration"
        $exfil2  = "[-] Failed to write systeminfo.json: "
        $exfil3  = "[+] Injecting into "
        $bd      = "\\browser_data"
        $mkzip   = "browser_data_"
        $hwid    = "[HWID: "

    condition:
        pe.is_pe and
        pe.exports("DWriteCreateFactory") and
        pe.exports("bz_internal_error") and
        $bd and
        3 of ($webhook, $exfil1, $exfil2, $exfil3, $mkzip, $hwid)
}

rule AskStealer_Loader_Support
{
    meta:
        family = "ASK Stealer"
        weight = 1
        author = "killstealers static analysis"
        description = "loader support battery - the MachineGuid HWID read, the ip-api.com geolocation, the systeminfo.json staging file, the three genuine-browser injection targets, the APC-injection Win32 battery and the ask_loader/src-lib.rs Rust build artifacts; 5 of 9 required, never decisive alone"
        reference = "docs/families/AskStealer.md"

    strings:
        $reg   = "SOFTWARE\\Microsoft\\Cryptography"
        $guid  = "MachineGuid"
        $geo   = /ip-api[.]com/
        $sysinfo = "systeminfo.json"
        $chrome = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
        $edge   = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"
        $brave  = "C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe"
        $ask    = "ask_loader"
        $lib    = "src/lib.rs"

    condition:
        pe.is_pe and
        5 of ($reg, $guid, $geo, $sysinfo, $chrome, $edge, $brave, $ask, $lib)
}

rule AskStealer_SRDI_Shellcode
{
    meta:
        family = "ASK Stealer"
        weight = 2
        author = "killstealers static analysis"
        description = "the sRDI-wrapped payload form (shellcode.bin, and the same bytes embedded in DWrite.dll via include_bytes!) - the public sRDI x64 bootstrap (call+pop r10, stack-alignment and the 0x5 flag store) co-occurring with the raw embedded payload DLL that still carries the ABE key marker; requires the ASK payload marker inside so generic sRDI use by other families cannot fire"
        reference = "docs/families/AskStealer.md"

    strings:
        $boot = { E8 00 00 00 00 59 49 89 C8 56 48 89 E6 48 83 E4 F0
                  48 83 EC 30 48 89 4C 24 20 48 83 6C 24 20 05 }
        $mz   = "MZ"
        $abe  = "app_bound_encrypted_key"
        $prof = "profiles_order"

    condition:
        filesize < 64MB and
        $boot and $mz and
        2 of ($abe, $prof)
}

rule AskStealer_Sideloading_Package
{
    meta:
        family = "ASK Stealer"
        weight = 2
        author = "killstealers static analysis"
        description = "the delivery package (sideloading.zip and its unpacked directory) - a ZIP whose local-header name set is exactly the hijack bundle: the genuine Electron host Notion.exe, the malicious DWrite.dll and the two Notion support files; all four names co-occurring in the raw byte stream"
        reference = "docs/families/AskStealer.md"

    strings:
        $dwrite = "DWrite.dll"
        $notion = "Notion.exe"
        $icu    = "icudtl.dat"
        $v8     = "v8_context_snapshot.bin"

    condition:
        filesize > 1KB and
        filesize < 512MB and
        uint16(0) == 0x4B50 and
        all of them
}

rule AskStealer_Log_Artifact
{
    meta:
        family = "ASK Stealer"
        weight = 1
        author = "killstealers static analysis"
        description = "an exfiltrated log archive (browser_data_<hwid>.zip, single or reassembled from .partN_M parts) - the ASK output-file naming set (Ibans.json + Tokens.json + Extensions_Data) is unique to this kit's %TEMP%\\browser_data staging layout; non-PE, matches the staged evidence directly"
        reference = "docs/families/AskStealer.md"

    strings:
        $ibans = "Ibans.json"
        $toks  = "Tokens.json"
        $extd  = "Extensions_Data"
        $info  = "info.txt"
        $bd    = "browser_data"

    condition:
        filesize > 100KB and
        filesize < 512MB and
        uint16(0) == 0x4B50 and
        3 of them
}

rule AskStealer_Panel_Source
{
    meta:
        family = "ASK Stealer"
        weight = 1
        author = "killstealers static analysis"
        description = "the Next.js control panel source (gate/builder/discord_tokens routes, prisma schema) - the /api/gate log collector (AdmZip + systeminfo.json + credential counting into prisma.logs), the builder queue (webhook + browsers into prisma.builder) and the Discord-token registry; any of the three route groups; non-PE, informational"
        reference = "docs/families/AskStealer.md"

    strings:
        $gate_logs  = "prisma.logs.create"
        $gate_sys   = "systeminfo.json"
        $gate_cards = "creditCards"
        $bld_create = "prisma.builder.create"
        $bld_hook   = "Webhook URL required"
        $tk_model   = "model DiscordToken"
        $tk_route   = "prisma.discordToken"
        $dc_net     = "ask_network"
        $dc_pg      = "ask_postgres"
        $dc_c2      = "stealer_c2"
        $dc_pass    = "ask:askpass"

    condition:
        filesize < 2MB and
        not pe.is_pe and
        ( all of ($gate_*) or all of ($bld_*) or
          any of ($tk_model, $tk_route) or 2 of ($dc_*) )
}

rule AskStealer_Builder_Infra
{
    meta:
        family = "ASK Stealer"
        weight = 1
        author = "killstealers static analysis"
        description = "the build pipeline (the builder_manager Rust ELF, compile.rs, the mingw command file, the builder Dockerfile) - the x86_64-w64-mingw32-g++ payload compile together with the sRDI wrapper, the ask_loader template patching and the panel polling endpoint; non-PE-or-ELF informational"
        reference = "docs/families/AskStealer.md"

    strings:
        $gpp   = "x86_64-w64-mingw32-g++"
        $srdi  = "generate_shellcode"
        $rload = "reflective_loader"
        $tmpl  = "lib_template.rs"
        $ask   = "ask_loader"
        $api   = "frontend:3000/api/builder"
        $mpath = "--manifest-path"
        $wgnu  = "x86_64-pc-windows-gnu"
        $gc    = "-Wl,--gc-sections"
        $sqlo  = "sqlite3.o"
        $whk   = "{WEBHOOK_URL}"
        $bpath = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
        $stlib = "-static-libstdc++"
        $gen   = "generate_loader"
        $bvec  = "build_browsers_vec"

    condition:
        filesize < 32MB and
        not pe.is_pe and
        3 of ($gpp, $srdi, $rload, $tmpl, $ask, $api, $mpath, $wgnu,
              $gc, $sqlo, $whk, $bpath, $stlib, $gen, $bvec)
}

rule AskStealer_C2_Relay
{
    meta:
        family = "ASK Stealer"
        weight = 1
        author = "killstealers static analysis"
        description = "the stealer_c2 Discord relay (discord_bot.py / its __pycache__ artifacts) - the browser_data_<hwid>.partN_M.zip reassembly regex together with the /api/gate forward and the discord.py bot surface; non-PE informational"
        reference = "docs/families/AskStealer.md"

    strings:
        $rx    = "browser_data_"
        $pgrp  = "(?P<hwid>"
        $pgrp2 = "(?P<part>"
        $pgrp3 = "(?P<uuid>"
        $gate  = "/api/gate"
        $bot   = "discord.ext"
        $intent = "message_content"
        $pat   = "PART_PATTERN"

    condition:
        filesize < 2MB and
        not pe.is_pe and
        $rx and
        2 of ($pgrp, $pgrp2, $pgrp3, $gate, $bot, $intent, $pat)
}
