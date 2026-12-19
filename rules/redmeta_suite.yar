/*
 * ============================================================================
 *  RedMeta YARA Suite - RedLine / Meta Stealer Detection
 * ============================================================================
 *  Max-hunting rule set derived from full static reverse engineering of both
 *  MaaS packages (stubs, builders, C2 panels, dropped data files).
 *
 *  Families:
 *   - RedLine  (.NET WCF stealer, B64+XOR config, marker-interleave strings)
 *   - Meta     (.NET WCF stealer, RedLine lineage, AES-CBC "Announcers" vault)
 *
 *  Coverage: stubs (built + unbuilt), builders, C2 panel binaries, panel data
 *  files, decoy stages, campaign-specific indicators.
 *
 *  Author:  Malware Analysis Agent
 *  Date:    2026-12-14
 *  TLP:     AMBER
 * ============================================================================
 */

private rule IS_DOTNET
{
    condition:
        // PE with a non-zero CLR runtime header data directory (index 14)
        uint16(0) == 0x5A4D and
        (
            (uint16(uint32(0x3C) + 0x18) == 0x10B and uint32(uint32(0x3C) + 0x18 + 96 + 112) != 0) or
            (uint16(uint32(0x3C) + 0x18) == 0x20B and uint32(uint32(0x3C) + 0x18 + 112 + 112) != 0)
        )
}

/* ========================================================================== */
/* REDLINE - STUB RULES                                                        */
/* ========================================================================== */

rule REDLINE_STUB_HIGH_CONF
{
    meta:
        family      = "RedLine"
        type        = "stub"
        description = "RedLine stealer stub - WCF auth key + stealer module classes"
        reference    = "WCF net.tcp C2, hardcoded auth c74790bd166600f1f665c8ce201776eb"
        confidence   = "high"
    strings:
        $auth       = "c74790bd166600f1f665c8ce201776eb" ascii wide
        $cls1       = "AllWallets" ascii
        $cls2       = "RosComNadzor" ascii
        $cls3       = "PartsSender" ascii
        $cls4       = "FullInfoSender" ascii
        $cls5       = "ConfigReader" ascii
        $cls6       = "ConnectionProvider" ascii
        $cls7       = "EntityResolver" ascii
        $cls8       = "BrEx" ascii
    condition:
        IS_DOTNET and $auth and 3 of ($cls*)
}

rule REDLINE_MARKER_INTERLEAVE_STRINGS
{
    meta:
        family      = "RedLine"
        type        = "stub"
        description = "RedLine marker-interleave string obfuscation - .NET type names inserted into real strings"
        reference    = "StringDecrypt strips markers at runtime; LEnvironmentogiEnvironmentn DatEnvironmenta = 'Login Data'"
        confidence   = "high"
    strings:
        $m1 = "LEnvironmentogiEnvironmentn DatEnvironmenta" wide ascii
        $m2 = "CoCryptographyokieCryptographys" wide ascii
        $m3 = "OFileInfopeFileInfora GFileInfoX StabFileInfole" wide ascii
        $m4 = "ExtGenericension CooGenerickies" wide ascii
        $m5 = "cFileStreamredFileStreamit_cFileStreamardFileStreams" wide ascii
        $m6 = "ApGenericpDaGenericta\\RGenericoamiGenericng\\" wide ascii
        $m7 = "OpLinqera GLinqX" wide ascii
    condition:
        2 of them
}

rule REDLINE_STUB_CLUSTER
{
    meta:
        family      = "RedLine"
        type        = "stub-cluster"
        description = "RedLine-era .NET stealer cluster - WCF + protobuf + AES-GCM stack"
        confidence   = "medium"
        note         = "May catch related families sharing the codebase; verify manually"
    strings:
        $net_tcp     = "net.tcp://" ascii wide
        $strings_dec = "StringDecrypt" ascii
        $aes         = "AesGcm256" ascii
        $gcm1        = "GcmBlockCipher" ascii
        $gcm2        = "Tables8kGcmMultiplier" ascii
        $gcm3        = "AesFastEngine" ascii
        $cfg         = "ConnectionProvider" ascii
        $env         = "EnvironmentChecker" ascii
        $resolver    = "EntityResolver" ascii
    condition:
        IS_DOTNET and filesize < 3MB and
        $net_tcp and $strings_dec and 3 of ($gcm*, $aes, $cfg, $env, $resolver)
}

rule REDLINE_HARDCODED_PROXY_IOC
{
    meta:
        family      = "RedLine"
        type        = "stub-tactic"
        description = "RedLine browser-shortcut proxy hijack - fixed --proxy-server argument"
        reference    = "EnvironmentChecker rewrites browser .lnk with --proxy-server=217.65.2.14:3333 (T1554)"
        confidence   = "high"
    strings:
        $proxy = "--proxy-server=\"217.65.2.14:3333\"" wide ascii
    condition:
        $proxy
}

rule REDLINE_BUILT_CONFIG_HEURISTIC
{
    meta:
        family      = "RedLine"
        type        = "stub-config"
        description = "Built RedLine sample heuristic: Arguments cctor fields + WCF stack + config decryption"
        note         = "Extract config with RedMetaSuite.exe (B64-XOR-B64 with Key field)"
        confidence   = "medium"
    strings:
        $f_ip   = "IP" ascii
        $f_id   = "ID" ascii
        $f_key  = "Key" ascii
        $f_msg  = "Message" ascii
        $f_ver  = "Version" ascii
        $args   = "Arguments" ascii
        $net    = "net.tcp://" ascii wide
        $b64tbl = "FromBase64CharArray" ascii
    condition:
        IS_DOTNET and $args and $net and $b64tbl and all of ($f_*)
}

/* ========================================================================== */
/* REDLINE - BUILDER / PANEL / DATA                                            */
/* ========================================================================== */

rule REDLINE_BUILDER
{
    meta:
        family      = "RedLine"
        type        = "builder"
        description = "RedLine builder - dnlib-based config patcher, ships stub in 'build' resource"
        confidence   = "high"
    strings:
        $mod      = "RedlineBuilder" ascii
        $res      = "RedlineBuilder.Resources" wide ascii
        $build    = "build.exe" wide ascii
        $ipn      = "IP Not specified" wide
        $idn      = "ID Not specified" wide
        $arg_ip   = "-ip" wide
        $arg_key  = "-key" wide
        $args     = "Arguments" ascii
        $dnlib    = "dnlib.DotNet" ascii
    condition:
        IS_DOTNET and $mod and $dnlib and $args and 2 of ($res, $build, $ipn, $idn, $arg_ip, $arg_key)
}

rule REDLINE_PANEL_BINARY
{
    meta:
        family      = "RedLine"
        type        = "c2-panel"
        description = "RedLine C2 admin panel - WCF service host, guest links, log DB"
        confidence   = "high"
    strings:
        $svc     = "RedLineService" ascii
        $guest1  = "GuestLinksDb" ascii
        $guest2  = "GuestFilesDb" ascii
        $logs    = "UserLogsDb" ascii
        $cookie  = "CookieHelper" ascii
        $ipdb    = "IpDb" ascii
        $auth    = "X-Forwarded-For" ascii
    condition:
        IS_DOTNET and $svc and 3 of ($guest1, $guest2, $logs, $cookie, $ipdb, $auth)
}

rule REDMETA_PANEL_SETTINGS_JSON
{
    meta:
        family      = "RedLine/Meta"
        type        = "panel-data"
        description = "RedLine/Meta C2 panel settings file - grabbing toggles + DDPatterns schema"
        confidence   = "high"
    strings:
        $g1 = "GrabBrowsers" ascii
        $g2 = "GrabWallets" ascii
        $g3 = "GrabDiscord" ascii
        $g4 = "GrabTelegram" ascii
        $g5 = "AntiDuplicate" ascii
        $g6 = "BlacklistedCountry" ascii
        $g7 = "GrabPaths" ascii
        $tg = "TelegramBotToken" ascii
        $dd = "DDPatterns" ascii
    condition:
        filesize < 1MB and 5 of ($g*, $dd, $tg)
}

rule REDLINE_WALLET_PARSER_CONFIG
{
    meta:
        family      = "RedLine"
        type        = "panel-data"
        description = "RedLine wallet parser config - 10-wallet target list schema"
        confidence   = "high"
    strings:
        $w1 = "Armory" ascii
        $w2 = "\"Atomic\"" ascii
        $w3 = "Coinomi" ascii
        $w4 = "Electrum" ascii
        $w5 = "Exodus" ascii
        $w6 = "Guarda" ascii
        $w7 = "\"Jaxx\"" ascii
        $w8 = "wallet.dat" ascii
    condition:
        filesize < 1MB and 6 of them
}

rule REDLINE_CAMPAIGN_TELEGRAM_BOT
{
    meta:
        family      = "RedLine"
        type        = "campaign-ioc"
        description = "Campaign-specific Telegram bot token from panel settings"
        note         = "Bot ID 5999607860 - operator notification channel"
        confidence   = "high"
    strings:
        $bot = "5999607860:AAErlh38CFNZ1SkfvCvNVDApuLohHBwSN6g" ascii
    condition:
        $bot
}

/* ========================================================================== */
/* META - STUB RULES                                                           */
/* ========================================================================== */

rule META_STUB_HIGH_CONF
{
    meta:
        family      = "Meta (RedLine successor)"
        type        = "stub"
        description = "Meta stealer stub - WCF auth key + renamed module classes"
        reference    = "WCF net.tcp C2, hardcoded auth 2a5583aca2535aad03d3989b4fac929b"
        confidence   = "high"
    strings:
        $auth  = "2a5583aca2535aad03d3989b4fac929b" ascii wide
        $c1    = "FieldRoot13" ascii
        $c2    = "GClass1" ascii
        $c3    = "FieldRootReaderSql" ascii
        $c4    = "Extembus" ascii
        $c5    = "DeviceMonitor" ascii
        $c6    = "WinApiFile" ascii
        $c7    = "BerkeleyDB" ascii
    condition:
        IS_DOTNET and $auth and 2 of ($c*)
}

rule META_TEMPLATE_PLACEHOLDERS
{
    meta:
        family      = "Meta"
        type        = "stub-unbuilt"
        description = "UNBUILT Meta builder stub - AMETA placeholder strings still present"
        note         = "Template resource inside MetaBuilder.exe or an operator's unbuilt stub"
        confidence   = "high"
    strings:
        $p1 = "AMETASTEALERSTUBIP:AMETASTEALERSTUBPORT" wide ascii
        $p2 = "AMETAIDFORREPLACE" wide ascii
    condition:
        1 of them
}

rule META_AES_VAULT_KEYS
{
    meta:
        family      = "Meta"
        type        = "stub"
        description = "Meta SmartAssembly-style AES-256-CBC string vault - master 'Announcers' + key material"
        reference    = "Keys = B64(XOR(B64(x),'Announcers')); ciphertexts byte-reversed in FieldRVA blobs"
        confidence   = "high"
    strings:
        $master = "Announcers" wide ascii
        $k1     = "FV40ACQFNSomHjU6PAMFBjQ9Hh0MAA1dEDglFTwmcBcNOEFdBj0wAxQoBioWAw8RPBkTXSJfLyAuIUJO" wide
        $k2     = "JRQsKS8AISskJhhcIwEnBjIMSxgPODw+LzstPCcncVc=" wide
    condition:
        $master and 1 of ($k1, $k2)
}

rule META_STUB_CLUSTER
{
    meta:
        family      = "Meta"
        type        = "stub-cluster"
        description = "Meta stealer cluster - FieldRoot* renamed classes + crypto stack + WCF"
        confidence   = "medium"
    strings:
        $fr13   = "FieldRoot13" ascii
        $gclass = "GClass0" ascii
        $b64    = "FromBase64CharArray" ascii
        $aes    = "AesGcm256" ascii
        $net    = "net.tcp://" ascii wide
        $tg     = "tdata" wide ascii
        $nospy  = "Please, crypt file to hide this message" wide ascii
    condition:
        IS_DOTNET and $b64 and 2 of ($fr13, $gclass, $aes, $net, $tg, $nospy)
}

rule META_HOMOGLYPH_MARKER_DIR
{
    meta:
        family      = "Meta"
        type        = "stub-tactic"
        description = "Meta infection marker dir - Microsoft\\Windоws with Cyrillic homoglyph o"
        reference    = "Repeat-infection marker, 3-month TTL, %LocalAppData%\\Microsoft\\Windоws"
        confidence   = "high"
    strings:
        // "Microsoft\Windоws" - the 'o' in Windows is U+043E Cyrillic o
        // FIX (KillStealers QA, 2026-12-14): the original $m_wide used
        // "...\xd0\xbes" with the wide modifier, which YARA widens to
        // D0 00 BE 00 ("Ð¾") instead of the UTF-16LE bytes for U+043E
        // (3E 04). Replaced with an explicit hex string. The original
        // $m_utf8 encoded "...Windоxs" (x instead of w); corrected to
        // "...Windоws".
        $m_wide = { 4D 00 69 00 63 00 72 00 6F 00 73 00 6F 00 66 00
                    74 00 5C 00 57 00 69 00 6E 00 64 00 3E 04 77 00 73 00 }
        $m_utf8 = "Microsoft\\Wind\xd0\xbews" ascii
    condition:
        1 of them
}

rule META_ANTI_ANALYSIS_CLASS
{
    meta:
        family      = "Meta"
        type        = "stub-tactic"
        description = "Meta fresh-VM / anti-analysis checks - Class3 smethod timing + EventLog probe"
        reference    = "Sleep(2000) vs 1.5s threshold; System EventLog first-entry age < 1 day = VM"
        confidence   = "medium"
    strings:
        $c3  = "Class3" ascii
        $sm0 = "smethod_0" ascii
        $sm1 = "smethod_1" ascii
        $sm2 = "smethod_2" ascii
        $p1  = "EventLogEntry" ascii
        $p2  = "TimeGenerated" ascii
    condition:
        IS_DOTNET and $c3 and $sm0 and $sm1 and $sm2 and 1 of ($p1, $p2)
}

rule META_WALLET_EXTENSION_HUNT
{
    meta:
        family      = "Meta"
        type        = "stub-tactic"
        description = "Meta crypto-wallet extension targeting - Phantom IndexedDB + Discord token regex"
        reference    = "chrome-extension hnfanknocfeofbddgcijnmhnfnkdnaad = Phantom wallet"
        confidence   = "high"
    strings:
        $phantom = "chrome-extension_hnfanknocfeofbddgcijnmhnfnkdnaad" wide ascii
        $dtoken  = "dQw4w9WgXcQ" wide ascii
        $dapi    = "discord.com/api/v9/users/@me" wide ascii
        $coin    = "Coinbase" wide ascii
        // StormKitty-lineage negative guards (v0.4.5): the AppHelper
        // generation (Collector/Swapper/KeyLog/AppHelper namespaces) is a
        // wallet+Discord hunter and satisfies 2-of through the generic
        // dQw4w9WgXcQ/Coinbase pair alone. RedLine/Meta builds carry no
        // AppHelper identity, so their coverage is unchanged (same
        // negative-guard shape as the v0.4.3 Warden sqlite fix).
        $skguard1 = "AppHelper" wide
        $skguard2 = "Collector.Banking" ascii
        $skguard3 = "Swapper" ascii
    condition:
        2 of ($phantom, $dtoken, $dapi, $coin) and
        not 1 of ($skguard*)
}

/* ========================================================================== */
/* META - BUILDER / PANEL / DATA / STAGES                                     */
/* ========================================================================== */

rule META_BUILDER_LINEAGE
{
    meta:
        family      = "Meta"
        type        = "builder"
        description = "MetaBuilder - RedLine builder source recompiled for Meta (namespace RedlineBuilder retained)"
        reference    = "Lineage evidence: Meta builder derived from RedLine builder codebase"
        confidence   = "high"
    strings:
        $ns     = "RedlineBuilder" ascii
        $res    = "RedlineBuilder.Resources" wide ascii
        $build  = "build.exe" wide ascii
        $ipn    = "IP Not specified" wide
        $idn    = "ID Not specified" wide
        $args   = "Arguments" ascii
        $dnlib  = "dnlib.DotNet" ascii
    condition:
        IS_DOTNET and $ns and $dnlib and $args and 2 of ($res, $build, $ipn, $idn)
}

rule META_PANEL_BINARY
{
    meta:
        family      = "Meta"
        type        = "c2-panel"
        description = "Meta C2 admin panel binary - GuestLinks/GuestFiles + extension watchlist logic"
        confidence   = "high"
    strings:
        $guest1 = "GuestLinksDb" ascii
        $guest2 = "GuestFilesDb" ascii
        $ext    = "BrowserExtensions" ascii
        $svc    = "MetaService" ascii
        $logdb  = "UserLogsDb" ascii
        $auto   = "AutoRefreshCookies" ascii
    condition:
        IS_DOTNET and 3 of ($guest1, $guest2, $ext, $svc, $logdb, $auto)
}

rule META_PANEL_BROWSER_EXTENSIONS_LIST
{
    meta:
        family      = "Meta"
        type        = "panel-data"
        description = "Meta panel crypto-extension watchlist data (279 extensions)"
        confidence   = "high"
    strings:
        $e1 = "cgeeodpfagjceefieflmdfphplkenlfk|EVER Wallet" ascii
        $e2 = "BrowserExtensions" ascii
        $e3 = "hnfanknocfeofbddgcijnmhnfnkdnaad" ascii
    condition:
        filesize < 2MB and $e2 and 1 of ($e1, $e3)
}

rule META_CICD_ENVVAR_TARGETS
{
    meta:
        family      = "Meta"
        type        = "panel-data"
        description = "Meta systemVars.txt - CI/CD and cloud secret environment variable target list"
        reference    = "AWS/Azure/Binance/GitHub/Heroku/Twilio token harvesting list"
        confidence   = "high"
    strings:
        $v1 = "AWS_ACCESS_KEY_ID" ascii
        $v2 = "BITTREX_API_SECRET" ascii
        $v3 = "OKTA_CLIENT_TOKEN" ascii
        $v4 = "VULTR_ACCESS" ascii
        $v5 = "HEROKU_API_KEY" ascii
        $v6 = "STRIPE_API_KEY" ascii
    condition:
        filesize < 200KB and 4 of them
}

rule META_DECOY_QEMU_STAGE
{
    meta:
        family      = "Meta"
        type        = "stage-decoy"
        description = "Meta embedded decoy stage - fake QEMU guest agent (idle-loop .NET PE)"
        reference    = "Internal module 'semu-ga', AssemblyTitle 'qemu-ga', drops \\qemu-ga.exe"
        confidence   = "high"
    strings:
        $t1 = "qemu-ga" wide
        $t2 = "semu-ga" ascii
    condition:
        IS_DOTNET and all of them
}

/* ========================================================================== */
/* SHARED - PROTOCOL / CRYPTO / LINEAGE / DATA                                 */
/* ========================================================================== */

rule REDMETA_WCF_C2_PROTOCOL
{
    meta:
        family      = "RedLine/Meta"
        type        = "shared-protocol"
        description = "RedLine/Meta WCF C2 protocol fingerprint - NetTcpBinding + Authorization/ns1 header"
        reference    = "net.tcp://host:port/ with MessageHeader(Authorization, ns1, <family auth key>)"
        confidence   = "high"
    strings:
        $net    = "net.tcp://" wide ascii
        $ns1    = "ns1" wide ascii
        $auth   = "Authorization" wide ascii
        $cert   = "ServiceCertificate" ascii
        $quotas = "MaxNameTableCharCount" ascii
        $maxd   = "44567654" ascii
    condition:
        IS_DOTNET and $net and $ns1 and $auth and 2 of ($cert, $quotas, $maxd)
}

rule REDMETA_BOUNCYCASTLE_AESGCM_STACK
{
    meta:
        family      = "RedLine/Meta"
        type        = "shared-crypto"
        description = "Embedded BouncyCastle AES-GCM stack used to encrypt exfiltrated browser data"
        reference    = "AesGcm256 + GcmBlockCipher/Tables8kGcmMultiplier - log encryption"
        confidence   = "medium"
        note         = "Hits any assembly embedding this BouncyCastle subset; combine with context"
    strings:
        $a1 = "AesGcm256" ascii
        $a2 = "GcmBlockCipher" ascii
        $a3 = "Tables8kGcmMultiplier" ascii
        $a4 = "AesFastEngine" ascii
        $a5 = "InvalidCipherTextException" ascii
    condition:
        IS_DOTNET and 4 of them
}

rule REDMETA_STRING_DECRYPT_CLASS
{
    meta:
        family      = "RedLine/Meta"
        type        = "shared-crypto"
        description = "Shared StringDecrypt implementation - Base64/XOR/Base64 chain"
        reference    = "Identical in RedLine stub, Meta stub and both builders"
        confidence   = "medium"
    strings:
        $s1 = "StringDecrypt" ascii
        $s2 = "FromBase64CharArray" ascii
        $s3 = "ConvertFromUtf32" ascii
        $s4 = "keyOff" wide ascii
        $s5 = "keyLen" wide ascii
    condition:
        IS_DOTNET and $s1 and $s2 and 2 of ($s3, $s4, $s5)
}

rule REDMETA_PANEL_COMMON_CODEBASE
{
    meta:
        family      = "RedLine/Meta"
        type        = "shared-panel"
        description = "Shared panel codebase classes (both families ship the same panel skeleton)"
        confidence   = "high"
    strings:
        $p1 = "GuestLinksDb" ascii
        $p2 = "GuestFilesDb" ascii
        $p3 = "UserLogsDb" ascii
        $p4 = "PageController" ascii
        $p5 = "LazyLoader" ascii
    condition:
        IS_DOTNET and 3 of them
}

rule REDMETA_SERVICE_SETTINGS_JSON
{
    meta:
        family      = "RedLine/Meta"
        type        = "panel-data"
        description = "Panel service settings schema - C2 Port + GuestPort + GuestAdress keys"
        note         = "Default ports 1912/1911; operators customize (observed 27667/24620)"
        confidence   = "high"
    strings:
        $p1 = /\"Port\"[ ]*:[ ]*[0-9]{2,5}/ ascii
        $p2 = /\"GuestPort\"[ ]*:[ ]*[0-9]{2,5}/ ascii
        $p3 = "GuestAdress" ascii
    condition:
        filesize < 200KB and 2 of them
}

rule REDMETA_IPDB_GEO_DATABASE
{
    meta:
        family      = "RedLine/Meta"
        type        = "panel-data"
        description = "Panel IP geolocation database (IpDb.BIN / Ipv6Db.BIN)"
        confidence   = "medium"
    strings:
        $bin1 = "IpDb" ascii
        $geo  = "UseMemoryMappedFile" ascii
    condition:
        filesize > 1MB and all of them
}

rule REDMETA_EXTIP_SERVICE
{
    meta:
        family      = "RedLine/Meta"
        type        = "shared-weak"
        description = "External IP lookup service api.ip.sb (weak signal, use as corroboration)"
        confidence   = "low"
    strings:
        $ip1 = "https://api.ip.sb/ip" wide ascii
    condition:
        $ip1
}
