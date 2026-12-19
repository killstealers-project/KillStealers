/*
 * Aesthetic — YARA rule suite v1.0
 * Family : Aesthetic (".NET stealer branded 'Aesthetic by Arsentiy'; InteliX
 *          collector lineage; LiberiumRAT 3.1 [RECODE] panel backend")
 * Lineages covered:
 *   [A] Old "Stub" builder, steal-only builds (Stealer_20260710_*.exe): .NET PE,
 *       assembly/module identity "Stub", managed resource "Stealer.config.json",
 *       5-key plaintext config (delivery/botToken/chatId/panelUrl/secretKey)
 *   [B] LiberiumRAT-panel builder, steal-only builds (build_20260710_*.exe):
 *       assembly/module identity "SecurityHealthService" (Windows Defender
 *       service-name masquerade), managed resource "config.json", 8/10 shipped
 *       builds carry renamed metadata (Obfuscator.Obfuscator.Rename) but keep
 *       .NET user strings cleartext; all share one campaign secretKey
 *   [C] FULL-C2 RAT build (WindowsHostManager.exe): Fody/Costura-compressed
 *       AForge camera stack + SQLite interop, WebSocket C2 <panel>/api/c2/ws,
 *       streaming cmd/PowerShell shells (==AEST_DONE==/==AEST_CWD==),
 *       screen/camera JPEG streams (tag 0x53/0x43), persistence trio
 *       (HKCU Run "WindowsHostManager", hidden task
 *       Microsoft\Windows\HostManager\Service via %TEMP%\sht.xml,
 *       HKLM Winlogon "Userinit" append), 11-key config template
 *   [D] Loader wrapper (SecurityHealthService dropper, namespace
 *       Microsoft.Security.Health): 32-byte XOR key + payload appended after
 *       the last PE section, Assembly.Load of the carved stealer
 *   [E] Builder config templates: plaintext JSON schema files (5/11 key)
 *   [F] Lineage components: InteliX collector kit (CvMega/Intelix helpers,
 *       NssDumpMasterKey class) reused by sibling families (e.g. RatonRAT
 *       StealAll.dll); LiberiumRAT 3.1 [RECODE] server (panel backend)
 * Author  : Malware Analysis Agent (KillStealers pipeline)
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: ZAI extractor kit authored by
 *           an earlier GLM version; Aesthetic Suite = full C# source-code leak
 *           of the stealer + 14 compiled builder outputs — treat leak content
 *           as TLP:AMBER)
 * Validation: TP verified against all 14 compiled builds (3x Stealer_2026*,
 *   10x build_20260710_*, WindowsHostManager.exe — sha256 in docs/families/
 *   Aesthetic.md §7). FP spot-checked across the whole cross-family corpus
 *   (work/samples/{aesthetic,octalyn,phantom,raven,unix}) incl. C# source
 *   text, killstealers/testdata/fixtures and the Titan analysis artifacts —
 *   hits limited to intended targets (see validation.txt).
 *
 * Encoding note (verified against real bytes before writing): this family is
 * pure .NET — all *user string literals* below are UTF-16LE in the #US heap
 * (wide), while *metadata names* (assembly/module identity, resource names,
 * class/namespace names) and the embedded config JSON resource are ASCII in
 * the #Strings/ManifestResource area. The shipped kit YARA got this wrong for
 * "x-panel-key"/"whm_ws.log" (declared ascii; present only as UTF-16 in every
 * compiled build) — this suite fixes the encodings and re-verifies each rule
 * on the binaries, not just the source text.
 */

import "pe"

/* ------------------------------------------------------------------ */
/* Private helper: plaintext builder-config JSON schema.                */
/* From Main/Utils/Config.cs ParseJsonKey() + builder templates         */
/* (Main/config.json). Values are padded with trailing spaces/NULs,     */
/* so match key prefixes only. The blob lives as an uncompressed       */
/* managed resource in every build (file offset 1941572 in Stub builds, */
/* 1943400 in build_*, 1908824 in WindowsHostManager.exe).             */
/* ------------------------------------------------------------------ */
private rule Aesthetic_Config_Schema
{
    strings:
        $d = "{\"delivery\":\"" ascii          // first key of the embedded config resource
        $t = "\"botToken\":\"" ascii            // Telegram exfil credential key
        $u = "\"panelUrl\":\"" ascii            // panel upload endpoint key (.../api/upload)
        $k = "\"secretKey\":\"" ascii           // panel auth credential key (x-panel-key header)
    condition:
        all of them
}

/* ------------------------------------------------------------------ */
/* Private helper: family banner as it really sits in the binaries —    */
/* UTF-16LE in the .NET #US heap (SystemInfoCollector.cs writes it into */
/* Information.txt header + screenshot info panel; Program.cs ASCII   */
/* art spells "Aesthetic"). Verified wide in 14/14 builds:             */
/* 41 00 65 00 73 00 74 00 68 00 65 00 74 00 69 00 63 00 20 00 ...      */
/* ------------------------------------------------------------------ */
private rule Aesthetic_Wide_Banner
{
    strings:
        $w = "Aesthetic by Arsentiy" wide
    condition:
        $w
}

/* ------------------------------------------------------------------ */
/* Generic: any Aesthetic build (steal-only stub or FULL-C2 RAT).      */
/* Banner + plaintext config schema = unique brand + builder format.   */
/* ------------------------------------------------------------------ */
rule Aesthetic_Stealer_Build
{
    meta:
        family      = "Aesthetic"
        description = "Generic Aesthetic stealer build: UTF-16 family banner + plaintext builder-config JSON resource (all builder generations)"
        weight      = 5
        confidence = "high"
        reference   = "c59141c9e62c2c8539ff1118533231484f0dad71262ab2586b81b5f5a4d36db2"   // Stealer_20260710_124125.exe
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        Aesthetic_Wide_Banner and
        Aesthetic_Config_Schema
}

/* ------------------------------------------------------------------ */
/* Old "Stub" builder generation: managed resource name is             */
/* Stealer.config.json (ASCII in #Strings/ManifestResource).           */
/* ------------------------------------------------------------------ */
rule Aesthetic_Stub_Resource_Builder
{
    meta:
        family      = "Aesthetic"
        description = "Old-builder steal-only build: assembly 'Stub' embedding managed resource 'Stealer.config.json' (5-key config, per-build random secretKey)"
        weight      = 4
        confidence = "high"
        reference   = "c59141c9e62c2c8539ff1118533231484f0dad71262ab2586b81b5f5a4d36db2"   // Stealer_20260710_124125.exe
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // resource name referenced by Config.cs ("config.json" fallback list of the
        // old builder is Stealer.config.json); ASCII in the ManifestResource metadata
        $rsrc = "Stealer.config.json" ascii
        // module identity of the Stub generation (ASCII in #Strings heap)
        $mod  = "Stub.exe" ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        Aesthetic_Wide_Banner and
        Aesthetic_Config_Schema and
        $rsrc and $mod
}

/* ------------------------------------------------------------------ */
/* LiberiumRAT-panel builder generation: masquerades as the real       */
/* Windows Defender service (assembly identity SecurityHealthService). */
/* Applies even when metadata is renamed (8/10 shipped builds): the    */
/* masquerade identity strings and the plaintext config survive.       */
/* ------------------------------------------------------------------ */
rule Aesthetic_Masquerade_Stub
{
    meta:
        family      = "Aesthetic"
        description = "New-builder steal-only build masquerading as SecurityHealthService (Windows Defender service name); resource 'config.json'; builder adds random overlay padding"
        weight      = 4
        confidence = "high"
        reference   = "5bbc0398660bf314a5ba9e435ee07c5837ae9a4313abae5245ac0a55a81b1946"   // build_20260710_160545.exe
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // assembly/module identity of the new builder output (ASCII in #Strings);
        // matches the Loader csproj AssemblyName as well — combine with config+banner
        $masq = "SecurityHealthService" ascii
        // old-builder resource name — excluded here to keep generations distinct
        $oldr = "Stealer.config.json" ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        Aesthetic_Wide_Banner and
        Aesthetic_Config_Schema and
        $masq and
        not $oldr
}

/* ------------------------------------------------------------------ */
/* FULL-C2 RAT build (WindowsHostManager.exe lineage): WebSocket C2    */
/* + hidden scheduled task + streaming shell markers + Costura'd      */
/* AForge camera stack. All user strings UTF-16 (C2Client.cs,          */
/* Program.cs, Persistence.cs).                                        */
/* ------------------------------------------------------------------ */
rule Aesthetic_Full_C2_RAT
{
    meta:
        family      = "Aesthetic"
        description = "RAT-mode build: WS C2 <panel>/api/c2/ws, logs whm_ws.log/whm_crash.log, streaming cmd/PS shells, hidden task Microsoft\\Windows\\HostManager\\Service, Costura-compressed AForge camera stack"
        weight      = 5
        confidence = "high"
        reference   = "7e8c715d0bb55b1ef6d425baa99d6ff0705b067b2c8a4b733fa5d5e94f05b6ad"   // WindowsHostManager.exe
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // C2Client.cs: ws url = base + "/api/c2/ws"; log %APPDATA%\whm_ws.log
        $ws   = "api/c2/ws" wide
        $log  = "whm_ws.log" wide
        // Program.cs: streaming shell delimiters "==AEST_DONE==" / "==AEST_CWD=="
        $done = "==AEST_DONE==" wide
        $cwd  = "==AEST_CWD==" wide
        // Persistence.cs: hidden scheduled task path written via %TEMP%\sht.xml
        $task = "Microsoft\\Windows\\HostManager\\Service" wide
        // Stealer.csproj embeds AForge.Video.DirectShow via Fody/Costura:
        // costura.aforge.dll.compressed resource name is ASCII in metadata
        $cam  = "costura.aforge" ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        $ws and $log and $cam and
        2 of ($done, $cwd, $task)
}

/* ------------------------------------------------------------------ */
/* Exfiltration protocol pair, any component: panel upload auth        */
/* header x-panel-key (PanelSender.cs) + Telegram sendDocument         */
/* alternative (TelegramSender.cs) + config key. User strings are      */
/* UTF-16; the "secretKey" key is from the plaintext config resource. */
/* ------------------------------------------------------------------ */
rule Aesthetic_Panel_Exfil_Protocol
{
    meta:
        family      = "Aesthetic"
        description = "Panel/Telegram exfil protocol: multipart POST 'document' with x-panel-key header (secretKey), Telegram sendDocument fallback, config credential schema"
        weight      = 3
        confidence = "high"
        reference   = "c59141c9e62c2c8539ff1118533231484f0dad71262ab2586b81b5f5a4d36db2"   // Stealer_20260710_124125.exe
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // PanelSender.cs: client.DefaultRequestHeaders.Add("x-panel-key", SecretKey)
        $hdr = "x-panel-key" wide
        // TelegramSender.cs: https://api.telegram.org/bot<token>/sendDocument
        $tg  = "api.telegram.org" wide
        // builder config key (ASCII, plaintext managed resource)
        $key = "\"secretKey\":\"" ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        $hdr and $tg and $key
}

/* ------------------------------------------------------------------ */
/* Builder config template / loose config blob (non-PE JSON artifact; */
/* JSON has no magic, so no guard — by design also tags the embedded   */
/* config inside builds).                                              */
/* ------------------------------------------------------------------ */
rule Aesthetic_Builder_Config_Template
{
    meta:
        family      = "Aesthetic"
        description = "Aesthetic builder config template or carved config blob (delivery/botToken/chatId/panelUrl/secretKey schema, values space-padded; FULL template adds persistence/installFolder/installName/debugMode/rootkitEnabled/autoSteal)"
        weight      = 2
        confidence = "high"
        reference   = "4d91b3c380a0d60604a75a21b060c3587cd00778b649752503e06b30fc215e7e"   // Main/config.json (11-key builder template shipped with the leak)
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    condition:
        Aesthetic_Config_Schema
}

/* ------------------------------------------------------------------ */
/* Loader wrapper (dropper): Loader/Program.cs — namespace             */
/* Microsoft.Security.Health, reads its own bytes, XORs the overlay   */
/* (32-byte key after the last section) and Assembly.Load's it.        */
/* Source-derived rule: no compiled loader shipped in the corpus.      */
/* ------------------------------------------------------------------ */
rule Aesthetic_Loader_Wrapper
{
    meta:
        family      = "Aesthetic"
        description = "Aesthetic dropper/loader: Microsoft.Security.Health .NET stub with 32-byte-XOR'd stealer appended after the last section, Assembly.Load'ed at runtime"
        weight      = 3
        confidence = "medium"
        reference   = "Loader/Program.cs + Loader/Loader.csproj (Aesthetic Suite source leak; AssemblyName SecurityHealthService)"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // Loader/Program.cs: namespace Microsoft.Security.Health (ASCII in #Strings
        // when compiled; the stealer builds themselves do not carry this namespace)
        $ns = "Microsoft.Security.Health" ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        $ns and
        filesize < 512KB and
        // loader carries no plaintext config/banner of its own (payload is XOR'd)
        not Aesthetic_Config_Schema
}

/* ------------------------------------------------------------------ */
/* Lineage: InteliX collector kit embedded in a PE/.NET binary.        */
/* Main/Crypto/NssDumpMasterKey.cs lifts the class from the InteliX    */
/* kit; CvMega.Helper / Intelix.Helper namespaces survive in InteliX-  */
/* derived assemblies. Known cross-family true positive: RatonRAT 4.0  */
/* StealAll.dll embeds the same kit — treat hits as shared-lineage     */
/* intel, not necessarily an Aesthetic build.                          */
/* ------------------------------------------------------------------ */
rule Aesthetic_InteliX_Collectors
{
    meta:
        family      = "Aesthetic"
        description = "InteliX collector-kit lineage marker inside a PE (NssDumpMasterKey class / Intelix+CvMega helper namespaces); flags sibling families reusing the kit (e.g. RatonRAT StealAll.dll)"
        weight      = 2
        confidence = "medium"
        reference   = "c59141c9e62c2c8539ff1118533231484f0dad71262ab2586b81b5f5a4d36db2"   // Stealer_20260710_124125.exe (un-renamed build)
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // Main/Crypto/NssDumpMasterKey.cs — class name in the #Strings heap
        // of every un-renamed Aesthetic build
        $nss = "NssDumpMasterKey" ascii
        // Reference/InteliX/CvMega/Helper/* — namespace literals of the kit
        $cv  = "CvMega.Helper" ascii
        // Reference/InteliX/Intelix/* — namespace literals of the kit
        $ix  = "Intelix" ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        ( $nss or ( $cv and $ix ) )
}

/* ------------------------------------------------------------------ */
/* Lineage: LiberiumRAT 3.1 [RECODE] panel backend (Reference2/        */
/* server source). The Aesthetic C2 protocol (/api/c2/ws, auth frame   */
/* with client_id/key) is the client half of this server.              */
/* Source-derived rule: no compiled server shipped in the corpus.      */
/* ------------------------------------------------------------------ */
rule Aesthetic_Liberium_Panel
{
    meta:
        family      = "Aesthetic"
        description = "LiberiumRAT 3.1 [RECODE] C2 panel/backend component (server branding, liberiumSeller author handle, LiberiumSalt2024 auth salt) — the Aesthetic panel"
        weight      = 3
        confidence = "medium"
        reference   = "Reference2/Server/Helper/DiscordRPC.cs + Server.Forms/FormAuthorization.cs (Aesthetic Suite source leak)"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // Form1.cs animated title "✦ LiberiumRAT ✦ | ✨ Version: 3.1 [RECODE] ✨"
        $lr  = "LiberiumRAT" ascii wide
        // DiscordRPC.cs: state/description "Version: 3.1 [RECODE]", "Coded by: @liberiumSeller"
        $sel = "liberiumSeller" ascii wide
        // FormAuthorization.cs: SHA256(GetHWID() + "LiberiumSalt2024")
        $salt = "LiberiumSalt2024" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        $lr and 1 of ($sel, $salt)
}
