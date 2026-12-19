/*
 * Raven — YARA rule suite v1.0
 * Family : Raven
 * Lineages covered:
 *   [A] Raven Stealer v1.3 Delphi builder ("RavenStealer", FileVersion 1.0.0.0,
 *       "Raven Botnet (1)" icon set, Telegram + GoFile exfil tabs, UPX pack option)
 *   [B] MSVC x64 stub/loader build (NORMAL.exe class, a326937d...) — embedded
 *       RCDATA "PAYLOAD_DLL" ChaCha20(IETF)-encrypted payload, RCDATA 102 =
 *       Telegram bot token, RCDATA 103 = Telegram chat id, reflective DLL
 *       injection via Tartarus Gate syscalls, named pipe ChromeDecryptIPC_
 *   [C] UPX-packed delivery form of the same stub (b90c671f..., UPX 5.0.1,
 *       resources survive packing so 102/103/PAYLOAD_DLL remain in .rsrc)
 *   [D] Chromium core payload DLL (ReflectiveLoader export, .fptable section,
 *       Chrome/Brave/Edge v139+ APPB app_bound_encrypted_key decryption via
 *       IElevator + BCrypt AES-GCM, cookies/logins/credit_cards SQLite dumps)
 * Author  : Malware Analysis Agent (KillStealers pipeline)
 * Date    : 2026-12-15
 * TLP     : AMBER (kit binary provenance: ZAI extractor kit sample suite,
 *           GLM-authored analysis, no kit-authored rules/docs existed)
 *
 * Validation: TP verified against
 *   NORMAL.exe            sha256 a326937d838aeb3eb3344765e8a1e93859e1e1048e783c1f4a5710576af39f23
 *   Raven Stealer v1.3.exe sha256 fff53d4340f5b3355a0aa7916952bb0fba0a0528f65ed08e03024a86df98bb1e
 *   UPX_PACKED.exe         sha256 b90c671f5224f0b1e1d401cb80a33d081393a740743000013a43cbcb0136b5aa
 *   and the ChaCha20-decrypted payload DLL of NORMAL.exe
 *   (sha256 95b04300d363b18bb8bcc48b621987a67fe0d2e4203ae6fb8964dcb1175344d3)
 *   via RAVEN_Payload_Core_DLL. upx.exe (8def9dab..., the stock UPX 5.0.1
 *   packer tool shipped in the kit) is a deliberate non-hit and was scanned too.
 * FP spot-checked against the cross-family corpus (aesthetic, octalyn, phantom,
 *   unix), killstealers testdata fixtures and Titan analysis artifacts
 *   (zero hits, see docs/families/Raven.md validation record).
 *
 * Notes:
 *  - meta.family is "Raven" in every rule (pipeline families.json key).
 *  - The stub ships the djb ChaCha20 test-vector key/nonce (0x6455271b ... /
 *    0x6278514a 0x544a2d8d 0x503ce588) as the builder template default; the
 *    key+nonce 44-byte blob is a fixed constant of the kit (see RAVEN_Stub_Chacha20_Keyblob).
 */

import "pe"

/* ------------------------------------------------------------------ */
/* private helper: PE carrying the kit's unusual .fptable section      */
/* (.fptable: 0x100-byte RW section, present in stub AND payload DLL;  */
/*  not an MSVC/MinGW/Borland standard section name)                   */
/* ------------------------------------------------------------------ */
private rule RAVEN_Fptable_PE
{
    meta:
        family      = "Raven"
        description = "helper: MZ + .fptable section (kit-internal function-pointer table section)"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    condition:
        uint16(0) == 0x5A4D and
        pe.machine == pe.MACHINE_AMD64 and
        for any i in (0 .. pe.number_of_sections - 1) :
            (pe.sections[i].name == ".fptable")
}

/* ------------------------------------------------------------------ */
/* private helper: builder-config resource layout — RCDATA 102 (bot    */
/* token) + RCDATA 103 (chat id) + one large RCDATA container          */
/* ------------------------------------------------------------------ */
private rule RAVEN_Config_Resources
{
    meta:
        family      = "Raven"
        description = "helper: RCDATA ids 102+103 plus a large RCDATA payload resource"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    condition:
        uint16(0) == 0x5A4D and
        for any i in (0 .. pe.number_of_resources - 1) :
            (pe.resources[i].type == 10 and pe.resources[i].id == 102 and
             pe.resources[i].length >= 10) and
        for any i in (0 .. pe.number_of_resources - 1) :
            (pe.resources[i].type == 10 and pe.resources[i].id == 103 and
             pe.resources[i].length >= 10) and
        for any i in (0 .. pe.number_of_resources - 1) :
            (pe.resources[i].type == 10 and pe.resources[i].length >= 262144)
}

/* ------------------------------------------------------------------ */
/* Rule 1 — stub/loader structural signature (weight 5)                */
/* MSVC x64 stub: .fptable + L"PAYLOAD_DLL" + ChromeDecryptIPC pipe +  */
/* ChaCha20 decrypt log + Tartarus Gate syscall strings                */
/* ------------------------------------------------------------------ */
rule RAVEN_Stub_Loader
{
    meta:
        family      = "Raven"
        weight      = 5
        confidence = "high"
        reference   = "a326937d838aeb3eb3344765e8a1e93859e1e1048e783c1f4a5710576af39f23"
        description = "Raven x64 stub/loader: RCDATA PAYLOAD_DLL container, ChaCha20 in-memory decrypt, reflective injection via Tartarus Gate syscalls, ChromeDecryptIPC named pipe"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        /* resource name of the encrypted core DLL (wide: resource names are UTF-16) */
        $res_payload   = "PAYLOAD_DLL" wide
        /* pipe prefix the stub serves under (wide, rdata of the stub) */
        $pipe_prefix   = "\\\\.\\pipe\\ChromeDecryptIPC_" wide
        /* loader log strings (ASCII, stdout logging path of the stub) */
        $log_load      = "Loading payload DLL from embedded resource." ascii
        $log_chacha    = "Decrypting payload in-memory with ChaCha20..." ascii
        $log_rdi       = "Reflective DLL Injection failed." ascii
        $log_syscalls  = "Successfully initialized all syscall stubs via Tartarus Gate." ascii
        $log_pipe_sig  = "__DLL_PIPE_COMPLETION_SIGNAL__" ascii
        $zw_alloc      = "ZwAllocateVirtualMemory" ascii
        $zw_thread     = "ZwCreateThreadEx" ascii
        $exp_rdi       = "ReflectiveLoader" ascii
    condition:
        uint16(0) == 0x5A4D and
        RAVEN_Fptable_PE and
        $res_payload and $pipe_prefix and
        3 of ($log_*) and
        1 of ($zw_*) and
        $exp_rdi
}

/* ------------------------------------------------------------------ */
/* Rule 2 — fixed ChaCha20 key+nonce blob of the kit (weight 4)         */
/* The builder template bakes in the djb ChaCha20 test-vector key and a */
/* fixed nonce; key[32]||nonce[12] live as one 44-byte .rdata blob.     */
/* ------------------------------------------------------------------ */
rule RAVEN_Stub_Chacha20_Keyblob
{
    meta:
        family      = "Raven"
        weight      = 4
        confidence = "high"
        reference   = "a326937d838aeb3eb3344765e8a1e93859e1e1048e783c1f4a5710576af39f23"
        description = "Raven stub 44-byte ChaCha20 key||nonce blob (template default key, djb test-vector 0x6455271b..., nonce 4a517862...) — the PAYLOAD_DLL decryption key"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        /* key[32]=1b275564738b9f4d584a7d678c797746be6b4e0c5457cd9518de7e2147667c94
           nonce[12]=4a5178628d2d4a5488e53c50 (rva 0x285A08 / 0x285A28 in the stub) */
        $keyblob = { 1B 27 55 64 73 8B 9F 4D 58 4A 7D 67 8C 79 77 46
                     BE 6B 4E 0C 54 57 CD 95 18 DE 7E 21 47 66 7C 94
                     4A 51 78 62 8D 2D 4A 54 88 E5 3C 50 }
    condition:
        uint16(0) == 0x5A4D and
        $keyblob and
        /* the raw djb test key alone appears in crypto test suites; anchor it
           to the kit context (section or resource name) to stay FP-free */
        (RAVEN_Fptable_PE or RAVEN_Config_Resources)
}

/* ------------------------------------------------------------------ */
/* Rule 3 — builder config resource pair (weight 4)                    */
/* RCDATA 102 = Telegram bot token, RCDATA 103 = chat id, both ASCII   */
/* no-NUL strings patched in by the Delphi builder (UpdateResourceW),   */
/* plus the named PAYLOAD_DLL resource (survives UPX packing).          */
/* ------------------------------------------------------------------ */
rule RAVEN_Telegram_Config
{
    meta:
        family      = "Raven"
        weight      = 4
        confidence = "high"
        reference   = "b90c671f5224f0b1e1d401cb80a33d081393a740743000013a43cbcb0136b5aa"
        description = "Raven Telegram config resources: RCDATA 102 (bot token) + 103 (chat id) + named RCDATA PAYLOAD_DLL container — fires on packed and unpacked stubs"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $res_payload = "PAYLOAD_DLL" wide
    condition:
        uint16(0) == 0x5A4D and
        RAVEN_Config_Resources and
        $res_payload
}

/* ------------------------------------------------------------------ */
/* Rule 4 — Chromium core payload DLL (weight 5)                        */
/* The decrypted PAYLOAD_DLL: ReflectiveLoader export, .fptable,       */
/* APPB app-bound key decryption, cookies/logins/credit_cards dumps.   */
/* Catches memory dumps and any extraction of the payload DLL.          */
/* ------------------------------------------------------------------ */
rule RAVEN_Payload_Core_DLL
{
    meta:
        family      = "Raven"
        weight      = 5
        confidence = "high"
        reference   = "a326937d838aeb3eb3344765e8a1e93859e1e1048e783c1f4a5710576af39f23"
        description = "Raven Chromium core DLL: ReflectiveLoader + .fptable + Chrome/Brave/Edge APPB (app_bound_encrypted_key, IElevator, AES-GCM) + cookies/logins/credit_cards SQLite queries"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        /* APPB (app-bound encryption, Chrome 127+/v20) decryption strings */
        $appb1 = "\"app_bound_encrypted_key\":\"" ascii
        $appb2 = "app_bound_encrypted_key not found." ascii
        $appb3 = "Malformed app_bound_encrypted_key." ascii
        $appb4 = "IElevator->DecryptData failed. HRESULT: 0x" ascii
        $appb5 = "APPBv20" ascii
        /* target browsers (wide) */
        $br1   = "chrome.exe" wide
        $br2   = "brave.exe" wide
        $br3   = "msedge.exe" wide
        $host  = "Unsupported host process: " ascii
        /* SQLite extraction queries */
        $sq1   = "SELECT host_key, name, encrypted_value FROM cookies;" ascii
        $sq2   = "SELECT origin_url, username_value, password_value FROM logins;" ascii
        $sq3   = "SELECT guid, name_on_card, expiration_month, expiration_year, card_number_encrypted FROM credit_cards;" ascii
        $gcm   = "ChainingModeGCM" wide
        $exp   = "ReflectiveLoader" ascii
    condition:
        uint16(0) == 0x5A4D and
        RAVEN_Fptable_PE and
        $exp and
        3 of ($appb*) and
        2 of ($sq*) and
        2 of ($br*) and
        $gcm and $host
}

/* ------------------------------------------------------------------ */
/* Rule 5 — Raven Stealer v1.3 Delphi builder (weight 5)                */
/* ------------------------------------------------------------------ */
rule RAVEN_Builder_Delphi_GUI
{
    meta:
        family      = "Raven"
        weight      = 5
        confidence = "high"
        reference   = "fff53d4340f5b3355a0aa7916952bb0fba0a0528f65ed08e03024a86df98bb1e"
        description = "Raven Stealer v1.3 builder: Delphi/AlphaControls GUI, Build Payload [ Telegram ], Pack With (UPX), MemoBotToken/MemoChatID, embedded stub template (RCDATA RESOURCE_1) and placeholder configs"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        /* DFM control captions (ASCII inside the binary TPF0 form resource) */
        $btn_build  = "Build Payload [ Telegram ]" ascii
        $btn_about  = "About Raven Stealer" ascii
        $chk_upx    = "Pack With (UPX)" ascii
        $ver        = "Raven Stealer 1.3" ascii
        /* DFM caption as shipped: note the DOUBLE space in "By  GoFile.IO" */
        $gofile     = "Get Logs By  GoFile.IO ~ No File Size Limit!" ascii
        $opt_chrome = "Chrome v139+ [ Cookies, Passwords, Payments ]" ascii
        $opt_edge   = "Edge v138+ [ Cookies,Passwords, Payments ]" ascii
        /* DFM component names (MemoChatID / MemoBotToken edit boxes) */
        $memo_chat  = "MemoChatID" ascii
        $memo_token = "MemoBotToken" ascii
        /* placeholder configs the stub template ships in RCDATA 102/103 */
        $ph_chat    = "YOUR_CHAT_ID " ascii
        $ph_token   = "YOUR_BOT_TOKEN " ascii
        /* output file name written by the builder */
        $out_name   = "RavenStealer.exe" ascii
        /* embedded stub template resource name (PE resource directory
           names are stored UTF-16 — verified against the builder bytes) */
        $res_tpl    = "RESOURCE_1" wide
        /* campaign marker in the builder's icon set */
        $camp       = "Raven Botnet (1)" ascii
        $dfm        = "TPF0" ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.machine == pe.MACHINE_I386 and
        $dfm and
        $btn_build and $chk_upx and
        2 of ($memo_*, $ph_*) and
        2 of ($opt_*, $ver, $btn_about, $gofile, $out_name, $res_tpl, $camp)
}

/* ------------------------------------------------------------------ */
/* Rule 6 — UPX-packed delivery form (weight 3)                         */
/* UPX rebuilds sections but copies .rsrc verbatim: the Telegram        */
/* config resources and the encrypted PAYLOAD_DLL container stay        */
/* visible in the packed file.                                          */
/* ------------------------------------------------------------------ */
rule RAVEN_UPX_Packed_Stub
{
    meta:
        family      = "Raven"
        weight      = 3
        confidence = "medium"
        reference   = "b90c671f5224f0b1e1d401cb80a33d081393a740743000013a43cbcb0136b5aa"
        description = "Raven stub in UPX delivery form: UPX0/UPX1 sections + L\"PAYLOAD_DLL\" named RCDATA + Telegram config resources 102/103 (matches the pre-unpack sample; the pipeline's generic UPX rule + unpacker run first)"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $res_payload = "PAYLOAD_DLL" wide
    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        for any i in (0 .. pe.number_of_sections - 1) : (pe.sections[i].name == "UPX0") and
        for any i in (0 .. pe.number_of_sections - 1) : (pe.sections[i].name == "UPX1") and
        RAVEN_Config_Resources and
        $res_payload
}

/* ------------------------------------------------------------------ */
/* Rule 7 — stub mutation engine: opaque-predicate arithmetic (weight 3)*/
/* The stub's whole .text is mutated with div-based opaque predicates   */
/* resolving through tiny "mov al,imm8; ret; int3..." constant stubs.    */
/* Density check: Raven stub NORMAL.exe = 9017 pairs in 4.1 MB; the     */
/* Delphi builder carries ~9017 via its embedded stub template. The     */
/* closest cross-family observation (octalyn kit, same engine family)  */
/* is 1038-1054, so the threshold splits at 4.6x margin.               */
/* NORMAL.exe: 9017 "xor edx,edx; div ecx" pairs; ~8 constant stubs.     */
/* ------------------------------------------------------------------ */
rule RAVEN_Mutation_Opaque_Div
{
    meta:
        family      = "Raven"
        weight      = 3
        confidence = "medium"
        reference   = "a326937d838aeb3eb3344765e8a1e93859e1e1048e783c1f4a5710576af39f23"
        description = "Stub control-flow mutation: dense 'xor edx,edx; div ecx' opaque predicates (>5000) fed by mov al,imm8;ret constant stubs with int3 padding — Raven-density only, not the shared engine's low-density mode"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        /* xor edx,edx ; div ecx — opaque predicate arithmetic */
        $opaque_div = { 33 D2 F7 F1 }
        /* mov al,imm8 ; ret ; int3 int3 — constant-returning predicate stubs */
        $const_stub = { B0 ?? C3 CC CC }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        #opaque_div > 5000 and
        #const_stub >= 4
}

/* ------------------------------------------------------------------ */
/* Rule 8 — report/wallet hunting cluster (weight 3)                    */
/* ------------------------------------------------------------------ */
rule RAVEN_Report_Strings_Cluster
{
    meta:
        family      = "Raven"
        weight      = 3
        confidence = "medium"
        reference   = "a326937d838aeb3eb3344765e8a1e93859e1e1048e783c1f4a5710576af39f23"
        description = "RavenStealer report generation and staging strings: report headers, per-category counts, staging dirs under Temp/Public/ProgramData"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $rep1 = "RavenStealer Report for " ascii
        $rep2 = "RavenStealer execution completed\\n" ascii
        $rep3 = "Gaming Services Found (" ascii
        $rep4 = "IM Services Found (" ascii
        $rep5 = "VPN Services Found (" ascii
        $rep6 = "Wallets Found (" ascii
        /* staging dirs — mixed encodings as actually shipped in the stub:
           dir1/dir2 are UTF-16 in .rdata, dir3 is an ASCII 8-aligned table
           entry (verified byte-wise against NORMAL.exe a326937d...) */
        $dir1 = "C:\\Users\\Public\\RavenStealer" wide
        $dir2 = "C:\\Windows\\Temp\\RavenStealer" wide
        $dir3 = "\\AppData\\Local\\RavenStealer" ascii
        /* per-service directory probes (ASCII, 8-aligned table) */
        $svc1 = "Growtopia" ascii
        $svc2 = "QTox" ascii
        $svc3 = "ProtonVPN" ascii
        $svc4 = "Surfshark" ascii
        $svc5 = "Battle.net" ascii
    condition:
        uint16(0) == 0x5A4D and
        2 of ($rep*) and
        1 of ($dir*) and
        2 of ($svc*)
}

/* ------------------------------------------------------------------ */
/* Rule 9 — campaign IOC rule (weight 2, config-supplied markers)       */
/* Values observed in this kit's built samples (builder-config fields, */
/* i.e. per-operator-build; token/chat belong to this kit run only).     */
/* ------------------------------------------------------------------ */
rule RAVEN_Campaign_IOCs
{
    meta:
        family      = "Raven"
        weight      = 2
        confidence = "high"
        type        = "ioc"
        reference   = "a326937d838aeb3eb3344765e8a1e93859e1e1048e783c1f4a5710576af39f23"
        description = "Config-supplied IOCs of the shipped kit build: Telegram bot token prefix 7429105836:AAE-, chat id -1001948573620, Raven Botnet - 1 builder icon marker"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        /* RCDATA 102 in the shipped builds: Telegram bot token (ASCII, no NUL) */
        $bot_token  = "7429105836:AAE-" ascii
        /* RCDATA 103 in the shipped builds: Telegram supergroup chat id */
        $chat_id    = "-1001948573620" ascii
        /* builder icon XMP title / image collection name */
        $camp1      = "Raven Botnet - 1" ascii
        $camp2      = "Raven Botnet (1)" ascii
    condition:
        uint16(0) == 0x5A4D and
        any of them
}
