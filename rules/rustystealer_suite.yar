/*
    RustyStealer suite - Rust credential-stealer / RAT kit
    (MalwareBazaar tag "RustyStealer"; Ymir-ransomware initial-access vector)

    The kit ships as independent components built from one Rust toolchain
    (rustc 0ef1bc38..., build box paths /root/rat/... and /home/rsdev/...):

      - llm-telegram-dropper : Groq LLM agent + Telegram exfil
      - td-pool-agent        : Cloudflare-Worker pool C2 RAT client
      - panel-rat            : HTTP panel RAT (reg/tasks/results + AES key)
      - shell-agent          : cmd.exe reverse shell
      - github-c2-agent      : GitHub repo as C2 (contents API + ghp_ token)
      - pack-crypt-loader    : AES-GCM crypter (loadpe self-hollowing)
      - memory-loader-dll    : DWrite sideload shell (hex-embedded payload)
      - rdp-rat-core         : full RDP/VNC-grade RAT core (rdp_child)
      - operator-console     : egui admin panel (/root/rat/op)

    Component-level detection: each component carries its own anchor cluster.
    The UPX delivery forms only expose the anchors after unpacking (pipeline
    stage 4 unpacks standard UPX and rescans; the tampered-UPX build keeps
    its trailer stripped and is documented as a limitation).

    See docs/families/RustyStealer.md for the full reference.
*/

rule RustyStealer_Kit_ID
{
    meta:
        family = "RustyStealer"
        weight = 3
        author = "killstealers static analysis"
        description = "RustyStealer kit identification - any single unique anchor is family-decisive (gate secret, builder slot, operator keys, component module paths)"
        reference = "docs/families/RustyStealer.md"

    strings:
        /* TD pool agent */
        $u_boot     = "@@TDBOOT@@"                  // builder-patched fixed-width pool slot
        $u_gate     = "/Q1fc8a9OCb7AsC6f/"          // secret gate segment (kit-wide)
        $u_gtok     = "ChangeMe_GateToken_"         // default gate token
        $u_tdenv    = "TdAgentSingleInstance"       // agent mutex
        /* panel RAT */
        $u_pkey     = "b9mspwefOV2NSHH8"            // operator AES-256 key prefix
        $u_panelip  = "209.222.251.44"              // panel C2 (IOC grade)
        /* crypter */
        $u_rcid     = "46654UBKQR"                  // payload RCDATA id+type lookup
        $u_loadpe   = "loadpe_child.rs"             // self-hollowing module
        $u_bundle   = "bundle_deploy.rs"            // deploy module
        /* GitHub C2 agent */
        $u_ghowner  = "archii-thakur22"             // operator GitHub account
        $u_ghapi    = "api.github.com/repos//contents/" // URL template artifact
        /* RDP RAT core */
        $u_pipe     = "rdp_child/src/pipe/transport.rs"
        $u_invd     = "src/makelog/invdump/"        // browser/wallet dumper tree
        $u_hwidx    = "X-HWIDX-Offset"              // custom C2 header
        /* LLM dropper */
        $u_llm      = "zip_and_send_all_folders"    // LLM tool-call name
        /* shell agent */
        $u_shelli   = "152.53.103.59"               // reverse-shell C2 (IOC grade)

    condition:
        uint16(0) == 0x5A4D and 1 of ($u_*)
}

rule RustyStealer_Kit_Support
{
    meta:
        family = "RustyStealer"
        weight = 1
        author = "killstealers static analysis"
        description = "Supporting anchors - lineage-shared constants and weak names; combine with context (never score alone)"
        reference = "docs/families/RustyStealer.md"

    strings:
        $s_svc      = "WinNetCacheSvc"              // schtasks persistence name
        $s_tdenc    = "td-enc-v1"                   // transport framing
        $s_tddbg    = "tdup_trace.log"              // agent trace file
        $s_salq     = "salqqkb"                     // core constant
        $s_dxgi     = "dxgi_capture.rs"             // screen capture module
        $s_keyt     = "keytest.rs"                  // keylogger module
        $s_credssp  = "credssp/ts_request.rs"       // RDP auth module
        $s_opdir    = "/root/rat/op/"               // console build path
        $s_agents   = "/api/agents"                 // console endpoint
        $s_noagent  = "no agents online"            // console status text
        $s_groq     = "api.groq.com/openai/v1"      // LLM endpoint (benign service)
        $s_tgapi    = "api.telegram.org/bot"        // TG exfil endpoint
        $s_memload  = "memory_loader.dll"           // DWrite loader internal name
        $s_dwrite   = "DWriteCreateFactoryW"        // fake export
        $s_hexmz    = "4d5a90000300000004000000"    // hex-encoded MZ payload header
        $s_cmdtxt   = "command.txt"                 // GitHub C2 command file
        $s_shot     = "_screenshot.png"             // screenshot artifact
        $s_gcm      = "ChainingModeGCM"             // BCrypt AES-GCM marker
        $s_masq     = "conhost.exedllhost.exe"      // masquerade name adjacency

    condition:
        uint16(0) == 0x5A4D and 3 of ($s_*)
}
