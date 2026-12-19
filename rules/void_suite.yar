/*
 * Void / PhantomNet YARA Rule Suite v1.0
 * Family : Void (MaaS brand "PhantomNet"; internal markers VoidAgent/VoidEfi/
 *          VoidStage/VoidTool/VoidRAT/VoidBoot)
 * Lineages covered:
 *   [A] Minecraft Fabric mod dropper - fake client-side QoL mods
 *       ("LightUtils" / "WaypointExtras" style names, mod id "phantomnet"),
 *       obfuscated p<hex>/q<hex>/C<hex> dropper classes, r<hex>.dat
 *       XOR(i*157) + zlib stage containers
 *   [B] PhantomNet sideloader stubs - MinGW x64 DLLs (d3d9 proxy exports or
 *       _binary_py_runtime_zip exports) with per-build XOR'd embedded
 *       Python 3.11 runtime (py.zip) + bootkit trio in .rdata; dead-drop
 *       URL single-byte XOR 0x94
 *   [C] Python stealer agent (agent.py / pagent.py) - Chromium v20
 *       app-bound-encryption bypass via suspended browser + injected DLL +
 *       named pipe, wallet/Discord/Telegram/Firefox harvesting, panel
 *       reporting to /api/webhooks/
 *   [D] VoidRAT native client (masquerades as MicrosoftEdgeUpdate) - C++
 *       with embedded SQLite, ChaCha20-Poly1305 string layer, panel config
 *       single-byte XOR 0xDB, Minecraft/Xbox/MS Graph token theft
 *   [E] Bootkit trio - MsMpEngSvc installer (Defender Platform masquerade,
 *       WMI-subscription persistence, MBR write, ESP hijack \EFI\VOID,
 *       winre.wim/boot.wim SetupComplete.cmd injection, USB spreading),
 *       boot_agent.efi (BlockIo chainloader), boot_stage.bin (MBR stub
 *       reading hidden sector 34)
 * Author  : Malware Analysis Agent (KillStealers pipeline)
 * Date    : 2026-12-14
 * TLP     : AMBER+STRICT  (sample kit obtained from the MaaS operator's
 *           panel; dead-drop tunnel offline at time of analysis)
 * Validation: TP verified against all 8 kit artifacts + 4 statically
 *   recovered stage-2 blobs + carved payload DLL (see analysis report).
 *   FP spot-checked against KillStealers synthetic fixture corpus
 *   (clean MSVC/Go builds, other-family fixtures) - zero hits.
 */

import "pe"
import "math"

/* ------------------------------------------------------------------ */
/* Private helper: Fabric mod dropper jar internals                    */
/* (zip entries are stored DEFLATE-compressed; only local-header        */
/*  filenames are visible raw)                                         */
/* ------------------------------------------------------------------ */
private rule Void_Jar_Dropper_EntryNames
{
    meta:
        description = "Fabric mod container entry names: fabric.mod.json + obfuscated p<hex>/q<hex>/C<hex> classes + r<hex>.dat stage blobs"
    strings:
        $fmj   = "fabric.mod.json" ascii
        $cls   = /p[0-9a-f]{8}\/q[0-9a-f]{8}\/C[0-9a-f]{8}(\$1)?\.class/ ascii
        $dat   = /r[0-9a-f]{8}\.dat/ ascii
    condition:
        uint16(0) == 0x4B50 and $fmj and $cls and $dat
}

/* ------------------------------------------------------------------ */
/* Private helper: dead-drop / panel C2 indicators                      */
/* ------------------------------------------------------------------ */
private rule Void_DeadDrop_Plaintext
{
    meta:
        description = "Panel host + stage endpoint in cleartext"
    strings:
        $cf    = "trycloudflare.com" ascii
        $death = "/agent/death" ascii
        $key   = "key=" ascii
        $spn   = "/static/pn/" ascii
    condition:
        $cf and 1 of ($death, $key, $spn)
}

private rule Void_DeadDrop_XOR94
{
    meta:
        description = "Panel URL XOR 0x94 as embedded in sideloader/launcher stubs"
        note        = "'https://' ^ 0x94, 'trycloudflare.com' ^ 0x94, 'key=' ^ 0x94, '/agent/death' ^ 0x94"
    strings:
        $proto = { fc e0 e0 e4 e7 ae bb bb }                  // "https://" ^ 0x94
        $cf    = { e0 e6 ed f7 f8 fb e1 f0 f2 f8 f5 e6 f1 ba f7 fb f9 } // "trycloudflare.com" ^ 0x94
        $key   = { ff f1 ed a9 }                              // "key=" ^ 0x94
        $death = { bb f5 f3 f1 fa e0 bb f0 f1 f5 e0 fc }     // "/agent/death" ^ 0x94
    condition:
        $proto and $cf and 1 of ($key, $death)
}

private rule Void_DeadDrop_XORDB
{
    meta:
        description = "Panel config strings XOR 0xDB as embedded in VoidRAT client"
        note        = "'https://' ^ 0xDB, 'trycloudflare.com' ^ 0xDB, 'key=' ^ 0xDB, '/static/pn/' ^ 0xDB"
    strings:
        $proto = { b3 af af ab a8 e1 f4 f4 }                  // "https://" ^ 0xDB
        $cf    = { af a9 a2 b8 b7 b4 ae bf bd b7 ba a9 be f5 b8 b4 b6 } // "trycloudflare.com" ^ 0xDB
        $key   = { b0 be a2 e6 }                             // "key=" ^ 0xDB
        $spn   = { f4 a8 af ba af b2 b8 f4 ab b5 f4 }        // "/static/pn/" ^ 0xDB
    condition:
        $proto and $cf and 1 of ($key, $spn)
}

/* ------------------------------------------------------------------ */
/* Private helper: sideloader stub C strings                           */
/* ------------------------------------------------------------------ */
private rule Void_Stub_Strings
{
    meta:
        description = "Dropper stub format strings + embedded boot.py bootstrap template"
    strings:
        $hint  = "%svoidboot\\hint.txt" ascii
        $svc   = "MsMpEngSvc.exe" ascii
        $dllk  = "%s&s=%s&k=dll" ascii
        $pyst  = "rep('py_start')" ascii
        $pagent= "pagent.py" ascii
        $dl    = "dl_ok" ascii
        $py    = "py_fail" ascii
    condition:
        4 of them
}

/* ------------------------------------------------------------------ */
/* Private helper: Python agent source markers                         */
/* ------------------------------------------------------------------ */
private rule Void_AgentPy_Strings
{
    meta:
        description = "Void Python stealer agent (agent.py / pagent.py) source markers"
    strings:
        $wrapped = "WRAPPED_DLL = '" ascii
        $marker  = "HD Realtek Audio Player" ascii
        $pnlog   = "pn_py.log" ascii
        $pnpanel = "PN_PANEL" ascii
        $abe     = "app_bound_encrypted_key" ascii
        $src     = "kingj\\Downloads" ascii          // leaked build-host path
        $pids    = "0xA5A5A5A5, 0x3C6EF372" ascii     // pid_to_tag constants
        $storage = "\"Microsoft Store\"" ascii
    condition:
        3 of them
}

/* ------------------------------------------------------------------ */
/* Private helper: VoidRAT native client markers                       */
/* ------------------------------------------------------------------ */
private rule VoidRAT_Strings
{
    meta:
        description = "VoidRAT C++ client internal markers"
    strings:
        $rat    = "VoidRAT" ascii
        $tokd   = "cxx_tok_discord" ascii
        $hs     = "pn_hs_" ascii
        $mc     = "minecraft_users" ascii
        $mcxbox = "rp://api.minecraftservices.com/" ascii
        $zipend = "/api/webhooks/zip" ascii
    condition:
        2 of them
}

/* ------------------------------------------------------------------ */
/* Private helper: bootkit installer markers                           */
/* ------------------------------------------------------------------ */
private rule Void_Bootkit_Strings
{
    meta:
        description = "Bootkit installer masquerading as Defender Platform MsMpEngSvc"
    strings:
        $restore = "%~dp0VoidRestore.exe.exe\" /restore" ascii
        $vbh      = "VoidBootH9" ascii
        $efivoid  = "EFI\\VOID" wide ascii
        $orig     = "bootx64.orig" wide ascii
        $wmi      = "WindowsDefenderHealthService" wide ascii
        $usb      = "UsbMediaCheck" wide ascii
        $setupcmd = "SetupComplete.cmd" wide ascii
        $nointeg  = "nointegritychecks on" wide ascii
        $drv      = "\\\\.\\PhysicalDrive0" wide
        $excl     = "Exclusions\\Paths" wide
    condition:
        3 of them
}

/* ------------------------------------------------------------------ */
/* Rule 1: Minecraft Fabric mod dropper                                */
/* ------------------------------------------------------------------ */
rule Void_Fabric_Mod_Dropper
{
    meta:
        family        = "Void"
        stage         = "stage-0 dropper (Minecraft Fabric mod jar)"
        description   = "Fake client-side QoL mod carrying obfuscated dropper classes and encrypted .dat stage containers"
        confidence    = "high - entry-name pattern is builder-specific"
        recommendation = "run the Void extractor to recover XOR key, stage container and dead-drop config"
        reference     = "Void Sample Kit 2026-12 (PhantomNet MaaS)"
    condition:
        Void_Jar_Dropper_EntryNames
}

/* ------------------------------------------------------------------ */
/* Rule 2: PhantomNet sideloader / launcher stub DLL                    */
/* ------------------------------------------------------------------ */
rule Void_Sideload_DLL_Stub
{
    meta:
        family        = "Void"
        stage         = "stage-0/1 stub DLL (PhantomNet sideloader, d3d9 proxy)"
        description   = "MinGW x64 DLL stub with ~13.5 MB encrypted embedded Python runtime, bootkit trio in .rdata, dead-drop URL XOR 0x94"
        confidence    = "high"
        recommendation = "run the Void extractor to recover py.zip, bootkit trio and dead-drop config"
        reference     = "Void Sample Kit 2026-12 (PhantomNet sideloader presets Default/Steam/OBS)"
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.characteristics & pe.DLL and
        Void_Stub_Strings and
        // encrypted payload lobe: a single section with raw size in the
        // 12..16 MB envelope at max entropy
        for any i in (0 .. pe.number_of_sections - 1) :
            (pe.sections[i].raw_data_size >= 12MB and
             pe.sections[i].raw_data_size <= 16MB and
             math.entropy(pe.sections[i].raw_data_offset,
                          pe.sections[i].raw_data_size) > 7.9)
}

/* Rule 2b: the proxy-export build flavour (Steam/OBS/Default presets) */
rule Void_Sideload_DLL_Proxy_Export
{
    meta:
        family        = "Void"
        stage         = "stage-0 sideloader preset DLL (d3d9.dll proxy)"
        description   = "Void stub exporting Direct3DCreate9 to hijack d3d9.dll search order; same payload lobe as the launcher build"
        confidence    = "high"
        recommendation = "treat any d3d9.dll candidate matching the stub strings as Void; run the Void extractor"
        reference     = "Void Sample Kit 2026-12 (SteamSideload-5bc8cf.dll / ObsSideload-912aa5.dll / Sideload-12bbfd.dll)"
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.exports("Direct3DCreate9") and
        Void_Stub_Strings and
        for any i in (0 .. pe.number_of_sections - 1) :
            (pe.sections[i].raw_data_size >= 12MB and
             math.entropy(pe.sections[i].raw_data_offset,
                          pe.sections[i].raw_data_size) > 7.9)
}

/* ------------------------------------------------------------------ */
/* Rule 3: Python stealer agent (dropped file)                         */
/* ------------------------------------------------------------------ */
rule Void_Stage2_Agent_Py
{
    meta:
        family        = "Void"
        stage         = "stage-2 Python stealer agent (agent.py / pagent.py)"
        description   = "Chromium v20 ABE-bypass stealer: suspended-browser DLL injection + named-pipe key oracle, wallet/Discord/Telegram harvesting, panel webhook reporting"
        confidence    = "high"
        recommendation = "extract PANEL_URL/PANEL_TOKEN and dead-drop config with the Void extractor"
        reference     = "Void Sample Kit 2026-12 (recovered from r*.dat stage containers)"
    condition:
        Void_AgentPy_Strings
}

/* ------------------------------------------------------------------ */
/* Rule 4: VoidRAT native client                                       */
/* ------------------------------------------------------------------ */
rule VoidRAT_Client
{
    meta:
        family        = "Void"
        stage         = "premium native client (VoidRAT)"
        description   = "C++ RAT masquerading as MicrosoftEdgeUpdate; embedded SQLite browser harvesting, ChaCha20-Poly1305 layer, Minecraft/Xbox/MS Graph token theft, screenshot exfil, remote uninstall"
        confidence    = "high"
        recommendation = "extract XOR-0xDB panel config with the Void extractor"
        reference     = "Void Sample Kit 2026-12 (MicrosoftEdgeUpdate-a3fec9.exe)"
    condition:
        uint16(0) == 0x5A4D and pe.is_pe and VoidRAT_Strings
}

/* ------------------------------------------------------------------ */
/* Rule 5: bootkit installer (Defender Platform masquerade)            */
/* ------------------------------------------------------------------ */
rule Void_Bootkit_Installer
{
    meta:
        family        = "Void"
        stage         = "stage-2 bootkit installer (MsMpEng.exe / MsMpEngSvc.exe)"
        description   = "Installs fake Defender Platform service + WMI subscription persistence, writes MBR stage, hijacks ESP \\EFI\\VOID, injects SetupComplete.cmd into winre/boot/install wims, USB spreading task"
        confidence    = "high"
        recommendation = "host remediation required (offline scan); extract config with the Void extractor"
        reference     = "Void Sample Kit 2026-12 (MsMpEng.exe 324096 bytes)"
    condition:
        uint16(0) == 0x5A4D and pe.is_pe and Void_Bootkit_Strings
}

/* ------------------------------------------------------------------ */
/* Rule 6: UEFI boot stage                                             */
/* ------------------------------------------------------------------ */
rule Void_Bootkit_EFI_Stage
{
    meta:
        family        = "Void"
        stage         = "stage-3 UEFI application (boot_agent.efi)"
        description   = "EFI app (subsystem 10) with VoidAgent/VoidEfi/VoidStage/VoidTool markers and boot_agent.pdb; BlockIo raw-disk chainloader to hidden sector 34"
        confidence    = "high"
        reference     = "Void Sample Kit 2026-12 (boot_agent.efi 7680 bytes)"
    strings:
        $efi   = "VoidEfi" ascii
        $stage = "VoidStage" ascii
        $agent = "VoidAgent" ascii
        $tool  = "VoidTool" ascii
        $pdb   = "boot_agent.pdb" ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.subsystem == 10 and                       // EFI application
        filesize < 64KB and
        2 of them
}

/* ------------------------------------------------------------------ */
/* Rule 7: MBR boot stage (512-byte stub)                              */
/* ------------------------------------------------------------------ */
rule Void_Bootkit_MBR_Stage
{
    meta:
        family        = "Void"
        stage         = "stage-3 MBR boot sector (boot_stage.bin)"
        description   = "512-byte MBR stub: INT 13h read of hidden sector 34 (CHS 0/0/0x22) to 0x7c00, far jump into it, hang on failure; zeroed partition table + 55AA"
        confidence    = "high"
        reference     = "Void Sample Kit 2026-12 (boot_stage.bin 512 bytes)"
    strings:
        $code = { fa 31 c0 8e d8 8e c0 8e d0 bc 00 7a fb b4 02
                  b0 01 b5 00 b1 22 b6 00 bb 00 7c cd 13 72 05
                  ea 00 7c 00 00 eb fe }
    condition:
        filesize == 512 and
        uint16(510) == 0xAA55 and
        $code at 0
}

/* ------------------------------------------------------------------ */
/* Rule 8: recovered/dropped stage container                            */
/* (post-XOR post-inflate file-set image as written to                 */
/*  %TEMP%\voidboot transport; useful for unpacker-output re-scan)     */
/* ------------------------------------------------------------------ */
rule Void_Stage_Container_Dropped
{
    meta:
        family        = "Void"
        stage         = "stage container (inflated): MsMpEng.exe + bootkit file-set"
        description   = "Big-endian counted container [i32 n][u16 len][name][i32 len][data] whose first entry is always the 324096-byte MsMpEng.exe bootkit installer"
        confidence    = "high"
        recommendation = "container is inert data; carve entries with the Void extractor"
        reference     = "Void Sample Kit 2026-12 (all r*.dat stage blobs inflate to this layout)"
    strings:
        $hdr = { 00 00 00 ?? 00 0b 4d 73 4d 70 45 6e 67 2e 65 78 65 00 04 f2 00 }
    condition:
        $hdr at 0 and filesize > 300KB
}

/* ------------------------------------------------------------------ */
/* Rule 9: dead-drop / panel C2 in any known encoding                  */
/* (generic triage rule for arbitrary artifacts, memory dumps,        */
/*  memory carves; fires on cleartext, stub XOR-0x94 or RAT XOR-0xDB)  */
/* ------------------------------------------------------------------ */
rule Void_DeadDrop_C2_Any
{
    meta:
        family        = "Void"
        stage         = "C2 / dead-drop config (any kit component)"
        description   = "trycloudflare dead-drop host with /agent/death or /static/pn/ endpoints and ?key= customer token, in cleartext, XOR 0x94 (stub DLLs) or XOR 0xDB (VoidRAT)"
        confidence    = "high when fired together with any other Void rule"
        recommendation = "note: tunnel hostnames rotate per campaign; match on trycloudflare.com carrier + endpoint/token shape, then verify with the Void extractor"
        reference     = "Void Sample Kit 2026-12 (dead-drop: understood-occasional-expects-chi.trycloudflare.com, token 7542b6f9...3e15ec)"
    condition:
        Void_DeadDrop_Plaintext or Void_DeadDrop_XOR94 or Void_DeadDrop_XORDB
}
