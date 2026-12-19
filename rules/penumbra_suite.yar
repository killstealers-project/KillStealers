/*
 * Penumbra — YARA rule suite v1.0
 * Family : Penumbra (native C++/MSVC x64 info stealer, nine-file
 *          ClickOnce/VBS/LNK deployment bundle, UMRBLCFG AES-256-GCM
 *          config, Discord webhook exfil)
 * Lineages covered:
 *   [A] Loader stage — Penumbra.loader.exe and the loader half of the
 *       loader-packaged Penumbra.exe (UAC runas relaunch, BIOS anti-VM
 *       check, AV-first stop, drops Pen%08x.exe + PenK%08x.k to
 *       %LOCALAPPDATA%\Temp, PENUMBRA_KEYFILE handoff protocol)
 *   [B] Final stealer payload — standalone Penumbra.exe.payload and the
 *       RCDATA-embedded copy inside the packaged exe (UMRBLCFG config,
 *       PENUMBRA_SI_* / PENUMBRA_ANTIVM_* env readers, Discord webhook
 *       exfil with webhook2 failover)
 *   [C] UMRBLCFG config blob — any build state incl. the fully zeroed
 *       unbuilt builder template (Penumbra.payload)
 *   [D] PenumbraHost.exe — 3.5 KB .NET ClickOnce host stub that
 *       hidden-launches Penumbra.exe from BaseDirectory
 *   [E] Non-PE chain files — .lnk / .vbs / .application / .manifest
 * Author  : Malware Analysis Agent (KillStealers pipeline)
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: ZAI extractor kit,
 *           GLM-authored; this suite re-adapted from the kit's
 *           penumbra.yara, which was validated 25/25 against the real
 *           nine-file bundle by the kit author)
 * Validation: NO real samples shipped with the kit — true-positive
 *   validation is SYNTHETIC-ONLY, against inert synthetic bundle members
 *   rebuilt in this task from the kit's documented marker bytes (see
 *   work/family_briefs/Penumbra/ for the generator + sha256 matrix).
 *   The underlying string/byte anchors are the kit author's, validated
 *   by them against the real bundle (yara_validation.txt: 9 positives
 *   exact, 16 cross-family negatives zero). FP spot-checked against the
 *   whole KillStealers cross-family corpus (work/samples: aesthetic,
 *   octalyn, phantom, raven, unix + testdata/fixtures + Titan analysis
 *   artifacts) — zero hits.
 */

import "pe"

/* ------------------------------------------------------------------ */
/* Private helper: the 16-byte UMRBLCFG config-struct sentinel          */
/* ("UMRBLCFG" + DE AD BE EF 01 02 03 04; appears in the payload's      */
/*  .rdata twice — as the config struct and as a reference constant     */
/*  the LoadSettings sentinel check compares against)                   */
/* ------------------------------------------------------------------ */
private rule Penumbra_Sentinel_Marker
{
    meta:
        family      = "Penumbra"
        description = "16-byte UMRBLCFG magic introducing the AES-256-GCM config struct (built, embedded or zeroed template)"
    strings:
        $sentinel = { 55 4D 52 42 4C 43 46 47 DE AD BE EF 01 02 03 04 } // "UMRBLCFG" DE AD BE EF 01 02 03 04
    condition:
        $sentinel
}

/* ------------------------------------------------------------------ */
/* Loader stage: standalone Penumbra.loader.exe or loader-packaged     */
/* Penumbra.exe (kit rule penumbra_loader, conditions kept verbatim)    */
/* ------------------------------------------------------------------ */
rule Penumbra_Loader_Stage
{
    meta:
        family      = "Penumbra"
        stage       = "loader (Penumbra.loader.exe; loader half of the packaged Penumbra.exe)"
        description = "Loader strings: PENUMBRA_KEYFILE/PENUMBRA_AV_DONE env-var namespace plus the builder-specific drop-name format strings Pen%08x.exe and PenK%08x.k (%LOCALAPPDATA%\\Temp handoff files)"
        weight      = 5                       // unique builder format strings + private env namespace
        confidence = "high"
        reference   = "e4247c7339c87f70726e28cbb049d60f1141284afa1aec1c80827175ada9aaf5"  // kit-reported sha256, Penumbra.loader.exe
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $keyfile_w  = "PENUMBRA_KEYFILE" wide     // loader: SetEnvironmentVariableW key handoff path
        $keyfile_a  = "PENUMBRA_KEYFILE" ascii    // same name, ASCII spelling in build logs
        $avdone_w   = "PENUMBRA_AV_DONE" wide     // loader: AV-first-done flag passed to payload
        $drop_w     = "Pen%08x.exe" wide           // dropped payload name, %LOCALAPPDATA%\Temp
        $drop_a     = "Pen%08x.exe" ascii
        $keyf_w     = "PenK%08x.k" wide            // dropped 44-byte key handoff file
        $keyf_a     = "PenK%08x.k" ascii
    condition:
        uint16(0) == 0x5A4D and
        (1 of ($keyfile_*, $avdone_*)) and
        (1 of ($drop_*, $keyf_*))
}

/* ------------------------------------------------------------------ */
/* Supporting: loader runtime log strings (kit writeup §3 / progress)    */
/* wide-string build logs of the loader's UAC/AV/carve/run chain        */
/* ------------------------------------------------------------------ */
rule Penumbra_Loader_Log_Strings
{
    meta:
        family      = "Penumbra"
        stage       = "loader (supporting evidence)"
        description = "Distinctive wide-char loader debug/log strings documented in the kit writeup: UAC runas relaunch, BIOS VM check guardrail, AV-first stop, RCDATA carve, key handoff write, child spawn"
        weight      = 2                       // contextual/supporting
        confidence = "medium"
        reference   = "42f4a923f16dd2dd"      // kit-reported sha256 prefix, loader-packaged Penumbra.exe
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $elev    = "av: elevated copy started" wide              // UAC relaunch log ("... exiting this instance")
        $avdone  = "av: AV-first done" wide                     // AV stop completion log
        $setflg  = "PENUMBRA_AV_DONE set for payload" wide      // env flag set log
        $keywr   = "key: handoff file written" wide             // PenK%08x.k write log
        $keyno   = "key: no key resource" wide                  // template/old build log tail
        $runpay  = "run: ReadPay" wide                          // RCDATA carve log prefix
    condition:
        uint16(0) == 0x5A4D and
        2 of them
}

/* ------------------------------------------------------------------ */
/* Final stealer payload: standalone *.payload or the RCDATA-embedded  */
/* copy inside the packaged exe (kit rule penumbra_payload)              */
/* ------------------------------------------------------------------ */
rule Penumbra_Payload_Stage
{
    meta:
        family      = "Penumbra"
        stage       = "final stealer payload (standalone or embedded)"
        description = "Payload-side env readers (PENUMBRA_SI_* inventory, PENUMBRA_ANTIVM_* verdicts, PENUMBRA_AV_DONE) plus LoadSettings/webhook log strings or the UMRBLCFG sentinel; also matches the packaged exe whose resource-embedded payload carries all of these"
        weight      = 4                       // strong structural: env namespace + builder log strings
        confidence = "high"
        reference   = "a409f3c4708ba006aa637b0b8e5c0319d4464ac33520d153d6b3b9ca1396f8c6"  // kit-reported sha256, Penumbra.exe.payload
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $si_env     = "PENUMBRA_SI_NAME" ascii      // loader->payload system inventory env vars (11)
        $si_env2    = "PENUMBRA_SI_UUID" ascii
        $av_env     = "PENUMBRA_AV_DONE" ascii       // payload reads it via CRT getenv
        $antivm     = "PENUMBRA_ANTIVM_" ascii       // anti-VM verdict env vars (5)
        $wh_empty   = "Process: webhook is empty, exit" ascii                   // unconfigured abort log
        $wh_fail    = "LoadSettings: webhook decrypt failed (wrong key?)" ascii  // GCM failure log
    condition:
        uint16(0) == 0x5A4D and
        (2 of ($si_env, $si_env2, $av_env, $antivm)) and
        (1 of ($wh_empty, $wh_fail) or Penumbra_Sentinel_Marker)
}

/* ------------------------------------------------------------------ */
/* UMRBLCFG config blob: built, embedded or zeroed template             */
/* (kit rule penumbra_config; fires on the unbuilt template too)        */
/* ------------------------------------------------------------------ */
rule Penumbra_Config_Blob
{
    meta:
        family      = "Penumbra"
        stage       = "UMRBLCFG AES-256-GCM config struct"
        description = "16-byte UMRBLCFG sentinel in a PE plus LoadSettings context strings (sentinel-mismatch / ok logs or the wide PENUMBRA_KEYFILE env name); matches built and fully-zeroed template builds alike"
        weight      = 5                       // unique crypto/structural constant
        confidence = "high"
        reference   = "93baf80d110b32f27a6cb1cf8b25776d98e721184f4f6066cfabea60d19a509e"  // kit-reported sha256, Penumbra.payload (template)
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $ls_ok      = "LoadSettings: ok" ascii                        // LoadSettings success log
        $ls_mm      = "LoadSettings: sentinel mismatch" ascii         // sentinel verify-fail log
        $kf_w       = "PENUMBRA_KEYFILE" wide                         // GetEnvironmentVariableW keyfile lookup
    condition:
        uint16(0) == 0x5A4D and
        Penumbra_Sentinel_Marker and
        (any of ($ls_*, $kf_w))
}

/* ------------------------------------------------------------------ */
/* .NET ClickOnce host stub (PenumbraHost.exe, 3.5 KB)                  */
/* (kit rule penumbra_clickonce_host)                                   */
/* ------------------------------------------------------------------ */
rule Penumbra_ClickOnce_Host
{
    meta:
        family      = "Penumbra"
        stage       = ".NET ClickOnce host stub (PenumbraHost.exe)"
        description = "Tiny managed stub that resolves AppDomain.CurrentDomain.BaseDirectory and hidden-launches Penumbra.exe via ProcessStartInfo (UseShellExecute, CreateNoWindow, WindowStyle=Hidden)"
        weight      = 4                       // strong structural: family type name + hidden-launch anchors
        confidence = "high"
        reference   = "b7f363448fd7a411fff0507baaf38a74d557d75aa0cb075026e2f4cf885c697"  // kit-reported sha256, PenumbraHost.exe
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $host       = "PenumbraHost" ascii        // builder type/assembly name
        $target     = "Penumbra.exe" wide         // #US string pushed as ProcessStartInfo.FileName
        $basedir    = "BaseDirectory" ascii      // AppDomain.CurrentDomain.BaseDirectory token
        $psinfo     = "ProcessStartInfo" ascii   // managed launch API token
    condition:
        uint16(0) == 0x5A4D and $host and $basedir and $psinfo and $target
}

/* ------------------------------------------------------------------ */
/* Non-PE deployment chain files: .lnk / .vbs / .application / .manifest */
/* (kit rule penumbra_deployment; name-anchored to the family)           */
/* ------------------------------------------------------------------ */
rule Penumbra_Deployment_Files
{
    meta:
        family      = "Penumbra"
        stage       = "delivery chain members (non-PE)"
        description = "Shell link with the LNK header at 0 pointing at a wide 'Penumbra.exe', a small WScript.Shell launcher script, or a small ClickOnce deployment/application XML manifest naming Penumbra/PenumbraHost"
        weight      = 3                       // solid but imitable: generic formats, name-anchored
        confidence = "medium"
        reference   = "87872e942c21f15a543a8fe90b26b4cc3b86f919aef0c665f260cb562a85064e"  // kit-reported sha256, Penumbra.lnk
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $lnk_hdr    = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }  // LNK header + CLSID 00021401-...
        $vbs        = "WScript.Shell" ascii
        $app_xml    = "<deployment" ascii       // ClickOnce deployment manifest element
        $man_xml    = "<entryPoint" ascii        // ClickOnce application manifest element
        $name_w     = "Penumbra.exe" wide        // LNK counted UTF-16 StringData
        $name_a     = "Penumbra" ascii
    condition:
        (
            ($lnk_hdr at 0 and $name_w) or
            ($vbs and $name_a and filesize < 0x10000) or
            ($app_xml and $name_a and filesize < 0x10000) or
            ($man_xml and $name_a and filesize < 0x10000)
        )
}
