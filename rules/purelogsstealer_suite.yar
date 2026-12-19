/*
    PureLogsStealer suite - multi-format dropper kit carrying a C#/.NET
    AES-resource stub (HackForums lineage; kit round observed 2026-12).

    One kit, five carrier formats - every format converges on the same
    in-memory chain: load a tiny per-build .NET loader DLL, call its
    entry type/method with a payload PE byte array + a signed .NET
    Framework host binary, and hollow the host (MSBuild.exe /
    aspnet_compiler.exe). The .NET payload builds are AES-resource
    stubs: single mscoree!_CorExeMain import, hash-renamed symbols,
    deliberately corrupted metadata tables, split-string injection API
    set in the #US heap and per-build key strings - the payload and
    config sit in encrypted managed resources.

    Carrier formats (2026-12 corpus, 10 samples):
      - EXE stubs (369 KB - 1.35 MB) + a 14 MB joiner carrier,
      - BAT  : cmd hex-chunk carrier -> b64 PS -> XOR chain -> SHA256
        self-gate -> 4-pass cascade (rolling-XOR / RC4 variant /
        ROR+subtract / .NET-Random substitution) -> gzip stage-4 ->
        ::CodeNotion:: tail-carved stage-5 module (Radix93 blobs, an
        8-function keyed vault cascade, AMSI-bypass tokens),
      - PS1  : "PS Secure Loader v2" AES-CBC (inline key/iv) ->
        Base64+XOR stage-2 -> MACHINEE.WHORE.LAUNCHER loader + payload,
      - JS  : decoy-comment obfuscator + giant JSON line + ActiveXObject
        + expand.exe extraction idiom (per-build random decoy tokens),
      - MSI  : OLE compound with CJK-mangled table names + corrupted
        MSCF cabinet carrying "AppModule" (expand.exe-tolerant).

    Anchors that only exist in DECODED layers (stage-2+/stage-4+/decrypted
    resources) fire on the artifacts an analyst or the pipeline's stage-4/6
    flow surfaces; the raw-format anchors fire on the shipped files.

    See docs/families/PureLogsStealer.md for the full reference.
*/

import "pe"
import "math"

rule PureLogsStealer_Kit_ID
{
    meta:
        family = "PureLogsStealer"
        weight = 3
        author = "killstealers static analysis"
        description = "PureLogs kit identification - any single decisive anchor: the .NET AES-stub split-injection cluster, the per-build loader identity, the PS Secure Loader chain, the stage-5 module markers, the BAT hex-chunk carrier shape, the MSI AppModule cabinet, the AMSI-utils bypass token"
        reference = "docs/families/PureLogsStealer.md"

    strings:
        // ---- .NET AES stub: split-string injection API set in #US (UTF-16)
        $us_k32a   = "kernel " wide
        $us_k32b   = "32.dll" wide
        $us_vir    = "Virtual " wide
        $us_alloc  = "Alloc" wide
        $us_write  = "Write " wide
        $us_proc   = "Process " wide
        $us_mem    = "Memory" wide
        $us_prot   = "Protect" wide
        $us_open   = "Open " wide
        $us_close  = "Close " wide
        $us_hand   = "Handle" wide
        $us_find   = "Find " wide
        $us_resA   = "ResourceA" wide
        $us_fileuri = "file:///" wide
        $us_loc    = "Location" wide
        $us_aes    = "System.Security.Cryptography.AesCryptoServiceProvider" wide
        $us_getdel = "GetDelegateForFunctionPointer" wide

        // ---- in-memory loader DLL identity (per-build; corpus anchors)
        $ld_mach   = "MACHINEE"
        $ld_whore  = "WHORE"
        $ld_launch = "LAUNCHER"
        $ld_pdb    = "MACHINEE.pdb"

        // ---- PS1 loader chain
        $ps_banner = "PS Secure Loader - Advanced Decryption Engine v2"
        $ps_masked = "ConvertFrom-MaskedBlob"
        $ps_memasm = "Invoke-InMemoryAssembly"

        // ---- stage-5 module (BAT-format final stage / decrypted artifacts)
        $s5_radix  = "Get-Radix93Bytes"
        $s5_vault  = "Undo-VaultFrame"
        $s5_dial   = "New-DialBox"
        $s5_code   = "::CodeNotion::"

        // ---- AMSI bypass reflection (stage-3/stage-5)
        $amsi_utils = "System.Management.Automation.AmsUtils"

        // ---- scheduled-task persistence identities (stage-5)
        $st_kds    = "KernelDataServices"
        $st_urb    = "UserRuntimeBroker"
        $st_svc    = "ServiceHostManager.bat"

        // ---- MSI carrier
        $mscf      = "MSCF"
        $appmod    = "AppModule"

        // ---- BAT hex-chunk carrier shape (per-build chunk prefix)
        $bat_chunk = /set\s+"_[A-Za-z0-9_]{2,12}\d{1,4}=[0-9a-f]{512,}/

        // ---- hollowing hosts (stage-2/stage-5 artifacts)
        $hh_msbuild = "MSBuild.exe"
        $hh_aspnet  = "aspnet_compiler.exe"

        // ---- JScript dropper templates (both observed obfuscator variants)
        $js_ax     = "new ActiveXObject"
        $js_ws     = "WScript.ScriptName"
        // the fromCharCode command array spelling "expand.exe"
        $js_exparr = "101,120,112,97,110,100,46,101,120,101"
        // labeled hex-blob carrier + junk-generator idiom
        $js_hexblob = /\/\*[A-Za-z0-9_]{4,24}:\r\n[0-9a-f]{200,}/
        $js_junk   = /Date\.now\(\)/

    condition:
        (
            // .NET AES stub: CLR present + the split-injection cluster
            uint16(0) == 0x5A4D and pe.data_directories[14].size > 0 and (
                ($us_k32a and $us_k32b) or
                ($us_vir and $us_alloc and $us_write and $us_proc) or
                ($us_resA and $us_aes) or
                ($us_fileuri and $us_getdel and $us_loc) or
                10 of ($us_*)
            )
        ) or
        1 of ($ld_*) or
        1 of ($ps_*) or
        1 of ($s5_*) or
        $amsi_utils or
        1 of ($st_*) or
        (uint32(0) == 0xE011CFD0 and $mscf and $appmod) or
        // BAT carrier: the hex-chunk family (20+ chunks is impossible in
        // any benign batch file; single chunks appear in shrink-wrapped
        // installers, hence the count gate)
        ($bat_chunk and #bat_chunk >= 20 and filesize > 500KB) or
        ($hh_msbuild and $amsi_utils) or
        ($hh_aspnet and $ld_whore) or
        // JScript dropper templates: the expand.exe extraction array
        // (template A) or the labeled hex-blob + junk generator (template B)
        (filesize > 400KB and $js_ax and (
            ($js_ws and $js_exparr) or
            ($js_hexblob and #js_junk >= 40)
        ))
}

rule PureLogsStealer_Binder_Hunt
{
    meta:
        family = "PureLogsStealer"
        weight = 2
        confidence = "medium"
        author = "killstealers static analysis"
        description = "decoy-binder shape: a plausible managed app whose .text section holds a sustained high-entropy encrypted tail (entropy cliff) - the 1.35 MB Binchotan kiln-log decoy form; verify with the extractor before action"
        reference = "docs/families/PureLogsStealer.md"

    condition:
        filesize > 500KB and
        uint16(0) == 0x5A4D and
        pe.data_directories[14].size > 0 and
        pe.number_of_sections >= 3 and
        for any i in (1 .. pe.number_of_sections) : (
            pe.sections[i-1].name == ".text" and
            pe.sections[i-1].raw_data_size > 0x100000 and
            math.entropy(pe.sections[i-1].raw_data_offset + 0x10000, 0x8000) < 6.7 and
            math.entropy(pe.sections[i-1].raw_data_offset + pe.sections[i-1].raw_data_size - 0x8000, 0x8000) > 7.5
        )
}

rule PureLogsStealer_Joiner_Hunt
{
    meta:
        family = "PureLogsStealer"
        weight = 2
        confidence = "medium"
        author = "killstealers static analysis"
        description = "joiner-carrier shape: managed executable with hash-renamed symbols (50+ 64-hex names), both CLR entry imports in the stub string image, a >1MB encrypted overlay and plaintext embedded PEs - the 14 MB carrier form; verify with the extractor before action"
        reference = "docs/families/PureLogsStealer.md"

    strings:
        $cor1 = "_CorExeMain"
        $cor2 = "_CorDllMain"
        $hexp = /[0-9A-F]{64}/

    condition:
        uint16(0) == 0x5A4D and
        pe.data_directories[14].size > 0 and
        $cor1 and $cor2 and
        #hexp >= 50 and
        pe.overlay.size > 1MB
}

rule PureLogsStealer_Kit_Support
{
    meta:
        family = "PureLogsStealer"
        weight = 1
        author = "killstealers static analysis"
        description = "PureLogs lineage constants - hollowing hosts, stage-5 vault vocabulary, JS dropper idiom, persistence fragments; 3-of, never scores alone"
        reference = "docs/families/PureLogsStealer.md"

    strings:
        $hh_msbuild  = "MSBuild.exe"
        $hh_aspnet   = "aspnet_compiler.exe"
        $hh_dotnet   = "v4.0.30319\\Microsoft.NET\\Framework"
        $s5_radix93  = "Radix93"
        $s5_route    = "Resolve-RoutePinSet"
        $s5_strand   = "Undo-StrandBlocks"
        $s5_rail     = "Undo-RailWeave"
        $s5_whit     = "Undo-RollingWhitening"
        $s5_dither   = "Invoke-TristreamDither"
        $s5_arx      = "Undo-WordArx"
        $s5_pincodes  = "System.Core, Version=3.5.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089"
        $js_expand   = "expand.exe"
        $js_wscript  = "WScript.ScriptName"
        $js_activex  = "new ActiveXObject"
        $ps_aesdec   = "Invoke-AesDecrypt"
        $st_startup  = "System Core"
        $win_runtime = "WindowsPowerShell\\v1.0\\powershell.exe"

    condition:
        filesize > 10KB and 3 of them
}
