/*
    MopsStealer suite - the modular botnet/stealer toolkit MalwareBazaar
    tags "MopsStealer" / "Mops Stealer V3" (self-identification), tracked
    by STEALINT as RedHive Stealer (MalwareBazaar + Socket + AIR
    "TrojanPony" + StepSecurity + f4n6 research corpus, Jul-Dec 2026;
    Razecrs case-003 writeup matches two of this corpus's samples
    hash-for-hash).

    The corpus spans five delivery shapes, all reversed statically:
      - packed delivery builds: PEB-walk bootstrap, junk-spray string
        pools (per-region fillers hide 2-3 data bytes per 34-144-byte
        block), an encrypted stage-2 section (4-of-every-76-byte-record
        compaction + 16-byte rolling XOR key stored beside its own
        section name), fake Microsoft-sample VERSIONINFO identities
        (cliphist.exe/Litware, splhost.exe/Lucerne);
      - overlay carrier builds: tiny stub + 12-15MB overlay of decoy
        MZ-records (MZ\x90\x00 + 0xCC, 128-byte stride) around a
        shift-hex encoded pool; stub strings golden-ratio XORed
        (0x9E3779B9 >> 8*(i%4)) ^ (i*0x11 + 0x168) or murmur3-finalizer
        keystream-expanded;
      - a UAC-bypass loader: CMSTPLUA "Elevation:Administrator!new:" +
        {3E5FC7F9-...} auto-elevate CLSID, .strenc section, registry
        chunk-staging format strings;
      - the miner module manager: XMRig + kawpow/RVN modules downloaded
        from the C2, WinRing0x64.sys, the embedded rootkit hook DLL
        (RCDATA 101, Detours .detourc/.detourd, Nt* hooks);
      - a repeating-key XOR-veiled PowerShell dropper (non-PE rule).

    Component-level detection: the mining credentials (RVN wallet +
        AzureBotNet worker), the /task/miner/ module paths and the C2 IP
    are family-decisive; the Detours hook-set shape and the decoy-MZ /
    junk-spray structures are family-decisive; masquerade identities are
    decisive per build generation. See docs/families/MopsStealer.md.
*/

import "pe"

rule MopsStealer_Kit_ID
{
    meta:
        family = "MopsStealer"
        weight = 3
        author = "killstealers static analysis"
        description = "Mops Stealer (RedHive) kit identification - any single decisive anchor: mining credentials/paths/C2, the Detours rootkit hook set, the CMSTPLUA UAC-bypass pair, a fake Microsoft-sample identity pair, the decoy MZ-record spray, or the junk-spray string pool"
        reference = "docs/families/MopsStealer.md"

    strings:
        // miner module (wide, decisive)
        $m_wallet = "RPHLMPuJVxrvyfH9JVQg6stvGsdvMbppxL" wide
        $m_azure  = "AzureBotNet" wide
        $m_2min   = "rvn.2miners.com" wide
        $m_task   = "/task/miner/" wide
        $m_ip     = "196.251.122.57" wide
        $m_kawpow = "--algo kawpow --server" wide

        // rootkit hook DLL (Detours build)
        $r_detourc = { 2E 64 65 74 6F 75 72 63 00 }   // ".detourc\0" section
        $r_detourd = { 2E 64 65 74 6F 75 72 64 00 }   // ".detourd\0" section
        $r_nt_qdf  = "NtQueryDirectoryFile"
        $r_nt_qsi  = "NtQuerySystemInformation"
        $r_nt_evk  = "NtEnumerateValueKey"

        // UAC-bypass loader
        $u_elev  = "Elevation:Administrator!new:" wide
        $u_clsid = "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}" wide

        // masquerade identities (VERSIONINFO, wide)
        $vi_cliph   = "cliphist.exe" wide
        $vi_vault   = "Credential Vault Proxy" wide
        $vi_litware = "Litware Devices" wide
        $vi_spl     = "splhost.exe" wide
        $vi_sync    = "Sync Engine Client" wide
        $vi_sess    = "SessionHost.exe" wide
        $vi_north   = "Northwind Host Tools" wide
        $vi_rtb     = "RuntimeBroker.exe" wide
        $vi_sysconf = "System Configuration Utility" wide

        // decoy MZ-record spray: MZ\x90\x00 + 0xCC padding, 128-byte stride
        $mz_rec = { 4D 5A 90 00 CC CC CC CC CC CC CC CC }

        // junk-spray pool: per-region lowercase word filler blocks.
        // v0.4.3: threshold 2000 -> 20000 and a 6MB size gate. YARA reports
        // overlapping regex start offsets, so dense benign lowercase text
        // alone can satisfy count gates (a large Rust loader's stock std
        // error text reaches 2539; the ACR fixture's embedded Unicode
        // test-sentence table reaches 21478 in 1.2 MB). The Mops packed
        // builds carry 11-13 MB dedicated spray sections - both the count
        // and the size gate hold with orders of magnitude to spare.
        $spray = /([a-z]{2,8} ){5}[a-z]{2,8}/

    condition:
        pe.is_pe and (
            1 of ($m_*) or
            ($r_detourc and $r_detourd and 1 of ($r_nt_*)) or
            ($u_elev and $u_clsid) or
            ($vi_cliph and 1 of ($vi_vault, $vi_litware)) or
            ($vi_spl and $vi_sync) or
            ($vi_sess and $vi_north) or
            ($vi_rtb and $vi_sysconf) or
            #mz_rec >= 300 or
            (#spray >= 20000 and filesize > 6MB)
        )
}

rule MopsStealer_Dropper_ID
{
    meta:
        family = "MopsStealer"
        weight = 3
        author = "killstealers static analysis"
        description = "the repeating-key XOR-veiled PowerShell dropper generation (key KQpqOY8mmQIOfPha + the -bxor[int][char] decoder tail); decodes to the storage1.zip downloader that fetches the next stage from the campaign staging host"
        reference = "docs/families/MopsStealer.md"

    strings:
        $p_key   = "KQpqOY8mmQIOfPha"          // this generation's XOR key
        $p_bxor  = "-bxor[int][char]"           // decoder tail
        $p_floor = "[Math]::Floor"

    condition:
        not pe.is_pe and filesize < 256KB and 2 of ($p_*)
}

rule MopsStealer_Kit_Support
{
    meta:
        family = "MopsStealer"
        weight = 1
        author = "killstealers static analysis"
        description = "Mops Stealer lineage constants - PEB walk, ROR-13 API hashing, the golden-ratio and murmur3 keystream string layers, the masquerade name battery, the miner's WinRing0/wd paths and the victim-tool watchdog; 4-of, never scores alone"
        reference = "docs/families/MopsStealer.md"

    strings:
        // shellcode-style bootstrap / string-layer code constants
        $s_peb       = { 65 48 8B 04 25 60 00 00 00 }     // mov rax, gs:[0x60]
        $s_ror13     = { C1 C8 0D }                       // ror eax, 0xd
        $s_gr_dec    = { BA B9 79 37 9E }                 // mov edx, 0x9e3779b9
        $s_gr_imul   = { 6B C8 11 }                       // imul ecx, eax, 0x11
        $s_murmur_lo = { 6B CA EB 85 }                    // imul, 0x85ebca6b
        $s_murmur_hi = { 35 AE B2 C2 }                    // imul, 0xc2b2ae35

        // masquerade names (wide)
        $s_rtb      = "RuntimeBroker.exe" wide
        $s_dllhost  = "dllhost.exe" wide
        $s_winlogon = "winlogon.exe" wide

        // victim-tool watchdog (wide)
        $s_taskmgr  = "Taskmgr.exe" wide
        $s_phacker  = "ProcessHacker.exe" wide
        $s_sysinfo  = "SystemInformer.exe" wide
        $s_perfmon  = "perfmon.exe" wide
        $s_regedit  = "regedit.exe" wide

        // miner / staging markers
        $s_wddir    = "ProgramData\\Microsoft\\Network\\wd\\" wide
        $s_winring  = "WinRing0x64.sys" wide
        $s_chunk    = "%s_%s_chunk_"
        $s_strenc   = ".strenc"

    condition:
        4 of ($s_*)
}
