/*
 * ACRStealer / Amatera Stealer — YARA rule suite
 *
 * Author : Malware Analysis Agent (static reconstruction, 2026-12-14)
 * Scope  : stage-1 crypter/loader lineage, 2025 build class + 2026 "Amatera" rebuild
 * Test   : rules verified against d1bacffd9e5a801326d96bc13729c1d8cad317e1fcbdda7609fabb74a7f02646
 *          false-positive tested against clean MinGW/MSVC-style PEs.
 *
 * Background (see progress.md in this package for the full derivation):
 *  - 2025 build (7007225e...): signed EXE, empty import directory, 264 dummy
 *    exports, .data-resident payload encrypted with a custom 4-S-box stream
 *    cipher (kTblA/kTblB constants), API resolution via modified xxHash32
 *    (PRIME1 = 0x9E3779B9, seed 0xBF8FA737).
 *  - 2026-03 "Amatera" build (d1bacffd..., verification.google.dll): MinGW DLL,
 *    mutation-engine state machine (whole-program control-flow flattening),
 *    renamed sections (.gfids2/.rdata2/.tls2), .rdata-resident config blob
 *    (16-bit parameter table + decoy sentences + encrypted build records +
 *    105 KB encrypted stage-2), thread-pool execution via ntdll!TpAllocWork,
 *    name-hash API resolution incl. on-disk DLL parsing, GetThreadContext/
 *    SetThreadContext + VEH staging.
 */

import "pe"
import "math"

/* ------------------------------------------------------------------ */
/* Rule 1 — 2026 "Amatera" loader, high confidence structural match    */
/* ------------------------------------------------------------------ */
rule ACRSTEALER_Loader_Stage1
{
    meta:
        family      = "ACRStealer/Amatera"
        stage       = "loader/stage-1 DLL"
        reference   = "d1bacffd9e5a801326d96bc13729c1d8cad317e1fcbdda7609fabb74a7f02646"
        date        = "2026-12-14"
        author      = "Malware Analysis Agent"
        description = "Structural match: sideloading DLL, renamed guard sections, fake kernel-flavored export surface, RCDATA decoy ballast"
        tlp         = "amber"

    strings:
        $entry_export  = "Entry" ascii
        $exp1 = "CsrBindComponentEx@8" ascii
        $exp2 = "DbgConnectAdapterEx" ascii
        $exp3 = "FltInitializePipelineInfo@12" ascii
        $exp4 = "LdrNotifyStreamData@4" ascii
        $exp5 = "PnpReleaseBridgeStatus" ascii
        $exp6 = "RtlAcquireCluster@12" ascii
        $exp7 = "WppClosePartitionInfo@12" ascii
        $exp8 = "ZwUnregisterStreamAsync" ascii
        /* decoy resource content: genuine .NET reference-assembly XML docs */
        $decoy1 = "<paramref name=" ascii
        $decoy2 = "The exception that is thrown when" ascii
        $decoy3 = "cref=\"T:" ascii

    condition:
        uint16(0) == 0x5A4D and
        pe.characteristics & pe.DLL and
        pe.machine == pe.MACHINE_I386 and
        /* renamed CFG sections — the mutation engine's linker artifact */
        for any i in (0 .. pe.number_of_sections - 1) :
            (pe.sections[i].name == ".gfids2") and
        for any i in (0 .. pe.number_of_sections - 1) :
            (pe.sections[i].name == ".rdata2" or pe.sections[i].name == ".tls2") and
        /* fake kernel-flavored exports incl. Entry */
        $entry_export and 3 of ($exp*) and
        /* .NET doc XML ballast in resources */
        2 of ($decoy*)
}

/* ------------------------------------------------------------------ */
/* Rule 2 — mutation engine (control-flow flattening state machine)    */
/* ------------------------------------------------------------------ */
rule ACRSTEALER_Mutation_Engine_StateMachine
{
    meta:
        family      = "ACRStealer/Amatera"
        layer       = "mutation engine"
        author      = "Malware Analysis Agent"
        description = "Whole-program control-flow flattening: state-dispatch maze (cmp eax,imm32 chains), computed jumps (cmove+jmp reg), junk instruction insertion, opaque-state globals"
        tlp         = "amber"

    strings:
        /* state dispatch: cmp eax, imm32 ; jne rel32 ; handler */
        $maze1 = { 3D ?? ?? ?? ?? 0F 85 ?? ?? ?? ?? }
        $maze2 = { 3D ?? ?? ?? ?? 0F 8F ?? ?? ?? ?? }
        /* computed jump: mov e?, imm32 ; mov e?, imm32 ; cmove e?, e? ; jmp e? */
        $jump1 = { B8 ?? ?? ?? ?? B9 ?? ?? ?? ?? 0F 44 C? FF E1 }
        $jump2 = { B? ?? ?? ?? ?? B? ?? ?? ?? ?? 0F 44 ?? FF E? }
        /* opaque-state access: mov eax,[abs]; xor eax,[abs] */
        $opaque = { A1 ?? ?? ?? ?? 33 05 ?? ?? ?? ?? }
        /* junk instructions */
        $junk1 = { 53 5B }                    // push ebx; pop ebx
        $junk2 = { F7 D7 F7 D7 }              // not edi; not edi
        $junk3 = { 83 F6 00 }                 // xor esi, 0
        $junk4 = { 83 EF 00 }                 // sub edi, 0
        /* obfuscated arithmetic identity: x+y computed as (x&y)+(x|y) */
        $xorid = { 09 ?? 23 ?? ?? 09 }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 5MB and
        #maze1 > 100 and #maze2 > 40 and
        (#jump1 > 40 or #jump2 > 40) and
        #opaque > 50 and
        #junk1 > 10 and #junk2 > 5 and #junk3 > 10 and #junk4 > 5 and
        1 of ($xorid*)
}

/* ------------------------------------------------------------------ */
/* Rule 3 — name-hash API resolver call sites + constant hashes        */
/* ------------------------------------------------------------------ */
rule ACRSTEALER_ApiHash_Resolver
{
    meta:
        family      = "ACRStealer/Amatera"
        technique  = "T1106 Native API / hash-based resolution"
        author      = "Malware Analysis Agent"
        description = "Manual export-table parsing resolved by 32-bit name hashes; constants observed in the 2026-03 build (kernel32/ntdll batches)"
        tlp         = "amber"
        hashes      = "CreateFileA=0x6116d3fc ReadFile=0xe27bf508 WriteFile=0x65288b60 GetProcessHeap=0x64ccc1cf HeapAlloc=0xfa8a615d HeapFree=0x1eb0f475 GetThreadContext=0xf81e72af SetThreadContext=0x5ccc0f69 AddVectoredExceptionHandler=0xcea0614d TpAllocWork=0x30ac332e TpPostWork=0x395f012a TpWaitForWork=0x1ee4c5b4 TpReleaseWork=0x568b8fdd"

    strings:
        /* mov ecx, [esp+x] ; mov edx, <hash> ; call <resolver>  (call site shape) */
        $callshape = { 8B 4C 24 ?? BA ?? ?? ?? ?? E8 ?? ?? ?? ?? }
        /* kernel32 batch (2026-03 build) */
        $h_createfile = { FC D3 16 61 }
        $h_readfile   = { 08 F5 7B E2 }
        $h_writefile  = { 60 8B 28 65 }
        $h_heapalloc  = { 5D 61 A8 FA }
        $h_gettc      = { AF 72 1E F8 }
        $h_settc      = { 69 0F CC 5C }
        $h_veh        = { 4D 61 A0 CE }
        /* ntdll thread-pool batch */
        $h_tpallock   = { 2E 33 AC 30 }
        $h_tppost     = { 2A 01 5F 39 }
        $h_tpwait     = { B4 C5 E4 1E }
        $h_tprelease  = { DD 8F 68 56 }

    condition:
        uint16(0) == 0x5A4D and
        #callshape > 5 and
        3 of ($h_*)
}

/* ------------------------------------------------------------------ */
/* Rule 4 — thread-pool execution via ntdll!TpAllocWork                */
/* ------------------------------------------------------------------ */
rule ACRSTEALER_TpPool_Execution
{
    meta:
        family      = "ACRStealer/Amatera"
        technique  = "execution via TpAllocWork/TpPostWork callback (T1059/T1106)"
        author      = "Malware Analysis Agent"
        description = "Loader schedules its orchestrator as a thread-pool work item; the four Tp* hash constants appear within a tight code region"
        tlp         = "amber"

    strings:
        $tp1 = { 2E 33 AC 30 }   // TpAllocWork
        $tp2 = { 2A 01 5F 39 }   // TpPostWork
        $tp3 = { B4 C5 E4 1E }   // TpWaitForWork
        $tp4 = { DD 8F 8B 56 }   // TpReleaseWork

    condition:
        uint16(0) == 0x5A4D and
        all of them and
        /* all four constants within one 2 KB window of .text */
        math.max(math.max(@tp1, @tp2), math.max(@tp3, @tp4)) - math.min(math.min(@tp1, @tp2), math.min(@tp3, @tp4)) < 2048
}

/* ------------------------------------------------------------------ */
/* Rule 5 — build-record string ciphers (rolling counters)             */
/* ------------------------------------------------------------------ */
rule ACRSTEALER_Config_Record_Ciphers
{
    meta:
        family      = "ACRStealer/Amatera"
        layer       = "string obfuscation (build config records)"
        author      = "Malware Analysis Agent"
        description = "Per-record rolling-counter ciphers: out[i] = enc[i] +/-/^ (C + step*i) with step 5 (add/xor) and 0x11 (sub); stack-resident decryptor loops"
        tlp         = "amber"

    strings:
        /* ADD: add cl,[esp] ; <output store> ; add byte [esp], 5 (rolling counter) */
        $add1 = { 02 0C 24 [0-16] 80 04 24 05 }
        $add2 = { 02 0C 24 89 8C 04 [0-16] 80 04 24 05 }
        /* XOR: xor ah,[esp+x] ; mov [esp+x],ah ; add byte [esp+x], 5 */
        $xor1 = { 32 64 24 ?? 88 64 24 ?? 80 44 24 ?? 05 }
        $xor2 = { 30 C1 [0-24] 80 44 24 ?? 05 }
        /* SUB: sub cl,[esp+x] ; <store> ; add byte [esp+x], 0x11 */
        $sub1 = { 2A 4C 24 ?? [0-24] 80 44 24 ?? 11 }
        /* wide-string rebuild after decryption: mov word [esp+reg*2+x], r16 */
        $wide1 = { 66 89 8C 24 }   // mov word [esp+reg*4+disp32], r16
        $wide2 = { 66 89 BC 5C }   // mov word [esp+reg*2+disp32], r16

    condition:
        uint16(0) == 0x5A4D and
        1 of ($add*) and 1 of ($xor*) and 1 of ($sub*) and 1 of ($wide*)
}

/* ------------------------------------------------------------------ */
/* Rule 6 — stack-string junk / anti-analysis call inflation           */
/* ------------------------------------------------------------------ */
rule ACRSTEALER_StackString_Junk_Calls
{
    meta:
        family      = "ACRStealer/Amatera"
        layer       = "anti-analysis"
        author      = "Malware Analysis Agent"
        description = "Junk stack strings built from immediate dwords plus massive inflation of harmless API calls (GetDesktopWindow x169, GetCurrentProcessId x88, GetTickCount x78 in the reference build)"
        tlp         = "amber"

    strings:
        /* adjacent dword-immediate stack stores: mov dword [esp+x], imm32 ; mov dword [esp+y], imm32 */
        $sstr = { C7 44 24 ?? ?? ?? ?? ?? [0-32] C7 44 24 ?? ?? ?? ?? ?? }
        $call1 = { FF 15 ?? ?? ?? ?? }     // indirect IAT call
        /* junk-string build of the 2026-03 build: "Wher"/"e ar"/"e my"/" pan"/"ts?\0" */
        $junkstr1 = { C7 44 24 ?? 57 68 65 72 }        // mov [esp+x], "Wher"
        $junkstr2 = { C7 44 24 ?? 20 70 61 6E }        // mov [esp+x], " pan"
        $junkstr3 = { C7 44 24 ?? 74 73 3F 00 }        // mov [esp+x], "ts?\0"

    condition:
        uint16(0) == 0x5A4D and
        #sstr > 20 and #call1 > 400 and
        1 of ($junkstr*)
}

/* ------------------------------------------------------------------ */
/* Rule 7 — C2 / network IOC rule (this build class + family history)  */
/* ------------------------------------------------------------------ */
rule ACRSTEALER_C2_IOCs_Suite
{
    meta:
        family      = "ACRStealer/Amatera"
        type        = "ioc"
        author      = "Malware Analysis Agent"
        description = "C2 indicators: sandbox-observed stage-2 C2 (2026-03 build) and exfil endpoints of sibling builds (2025/2026-10)"
        tlp         = "amber"

    strings:
        $ip_91_84   = "91.84.120.199" ascii wide
        $dom_zenith = "cache.zenithtrack.cc" ascii wide nocase
        $dom_stackn = "dl.stacknode.cc" ascii wide nocase

    condition:
        any of them
}

/* ------------------------------------------------------------------ */
/* Rule 8 — 2025 crypter lineage (original ACR stage-1)                */
/* ------------------------------------------------------------------ */
rule ACRSTEALER_Crypter_2025_Lineage
{
    meta:
        family      = "ACRStealer"
        stage       = "stage-1 crypter (2025 build class)"
        reference   = "7007225e7d1019a24e47640d329990dac1c116d9d8f9bdd31de160c70fe29033"
        author      = "Malware Analysis Agent"
        description = "Signed EXE with empty import directory, hundreds of dummy exports, .data-resident payload, custom 4-S-box cipher constants and modified xxHash32 API hashing"
        tlp         = "amber"

    strings:
        /* 4-S-box cipher static tables (kTblA/kTblB) from .rdata of the 2025 build */
        $tblA = { 9A 8F 27 75 9D E6 95 52 A6 1A 61 27 8B 1C 67 65 4D 3D CC AF 72 28 F1 F9 D8 CD 5B B3 41 15 0A 72 }
        $tblB = { 1D 45 A5 07 3E 1A 4D 68 4E AB 11 3E EA 9B 62 83 D2 CA 7F 94 E3 4E D8 B7 59 81 1A 50 9F A3 E2 29 }
        /* modified xxHash32: PRIME1 replaced by golden-ratio constant, seed */
        $xxh1 = { 37 79 E7 9E }                 // 0x9E3779B9 (xxHash32 uses ...B1)
        $xxh2 = { 77 CA EB 85 35 AE B2 C2 }      // PRIME32_2/3 pair
        $seed = { 37 A7 8F BF }                 // seed 0xBF8FA737
        /* resolved API hashes of the 2025 build */
        $h_valloc = { 0D AF DD 33 }             // VirtualAlloc 0x33DDAF0D
        $h_vfree  = { 5B E0 F8 37 }             // VirtualFree  0x37F8E05B
        $h_tick   = { 67 C6 FC C3 }             // GetTickCount 0xC3FCC667
        /* signing identity of the 2025 campaign */
        $okuneva = "Okuneva" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        filesize < 3MB and
        pe.number_of_imports == 0 and
        pe.number_of_exports > 100 and
        ( $tblA or $tblB ) and
        any of ($h_*) and
        ( any of ($xxh*) or $seed or $okuneva )
}

/* ------------------------------------------------------------------ */
/* Rule 9 — generic family cluster (hunting, higher FP budget)         */
/* ------------------------------------------------------------------ */
rule ACRSTEALER_Generic_Family_Cluster
{
    meta:
        family      = "ACRStealer/Amatera"
        type        = "heuristic cluster"
        author      = "Malware Analysis Agent"
        description = "Combination of weaker family signals for hunting new builds; verify hits manually"
        tlp         = "amber"

    strings:
        /* loader chain artifacts */
        $renamed_gfids = { 2E 67 66 69 64 73 32 00 }        // ".gfids2"
        $renamed_tls2 = { 2E 74 6C 73 32 00 }               // ".tls2"
        $entry = "Entry" ascii
        /* decoy pool strings observed in the 2026-03 build (may rotate) */
        $decoy1 = "Where are my pants" ascii
        $decoy2 = "garbage-collected runtime system" ascii
        $decoy3 = "classic literature, and writing poetry" ascii
        /* Dole Foods masquerade of the 2026-03 build */
        $dole1 = "Dole Foods" ascii wide
        $dole2 = "Neighborhood Support Library" ascii wide
        $dole3 = "rtorganizations3.dll" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            (any of ($renamed_*) and $entry and 1 of ($decoy*)) or
            (2 of ($dole*)) or
            (any of ($renamed_*) and 2 of ($decoy*))
        )
}
