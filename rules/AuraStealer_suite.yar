/*
 * AuraStealer YARA Rule Suite
 * Author: Malware Analysis Agent
 * Date: 2026-12-14
 * TLP: AMBER
 *
 * Target family: AuraStealer (AuraCorp MaaS infostealer, native x64 C++,
 * morphed .text, MurmurHash3 API hashing seed 0xDEADBEEF, XMM stack strings,
 * AES-256-CBC config [KEY 32][IV 16][LEN^MASK 4][MASK 4][CT]).
 *
 * Validated against sample:
 *   c2aaba4e8900d360f446ec612930681117a2448cf41363ec5dd11eb8c0641502.exe
 *   (AuraStealer 1.8.0, build_id a2215fa6-bd44-4248-a2b9-31258a6191f4)
 */

import "pe"

rule AuraStealer_Family
{
    meta:
        description = "AuraStealer core family rule (morphed native x64 stealer)"
        author = "Malware Analysis Agent"
        date = "2026-12-14"
        reference = "SHA256 c2aaba4e8900d360f446ec612930681117a2448cf41363ec5dd11eb8c0641502"
        tlp = "AMBER"
        version = "1.0"

    strings:
        $murmur_seed = { EF BE AD DE }                 // MurmurHash3 seed 0xDEADBEEF
        $murmur_c1   = { 51 2D 9E CC }                 // 0xCC9E2D51
        $murmur_c2   = { 93 35 87 1B }                 // 0x1B873593
        $aes_sbox    = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76
                         CA 82 C9 7D FA 59 47 F0 AD D4 A2 AF 9C A4 72 C0 }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        pe.is_pe and
        pe.number_of_sections <= 6 and
        $aes_sbox and
        2 of ($murmur_seed, $murmur_c1, $murmur_c2) and
        pe.imports("gdiplus.dll") and
        pe.imports("kernel32.dll", "LoadLibraryA") and
        pe.imports("kernel32.dll", "GetProcAddress") and
        pe.imports("kernel32.dll", "IsDebuggerPresent")
}

rule AuraStealer_Morphed_Code_Heuristic
{
    meta:
        description = "Heuristic: high density XMM movaps stack-string decryptor sites (morphed code marker)"
        author = "Malware Analysis Agent"
        date = "2026-12-14"
        tlp = "AMBER"
        note = "Generic morphed-stealer indicator; verify with AuraStealer_Family"

    strings:
        $st1 = { 0F 29 44 24 ?? }                      // movaps [rsp+disp8], xmm0
        $st2 = { 0F 29 84 24 ?? ?? ?? ?? }             // movaps [rsp+disp32], xmm0
        $st3 = { 0F 29 04 24 }                          // movaps [rsp], xmm0

    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        pe.is_pe and
        pe.subsystem == pe.SUBSYSTEM_WINDOWS_GUI and
        ( #st1 + #st2 + #st3 ) > 300
}

rule AuraStealer_API_Hash_Routine
{
    meta:
        description = "MurmurHash3 (seed 0xDEADBEEF) API-hash routine marker; works on dumps/shellcode"
        author = "Malware Analysis Agent"
        date = "2026-12-14"
        tlp = "AMBER"
        note = "May hit other murmur-based families; verify"

    strings:
        $seed = { EF BE AD DE }
        $c1   = { 51 2D 9E CC }
        $c2   = { 93 35 87 1B }
        $rot  = { 45 69 D2 93 35 87 1B }               // imul r10d, r10d, 0x1B873593
        $mix  = { 43 8D 04 92 05 64 6B 54 E6 }         // lea eax,[r10+r10*4]; add eax, 0xE6546B64

    condition:
        filesize < 20MB and
        3 of ($seed, $c1, $c2, $rot, $mix)
}

rule AuraStealer_Mutex_Prng
{
    meta:
        description = "Mersenne Twister constants used for Global\\<rand> mutex derivation"
        author = "Malware Analysis Agent"
        date = "2026-12-14"
        tlp = "AMBER"

    strings:
        $mt_a  = { DF B0 08 99 }                        // 0x9908B0DF matrix A
        $mt_tb = { 80 56 2C 9D }                        // 0x9D2C5680 tempering B
        $mt_tc = { 00 00 C6 EF }                        // 0xEFC60000 tempering C

    condition:
        filesize < 20MB and
        all of them
}

rule AuraStealer_C2_IOCs
{
    meta:
        description = "Known AuraStealer C2 infrastructure (hunting in memory dumps, unpacked samples, network artifacts)"
        author = "Malware Analysis Agent"
        date = "2026-12-14"
        tlp = "AMBER"
        note = "Domains defanged in samples are live attacker infrastructure"

    strings:
        $c2_01 = "memaiagent.cfd" ascii wide nocase
        $c2_02 = "secupd.cfd" ascii wide nocase
        $c2_03 = "apachesrv.cfd" ascii wide nocase
        $c2_04 = "argametop.cfd" ascii wide nocase
        $c2_05 = "armydevice.shop" ascii wide nocase
        $c2_06 = "browsertools.shop" ascii wide nocase
        $c2_07 = "calibrated.cfd" ascii wide nocase
        $c2_08 = "clocktok.cfd" ascii wide nocase
        $c2_09 = "connupdate.cfd" ascii wide nocase
        $c2_10 = "coralpoint.cfd" ascii wide nocase
        $c2_11 = "cybertool.shop" ascii wide nocase
        $c2_12 = "gamedb.shop" ascii wide nocase
        $c2_13 = "goldenring.cfd" ascii wide nocase
        $c2_14 = "greenapi.cfd" ascii wide nocase
        $c2_15 = "magicupdate.cfd" ascii wide nocase
        $c2_16 = "mscloud.cfd" ascii wide nocase
        $c2_17 = "mushub.cfd" ascii wide nocase
        $c2_18 = "privateconnect.cfd" ascii wide nocase
        $c2_19 = "searchagent.cfd" ascii wide nocase
        $c2_20 = "searchservice.cfd" ascii wide nocase
        $c2_21 = "stmservice.cfd" ascii wide nocase
        $c2_22 = "sysrequest.cfd" ascii wide nocase
        $c2_23 = "systemupdate.cfd" ascii wide nocase
        $c2_24 = "updservice.cfd" ascii wide nocase

    condition:
        any of them
}
