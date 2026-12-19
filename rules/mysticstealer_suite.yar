/*
 * MysticStealer — YARA rule suite v1.0
 * Family : Mystic Stealer (info-stealer-as-a-service, first advertised
 *   April 2023 on WWH/BHF/XSS, $150/month; C client + Django panel per the
 *   Zscaler/InQuest ThreatLabz research of June 2023; up to 40 browsers and
 *   70+ extensions targeted; loader functionality added with v1.2 in May
 *   2023)
 * Form   : morphed MSVC C builds. The seller's "morpher" recompiles every
 *   build from obfuscated source: random project directories (PDB
 *   "G:\Projects\stealer\<rand>\tmp_compiler\output.pdb"), polymorphic
 *   ADVobfuscator-style stack strings (per-string add/xor/sub imm8 loops
 *   over inline-built byte tables) and runtime-computed constants. The
 *   Sept-2023 generation stores the C2 URL (up to 4 XTEA blocks, NUL
 *   terminated) encrypted with a modified XTEA: 32 rounds, sum seeded
 *   0xC6EF3720 stepped by 0x9E3779B9 (as add 0x61C88647), four per-build
 *   32-bit constants replacing the key schedule, no "+v0" term.
 *   A Nov-2023 x64 generation is built with MinGW-w64 GCC 13.2 (MSYS2)
 *   with DWARF debug sections intact ("project.cpp").
 * Rule derived by fresh static analysis of the v0.3.5 corpus (6 samples:
 *   morphed builds 47439044… / 224cb722… incl. the recovered
 *   "http://138.201.200.124" C2, same-day debug build 9bdb5190…
 *   "C:\Users\scammymamont\source\repos\Project7\Debug\Project7.pdb",
 *   MinGW x64 builds 07b63c04… / 16861f79…, IExpress SFX b21e7466…).
 *   All anchors byte-verified incl. the XTEA round code whose constants
 *   decrypt the corpus C2 blob; see docs/families/MysticStealer.md.
 * Author  : KillStealers v0.3.5 analysis agent
 * Date    : 2026-12-17
 * TLP     : AMBER (no live malware redistributed in this repo)
 * Validation: identification fires on 5/6 corpus builds (the IExpress SFX
 *   wrapper carries no Mystic-specific static anchor and is deliberately
 *   not claimed - documented boundary); 0 fires on the repo's own corpus
 *   (extractors + tools + fixtures) and the cross-family negatives.
 * Cross-family lineage note: the IExpress "corrupted-CAB" packager is
 *   shared with the Oksi campaign corpus (documented in both family docs).
 */
rule MysticStealer_Suite
{
    meta:
        family      = "MysticStealer"
        description = "Mystic Stealer morphed C build: the seller's morpher PDB path, the modified-XTEA C2 round code (sum 0xC6EF3720 / delta 0x61C88647 with four per-build immediates), or the ADVobfuscator-style stack-string loop census"
        weight      = 3
        confidence = "high"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.5 analysis agent"
        tlp         = "amber"

    strings:
        // ---- the morpher's per-build PDB path (G:\Projects\stealer\<rand>\...) ----
        $pdb1 = /G:\\Projects\\stealer\\[A-Za-z0-9]+\\tmp_compiler\\output\.pdb/ ascii
        $pdb2 = /G:\\Projects\\stealer\\[A-Za-z0-9]+\\Release\\/ ascii

        // ---- modified-XTEA round code (byte-verified on the Sept-2023 build):
        // shl ecx,4 ; shr eax,5 ; add ecx,K0 ; add eax,K1 ; xor ; lea ; xor ; sub
        // ... shl ecx,4 ; shr eax,5 ; add ecx,K2 ; sub eax,K3 ; xor ; lea ; xor ;
        // lea edi,[edi+0x61C88647] ; sub edx,ecx ; dec ebp ; jne
        $xtea_round  = { C1 E1 04 C1 E8 05 81 C1 ?? ?? ?? ?? 05 ?? ?? ?? ?? 33 C8 8D }
        $xtea_delta  = { 8D ?? 47 86 C8 61 }

        // ---- ADVobfuscator-style stack-string loops (mov al,[b+idx+d] ;
        //      add/xor/sub al,imm ; mov [b+idx+d2],al ; inc ecx ; cmp ; jl) ----
        $ss_add = { 8A 44 ?? ?? 04 ?? 88 44 ?? ?? 41 83 F9 ?? 7C }
        $ss_xor = { 8A 44 ?? ?? 34 ?? 88 44 ?? ?? 41 83 F9 ?? 7C }
        $ss_sub = { 8A 44 ?? ?? 2C ?? 88 44 ?? ?? 41 83 F9 ?? 7C }

        // ---- the corpus operator's debug companion build ----
        $dbg1 = "scammymamont"
        $dbg2 = "source\\repos\\"

        // ---- the MinGW-w64 x64 generation (GCC 13.2, DWARF intact) ----
        $mg1 = "GCC: (Rev2, Built by MSYS2 project)"
        $mg2 = "project.cpp"

    condition:
        uint16(0) == 0x5A4D and (
            // the morpher build provenance
            any of ($pdb*) or
            // the C2 crypto round: shift pair + the delta constant
            ($xtea_round and $xtea_delta) or
            // dense polymorphic stack strings: three op variants together
            (#ss_add > 2 and #ss_xor > 0) or (#ss_add > 2 and #ss_sub > 0) or (#ss_xor > 1 and #ss_sub > 1) or
            // the debug companion build
            ($dbg1 and $dbg2) or
            // the MinGW x64 generation
            ($mg1 and $mg2)
        )
}
rule MysticStealer_Suite_Support
{
    meta:
        family      = "MysticStealer"
        description = "Mystic Stealer supporting markers - the C2 hello magic 0x946F19B5, Pafish-derived CPUID vendor comparisons, zlib/SQLite embeddings and the stealer source-path strings; combine with context"
        weight      = 1
        confidence = "low"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.5 analysis agent"
        tlp         = "amber"

    strings:
        // the custom binary-protocol hello constant (Zscaler/InQuest research;
        // present literally in some builds, runtime-computed in others)
        $hello = { B5 19 6F 94 }
        // Pafish-derived CPUID hypervisor vendor comparisons
        $vm1 = "VMwareVMware"
        $vm2 = "VBoxVBoxVBox"
        $vm3 = "XenVMMXenVMM"
        $vm4 = "KVMKVMKVM"
        $vm5 = "Microsoft Hv"
        $vm6 = "prl hyperv"
        // static embeddings observed across the corpus builds
        $zlib   = "incompatible version"
        $sql    = "SQLite format 3"
        // per-build source paths recovered from the stack strings (rotate
        // per build; the "..\stealer\" prefix is the morpher's tree)
        $src    = /\\stealer\\[a-z]+\.cpp/

    condition:
        uint16(0) == 0x5A4D and 3 of them
}
