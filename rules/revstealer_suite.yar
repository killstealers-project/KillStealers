/*
    RevStealer suite - the commercially distributed infostealer family
    documented by Elastic Security Labs ("REVSTEALER ramps up", Dec 2026)
    and collected on MalwareBazaar 2026-12 as packed crypter builds
    2d90f98edbc4aed3df3c45d2811cdd14c7721cbb01c5452d4b18f15d3088e67f /
    4708b3d4c515b94c9cf24319a198d0967481c5b6f118bba7dc85dfe240dc028a /
    9b8edb575f95c0959333bd7c889da99969d37d800601a0fe0a33c1413fbad37e
    (plus the kit-carried revStealer_likelypacked.exe.bin).

    The corpus spans two shapes:

      - packed crypter builds ("resightloader" class): the packed
        section keeps the retained REVSTEALER core section headers as
        virtual-only .text/.rdata/.data (sizes matching the ~330 KB
        unpacked reference build), fills junk-named raw sections with
        the payload, imports exactly one benign function per DLL
        (lstrlenA/CheckDlgButton/ShellAboutW/GetTextAlign,
        CompareStringA/KillTimer/CreateFontW...), and ships a PNG icon
        masquerade battery in .rsrc. Stage-1 is a flow-walking
        trampoline ocean - every stub saves one register and EFLAGS,
        plants an imm32 on the stack (mov qword [rsp+d8],imm32; push
        [rsp]; popfq; lea rsp,[rsp+d8]; call), then hops to a far
        stub; the flow reads live stack/ntdll values (anti-emulation)
        and ends in a RIP-relative jump-table walk. Stage-2 is stored
        as hundreds of thousands of 8..0x98-byte code chunks sprayed
        through the packed section, enumerated by a 6-byte
        (u16 aligned size, u32 source RVA) descriptor table that the
        extractor auto-discovers and carves; the encrypted core hides
        in the high-entropy ocean between them.

      - the unpacked core (reference adc4aa65...): a 328 KB C/C++ x64
        stealer with control-flow flattening (dispatch state =
        0x1869E45F * (state ^ 0x2007490B)), six one-shot string
        decryptors with guard globals, PEB+djb2 API hashing (seed
        0x1BFDDFB8, XOR 0xC5E13039), a custom indirect-syscall
        subsystem (ntdll hash 0x3CFA685D, in-ntdll 0F 05 C3 gate
        harvesting, gate pointers XOR 0x4ADA3F9E64784AD7, service
        index XOR 0x9BF9), a VEH setjmp/longjmp crash handler, the
        CIS locale exclusion (ten FNV-1a locale hashes), a 74-entry
        analysis-tool process blocklist (seed 0x5F52653A, multiplier
        0x100027D), an 18-value sandbox username blocklist, a GPU
        vendor allowlist, an XOR-encoded VM PCI vendor table
        (0x101EC6C7), a 10-check sandbox scoring system (score XOR
        0x488AFA87, threshold 7, shuffled order + irregular sleep
        table), a per-build mutex (Global\<8 hex>), an IV-prefixed
        AES-256-CBC C2 bootstrap (hex blob, /ext/status must answer
        "active") with a Polygon eth_call dead-drop fallback
        (selector 0x4965E13F over five public RPCs), base64(AES-128
        -CBC) packet framing with a 40-byte header (magic 0x20CAD179),
        a dl/ex task dispatcher, watermark/PIN verification on
        unpacked launches, and the four auxiliary modules (ProManager,
        WinUpdate, SoftManager, LockAppHost).

    Component rules: the crypter is family-decisive on packed builds
    via the three trampoline geometry anchors (all required - the
    individual byte groups occur in benign compiler output); the core
    is family-decisive via the published Elastic sequence set and the
    constant battery. See docs/families/RevStealer.md.
*/

import "pe"
import "math"

rule RevStealer_Crypter_ID
{
    meta:
        family = "RevStealer"
        weight = 3
        author = "killstealers static analysis"
        description = "flow-walking crypter identification - the full EFLAGS-preserving write-trampoline (imm32 stack-write; push [rsp]; popfq; lea rsp; call) co-occurring at scale with its pushfq+movabs heads and popfq+lea+call tails; 40-86 hits per build on the corpus, all three required together"
        reference = "docs/families/RevStealer.md"

    strings:
        // mov qword [rsp+d8], imm32 ; push qword [rsp] ; popfq
        // ; lea rsp,[rsp+d8] ; call rel32 - the data-writing trampoline
        $tramp_write = { 48 C7 44 24 ?? ?? ?? ?? ?? FF 74 24 00 9D 48 8D 64 24 ?? E8 }

        // pushfq ; movabs r64, imm64 (opaque constant feeding the
        // register dance) - the stub head
        $pushfq_movabs = { 9C 4? B? ?? ?? ?? ?? ?? ?? ?? }

        // popfq ; lea rsp,[rsp+d8] ; call rel32 - the stub tail
        $popfq_lea_call = { 9D 48 8D 64 24 ?? E8 }

    condition:
        pe.is_pe and
        #tramp_write >= 12 and
        #pushfq_movabs >= 20 and
        #popfq_lea_call >= 20 and
        // the trampolines live inside a large raw payload section
        for any i in (1 .. pe.number_of_sections) : (
            pe.sections[i-1].raw_data_size >= 1MB and
            math.entropy(pe.sections[i-1].raw_data_offset,
                         pe.sections[i-1].raw_data_size) >= 6.5
        )
}

rule RevStealer_Crypter_Support
{
    meta:
        family = "RevStealer"
        weight = 1
        author = "killstealers static analysis"
        description = "crypter layout support - retained virtual-only core section headers, junk-named raw payload sections, a one-function decoy import battery and the PNG icon masquerade; all-of, never scores alone"
        reference = "docs/families/RevStealer.md"

    condition:
        pe.is_pe and
        pe.number_of_sections >= 5 and
        // retained REVSTEALER core section headers, virtual-only
        pe.sections[0].name == ".text" and pe.sections[0].raw_data_size == 0 and pe.sections[0].virtual_size > 0x1000 and
        pe.sections[1].name == ".rdata" and pe.sections[1].raw_data_size == 0 and
        pe.sections[2].name == ".data" and pe.sections[2].raw_data_size == 0 and
        // the payload in a junk-named raw section
        for any i in (4 .. pe.number_of_sections) : (
            pe.sections[i-1].raw_data_size >= 1MB and
            math.entropy(pe.sections[i-1].raw_data_offset,
                         pe.sections[i-1].raw_data_size) >= 7.0
        ) and
        // decoy import battery: at most four single-function DLLs
        pe.number_of_imports >= 2 and pe.number_of_imports <= 4
}

rule RevStealer_Core_Elastic
{
    meta:
        family = "RevStealer"
        weight = 3
        author = "killstealers static analysis (sequences: Elastic Security Labs, Windows_Trojan_REVSTEALER_efc8ff20)"
        description = "unpacked core identification - the published Elastic sequence set for the REVSTEALER C/C++ core: one-shot string decryptor tail, credential-manager walkers, PEB module-name parser, C2 host parser and the VEH handler copy loop; 3 of 6 required"
        reference = "docs/families/RevStealer.md"

    strings:
        $seq_str_decrypt = { 48 FF C0 48 89 44 24 ?? ?? ?? FF FF FF 33 C0 48 8B
                             4C 24 30 48 8B 54 24 38 66 89 44 51 FE 48 83 C4 28 C3 }
        $seq_cred_mgr = { 44 8A 1C 11 41 8D 43 E0 3C 5E 77 }
        $seq_cred_mgr_2 = { 46 8A 1C 01 41 8D 43 E0 3C 5E 77 }
        $seq_parse_module_name = { 48 8B C2 48 2B C1 48 3D FF 00 00 00 7D ?? 0F B6
                                   02 4? ?? ?? ?? ?? ?? 66 41 89 00 }
        $seq_parse_c2 = { 80 FA 39 77 ?? 41 8B 04 24 ?? ?? ?? 8D 0C 80 0F B6 C2 8D
                          04 48 83 C0 ?? 41 89 04 24 8A 17 80 FA }
        $seq_veh = { 41 B8 A0 00 00 00 4D 8D 0C 12 48 2B CA 4D 2B C2 42 8A 04 09
                     41 88 01 49 FF C1 49 83 E8 01 }

    condition:
        3 of ($seq*)
}

rule RevStealer_Core_Constants
{
    meta:
        family = "RevStealer"
        weight = 2
        author = "killstealers static analysis"
        description = "unpacked core constant battery - C2 packet header magic, dispatcher pair, sandbox-score XOR key, sandbox sleep/check tables, ntdll module hash, the Polygon dead-drop selector and the wallet/LZ77 record magics; 4 of 7 required"
        reference = "docs/families/RevStealer.md"

    strings:
        $pkt_magic     = { 79 D1 CA 20 }
        $dispatch_mul  = { 5F E4 69 18 }
        $dispatch_xor  = { 0B 49 07 20 }
        $sandbox_xor   = { 87 FA 8A 48 }
        $sleep_table   = { 26 00 00 00 71 00 00 00 24 01 00 00 82 00 00 00
                           06 01 00 00 6B 00 00 00 0C 01 00 00 6A 01 00 00
                           A2 00 00 00 AC 01 00 00 }
        $check_table   = { 01 00 00 00 06 00 00 00 09 00 00 00 00 00 00 00
                           05 00 00 00 02 00 00 00 07 00 00 00 03 00 00 00
                           04 00 00 00 08 00 00 00 }
        $ntdll_hash    = { 5D 68 FA 3C }
        $polygon_sel   = { 3F E1 65 49 }
        $wallet_raw    = { 21 2E 43 29 }
        $lz77_magic    = { 4E 5A 27 47 }

        // the core is a native MSVC C/C++ build - exclude the Go-built
        // analyst tooling that legitimately embeds the same constants
        // (the Elastic-derived reference scanner, this repo's extractors)
        $go_buildid = "Go build ID:" ascii

    condition:
        filesize < 4MB and
        not $go_buildid and
        4 of ($pkt_magic, $dispatch_mul, $dispatch_xor, $sandbox_xor,
              $sleep_table, $check_table, $ntdll_hash, $polygon_sel,
              $wallet_raw, $lz77_magic)
}
