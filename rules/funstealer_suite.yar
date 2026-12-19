/*
    FunStealer suite - the crypter/stealer lineage from the "Fun_stealer_kit"
    artifacts and the MalwareBazaar corpus 2026-12 (packed crypter builds
    4228d58215ad7513ba0d96e59885c8bfafeba0e8f5906aa36ea25e9d71f902ca /
    ceea239c723eb58222c7c3bc590a2cb0af01e29263490f070a61f31dacb10b46 /
    d46d56b4545096212adc6ad217e2feaed43ac99a3c3d32588edef9d2ccfe18ae).
    The family name follows the kit/campaign naming; the campaign C2s
    decode statically to ambervalley.fun / localhost8000.fun with an
    "X-Campaign-ID:" exfil header.

    The corpus spans three shapes, all reversed statically:
      - packed crypter builds: an MSVC stub with a section-name
        masquerade pool (.CRT/.edata/.gfids/.00cfg/.sxdata/.textbss/
        .pdata/.tls/.bss/.text/.reloc/.xdata/.debug/prkspn/.rsrc picked
        per build), hardware/audio-vendor VERSIONINFO identities
        (EKConnect.exe/EKWB d.o.o., Sound Blaster Command/Creative
        Technology Ltd., iZotopePortal.exe/iZotope Inc.), a magic-anchored
        payload descriptor in a ~5MB low-entropy section, a junk-spray
        interleave (96 data bytes + 128 zero padding per 224-byte cycle,
        or 192/192), an xorshift32-derived AES-256-CBC stage decrypt
        (BCrypt, per-build seed), an LZXPRESS-Huffman decompression
        (RtlDecompressBufferEx2 format 4 = MS-XCA 2.2) and a custom
        pre-PE container (per-build magic, ImageBase 0x140000000, 28-byte
        section entries) manually mapped with hash-resolved imports,
        NtContinue launch off a forged CONTEXT and EDR-unhooked call
        targets, per-section IAT-descriptor wiping and a 6-second delayed
        payload-header wipe thread;
      - the container payload: a 2.8MB MSVC C++ stealer whose .text ships
        encrypted and is decrypted at the entry point by a 0x140-byte
        .init stub (per-build LCG x = mul*x - sub / x = sub - mul*x,
        keystream byte = state>>24, XOR-encoded ".text" name keyed by a
        .data byte); 57+ per-string splitmix64 decoders hold the config
        (C2 domains, browser targets, Telegram tdata, Steam config.vdf/
        loginusers.vdf, MetaMask extension storage.js, Firefox SQLite
        stores), the exfil report is a JSON {_meta.json sidecar,
        petition_id, build_id, hwid, module} and the session crypto is
        BCrypt ECDH_P256/ECCPUBLICBLOB; the runtime handoff is the
        __CFGLD_PTR environment variable the crypter publishes;
      - kit artifacts: raw containers and memory dumps of the same
        payload.

    Component-level detection: the two stable stub code anchors and the
    masquerade identity battery are family-decisive on packed builds;
    the .init stub shape, the splitmov64 decoder signature density, the
    JSON report template and the ECDH blob types are family-decisive on
    unpacked/container shapes. See docs/families/FunStealer.md.
*/

import "pe"

rule FunStealer_Crypter_ID
{
    meta:
        family = "FunStealer"
        weight = 3
        author = "killstealers static analysis"
        description = "FunStealer crypter shell identification - any decisive anchor: the byte-identical MSVC stub entry (PEB-walk bootstrap), the payload-section scan loop, or a masquerade VERSIONINFO identity from the corpus battery"
        reference = "docs/families/FunStealer.md"

    strings:
        // the crypter's entry stub: identical across every build -
        // PEB walk into the section scan, only per-build constants differ
        $stub_head = { 48 89 5C 24 08 65 48 8B 04 25 60 00 00 00
                       8B D9 48 8B 50 18 48 85 D2 74 60 4C 8B 4A 10
                       4C 8D 5A 10 4D 3B CB 74 53 4D 8B 41 60 4D 85
                       C0 74 42 41 0F B7 41 58 66 85 C0 74 38 44 8B
                       D0 B8 05 15 00 }

        // load_pe's self-section scan (movzx eax,dx / lea rcx,[rax+rax*4]
        // / mov edi,[r8+rcx*8+0x24] / add rdi,r10 / cmp dword ... 0x50 /
        // cmp qword [rdi],r11) - stable despite per-build magic
        $secscan = { 0F B7 C2 48 8D 0C 80 41 8B 7C C8 24 49 03 FA
                     48 89 7C 24 70 41 83 7C C8 20 50 72 05 4C 39 1F 74 0F }

        // masquerade identities (wide, VERSIONINFO)
        $vi_ekwb = "EKConnect.exe" wide
        $vi_sb   = "Sound Blaster Command" wide
        $vi_izo  = "iZotopePortal.exe" wide

    condition:
        pe.is_pe and (
            $stub_head or
            $secscan or
            1 of ($vi_*)
        )
}

rule FunStealer_Payload_ID
{
    meta:
        family = "FunStealer"
        weight = 3
        author = "killstealers static analysis"
        description = "the container/mapped/dumped payload - any decisive anchor: the container ImageBase signature (magic qword then 0x140000000), the .init LCG self-decryptor stub shape, the splitmix64 decoder signature density (movabs r9,0xdaa66d2c7ddf743f appears 112+ times per build), or the JSON exfil report template alongside the ECDH blob types"
        reference = "docs/families/FunStealer.md"

    strings:
        // container header: per-build magic qword then ImageBase 0x140000000
        $cont_base = { ?? ?? ?? ?? ?? ?? ?? ?? 00 00 00 40 01 00 00 00 }

        // .init entry stub: sub rsp,0x28; movzx r10d, byte [rip+d32];
        // mov eax,0x5a4d - position-independent, per-build displacements
        $init_stub = { 48 83 EC 28 44 0F B6 15 ?? ?? ?? ?? B8 4D 5A 00 00 }

        // per-string splitmix64 config decoders: movabs r9, 0xdaa66d2c7ddf743f
        // (after the shared 28-byte prologue) - 112 to 114 instances per build
        $sm_r9 = { 49 B9 3F 74 DF 7D 2C 6D A6 DA }

        // exfil report template (plaintext .rdata)
        $rj_meta = "_meta.json" ascii
        $rj_pet  = "petition_id" ascii
        $rj_bld  = "build_id" ascii
        $rj_hwid = "hwid" ascii

        // BCrypt ECDH session crypto (wide blob type names)
        $ecdh_p256   = "ECDH_P256" wide
        $eccpub_blob = "ECCPUBLICBLOB" wide

        // runtime-resolved ntdll callouts (plaintext)
        $nt_mapview = "NtMapViewOfSection" ascii
        $nt_qip     = "NtQueryInformationProcess" ascii

    condition:
        (
            #sm_r9 >= 50
        ) or (
            filesize > 1MB and $init_stub and
            3 of ($rj_*, $ecdh_p256, $eccpub_blob, $nt_*)
        ) or (
            // raw container artifacts: the magic qword sits at offset 0
            @cont_base == 0 and filesize > 1MB and not pe.is_pe
        )
}

rule FunStealer_Crypter_Support
{
    meta:
        family = "FunStealer"
        weight = 1
        author = "killstealers static analysis"
        description = "crypter lineage constants - the delayed payload-header wipe thread, MZ/PE self-check opcodes, the forged-CONTEXT NtContinue bootstrap and the per-string decode-loop shape; all-of, never scores alone"
        reference = "docs/families/FunStealer.md"

    strings:
        // wipe thread: Sleep(6000) then a call through the IAT
        $wipe_sleep = { B9 70 17 00 00 FF 15 }

        // self MZ/PE checks (main, load_pe, .init stub, trampoline builder)
        $self_mz = { B8 4D 5A 00 00 }

        // forged CONTEXT bootstrap: RtlCaptureContext/NtContinue on a 0x4D0-byte buffer
        $ctx_4d0 = { 41 B8 D0 04 00 00 }

        // per-string decode loop: movzx eax, byte [rsp+0x50] (word-XOR key slot)
        $decode_key = { 0F B6 44 24 50 }

    condition:
        all of them
}
