/*
    ScarFace Stealer suite - the five-sample December 2026 corpus round
    (v0.4.6; operator-supplied MalwareBazaar-tagged wild samples, AES
    archives with the standard `infected` password).

    ScarFace is a Go information stealer publicly documented by SonicWall
    ("An In-Depth Look at Scarface Stealer", March 2026: the Go build
    with space/rocket-themed junk strings, main.Microphone audio capture,
    main.Thumbnails screenshot capture, config embedded through Go's
    embed package, and PE timestamps tampered to 1969). This corpus is a
    newer December 2026 campaign generation that departs from the public
    generation in three static ways: the payload is garble-obfuscated
    (per-build random package/function names, synthesized pseudo build
    paths, string literals encrypted - no rocket junk strings, no
    plaintext config anywhere), it is delivered as a DLL side-loading
    payload masquerading as System.Data.SQLite's SQLite.Interop.dll
    (System.Data.SQLite 1.0.114.0, SQLite 3.35.4, the full Robert Simpson
    version-info masquerade, an EtwValidatePropertiesAsync side-load
    export plus a second export whose RVA points into a virtual-only
    section tail - a runtime-filled pointer), and the stage-1 crypter
    builds carry synthetic corporate identities (ValleyPoint Peak
    Software Group / MapleWood Field Software Inc. / GoldGrove Cloud
    Works / Lwjl) with self-signed 10-minute Authenticode certificates
    countersigned by the genuine DigiCert and Sectigo timestamp
    authorities. The campaign infrastructure leaks through the payload's
    Authenticode certificate: a genuine Sectigo DV certificate for
    cloud38828d.stackpathdns.com with a *.stackpathdns.com SAN (signed
    2026-04-19), the operators signing their malware with a real
    CA-issued certificate for their own C2 hostname.

    Corpus (five samples, sha256-named):

      - f37250d8e371c7e5ed61d095203e38cc539121137517632fec3ff6158032a97b
        the payload DLL: go1.21.5 (MinGW GCC 15.2.0, MSYS2 Rev8),
        garble build-ID-stripped, x64 DLL (image base 0x180000000,
        2025-07-14 timestamp), the SQLite.Interop masquerade resource,
        capability API names resolved dynamically (CryptUnprotectData,
        PFXImportCertStore, CertEnumCertificatesInStore,
        CertOpenSystemStoreW, CreatePseudoConsole, CreateNamedPipeW,
        CreateServiceW, WTSQueryUserToken, GetForegroundWindow,
        GetKeyboardLayout), the Go crypto/tls + crypto/x509 + net/http
        transport markers, a 2,608-byte Authenticode overlay carrying the
        Sectigo DV chain (leaf CN cloud38828d.stackpathdns.com, serial
        4BB527DFC7F3B0492B29DA18FE699A6F) and the spcComment
        "<<<Obsolete>>>" habit.

      - 36bc9c03a537a306fa644f607600c2827a77449ba152564f8d33bfbc034d2948 /
        46af02bed6fe06ce0ca7640eb4ae67837cc96c53c60f5e6c67159a33023fb48e /
        b48def41c659eb047f0ed0b4ce29831a28704028be9b4d923d1d4d3d116c9154 /
        d33fe738471c6f21f7f9c2c56893c5e286f110bb0eb242ec1b3f9145fccdaf79
        the four stage-1 crypter builds: the shared flow-walking crypter
        service (the same trampoline engine documented in
        docs/families/RevStealer.md - mov qword [rsp+d8],imm32; push
        [rsp]; popfq; lea rsp,[rsp+d8]; call write trampolines at the
        47-62 per-build band with 61-83 popfq/lea/call tails), hollowed
        virtual-only .text/.rdata/.data headers, multi-MB junk-named
        raw payload sections (entropy 7.8+), stale-by-design (2018/2021)
        and future-tampered (2103) PE timestamps, one-function decoy
        import DLLs or - on the b48def41 variant B - the full dropper
        import battery (WININET/CRYPT32/bcrypt/Cabinet) with the
        kit-internal .fptable and _RDATA section names retained and a
        549,888-byte entropy-7.99 .rsrc payload container (the other
        three carry PNG icon masquerade batteries). Each signed build
        wears a self-signed 10-minute-validity identity certificate for
        its synthetic company, RFC3161-countersigned by the real DigiCert
        (36bc) or Sectigo (46af, d33f) timestamp chains; b48def41 is
        unsigned. The version-info identity templates are the campaign
        scoping: ValleyPoint "TCP Port Window Snap" v10.0.1208.80,
        MapleWood/GoldGrove "Temp File Mode Toggle" (two companies
        reusing one product identity), and Lwjl's
        "Imsjkrnud Wocbgxqebkq Dohhfdfaxctw Mouaorhp Framework" with the
        iurylwlt/ozwiwbmct.exe internal names.

    Component rules: the payload is family-decisive through the wide
    SQLite masquerade battery together with the Go build-info marker and
    the capability battery (the masquerade strings are checked in their
    UTF-16 VS_VERSION_INFO forms, which only a real masquerade resource
    carries - no compiled Go tooling can satisfy them from plaintext
    ASCII component strings); the signing rule pins the campaign
    certificate infrastructure; the stage-1 ID is campaign-scoped through
    the corporate identity templates on top of the shared crypter
    geometry and carries meta.priority 10, so when the crypter service's
    other customers' rules (RevStealer_Crypter_ID) tie on the same
    packed build, the ScarFace campaign identity wins the tie. The
    stage-1 crypter support rule stays campaign-agnostic at weight 1 -
    it can fire on the shared crypter service's other families but never
    outvotes their w3 identification.

    QA guard shipped with this round: whitesnake_suite.yar's four-byte
    "WSR$" anchor now requires corroboration (this corpus's 36bc build
    carries a random WSR$ collision inside its 13.5 MB mutated payload
    section). See work/validations/scarface-stealer.json.
*/

import "pe"
import "math"

rule ScarFace_Payload_ID
{
    meta:
        family = "ScarFace"
        weight = 3
        author = "killstealers static analysis"
        description = "the garble Go payload DLL in the SQLite.Interop.dll side-loading masquerade - the WIDE (VS_VERSION_INFO) SQLite battery (only a real masquerade resource carries the UTF-16 forms) with the Go build-info marker and 6 of 10 dynamic-resolution capability APIs"
        reference = "docs/families/ScarFaceStealer.md"

    strings:
        $sq_interop = "SQLite.Interop" wide
        $sq_data    = "System.Data.SQLite" wide
        $sq_dll     = "SQLite.Interop.dll" wide
        $sq_desc    = "System.Data.SQLite Interop Assembly" wide
        $sq_robert  = "Robert Simpson" wide
        $sq_engine  = "SQLite Database Engine" wide

        $go_buildinf = { FF 20 47 6F 20 62 75 69 6C 64 69 6E 66 3A }

        $api_dpapi   = "CryptUnprotectData"
        $api_pfx     = "PFXImportCertStore"
        $api_cenums  = "CertEnumCertificatesInStore"
        $api_csys    = "CertOpenSystemStoreW"
        $api_conpty  = "CreatePseudoConsole"
        $api_pipe    = "CreateNamedPipeW"
        $api_svc     = "CreateServiceW"
        $api_wts     = "WTSQueryUserToken"
        $api_fg      = "GetForegroundWindow"
        $api_kbd     = "GetKeyboardLayout"

    condition:
        pe.is_pe and
        filesize < 48MB and
        $go_buildinf and
        all of ($sq_interop, $sq_data) and
        3 of ($sq_dll, $sq_desc, $sq_robert, $sq_engine) and
        6 of ($api_*)
}

rule ScarFace_Payload_Signing
{
    meta:
        family = "ScarFace"
        weight = 2
        author = "killstealers static analysis"
        description = "the campaign certificate infrastructure - the genuine Sectigo DV certificate whose leaf CN is the C2 hostname cloud38828d.stackpathdns.com with its *.stackpathdns.com SAN, together with the spcComment <<<Obsolete>>> signing habit; the certificate identity is the statically recoverable C2 infrastructure of the garble-literal build"
        reference = "docs/families/ScarFaceStealer.md"

    strings:
        $c2_host   = "cloud38828d.stackpathdns.com"
        $c2_wild   = "*.stackpathdns.com"
        $sectigo   = "Sectigo RSA Domain Validation Secure Server CA"
        $obsolete  = "<<<Obsolete>>>"

    condition:
        pe.is_pe and
        filesize < 48MB and
        pe.data_directories[4].size > 0 and
        1 of ($c2_host, $c2_wild) and
        1 of ($sectigo, $obsolete)
}

rule ScarFace_Payload_Support
{
    meta:
        family = "ScarFace"
        weight = 1
        author = "killstealers static analysis"
        description = "payload build battery - the exact masqueraded SQLite source id, the go1.21.5 build, the MSYS2 MinGW toolchain string and the capability API fringe (pseudo-console, named pipes, WTS token query); 3 of 6 required, never decisive alone (the real upstream System.Data.SQLite carries the same source id but is a C build without any of the other anchors)"
        reference = "docs/families/ScarFaceStealer.md"

    strings:
        $sq_src  = "2021-04-02 15:20:15 5d4c65779dab868b285519b19e4cf9d451d50c6048f06f653aa701ec212df45e" wide
        $go_ver  = "go1.21.5"
        $mingw   = "Built by MSYS2"
        $conpty  = "CreatePseudoConsole"
        $wts     = "WTSQueryUserToken"
        $pipe    = "CreateNamedPipeW"

    condition:
        pe.is_pe and
        filesize < 48MB and
        3 of them
}

rule ScarFace_Stage1_ID
{
    meta:
        family = "ScarFace"
        weight = 3
        priority = 10
        author = "killstealers static analysis"
        description = "campaign-scoped stage-1 crypter identification - the flow-walking crypter geometry at the corpus bands (>=40 write trampolines, >=55 popfq/lea/call tails, hollowed virtual-only .text/.rdata/.data, multi-MB junk-named raw payload section) PLUS the observed synthetic corporate identity templates (2 identity anchors with at least one company name); meta.priority 10 wins the score tie against the crypter service's other customers (RevStealer_Crypter_ID fires on the same builds)"
        reference = "docs/families/ScarFaceStealer.md"

    strings:
        $tramp = { 48 C7 44 24 ?? ?? ?? ?? ?? FF 74 24 00 9D 48 8D 64 24 ?? E8 }
        $tail  = { 9D 48 8D 64 24 ?? E8 }

        $id_company_valley = "ValleyPoint Peak Software Group" wide
        $id_company_maple  = "MapleWood Field Software Inc." wide
        $id_company_gold   = "GoldGrove Cloud Works" wide
        $id_company_lwjl   = "Lwjl" wide
        $id_company_mash  = "Imsjkrnud Wocbgxqebkq Dohhfdfaxctw Mouaorhp Framework" wide

        $id_product_tcppws  = "TCP Port Window Snap" wide
        $id_product_tempfmt = "Temp File Mode Toggle" wide

        $id_file_tcppwsfn = "TCPPortWindowSnap.exe" wide
        $id_file_tempfn   = "TempFileModeToggle.exe" wide
        $id_file_iury     = "iurylwlt" wide
        $id_file_ozwi     = "ozwiwbmct.exe" wide

    condition:
        pe.is_pe and
        #tramp >= 40 and
        #tail >= 55 and
        pe.sections[0].name == ".text" and pe.sections[0].raw_data_size == 0 and
        pe.sections[1].name == ".rdata" and pe.sections[1].raw_data_size == 0 and
        pe.sections[2].name == ".data" and pe.sections[2].raw_data_size == 0 and
        for any i in (0 .. pe.number_of_sections - 1) : (
            pe.sections[i].raw_data_size >= 4MB and
            math.entropy(pe.sections[i].raw_data_offset,
                         pe.sections[i].raw_data_size) >= 7.0
        ) and
        1 of ($id_company_*) and
        2 of ($id_*)
}

rule ScarFace_Stage1_Crypter
{
    meta:
        family = "ScarFace"
        weight = 1
        author = "killstealers static analysis"
        description = "the shared flow-walking crypter service layout at the campaign bands - hollowed virtual-only core headers, the multi-MB junk-named raw payload section and >=40 write trampolines; campaign-agnostic by design (the same service ships other families, see RevStealer), never decisive alone"
        reference = "docs/families/ScarFaceStealer.md"

    condition:
        pe.is_pe and
        pe.number_of_sections >= 5 and
        pe.sections[0].name == ".text" and pe.sections[0].raw_data_size == 0 and pe.sections[0].virtual_size > 0x1000 and
        pe.sections[1].name == ".rdata" and pe.sections[1].raw_data_size == 0 and
        pe.sections[2].name == ".data" and pe.sections[2].raw_data_size == 0 and
        for any i in (0 .. pe.number_of_sections - 1) : (
            pe.sections[i].raw_data_size >= 4MB and
            math.entropy(pe.sections[i].raw_data_offset,
                         pe.sections[i].raw_data_size) >= 7.0
        )
}
