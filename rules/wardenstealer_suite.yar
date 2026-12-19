/*
    WardenStealer suite - Rust MaaS infostealer with in-house loader and
    built-in clipper (Gen Threat Labs, Oct-2026 research; previously tracked
    as CallbackBeaver; MalwareBazaar corpus 2026-12).

    The corpus spans three build shapes:
      - injection-mode loaders carrying the encoded stealer payload
        (custom per-build base64-like alphabet + shift + entropy-coded
        stream; hundreds of KB of printable pool data),
      - standalone stealer EXEs - one weakly-obfuscated round (plaintext
        targets, masquerade "Exodus Update", self-signed Exodus Movement
        signer) and fully-morphed rounds (.fptable CFI section, everything
        hidden in the per-build pool),
      - a UPX delivery form (anchors post-stage-4).

    Component-level detection: masquerade identities are decisive per
    build generation; the internal source-path/log-envelope markers and the
    fake Exodus signer serial are family-decisive; the XOR-0x63 Chromium
    target strings are the weakly-obfuscated build's signature.

    See docs/families/WardenStealer.md for the full reference.
*/

import "pe"

rule WardenStealer_Kit_ID
{
    meta:
        family = "WardenStealer"
        weight = 3
        author = "killstealers static analysis"
        description = "Warden Stealer kit identification - any single decisive anchor (masquerade identity, internal marker, fake Exodus signer serial, XOR-0x63 target bytes, morphed .fptable shape, giant encoded pool) is family-decisive"
        reference = "docs/families/WardenStealer.md"

    strings:
        // masquerade identities (UTF-16, VERSIONINFO / scheduled task / manifest)
        $m_idr  = "Idrumex" wide
        $m_idrc = "idrumex-client" wide
        $m_hus  = "Hustu Group" wide
        $m_eni  = "Enidrind" wide
        $m_enic = "EnidrindClient" wide
        $m_spo  = "Spostant" wide
        $m_spoa = "spostant-app" wide
        $m_kac  = "Kaclakadara" wide
        $m_kaca = "kaclakadara-app" wide
        $m_exou = "ExodusUpdate" wide
        // 2026-11/12 wave (v0.5.0 corpus): rotated identities
        $m_dus  = "Dusnial" wide
        $m_dusa = "Dusnial-app" wide
        $m_tro  = "Trobru Interactive" wide
        $m_zif  = "Zifimio" wide
        $m_kis  = "Kisniekotex" wide
        $m_kisa = "KisniekotexApp" wide
        $m_ufo  = "Ufoleo" wide
        $m_ufoa = "ufoleo.exe" wide
        $m_ofl  = "Ofloark Interactive" wide

        // internal build markers (weakly-obfuscated round)
        $i_orca = "orca-dbg.log"
        $i_steal = "src/steal.rs"
        $i_pers = "src/persist.rs"
        $i_seed = "seed.mnemonicstorage.key"
        $i_log  = "{\"v\":1,\"ts\":"
        $i_wall = "wallet locked"

        // fake Exodus signer certificate serial (self-signed, Dec-2026 build)
        $c_ser = { 64 20 5A 85 CE 1F 13 48 AA 92 9B 14 B4 62 0A 6C A3 C8 BB D4 }

        // XOR-0x63 stored forms of the Chromium target file names
        $x_log  = { 2F 0C 04 0A 0D 43 27 02 17 02 43 25 0C 11 43 22 00 00 0C 16 0D 17 } // "Login Data For Account"
        $x_sec  = { 30 06 00 16 11 06 43 33 11 06 05 06 11 06 0D 00 06 10 }             // "Secure Preferences"

        // SQLite-amalgamation negative guard (v0.4.3): a statically linked
        // SQLite (e.g. the ASK Stealer mingw payload) carries single >=400
        // printable error/comment strings; because YARA reports overlapping
        // regex start offsets, one such blob alone can satisfy #pool >= 200.
        // Warden builds are Rust without SQLite, so sqlite-carrying binaries
        // are excluded from the pool disjunct only.
        $sq1 = "SQLite format 3"
        $sq2 = "SQLITE_"
        $sq3 = "sqlite3_"

        // NeedleStealer Rust-agent negative guard (v0.4.4): the needle_client
        // remote agent (MSVC-target Rust, dense windows-crate string tables)
        // produces 18,666 overlapping 400-char printable starts from stock
        // crate text - an order of magnitude above the whole Warden corpus
        // range (529-1645), so no count threshold can separate them. The
        // agent is excluded from the pool disjunct by its own identity
        // anchors; Warden builds carry none of them, so their coverage is
        // unchanged (same reasoning as the sqlite guard).
        $nd1 = "needle-hidden-capture"
        $nd2 = "needle-hidden-input"
        $nd3 = "NeedleRemoteAgent"
        $nd4 = "needle_client.pdb"

        // morphed-build pool signature: the encoded pools produce hundreds
        // of max-length printable runs (corpus: 529-1645 runs of 400+ chars;
        // negatives incl. other-family Go extractors: 0-1). The
        // pe.overlay.size == 0 guard (v0.3.9) keeps the Mops Stealer
        // overlay-carrier stubs out: their 12-15MB shift-hex pools sit in
        // the overlay, while every Warden pool fires inside sections.
        $pool  = /[\x21-\x7e]{400}/

    condition:
        pe.is_pe and (
            1 of ($m_*) or
            1 of ($i_*) or
            $c_ser or
            1 of ($x_*) or
            ($pool and #pool >= 200 and filesize > 700KB and pe.data_directories[9].size > 0 and pe.overlay.size == 0 and not 1 of ($sq*) and not 1 of ($nd*)) or
            // v0.3.9: .fptable is a modern-Rust CFI artifact (also carried by
            // other families' Rust builds, e.g. the Mops Stealer miner/rootkit);
            // the Warden morphed-generation shape is .fptable + .tls with no
            // .rsrc section, which keeps the two Warden morphed builds firing
            // and keeps non-Warden Rust binaries out.
            (for any i in (1 .. pe.number_of_sections) : (pe.sections[i-1].name == ".fptable")) and
            (for any i in (1 .. pe.number_of_sections) : (pe.sections[i-1].name == ".tls")) and
            (for all i in (1 .. pe.number_of_sections) : (pe.sections[i-1].name != ".rsrc"))
        )
}

rule WardenStealer_Kit_Support
{
    meta:
        family = "WardenStealer"
        weight = 1
        author = "killstealers static analysis"
        description = "Warden Stealer lineage constants - target battery, persistence, anti-VM tokens, clipper; 3-of, never scores alone"
        reference = "docs/families/WardenStealer.md"

    strings:
        // wallet targets
        $w_atom = "atomicguardaGuardacoinomi"
        $w_wasa = "WalletWasabi"
        $w_trez = "trezor-suite"
        $w_ledg = "ledger-live"
        $w_bitb = "BitBoxApp"
        $w_zec  = "ZecWallet"
        // messenger / game targets
        $w_ayu  = "AyuGram"
        $w_gram = "64Gram"
        $w_kot  = "Kotatogram"
        $w_ligh = "Lightcord"
        $w_disc = "discord/leveldb"
        $w_ssfn = "ssfn"
        $w_tdat = "tdata"
        $w_tele = "Telegram Desktop"
        // dev/infra credential hunting
        $w_kh   = "known_hosts"
        $w_stor = "storage.json"
        // persistence / UAC
        $p_sch  = "schtasks"
        $p_trig = "onlogon"
        $p_ms   = "ms-settings\\shell\\open\\command"
        $p_run  = "CurrentVersion\\Run"
        $p_clsid = "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}"
        // anti-VM token set
        $a_vm1  = "vmware"
        $a_vm2  = "vbox"
        $a_vm3  = "qemu"
        $a_vm4  = "cuckoo"
        $a_vm5  = "Virtio"
        // clipper
        $c_bc1  = "bc1"
        // stealer log envelope
        $l_vm   = "\"vm\":"

    condition:
        pe.is_pe and 3 of ($w_*, $p_*, $a_*, $c_*, $l_*)
}
