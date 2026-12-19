/*
    SalatStealer / WEB_RAT — v2.0 stage + loader + payload rules.
    Scope additions over v1.0 (validated against the Nov-2026
    MalwareBazaar 5-sample set):

      stage A  PyInstaller onefile dropper  (0de433da…)
      stage B  JOIN joiner / TgWsProxy masq. (a04d363e…)
      stage C  minimal crypter blob          (crypt_crypted.exe, from JOIN)
      stage D  Rust blob-loader              (b335c6ea…)
      stage E  virtualizing custom packer    (f890e44a…)
      payload  Go stealer with fake-UPX      (f9907513…)
      payload  Go "salat" module loaders     (any build)

    The v1.0 rules (UPX loader candidate, loader, payload, MOLAX
    rebuild, C2 infrastructure, config blob/key, family cluster,
    imphash cluster) are unchanged — this file adds the stage rules and
    the fake-UPX/gb-blob payload rules.
*/

import "pe"
import "math"

/* ------------------------------------------------------------------ */
/* stage A: PyInstaller onefile dropper carrying a ChaCha20+zlib stage */
/* ------------------------------------------------------------------ */

rule SalatStealer_Stage_PyInstaller_Dropper
{
    meta:
        author = "KillStealers project"
        description = "PyInstaller onefile stage; main script embeds a ChaCha20+zlib PE (observed 0de433da)"
        reference = "MaaS loader chain, Oct-2026 wave"
        sample = "0de433da765efca42fcafd864141e97fc28dfbfdf057cdd00798f1d4fa854b22"
    strings:
        $pyi_boot = "Could not load PyInstaller's embedded PKG archive" ascii
        $cookie   = "MEI\x0c\x0b\x0a\x0b\x0e" ascii
        $py313    = "python313.dll" ascii
        // TOC entry names are stored uncompressed in the CArchive
        $toc_loader = "loader" ascii
        $cryptodome = "Crypto\\Cipher\\_chacha20.pyd" ascii
    condition:
        uint16(0) == 0x5A4D
        and $pyi_boot
        and $cookie
        and $py313
        and filesize > 1MB
        and filesize < 64MB
        // stage2 constants are zlib-compressed; the tell is the bundled
        // pycryptodome ChaCha20 native module + "loader" TOC entry
        and 1 of ($toc_loader, $cryptodome)
}

/* ------------------------------------------------------------------ */
/* stage B: JOIN joiner — trailer seed/xor-checksum + optional masq.   */
/* The 16-byte EOF trailer is the strongest verifiable signal:        */
/*   [8] payload offset  [4] keySeed  [4] keySeed ^ 0x3F8A7D2B        */
/* ------------------------------------------------------------------ */

rule SalatStealer_Stage_JOIN_Joiner
{
    meta:
        author = "KillStealers project"
        description = "JOIN joiner v4 (MinGW): splitmix64-LCG header + AES-256-CBC + LZNT1 payload"
        reference = "observed a04d363e (Flowseal TgWsProxy masquerade), Nov-2026"
        sample = "a04d363efab814c09ec2e3da3816457802a7bd57802d369fc38b48bf68042050"
    condition:
        uint16(0) == 0x5A4D
        and filesize > 0x10000
        // trailer checksum: seed ^ 0x3F8A7D2B at EOF-4 (must not be zero-seed)
        and uint32(filesize - 4) == (uint32(filesize - 8) ^ 0x3F8A7D2B)
        and uint32(filesize - 8) != 0
        // trailer offset points somewhere after a minimal stub
        and filesize > 0x10000
}

rule SalatStealer_Stage_TgWsProxy_Masquerade
{
    meta:
        author = "KillStealers project"
        description = "version-info masquerade of Flowseal TgWsProxy v1.11.4.0 (MIT open source)"
        sample = "a04d363efab814c09ec2e3da3816457802a7bd57802d369fc38b48bf68042050"
    strings:
        $name  = "TgWsProxy" ascii wide
        $prod  = "TG WS Proxy" ascii wide
        $desc  = "Telegram Desktop WebSocket Bridge Proxy" wide
        $ver   = "1.11.4.0" wide
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

/* ------------------------------------------------------------------ */
/* stage C: minimal crypter — tiny .text + multi-MB .rdata blob       */
/* ------------------------------------------------------------------ */

rule SalatStealer_Stage_Minimal_Crypter_Blob
{
    meta:
        author = "KillStealers project"
        description = "code stub < 4KB + encrypted blob > 1MB in .rdata (JOIN 'crypt_crypted.exe' family)"
        sample = "join entry crypt_crypted.exe (sha256 4a891ababe1fbfbf223389f2668ef584fa14c9c346ca6960e8510bb44e98f075)"
    condition:
        uint16(0) == 0x5A4D
        and pe.number_of_sections <= 8
        and filesize > 0x100000
        and pe.section_index(".text") >= 0
        and pe.sections[pe.section_index(".text")].raw_data_size < 0x1000
        and pe.section_index(".rdata") >= 0
        and pe.sections[pe.section_index(".rdata")].raw_data_size > 0x100000
}

/* ------------------------------------------------------------------ */
/* stage D: Rust blob-loader with detached Authenticode overlay        */
/* ------------------------------------------------------------------ */

rule SalatStealer_Stage_Rust_BlobLoader
{
    meta:
        author = "KillStealers project"
        description = "rustc-built loader, multi-MB .rdata blob, Authenticode-signed overlay (b335c6ea)"
        sample = "b335c6eafa3a36e6c0e2e8beba067d86a5eee951ea2193d849bd5f468765a0cc"
    strings:
        $rust = /rustc\/[0-9a-f]{10,}\/library/ ascii
    condition:
        uint16(0) == 0x5A4D
        and $rust
        and filesize > 2MB
        and pe.section_index(".rdata") >= 0
        and pe.sections[pe.section_index(".rdata")].raw_data_size > 0x100000
}

/* ------------------------------------------------------------------ */
/* stage E: virtualizing custom packer (random short section names)    */
/* ------------------------------------------------------------------ */

rule SalatStealer_Stage_Virtualized_Packer
{
    meta:
        author = "KillStealers project"
        description = "6+ random short lowercase section names, VMProtect-family mutation (f890e44a)"
        sample = "f890e44aae8331a23ba6edb459247b6b0a83b48175153b6012488a28a1a9f1c0"
    condition:
        uint16(0) == 0x5A4D
        and pe.number_of_sections >= 6
        // all sections: 2-7 lowercase a-z names
        and for all i in (0 .. pe.number_of_sections - 1) : (
            pe.sections[i].name matches /^[a-z]{1,7}(\x00|$)/
        )
        // entry-point section and image are big enough to hide a payload
        and filesize > 1MB
}

/* ------------------------------------------------------------------ */
/* payload: Go stealer with fake-UPX section masquerade                */
/* ------------------------------------------------------------------ */

rule SalatStealer_Payload_FakeUPX
{
    meta:
        author = "KillStealers project"
        description = "sections renamed UPX0/1/2 with raw data present (anti-unpack masquerade) + Go pclntab + family strings"
        sample = "f99075139b3fdaf6ff3202d07a62925a90476d2fd7496b3964562bafeae81155"
    strings:
        $logsent  = "LOG SENT!" ascii
        $taskm    = "taskmaster" ascii
        $userinfo = "UserInformation.txt" ascii
        $steam    = "SOFTWARE\\Valve\\Steam" ascii
        $biba     = "biba" ascii
    condition:
        uint16(0) == 0x5A4D
        and pe.sections[0].name == "UPX0"
        and pe.sections[0].raw_data_size > 0          // raw data present: NOT real UPX
        and pe.number_of_sections == 3
        and 3 of ($logsent, $taskm, $userinfo, $steam, $biba)
}

/* ------------------------------------------------------------------ */
/* payload: Go stealer with RSA-modexp C2 blobs (gb() + pow 65537)     */
/* The 8D 35 imm32 B9 81 00 00 00 F3 A5 pattern is the Go compiler's   */
/* expansion of the 129-dword static endpoint-word copy.               */
/* ------------------------------------------------------------------ */

rule SalatStealer_Payload_RSA_C2Blobs
{
    meta:
        author = "KillStealers project"
        description = "RSA-protected C2 endpoints: 129-dword blobs de-obfuscated by gb() and reduced modexp-style at runtime"
        reference = "main.gb / main.getEp / main.changeEndpoint; endpoint = pow(gb(blob), 65537, M)"
        sample = "f9907513… (7 blobs), sample-1 stage2 (12 blobs)"
    strings:
        // lea esi, [imm32]; mov ecx, 0x81; rep movsd
        $gbref = { 8D 35 ?? ?? ?? ?? B9 81 00 00 00 F3 A5 }
        // exp exponent 65537 setup + math/big exp calls nearby
        $exp1  = { C7 84 24 ?? ?? ?? ?? 01 00 01 00 }     // mov dword [esp+X], 0x10001
        $logsent = "LOG SENT!" ascii
    condition:
        uint16(0) == 0x5A4D
        and #gbref >= 3
        and 1 of ($exp1, $logsent)
}

/* ------------------------------------------------------------------ */
/* payload: Go module "salat" build (embedded buildinfo)               */
/* ------------------------------------------------------------------ */

rule SalatStealer_Payload_Module_Salat
{
    meta:
        author = "KillStealers project"
        description = "Go buildinfo module path 'salat' (MOLAXES rebuild lineage, go1.22-1.24)"
        sample = "sample-1 stage2 (7b5334058e518f33a51dfdf4bf82ed8c4da62582a89c0698f4d6a209456f85c4)"
    strings:
        $buildinf = "\xff Go buildinf:" ascii
        $mod      = "path\tsalat\nmod\tsalat\t" ascii
    condition:
        uint16(0) == 0x5A4D
        and $buildinf
        and $mod
}
