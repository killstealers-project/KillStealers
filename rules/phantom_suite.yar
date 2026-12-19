/*
 * PhantomStealer — YARA rule suite v1.0
 * Family : PhantomStealer (a.k.a. "Phantom" .NET stealer/RAT kit, branded
 *          "Phantom Softwares"; NOT the Void family's "PhantomNet" MaaS
 *          brand covered by rules/void_suite.yar)
 * Lineages covered:
 *   [A] Phantom stub (Phantom.Stub.*, .NET 8 WPF, Costura/Fody-packed,
 *       Stealerium-derived codebase - residual Stealerium.Stub.Helpers
 *       namespace) - unbuilt template state with "--- FieldName ---"
 *       #US-heap placeholders (19 markers)
 *   [B] Phantom built/configured stubs - builder patches the #US heap,
 *       config values stored as "ENCRYPTED:<base64(AES-256-CBC)>",
 *       key/IV from PBKDF2-HMAC-SHA1(1000 it) with kit-fixed salt/key
 *       (public Stealerium constants)
 *   [C] Phantom builder assembly (Phantom.Builder.*, WPF, Mono.Cecil-based
 *       #US patching: ReadStub -> ReplaceConfigParams -> IterValues ->
 *       BuildStub -> AddStealthResources -> WriteStub; live channel
 *       validators TokenIsValidAsync/WebhookIsValidAsync/SmtpsendEmail;
 *       serial gate SerialLogin; nag helper DarkSideActivator)
 * Author  : Malware Analysis Agent (KillStealers pipeline)
 * Date    : 2026-12-15
 * TLP     : AMBER (kit source/binary provenance: ZAI extractor kit,
 *           GLM-authored; stub+builder corpus "Stub + Builder.zip")
 * Validation: TP verified against Stub/stub.exe
 *   (97c4fdcb6f8348a81f437d053313f3c4dbe70604b62bb8b407d157821a3a8d4f),
 *   Builder.dll (09f308c08edccd62ca6951830a72ea66842b3b9297e0b5c9042d2626e05c272c)
 *   and the two kit synthetic built-stub artifacts
 *   (6953ee37..., c81221f6...). FP spot-checked against the whole
 *   cross-family corpus (aesthetic/octalyn/raven/unix + KillStealers
 *   fixtures), the Void kit artifacts (/home/z/my-project/analysis/void/kit/)
 *   and the Titan analysis tree - zero hits. NOTE: the sibling
 *   Stealerium-derived UnixStealerV2 kit shares the salt/key constants and
 *   the wide "ENCRYPTED:" storage marker (see
 *   PhantomStealer_Config_Crypto_Constants for the designed-around
 *   threshold), and carries a wide "Phantom Wallet" target string - the
 *   bare token "Phantom" is deliberately never used as evidence here.
 */

import "pe"

/* ------------------------------------------------------------------ */
/* Private helper: Phantom stub assembly core evidence                  */
/* (kit base rule: both strings sit in the #Strings metadata heap;      */
/*  neither appears in the sibling UnixStealerV2 stub)                  */
/* ------------------------------------------------------------------ */
private rule PhantomStealer_Stub_Core
{
    meta:
        description = "internal: Phantom.Stub namespace + Stealerium-derived StringsCrypt decryptor"
    strings:
        $ns = "Phantom.Stub" ascii      // stub root namespace, #Strings heap @0x6e7b0e in stub.exe
        $sc = "StringsCrypt" ascii      // config decryptor class (DecryptConfig/Decrypt), @0x6ec8e9
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        $ns and $sc
}

/* ------------------------------------------------------------------ */
/* Private helper: kit brand markers (data literals in the #US heap,     */
/* survive identifier obfuscation; absent from sibling kits)            */
/* ------------------------------------------------------------------ */
private rule PhantomStealer_Kit_Brand
{
    meta:
        description = "internal: phantomsoftwares.site brand / operator Telegram contact literals"
    strings:
        $b1 = "phantomsoftwares" wide ascii   // https://www.phantomsoftwares.site/... @0x6ee7c2 (stub) + Builder.dll
        $b2 = "Oldphantomoftheopera" wide     // "contact https://t.me/Oldphantomoftheopera" @0x6ef341 (stub footer)
    condition:
        uint16(0) == 0x5A4D and
        1 of them
}

/* ------------------------------------------------------------------ */
/* Configured (built) Phantom stub: >=9 wide "ENCRYPTED:" user strings. */
/* Template carries only 2 (the DecryptConfig prefix literal + the     */
/* fixed api.telegram.org/bot code constant); a real build carries ~19  */
/* operator values + the 2 kit literals.                                */
/* ------------------------------------------------------------------ */
rule PhantomStealer_Stub_Built
{
    meta:
        family      = "PhantomStealer"
        description = "Configured Phantom stub: Phantom.Stub/StringsCrypt core + >=9 ENCRYPTED:<base64> config values in the #US heap (AES-256-CBC, PBKDF2-SHA1/1000 kit constants)"
        weight      = 5
        confidence = "high"
        reference   = "6953ee37ee385f9df13ccb0d4cfe215db230e6e945117f1e84c7eba2ec37f995"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // storage format of Phantom.Stub.Config values after builder
        // EncryptConfig; wide = UTF-16 .NET user-string literal (verified
        // against stub.exe #US bytes). Count keeps the template (2 hits)
        // and the sibling Unix build (<=5 hits) out.
        $enc = "ENCRYPTED:" wide
    condition:
        PhantomStealer_Stub_Core and
        #enc > 8
}

/* ------------------------------------------------------------------ */
/* Unbuilt Phantom stub template: Phantom-specific placeholder          */
/* markers ("--- FieldName ---" wide). Shared-name markers (Debug,       */
/* Mutex, Startup, ...) are avoided on purpose - UnixStealerV2 uses the */
/* same Stealerium scheme with different field names.                    */
/* ------------------------------------------------------------------ */
rule PhantomStealer_Stub_Template
{
    meta:
        family      = "PhantomStealer"
        description = "Unbuilt Phantom stub template: Phantom.Stub/StringsCrypt core + Phantom-only '--- FieldName ---' config placeholders in the #US heap"
        weight      = 4
        confidence = "high"
        reference   = "97c4fdcb6f8348a81f437d053313f3c4dbe70604b62bb8b407d157821a3a8d4f"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // template placeholders, verified wide in stub.exe #US @0x6ee0e0..0x6ee388
        $m1  = "--- RbTelegram ---" wide     // channel selector
        $m2  = "--- RbDiscord ---" wide      // channel selector
        $m3  = "--- RbSmtp ---" wide          // channel selector
        $m4  = "--- TelegramAPI ---" wide     // bot token
        $m5  = "--- TelegramID ---" wide      // chat id
        $m6  = "--- DiscordWebhook ---" wide  // webhook URL
        $m7  = "--- SmtpServer ---" wide
        $m8  = "--- SmtpSender ---" wide
        $m9  = "--- SmtpPassword ---" wide
        $m10 = "--- SmtpPort ---" wide
        $m11 = "--- SmtpReceiver ---" wide
        $m12 = "--- CbEnableSsl ---" wide    // SSL toggle
    condition:
        PhantomStealer_Stub_Core and
        4 of ($m*)
}

/* ------------------------------------------------------------------ */
/* Phantom builder assembly (WPF, Mono.Cecil config patcher)             */
/* ------------------------------------------------------------------ */
rule PhantomStealer_Builder
{
    meta:
        family      = "PhantomStealer"
        description = "Phantom builder: Phantom.Builder namespace + Cecil patch chain / channel validators / serial gate / nag helper"
        weight      = 5
        confidence = "high"
        reference   = "09f308c08edccd62ca6951830a72ea66842b3b9297e0b5c9042d2626e05c272c"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        $ns  = "Phantom.Builder" ascii        // builder root namespace, #Strings @0x8900
        $m1  = "ReplaceConfigParams" ascii    // #US-heap config patch step @0x5081b
        $m2  = "EncryptConfig" ascii           // Crypt.EncryptConfig @0x4fe37
        $m3  = "DarkSideActivator" ascii      // nag/link helper @0x505c3
        $m4  = "TokenIsValidAsync" ascii       // live Telegram validator
        $m5  = "WebhookIsValidAsync" ascii    // live Discord validator
        $m6  = "SmtpsendEmail" ascii          // live SMTP validator
        $m7  = "AddStealthResources" ascii    // stealth resource stamping
        $m8  = "LicenseMachineGuid" ascii     // SerialLogin license gate
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        $ns and
        3 of ($m*)
}

/* ------------------------------------------------------------------ */
/* Kit brand marker: phantomsoftwares.site / t.me/Oldphantomoftheopera  */
/* hard-coded #US literals in stub and builder (footer of every exfil   */
/* report; survive identifier obfuscation).                             */
/* ------------------------------------------------------------------ */
rule PhantomStealer_Brand_Markers
{
    meta:
        family      = "PhantomStealer"
        description = "Hard-coded Phantom Softwares branding in the exfil report footer (phantomsoftwares.site website/logo URLs, t.me/Oldphantomoftheopera contact, t.me/Phantomsoftwares_bot marketplace)"
        weight      = 4
        confidence = "high"
        reference   = "97c4fdcb6f8348a81f437d053313f3c4dbe70604b62bb8b407d157821a3a8d4f"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    condition:
        PhantomStealer_Kit_Brand
}

/* ------------------------------------------------------------------ */
/* Obfuscation-tolerant config crypto: kit-fixed PBKDF2 salt + AES     */
/* password (public Stealerium constants, FieldRVA static arrays in     */
/* both Builder.dll and stub - not identifiers, survive renaming)       */
/* combined with the wide ENCRYPTED: storage marker.                    */
/* Designed so the sibling UnixStealerV2 build (same constants, <=5      */
/* wide ENCRYPTED: occurrences in the observed corpus) stays below the   */
/* count threshold; documented near-miss, see docs.                     */
/* ------------------------------------------------------------------ */
rule PhantomStealer_Config_Crypto_Constants
{
    meta:
        family      = "PhantomStealer"
        description = "Stealerium-lineage config crypto: PBKDF2 salt (36B) + crypt key (35B) static arrays with >=9 ENCRYPTED:<base64> config values; catches identifier-obfuscated Phantom builds"
        weight      = 3
        confidence = "medium"
        reference   = "6953ee37ee385f9df13ccb0d4cfe215db230e6e945117f1e84c7eba2ec37f995"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // FieldRVA static arrays, identical in Builder.dll (@0x250) and
        // stub.exe (@0x6dd1f1); public Stealerium constants
        $salt = "f3o3K-11=G-N7VJtozOWRr=(tNZBfK+bS7Fy" ascii   // 36B PBKDF2 salt
        $key  = ";&KF!M!h8^iT:<)a?~mXeN*~o?gN[v@rQ=B" ascii     // 35B PBKDF2 password
        $enc  = "ENCRYPTED:" wide                               // storage marker
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        $salt and $key and
        #enc > 8
}

/* ------------------------------------------------------------------ */
/* Stealerium lineage rule: residual Stealerium.Stub.Helpers            */
/* ResourceManager namespace in the Phantom stub (lineage indicator,    */
/* documented to also match other Stealerium forks that keep the        */
/* namespace; corpus-zero today).                                       */
/* ------------------------------------------------------------------ */
rule PhantomStealer_Stealerium_Lineage
{
    meta:
        family      = "PhantomStealer"
        description = "Residual Stealerium.Stub.Helpers resource-manager namespace (Phantom fork lineage evidence)"
        weight      = 2
        confidence = "medium"
        reference   = "97c4fdcb6f8348a81f437d053313f3c4dbe70604b62bb8b407d157821a3a8d4f"
        date        = "2026-12-15"
        author      = "Malware Analysis Agent"
        tlp         = "amber"
    strings:
        // #Strings heap @0x6ebfe5 in stub.exe; absent from the sibling
        // UnixStealerV2 stub in this corpus
        $rm = "Stealerium.Stub.Helpers" ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        $rm
}
