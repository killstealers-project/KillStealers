/*
 * ACRStealer / Amatera Stealer — C2 / network IOC rules (standalone)
 * Extracted from ACRStealer_suite.yar for network/proxy monitoring use.
 * Note: an IOC rule will also match security tooling that embeds these
 * indicators (e.g. the extractor in this package).
 */
rule ACRSTEALER_C2_IOCs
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

