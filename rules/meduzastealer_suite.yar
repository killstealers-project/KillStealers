/*
 * Meduza Stealer — YARA rule suite v1.0
 * Family : Meduza Stealer
 * Lineages covered:
 *   Language: native C++ (MSVC x64 + one x86 build; nlohmann::json v3.11.2); components: stub
 *   Rule derived by fresh static analysis of the Th3Tr1ckst3r/MeduzaResearch
 *   sample suite (10 real wild samples; see docs/families/MeduzaStealer.md).
 * Author  : KillStealers v0.3.1 analysis agent
 * Date    : 2026-12-16
 * TLP     : AMBER (kit sample provenance: MeduzaResearch repo, password-protected archive)
 * Validation: anchors byte-verified against the family corpus
 *   417f12d6cab86330733d0f575ebcdfa48ec47856bbaf42778a9307ad94c76576
 *   2ab767ed95da57611db4f66990f750d981fdabce02b606e6910e2690a2b5acef
 *   e79a164d05195f704bb72287427bd9d16a9e210b8462c42144abed1b80bc48db
 *   FP cross-checked against the repo's own extractor/binary corpus (108 binaries
 *   + tools + fixtures); the full Ultimate-Stealer-Collection matrix was not
 *   re-run for this single-family addition - identification anchors are
 *   instruction-byte patterns and schema-pool clusters by construction.
 * Cross-family lineage note: the following anchors are NOT family-exclusive
 * and appear only in the supporting rule (never identify alone):
 * "json_abi_v3_11_2"; "RtlGetVersion"; "%d-%m-%Y, %H:%M:%S"; "[UTC";
 * "RstrtMgr"; the bare port immediate {B8 32 3D 00 00}.
 */
rule MeduzaStealer_Suite
{
    meta:
        family      = "Meduza Stealer"
        description = "Meduza Stealer identification: family-unique anchors from static analysis"
        weight      = 3
        confidence = "high"
        date        = "2026-12-16"
        author      = "KillStealers v0.3.1 analysis agent"
        tlp         = "amber"

    strings:
        $a1 = "Meduza"    // build_name default tag in the JSON system-report string table (.rdata, between computer_name and timezone)
        $a2 = {B8 32 3D 00 00 66 89 05}    // mov eax, 0x3d32; mov word ptr [rip+X], ax - the C2 port 15666 store into the .data global
        $a3 = {75 73 65 72 5F 6E 61 6D 65 00 00 00 63 70 75 00 67 70 75 00 72 61 6D 00 6F 73 00 00 74 69 6D 65}    // JSON report schema string-pool cluster A: user_name/cpu/gpu/ram/os/time
        $a4 = {75 73 65 72 5F 6E 61 6D 65 00 00 00 67 70 75 00 63 70 75 00 6F 73 00 00 72 61 6D 00}    // JSON report schema string-pool cluster B (large build + x86 variant): user_name/gpu/cpu/os/ram

    condition:
        uint16(0) == 0x5A4D and ($a1 or $a2 or $a3 or $a4)
}
rule MeduzaStealer_Suite_Support
{
    meta:
        family      = "Meduza Stealer"
        description = "Meduza Stealer supporting markers - combine with context; lineage-shared constants live here by design"
        weight      = 1
        confidence = "low"
        date        = "2026-12-16"
        author      = "KillStealers v0.3.1 analysis agent"
        tlp         = "amber"

    strings:
        $a1 = "json_abi_v3_11_2"    // nlohmann::json v3.11.2 RTTI namespace (shared-library constant)
        $a2 = "RtlGetVersion"    // dynamically-resolved ntdll export for OS version (next to wide "ntdll.dll")
        $a3 = "%d-%m-%Y, %H:%M:%S"    // report timestamp format string
        $a4 = "[UTC"    // timezone tag prefix; survives UPX compression in the packed delivery form
        $a5 = "RstrtMgr"    // RstrtMgr.DLL import name (Restart Manager enumeration); survives UPX
        $a6 = {B8 32 3D 00 00}    // bare `mov eax, 0x3d32` port immediate (x86 variant)

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
