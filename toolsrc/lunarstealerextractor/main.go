// LunarExtractor — KillStealers family extractor for the Lunar Stealer
// builder ("Lunar_Builder.exe", VB.NET "Lunar Builder" v2.2.0.0).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [Lunar] progress lines;
//      Lunar_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Components (from work/analysis/lunar-stealer, builder-only corpus):
// the shipped binary is the BUILDER — SkidFuscator-protected (AES/
// RijndaelManaged + Rfc2898DeriveBytes string encryption, per-method
// IL-embedded key, NOT statically recovered — documented failed attempt,
// do not attempt decryption) AND a custom PE packer layer whose section
// names survive: .lunar0/.lunar1 (.text/.lunar0 are virtual-only; real
// code lives in .lunar1). The builder embeds the stealer stub (marker
// name "LunarStub" in #Strings, encrypted) and patches built stubs via
// Begin/Update/EndUpdateResource + MyExtensions.PatchAsync; a shipped
// stub's config is therefore expected in a PE RCDATA resource entry as
// JSON (Newtonsoft) — no stub exists in the corpus, so that leg is
// marker-gated best-effort.
//
// Static analysis only; the sample is never executed.
package main

import (
        "fmt"
        "os"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "Lunar"
)

// Family-specific markers (anchors: .lunar0/.lunar1 + LunarStub +
// Lunar_Builder + the 64-char constant are lunar-only).
const (
        secLunar0  = ".lunar0"
        secLunar1  = ".lunar1"
        resStub    = "LunarStub"  // stub carrier marker in #Strings
        asmName    = "Lunar_Builder"
        const64    = "b8SrCdfl2f7xnUC6LHZlhCaPJUqEvl0Dsh5eqVEtBdvXhnAQSSPXQ2aUTWHMfhY7"
        obfBrand   = "SkidFuscator" // public obfuscator — component only, never ID
        markBadHwid = "BadHwid"     // licensing template, SHARED with xfile lineage
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[Lunar] usage: lunarstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[Lunar] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[Lunar] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
                fmt.Println("[Lunar] not a PE file; nothing to do")
                return rep.EmitChecked()
        }
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[Lunar] %v\n", err)
                return rep.EmitChecked()
        }

        // Identification gate: lunar-only markers (section names, #Strings
        // tokens, the unique 64-char constant). SkidFuscator/BadHwid are
        // shared-lineage and never identify on their own.
        lunarSections := hasSection(pe, secLunar0) && hasSection(pe, secLunar1)
        var stringsMark bool
        var usFirst, hasConst64 bool
        hasASCII := func(sub string) bool { return strings.Contains(string(data), sub) }
        if pe.IsDotNet() {
                if meta, err := grabberkit.CLIMetadata(pe); err == nil {
                        stringsMark = meta.StringsHeapSubstring(resStub) || meta.StringsHeapSubstring(asmName)
                        if us, ok := meta.Stream("#US"); ok {
                                strs := grabberkit.DualWalkUS(us)
                                for _, s := range strs {
                                        if s.Text == obfBrand {
                                                usFirst = true
                                        }
                                        if s.Text == const64 {
                                                hasConst64 = true
                                        }
                                }
                                // plaintext harvest (webhook/token/url) for any lunar-marked
                                // sample; the packed builder's literals are encrypted so this
                                // stays empty there. API base endpoints are functional, not
                                // operator infra — excluded.
                                for _, s := range strs {
                                        if isAPIBase(s.Text) {
                                                continue
                                        }
                                        if grabberkit.IsDiscordWebhook(s.Text) || grabberkit.IsTelegramToken(s.Text) ||
                                                grabberkit.IsTelegramChatID(s.Text) || grabberkit.IsHTTPURL(s.Text) {
                                                rep.AddIoc(s.Text)
                                        }
                                }
                                countB64Encrypted(strs, rep)
                        }
                        _ = stringsMark
                }
        }
        hasConst64 = hasConst64 || hasASCII(const64)
        if !lunarSections && !stringsMark && !hasConst64 {
                fmt.Println("[Lunar] no Lunar markers (.lunar0/.lunar1 sections / LunarStub / Lunar_Builder); not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[Lunar] sections=%v stringsMark=%v const64=%v\n", lunarSections, stringsMark, hasConst64)

        // Component report.
        rep.Variant = "builder"
        rep.Components = append(rep.Components,
                grabberkit.Comp{Type: "builder", Detail: "Lunar Builder v2.2.0.0 (VB.NET x86, HWID licensing)"})
        if lunarSections {
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "packer", Detail: "custom PE packer: .lunar0/.lunar1 sections (.text/.lunar0 virtual-only; code in .lunar1)"})
        }
        if usFirst {
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "obfuscator", Detail: "SkidFuscator string encryption (AES + PBKDF2, per-method IL key)"})
        }
        if hasASCII(resStub) || stringsMark {
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "stub_carrier", Detail: "embedded stub marker 'LunarStub' (encrypted; key IL-embedded, not statically recoverable per analysis)"})
        }
        if hasASCII("BeginUpdateResource") {
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "patcher", Detail: "Begin/Update/EndUpdateResource + MyExtensions.PatchAsync stub config injection"})
        }
        if hasASCII(markBadHwid) {
                rep.Components = append(rep.Components, grabberkit.Comp{Type: "licensing",
                        Detail: "BadHwid/activation.php licensing template (shared with xfile-stealer lineage — not used for ID)"})
        }
        fields := map[string]string{}
        if hasConst64 {
                fields["key_constant"] = const64
                rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                        Scheme: "AES (RijndaelManaged) + PBKDF2-HMAC-SHA1 (Rfc2898DeriveBytes) string encryption",
                        Notes:   "SkidFuscator per-method IL-embedded key; not recovered statically (700-combo brute force failed in analysis); 64-char constant role unknown (licensing hash or stub-resource key)"})
        }
        rep.ConfigNotes = "builder-only corpus: operator config is WinForms UI input; shipped stub would carry the config in a PE RCDATA resource (JSON via UpdateResource) — no stub sample exists to verify (analysis MEDIUM confidence)"
        rep.Config["fields"] = fields

        // Stub leg (best-effort, for future shipped stubs carrying lunar
        // markers): walk PE RCDATA blobs for JSON-serialized config values.
        scanRCDATA(pe, rep, fields)

        fmt.Printf("[Lunar] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep))
        return rep.EmitChecked()
}

func hasSection(pe *grabberkit.PEFile, name string) bool {
        for _, s := range pe.Sections {
                if s.Name == name {
                        return true
                }
        }
        return false
}

// isAPIBase screens out functional API endpoints (not operator infra).
func isAPIBase(s string) bool {
        switch s {
        case "https://discord.com/api/", "https://discordapp.com/api/",
                "https://api.telegram.org/bot", "https://api.telegram.org/":
                return true
        }
        return false
}

// countB64Encrypted reports the SkidFuscator-encrypted literal count.
func countB64Encrypted(strs []grabberkit.USString, rep *grabberkit.Report) {
        n := 0
        for _, s := range strs {
                if len(s.Text) >= 16 && grabberkit.LooksBase64(s.Text) {
                        n++
                }
        }
        if n > 0 {
                rep.Config["encrypted_literals"] = n
        }
}

// scanRCDATA walks RCDATA blobs of a lunar-marked sample looking for
// JSON-serialized stub config (webhook/token/url values inside).
func scanRCDATA(pe *grabberkit.PEFile, rep *grabberkit.Report, fields map[string]string) {
        for _, b := range pe.RCDATA() {
                if b.Size < 8 || b.Size > 1<<20 {
                        continue
                }
                blob := pe.Data[b.Off : b.Off+b.Size]
                if !strings.Contains(string(blob), "{") && !strings.Contains(string(blob), "\"") {
                        continue
                }
                ss := grabberkit.ASCIIStrings(blob, 6)
                for _, s := range ss {
                        if grabberkit.IsDiscordWebhook(s) || grabberkit.IsTelegramToken(s) ||
                                grabberkit.IsTelegramChatID(s) || grabberkit.IsHTTPURL(s) {
                                rep.AddIoc(s)
                                fields["rcdata_config_"+fmt.Sprintf("%d_%d", b.Off, len(s))] = s
                        }
                }
                for _, s := range grabberkit.WideStrings(blob, 6) {
                        if grabberkit.IsDiscordWebhook(s) || grabberkit.IsTelegramToken(s) ||
                                grabberkit.IsTelegramChatID(s) || grabberkit.IsHTTPURL(s) {
                                rep.AddIoc(s)
                        }
                }
        }
}

func countIocs(rep *grabberkit.Report) int {
        i := rep.Iocs
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
