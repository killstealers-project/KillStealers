// PeredozStealerExtractor — KillStealers family extractor for the Peredoz
// Stealer kit v1.5 (.NET 8 tdata stealer; source-patch builder archetype).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = working
// sample path; stdout = [Peredoz] progress lines; Peredoz_extractor_output.json
// written to the CWD and announced with KSEXTRACT:JSONFILE:<path>; exit 0 =
// ran to completion (even when the sample is not this family); non-zero only
// for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/peredoz-stealer):
// the stub source carries two placeholders — 'BotToken = "token";' and
// 'AdminId = "id";' (Program.cs:24-25). The builder does a plain TEXT
// REPLACE on stub\Program.cs and compiles via 'cmd.exe /c config.bat'
// (dotnet publish -c Release -r win-x64 -p:PublishSingleFile=true
// -p:PublishTrimmed=true). In a shipped stub the two operator values are
// ldstr operands in the .NET #US heap (telegram bot token + admin chat id);
// no resources, no crypto anywhere in the kit (loot zipped with plain
// ZipFile.Open). The kit ships no compiled stub — the #US vector is
// design-verified; the source/builder paths run on real corpus bytes.
//
// Identification is by family-specific anchors per anchors.json only:
// weight-3 'kryyaasoft' / '[NEW TDATA]' / 'tiktok.zip' and weight-2
// 'https://t.me/kryyaasoft' / 'https://github.com/kryyyaaaa/peredoz-stealer'
// (all corpus-unique). The tdata-stealer commons (key_datas, AyuGram/
// Kotatogram client list, wtfismyip.com) are weight-1 supporting only and
// never identify this family.
//
// Static byte-level parsing only; the sample is never executed.
package main

import (
        "bytes"
        "fmt"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "Peredoz"
)

var (
        srcTokenRe = regexp.MustCompile(`BotToken\s*=\s*"([^"]*)"`)
        srcAdminRe = regexp.MustCompile(`AdminId\s*=\s*"([^"]*)"`)
        tokRe      = regexp.MustCompile(`^\d{5,12}:AA[\w-]{30,45}$`)
        idRe       = regexp.MustCompile(`^-?\d{6,15}$`)
)

// family-specific anchors (anchors.json) — all unique to this family.
var (
        w3Anchors = []string{"kryyaasoft", "[NEW TDATA]", "tiktok.zip"}
        w2Anchors = []string{"https://t.me/kryyaasoft", "https://github.com/kryyyaaaa/peredoz-stealer"}
        // shared tdata-stealer commons — supporting only
        w1Support = []string{"key_datas", "AyuGram", "Kotatogram", "wtfismyip.com/text"}
        // builder-side coupling strings (wide #US literals in peredoz-builder.exe)
        builderMarkers = []string{
                `private static readonly string BotToken = "token";`,
                `private static readonly string AdminId = "id";`,
                `/c config.bat`,
                `peredoz builder`,
        }
        // stub-side cross-check literals (same heap as the config in a built stub)
        crossChecks = []string{
                "https://api.telegram.org/bot{0}/sendDocument",
                "[NEW TDATA] @kryyaasoft work",
                "tiktok.zip",
        }
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[Peredoz] usage: peredozstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[Peredoz] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[Peredoz] analyzing %s (%d bytes)\n", path, len(data))

        // ---- identification gate: family-specific anchors only ----
        var found []string
        for _, a := range w3Anchors {
                if hitAny(data, a) {
                        found = append(found, a)
                }
        }
        for _, a := range w2Anchors {
                if hitAny(data, a) {
                        found = append(found, a)
                }
        }
        if len(found) == 0 {
                var support []string
                for _, a := range w1Support {
                        if hitAny(data, a) {
                                support = append(support, a)
                        }
                }
                fmt.Printf("[Peredoz] no family anchors; supporting-only hits: %v; not this family\n", support)
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[Peredoz] identified via anchors: %v\n", found)

        fields := map[string]string{}

        // ---- builder branch: text-replace patcher + config.bat compile ----
        // (builder markers inside a text/source file are the placeholder
        // lines themselves — only a PE artifact is the builder)
        isPE := len(data) > 1 && data[0] == 'M' && data[1] == 'Z'
        isBuilder := false
        if isPE {
                for _, m := range builderMarkers {
                        if hitAny(data, m) {
                                isBuilder = true
                                break
                        }
                }
        }

        // ---- stub/source branch: extract BotToken / AdminId ----
        var botToken, adminID string
        var usCount int
        var crossHits []string

        if len(data) > 1 && data[0] == 'M' && data[1] == 'Z' {
                if pe, perr := grabberkit.NewPEFile(data); perr == nil && pe.IsDotNet() {
                        if meta, merr := grabberkit.CLIMetadata(pe); merr == nil {
                                if us, ok := meta.Stream("#US"); ok {
                                        strs := grabberkit.DualWalkUS(us)
                                        usCount = len(strs)
                                        fmt.Printf("[Peredoz] #US heap: %d user strings\n", usCount)
                                        botToken, adminID, crossHits = scanUSStrings(strs)
                                }
                        }
                }
        }
        if botToken == "" && !isBuilder {
                if !isPE && isSourceLike(data) {
                        // source drop (stub\Program.cs): parse the
                        // placeholder/value lines directly
                        if m := srcTokenRe.FindSubmatch(data); m != nil {
                                fields["BotToken"] = string(m[1])
                        }
                        if m := srcAdminRe.FindSubmatch(data); m != nil {
                                fields["AdminId"] = string(m[1])
                        }
                        if fields["BotToken"] == "token" && fields["AdminId"] == "id" {
                                rep.Variant = "unbuilt_stub"
                                rep.ConfigNotes = "stub source placeholders intact (BotToken = \"token\"; AdminId = \"id\"); the builder text-replaces them before compiling"
                        }
                } else {
                        // fallback for single-file bundles: raw wide scan
                        botToken, adminID, crossHits = scanWideFallback(data, crossHits)
                }
        }

        switch {
        case isBuilder:
                rep.Variant = "builder"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "builder", Detail: "peredoz-builder.exe (.NET Fx 4.x WinForms, x64) — text-replace patcher of stub\\Program.cs + cmd.exe /c config.bat (dotnet publish -c Release -r win-x64 -p:PublishSingleFile -p:PublishTrimmed)"})
                var patterns []string
                for _, m := range builderMarkers {
                        if hitAny(data, m) {
                                patterns = append(patterns, m)
                        }
                }
                rep.Config["replace_patterns"] = patterns
                rep.ConfigNotes = "builder: no persisted config — BotToken/AdminId are WinForms textboxes injected into the stub source by text replace, then compiled by config.bat"
        case botToken != "":
                rep.Variant = "built_sample"
                fields["BotToken"] = botToken
                fields["AdminId"] = adminID
                rep.AddIoc(botToken)
                if adminID != "" {
                        rep.AddIoc(adminID)
                }
                rep.ConfigNotes = "built stub: BotToken/AdminId recovered as #US ldstr literals (plaintext, no crypto)"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "stub", Detail: "Telegram tdata stealer (.NET 8 single-file/trimmed console stub); zips tdata and uploads via api.telegram.org/bot{token}/sendDocument"})
        case len(fields) > 0:
                if rep.Variant == "" {
                        rep.Variant = "stub_source"
                        rep.ConfigNotes = "stub source with config slots present"
                }
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "stub-source", Detail: "stub source drop (5 Telegram-desktop clients: Telegram/AyuGram/Kotatogram/Unigram/iMe tdata)"})
        default:
                rep.Variant = "unknown_form"
                rep.ConfigNotes = "family anchors present but no config slots recovered"
        }

        if len(fields) > 0 {
                rep.Config["fields"] = fields
        }
        if len(crossHits) > 0 {
                rep.Config["cross_checks"] = crossHits
        }

        // IOCs: actor channel + source repo (kit-side, every artifact)
        if hitAny(data, "https://t.me/kryyaasoft") {
                rep.AddIoc("https://t.me/kryyaasoft")
        }
        if hitAny(data, "https://github.com/kryyyaaaa/peredoz-stealer") {
                rep.AddIoc("https://github.com/kryyyaaaa/peredoz-stealer")
        }
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "none",
                Notes:  "no encryption anywhere in stub or builder; loot archived with plain ZipFile.Open",
        })

        fmt.Printf("[Peredoz] identified=true variant=%s usStrings=%d botToken=%v adminId=%v crossChecks=%d\n",
                rep.Variant, usCount, botToken != "", adminID != "", len(crossHits))
        return rep.EmitChecked()
}

// scanUSStrings pulls BotToken / AdminId + cross-check literals from #US.
func scanUSStrings(strs []grabberkit.USString) (botToken, adminID string, cross []string) {
        for _, s := range strs {
                t := s.Text
                for _, c := range crossChecks {
                        if strings.Contains(t, c) && !containsStr(cross, c) {
                                cross = append(cross, c)
                        }
                }
                if botToken == "" && tokRe.MatchString(t) && grabberkit.IsTelegramToken(t) {
                        botToken = t
                        continue
                }
                if adminID == "" && idRe.MatchString(t) && grabberkit.IsTelegramChatID(t) && !strings.Contains(t, ":") {
                        adminID = t
                }
        }
        return
}

// scanWideFallback covers single-file bundles (raw UTF-16 literals in the
// bundle) when metadata parsing failed.
func scanWideFallback(data []byte, cross []string) (botToken, adminID string, crossOut []string) {
        crossOut = cross
        for _, s := range grabberkit.WideStrings(data, 8) {
                for _, c := range crossChecks {
                        if strings.Contains(s, c) && !containsStr(crossOut, c) {
                                crossOut = append(crossOut, c)
                        }
                }
                if botToken == "" && tokRe.MatchString(s) && grabberkit.IsTelegramToken(s) {
                        botToken = s
                        continue
                }
        }
        if botToken != "" {
                for _, s := range grabberkit.WideStrings(data, 6) {
                        if adminID == "" && idRe.MatchString(s) && grabberkit.IsTelegramChatID(s) {
                                adminID = s
                        }
                }
        }
        return
}

func isSourceLike(data []byte) bool {
        return bytes.Contains(data, []byte("using System")) || bytes.Contains(data, []byte("class Program"))
}

func containsStr(list []string, s string) bool {
        for _, x := range list {
                if x == s {
                        return true
                }
        }
        return false
}

func hitAny(data []byte, s string) bool {
        return bytes.Contains(data, []byte(s)) || len(grabberkit.FindWide(data, s)) > 0
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
