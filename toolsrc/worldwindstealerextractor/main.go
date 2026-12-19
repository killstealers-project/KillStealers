// WorldwindstealerExtractor — KillStealers family extractor for the
// WorldWind Stealer kit (.NET #US placeholder archetype, two generations).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [WorldWindStealer] progress
//      lines; WorldWindStealer_extractor_output.json written to the CWD and
//      announced with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion
//      (even when the sample is not this family); non-zero only for
//      operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/worldwind-stealer):
// the victim stub's config is a placeholder block in the .NET #US heap that
// the builder substitutes textually.
//
//      v3.1.1 Stub.exe: %TelegramToken% %TelegramChatID% %Key% + the
//        AsyncRAT-style set %Hosts% %Ports% %Version% %Install% %Folder%
//        %File% %MTX% %Certificate% %Serversignature% %Anti% %Pastebin%
//        %BDOS% %Delay% %Group% (offsets byte-verified in the template).
//      v0.3 stub.dll (StormKitty fork): %AppData% placeholder + the hardcoded
//        gate URL https://pastebin.com/raw/7B75u64B; telegram token chosen at
//        build.
//
// In shipped builds the placeholders are replaced, so identification also
// accepts the unique family constants: WorldWindClient type name, the
// pastebin gate URL, the hardcoded template bot token
// 1119746739:AAGMhvpUjXI4CzIfizRC--VXilxnkJlhaf8 in the /send URL, author
// credits (zxc4we, @FlatLineStealer, @CashOutGangTalk, @X_Splinter) and
// the builder coupling path Stub\Stub.exe. AsyncRAT-lineage placeholders
// (%MTX% etc.) alone are NEVER sufficient for identification.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "bytes"
        "fmt"
        "os"
        "regexp"
        "strings"
        "unicode/utf16"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "WorldWindStealer"
)

// v3.1.1 placeholder block (template slot -> config field).
var wwPlaceholders = map[string]string{
        "%TelegramToken%":   "telegram_bot_token",
        "%TelegramChatID%": "telegram_chat_id",
        "%Key%":            "key",
        "%Hosts%":          "hosts",
        "%Ports%":          "ports",
        "%Version%":        "version",
        "%Install%":        "install",
        "%Folder%":         "folder",
        "%File%":           "file",
        "%MTX%":            "mutex",
        "%Certificate%":    "certificate",
        "%Serversignature%": "serversignature",
        "%Anti%":           "anti",
        "%Pastebin%":       "pastebin",
        "%BDOS%":           "bdos",
        "%Delay%":          "delay",
        "%Group%":          "group",
        "%AppData%":        "appdata", // v0.3
}

const wwGateURL = "https://pastebin.com/raw/7B75u64B"

var phRe = regexp.MustCompile(`^%[A-Za-z][A-Za-z0-9_]*%$`)
var botURLTokenRe = regexp.MustCompile(`bot(\d{8,10}:[A-Za-z0-9_-]{30,45})`)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[WorldWindStealer] usage: worldwindstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[WorldWindStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[WorldWindStealer] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
                fmt.Println("[WorldWindStealer] not a PE file; nothing to do")
                return rep.EmitChecked()
        }
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[WorldWindStealer] %v\n", err)
                return rep.EmitChecked()
        }
        if !pe.IsDotNet() {
                fmt.Println("[WorldWindStealer] not a .NET assembly (WorldWind stubs/builders are managed); not this family")
                return rep.EmitChecked()
        }
        meta, err := grabberkit.CLIMetadata(pe)
        if err != nil {
                fmt.Printf("[WorldWindStealer] %v\n", err)
                return rep.EmitChecked()
        }

        // #US walk (built samples carry values in the same slots).
        var strs []grabberkit.USString
        if us, ok := meta.Stream("#US"); ok {
                strs = grabberkit.DualWalkUS(us)
        }
        fmt.Printf("[WorldWindStealer] #US heap: %d user strings\n", len(strs))

        placeholders := map[string]bool{}
        for _, s := range strs {
                if phRe.MatchString(s.Text) {
                        placeholders[s.Text] = true
                }
        }
        phTG := placeholders["%TelegramToken%"] && placeholders["%TelegramChatID%"]
        phAD := placeholders["%AppData%"]

        // unique family constants (identification evidence).
        wwc := meta.StringsHeapSubstring("WorldWindClient")
        gate := containsAnyEnc(data, wwGateURL)
        zxc := containsAnyEnc(data, "zxc4we")
        stubPath := containsAnyEnc(data, `Stub\Stub.exe`)
        flatline := containsAnyEnc(data, "@FlatLineStealer")
        cashout := containsAnyEnc(data, "@CashOutGangTalk")
        splinter := containsAnyEnc(data, "@X_Splinter")
        stormkitty := containsAnyEnc(data, "LimerBoy/StormKitty")
        bwp := meta.StringsHeapSubstring("Builder_WorldWind_Pro") || containsAnyEnc(data, "Builder WorldWind Pro")

        // tokens embedded in telegram API URLs (template constant or built value)
        var tgTokens []string
        for _, s := range strs {
                if strings.Contains(s.Text, "api.telegram.org/bot") {
                        for _, m := range botURLTokenRe.FindAllStringSubmatch(s.Text, -1) {
                                tgTokens = append(tgTokens, m[1])
                        }
                }
        }

        fmt.Printf("[WorldWindStealer] phTG=%v phAD=%v wwc=%v gate=%v zxc=%v stubpath=%v bwp=%v handles=%v stormkitty=%v tokens=%d\n",
                phTG, phAD, wwc, gate, zxc, stubPath, bwp, flatline||cashout||splinter, stormkitty, len(tgTokens))

        // Identification gate (family-specific markers only; AsyncRAT-shared
        // placeholders never suffice).
        w2 := 0
        for _, b := range []bool{zxc, stubPath, flatline, cashout, splinter, bwp} {
                if b {
                        w2++
                }
        }
        identified := phTG || wwc || gate || bwp || w2 >= 2 || (w2 >= 1 && stormkitty) || (phAD && w2 >= 1)
        if !identified {
                fmt.Println("[WorldWindStealer] no WorldWind markers; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true

        fields := map[string]string{}
        switch {
        case gate && (phAD || wwc || splinter):
                // v0.3 StormKitty-fork stub
                rep.Variant = "unbuilt_stub"
                if phAD {
                        fields["appdata"] = "%AppData%"
                }
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:    "stub",
                        Version: "v0.3",
                        Detail:  "WorldWind v0.3 StormKitty-fork stub (%AppData% placeholder + pastebin gate)",
                })
                rep.ConfigNotes = "v0.3 stub: %AppData% placeholder slot + hardcoded pastebin gate; the builder substitutes the token/AppData values"
        case zxc && (stubPath || bwp):
                // manager/builder (v3.1.1 manager or v0.3 builder)
                rep.Variant = "builder"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "builder",
                        Detail: "WorldWind builder/manager (dnlib stub patcher; builder coupling 'Stub\\Stub.exe')",
                })
                if len(placeholders) > 0 {
                        for p := range placeholders {
                                if n := wwPlaceholders[p]; n != "" {
                                        fields[n] = p
                                }
                        }
                        rep.Config["placeholder_fields"] = sortedKeys(placeholders)
                }
                rep.ConfigNotes = "builder-side artifact; embedded stub template placeholder block present"
        case phTG:
                // v3.1.1 stub template
                rep.Variant = "unbuilt_stub"
                for p := range placeholders {
                        if n := wwPlaceholders[p]; n != "" {
                                fields[n] = p
                        }
                }
                rep.Config["placeholder_fields"] = sortedKeys(placeholders)
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:    "stub",
                        Version: "v3.1.1",
                        Detail:  "WorldWind v3.1.1 AsyncRAT-style stub template (telegram + AsyncRAT placeholder block intact)",
                })
                rep.ConfigNotes = "unbuilt stub: %...% placeholder literals intact in the #US heap; the builder substitutes them with operator values"
        case bwp || (zxc && !phTG):
                // v0.3 builder ("Builder WorldWind Pro" identity) or a builder-side
                // binary without an embedded stub template
                rep.Variant = "builder"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:    "builder",
                        Version: "v0.3",
                        Detail:  "WorldWind v0.3 builder (Builder WorldWind Pro; patches stub.dll)",
                })
                rep.ConfigNotes = "builder-side artifact (Builder WorldWind Pro identity); no victim stub config vector"
        default:
                rep.Variant = "built_sample"
                collectBuiltValues(rep, fields, strs)
                rep.ConfigNotes = "built sample: operator values recovered from the #US heap placeholder slots"
        }

        // IOCs: hardcoded template tokens, pastebin gate, actor handles.
        for _, t := range tgTokens {
                rep.AddIoc(t)
                fields["telegram_bot_token"] = t
        }
        if gate {
                rep.AddIoc(wwGateURL)
                fields["pastebin_gate"] = wwGateURL
        }
        for _, h := range []struct {
                v string
                b bool
        }{
                {"@FlatLineStealer", flatline}, {"@CashOutGangTalk", cashout}, {"@X_Splinter", splinter},
        } {
                if h.b {
                        rep.AddIoc(h.v + " (actor handle)")
                }
        }
        if zxc {
                rep.AddIoc("zxc4we (author)")
        }

        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "AES-GCM (BCrypt) + DPAPI (Chromium v80+ credentials); RijndaelManaged/Aes256 helper",
                Notes:  "standard credential recovery; %Key% slot semantics not decompiled (likely stub<->manager link key)",
        })
        rep.Config["fields"] = fields
        fmt.Printf("[WorldWindStealer] identified=true variant=%s placeholders=%d iocs=%d\n",
                rep.Variant, len(placeholders), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// collectBuiltValues recovers operator values from a built v3.1.1 stub:
// telegram token/chat id shapes, URLs (hosts/pastebin/gate), wallet/pool
// strings. Slot-exact mapping is impossible after replacement; values are
// classified by shape (per analysis §5).
func collectBuiltValues(rep *grabberkit.Report, fields map[string]string, strs []grabberkit.USString) {
        for _, s := range strs {
                v := s.Text
                switch {
                case grabberkit.IsTelegramToken(v):
                        fields["telegram_bot_token"] = v
                        rep.AddIoc(v)
                case grabberkit.IsTelegramChatID(v):
                        fields["telegram_chat_id"] = v
                        rep.AddIoc(v)
                case grabberkit.IsHTTPURL(v):
                        switch {
                        case strings.Contains(v, "pastebin.com"):
                                fields["pastebin_gate"] = v
                        case strings.Contains(v, "api.telegram.org"):
                                // generic telegram API constants, not operator config
                        case strings.Contains(v, "github.com"):
                                // lineage/runtime download constants, not operator config
                        default:
                                fields["hosts"] = v
                        }
                        rep.AddIoc(v)
                case strings.HasPrefix(v, "stratum"):
                        fields["pool"] = v
                        rep.AddIoc(v)
                case len(v) == 95 && (v[0] == '4' || v[0] == '8'):
                        fields["wallet"] = v
                        rep.AddIoc(v)
                }
        }
}

// containsAnyEnc reports whether s occurs as ASCII or UTF-16LE in data.
func containsAnyEnc(data []byte, s string) bool {
        if bytes.Contains(data, []byte(s)) {
                return true
        }
        enc := utf16.Encode([]rune(s))
        needle := make([]byte, len(enc)*2)
        for i, r := range enc {
                needle[i*2] = byte(r)
                needle[i*2+1] = byte(r >> 8)
        }
        return bytes.Contains(data, needle)
}

func sortedKeys(m map[string]bool) []string {
        var out []string
        for k := range m {
                out = append(out, k)
        }
        for i := 0; i < len(out); i++ {
                for j := i + 1; j < len(out); j++ {
                        if out[j] < out[i] {
                                out[i], out[j] = out[j], out[i]
                        }
                }
        }
        return out
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
