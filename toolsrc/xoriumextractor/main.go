// XoriumExtractor — KillStealers family extractor for the Xorium kit
// (CvMega/Intelix "Stealerv37" fork; .NET #US plaintext-literal config).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [Xorium] progress lines;
//      Xorium_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/xorium):
// the config is two plaintext string literals in the .NET #US heap —
// the TG bot token and the TG chat id. The builder-template binary
// (obj/Release/net48/stub.exe) carries fixed-width 60-char placeholder
// literals BOT_TOKEN_PLACEHOLDER_123456789012345678901234567890 /
// CHAT_ID_PLACEHOLDER_123456789012345678901234567890 designed for
// same-length in-place patching; the shipped Stealerv37.exe carries the
// live values 8411431993:AAEf... / 8042562351 with the chat id adjacent
// to the token in heap order. There is NO config crypto. Lineage-shared
// markers (cvls0, Intelix.*, CvMega, zalupa stealer, crashreport.txt +
// --run-once) are never used for identification — only the unique
// placeholder format / branding strings are (per anchors.json).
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

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "Xorium"
)

// Full 60-char placeholder literals — matched in full, never by prefix
// (the short prefix collides with visage's different placeholder format).
const (
        phToken60 = "BOT_TOKEN_PLACEHOLDER_123456789012345678901234567890"
        phChat60  = "CHAT_ID_PLACEHOLDER_123456789012345678901234567890"
)

const neverlietBanner = "Code by @neverliet cracked by @UnAssembler"

var tokenRe = regexp.MustCompile(`^\d{8,10}:[A-Za-z0-9_-]{30,45}$`)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[Xorium] usage: xoriumextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[Xorium] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[Xorium] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                analyzePE(rep, data)
                return rep.EmitChecked()
        }
        analyzeText(rep, data)
        return rep.EmitChecked()
}

func analyzePE(rep *grabberkit.Report, data []byte) {
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[Xorium] %v\n", err)
                return
        }
        if !pe.IsDotNet() {
                fmt.Println("[Xorium] not a .NET assembly; not this family")
                return
        }
        meta, err := grabberkit.CLIMetadata(pe)
        if err != nil {
                fmt.Printf("[Xorium] %v\n", err)
                return
        }
        us, ok := meta.Stream("#US")
        if !ok {
                fmt.Println("[Xorium] no #US heap; not this family")
                return
        }
        strs := grabberkit.DualWalkUS(us)
        fmt.Printf("[Xorium] #US heap: %d user strings\n", len(strs))

        // unique family markers (identification evidence)
        hasPhToken, hasPhChat, banner, push0 := false, false, false, false
        apiBase := false
        for _, s := range strs {
                switch s.Text {
                case phToken60:
                        hasPhToken = true
                case phChat60:
                        hasPhChat = true
                }
                if s.Text == neverlietBanner {
                        banner = true
                }
                if strings.Contains(s.Text, "push0push0") {
                        push0 = true
                }
                if strings.HasPrefix(s.Text, "https://api.telegram.org/bot") {
                        apiBase = true
                }
        }
        // the live operator token constant + branding strings anywhere in file
        liveTok := bytesContains(data, "8411431993:AAEfSmY06vKocYc98OuqgKAVox4ZvamireQ")
        neverlietTme := bytesContains(data, "t.me/neverliet_projects")

        fmt.Printf("[Xorium] ph_token=%v ph_chat=%v banner=%v push0=%v live_const=%v api=%v tme=%v\n",
                hasPhToken, hasPhChat, banner, push0, liveTok, apiBase, neverlietTme)

        // Identification gate: unique placeholder format / branding strings /
        // live token constant only (lineage markers never suffice).
        if !(hasPhToken || hasPhChat || banner || push0 || liveTok) {
                fmt.Println("[Xorium] no Xorium markers (lineage markers alone are not identification); not this family")
                return
        }
        rep.Identified = true

        fields := map[string]string{}
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "none (config)",
                Notes:  "token/chat are plaintext #US literals (in-place same-length patch design); lineage C2 channel uses repeating-key XOR 'cvls0' + base64 and single-byte XOR 0x42 for the registry plugin cache (HKLM\\SOFTWARE\\Google\\CrashReports)",
        })
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "Xorium stub (CvMega/Intelix Stealerv37 fork; TG sendDocument exfil)",
        })

        // token/chat extraction
        var tokenVal, chatVal string
        var chatCandidates []string
        tokenIdx := -1
        for i, s := range strs {
                if tokenRe.MatchString(s.Text) && grabberkit.IsTelegramToken(s.Text) {
                        if tokenVal == "" {
                                tokenVal = s.Text
                                tokenIdx = i
                        }
                }
                if grabberkit.IsTelegramChatID(s.Text) {
                        chatCandidates = append(chatCandidates, s.Text)
                }
        }
        // chat id = the 7-10 digit entry adjacent to the token in heap order
        if tokenIdx >= 0 && tokenIdx+1 < len(strs) && grabberkit.IsTelegramChatID(strs[tokenIdx+1].Text) {
                chatVal = strs[tokenIdx+1].Text
        } else if len(chatCandidates) > 0 {
                chatVal = chatCandidates[0]
        }

        switch {
        case hasPhToken || hasPhChat:
                rep.Variant = "unbuilt_stub"
                if hasPhToken {
                        fields["bot_token"] = phToken60
                }
                if hasPhChat {
                        fields["chat_id"] = phChat60
                }
                rep.ConfigNotes = "builder template: fixed-width 60-char #US placeholder literals intact (same-length in-place patch design; no metadata fixups needed)"
        default:
                rep.Variant = "built_sample"
                if tokenVal != "" {
                        fields["bot_token"] = tokenVal
                        rep.AddIoc(tokenVal)
                }
                if chatVal != "" {
                        fields["chat_id"] = chatVal
                        rep.AddIoc(chatVal)
                }
                if len(chatCandidates) > 1 && chatVal != "" {
                        rep.Config["chat_id_candidates"] = chatCandidates
                }
                if tokenVal != "" && apiBase {
                        rep.ConfigNotes = "live operator values recovered: TG token + adjacent chat id from the #US heap (api base literal cross-checked)"
                } else if tokenVal == "" {
                        rep.ConfigNotes = "identified family sample without a live token literal (token may be split/obfuscated); placeholders not present either"
                }
        }

        // branding / actor IOCs
        if banner {
                rep.AddIoc(neverlietBanner)
                rep.Config["banner"] = neverlietBanner
        }
        if neverlietTme {
                rep.AddIoc("https://t.me/neverliet_projects")
        }
        if push0 {
                rep.AddIoc("https://t.me/push0push0 (corpus re-brander)")
        }
        if liveTok && tokenVal != "8411431993:AAEfSmY06vKocYc98OuqgKAVox4ZvamireQ" {
                // the known shipped-operator token constant (threat-intel value)
                fields["known_operator_token"] = "8411431993:AAEfSmY06vKocYc98OuqgKAVox4ZvamireQ"
                rep.AddIoc("8411431993:AAEfSmY06vKocYc98OuqgKAVox4ZvamireQ")
        }
        if bytesContains(data, "--run-once") {
                rep.Config["run_once_marker"] = "crashreport.txt"
        }
        rep.Config["fields"] = fields
        fmt.Printf("[Xorium] identified=true variant=%s token=%v chat=%v iocs=%d\n",
                rep.Variant, tokenVal != "", chatVal != "", countIocs(rep.Iocs))
}

// analyzeText handles the corpus source form (CvMega/Plugin.cs etc.).
func analyzeText(rep *grabberkit.Report, data []byte) {
        if !grabberkit.IsMostlyPrintable(data) {
                fmt.Println("[Xorium] not a PE and not printable text; not this family")
                return
        }
        txt := string(data)
        push0 := strings.Contains(txt, "push0push0")
        aoName := strings.Contains(txt, "aoStealerv35_c6")
        banner := strings.Contains(txt, neverlietBanner)
        fmt.Printf("[Xorium] text: push0=%v aoproj=%v banner=%v\n", push0, aoName, banner)
        if !(push0 || aoName || banner) {
                fmt.Println("[Xorium] no Xorium markers in text; not this family")
                return
        }
        rep.Identified = true
        rep.Variant = "source"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "Xorium stub source (CvMega/Plugin.cs form; operator edits botToken/chatId literals)",
        })
        fields := map[string]string{}
        if strings.Contains(txt, `"bot token"`) {
                fields["bot_token"] = "bot token"
        }
        if strings.Contains(txt, `"chat id"`) {
                fields["chat_id"] = "chat id"
        }
        rep.Config["fields"] = fields
        rep.ConfigNotes = "source form: botToken='bot token' / chatId='chat id' plaintext placeholders (the shipped binaries use the 60-char in-place-patchable literals)"
        if push0 {
                rep.AddIoc("https://t.me/push0push0 (corpus re-brander)")
        }
        fmt.Printf("[Xorium] identified=true variant=%s\n", rep.Variant)
}

func bytesContains(hay []byte, needle string) bool {
        return bytes.Contains(hay, []byte(needle)) || bytes.Contains(hay, utf16Of(needle))
}

func utf16Of(s string) []byte {
        var out []byte
        for _, r := range s {
                out = append(out, byte(r), byte(r>>8))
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
