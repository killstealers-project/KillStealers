// KievExtractor — KillStealers family extractor for the Kiev Stealer
// cracked kit (TROONIUM88 distribution): .NET stub template og.exe +
// dnlib-based patcher GUI.
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [Kiev] progress lines;
//      Kiev_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from work/analysis/kiev-stealer): the stub og.exe keeps
// its two operator values as UTF-16LE ldstr literals in the #US heap,
// assigned in Init() via stsfld:
//
//      CHAT_ID   = "LOLREPLACEMETOO"  (#US offset 1,  file 0x26136)
//      BOT_TOKEN = "REPLACEMELOLXDD"  (#US offset 0x21, file 0x26156)
//
// The shipped PatcherGUI.dll (dnlib patcher, window "Kiev Patcher",
// credit "!Crack By TROONIUM88") replaces the two placeholders and writes
// built.exe. Placeholders intact => unpatched template (no live IOC);
// replaced => scan the #US heap for a Telegram bot token + numeric chat
// id exactly where the placeholders sat. The sample is parsed statically,
// never executed. No network. No writes outside the CWD JSON artifact.
package main

import (
        "fmt"
        "os"
        "regexp"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "Kiev"
)

// Family-specific markers (analysis anchors, weight>=2, corpus-FP-clean).
const (
        phChatID   = "LOLREPLACEMETOO" // CHAT_ID placeholder
        phBotToken = "REPLACEMELOLXDD" // BOT_TOKEN placeholder
        patchTitle = "Kiev Patcher"    // patcher window title
        patchCrack = "!Crack By TROONIUM88"
        lootPrefix = "__________GO-DESTORY-KIEV_________"
        stubNS     = "IRoveroll" // obfuscated stub root namespace (#Strings)
)

// chat-id literal shape (decimal, optional sign, no leading zeros — a
// Telegram chat id replaces the LOLREPLACEMETOO placeholder verbatim).
var chatIDRe = regexp.MustCompile(`^-?(0|[1-9]\d{4,14})$`)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[Kiev] usage: kievstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[Kiev] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[Kiev] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
                fmt.Println("[Kiev] not a PE file; nothing to do")
                return rep.EmitChecked()
        }
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[Kiev] %v\n", err)
                return rep.EmitChecked()
        }
        if !pe.IsDotNet() {
                fmt.Println("[Kiev] not a .NET assembly (native bootstrap or unrelated); not this family")
                return rep.EmitChecked()
        }
        meta, err := grabberkit.CLIMetadata(pe)
        if err != nil {
                fmt.Printf("[Kiev] %v\n", err)
                return rep.EmitChecked()
        }

        // Identification gate: family-specific markers only. The PatcherGUI
        // component carries its own markers; the stub carries IRoveroll
        // namespaces / placeholders / the loot zip prefix.
        hasWide := func(s string) bool { return len(grabberkit.FindWide(data, s)) > 0 }
        patcher := hasWide(patchTitle) || hasWide(patchCrack)
        stub := meta.StringsHeapSubstring(stubNS) || hasWide(lootPrefix) ||
                hasWide(phChatID) || hasWide(phBotToken)
        if !patcher && !stub {
                fmt.Println("[Kiev] no Kiev markers (IRoveroll / placeholders / Kiev Patcher); not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true

        us, ok := meta.Stream("#US")
        if !ok {
                rep.ConfigNotes = "no #US heap"
                return rep.EmitChecked()
        }
        strs := grabberkit.DualWalkUS(us)
        fmt.Printf("[Kiev] #US heap: %d user strings\n", len(strs))

        fields := map[string]string{}
        var placeholders []string
        tokens, chats := 0, 0
        for _, s := range strs {
                t := s.Text
                switch {
                case t == phChatID || t == phBotToken:
                        placeholders = append(placeholders, t)
                case grabberkit.IsTelegramToken(t):
                        tokens++
                        rep.AddIoc(t)
                        if fields["telegram_bot_token"] == "" {
                                fields["telegram_bot_token"] = t
                        }
                case chatIDRe.MatchString(t) && grabberkit.IsTelegramChatID(t):
                        chats++
                        rep.AddIoc(t)
                        if fields["telegram_chat_id"] == "" {
                                fields["telegram_chat_id"] = t
                        }
                }
        }

        switch {
        case patcher:
                rep.Variant = "builder"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "builder", Detail: "Kiev Patcher (dnlib string swap; credit !Crack By TROONIUM88)"},
                        grabberkit.Comp{Type: "stub", Detail: "patches og.exe placeholders -> built.exe"})
                if len(placeholders) > 0 {
                        // the patcher keeps the placeholder literals it hunts for
                        fields["telegram_chat_id_slot"] = phChatID
                        fields["telegram_bot_token_slot"] = phBotToken
                        rep.ConfigNotes = "builder: reads og.exe, replaces LOLREPLACEMETOO (chat id) and REPLACEMELOLXDD (bot token), writes built.exe (dnlib)"
                } else {
                        rep.ConfigNotes = "builder (Kiev Patcher): placeholder literals not present in this build"
                }
        case len(placeholders) > 0:
                rep.Variant = "unbuilt_stub"
                for _, p := range placeholders {
                        if p == phChatID {
                                fields["telegram_chat_id"] = p
                        } else {
                                fields["telegram_bot_token"] = p
                        }
                }
                rep.ConfigNotes = "unpatched template: CHAT_ID/BOT_TOKEN placeholders intact in the #US heap; the patcher replaces them with operator values"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "stub", Detail: "og.exe template (IRoveroll.* namespaces, Telegram exfil, ZipArchiveMemory loot)"})
        default:
                rep.Variant = "built_sample"
                rep.ConfigNotes = "built sample: operator token/chat-id literals sit in the #US heap where the placeholders were"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "stub", Detail: "patched Kiev stub (IRoveroll.* namespaces)"})
        }
        if meta.StringsHeapSubstring(stubNS) {
                rep.Components = append(rep.Components, grabberkit.Comp{Type: "attribution",
                        Detail: "IRoveroll.* obfuscated namespaces (survives every build)"})
        }
        if hasWide(lootPrefix) {
                rep.Components = append(rep.Components, grabberkit.Comp{Type: "marker",
                        Detail: "loot zip entry prefix __________GO-DESTORY-KIEV_________"})
        }
        if len(placeholders) > 0 {
                rep.Config["placeholder_fields"] = placeholders
        }
        rep.Config["fields"] = fields
        fmt.Printf("[Kiev] identified=true variant=%s placeholders=%d tokens=%d chats=%d\n",
                rep.Variant, len(placeholders), tokens, chats)
        return rep.EmitChecked()
}
