// ItroublvetscExtractor — KillStealers family extractor for the
// ItroublveTSC "Token Browser Password Stealer Creator" kit (v5/v6
// generations; #US ldstr webhook + batch-template + JSON-flag config
// archetype).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = sample
// path, [Itroublvetsc] progress lines, Itroublvetsc_extractor_output.json +
// KSEXTRACT:JSONFILE marker, exit 0 unless operationally broken.
//
// Config storage (from the v0.3 analysis, work/analysis/itroublvetsc):
//   * v6 built stub: webhook = plain ldstr in the #US heap (builder text-
//     patches `string license;` -> `string license = @"<WEBHOOK>";`, passed
//     as argv to the dropped RtkBtManServ.exe; ConfuserEx runs without
//     constants protection). Feature flags = 'Binaries/config' JSON
//     {cam, files, shutdown, restart, rd} embedded as a managed resource.
//   * v5: webhook = the literal word `Webhook` (3x) in the generated batch
//     copied from TokenStealer.bin (curl POST lines + O.open('POST',...)).
//     The dropper 'Token Stealer.exe' carries AVOID-ME GitHub download URLs
//     as #US literals; GetToken.bin is the sendhookfile stub template.
// No crypto anywhere in the config chain.
//
// Identification only via family-specific markers (RtkBtManServ,
// Token-Browser-Password-Stealer-Creator, ItroublveTSC, itroublvehacker,
// whysosad, sendhookfile, finalres.vbs, Digitallity/Digitallify,
// discord_voice\index.js trio); generic NirSoft/GeoIP/curl strings are
// weight-1 supporting markers only.
//
// Static byte-level parsing only; the sample is never executed.
package main

import (
        "bytes"
        "encoding/json"
        "fmt"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "Itroublvetsc"
)

var (
        webhookRe = regexp.MustCompile(`https?://(?:discord|discordapp)\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{20,}`)
        avoidMeRe = regexp.MustCompile(`https?://(?:raw\.githubusercontent\.com|github\.com)/Itroublve/[^\s"'<>]{10,}`)
        configJSONRe = regexp.MustCompile(`\{[^{}]*"cam"\s*:\s*(?:true|false)[^{}]*\}`)
)

// anchors: value -> weight. Family-specific per anchors.json.
var anchors = []struct {
        val    string
        weight int
}{
        {"RtkBtManServ", 3},
        {"Token-Browser-Password-Stealer-Creator", 3},
        {"ItroublveTSC", 3},
        {"itroublvehacker", 3},
        {"whysosad", 2},
        {"sendhookfile", 2},
        {"finalres.vbs", 2},
        {"Digitallity", 2},
        {"Digitallify", 2},
        {`discord_voice\index.js`, 2},
        {"12:03:33:4A:04:AF", 2},
        {"finalresbatch", 2},
        {"WebBrowserPassView", 1},
        {"myexternalip.com", 1},
        {"curl.exe", 1},
}

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[Itroublvetsc] usage: itroublvetscextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[Itroublvetsc] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[Itroublvetsc] analyzing %s (%d bytes)\n", path, len(data))

        // ---- identification (family markers, ascii or UTF-16LE anywhere) ----
        score := 0
        var found []string
        for _, a := range anchors {
                if bytes.Contains(data, []byte(a.val)) || len(grabberkit.FindWide(data, a.val)) > 0 {
                        score += a.weight
                        found = append(found, a.val)
                }
        }
        if score < 3 {
                fmt.Printf("[Itroublvetsc] marker score %d < 3; not this family\n", score)
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[Itroublvetsc] identified via markers: %v (score=%d)\n", found, score)

        isPE := len(data) > 2 && data[0] == 'M' && data[1] == 'Z'
        generation := detectGeneration(found)
        rep.Config["generation"] = generation
        fmt.Printf("[Itroublvetsc] generation=%s\n", generation)

        fields := map[string]string{}
        if !isPE {
                // ---- batch / text channel (v5 TokenStealer.bin template or the
                // generated .bat; also handles leaked source drops) ----
                if m := webhookRe.FindString(string(data)); m != "" {
                        fields["webhook"] = m
                        rep.AddIoc(m)
                        fmt.Printf("[Itroublvetsc] batch webhook = %q\n", trunc(m, 80))
                        rep.Variant = "built_sample"
                        rep.ConfigNotes = "v5 batch artifact: operator webhook recovered from the curl POST / O.open('POST',...) lines"
                } else if strings.Contains(string(data), "Webhook") {
                        fields["webhook"] = "Webhook (placeholder, unbuilt template)"
                        rep.Variant = "unbuilt_stub"
                        rep.ConfigNotes = "v5 batch template: literal 'Webhook' placeholders intact (curl --data line + O.open('POST','Webhook',...))"
                } else {
                        rep.Variant = "text_artifact"
                        rep.ConfigNotes = "text artifact of the kit (no webhook slot in this file)"
                }
                if bytes.Contains(data, []byte("discord_voice\\index.js")) {
                        rep.Components = append(rep.Components,
                                grabberkit.Comp{Type: "injection", Detail: "Discord app-0.x discord_voice\\index.js injection (2020 path trio)"})
                }
                if bytes.Contains(data, []byte("myexternalip.com")) {
                        rep.AddIoc("https://myexternalip.com/raw")
                }
                if bytes.Contains(data, []byte("WebBrowserPassView")) {
                        rep.Components = append(rep.Components,
                                grabberkit.Comp{Type: "tool", Detail: "NirSoft WebBrowserPassView staged to C:/temp for browser-password harvest"})
                }
                rep.Config["fields"] = fields
                fmt.Printf("[Itroublvetsc] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
                return rep.EmitChecked()
        }

        // ---- PE channel ----
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[Itroublvetsc] %v\n", err)
                return rep.EmitChecked()
        }
        if !pe.IsDotNet() {
                fmt.Println("[Itroublvetsc] PE but not .NET; treating as native artifact")
                rep.Variant = "native_artifact"
                rep.Config["fields"] = fields
                return rep.EmitChecked()
        }
        meta, err := grabberkit.CLIMetadata(pe)
        if err != nil {
                fmt.Printf("[Itroublvetsc] %v\n", err)
                return rep.EmitChecked()
        }

        webhook := ""
        downloads := []string{}
        collect := func(text string) {
                for _, m := range webhookRe.FindAllString(text, 4) {
                        if webhook == "" {
                                webhook = m
                                fmt.Printf("[Itroublvetsc] webhook ldstr = %q\n", trunc(webhook, 80))
                        }
                }
                for _, m := range avoidMeRe.FindAllString(text, 8) {
                        if !seenIn(downloads, m) {
                                downloads = append(downloads, m)
                        }
                }
        }
        if us, ok := meta.Stream("#US"); ok {
                for _, s := range grabberkit.DualWalkUS(us) {
                        collect(s.Text)
                }
        }
        collect(string(data)) // raw ASCII layer
        if webhook != "" {
                fields["webhook"] = webhook
                rep.AddIoc(webhook)
        }
        for _, m := range downloads {
                rep.AddIoc(m)
        }

        // v5 dropper link placeholders (finalresbatch/sendhookfile/customexelink).
        for _, ph := range []string{"finalresbatch", "sendhookfile", "customexelink"} {
                if bytes.Contains(data, []byte(ph)) || len(grabberkit.FindWide(data, ph)) > 0 {
                        if _, ok := fields[ph]; !ok {
                                fields[ph] = "hosted-link placeholder (v5 dropper)"
                        }
                }
        }

        // v6 feature flags: 'Binaries/config' JSON — from the managed resource
        // table when parseable, else the raw image.
        flags := map[string]bool{}
        if t, terr := meta.T(); terr == nil {
                for _, r := range t.ManifestResources() {
                        if strings.Contains(strings.ToLower(r.Name), "config") {
                                if blob := t.ManagedResourceBlob(pe, r.Name); blob != nil && bytes.Contains(blob, []byte(`"cam"`)) {
                                        parseFlags(blob, &fields, &flags)
                                }
                        }
                }
        }
        if len(flags) == 0 {
                for _, m := range configJSONRe.FindAllString(string(data), 4) {
                        parseFlags([]byte(m), &fields, &flags)
                        break
                }
        }

        // ---- artifact classification ----
        switch {
        case bytes.Contains(data, []byte("ItroublveTSC")) && webhook == "":
                rep.Variant = "builder"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "builder", Detail: "ItroublveTSC builder (text-patches the stub source, msbuild + ConfuserEx CLI obfuscation of the output)"})
                rep.ConfigNotes = "builder artifact: config is injected into the generated stub (v6: string license = @\"webhook\"; v5: batch Webhook literal)"
        case webhook != "":
                rep.Variant = "built_sample"
                rep.ConfigNotes = "operator webhook recovered" + generationNote(generation, len(flags))
        case len(downloads) > 0:
                rep.Variant = "dropper"
                rep.ConfigNotes = "dropper artifact: downloads the v5 payload chain from the Itroublve repo (the webhook lives in the downloaded batch)"
        case len(fields) > 0 || len(flags) > 0:
                rep.Variant = "stub"
                rep.ConfigNotes = "kit stub artifact (template/dropper)" + generationNote(generation, len(flags))
        default:
                rep.Variant = "payload"
                rep.ConfigNotes = "kit payload artifact (webhook arrives as process argument)"
        }
        if bytes.Contains(data, []byte("RtkBtManServ")) {
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "payload", Detail: "RtkBtManServ.exe inner payload (Realtek BT service disguise; ConfuserEx koi/LZMA packed; receives webhook as argv)"})
        }
        if bytes.Contains(data, []byte("WebBrowserPassView")) || len(grabberkit.FindWide(data, "WebBrowserPassView")) > 0 {
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "tool", Detail: "NirSoft WebBrowserPassView staged to C:/temp"})
        }
        rep.Config["fields"] = fields
        if len(flags) > 0 {
                rep.Config["flags"] = flags
        }
        fmt.Printf("[Itroublvetsc] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
        return rep.EmitChecked()
}

func detectGeneration(found []string) string {
        has := func(v string) bool {
                for _, f := range found {
                        if f == v {
                                return true
                        }
                }
                return false
        }
        switch {
        case has("RtkBtManServ") || has("Digitallity") || has("Digitallify") || has("whysosad"):
                return "v6"
        case has("sendhookfile") || has("finalres.vbs") || has("finalresbatch") || has(`discord_voice\index.js`):
                return "v5"
        default:
                return "unknown"
        }
}

func generationNote(g string, flags int) string {
        n := ""
        switch g {
        case "v6":
                n = " (v6 generation"
                if flags > 0 {
                        n += ", feature flags recovered"
                }
                n += ")"
        case "v5":
                n = " (v5 generation)"
        }
        return n
}

func parseFlags(blob []byte, fields *map[string]string, flags *map[string]bool) {
        var raw map[string]any
        if err := json.Unmarshal(blob, &raw); err != nil {
                return
        }
        for _, k := range []string{"cam", "files", "shutdown", "restart", "rd"} {
                if v, ok := raw[k]; ok {
                        b, _ := v.(bool)
                        (*flags)[k] = b
                        (*fields)["flag_"+k] = fmt.Sprintf("%v", b)
                }
        }
        if len(*flags) > 0 {
                fmt.Printf("[Itroublvetsc] config flags = %v\n", *flags)
        }
}


func seenIn(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func trunc(s string, n int) string {
        if len(s) > n {
                return s[:n] + "..."
        }
        return s
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
