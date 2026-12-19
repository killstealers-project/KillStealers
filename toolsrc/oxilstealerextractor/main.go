// OxilStealerExtractor — KillStealers family extractor for the OXIL
// Stealer kit (benzoXdev/oxil; open-source Go Discord-oriented stealer,
// French comments, Python/Tkinter builder that regex-patches main.go and
// recompiles with `go build -ldflags "-s -w"`).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [OxilStealer] progress lines;
//      OxilStealer_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/oxil-stealer):
// the whole config is a Go map literal in main.go:32-47
//
//      CONFIG := map[string]interface{}{
//          "webhook": "",
//          "cryptos": map[string]string{
//              "BTC": "", "BCH": "", "ETH": "", "XMR": "", "LTC": "",
//              "XCH": "", "XLM": "", "TRX": "", "ADA": "", "DASH": "",
//              "DOGE": "" } }
//
// builder.py modify_main_go regex-patches `("webhook"):\s*"[^"]*"` (and
// each ticker) with the operator values and toggles modules by commenting
// `go <module>.Run()` lines. In a shipped Go binary the values are
// PLAINTEXT string literals in .rodata/.noptrdata (survive `-s -w`), and
// the module import paths survive in the pclntab. NO config crypto.
//
// Identification needs the family-specific anchors (anchors.json
// weight-3 set): "oxil - made by benzoXdev" (embed footer string in every
// build), the i.ibb.co avatar URL, and the `github.com/benzoXdev/oxil/`
// module-path prefix. Weight-2 corroborators: "Too many friends/servers
// to display.", the Mimar5513R injection URL, is.gd links, author
// avatar URL. The Mimar5513R raw URL is shared public infra and never
// identifies alone.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "fmt"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "OxilStealer"
)

type anchor struct {
        val    string
        weight int
        uniq   bool
}

// Identification anchors from work/analysis/oxil-stealer/anchors.json.
var anchors = []anchor{
        {"oxil - made by benzoXdev", 3, true},                          // webhook embed footer (every build)
        {"https://i.ibb.co/GFZ2tHJ/shakabaiano-1674282487.jpg", 3, true}, // webhook avatar
        {"github.com/benzoXdev/oxil", 3, true},                        // module path (pclntab, survives -s -w)
        {"Too many friends to display.", 2, true},                      // token-count embed text
        {"Too many servers to display.", 2, true},                     // server-count embed text
        {"https://is.gd/pSMzx0", 2, true},                             // wallet-injection shortlink
        {"https://is.gd/mRarbS", 2, true},                             // wallet-injection shortlink
        {"https://avatars.githubusercontent.com/u/145487845", 2, true}, // author GitHub avatar
        {"https://raw.githubusercontent.com/Mimar5513R/discord-injection/refs/heads/main/injection.js", 2, false}, // shared public infra
}

// clipperTickers is the documented cryptos map key set (main.go:35-45).
var clipperTickers = []string{"BTC", "BCH", "ETH", "XMR", "LTC", "XCH", "XLM", "TRX", "ADA", "DASH", "DOGE"}

// Kit IOC constants (analysis §7).
var kitIocConsts = []string{
        "https://raw.githubusercontent.com/Mimar5513R/discord-injection/refs/heads/main/injection.js",
        "https://is.gd/pSMzx0",
        "https://is.gd/mRarbS",
        "https://i.ibb.co/GFZ2tHJ/shakabaiano-1674282487.jpg",
        "https://avatars.githubusercontent.com/u/145487845?v=4",
        "https://api.gofile.io",
        "https://api.ipify.org",
}

var (
        webhookRe = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/[A-Za-z0-9_-]{20,}`)
        moduleRe  = regexp.MustCompile(`github\.com/benzoXdev/oxil/modules/([a-z]+)`)
        ethRe     = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)
        // Source-form CONFIG map literal slots (builder.py modify_main_go sites).
        srcWebhookRe = regexp.MustCompile(`(?m)"webhook"\s*:\s*"([^"]*)"`)
        srcTickerRe  = regexp.MustCompile(`(?m)"([A-Z]{2,4})"\s*:\s*"([^"]*)"`)
        srcActiveRe  = regexp.MustCompile(`(?m)^\s*go\s+([a-z]+)\.Run\(\)`)
        srcDisabledRe = regexp.MustCompile(`(?m)^\s*//\s*go\s+([a-z]+)\.Run\(\)`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[OxilStealer] usage: oxilstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[OxilStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[OxilStealer] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                // Go binaries: config = plaintext literals in .rodata/.noptrdata and
                // module paths in pclntab; a whole-file string scan covers both (a
                // section-level parse adds nothing the scan misses).
                return handleBinary(data, rep)
        }
        return handleSource(data, rep)
}

// scoreAnchors scans candidate strings for the anchor set.
func scoreAnchors(cands []string) (int, []string) {
        score := 0
        var hits []string
        seen := map[string]bool{}
        for _, a := range anchors {
                for _, c := range cands {
                        if strings.Contains(c, a.val) && !seen[a.val] {
                                seen[a.val] = true
                                hits = append(hits, a.val)
                                score += a.weight
                                break
                        }
                }
        }
        return score, hits
}

// identified requires at least one weight-3 family-exclusive anchor
// (footer string / avatar URL / module-path prefix).
func identified(score int, hits []string) bool {
        if score < 3 {
                return false
        }
        for _, a := range anchors {
                if a.uniq && a.weight >= 3 {
                        for _, h := range hits {
                                if h == a.val {
                                        return true
                                }
                        }
                }
        }
        return false
}

// -------------------------------------------------------- binary (Go PE) --

func handleBinary(data []byte, rep *grabberkit.Report) error {
        // minLen 3 so the 3-char clipper ticker keys are kept as strings.
        strs := grabberkit.ASCIIStrings(data, 3)
        score, hits := scoreAnchors(strs)
        if !identified(score, hits) {
                if len(hits) > 0 {
                        fmt.Printf("[OxilStealer] only weak/shared markers (%s); below the anchor gate; not identified\n", strings.Join(hits, ","))
                } else {
                        fmt.Println("[OxilStealer] PE file without OXIL Stealer anchors; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[OxilStealer] identified Go binary via %s (score %d)\n", strings.Join(hits, ","), score)
        rep.Variant = "built_sample"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "OXIL Stealer Go build (CONFIG map literal values as plaintext rodata literals; benzoXdev/oxil module paths in pclntab)"})

        fields := map[string]string{}
        seenIoc := map[string]bool{}

        // The webhook literal (exfiltration target).
        webhooks := uniqueWebhooks(strs)
        for _, w := range webhooks {
                if fields["webhook"] == "" {
                        fields["webhook"] = w
                }
                if !seenIoc[w] {
                        seenIoc[w] = true
                        rep.AddIoc(w)
                }
        }

        // Clipper set: ticker keys adjacent to wallet-looking literals.
        clipper := tickerAdjacentWallets(strs)
        for t, addr := range clipper {
                fields["cryptos."+t] = addr
                rep.AddIoc(addr)
        }

        // Module inventory from pclntab import paths (survives -s -w).
        modSet := map[string]bool{}
        for _, m := range moduleRe.FindAllStringSubmatch(string(data), -1) {
                modSet[m[1]] = true
        }
        if len(modSet) > 0 {
                var mods []string
                for m := range modSet {
                        mods = append(mods, m)
                }
                sortStrings(mods)
                rep.Config["modules"] = mods
        }

        // Kit IOC constants.
        for _, ioc := range kitIocConsts {
                for _, s := range strs {
                        if strings.Contains(s, ioc) {
                                if !seenIoc[ioc] {
                                        seenIoc[ioc] = true
                                        rep.AddIoc(ioc)
                                }
                                break
                        }
                }
        }
        rep.Config["fields"] = fields
        switch {
        case fields["webhook"] != "":
                rep.ConfigNotes = "built sample: webhook + 11-ticker clipper set recovered as plaintext Go literals (no crypto; values empty in the unbuilt template)"
        default:
                rep.ConfigNotes = "identified build without a webhook literal (unbuilt template: CONFIG values compile to empty strings); anchors + module paths recovered"
        }
        fmt.Printf("[OxilStealer] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// tickerAdjacentWallets pairs the 11 documented cryptos map keys with
// wallet-looking literals adjacent in the rodata string layout (the Go
// compiler emits map keys and values contiguously; the closest literal
// wins so neighboring pairs don't cross-pair).
func tickerAdjacentWallets(strs []string) map[string]string {
        out := map[string]string{}
        for i, s := range strs {
                ticker := ""
                for _, t := range clipperTickers {
                        if s == t {
                                ticker = t
                                break
                        }
                }
                if ticker == "" || out[ticker] != "" {
                        continue
                }
                for dist := 1; dist <= 3; dist++ {
                        for _, j := range []int{i + dist, i - dist} {
                                if j < 0 || j >= len(strs) || strs[j] == ticker {
                                        continue
                                }
                                if looksLikeWallet(strs[j]) {
                                        out[ticker] = strs[j]
                                        break
                                }
                        }
                        if out[ticker] != "" {
                                break
                        }
                }
        }
        return out
}

// looksLikeWallet: base58-charset body of 26..110 chars or an 0x+40hex
// Ethereum address (the documented clipper targets).
const b58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func looksLikeWallet(s string) bool {
        if ethRe.MatchString(s) {
                return true
        }
        if len(s) < 26 || len(s) > 110 {
                return false
        }
        digits := 0
        for i := 0; i < len(s); i++ {
                if strings.IndexByte(b58Alphabet, s[i]) < 0 {
                        return false
                }
                if s[i] >= '1' && s[i] <= '9' {
                        digits++
                }
        }
        // require some digits so English words / code tokens don't fire
        return digits >= 4
}

// ---------------------------------------------------------------- source --

func handleSource(data []byte, rep *grabberkit.Report) error {
        text := string(data)
        score, hits := scoreAnchors([]string{text})
        if !identified(score, hits) {
                if len(hits) > 0 {
                        fmt.Printf("[OxilStealer] only weak/shared markers (%s); below the anchor gate; not identified\n", strings.Join(hits, ","))
                } else {
                        fmt.Println("[OxilStealer] no OXIL Stealer anchors; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[OxilStealer] identified source via %s (score %d)\n", strings.Join(hits, ","), score)

        fields := map[string]string{}
        seenIoc := map[string]bool{}

        // Builder detection: modify_main_go patch regexes / pyinstaller flow.
        isBuilder := strings.Contains(text, "modify_main_go") ||
                (strings.Contains(text, `"webhook"`) && strings.Contains(text, "go build"))

        if m := srcWebhookRe.FindStringSubmatch(text); m != nil {
                fields["webhook"] = m[1]
                if m[1] != "" {
                        rep.AddIoc(m[1])
                }
        }
        // Cryptos map values (main.go:34-46).
        for _, m := range srcTickerRe.FindAllStringSubmatch(text, -1) {
                for _, t := range clipperTickers {
                        if m[1] == t {
                                fields["cryptos."+t] = m[2]
                                if m[2] != "" {
                                        rep.AddIoc(m[2])
                                }
                                break
                        }
                }
        }
        // Module toggles: active `go <mod>.Run()` vs builder-disabled comment.
        var active, disabled []string
        for _, m := range srcActiveRe.FindAllStringSubmatch(text, -1) {
                active = append(active, m[1])
        }
        for _, m := range srcDisabledRe.FindAllStringSubmatch(text, -1) {
                disabled = append(disabled, m[1])
        }
        sortStrings(active)
        sortStrings(disabled)
        if len(active) > 0 {
                rep.Config["modules_active"] = active
        }
        if len(disabled) > 0 {
                rep.Config["modules_disabled_by_builder"] = disabled
        }
        // Kit IOC constants.
        for _, ioc := range kitIocConsts {
                if strings.Contains(text, ioc) {
                        seenIoc[ioc] = true
                        rep.AddIoc(ioc)
                }
        }

        switch {
        case isBuilder:
                rep.Variant = "builder"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "builder",
                        Detail: "OXIL Stealer builder.py (Tkinter GUI; regex-patches (\"webhook\")/ticker slots in main.go, toggles modules via // go <mod>.Run() comments, runs go build -ldflags -s -w)"})
                fields["build_chain"] = `regex-patch ("webhook"):"..." + per-ticker slots -> toggle // go <mod>.Run() -> go build -ldflags "-s -w"`
                rep.ConfigNotes = "builder artifact: webhook + 11 clipper addresses are regex-patched into the CONFIG map literal before recompile"
        default:
                rep.Variant = "stub_source"
                if fields["webhook"] == "" {
                        if _, ok := fields["webhook"]; ok {
                                rep.Variant = "unbuilt_stub"
                                rep.ConfigNotes = "unbuilt stub: CONFIG webhook slot empty (\"\"); 11 clipper slots empty; module toggles per go/Run() lines"
                        } else {
                                rep.ConfigNotes = "OXIL source artifact without a CONFIG map literal"
                        }
                } else {
                        rep.ConfigNotes = "built source: CONFIG webhook slot carries the operator webhook"
                }
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "stub",
                        Detail: "OXIL Stealer Go stub source (main.go archetype; CONFIG map literal with webhook + 11-ticker clipper set)"})
        }
        rep.Config["fields"] = fields
        fmt.Printf("[OxilStealer] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// uniqueWebhooks collects webhook-shaped constants, dropping runs that
// merely extend an exact match.
func uniqueWebhooks(strs []string) []string {
        var matches []string
        seen := map[string]bool{}
        for _, s := range strs {
                if m := webhookRe.FindString(s); m != "" && !seen[m] {
                        seen[m] = true
                        matches = append(matches, m)
                }
        }
        var out []string
        for _, m := range matches {
                glued := false
                for _, other := range matches {
                        if len(other) < len(m) && strings.HasPrefix(m, other) && len(m)-len(other) <= 2 {
                                glued = true
                                break
                        }
                }
                if !glued {
                        out = append(out, m)
                }
        }
        return out
}

func sortStrings(s []string) {
        for i := 1; i < len(s); i++ {
                for j := i; j > 0 && s[j] < s[j-1]; j-- {
                        s[j], s[j-1] = s[j-1], s[j]
                }
        }
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
