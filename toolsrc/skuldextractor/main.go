// SkuldExtractor — KillStealers family extractor for the Skuld Stealer kit
// (open-source Go stealer by hackirby, repo hackirby/skuld; MIT, "PoC",
// README instructs the operator to edit the CONFIG map in main.go and
// rebuild with `go build -ldflags "-s -w"`).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [Skuld] progress lines;
//      Skuld_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational
//      failures.
//
// Config storage (from the v0.3 analysis, work/analysis/skuld):
// there is NO builder — the config is a Go composite literal in
// main.go:25-40, edited by the operator pre-build:
//
//      CONFIG := map[string]interface{}{
//          "webhook": "",
//          "cryptos": map[string]string{ "BTC": "", "BCH": "", "ETH": "",
//              "XMR": "", "LTC": "", "XCH": "", "XLM": "", "TRX": "",
//              "ADA": "", "DASH": "", "DOGE": "" } }
//
// In the shipped PE the filled webhook string and the 11 clipper
// addresses are PLAINTEXT Go string literals in .rodata (no
// obfuscation; -ldflags -s -w keeps string data; optional UPX must be
// unpacked first). Hardcoded kit constants (never operator config):
// discord/wallet injection URLs (main.go:61,65,66), webhook persona
// ("skuld - made by hackirby" footer, i.ibb.co avatar, GitHub author
// avatar), and the malformed single-instance mutex GUID
// 3575651c-bb47-448e-a514-22865732bbc (wide "Global\..." form in the PE).
//
// Identification needs the family-specific anchors (anchors.json): one
// weight-3 exclusive (footer string, hackirby injection/wallet URLs, the
// mutex GUID in ASCII or wide form). Weight-2 corroborators: the two
// avatar URLs. api.ipify.org is generic and never identifies.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "fmt"
        "os"
        "regexp"
        "sort"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "Skuld"

        mutexGUID = "3575651c-bb47-448e-a514-22865732bbc"
)

type anchor struct {
        val    string
        wide   bool
        weight int
        uniq   bool
        desc   string
}

// Identification anchors from work/analysis/skuld/anchors.json.
var anchors = []anchor{
        {"skuld - made by hackirby", false, 3, true, "Discord webhook embed footer (requests.go:180)"},
        {"https://raw.githubusercontent.com/hackirby/discord-injection/main/injection.js", false, 3, true, "runtime-fetched discord injection payload (main.go:61)"},
        {"https://github.com/hackirby/wallets-injection/raw/main/atomic.asar", false, 3, true, "atomic wallet injection payload (main.go:65)"},
        {"https://github.com/hackirby/wallets-injection/raw/main/exodus.asar", false, 3, true, "exodus wallet injection payload (main.go:66)"},
        {mutexGUID, false, 3, true, "single-instance mutex GUID, malformed last group (program.go:60)"},
        {"https://i.ibb.co/GFZ2tHJ/shakabaiano-1674282487.jpg", false, 2, true, "webhook avatar_url (requests.go:175)"},
        {"https://avatars.githubusercontent.com/u/145487845?v=4", false, 2, true, "embed footer icon = hackirby GitHub avatar (requests.go:181)"},
        {"https://api.ipify.org", false, 1, false, "GENERIC IP lookup — supporting only, never identifies"},
}

// clipperTickers is the documented cryptos map key set (main.go:27-39).
var clipperTickers = []string{"BTC", "BCH", "ETH", "XMR", "LTC", "XCH", "XLM", "TRX", "ADA", "DASH", "DOGE"}

// Per-coin address shapes (analysis §5). No \b anchors: in the real Go
// rodata blob the address bytes run contiguously after the ticker key
// ("BTC1A1zP1e...") so word boundaries do not exist; pairing is done by
// ticker-literal proximity instead.
var coinRes = map[string]*regexp.Regexp{
        "BTC":  regexp.MustCompile(`[123mn][a-km-zA-HJ-NP-Z1-9]{25,34}`),
        "BCH":  regexp.MustCompile(`[13q][a-km-zA-HJ-NP-Z1-9]{25,34}`),
        "DOGE": regexp.MustCompile(`[DA9][a-km-zA-HJ-NP-Z1-9]{25,34}`),
        "LTC":  regexp.MustCompile(`[LM3][a-km-zA-HJ-NP-Z1-9]{25,34}`),
        "DASH": regexp.MustCompile(`[X7][a-km-zA-HJ-NP-Z1-9]{25,34}`),
        "ETH":  regexp.MustCompile(`0x[0-9a-fA-F]{40}`),
        "ADA":  regexp.MustCompile(`0x[0-9a-fA-F]{40}`),
        "XMR":  regexp.MustCompile(`4[0-9AB][1-9A-HJ-NP-Za-km-z]{94}`),
        "TRX":  regexp.MustCompile(`T[1-9A-HJ-NP-Za-km-z]{33}`),
        "XLM":  regexp.MustCompile(`G[A-Z2-7]{55}`),
        "XCH":  regexp.MustCompile(`xch1[a-z0-9]{58}`),
}

// Kit IOC constants (analysis §7 design-time network contacts + branding).
var kitIocConsts = []string{
        "https://raw.githubusercontent.com/hackirby/discord-injection/main/injection.js",
        "https://github.com/hackirby/wallets-injection/raw/main/atomic.asar",
        "https://github.com/hackirby/wallets-injection/raw/main/exodus.asar",
        "https://i.ibb.co/GFZ2tHJ/shakabaiano-1674282487.jpg",
        "https://avatars.githubusercontent.com/u/145487845?v=4",
        "https://api.ipify.org",
        "https://api.gofile.io/getServer",
}

var (
        webhookRe   = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/[A-Za-z0-9_-]{20,}`)
        moduleRe    = regexp.MustCompile(`github\.com/hackirby/skuld/modules/([a-z]+)`)
        srcWebhookRe = regexp.MustCompile(`(?m)"webhook"\s*:\s*"([^"]*)"`)
        srcTickerRe  = regexp.MustCompile(`(?m)"([A-Z]{2,4})"\s*:\s*"([^"]*)"`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[Skuld] usage: skuldextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[Skuld] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[Skuld] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                return handleBinary(data, rep)
        }
        return handleSource(data, rep)
}

// ------------------------------------------------------------- anchors ----

func scanAnchors(data []byte) (int, []string) {
        score := 0
        var hits []string
        for _, a := range anchors {
                found := strings.Contains(string(data), a.val) ||
                        (a.wide && len(grabberkit.FindWide(data, a.val)) > 0)
                if !found && a.weight >= 3 {
                        found = len(grabberkit.FindWide(data, a.val)) > 0 // mutex GUID has a wide PE form
                }
                if found {
                        hits = append(hits, a.val)
                        score += a.weight
                }
        }
        return score, hits
}

// identified requires at least one weight-3 family-exclusive anchor
// (analysis §8: 1x w3 OR 2x w2 + 1x w3).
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

// --------------------------------------------------------------- binary ----

func handleBinary(data []byte, rep *grabberkit.Report) error {
        score, hits := scanAnchors(data)
        if !identified(score, hits) {
                if len(hits) > 0 {
                        fmt.Printf("[Skuld] only weak/shared markers (%s); below the anchor gate; not identified\n", strings.Join(hits, ","))
                } else if strings.Contains(string(data), "UPX!") {
                        fmt.Println("[Skuld] UPX-packed sample with no readable anchors; unpack first (upxunpacker); not identified")
                } else {
                        fmt.Println("[Skuld] no Skuld anchors in PE; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[Skuld] identified Go binary via %s (score %d)\n", strings.Join(hits, ", "), score)
        rep.Variant = "built_sample"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "Skuld Go build (CONFIG map literal values as plaintext .rodata literals; hackirby/skuld module paths in pclntab; no string obfuscation)"})

        fields := map[string]string{}
        strs := grabberkit.ASCIIStrings(data, 3)
        seenIoc := map[string]bool{}

        // Mutex (wide Global\... form in the PE; malformed GUID is kit-rare).
        if len(grabberkit.FindWide(data, "Global\\"+mutexGUID)) > 0 {
                fields["mutex"] = "Global\\" + mutexGUID
        } else if strings.Contains(string(data), mutexGUID) {
                fields["mutex"] = mutexGUID
        }

        // The webhook literal (exfiltration target).
        for _, s := range strs {
                for _, w := range webhookRe.FindAllString(s, 4) {
                        if fields["webhook"] == "" {
                                fields["webhook"] = w
                        }
                        if !seenIoc[w] {
                                seenIoc[w] = true
                                rep.AddIoc(w)
                        }
                }
        }

        // Clipper set: ticker keys adjacent to coin-address-shaped literals
        // (Go map literal compiles key/value pairs into nearby rodata blobs —
        // matched both as separated strings and as raw adjacent bytes).
        clipper := clipperSet(data, strs)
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
                sort.Strings(mods)
                rep.Config["modules"] = mods
        }

        // Kit IOC constants (design-time network contacts + persona).
        for _, ioc := range kitIocConsts {
                if strings.Contains(string(data), ioc) {
                        fields[kitConstKey(ioc)] = ioc
                        if !seenIoc[ioc] {
                                seenIoc[ioc] = true
                                rep.AddIoc(ioc)
                        }
                }
        }

        rep.Config["fields"] = fields
        switch {
        case fields["webhook"] != "":
                rep.ConfigNotes = "built sample: webhook + " + fmt.Sprint(len(clipper)) + "-ticker clipper set recovered as plaintext Go literals (no config crypto; unbuilt template compiles to empty strings)"
        default:
                rep.ConfigNotes = "identified build without a webhook literal (unbuilt template: CONFIG values compile to empty strings); anchors, module paths and kit constants recovered"
        }
        fmt.Printf("[Skuld] identified=true variant=%s fields=%d clipper=%d iocs=%d\n",
                rep.Variant, len(fields), len(clipper), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// clipperSet pairs the 11 documented cryptos map keys with
// coin-address-shaped literals adjacent in the rodata layout — either as
// separate ASCII strings (NUL-separated fixture-style builds) or as raw
// byte proximity of the ticker literal to a coin-shaped run (real Go
// rodata keeps map keys/values in one contiguous blob).
func clipperSet(data []byte, strs []string) map[string]string {
        out := map[string]string{}
        hay := string(data)

        // Ticker literal offsets for byte-proximity pairing.
        tickerOffs := map[string][]int{}
        for _, t := range clipperTickers {
                tickerOffs[t] = grabberkit.FindASCII(data, t)
        }

        for _, t := range clipperTickers {
                if out[t] != "" {
                        continue
                }
                re := coinRes[t]
                if re == nil {
                        continue
                }
                bestOff, bestVal := -1, ""
                for _, m := range re.FindAllStringIndex(hay, 32) {
                        v := hay[m[0]:m[1]]
                        if len(v) < 26 || strings.EqualFold(v, "0x0000000000000000000000000000000000000000") {
                                continue
                        }
                        // nearest ticker-literal offset
                        d := 1 << 30
                        for _, o := range tickerOffs[t] {
                                od := m[0] - o
                                if od < 0 {
                                        od = -od
                                }
                                if od < d {
                                        d = od
                                }
                        }
                        if d <= 256 && (bestOff < 0 || d < bestOff) {
                                bestOff, bestVal = d, v
                        }
                }
                if bestVal != "" {
                        out[t] = bestVal
                }
        }

        // Split-string adjacency fallback (distance <= 2 in the string list).
        for i, s := range strs {
                var ticker string
                for _, t := range clipperTickers {
                        if s == t {
                                ticker = t
                                break
                        }
                }
                if ticker == "" || out[ticker] != "" {
                        continue
                }
                for dist := 1; dist <= 2; dist++ {
                        for _, j := range []int{i + dist, i - dist} {
                                if j < 0 || j >= len(strs) || strs[j] == ticker {
                                        continue
                                }
                                if re := coinRes[ticker]; re != nil && re.MatchString(strs[j]) && len(strs[j]) >= 26 {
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

func kitConstKey(u string) string {
        switch {
        case strings.Contains(u, "discord-injection"):
                return "discord_injection_url"
        case strings.Contains(u, "atomic.asar"):
                return "wallet_atomic_asar_url"
        case strings.Contains(u, "exodus.asar"):
                return "wallet_exodus_asar_url"
        case strings.Contains(u, "i.ibb.co"):
                return "webhook_avatar_url"
        case strings.Contains(u, "avatars.githubusercontent.com"):
                return "footer_icon_url"
        case strings.Contains(u, "ipify"):
                return "ip_lookup_url"
        case strings.Contains(u, "gofile"):
                return "uploader_url"
        }
        return "kit_const"
}

// --------------------------------------------------------------- source ----

func handleSource(data []byte, rep *grabberkit.Report) error {
        text := string(data)
        if !grabberkit.IsMostlyPrintable(data) {
                fmt.Println("[Skuld] binary without known structure; not this family")
                return rep.EmitChecked()
        }
        score, hits := scanAnchors(data)
        if !identified(score, hits) {
                if len(hits) > 0 {
                        fmt.Printf("[Skuld] only weak/shared markers (%s); below the anchor gate; not identified\n", strings.Join(hits, ","))
                } else {
                        fmt.Println("[Skuld] no Skuld anchors in text artifact; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[Skuld] identified source via %s (score %d)\n", strings.Join(hits, ", "), score)

        fields := map[string]string{}
        // Mutex const (program.go:60, ASCII form in source).
        if strings.Contains(text, mutexGUID) {
                fields["mutex"] = "Global\\" + mutexGUID
        }

        switch {
        case strings.Contains(text, "CONFIG := map[string]interface{}"):
                // main.go with the operator CONFIG map literal.
                rep.Variant = "stub_source"
                rep.Components = append(rep.Components, grabberkit.Comp{Type: "stub-source",
                        Detail: "main.go entry with the CONFIG map literal (webhook + 11-ticker cryptos clipper map)"})
                if m := srcWebhookRe.FindStringSubmatch(text); m != nil {
                        fields["webhook"] = m[1]
                        if m[1] != "" {
                                rep.AddIoc(m[1])
                        }
                }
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
                empty := true
                for _, t := range clipperTickers {
                        if fields["cryptos."+t] != "" {
                                empty = false
                        }
                }
                if fields["webhook"] == "" && empty {
                        rep.ConfigNotes = "unbuilt source template: CONFIG ships with empty webhook + empty clipper addresses (operator fills and rebuilds per README); config keys and kit constants documented"
                        rep.Variant = "stub_source_unbuilt"
                } else {
                        rep.ConfigNotes = "source artifact with filled CONFIG values (webhook/clipper); reported as fields + IOCs"
                }
        default:
                rep.Variant = "kit_source"
                if strings.Contains(text, "skuld - made by hackirby") {
                        rep.Components = append(rep.Components, grabberkit.Comp{Type: "sender-source",
                                Detail: "utils/requests/requests.go-style webhook persona source (skuld - made by hackirby footer)"})
                }
                rep.ConfigNotes = "kit source artifact; config lives in main.go CONFIG map literal (webhook + cryptos clipper); values filled by the operator pre-build"
        }

        // Kit IOC constants in source form.
        for _, ioc := range kitIocConsts {
                if strings.Contains(text, ioc) {
                        fields[kitConstKey(ioc)] = ioc
                        rep.AddIoc(ioc)
                }
        }
        rep.Config["fields"] = fields
        fmt.Printf("[Skuld] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// -------------------------------------------------------------- helpers ----

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
