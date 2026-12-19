// WhitesnakeExtractor — KillStealers family extractor for the WhiteSnake
// Stealer kit (.NET stub #US-placeholder archetype + WSR$ report container).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [WhiteSnake] progress lines;
//      WhiteSnake_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/whitesnake):
// the victim stub (.NET 2.0 Stub-20 / .NET 4.7 Stub-47) carries its whole
// config as bracketed placeholder strings in the #US user-string heap —
// [TAG] [TOKEN] [CHATID] [STUB_VERSION] [CUSTOM_C2] [C2_LIST] [COMMANDS]
// [RSA_PUB] [AUTO_KEYLOGGER] [CLIPPER_ENABLED] + 15 [CLIPPER_<COIN>_WALLET]
// slots — which the builder text-replaces in place; the Linux Stub.py uses
// the same placeholders as plain source constants. Stolen-data reports are
// containers: 'WSR$' (.NET) / 'LWSR$' (Linux) || RC4(gzip(zip)) || random
// 16-byte RC4 key appended in plaintext at the tail. The builder-side
// binaries identify via the unique actor markers (Enrico Pucci signing
// identity, "CLR Hosting builder for WhiteSnake by Tr0uble", brand) and
// the hardcoded 37-node C2 fleet URLs.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "archive/zip"
        "bytes"
        "compress/gzip"
        "fmt"
        "io"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "WhiteSnake"
)

// placeholder slot -> config field name (the .NET stub template set,
// verified in the corpus Stub-20/Stub-47 #US heaps).
var wsPlaceholders = map[string]string{
        "[TAG]":             "tag",
        "[TOKEN]":           "telegram_bot_token",
        "[CHATID]":          "telegram_chat_id",
        "[STUB_VERSION]":    "stub_version",
        "[CUSTOM_C2]":       "custom_c2",
        "[C2_LIST]":         "c2_list",
        "[COMMANDS]":        "commands_xml",
        "[RSA_PUB]":         "rsa_public_key",
        "[AUTO_KEYLOGGER]":  "auto_keylogger",
        "[CLIPPER_ENABLED]": "clipper_enabled",
}

// 15 clipper wallet coin slots (analysis §3).
var wsClippers = []string{"BTC", "ETH", "XMR", "LTC", "DOGE", "BCH", "ZEC", "TRX",
        "XRP", "DASH", "NEO", "XLM", "BNB", "SOL", "ALG"}

// hardcoded C2 fleet from lib/nodes.txt (the [C2_LIST] default; used only
// as a supporting IOC scan, never as the sole identification).
var wsNodeFleet = []string{
        "http://37.252.188.127:8080", "http://54.37.196.189:80", "http://163.172.255.114:9080",
        "http://206.189.109.146:80", "http://217.145.238.175:80", "https://164.90.185.9:443",
        "http://116.202.101.219:8080", "http://141.94.175.31:8098", "http://178.202.210.24:8080",
        "http://193.142.58.127:80", "http://185.217.98.121:8080", "http://185.217.98.121:80",
        "https://185.217.98.121:443", "http://129.159.134.19:8080", "http://192.99.44.107:8080",
        "https://64.227.21.98:443", "http://107.161.20.142:8080", "https://192.99.196.191:443",
        "http://74.208.179.68:7777", "http://205.185.123.66:8080", "http://23.224.102.6:8001",
        "http://5.78.94.110:8009", "https://44.228.161.50:443", "http://139.180.219.171:8080",
        "http://104.160.191.14:8080", "http://139.84.231.199:8080", "http://124.223.67.212:5555",
        "http://103.198.138.42:8080", "http://45.61.136.13:80", "http://216.250.190.139:80",
        "http://47.96.78.224:8080", "http://168.138.211.88:8099", "http://116.196.97.232:8080",
        "https://52.198.74.149:443", "https://57.180.142.64:443", "https://138.2.92.67:443",
        "http://39.96.33.40:8080", "http://154.31.165.232:80",
}

var placeholderTextRe = regexp.MustCompile(`^\[[A-Z][A-Z0-9_]*\]$`)
var hex64Re = regexp.MustCompile(`^[0-9A-F]{64}$`)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[WhiteSnake] usage: whitesnakeextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[WhiteSnake] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[WhiteSnake] analyzing %s (%d bytes)\n", path, len(data))

        switch {
        case bytes.HasPrefix(data, []byte("WSR$")), bytes.HasPrefix(data, []byte("LWSR$")):
                analyzeWSRReport(rep, data)
        case len(data) > 2 && data[0] == 'M' && data[1] == 'Z':
                analyzePE(rep, data)
        default:
                analyzeText(rep, data)
        }
        return rep.EmitChecked()
}

// ------------------------------------------------------------- WSR report --

// analyzeWSRReport handles the stolen-data container:
// 'WSR$' (.NET) / 'LWSR$' (Linux) || RC4(gzip(zip)) || 16-byte RC4 key.
func analyzeWSRReport(rep *grabberkit.Report, data []byte) {
        magicLen := 4
        if bytes.HasPrefix(data, []byte("LWSR$")) {
                magicLen = 5
        }
        magic := string(data[:magicLen])
        fmt.Printf("[WhiteSnake] %s report-container magic present\n", magic)
        if len(data) < magicLen+16+10 {
                rep.ConfigNotes = magic + " magic present but container too short for key16 tail"
                return
        }
        key := data[len(data)-16:]
        body := data[magicLen : len(data)-16]
        plain := grabberkit.RC4Crypt(key, body)
        if len(plain) < 2 || plain[0] != 0x1f || plain[1] != 0x8b {
                rep.ConfigNotes = magic + " magic present but RC4(tail-key) payload is not gzip (broken container or different key layout)"
                return
        }
        zr, err := gzip.NewReader(bytes.NewReader(plain))
        if err != nil {
                rep.ConfigNotes = magic + " container: gzip header parse failed"
                return
        }
        defer zr.Close()
        inner, err := io.ReadAll(zr)
        if err != nil && len(inner) == 0 {
                rep.ConfigNotes = magic + " container: gunzip failed"
                return
        }

        rep.Identified = true
        rep.Variant = "wsr_report"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "report",
                Detail: magic + " exfiltrated stolen-data container: RC4(gzip(zip)) with appended 16-byte RC4 key",
        })
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "RC4 (WSR$ report container)",
                KeyHex: fmt.Sprintf("%x", key),
                Notes:  "file = magic || RC4(gzip(zip-report)) || plaintext 16-byte RC4 key at tail",
        })

        entries := []map[string]any{}
        if bytes.HasPrefix(inner, []byte("PK\x03\x04")) {
                zf, err := zip.NewReader(bytes.NewReader(inner), int64(len(inner)))
                if err == nil {
                        for _, f := range zf.File {
                                entries = append(entries, map[string]any{
                                        "name": f.Name, "size": f.UncompressedSize64,
                                })
                        }
                }
        }
        rep.Config["report_container"] = map[string]any{
                "magic":       magic,
                "encrypted":   len(data),
                "gunzipped":   len(inner),
                "zip_entries": entries,
                "rc4_key_hex": fmt.Sprintf("%x", key),
        }
        if len(entries) == 0 {
                rep.ConfigNotes = "WSR$ container decrypted (RC4 tail key + gunzip) but payload is not a zip archive"
        } else {
                rep.ConfigNotes = fmt.Sprintf("WSR$ container decrypted: %d zip entries recovered from stolen-data archive", len(entries))
        }
        fmt.Printf("[WhiteSnake] identified=true variant=wsr_report gunzipped=%d zip_entries=%d\n",
                len(inner), len(entries))
}

// --------------------------------------------------------------- PE paths --

func analyzePE(rep *grabberkit.Report, data []byte) {
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[WhiteSnake] %v\n", err)
                return
        }
        if pe.IsDotNet() {
                analyzeDotNetStub(rep, data, pe)
                return
        }
        analyzeNativeBuilder(rep, data)
}

func analyzeNativeBuilder(rep *grabberkit.Report, data []byte) {
        brand := bytes.Count(data, []byte("WhiteSnake")) + bytes.Count(data, []byte("whitesnake"))
        pucci := bytes.Count(data, []byte("Enrico Pucci"))
        trouble := bytes.Contains(data, []byte("CLR Hosting builder for WhiteSnake by Tr0uble"))
        nodes := 0
        for _, u := range wsNodeFleet {
                if bytes.Contains(data, []byte(u)) {
                        nodes++
                        rep.AddIoc(u)
                }
        }
        fmt.Printf("[WhiteSnake] native PE: brand=%d pucci=%d tr0uble=%v nodes=%d\n", brand, pucci, trouble, nodes)
        matched := ""
        switch {
        case pucci > 0:
                matched = "Enrico Pucci actor signing identity"
        case trouble:
                matched = "CLR Hosting builder for WhiteSnake by Tr0uble"
        case brand >= 2:
                matched = "WhiteSnake brand markers"
        case nodes >= 3:
                matched = fmt.Sprintf("%d hardcoded C2 fleet URLs", nodes)
        }
        if matched == "" {
                fmt.Println("[WhiteSnake] native PE without WhiteSnake markers; not this family")
                return
        }
        rep.Identified = true
        rep.Variant = "builder"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "builder",
                Detail: "WhiteSnake builder/builder-side binary (PyArmor dumper.exe or CLR hosting builder) — identified via: " + matched,
        })
        rep.ConfigNotes = "builder-side artifact (no victim stub config vector); identified via: " + matched
        fmt.Printf("[WhiteSnake] identified=true variant=builder via %s\n", matched)
}

func analyzeDotNetStub(rep *grabberkit.Report, data []byte, pe *grabberkit.PEFile) {
        meta, err := grabberkit.CLIMetadata(pe)
        if err != nil {
                fmt.Printf("[WhiteSnake] %v\n", err)
                return
        }
        us, ok := meta.Stream("#US")
        if !ok {
                fmt.Println("[WhiteSnake] .NET assembly without #US heap; not this family")
                return
        }
        strs := grabberkit.DualWalkUS(us)
        fmt.Printf("[WhiteSnake] #US heap: %d user strings\n", len(strs))

        // fixed family constants that survive the build (identification evidence)
        fixed := map[string]bool{}
        for _, s := range strs {
                t := s.Text
                if strings.Contains(t, "handleOpenWSR") || t == "WSR$" ||
                        strings.HasPrefix(t, "https://api.telegram.org/bot") ||
                        strings.Contains(t, "_report.wsr") ||
                        strings.Contains(t, "tor-expert-bundle") {
                        fixed[t] = true
                }
        }

        // placeholder slots still intact (unbuilt template)
        var placeholders []string
        phSeen := map[string]bool{}
        for _, s := range strs {
                if wsPlaceholders[s.Text] != "" || placeholderTextRe.MatchString(s.Text) {
                        if !phSeen[s.Text] {
                                phSeen[s.Text] = true
                                placeholders = append(placeholders, s.Text)
                        }
                }
        }
        knownPh := 0
        for _, p := range placeholders {
                if wsPlaceholders[p] != "" || strings.HasPrefix(p, "[CLIPPER_") {
                        knownPh++
                }
        }
        hasWSR := false
        for s := range fixed {
                if s == "WSR$" || strings.Contains(s, "handleOpenWSR") {
                        hasWSR = true
                }
        }
        fmt.Printf("[WhiteSnake] placeholders=%d known=%d fixed_constants=%d wsr=%v\n",
                len(placeholders), knownPh, len(fixed), hasWSR)

        // identification: the placeholder template set (>=2 of the known
        // bracketed slots) or the WSR$+handleOpenWSR constants pair.
        if knownPh < 2 && !(hasWSR && len(fixed) >= 2) {
                fmt.Println("[WhiteSnake] no WhiteSnake stub markers in #US heap; not this family")
                return
        }
        rep.Identified = true

        // .NET runtime flavor from the metadata version string
        dnver := ""
        if verLen := int(readU32(meta.MD[12:16])); verLen > 0 && 16+verLen <= len(meta.MD) {
                dnver = strings.TrimRight(string(meta.MD[16:16+verLen]), "\x00")
        }
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:    "stub",
                Version: dnver,
                Detail:  "WhiteSnake .NET victim stub (CLR metadata " + dnver + ")",
        })
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "RC4 (report container) + RSA (builder option)",
                Notes:  "stolen reports: 'WSR$'||RC4(gzip(zip))||16-byte plaintext key tail; RSA+RC4 option wraps the session key with the per-client [RSA_PUB]",
        })

        fields := map[string]string{}
        if len(placeholders) > 0 {
                rep.Variant = "unbuilt_stub"
                for _, p := range placeholders {
                        name := wsPlaceholders[p]
                        if name == "" {
                                name = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(p, "["), "]"))
                        }
                        fields[name] = p
                }
                rep.Config["placeholder_fields"] = placeholders
                rep.ConfigNotes = "unbuilt stub: [..] placeholder literals intact in the #US heap; the builder text-replaces them with operator values"
        } else {
                rep.Variant = "built_sample"
                collectBuiltValues(rep, fields, strs)
                rep.ConfigNotes = "built sample: operator values recovered from the #US heap placeholder slots"
        }

        // 3x64-hex constants in the #Strings heap (unique supporting anchors)
        var hexConsts []string
        for _, hs := range meta.StringsHeapAll() {
                if hex64Re.MatchString(hs) {
                        hexConsts = append(hexConsts, hs)
                }
        }
        if len(hexConsts) > 0 {
                rep.Config["embedded_hex_constants"] = hexConsts
        }

        // fixed template constants (non-operator) recorded as notes-level IOCs:
        // tor staging download + local report-open endpoints.
        for s := range fixed {
                if strings.Contains(s, "://github.com/matinrco/tor/") {
                        rep.AddIoc(s)
                }
        }
        rep.Config["fields"] = fields
        fmt.Printf("[WhiteSnake] identified=true variant=%s placeholders=%d iocs=%d\n",
                rep.Variant, len(placeholders), countIocs(rep.Iocs))
}

// collectBuiltValues recovers operator values from a built stub: the
// builder substituted the placeholder slots in place, so values keep the
// template's shapes (TG token, chat id, URL lists, 15 wallets, PEM, XML).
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
                case strings.HasPrefix(v, "-----BEGIN"):
                        fields["rsa_public_key"] = firstLine(v)
                case strings.HasPrefix(v, "<?xml") || strings.HasPrefix(v, "<Commands"):
                        fields["commands_xml"] = firstLine(v)
                case strings.Contains(v, "\n") && strings.Count(v, "http") > 1:
                        fields["c2_list"] = v
                        for _, line := range strings.Split(v, "\n") {
                                line = strings.TrimSpace(line)
                                if grabberkit.IsHTTPURL(line) {
                                        rep.AddIoc(line)
                                }
                        }
                default:
                        if grabberkit.IsHTTPURL(v) {
                                fields["custom_c2"] = v
                                rep.AddIoc(v)
                        } else if coin, ok := classifyWallet(v); ok {
                                key := "clipper_" + strings.ToLower(coin) + "_wallet"
                                if _, dup := fields[key]; !dup {
                                        fields[key] = v
                                }
                                rep.AddIoc(v)
                        }
                }
        }
}

// classifyWallet maps a value onto one of the 15 WhiteSnake clipper coin
// slots by address shape (best-effort, never used for identification).
func classifyWallet(v string) (string, bool) {
        isAlnum := func(s string) bool {
                for _, c := range s {
                        if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
                                return false
                        }
                }
                return s != ""
        }
        base58 := func(s string) bool {
                for _, c := range s {
                        if !(c >= '1' && c <= '9' || c >= 'A' && c <= 'H' || c >= 'J' && c <= 'N' ||
                                c >= 'P' && c <= 'Z' || c >= 'a' && c <= 'k' || c >= 'm' && c <= 'z') {
                                return false
                        }
                }
                return s != ""
        }
        switch {
        case strings.HasPrefix(v, "bc1") || ((len(v) >= 26 && len(v) <= 35) && (v[0] == '1' || v[0] == '3') && isAlnum(v)):
                return "BTC", true
        case strings.HasPrefix(v, "0x") && len(v) == 42:
                return "ETH", true
        case len(v) == 95 && (v[0] == '4' || v[0] == '8') && isAlnum(v):
                return "XMR", true
        case len(v) == 34 && (v[0] == 'L' || v[0] == 'M') && isAlnum(v):
                return "LTC", true
        case len(v) == 34 && v[0] == 'D' && isAlnum(v):
                return "DOGE", true
        case strings.HasPrefix(v, "bitcoincash:") || (len(v) == 42 && (v[0] == 'q' || v[0] == 'p')):
                return "BCH", true
        case len(v) == 35 && strings.HasPrefix(v, "t1"):
                return "ZEC", true
        case len(v) == 34 && v[0] == 'T' && isAlnum(v):
                return "TRX", true
        case len(v) >= 25 && len(v) <= 34 && v[0] == 'r' && isAlnum(v):
                return "XRP", true
        case len(v) == 34 && v[0] == 'X' && isAlnum(v):
                return "DASH", true
        case len(v) == 34 && (v[0] == 'N' || v[0] == 'A') && isAlnum(v):
                return "NEO", true
        case len(v) == 56 && v[0] == 'G' && isAlnum(v):
                return "XLM", true
        case strings.HasPrefix(v, "bnb"):
                return "BNB", true
        case (len(v) == 43 || len(v) == 44) && base58(v):
                return "SOL", true
        case len(v) == 58:
                return "ALG", true
        }
        return "", false
}

// --------------------------------------------------------- Linux Stub.py --

var stubPyPhRe = regexp.MustCompile(`\[([A-Z][A-Z0-9_]*)\]`)

func analyzeText(rep *grabberkit.Report, data []byte) {
        if !grabberkit.IsMostlyPrintable(data) {
                fmt.Println("[WhiteSnake] not a PE and not printable text; not this family")
                return
        }
        txt := string(data)
        found := map[string]bool{}
        for _, m := range stubPyPhRe.FindAllStringSubmatch(txt, -1) {
                name := "[" + m[1] + "]"
                if wsPlaceholders[name] != "" || strings.HasPrefix(name, "[CLIPPER_") {
                        found[name] = true
                }
        }
        brand := strings.Contains(txt, "WhiteSnake")
        lwsr := strings.Contains(txt, "LWSR$")
        nodes := 0
        for _, u := range wsNodeFleet {
                if strings.Contains(txt, u) {
                        nodes++
                        rep.AddIoc(u)
                }
        }
        fmt.Printf("[WhiteSnake] text: placeholders=%d lwsr=%v brand=%v nodes=%d\n", len(found), lwsr, brand, nodes)
        switch {
        case len(found) >= 2, lwsr && len(found) >= 1, brand, nodes >= 3:
                // placeholders / LWSR$ (Stub.py), the brand anchor (install.cmd),
                // or the hardcoded C2 fleet list (nodes.txt)
        default:
                fmt.Println("[WhiteSnake] no WhiteSnake markers in text; not this family")
                return
        }
        rep.Identified = true
        fields := map[string]string{}
        if len(found) > 0 {
                rep.Variant = "unbuilt_stub_source"
                for p := range found {
                        name := wsPlaceholders[p]
                        if name == "" {
                                name = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(p, "["), "]"))
                        }
                        fields[name] = p
                }
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "stub",
                        Detail: "WhiteSnake Linux stub source (Stub.py) — placeholder constants intact",
                })
                rep.ConfigNotes = "Linux stub source: placeholder constants intact (the builder substitutes them before shipping)"
        } else {
                rep.Variant = "builder_distribution_script"
                if nodes >= 3 {
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:   "c2",
                                Detail: "WhiteSnake hardcoded C2 node list (nodes.txt-style, >=3 of the 37-node fleet)",
                        })
                        rep.ConfigNotes = "hardcoded C2 fleet URLs recovered (the [C2_LIST] builder default); no victim config vector"
                } else {
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:   "builder",
                                Detail: "WhiteSnake builder distribution script — brand anchor present",
                        })
                        rep.ConfigNotes = "builder distribution script (install.cmd-style): WhiteSnake brand anchor, no victim config vector"
                }
        }
        rep.Config["fields"] = fields
        fmt.Printf("[WhiteSnake] identified=true variant=%s\n", rep.Variant)
}

// ------------------------------------------------------------------ misc --

func firstLine(s string) string {
        if i := strings.IndexByte(s, '\n'); i > 0 {
                return strings.TrimSpace(s[:i])
        }
        return s
}

func readU32(b []byte) uint32 {
        return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
