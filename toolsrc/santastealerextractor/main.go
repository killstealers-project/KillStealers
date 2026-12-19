// SantaStealerExtractor — KillStealers family extractor for the SantaStealer
// kit (Blueline-derived native C stub, panel by "Unix").
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [SantaStealer] progress lines;
//      SantaStealer_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/santastealer):
// native MinGW64 stub.exe with the operator C2 as UTF-16LE literals in
// .rdata — IP at file off 0x190044 (author template 80.76.49.43, corpus
// build 127.0.0.1), endpoint "/upload" at 0x19005c, ASCII 64-hex auth
// token at 0x190098 (header "auth: <token>", also the loot XOR key), plus
// an 18.7 KB module-grabber JSON ("anti_cis" first key) and the
// @BluelineStealer lineage marker. The 2nd stage ships as RCDATA /10/20
// (payload PE) and RCDATA /10/27 (blob with magic f2 4e 42 ce).
// Loot transport XOR (panel server.py:83-130): enc[0]^0x33, then
// data[i]^tokenASCII[i&0x3F] -> ZIP, uploaded as *.zip.NNN chunks.
//
// Identification anchors (anchors.json): t.me/SantaStealer, the auth token
// hex, @BluelineStealer (all weight 3, 0 FP corpus-wide), plus
// GetPayloadModuleHandle / D:\W\B\src\build-MINGW64 / "anti_cis" (w2) and
// discord.gg/uniz for the panel sources.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "bytes"
        "encoding/json"
        "fmt"
        "os"
        "regexp"
        "strconv"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "SantaStealer"
)

type anchor struct {
        val    string
        weight int
        uniq   bool
}

var anchors = []anchor{
        {"t.me/SantaStealer", 3, true},                                                // watermark JSON + panel templates
        {"@BluelineStealer", 3, true},                                                 // auth header value + panel EXPECTED_W
        {"3eb81cc2b6ec0658e13798532a05514210d64f0488c7e5771175f5974325bae8", 3, true}, // auth token
        {"discord.gg/uniz", 2, true},                                                 // panel FastAPI title
        {"GetPayloadModuleHandle", 2, true},                                           // loader export
        {`D:\W\B\src\build-MINGW64`, 2, true},                                        // MinGW build path
        {`"anti_cis"`, 2, true},                                                       // module config JSON key
        {"SantaStealer | Unix", 2, true},                                              // panel page title
}

var (
        hex64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
        ipv4Re  = regexp.MustCompile(`^(\d{1,3}\.){3}\d{1,3}$`)
        ipRe    = regexp.MustCompile(`\b(\d{1,3}\.){3}\d{1,3}\b`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[SantaStealer] usage: santastealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[SantaStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[SantaStealer] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                return handlePE(data, rep)
        }
        return handleText(data, rep)
}

// ------------------------------------------------------------- identify ----

func scoreAnchors(data []byte) (int, []string) {
        score := 0
        var hits []string
        for _, a := range anchors {
                if bytes.Contains(data, []byte(a.val)) {
                        hits = append(hits, a.val)
                        score += a.weight
                }
        }
        return score, hits
}

func identified(score int, hits []string) bool {
        if score < 3 {
                return false
        }
        for _, a := range anchors {
                if a.weight < 3 {
                        continue
                }
                for _, h := range hits {
                        if h == a.val {
                                return true
                        }
                }
        }
        return false
}

// ------------------------------------------------------------------- PE ----

type wideStr struct {
        off int
        s   string
}

// wideIPv4s scans for UTF-16LE IPv4 literals (the C2 slot in .rdata).
func wideIPv4s(data []byte) []wideStr {
        var out []wideStr
        for i := 0; i+1 < len(data); i += 2 {
                j := i
                var sb []byte
                for j+1 < len(data) {
                        c := data[j]
                        if data[j+1] != 0 {
                                break
                        }
                        if c >= '0' && c <= '9' || c == '.' {
                                sb = append(sb, c)
                                j += 2
                        } else {
                                break
                        }
                }
                if len(sb) >= 7 && ipv4Re.Match(sb) {
                        out = append(out, wideStr{i, string(sb)})
                        i = j
                }
        }
        return out
}

func handlePE(data []byte, rep *grabberkit.Report) error {
        score, hits := scoreAnchors(data)
        if !identified(score, hits) {
                fmt.Println("[SantaStealer] no SantaStealer anchors; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[SantaStealer] identified via %s (score %d)\n", strings.Join(hits, ","), score)
        rep.Variant = "built_sample"

        fields := map[string]string{}

        // --- C2 vector: UTF-16LE IP adjacent to the UTF-16LE /upload endpoint.
        uploads := grabberkit.FindWide(data, "/upload")
        ips := wideIPv4s(data)
        var c2ip, endpoint string
        if len(ips) > 0 && len(uploads) > 0 {
                best := ips[0]
                bestDist := 1 << 30
                for _, ip := range ips {
                        for _, u := range uploads {
                                d := abs(ip.off - u)
                                if d < bestDist {
                                        bestDist = d
                                        best = ip
                                }
                        }
                }
                if bestDist <= 0x400 {
                        c2ip = best.s
                        endpoint = "/upload"
                        fields["c2_ip"] = c2ip + fmt.Sprintf(" (utf16 @0x%x)", best.off)
                        fields["endpoint"] = endpoint + fmt.Sprintf(" (utf16 @0x%x)", uploads[0])
                        c2 := "http://" + c2ip + endpoint
                        fields["c2"] = c2
                        rep.AddIoc(c2)
                }
        }

        // --- Auth token: 64-hex ASCII literal closest to the /upload endpoint.
        var token string
        tokenCands := hex64Cands(data)
        if len(tokenCands) > 0 {
                ref := bestRef(uploads)
                bestTok := tokenCands[0]
                bestDist := 1 << 30
                for _, t := range tokenCands {
                        d := abs(t.off - ref)
                        if d < bestDist {
                                bestDist = d
                                bestTok = t
                        }
                }
                token = bestTok.s
                fields["auth_token"] = token + fmt.Sprintf(" (@0x%x)", bestTok.off)
                rep.AddIoc("auth header: " + token)
        }

        // --- Lineage marker present in the PE bytes.
        if bytes.Contains(data, []byte("@BluelineStealer")) {
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "lineage-marker",
                        Detail: "auth: @BluelineStealer header value (Blueline-Stealer-derived C stub)"})
        }

        // --- Module grabber JSON config ("anti_cis" first key, ~18.7 KB).
        if idx := bytes.Index(data, []byte(`"anti_cis"`)); idx > 0 {
                start := idx
                if m := bytes.LastIndexByte(data[:idx], '{'); m >= 0 && idx-m < 64 {
                        start = m
                }
                if cfg, ok := decodeJSONObject(data[start:]); ok {
                        scalars := 0
                        for k, v := range cfg {
                                switch t := v.(type) {
                                case bool, float64:
                                        fields[k] = fmt.Sprint(v)
                                        scalars++
                                case string:
                                        s := t
                                        if len(s) > 140 {
                                                s = s[:140] + "…"
                                        }
                                        if k == "watermark" && strings.Contains(t, "t.me/SantaStealer") {
                                                rep.AddIoc("https://t.me/SantaStealer")
                                        }
                                        fields[k] = s
                                        scalars++
                                case []any:
                                        fields[k+"_count"] = strconv.Itoa(len(t))
                                        scalars++
                                }
                        }
                        if scalars > 0 {
                                rep.Config["module_config_keys"] = sortedKeys(cfg)
                                fmt.Printf("[SantaStealer] module config JSON: %d scalar fields\n", scalars)
                        }
                }
        }

        // --- Resource components: RCDATA /10/20 payload PE, /10/27 f24e42ce blob.
        if pe, err := grabberkit.NewPEFile(data); err == nil {
                for _, b := range pe.RCDATA() {
                        if b.Off+b.Size > len(data) {
                                continue
                        }
                        blob := data[b.Off : b.Off+b.Size]
                        switch {
                        case strings.HasPrefix(b.ID, "/10/20/") && bytes.HasPrefix(blob, []byte("MZ")):
                                rep.Components = append(rep.Components, grabberkit.Comp{
                                        Type:    "payload2",
                                        Version: fmt.Sprintf("%d bytes", b.Size),
                                        Detail:  fmt.Sprintf("%s second-stage PE (browser harvesting; sha256 %s…)", b.ID, grabberkit.SHA256HexOf(blob)[:16])})
                        case strings.HasPrefix(b.ID, "/10/27/") && len(blob) > 4 && blob[0] == 0xf2 && blob[1] == 0x4e && blob[2] == 0x42 && blob[3] == 0xce:
                                rep.Components = append(rep.Components, grabberkit.Comp{
                                        Type:    "encrypted-blob",
                                        Version: fmt.Sprintf("%d bytes", b.Size),
                                        Detail:  fmt.Sprintf("%s module data blob, magic f24e42ce (encryption not reversed per analysis)", b.ID)})
                        }
                }
        }

        // --- Loot transport crypto (documented in the FastAPI panel source).
        if token != "" {
                rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                        Scheme: "XOR (loot transport, Blueline legacy)",
                        Notes:  fmt.Sprintf("key = ASCII auth token (%d bytes; NOT hex-decoded); enc[0]^0x33, plain[i]=enc[i]^key[i&0x3F]; output ZIP uploaded as *.zip.NNN chunks", len(token)),
                })
        }

        if bytes.Contains(data, []byte("GetPayloadModuleHandle")) {
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "loader",
                        Detail: "stub loader exports GetPayloadModuleHandle / payload_main (drops embedded payload.exe)"})
        }

        rep.Config["fields"] = fields
        fmt.Printf("[SantaStealer] identified=true fields=%d iocs=%d\n", len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// hex64Cands collects printable ASCII 64-hex strings with their offsets.
func hex64Cands(data []byte) []wideStr {
        var out []wideStr
        for _, s := range grabberkit.ASCIIStrings(data, 64) {
                if len(s) == 64 && hex64Re.MatchString(s) {
                        out = append(out, wideStr{indexOf(data, s), s})
                }
        }
        return out
}

func indexOf(data []byte, s string) int {
        if s == "" {
                return -1
        }
        return bytes.Index(data, []byte(s))
}

func bestRef(uploads []int) int {
        if len(uploads) == 0 {
                return 0
        }
        return uploads[0]
}

func abs(x int) int {
        if x < 0 {
                return -x
        }
        return x
}

func decodeJSONObject(b []byte) (map[string]any, bool) {
        dec := json.NewDecoder(bytes.NewReader(b))
        var obj map[string]any
        if err := dec.Decode(&obj); err != nil {
                return nil, false
        }
        return obj, true
}

func sortedKeys(m map[string]any) []string {
        keys := make([]string, 0, len(m))
        for k := range m {
                keys = append(keys, k)
        }
        for i := 1; i < len(keys); i++ {
                for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
                        keys[j], keys[j-1] = keys[j-1], keys[j]
                }
        }
        return keys
}

// ---------------------------------------------------------------- text ----

// handleText covers the builder/panel source artifacts (server.py, main.py,
// templates) that carry the same anchor set.
func handleText(data []byte, rep *grabberkit.Report) error {
        text := string(data)
        score, hits := scoreAnchors(data)
        if !identified(score, hits) {
                fmt.Printf("[SantaStealer] anchors insufficient (score %d); not this family\n", score)
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[SantaStealer] identified source via %s (score %d)\n", strings.Join(hits, ","), score)
        rep.Variant = "builder"

        fields := map[string]string{}
        if m := regexp.MustCompile(`EXPECTED_AUTH\s*=\s*"([0-9a-f]{64})"`).FindStringSubmatch(text); m != nil {
                fields["auth_token"] = m[1]
                rep.AddIoc("auth header: " + m[1])
        }
        if m := regexp.MustCompile(`EXPECTED_W\s*=\s*"([^"]*)"`).FindStringSubmatch(text); m != nil {
                fields["auth_header_value"] = m[1]
        }
        if strings.Contains(text, "/api/build") || strings.Contains(text, "FastAPI") || strings.Contains(text, "uvicorn") {
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "panel",
                        Detail: "FastAPI panel (chunked upload / merge / XOR-decrypt / builder endpoint)"})
        }
        // main.py one-shot IP patcher: the author-default C2 IP is an IOC.
        for _, m := range ipRe.FindAllString(text, -1) {
                if m == "127.0.0.1" {
                        continue
                }
                if ipv4Re.MatchString(m) {
                        rep.AddIoc("http://" + m + "/upload (author default C2 before local patch)")
                        if _, ok := fields["default_c2_ip"]; !ok {
                                fields["default_c2_ip"] = m
                        }
                }
        }
        if strings.Contains(text, "t.me/SantaStealer") {
                rep.AddIoc("https://t.me/SantaStealer")
        }
        if strings.Contains(text, "discord.gg/uniz") {
                rep.AddIoc("discord.gg/uniz")
        }
        rep.Config["fields"] = fields
        fmt.Printf("[SantaStealer] identified=true variant=%s fields=%d iocs=%d\n", rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
