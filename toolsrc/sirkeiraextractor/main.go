// SirkeiraExtractor — KillStealers family extractor for the Sirkeira
// Stealer kit (SK-Builder by CirqueiraDev). ONE extractor covering both
// corpus halves: the builder sources + the standalone stub.
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [Sirkeira] progress lines;
//      Sirkeira_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/sirkeira):
// - standalone stub (skstealer.py): plaintext Malware.__init__ fields —
//   webhook_url ("YOUR DISCORD WEBHOOK HERE" placeholder), zip_name
//   "SK_<randint11>.zip", stealer_version "1.5.2", malware_name
//   "Sirkeira Stealer", malware_author "https://t.me/CirqueiraDev",
//   browser_infos/session_files lists, task_manager_blocked.
// - builder output (generated .py/.pyw/.exe): the assembled stealer source
//   (with webhook_raw = "<b64url(XOR(webhook,key))>" and funcs_blobs) is
//   compile->marshal->(zlib)->base64 wrapped in the plaintext loader
//   template `a='<b64>' ... c=marshal.loads(b) ... exec(c)`
//   (Tools.obfuscate_code, tools.py:26-40).
//   Webhook hiding: repeating-key XOR with ASCII
//   "CirqueiraAmaOEstadoDeSaoPaulo" (29 B) then base64.urlsafe; inverse =
//   CirqueiraLover.de_webhook (build_manager.py:87-91) — verified by the
//   wave-4b analysis round-trip.
//
// Identification anchors (anchors.json): CirqueiraAmaOEstadoDeSaoPaulo,
// "https://github.com/CirqueiraDev | @CirqueiraDev", "Sirkeira Stealer"
// (all w3), loader template `c=marshal.loads(b)` + CirqueiraLover +
// "We got him >:D" + de_webhook (w2), disk_conn (w1). For generated
// payloads the w3 anchors sit inside the marshal layer, so the loader
// template shape is decoded first and identification is re-scored on the
// decoded constants (family-specific markers per anchors.json).
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "bytes"
        "compress/zlib"
        "fmt"
        "io"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.1.0"
        familyLabel = "Sirkeira"
        webhookKey  = "CirqueiraAmaOEstadoDeSaoPaulo" // 29-byte XOR key
)

type anchor struct {
        val    string
        weight int
}

var anchors = []anchor{
        {"CirqueiraAmaOEstadoDeSaoPaulo", 3},                                  // webhook XOR key (29-B Portuguese phrase)
        {"https://github.com/CirqueiraDev | @CirqueiraDev", 3},                 // Discord embed footer
        {"Sirkeira Stealer", 3},                                               // stub malware_name + READMEs
        {"c=marshal.loads(b)", 2},                                             // loader template line in every builder output
        {"CirqueiraLover", 2},                                                 // generated payload class name
        {"We got him >:D", 2},                                                 // exfil taunt
        {"de_webhook", 2},                                                     // CirqueiraLover static method
        {"disk_conn", 1},                                                       // sqlite backup idiom (stub)
}

// payload feature names (payload_manager.py "name" values).
var featureNames = []string{
        "Startup", "Anti Tamper", "Apps", "Game Launchers", "Wallets", "Passwords",
        "History", "Extensions", "Downloads", "cookies", "Credit Cards",
        "Interesting Files", "Roblox Cookies", "System Info", "Discord Tokens",
        "Anti VM/Debug", "Screenshot", "Webcam", "Default Imports",
}

var (
        loaderBlobRe = regexp.MustCompile(`a='([A-Za-z0-9+/]{200,}={0,2})'`)
        blobDefRe    = regexp.MustCompile(`blob = \('([A-Za-z0-9+/]{80,}={0,2})'\)`)
        stubFieldRe  = map[string]*regexp.Regexp{
                "webhook_url":          regexp.MustCompile(`self\.webhook_url\s*=\s*"([^"]*)"`),
                "zip_name":             regexp.MustCompile(`self\.zip_name\s*=\s*f"([^"]*)"`),
                "stealer_version":      regexp.MustCompile(`self\.stealer_version\s*=\s*"([^"]*)"`),
                "malware_name":         regexp.MustCompile(`self\.malware_name\s*=\s*"([^"]*)"`),
                "malware_author":       regexp.MustCompile(`self\.malware_author\s*=\s*"([^"]*)"`),
                "browser_infos":        regexp.MustCompile(`self\.browser_infos\s*=\s*\[([^\]]*)\]`),
                "session_files":        regexp.MustCompile(`self\.session_files\s*=\s*\[([^\]]*)\]`),
                "task_manager_blocked": regexp.MustCompile(`self\.task_manager_blocked\s*=\s*(\w+)`),
        }
        b64ishRe = regexp.MustCompile(`^[A-Za-z0-9_-]+={0,2}$`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[Sirkeira] usage: sirkeiraextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[Sirkeira] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[Sirkeira] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                return handlePE(data, rep)
        }
        return handleText(data, rep)
}

// ------------------------------------------------------------- identify ----

func scoreStrings(strs []string) (int, []string) {
        score := 0
        var hits []string
        for _, a := range anchors {
                for _, s := range strs {
                        if strings.Contains(s, a.val) {
                                hits = append(hits, a.val)
                                score += a.weight
                                break
                        }
                }
        }
        return score, hits
}

func identified(score int, hits []string) bool {
        if score < 3 {
                return false
        }
        for _, a := range anchors {
                if a.weight != 3 {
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

// ------------------------------------------------------ generated payload --

// decodeLoaderLayer decodes the obfuscate_code wrapper: a='<b64>' ->
// b64decode -> optional zlib -> marshal blob. Returns the marshal bytes and
// whether a zlib layer was present (compress build option).
func decodeLoaderLayer(b64 string) ([]byte, bool, bool) {
        raw, err := grabberkit.B64Std(b64)
        if err != nil || len(raw) < 8 {
                return nil, false, false
        }
        wasZlib := false
        if len(raw) > 2 && raw[0] == 0x78 && (raw[1] == 0x01 || raw[1] == 0x5e || raw[1] == 0x9c || raw[1] == 0xda) {
                zr, err := zlib.NewReader(bytes.NewReader(raw))
                if err == nil {
                        out, rerr := io.ReadAll(io.LimitReader(zr, 64<<20))
                        zr.Close()
                        if (rerr == nil || len(out) > 0) && len(out) > 8 {
                                raw = out
                                wasZlib = true
                        }
                }
        }
        return raw, wasZlib, true
}

// recoverWebhook finds the webhook_raw blob among the decoded constants and
// applies de_webhook: base64.urlsafe decode + repeating-key XOR.
func recoverWebhook(strs []string) (string, string, bool) {
        key := []byte(webhookKey)
        for _, s := range strs {
                if len(s) < 24 || len(s) > 1024 || !b64ishRe.MatchString(s) {
                        continue
                }
                raw, err := grabberkit.B64URL(s)
                if err != nil || len(raw) < 16 {
                        continue
                }
                dec := grabberkit.XORKey(raw, key)
                if grabberkit.IsDiscordWebhook(string(dec)) {
                        return s, string(dec), true
                }
        }
        return "", "", false
}

func featuresOf(strs []string) []string {
        var feats []string
        for _, f := range featureNames {
                for _, s := range strs {
                        if s == f {
                                feats = append(feats, f)
                                break
                        }
                }
        }
        return feats
}

// handleGenerated decodes + reports a builder-generated payload artifact
// (loader template text or pyc constants already extracted).
func handleGenerated(strs []string, compress bool, rep *grabberkit.Report) bool {
        score, hits := scoreStrings(strs)
        if !identified(score, hits) {
                // looser inner gate: any two w2 markers in the decoded layer
                n := 0
                for _, h := range hits {
                        for _, a := range anchors {
                                if a.val == h && a.weight >= 2 {
                                        n++
                                }
                        }
                }
                if n < 2 {
                        fmt.Println("[Sirkeira] loader template present but decoded layer carries no Sirkeira markers; not this family")
                        return false
                }
        }
        rep.Identified = true
        fmt.Printf("[Sirkeira] identified generated payload via decoded-layer anchors %s\n", strings.Join(hits, ","))
        rep.Variant = "built_sample"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "payload",
                Detail: "builder-generated stealer script (CirqueiraLover class, funcs_blobs feature blobs)"})
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "obfuscator",
                Detail: "Tools.obfuscate_code wrapper (compile->marshal->zlib->base64 in loader template)"})

        fields := map[string]string{}
        if compress {
                fields["compress"] = "true"
        }
        if blob, wh, ok := recoverWebhook(strs); ok {
                fields["webhook"] = wh
                fields["webhook_raw"] = blob
                rep.AddIoc(wh)
                fmt.Printf("[Sirkeira] webhook recovered: %s\n", wh)
        } else {
                fields["webhook"] = "(not embedded — builder validates but stores nothing)"
        }
        if feats := featuresOf(strs); len(feats) > 0 {
                fields["selected_payloads"] = strings.Join(feats, ", ")
                rep.Config["selected_payloads"] = feats
        }
        fields["webhook_xor_key"] = webhookKey
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "repeating-key XOR + base64url (webhook hiding)",
                Notes:  fmt.Sprintf("key ASCII %q (%d B); pt[i]^key[i%%29] then urlsafe base64; inverse = de_webhook (build_manager.py:87-91)", webhookKey, len(webhookKey)),
        })
        rep.Config["fields"] = fields
        fmt.Printf("[Sirkeira] identified=true fields=%d iocs=%d\n", len(fields), countIocs(rep.Iocs))
        return true
}

// ---------------------------------------------------------------- text ----

func handleText(data []byte, rep *grabberkit.Report) error {
        text := string(data)
        strs := []string{text}
        score, hits := scoreStrings(strs)

        if !identified(score, hits) {
                // Builder output: the w3 anchors live inside the marshal layer —
                // decode the loader template first, then re-score on its constants.
                if m := loaderBlobRe.FindStringSubmatch(text); m != nil {
                        compress := strings.Contains(text, "b=zlib.decompress(b)") || strings.Contains(text, "import base64, marshal, zlib")
                        if blob, _, ok := decodeLoaderLayer(m[1]); ok {
                                inner := grabberkit.MarshalStringsFast(blob)
                                if handleGenerated(inner, compress, rep) {
                                        return rep.EmitChecked()
                                }
                        }
                }
                fmt.Printf("[Sirkeira] no Sirkeira anchors (score %d); not this family\n", score)
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[Sirkeira] identified source via %s (score %d)\n", strings.Join(hits, ","), score)

        fields := map[string]string{}
        switch {
        case strings.Contains(text, "class Malware:") && strings.Contains(text, "Sirkeira Stealer"):
                // ---- standalone stub (skstealer.py): plaintext Malware.__init__ ----
                rep.Variant = "unbuilt_stub"
                for name, re := range stubFieldRe {
                        if m := re.FindStringSubmatch(text); m != nil {
                                fields[name] = m[1]
                        }
                }
                if v, ok := fields["webhook_url"]; ok && v == "YOUR DISCORD WEBHOOK HERE" {
                        rep.ConfigNotes = "unbuilt stub: webhook placeholder 'YOUR DISCORD WEBHOOK HERE' intact in Malware.__init__ (operator value is supplied at run/config time)"
                } else if v, ok := fields["webhook_url"]; ok && grabberkit.IsDiscordWebhook(v) {
                        rep.Variant = "built_sample"
                        rep.AddIoc(v)
                }
                if v, ok := fields["malware_author"]; ok && strings.Contains(v, "://") {
                        rep.AddIoc(v)
                }
                if strings.Contains(text, "https://ipwhois.app/json/") {
                        fields["geolocation_api"] = "https://ipwhois.app/json/"
                        rep.AddIoc("https://ipwhois.app/json/ (system-info geolocation fetch)")
                }
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "stub",
                        Detail: "SirkeiraStealer standalone single-file stealer (browser sqlite backup idiom 'disk_conn', webcam, Discord-token regex)"})
                fmt.Println("[Sirkeira] standalone stub: Malware.__init__ fields extracted")
        case strings.Contains(text, "class CirqueiraLover:") || strings.Contains(text, "buildStealer") ||
                strings.Contains(text, "obfuscate_code") || strings.Contains(text, "protect_webhook"):
                // ---- builder-side source ----
                rep.Variant = "builder"
                fields["webhook_xor_key"] = webhookKey
                rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                        Scheme: "repeating-key XOR + base64url (webhook hiding)",
                        Notes:  fmt.Sprintf("key ASCII %q (%d B); Tools.protect_webhook / de_webhook", webhookKey, len(webhookKey)),
                })
                if strings.Contains(text, "obfuscate_code") {
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:   "obfuscator",
                                Detail: "Tools.obfuscate_code (compile->marshal->[zlib]->base64 loader template)"})
                }
                if strings.Contains(text, "buildStealer") {
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:   "builder",
                                Detail: "SK-Builder build engine (assembles imports + webhook_raw + funcs_blobs + CirqueiraLover)"})
                }
                // decode the per-feature payload blobs if present (payload_manager.py)
                if blobs := blobDefRe.FindAllStringSubmatch(text, -1); len(blobs) > 0 {
                        decoded, consts := decodePayloadBlobs(blobs)
                        fields["payload_blobs_decoded"] = fmt.Sprintf("%d/%d", decoded, len(blobs))
                        rep.Config["payload_blob_constants"] = consts
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:    "payload-blobs",
                                Version: fmt.Sprintf("%d defined, %d decoded", len(blobs), decoded),
                                Detail:  "per-feature b64(zlib(marshal(code))) blobs (payload_manager.py)"})
                        fmt.Printf("[Sirkeira] payload blobs: %d defined, %d decoded\n", len(blobs), decoded)
                }
                rep.ConfigNotes = "builder-side source (operator webhook not stored; config vector = GUI fields webhook_url/compress/selected_payloads/file_name/file_type)"
        default:
                rep.Variant = "builder"
                rep.ConfigNotes = "builder-side artifact (README/requirements)"
        }
        rep.Config["fields"] = fields
        fmt.Printf("[Sirkeira] identified=true variant=%s fields=%d iocs=%d\n", rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// decodePayloadBlobs decodes the b64(zlib(marshal)) blobs of
// payload_manager.py statically (no exec) and collects interesting constants.
func decodePayloadBlobs(blobs [][]string) (int, []string) {
        decoded := 0
        seen := map[string]bool{}
        var consts []string
        for _, m := range blobs {
                raw, err := grabberkit.B64Std(m[1])
                if err != nil || len(raw) < 8 {
                        continue
                }
                zr, err := zlib.NewReader(bytes.NewReader(raw))
                if err != nil {
                        continue
                }
                out, _ := io.ReadAll(io.LimitReader(zr, 8<<20))
                zr.Close()
                if len(out) < 8 {
                        continue
                }
                decoded++
                for _, s := range grabberkit.MarshalStringsFast(out) {
                        if strings.HasPrefix(s, "http") && len(s) < 200 && !seen[s] {
                                seen[s] = true
                                consts = append(consts, s)
                        }
                }
        }
        if len(consts) > 12 {
                consts = consts[:12]
        }
        return decoded, consts
}

// ------------------------------------------------------------------- PE ----

// handlePE covers hypothetical PyInstaller .exe builds of the generated
// payload (no exe in corpus; the main-script pyc constants carry the
// loader template's base64 blob — best-effort per analysis §9).
func handlePE(data []byte, rep *grabberkit.Report) error {
        start, entries, pyver := grabberkit.CArchive(data)
        if start == 0 || len(entries) == 0 {
                fmt.Println("[Sirkeira] PE without a PyInstaller CArchive; not this family")
                return rep.EmitChecked()
        }
        fmt.Printf("[Sirkeira] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)
        for i := range entries {
                if entries[i].Type != 's' || entries[i].CmprLen > 8<<20 {
                        continue
                }
                buf, ok := grabberkit.EntryData(data, start, entries[i])
                if !ok || len(buf) == 0 {
                        continue
                }
                for _, s := range grabberkit.MarshalStringsFast(buf) {
                        if m := loaderBlobRe.FindStringSubmatch(s); m != nil {
                                if blob, wasZlib, ok := decodeLoaderLayer(m[1]); ok {
                                        inner := grabberkit.MarshalStringsFast(blob)
                                        if handleGenerated(inner, wasZlib, rep) {
                                                return rep.EmitChecked()
                                        }
                                }
                        }
                }
        }
        fmt.Println("[Sirkeira] no Sirkeira loader constants in the CArchive scripts; not this family")
        return rep.EmitChecked()
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
