// PhemedroneExtractor — KillStealers family extractor for the Phemedrone
// Stealer kit 2.3.1 (own-codebase .NET family; Config-cctor + XOR/base64
// string-obfuscation archetype).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = working
// sample path; stdout = [Phemedrone] progress lines; Phemedrone_extractor_
// output.json written to the CWD and announced with KSEXTRACT:JSONFILE:
// <path>; exit 0 = ran to completion (even when the sample is not this
// family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/phemedrone):
// the stub's operator config is the set of static fields of class
// Phemedrone.Config, initialized in the .cctor IL — SenderService =
// new Telegram("BOT TOKEN","CHAT ID"[,rsaPubXml]) | Gate(url.php) |
// Panel(ip:port), plus EncryptLogs/Tag/BuildID/FilePatterns/
// GrabberFileSize/GrabberDepth/AntiCIS/AntiVm/MutexValue/AntiDebug. The
// builder (dnlib ConstantChanger) rewrites the .cctor at build time, then
// StringObfuscation XOR+base64-encodes every ldstr with a per-build random
// 16-char [a-z0-9] key (stored as a PLAIN ldstr in the injected
// Phemedrone.Decryption type's .cctor — readonly field exempt from
// obfuscation), and Renamer forces assembly version 1.4.4.8 / module name
// "Hello". In a shipped build the config therefore lives in the .cctor IL
// as XOR-obfuscated ldstrs.
//
// Identification uses ONLY the family-specific anchors of anchors.json
// (weight-3 base64 banner zip-comment prefix / Phemedrone-Report.zip /
// webster480 / freakcodingspot; weight-2 TheDyer / t.me/+TQtP chat
// invite) — after raw scan, and for obfuscated shipped builds AFTER
// XOR-deobfuscation with candidate 16-char keys. dnlib.dll presence,
// dnlib string density, generic .NET or tdata markers are NEVER used as
// identification (documented FP: dnlib.dll is bundled by many kits).
//
// Static byte-level parsing only; the sample is never executed.
package main

import (
        "bytes"
        "encoding/base64"
        "fmt"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "Phemedrone"
)

// Family-specific anchors (anchors.json; all unique=true).
var (
        w3Anchors = []string{
                "CiAgICAsZDg4Yi5kODhiLCAgICAK", // base64 banner zip-comment prefix
                "Phemedrone-Report.zip",         // log filename
                "webster480",                    // dev handle
                "freakcodingspot",               // channel handle
        }
        w2Anchors = []string{
                "TheDyer",
                "https://t.me/+TQtP-r0B6XY0ODI6",
        }
        // source-form anchor (I2-b direct FP check: 'namespace Phemedrone' hits
        // only this family's source drop among corpus samples) — the kit's own
        // namespace token in the leaked source; shipped builds are renamed.
        sourceAnchor = "namespace Phemedrone"
        // supporting-only, never sufficient
        w1Support = []string{"get.geojs.io/v1/ip/geo.json", "BestStealer"}
)

// decoded-string markers used to confirm the XOR key of a shipped build.
var decodedMarkers = []string{"webster480", "freakcodingspot", "Phemedrone", "TheDyer"}

var (
        keyRe    = regexp.MustCompile(`^[a-z0-9]{16}$`)
        b64Re    = regexp.MustCompile(`^[A-Za-z0-9+/]{8,}={0,2}$`)
        tokRe    = regexp.MustCompile(`^\d{5,12}:AA[\w-]{30,45}$`)
        idRe     = regexp.MustCompile(`^\d{6,15}$`)
        panelRe  = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}$`)
        bannerRe = regexp.MustCompile(`return "([A-Za-z0-9+/=]{40,})";`)

        // Config.cs field initializers (source drop)
        senderTgRe  = regexp.MustCompile(`new\s+Telegram\s*\(\s*"([^"]*)"\s*,\s*"([^"]*)"\s*\)`)
        senderGateRe = regexp.MustCompile(`new\s+Gate\s*\(\s*"([^"]*)"\s*\)`)
        senderPanelRe = regexp.MustCompile(`new\s+Panel\s*\(\s*"([^"]*)"\s*\)`)
        boolRe      = regexp.MustCompile(`(EncryptLogs|AntiCIS|AntiVm|AntiDebug)\s*=\s*(true|false)`)
        strRe       = regexp.MustCompile(`(Tag|BuildID|MutexValue)\s*=\s*"([^"]*)"`)
        intRe       = regexp.MustCompile(`(GrabberFileSize|GrabberDepth)\s*=\s*(\d+)`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[Phemedrone] usage: phemedroneextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[Phemedrone] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[Phemedrone] analyzing %s (%d bytes)\n", path, len(data))

        // ---- identification gate 1: raw family-specific anchors ----
        found := rawAnchorScan(data)
        if len(found) > 0 {
                rep.Identified = true
                fmt.Printf("[Phemedrone] identified via raw anchors: %v\n", found)
                return sourceOrCleanPE(rep, data)
        }

        // ---- identification gate 2: shipped obfuscated .NET build — recover
        // the 16-char [a-z0-9] XOR key and decode ldstrs; identification only
        // if the DECODED strings carry family markers (never dnlib density) ----
        if len(data) > 1 && data[0] == 'M' && data[1] == 'Z' {
                if pe, perr := grabberkit.NewPEFile(data); perr == nil && pe.IsDotNet() {
                        if meta, merr := grabberkit.CLIMetadata(pe); merr == nil {
                                if us, ok := meta.Stream("#US"); ok {
                                        strs := grabberkit.DualWalkUS(us)
                                        if key, decoded, ok := tryDeobfuscate(strs); ok {
                                                rep.Identified = true
                                                fmt.Printf("[Phemedrone] identified via XOR-deobfuscated ldstrs (key=%s, %d strings)\n", key, len(decoded))
                                                return obfuscatedBuild(rep, data, key, decoded)
                                        }
                                        fmt.Printf("[Phemedrone] #US heap: %d strings, no key candidate yielded family markers; not this family\n", len(strs))
                                        return rep.EmitChecked()
                                }
                        }
                }
                fmt.Println("[Phemedrone] no family anchors (raw or deobfuscated); not this family")
                return rep.EmitChecked()
        }
        var support []string
        for _, a := range w1Support {
                if hitAny(data, a) {
                        support = append(support, a)
                }
        }
        fmt.Printf("[Phemedrone] no family anchors (supporting-only: %v); not this family\n", support)
        return rep.EmitChecked()
}

// sourceOrCleanPE handles source drops and unobfuscated artifacts
// (anchors already confirmed).
func sourceOrCleanPE(rep *grabberkit.Report, data []byte) error {
        isPE := len(data) > 1 && data[0] == 'M' && data[1] == 'Z'

        // decode the base64 banner zip-comment (Information.cs / embedded ldstr)
        if m := bannerRe.FindSubmatch(data); m != nil {
                if raw, err := base64.StdEncoding.DecodeString(string(m[1])); err == nil {
                        banner := string(raw)
                        if strings.Contains(banner, "Phemedrone") {
                                rep.Components = append(rep.Components,
                                        grabberkit.Comp{Type: "banner", Detail: "base64 zip-comment banner decodes with family markers (embedded in every build and every log zip)"})
                                fmt.Printf("[Phemedrone] banner zip-comment: %d bytes decoded\n", len(banner))
                        }
                }
        }

        fields := map[string]string{}
        configSeen := false

        if !isPE && bytes.Contains(data, []byte("class Config")) {
                configSeen = extractSourceConfig(rep, data, fields)
        }

        switch {
        case configSeen:
                if fields["sender"] == "Telegram" && (fields["bottoken"] == "BOT TOKEN" || fields["chatid"] == "CHAT ID") {
                        rep.Variant = "unbuilt_stub"
                        rep.ConfigNotes = "stub source placeholders intact (Telegram(\"BOT TOKEN\", \"CHAT ID\")); builder ConstantChanger rewrites the Config .cctor at build time"
                } else {
                        rep.Variant = "built_source"
                        rep.ConfigNotes = "Config.cs carries operator values"
                }
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "stub-source", Detail: "Phemedrone-Stealer source drop (.NET Fx 4.0, AssemblyName=system)"})
        case bytes.Contains(data, []byte("gate.php")) || bytes.Contains(data, []byte("Phemedrone Gate")):
                rep.Variant = "gate"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "gate", Detail: "gate.php receiver (deployed on operator hosting; receives [CC]IP-Phemedrone-Report.zip logs)"})
                rep.ConfigNotes = "gate component — no stub config"
        case bytes.Contains(data, []byte("freakcodingspot")) && bytes.Contains(data, []byte("HOT FIX")):
                rep.Variant = "kit_readme"
                rep.ConfigNotes = "kit README/changelog artifact"
        default:
                rep.Variant = "source"
                rep.ConfigNotes = "family source artifact (anchors present; config lives in Config.cs of the stub project)"
        }

        if len(fields) > 0 {
                rep.Config["fields"] = fields
        }
        addActorIocs(rep, data)
        fmt.Printf("[Phemedrone] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// obfuscatedBuild reports a shipped, string-XOR-obfuscated build.
func obfuscatedBuild(rep *grabberkit.Report, data []byte, key string, decoded []string) error {
        rep.Variant = "built_sample"
        rep.Components = append(rep.Components,
                grabberkit.Comp{Type: "stub", Detail: "shipped Phemedrone build — dnlib string-XOR obfuscated + fully renamed (assembly version forced 1.4.4.8, module name Hello)"})
        rep.Crypto = append(rep.Crypto,
                grabberkit.CryptoInfo{
                        Scheme: "XOR(16-char [a-z0-9] key) + base64 ldstr obfuscation",
                        KeyHex: fmt.Sprintf("%x", key),
                        Notes:  "key recovered from the plain ldstr of the injected Phemedrone.Decryption .cctor (readonly field exempt from obfuscation)",
                })
        fields := map[string]string{}
        for _, s := range decoded {
                switch {
                case tokRe.MatchString(s) && grabberkit.IsTelegramToken(s):
                        fields["bottoken"] = s
                        fields["sender"] = "Telegram"
                        rep.AddIoc(s)
                case idRe.MatchString(s) && grabberkit.IsTelegramChatID(s):
                        fields["chatid"] = s
                        rep.AddIoc(s)
                case strings.HasSuffix(s, ".php"):
                        fields["gate_url"] = s
                        fields["sender"] = "Gate"
                        rep.AddIoc(s)
                case panelRe.MatchString(s):
                        fields["panel_addr"] = s
                        fields["sender"] = "Panel"
                        rep.AddIoc(s)
                }
        }
        rep.Config["fields"] = fields
        rep.Config["xor_key"] = key
        rep.Config["decoded_strings"] = decoded
        rep.ConfigNotes = "built sample: all ldstr XOR+base64 obfuscation reversed with the recovered key; config values classified from decoded strings (Telegram/Gate/Panel sender + args)"
        addActorIocs(rep, nil)
        // actor IOCs from the decoded banner/strings
        for _, s := range decoded {
                for _, h := range []string{"https://t.me/freakcodingspot", "https://t.me/webster480", "https://t.me/TheDyer", "https://t.me/+TQtP-r0B6XY0ODI6"} {
                        if strings.Contains(s, h) {
                                rep.AddIoc(h)
                        }
                }
        }
        fmt.Printf("[Phemedrone] identified=true variant=obfuscated_build key=%s fields=%d decoded=%d\n", key, len(fields), len(decoded))
        return rep.EmitChecked()
}

// tryDeobfuscate attempts each 16-char [a-z0-9] #US entry as the XOR key and
// decodes all base64-looking entries; success requires family markers in the
// decoded output (never dnlib density).
func tryDeobfuscate(strs []grabberkit.USString) (string, []string, bool) {
        var candidates []string
        for _, s := range strs {
                if keyRe.MatchString(s.Text) {
                        candidates = append(candidates, s.Text)
                }
        }
        fmt.Printf("[Phemedrone] #US heap: %d strings, %d key candidates\n", len(strs), len(candidates))
        for _, key := range candidates {
                var decoded []string
                hits := 0
                for _, s := range strs {
                        if s.Text == key || !b64Re.MatchString(s.Text) {
                                continue
                        }
                        pt := xorDecrypt(s.Text, key)
                        if pt == "" || !grabberkit.IsMostlyPrintable([]byte(pt)) {
                                continue
                        }
                        decoded = append(decoded, pt)
                        for _, m := range decodedMarkers {
                                if strings.Contains(pt, m) {
                                        hits++
                                }
                        }
                }
                if hits >= 2 {
                        return key, decoded, true
                }
        }
        return "", nil, false
}

// xorDecrypt implements the kit's Decrypt semantics (analysis-verified):
// base64-decode, then plain[i] ^= key[i%16] per byte.
func xorDecrypt(b64, key string) string {
        raw, err := base64.StdEncoding.DecodeString(b64)
        if err != nil {
                return ""
        }
        out := make([]byte, len(raw))
        for i, c := range raw {
                out[i] = c ^ key[i%len(key)]
        }
        return string(out)
}

// extractSourceConfig parses Config.cs static field initializers.
func extractSourceConfig(rep *grabberkit.Report, data []byte, fields map[string]string) bool {
        if !bytes.Contains(data, []byte("SenderService")) {
                return false
        }
        if m := senderTgRe.FindSubmatch(data); m != nil {
                fields["sender"] = "Telegram"
                fields["bottoken"] = string(m[1])
                fields["chatid"] = string(m[2])
        } else if m := senderGateRe.FindSubmatch(data); m != nil {
                fields["sender"] = "Gate"
                fields["gate_url"] = string(m[1])
        } else if m := senderPanelRe.FindSubmatch(data); m != nil {
                fields["sender"] = "Panel"
                fields["panel_addr"] = string(m[1])
        }
        for _, m := range boolRe.FindAllSubmatch(data, -1) {
                fields[strings.ToLower(string(m[1]))] = string(m[2])
        }
        for _, m := range strRe.FindAllSubmatch(data, -1) {
                fields[strings.ToLower(string(m[1]))] = string(m[2])
        }
        for _, m := range intRe.FindAllSubmatch(data, -1) {
                fields[strings.ToLower(string(m[1]))] = string(m[2])
        }
        if i := bytes.Index(data, []byte("FilePatterns")); i >= 0 {
                seg := data[i:]
                if j := bytes.Index(seg, []byte("};")); j >= 0 {
                        seg = seg[:j]
                        var pats []string
                        for _, m := range regexp.MustCompile(`"([^"]+)"`).FindAllSubmatch(seg, -1) {
                                pats = append(pats, string(m[1]))
                        }
                        if len(pats) > 0 {
                                fields["filepatterns"] = strings.Join(pats, ",")
                        }
                }
        }
        if v := fields["bottoken"]; v != "" {
                if grabberkit.IsTelegramToken(v) {
                        rep.AddIoc(v)
                }
        }
        if v := fields["chatid"]; v != "" {
                if grabberkit.IsTelegramChatID(v) {
                        rep.AddIoc(v)
                }
        }
        return true
}

func rawAnchorScan(data []byte) []string {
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
        if bytes.Contains(data, []byte(sourceAnchor)) {
                found = append(found, sourceAnchor)
        }
        return found
}

// addActorIocs reports the kit-side actor IOCs when present in the artifact.
func addActorIocs(rep *grabberkit.Report, data []byte) {
        if data == nil {
                return
        }
        for _, ioc := range []string{
                "https://t.me/freakcodingspot",
                "https://t.me/webster480",
                "https://t.me/TheDyer",
                "https://t.me/+TQtP-r0B6XY0ODI6",
                "https://pastebin.com/raw/kny5Yz3q",
                "https://api.telegram.org/bot{0}/sendDocument",
        } {
                if hitAny(data, ioc) {
                        rep.AddIoc(ioc)
                }
        }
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
