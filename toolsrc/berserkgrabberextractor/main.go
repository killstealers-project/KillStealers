// BerserkGrabberExtractor — KillStealers family extractor for the Berserk
// Grabber kit (BenzoXdev; pure-Python Discord-token/browser grabber with a
// customtkinter builder).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [BerserkGrabber] progress lines;
//      BerserkGrabber_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/berserk-grabber):
// the victim config is a plaintext Python dict literal `__CONFIG__` at the
// top of the generated .py (Berserk.py:31) — 28 fields (webhook, ping,
// pingtype, error, startup, defender, block_av_sites, systeminfo,
// backupcodes, browser, roblox, obfuscation, injection, minecraft, wifi,
// killprotector, antidebug_vm, discord, anti_spam, self_destruct, crypto,
// autofills, common_files, mutex, uac_bypass, growtopia, bound_exe (base64
// of the bound PE), bound_run_startup). There is NO config encryption: the
// webhook is plaintext; `bound_exe` is a single-layer base64 PE. The
// builder's own regex (builder.pyw:538) is
// `__CONFIG__\s*=\s*\{(.*?)\}` (DOTALL) — the same parse this extractor
// performs. In a shipped PyInstaller onefile build the dict keys/values
// live as marshalled string constants of the main script, so the constants
// are paired by adjacency. The stub also embeds a base64
// powershell Set-MpPreference Defender-disable blob and
// `Berserk-Logged-<user>.zip` exfil naming; injection JS is fetched at
// runtime from the Mimar5513R repo (all family anchors).
//
// Inputs handled: (1) stub/builder .py source, (2) a PyInstaller onefile
// victim exe (CArchive constants scan), (3) non-matching files (identify
// nothing, exit 0). Identification gates on family-specific anchors only
// (anchors.json): weight-3 Berserk-Logged- / Mimar5513R / the Defender b64
// prefix, or weight-2 unique markers; `__CONFIG__` alone never identifies
// (common across python grabber kits).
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
        toolVersion = "1.1.0"
        familyLabel = "BerserkGrabber"
)

// Family-specific identification anchors (analysis anchors.json). Shared
// python-kit constants (__CONFIG__ alone, generic HWID blacklist contents)
// never identify on their own.
type anchor struct {
        val    string
        weight int
        uniq   bool
}

var anchors = []anchor{
        {"Berserk-Logged-", 3, true},                            // exfil zip prefix (x3 in stub)
        {"cG93ZXJzaGVsbC5leGUgU2V0LU1wUHJlZmVyZW5jZS", 3, true}, // b64 prefix of Defender-disable PS
        {"Mimar5513R", 3, true},                                 // injector repo path
        {"dd_setup.txt", 2, true},                               // anti-spam timestamp file
        {"updated_dictionary", 2, true},                          // builder config staging
        {"Berserk Grabber Builder", 2, true},                     // builder window title
        {"BenzoXdev/Berserk-Grabber", 2, true},                   // self-updater repo
        {"__CONFIG__", 2, false},                                // common python-kit marker
        {"blackListedHWIDS", 1, false},                           // shared attribute name
}

// fieldNames is the 28-field __CONFIG__ contract (anchors.json field list).
var fieldNames = []string{
        "webhook", "ping", "pingtype", "error", "startup", "defender",
        "block_av_sites", "systeminfo", "backupcodes", "browser", "roblox",
        "obfuscation", "injection", "minecraft", "wifi", "killprotector",
        "antidebug_vm", "discord", "anti_spam", "self_destruct", "crypto",
        "autofills", "common_files", "mutex", "uac_bypass", "growtopia",
        "bound_exe", "bound_run_startup",
}

var (
        configRe = regexp.MustCompile(`(?s)__CONFIG__\s*=\s*\{(.*?)\}`)
        kvRe     = regexp.MustCompile(`['"]?([A-Za-z0-9_]+)['"]?\s*:\s*(?:"([^"]*)"|'([^']*)'|(True|False|null|None|[0-9]+))`)
        b64RunRe = regexp.MustCompile(`[A-Za-z0-9+/]{60,}={0,2}`)
        webhookRe = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+`)
)

// kitIocConsts ship with every stub (analysis §7).
var kitIocConsts = []string{
        "https://raw.githubusercontent.com/Mimar5513R/discord-injection/refs/heads/main/injection.js",
        "https://github.com/BenzoXdev/Berserk-Grabber/archive/refs/heads/main.zip",
        "https://raw.githubusercontent.com/BenzoXdev/Berserk-Grabber/main/tools/update.py",
        "https://api.ipify.org",
}

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[BerserkGrabber] usage: berserkgrabberextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[BerserkGrabber] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[BerserkGrabber] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                if start, entries, pyver := grabberkit.CArchive(data); start != 0 && len(entries) > 0 {
                        return handlePyInstaller(data, start, entries, pyver, rep)
                }
                fmt.Println("[BerserkGrabber] PE file without a PyInstaller CArchive; not this family")
                return rep.EmitChecked()
        }
        return handleSource(data, rep)
}

// scoreAnchors scans candidate strings for the anchor set and returns the
// identification score plus the hit list.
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

// identified applies the gate: >= 3 points AND >= 1 unique anchor.
func identified(score int, hits []string) bool {
        if score < 3 {
                return false
        }
        for _, a := range anchors {
                if !a.uniq {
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

// ---------------------------------------------------------------- source --

func handleSource(data []byte, rep *grabberkit.Report) error {
        text := string(data)
        score, hits := scoreAnchors([]string{text})
        if !identified(score, hits) {
                if len(hits) > 0 {
                        fmt.Printf("[BerserkGrabber] only weak markers (%s); below the anchor gate; not identified\n", strings.Join(hits, ","))
                } else {
                        fmt.Println("[BerserkGrabber] no Berserk Grabber anchors in the source; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[BerserkGrabber] identified source via %s (score %d)\n", strings.Join(hits, ","), score)
        isBuilder := strings.Contains(text, "updated_dictionary") && !strings.Contains(text, "Berserk-Logged-")
        return finishSource(rep, text, isBuilder)
}

// finishSource classifies builder vs stub, parses __CONFIG__ and reports.
func finishSource(rep *grabberkit.Report, text string, isBuilder bool) error {
        fields := map[string]string{}
        var placeholders []string

        if m := configRe.FindStringSubmatch(text); m != nil {
                for _, kv := range kvRe.FindAllStringSubmatch(m[1], -1) {
                        key := kv[1]
                        val := kv[2]
                        if val == "" {
                                val = kv[3]
                        }
                        if kv[4] != "" {
                                val = kv[4] // True/False/None/number literal
                        }
                        if _, known := fieldSet()[key]; known {
                                fields[key] = val
                        }
                }
        }

        switch {
        case isBuilder:
                rep.Variant = "builder"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "builder",
                        Detail: "Berserk Grabber builder (customtkinter GUI; regex-replaces __CONFIG__ in Berserk.py, PyInstaller --onefile)"})
                rep.ConfigNotes = "builder artifact: the 28-field __CONFIG__ staging dictionary is filled at build time; stub not shipped"
        case len(fields) > 0:
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "stub",
                        Detail: "Berserk Grabber payload source (__CONFIG__ dict literal config)"})
                if wh, ok := fields["webhook"]; ok && grabberkit.IsDiscordWebhook(wh) {
                        rep.Variant = "built_sample"
                        rep.AddIoc(wh)
                } else {
                        rep.Variant = "unbuilt_stub"
                        placeholders = append(placeholders, "webhook="+fields["webhook"])
                        rep.ConfigNotes = "unbuilt template: __CONFIG__ carries default values (webhook 'None' / toggles off); builder replaces the whole dict"
                }
        default:
                rep.Variant = "stub"
                rep.ConfigNotes = "identified by anchors; no __CONFIG__ dict literal recovered"
        }

        // bound_exe = base64 of the bound/bundled PE (builder.pyw:551).
        if v, ok := fields["bound_exe"]; ok && len(v) > 64 {
                if raw, err := grabberkit.B64Std(v); err == nil && len(raw) > 2 && raw[0] == 'M' && raw[1] == 'Z' {
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:    "bound_exe",
                                Version: fmt.Sprintf("%d bytes", len(raw)),
                                Detail:  "bound PE decoded from __CONFIG__ bound_exe base64 (sha256 " + grabberkit.SHA256HexOf(raw)[:16] + ")",
                        })
                        fields["bound_exe_pe"] = fmt.Sprintf("MZ PE, %d bytes, sha256 %s", len(raw), grabberkit.SHA256HexOf(raw))
                }
        }

        commonIOCs(rep, []string{text})
        rep.Config["fields"] = fields
        if len(placeholders) > 0 {
                rep.Config["placeholder_fields"] = placeholders
        }
        fmt.Printf("[BerserkGrabber] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// ---------------------------------------------------------- PyInstaller --

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
        fmt.Printf("[BerserkGrabber] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)
        var strs []string
        for _, e := range entries {
                if e.CmprLen > 32<<20 {
                        continue
                }
                buf, ok := grabberkit.EntryData(data, start, e)
                if !ok || len(buf) == 0 {
                        continue
                }
                strs = append(strs, grabberkit.MarshalStringsFast(buf)...)
                strs = append(strs, grabberkit.ASCIIStrings(buf, 6)...)
                if bytes.HasPrefix(buf, []byte("PYZ\x00")) {
                        for _, m := range grabberkit.PYZEntries(buf) {
                                if mod := grabberkit.PYZModuleData(buf, m); len(mod) > 0 && len(mod) < 32<<20 {
                                        strs = append(strs, grabberkit.MarshalStringsFast(mod)...)
                                        strs = append(strs, grabberkit.ASCIIStrings(mod, 6)...)
                                }
                        }
                }
        }

        score, hits := scoreAnchors(strs)
        if !identified(score, hits) {
                fmt.Printf("[BerserkGrabber] PyInstaller archive without Berserk anchors (%d points); not this family\n", score)
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[BerserkGrabber] identified victim build via %s (score %d)\n", strings.Join(hits, ","), score)
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "Berserk Grabber PyInstaller onefile victim (config in marshalled __CONFIG__ constants)"})

        // Config pairing: marshal constants keep key/value adjacency.
        fields := map[string]string{}
        known := fieldSet()
        for i, s := range strs {
                if _, isKey := known[s]; !isKey {
                        continue
                }
                if i+1 < len(strs) {
                        v := strs[i+1]
                        if _, nextIsKey := known[v]; nextIsKey || v == "" {
                                continue
                        }
                        if len(v) <= 4096 {
                                if _, exists := fields[s]; !exists {
                                        fields[s] = v
                                }
                        }
                }
        }
        // Shape-based recovery: the webhook value anywhere in the constants.
        // Marshal records can glue the next record's type byte onto ASCII runs,
        // so prefix-duplicates are dropped (the minimal form is the real value).
        var whCands []string
        for _, s := range strs {
                for _, m := range webhookRe.FindAllString(s, -1) {
                        whCands = append(whCands, m)
                }
        }
        whCands = dedupePrefixes(whCands)
        for _, wh := range whCands {
                if fields["webhook"] == "" {
                        fields["webhook"] = wh
                }
                rep.AddIoc(wh)
        }
        if fields["webhook"] != "" {
                rep.Variant = "built_sample"
        } else {
                rep.Variant = "victim_build"
                if len(fields) == 0 {
                        rep.ConfigNotes = "anchors present but no config constants recovered (obfuscated/BlankOBF layer)"
                }
        }
        // bound_exe base64 PE among the constants.
        for _, s := range strs {
                if len(s) > 64 && grabberkit.LooksBase64(s) {
                        if raw, err := grabberkit.B64Std(s); err == nil && len(raw) > 2 && raw[0] == 'M' && raw[1] == 'Z' {
                                rep.Components = append(rep.Components, grabberkit.Comp{
                                        Type:    "bound_exe",
                                        Version: fmt.Sprintf("%d bytes", len(raw)),
                                        Detail:  "bound PE decoded from constants base64",
                                })
                                break
                        }
                }
        }
        commonIOCs(rep, strs)
        rep.Config["fields"] = fields
        fmt.Printf("[BerserkGrabber] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// -------------------------------------------------------------- helpers --

// commonIOCs scans candidate strings for kit constants and the
// Defender-disable base64 blob.
func commonIOCs(rep *grabberkit.Report, cands []string) {
        for _, ioc := range kitIocConsts {
                for _, c := range cands {
                        if strings.Contains(c, ioc) || strings.Contains(c, strings.TrimPrefix(ioc, "https://")) {
                                rep.AddIoc(ioc)
                                break
                        }
                }
        }
        // The embedded base64 Defender-disable blob (Berserk.py:422): decode
        // and report; it is a family fingerprint (weight-3 anchor).
        for _, s := range cands {
                idx := strings.Index(s, "cG93ZXJzaGVsbC5leGUgU2V0LU1wUHJlZmVyZW5jZS")
                if idx < 0 {
                        continue
                }
                run := s[idx:]
                if m := b64RunRe.FindString(run); m != "" {
                        if raw, err := grabberkit.B64Std(m); err == nil && grabberkit.IsMostlyPrintable(raw) &&
                                bytes.HasPrefix(raw, []byte("powershell.exe")) {
                                rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                                        Scheme: "base64 (single layer)",
                                        Notes:  "embedded Defender-disable command: " + firstLine(raw),
                                })
                                rep.AddIoc(string(raw[:min(120, len(raw))]))
                        }
                }
                break
        }
}

func firstLine(b []byte) string {
        s := string(b)
        if i := strings.IndexByte(s, '\n'); i > 0 {
                s = s[:i]
        }
        if i := strings.IndexByte(s, '\r'); i > 0 {
                s = s[:i]
        }
        return s
}

func fieldSet() map[string]bool {
        m := map[string]bool{}
        for _, f := range fieldNames {
                m[f] = true
        }
        return m
}

// dedupePrefixes drops values that strictly extend another value in the set
// (marshal glue artifact: the next record's type byte appended to a run).
func dedupePrefixes(xs []string) []string {
        var out []string
        for _, x := range xs {
                redundant := false
                for _, y := range xs {
                        if len(y) < len(x) && strings.HasPrefix(x, y) {
                                redundant = true
                                break
                        }
                }
                if !redundant && !containsOf(out, x) {
                        out = append(out, x)
                }
        }
        return out
}

func containsOf(xs []string, v string) bool {
        for _, x := range xs {
                if x == v {
                        return true
                }
        }
        return false
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}

func min(a, b int) int {
        if a < b {
                return a
        }
        return b
}
