// LunaGrabberExtractor — KillStealers family extractor for the Luna Token
// Grabber / Luna Grabber kit (Smug246; public-source Python 3.11 token
// grabber + stealer; customtkinter builder, PyInstaller onefile with
// optional UPX and BlankOBF obfuscation).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [LunaGrabber] progress lines;
//      LunaGrabber_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/luna-grabber):
// the whole config is the top-of-file Python dict literal
//
//      __CONFIG__ = { "webhook": "None", "ping": False, "pingtype": "None",
//                     "fakeerror": False, ... 19 boolean toggles ... }
//                                          (luna.py:25-46)
//
// builder.pyw get_config() regex-matches `__CONFIG__\s*=\s*{(.*?)}` and
// rewrites it with the operator dictionary (webhook URL as a plain string
// literal, flags as booleans) before `pyinstaller --onefile --clean
// --noconsole`. In a shipped exe the dict is a marshalled constant set of
// the compiled luna pyc (entry script / PYZ-00.pyz member): the webhook
// is a cleartext string; the boolean toggles are compiled constants.
// There is NO config crypto (steal-time only: DPAPI + AES-GCM v10 with
// the 16-byte tag stripped, luna.py:267-273/610-616).
//
// Identification needs the family-specific anchors (anchors.json
// weight-3 set): "Luna-Logged-" (victim zip filename), "Luna Grabber |
// Created By Smug" (embed footer), the operator-server avatar hash
// a_0949440b832bda90a3b95dc43feb9fb7.gif?size=4096; weight-2: "Luna
// Logger" embed title, Smug246/luna-injection payload URL. Shared
// Python-grabber lineage markers (iterations_iv/iterations_key pair,
// dQw4w9WgXcQ) never identify alone.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "bytes"
        "encoding/binary"
        "fmt"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.1.0"
        familyLabel = "LunaGrabber"
)

type anchor struct {
        val    string
        weight int
        uniq   bool
}

// Identification anchors from work/analysis/luna-grabber/anchors.json.
var anchors = []anchor{
        {"Luna-Logged-", 3, true},              // victim zip filename constant
        {"Luna Grabber | Created By Smug", 3, true}, // embed footer
        {"a_0949440b832bda90a3b95dc43feb9fb7.gif?size=4096", 3, true}, // operator server icon (958782767255158876)
        {"Luna Logger", 2, true},               // embed title
        {"Smug246/luna-injection", 2, true},    // runtime-fetched Discord injection
        {"iterations_iv", 1, false},            // shared Python-grabber lineage snippet
        {"dQw4w9WgXcQ", 1, false},             // generic Discord encrypted-token marker
}

// configDictFields is the documented __CONFIG__ key set (analysis §3).
var configDictFields = []string{
        "webhook", "ping", "pingtype", "fakeerror", "startup", "defender",
        "systeminfo", "backupcodes", "browser", "roblox", "obfuscation",
        "injection", "minecraft", "wifi", "killprotector", "antidebug_vm",
        "discord", "anti_spam", "self_destruct", "clipboard",
}

// Kit IOC constants (analysis §7).
var kitIocConsts = []string{
        "https://raw.githubusercontent.com/Smug246/luna-injection/main/obfuscated-injection.js",
        "https://cdn.discordapp.com/icons/958782767255158876/a_0949440b832bda90a3b95dc43feb9fb7.gif?size=4096",
        "https://api.ipify.org",
        "https://github.com/upx/upx/releases/download/v4.1.0/upx-4.1.0-win64.zip",
}

var (
        configRe = regexp.MustCompile(`(?s)__CONFIG__\s*=\s*\{(.*?)\}`)
        // "key": value pairs inside the config dict (string / bool).
        pairRe = regexp.MustCompile(`"([a-z_]+)"\s*:\s*(?:"([^"]*)"|(True|False))`)
        // The builder rewrite: __CONFIG__ = {'webhook': 'https://...', ...}
        // (repr uses single quotes).
        pairRe2 = regexp.MustCompile(`'([a-z_]+)'\s*:\s*(?:'([^']*)'|(True|False))`)
        webhookRe = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[LunaGrabber] usage: lunagrabberextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[LunaGrabber] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[LunaGrabber] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                if start, entries, pyver := findCArchive(data); start != 0 && len(entries) > 0 {
                        return handlePyInstaller(data, start, entries, pyver, rep)
                }
                fmt.Println("[LunaGrabber] PE file without a PyInstaller CArchive; not this family")
                return rep.EmitChecked()
        }
        return handleSource(data, rep)
}

// findCArchive is the robust PyInstaller locator (TOC directly before the
// cookie, 24- and 64-byte cookie layouts, tolerates appended certs).
func findCArchive(data []byte) (int, []grabberkit.PyEntry, int) {
        magic := []byte{'M', 'E', 'I', 0o14, 0o13, 0o12, 0o13, 0o16}
        cookiePos := bytes.LastIndex(data, magic)
        if cookiePos < 0 || cookiePos+24 > len(data) {
                return grabberkit.CArchive(data)
        }
        pkgLen := int(binary.BigEndian.Uint32(data[cookiePos+8:]))
        toc := int(binary.BigEndian.Uint32(data[cookiePos+12:]))
        tocLen := int(binary.BigEndian.Uint32(data[cookiePos+16:]))
        pyver := int(binary.BigEndian.Uint32(data[cookiePos+20:]))
        if tocLen >= 18 && cookiePos-tocLen >= 0 {
                if entries := parseTOCAt(data, cookiePos-tocLen, tocLen); len(entries) > 0 {
                        if start := cookiePos - tocLen - toc; start >= 0 {
                                return start, entries, pyver
                        }
                }
        }
        if pkgLen > 0 && pkgLen <= len(data) {
                for _, cookieLen := range []int{64, 24} {
                        start := cookiePos + cookieLen - pkgLen
                        if start < 0 || toc < 0 {
                                continue
                        }
                        if entries := parseTOCAt(data, start+toc, tocLen); len(entries) > 0 {
                                return start, entries, pyver
                        }
                }
        }
        return grabberkit.CArchive(data)
}

func parseTOCAt(data []byte, tocAbs, tocLen int) []grabberkit.PyEntry {
        if tocAbs < 0 || tocAbs+tocLen > len(data) || tocLen < 18 {
                return nil
        }
        end := tocAbs + tocLen
        p := tocAbs
        var entries []grabberkit.PyEntry
        for p+18 <= end {
                entryLen := int(binary.BigEndian.Uint32(data[p:]))
                if entryLen < 18 || p+entryLen > end {
                        break
                }
                e := grabberkit.PyEntry{
                        Pos:       int(binary.BigEndian.Uint32(data[p+4:])),
                        CmprLen:   int(binary.BigEndian.Uint32(data[p+8:])),
                        UncmprLen: int(binary.BigEndian.Uint32(data[p+12:])),
                        Flag:      data[p+16],
                        Type:      data[p+17],
                        Name:      string(bytes.TrimRight(data[p+18:p+entryLen], "\x00")),
                }
                if e.CmprLen > len(data) || e.CmprLen < 0 || e.Pos < 0 || e.Pos > len(data) {
                        return nil
                }
                entries = append(entries, e)
                p += entryLen
        }
        if p != end || len(entries) < 2 {
                return nil
        }
        return entries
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

// identified requires at least one weight-3 family-exclusive anchor.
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

// ---------------------------------------------------------------- source --

func handleSource(data []byte, rep *grabberkit.Report) error {
        text := string(data)
        score, hits := scoreAnchors([]string{text})
        if !identified(score, hits) {
                if len(hits) > 0 {
                        fmt.Printf("[LunaGrabber] only weak/shared markers (%s); below the anchor gate; not identified\n", strings.Join(hits, ","))
                } else {
                        fmt.Println("[LunaGrabber] no Luna Grabber anchors; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[LunaGrabber] identified source via %s (score %d)\n", strings.Join(hits, ","), score)

        fields := map[string]string{}
        isBuilder := strings.Contains(text, "__CONFIG__") && strings.Contains(text, "pyinstaller") && strings.Contains(text, "customtkinter")

        if m := configRe.FindStringSubmatchIndex(text); m != nil {
                body := text[m[2]:m[3]]
                for _, kv := range parsePairs(body) {
                        fields[kv[0]] = kv[1]
                        if kv[0] == "webhook" && kv[1] != "" && kv[1] != "None" {
                                rep.AddIoc(kv[1])
                        }
                }
        }

        // Kit IOC constants (injection payload URL, avatar, ipify, UPX fetch).
        seenIoc := map[string]bool{}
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
                        Detail: "Luna Grabber builder.pyw (customtkinter GUI; regex-rewrites __CONFIG__, runs pyinstaller --onefile --clean --noconsole, optional BlankOBF + UPX + pumper)"})
                fields["build_chain"] = "__CONFIG__ regex-replace -> pyinstaller onefile (optional BlankOBF/UPX/pumper)"
                rep.ConfigNotes = "builder artifact: operator webhook + 19 toggles are regex-rewritten into __CONFIG__ before the PyInstaller compile"
        default:
                rep.Variant = "stub_source"
                switch {
                case fields["webhook"] == "None" || fields["webhook"] == "":
                        rep.Variant = "unbuilt_stub"
                        rep.ConfigNotes = "unbuilt stub: __CONFIG__ webhook placeholder (\"None\") intact; 19 boolean toggles reported"
                        if _, ok := fields["webhook"]; ok {
                                fields["webhook"] = "None (placeholder)"
                        }
                case webhookRe.MatchString(fields["webhook"]):
                        rep.ConfigNotes = "built source: __CONFIG__ webhook carries the operator webhook"
                }
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "stub",
                        Detail: "Luna Grabber stub source (luna.py archetype; __CONFIG__ dict at top, Luna-Logged- exfil zip)"})
        }
        rep.Config["fields"] = fields
        fmt.Printf("[LunaGrabber] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// parsePairs extracts "key": "value" / True / False (and the single-quoted
// builder repr form) from a __CONFIG__ dict body.
func parsePairs(body string) [][2]string {
        var out [][2]string
        for _, re := range []*regexp.Regexp{pairRe, pairRe2} {
                for _, m := range re.FindAllStringSubmatch(body, -1) {
                        val := m[2]
                        if m[3] == "True" || m[3] == "False" {
                                val = strings.ToLower(m[3])
                        }
                        out = append(out, [2]string{m[1], val})
                }
        }
        return out
}

// ---------------------------------------------------------- PyInstaller --

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
        fmt.Printf("[LunaGrabber] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)

        var strs []string
        entryScript := ""
        for _, e := range entries {
                if e.CmprLen > 32<<20 {
                        continue
                }
                if e.Type == 's' && strings.Contains(e.Name, "luna") {
                        entryScript = e.Name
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
        if entryScript != "" {
                fmt.Printf("[LunaGrabber] entry script member: %q\n", entryScript)
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "entry-script",
                        Detail: "luna entry member (the config-bearing stub pyc)"})
        }

        score, hits := scoreAnchors(strs)
        if !identified(score, hits) {
                fmt.Printf("[LunaGrabber] PyInstaller archive without Luna Grabber anchors (%d points); not this family\n", score)
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[LunaGrabber] identified victim build via %s (score %d)\n", strings.Join(hits, ","), score)
        rep.Variant = "built_sample"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "Luna Grabber PyInstaller onefile victim (__CONFIG__ webhook constant inside the compiled pyc)"})

        fields := map[string]string{}
        seenIoc := map[string]bool{}
        for _, w := range uniqueWebhooks(strs) {
                if fields["webhook"] == "" {
                        fields["webhook"] = w
                }
                if !seenIoc[w] {
                        seenIoc[w] = true
                        rep.AddIoc(w)
                }
        }
        // pingtype (2nd string field of the dict) survives marshalling.
        for _, s := range strs {
                if s == "@everyone" || s == "@here" {
                        if fields["pingtype"] == "" {
                                fields["pingtype"] = s
                        }
                }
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
        // Boolean toggles are compiled constants; the full dict key set is
        // documented, report which of them appear among the constants.
        var cfgKeys []string
        for _, k := range configDictFields {
                for _, s := range strs {
                        if s == k {
                                cfgKeys = append(cfgKeys, k)
                                break
                        }
                }
        }
        if len(cfgKeys) > 0 {
                rep.Config["config_keys_present"] = cfgKeys
        }
        rep.Config["fields"] = fields
        switch {
        case fields["webhook"] == "":
                rep.ConfigNotes = "identified victim build but the __CONFIG__ webhook constant not recovered (BlankOBF/obfuscated build); 19 boolean toggles are compiled constants"
        default:
                rep.ConfigNotes = "built sample: webhook recovered from the marshalled pyc constants (plaintext; toggles are compiled True/False constants)"
        }
        fmt.Printf("[LunaGrabber] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// uniqueWebhooks collects webhook-shaped constants, dropping runs that
// merely extend an exact match (marshal marker byte glued to ASCII runs).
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

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
