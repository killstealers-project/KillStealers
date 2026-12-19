// PentagonStealerExtractor — KillStealers family extractor for the
// Pentagon Stealer kit (Python 3 "gate-server" stealer; single-file
// main.py stub that uploads loot to a central operator gate with a
// numeric operator userid, Exodus/Atomic app.asar wallet injection).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [PentagonStealer] progress
//      lines; PentagonStealer_extractor_output.json written to the CWD and
//      announced with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion
//      (even when the sample is not this family); non-zero only for
//      operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/pentagon-stealer):
// hardcoded PLAINTEXT module-level assignments in the stub source
//
//      userid = 3                    (main.py:14, operator id on the gate,
//                                     sent as X-User-Identifier header)
//      MAIN_URL = "https://stealer.cy"  (main.py:35, gate base URL)
//      STORAGE_PATH = APPDATA\Microsoft Store (loot staging dir)
//      endpoints: /create_log /log_data /log_files /delivery /exodus /atomic
//                                      (MAIN_URL + "<path>" literals)
//
// No builder exists in the corpus (config is edited by hand); in a
// shipped PyInstaller build the same values are marshalled string
// constants of the compiled main pyc. NO config crypto (the Fernet
// import is dead code; victim-data side: Chromium v10/v11 AES-GCM with
// DPAPI master key, tag stripped without verification).
//
// Identification needs the family-specific anchors (anchors.json
// weight-3 set): the gate base URL "https://stealer.cy" and the mutex
// marker directory "HD Realtek Audio Player"; weight-2: the custom
// protocol headers X-User-Identifier / X-Trace-ID (both required
// together). The cookie-expiry constant 13355861278849698 is shared with
// KRY-Stealer (Python stealer template lineage) and NEVER identifies
// alone.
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
        familyLabel = "PentagonStealer"
)

type anchor struct {
        val    string
        weight int
        uniq   bool
}

// Identification anchors from work/analysis/pentagon-stealer/anchors.json.
var anchors = []anchor{
        {"https://stealer.cy", 3, true},                // gate base URL (family-exclusive domain)
        {"HD Realtek Audio Player", 3, true},           // mutex-marker LOCALAPPDATA dir
        {"X-User-Identifier", 2, true},                 // custom header carrying operator userid
        {"X-Trace-ID", 2, true},                        // custom header carrying log_uuid
        {"13355861278849698", 1, false},                // shared KRY/template lineage constant
        {"create_log", 1, false},                       // generic gate protocol verb
}

// Endpoint paths documented in the analysis §3.
var endpointPaths = []string{"/create_log", "/log_data", "/log_files", "/delivery", "/exodus", "/atomic"}

// Kit IOC constants (analysis §7).
var kitIocConsts = []string{
        "https://stealer.cy",
        "https://stealer.cy/exodus",
        "https://stealer.cy/atomic",
        "https://discord.com/api/v9/users/@me",
}

var (
        mainURLRe   = regexp.MustCompile(`(?m)^\s*MAIN_URL\s*=\s*["']([^"']+)["']`)
        useridRe    = regexp.MustCompile(`(?m)^\s*userid\s*=\s*(\d+)\s*$`)
        storageRe   = regexp.MustCompile(`(?m)STORAGE_PATH\s*=\s*os\.path\.join\(APPDATA,\s*["']([^"']+)["']\)`)
        endpointRe  = regexp.MustCompile(`MAIN_URL\s*\+\s*["'](/[a-z_]+)["']`)
        urlPrefixRe = regexp.MustCompile(`https?://[A-Za-z0-9.\-]+`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[PentagonStealer] usage: pentagonstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[PentagonStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[PentagonStealer] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                if start, entries, pyver := findCArchive(data); start != 0 && len(entries) > 0 {
                        return handlePyInstaller(data, start, entries, pyver, rep)
                }
                fmt.Println("[PentagonStealer] PE file without a PyInstaller CArchive; not this family")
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

// identified requires a weight-3 family-exclusive anchor (gate URL or
// mutex-marker dir), or BOTH w2 protocol headers together.
func identified(score int, hits []string) bool {
        hasW3 := false
        for _, a := range anchors {
                if a.uniq && a.weight >= 3 {
                        for _, h := range hits {
                                if h == a.val {
                                        hasW3 = true
                                }
                        }
                }
        }
        if hasW3 {
                return true
        }
        // The X-User-Identifier + X-Trace-ID pair alone (w2+w2) identifies
        // per the analysis §8 supporting rule.
        hasUID, hasTrace := false, false
        for _, h := range hits {
                if h == "X-User-Identifier" {
                        hasUID = true
                }
                if h == "X-Trace-ID" {
                        hasTrace = true
                }
        }
        return hasUID && hasTrace
}

// ---------------------------------------------------------------- source --

func handleSource(data []byte, rep *grabberkit.Report) error {
        text := string(data)
        score, hits := scoreAnchors([]string{text})
        if !identified(score, hits) {
                if len(hits) > 0 {
                        fmt.Printf("[PentagonStealer] only weak/shared markers (%s); below the anchor gate; not identified\n", strings.Join(hits, ","))
                } else {
                        fmt.Println("[PentagonStealer] no Pentagon Stealer anchors; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[PentagonStealer] identified source via %s (score %d)\n", strings.Join(hits, ","), score)

        fields := map[string]string{}
        seenIoc := map[string]bool{}
        if m := mainURLRe.FindStringSubmatch(text); m != nil {
                fields["MAIN_URL"] = m[1]
                seenIoc[m[1]] = true
                rep.AddIoc(m[1])
        }
        if m := useridRe.FindStringSubmatch(text); m != nil {
                fields["userid"] = m[1]
        }
        if m := storageRe.FindStringSubmatch(text); m != nil {
                fields["STORAGE_PATH"] = m[1]
        }
        var eps []string
        seenEp := map[string]bool{}
        for _, m := range endpointRe.FindAllStringSubmatch(text, -1) {
                if !seenEp[m[1]] {
                        seenEp[m[1]] = true
                        eps = append(eps, m[1])
                }
        }
        if fields["MAIN_URL"] != "" && len(eps) > 0 {
                var full []string
                for _, ep := range eps {
                        full = append(full, fields["MAIN_URL"]+ep)
                }
                rep.Config["endpoints"] = full
        }
        // Protocol identifiers (headers).
        if strings.Contains(text, "X-User-Identifier") {
                fields["protocol_header_userid"] = "X-User-Identifier: <userid>"
        }
        if strings.Contains(text, "X-Trace-ID") {
                fields["protocol_header_trace"] = "X-Trace-ID: <log_uuid>"
        }
        // Kit IOC constants (gate droplet URLs).
        for _, ioc := range kitIocConsts {
                if strings.Contains(text, ioc) && !seenIoc[ioc] {
                        seenIoc[ioc] = true
                        rep.AddIoc(ioc)
                }
        }

        rep.Variant = "stub_source"
        if fields["MAIN_URL"] == "https://stealer.cy" && fields["userid"] == "3" {
                rep.ConfigNotes = "template stub: gate https://stealer.cy with the author's demo operator id 3 (hand-edited config; no builder ships)"
        } else if fields["MAIN_URL"] != "" {
                rep.ConfigNotes = "configured source: MAIN_URL gate + operator userid recovered (plaintext, no crypto)"
        }
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "Pentagon Stealer stub source (gate-server variant: create_log/log_uuid upload protocol, Exodus/Atomic app.asar injection from /exodus and /atomic)"})
        rep.Config["fields"] = fields
        fmt.Printf("[PentagonStealer] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// ---------------------------------------------------------- PyInstaller --

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
        fmt.Printf("[PentagonStealer] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)

        var strs []string
        entryScript := ""
        for _, e := range entries {
                if e.CmprLen > 32<<20 {
                        continue
                }
                if e.Type == 's' && strings.Contains(e.Name, "main") {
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
                fmt.Printf("[PentagonStealer] entry script member: %q\n", entryScript)
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "entry-script",
                        Detail: "main entry member (the config-bearing stub pyc)"})
        }

        score, hits := scoreAnchors(strs)
        if !identified(score, hits) {
                fmt.Printf("[PentagonStealer] PyInstaller archive without Pentagon Stealer anchors (%d points); not this family\n", score)
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[PentagonStealer] identified victim build via %s (score %d)\n", strings.Join(hits, ","), score)
        rep.Variant = "built_sample"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "Pentagon Stealer PyInstaller victim (MAIN_URL gate + userid constants inside the compiled pyc)"})

        fields := map[string]string{}
        seenIoc := map[string]bool{}
        // Gate base URL: constants containing the family-exclusive domain
        // stealer.cy; glued runs (marshal marker byte appended to an ASCII
        // run) are dropped when an exact match exists.
        gates := gateCandidates(strs)
        for _, u := range gates {
                if fields["MAIN_URL"] == "" {
                        fields["MAIN_URL"] = u
                }
                if !seenIoc[u] {
                        seenIoc[u] = true
                        rep.AddIoc(u)
                }
        }
        // Endpoints among the constants.
        var eps []string
        seenEp := map[string]bool{}
        for _, ep := range endpointPaths {
                for _, s := range strs {
                        if strings.Contains(s, ep) {
                                if !seenEp[ep] {
                                        seenEp[ep] = true
                                        eps = append(eps, ep)
                                }
                                break
                        }
                }
        }
        if fields["MAIN_URL"] != "" && len(eps) > 0 {
                var full []string
                for _, ep := range eps {
                        full = append(full, fields["MAIN_URL"]+ep)
                }
                rep.Config["endpoints"] = full
        }
        if strings.Contains(strings.Join(strs, "\n"), "X-User-Identifier") {
                fields["protocol_header_userid"] = "X-User-Identifier: <userid>"
        }
        if strings.Contains(strings.Join(strs, "\n"), "X-Trace-ID") {
                fields["protocol_header_trace"] = "X-Trace-ID: <log_uuid>"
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
        if fields["MAIN_URL"] == "" {
                rep.ConfigNotes = "identified victim build but the MAIN_URL gate constant not recovered (obfuscated build)"
        } else {
                rep.ConfigNotes = "built sample: MAIN_URL gate + endpoint set recovered from the marshalled pyc constants (plaintext, no crypto)"
        }
        fmt.Printf("[PentagonStealer] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}

// gateCandidates extracts the gate base-URL candidates (strings carrying
// the family-exclusive domain), dropping glued runs that extend an exact
// candidate by the marshal marker byte.
func gateCandidates(strs []string) []string {
        candSet := map[string]bool{}
        for _, s := range strs {
                if strings.Contains(s, "stealer.cy") {
                        u := urlPrefixRe.FindString(s)
                        if u == "" {
                                u = s
                        }
                        candSet[u] = true
                }
        }
        var cands []string
        for u := range candSet {
                cands = append(cands, u)
        }
        sortStrings(cands)
        var out []string
        for _, m := range cands {
                glued := false
                for _, other := range cands {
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
