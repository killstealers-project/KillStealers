// CStealerExtractor — KillStealers family extractor for the CStealer kit
// (open-source Python Discord stealer; leetspeak-identified source, Turkish
// authoring community contacts, stealer.to webhook protection).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [CStealer] progress lines;
//      CStealer_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/cstealer):
// the C2 is the module-level Python global `h00k` in cstealer.py
// (cstealer.py:118, template value "https://stealer.to/post?uniqueid=eee7b6f6").
// The builder POSTs the operator's Discord webhook to https://stealer.to/create
// (webhook-protection proxy), receives a protected_url, and line-replaces
// `h00k = ...` in cstealer.py (builder.pyw:24-36) before running
// `pyinstaller cstealer.py --noconsole --onefile`. There is NO config crypto:
// in a shipped exe the protected URL is a marshalled string constant of the
// main script (CArchive/PYZ). All secondary "config" is fetched at runtime
// from rentry.co pastes (cname u4tup, smallcname 5crcu, footerc dfghg,
// words 5uu99, discord-injection), with the brand avatar
// https://media.discordapp.net/.../1111364181032177766/cs.png.
//
// Identification anchors (anchors.json): weight-3 stealer.to endpoints, the
// leetspeak identifiers (L04DUr118 / G108411NF0 / D3CrYP7V41U3 / Z1PF01D3r /
// G37D474), the cs.png avatar URL; weight-2 rentry config pastes, t.me
// channels, eee7b6f6, injeCTmED0cT0r_cont. Generic markers (dQw4w9WgXcQ,
// rentry.co alone, pyinstaller) are never used for ID.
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
        familyLabel = "CStealer"
)

type anchor struct {
        val    string
        weight int
        uniq   bool
}

var anchors = []anchor{
        {"stealer.to/", 3, true},                                     // webhook-protection service (create/post endpoints)
        {"L04DUr118", 3, true},                                       // leet uploader function
        {"G108411NF0", 3, true},                                      // leet sysinfo function (family naming style)
        {"D3CrYP7V41U3", 3, true},                                    // leet browser-decrypt function
        {"Z1PF01D3r", 3, true},                                       // leet zip builder
        {"G37D474", 3, true},                                         // leet grab-data function
        {"1111364181032177766/cs.png", 3, true},                     // webhook avatar constant
        {"rentry.co/u4tup/raw", 2, true},                             // remote config paste (+ 5crcu/dfghg/5uu99)
        {"t.me/cstealerr", 2, true},                                  // TG channel (+ t.me/creal_stealer)
        {"eee7b6f6", 2, true},                                        // template stealer.to uniqueid
        {"injeCTmED0cT0r_cont", 2, true},                             // leet injection variable
}

var (
        h00kRe     = regexp.MustCompile(`h00k\s*=\s*["']([^"']+)["']`)
        c2Re       = regexp.MustCompile(`https?://stealer\.to/post\?uniqueid=[A-Za-z0-9]+`)
        rentryRe   = regexp.MustCompile(`https?://rentry\.co/[A-Za-z0-9-]+/raw`)
        avatarRe   = regexp.MustCompile(`https?://media\.discordapp\.net/attachments/\d+/\d+/cs\.png`)
        webhookRe  = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+`)
)

// kitIocConsts are the documented secondary URLs (analysis §7).
var kitIocConsts = []string{
        "https://stealer.to/create",
        "https://stealer.to/post?uniqueid=eee7b6f6",
        "https://rentry.co/u4tup/raw",
        "https://rentry.co/5crcu/raw",
        "https://rentry.co/dfghg/raw",
        "https://rentry.co/5uu99/raw",
        "https://rentry.co/discord-injection/raw",
        "https://media.discordapp.net/attachments/1111364024408494140/1111364181032177766/cs.png",
        "https://t.me/cstealerr",
        "https://t.me/creal_stealer",
        "https://geolocation-db.com/jsonp/",
        "https://api.ipify.org",
        "https://checkip.amazonaws.com",
}

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[CStealer] usage: cstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[CStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[CStealer] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                if start, entries, pyver := findCArchive(data); start != 0 && len(entries) > 0 {
                        return handlePyInstaller(data, start, entries, pyver, rep)
                }
                fmt.Println("[CStealer] PE file without a PyInstaller CArchive; not this family")
                return rep.EmitChecked()
        }
        return handleSource(data, rep)
}

// findCArchive is the robust PyInstaller locator (TOC directly before the
// cookie, both 24- and 64-byte cookie layouts, works when a certificate is
// appended after the cookie).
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
                        fmt.Printf("[CStealer] only weak markers (%s); below the anchor gate; not identified\n", strings.Join(hits, ","))
                } else {
                        fmt.Println("[CStealer] no CStealer anchors; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[CStealer] identified source via %s (score %d)\n", strings.Join(hits, ","), score)

        fields := map[string]string{}
        // The builder POSTs the operator webhook to stealer.to/create and
        // line-replaces h00k in cstealer.py (builder.pyw:24-36); the stub only
        // ever references the /post endpoint.
        isBuilder := strings.Contains(text, "stealer.to/create")

        if isBuilder {
                fields["h00k"] = "line-replaced at build with the stealer.to protected_url"
        } else if m := h00kRe.FindStringSubmatch(text); m != nil {
                fields["h00k"] = m[1]
                rep.AddIoc(m[1])
        }
        // rentry runtime-config constants.
        for _, m := range rentryRe.FindAllStringSubmatch(text, -1) {
                key := "remote_config"
                switch {
                case strings.Contains(m[0], "u4tup"):
                        key = "cname_paste"
                case strings.Contains(m[0], "5crcu"):
                        key = "smallcname_paste"
                case strings.Contains(m[0], "dfghg"):
                        key = "footer_paste"
                case strings.Contains(m[0], "5uu99"):
                        key = "wordlist_paste"
                case strings.Contains(m[0], "discord-injection"):
                        key = "injection_paste"
                }
                if _, dup := fields[key]; !dup {
                        fields[key] = m[0]
                        rep.AddIoc(m[0])
                }
        }
        if m := avatarRe.FindString(text); m != "" {
                fields["brand_avatar"] = m
                rep.AddIoc(m)
        }

        switch {
        case isBuilder:
                rep.Variant = "builder"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "builder",
                        Detail: "CStealer builder (customtkinter GUI 'CStealer Builder ~ Version 1.3'; POSTs webhook to stealer.to/create, line-replaces h00k, runs PyInstaller --onefile)"})
                fields["build_chain"] = "webhook -> stealer.to/create -> protected_url -> h00k line-replace -> pyinstaller"
                fields["template_uniqueid"] = "eee7b6f6"
                rep.ConfigNotes = "builder artifact: the operator webhook is proxied through stealer.to; the stub is rebuilt with the protected URL as the module-level global h00k"
        default:
                if len(fields) > 0 {
                        rep.Variant = "stub_source"
                } else {
                        rep.Variant = "stub_source"
                }
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "stub",
                        Detail: "CStealer payload source (module-level h00k global C2, leetspeak identifiers)"})
                if fields["h00k"] == "https://stealer.to/post?uniqueid=eee7b6f6" {
                        rep.ConfigNotes = "template h00k points at the author's demo account eee7b6f6 (unbuilt template)"
                } else if fields["h00k"] != "" {
                        rep.ConfigNotes = "built source: h00k carries the operator's stealer.to-protected webhook"
                }
        }
        rep.Config["fields"] = fields
        fmt.Printf("[CStealer] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// ---------------------------------------------------------- PyInstaller --

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
        fmt.Printf("[CStealer] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)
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
                fmt.Printf("[CStealer] PyInstaller archive without CStealer anchors (%d points); not this family\n", score)
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[CStealer] identified victim build via %s (score %d)\n", strings.Join(hits, ","), score)
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "CStealer PyInstaller onefile victim (h00k C2 in marshalled main-script constants)"})

        fields := map[string]string{}
        // The C2: the protected webhook URL constant (h00k).
        seenIoc := map[string]bool{}
        for _, s := range strs {
                if m := c2Re.FindString(s); m != "" {
                        if fields["h00k"] == "" {
                                fields["h00k"] = m
                        }
                        if !seenIoc[m] {
                                seenIoc[m] = true
                                rep.AddIoc(m)
                        }
                }
        }
        // rentry pastes + avatar + channels among constants.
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
        for _, s := range strs {
                if strings.HasPrefix(s, "https://rentry.co/") && strings.HasSuffix(s, "/raw") {
                        if fields["remote_config"] == "" {
                                fields["remote_config"] = s
                        }
                }
                if strings.Contains(s, "cs.png") {
                        if fields["brand_avatar"] == "" {
                                fields["brand_avatar"] = s
                        }
                }
        }
        // Direct webhook shape (unprotected build).
        for _, s := range strs {
                if m := webhookRe.FindString(s); m != "" {
                        if fields["webhook_direct"] == "" {
                                fields["webhook_direct"] = m
                        }
                        if !seenIoc[m] {
                                seenIoc[m] = true
                                rep.AddIoc(m)
                        }
                }
        }
        rep.Variant = "built_sample"
        if fields["h00k"] == "" {
                rep.ConfigNotes = "anchors present but the h00k constant not recovered (obfuscated build)"
        } else {
                rep.ConfigNotes = "built sample: h00k (stealer.to protected webhook) recovered from marshalled constants"
        }
        rep.Config["fields"] = fields
        fmt.Printf("[CStealer] identified=true variant=%s fields=%d iocs=%d\n",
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
