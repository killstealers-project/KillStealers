// KRYStealerExtractor — KillStealers family extractor for the KRY Stealer
// kit (public GitHub edition, kry213/asdfasdfasf; Python 3 PyInstaller
// onefile, Chinese-language operator facing).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [KRYStealer] progress lines;
//      KRYStealer_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/kry-stealer):
// exactly ONE config field, the module-level Python global
//
//      MAIN_URL = "WEBHOOK_HERE"        (babababa.py:47)
//
// builder.py re.sub-replaces the WEBHOOK_HERE token with the operator
// webhook (verified: single occurrence) and compiles the stub with
// `pyinstaller --onefile --noconsole babababa.py`. In a shipped build the
// webhook is a plaintext UTF-8 constant of the compiled babababa pyc —
// stored as the entry-script member of the PyInstaller CArchive and
// re-exported through PYZ-00.pyz; NO config crypto (victim-data side has
// DPAPI + AES-GCM v10/v11 + Chrome-ABE v20 debug keys, main.py:54-60).
//
// Identification needs the family-specific anchors (anchors.json weight-3
// set): the embed title "KRY Stealer | 新的受害者", the debug string
// "yeah it was ME ALL ALONG NYE NYE", the operator emoji markup
// "<:keyy:1343298302837526528>" and the operator avatar URL
// asd23.jpg. Shared-lineage markers (WEBHOOK_HERE builder token,
// Google(x86) path typo, ABE debug key) never identify alone.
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
        familyLabel = "KRYStealer"
)

type anchor struct {
        val    string
        weight int
        uniq   bool
}

// Identification anchors from work/analysis/kry-stealer/anchors.json.
// uniq=true are the weight-3 family-exclusive markers; the rest are
// shared-lineage corroborators that never gate identification alone.
var anchors = []anchor{
        {"KRY Stealer | 新的受害者", 3, true}, // webhook embed title (brand + operator language)
        {"yeah it was ME ALL ALONG NYE NYE", 3, true}, // dev debug print in zip_to_storage()
        {"<:keyy:1343298302837526528>", 3, true},     // operator Discord-server emoji markup
        {"cdn.discordapp.com/attachments/1408813846013149314/1441806217281409116/asd23.jpg", 3, true}, // operator avatar
        {"B31C6E241AC846728DA9C1FAC4936651CFFB944D143AB816276BCC6DA0284787", 2, false}, // Chrome ABE v20 AES debug key (chromego lineage)
        {"api.gofile.io/servers", 1, false}, // gofile exfil infra
        {"Google(x86)", 1, false},           // shared Chromium path typo (Stealerium lineage)
        {"WEBHOOK_HERE", 1, false},          // builder placeholder token (shared)
}

// Kit IOC constants (analysis §7): operator infrastructure shipping in
// every build; reported when present.
var kitIocConsts = []string{
        "https://cdn.discordapp.com/attachments/1408813846013149314/1441806217281409116/asd23.jpg",
        "https://cdn.discordapp.com/attachments/1343280507835912325/1348286089286258770/circle.png",
        "https://t.me/krystealer",
        "https://api.gofile.io/servers",
        "https://api.ipify.org",
}

var (
        mainURLRe = regexp.MustCompile(`(?m)^\s*MAIN_URL\s*=\s*["']([^"']+)["']`)
        webhookRe = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+`)
        abeKeyRe  = regexp.MustCompile(`B31C6E241AC846728DA9C1FAC4936651CFFB944D143AB816276BCC6DA0284787|E98F37D7F4E1FA433D19304DC2258042090E2D1D7EEA7670D41F738D08729660|CCF8A1CEC56605B8517552BA1A2D061C03A29E90274FB2FCF59BA4B75C392390`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[KRYStealer] usage: krystealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[KRYStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[KRYStealer] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                if start, entries, pyver := findCArchive(data); start != 0 && len(entries) > 0 {
                        return handlePyInstaller(data, start, entries, pyver, rep)
                }
                fmt.Println("[KRYStealer] PE file without a PyInstaller CArchive; not this family")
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

// identified requires at least one weight-3 family-exclusive anchor
// (shared-lineage constants never identify the family).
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
                        fmt.Printf("[KRYStealer] only weak/shared markers (%s); below the anchor gate; not identified\n", strings.Join(hits, ","))
                } else {
                        fmt.Println("[KRYStealer] no KRY Stealer anchors; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[KRYStealer] identified source via %s (score %d)\n", strings.Join(hits, ","), score)

        fields := map[string]string{}
        isBuilder := strings.Contains(text, "WEBHOOK_HERE") && strings.Contains(text, "pyinstaller") && strings.Contains(text, "re.sub")

        // The one config field: MAIN_URL (babababa.py:47; builder re.sub
        // replaces the WEBHOOK_HERE token with the operator webhook).
        mainURL := ""
        if m := mainURLRe.FindStringSubmatch(text); m != nil {
                mainURL = m[1]
        }

        // Kit IOC constants (operator avatar, embed thumbnail, TG, exfil hosts).
        seenIoc := map[string]bool{}
        for _, ioc := range kitIocConsts {
                if strings.Contains(text, ioc) {
                        seenIoc[ioc] = true
                        rep.AddIoc(ioc)
                }
        }
        if m := abeKeyRe.FindString(text); m != "" {
                fields["abe_debug_keys"] = "present (Chrome-ABE v20 fallback keys, main.py:54-60)"
        }

        switch {
        case isBuilder:
                rep.Variant = "builder"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "builder",
                        Detail: "KRY Stealer builder.py (prompts webhook, re.sub WEBHOOK_HERE into babababa.py, runs pyinstaller --onefile --noconsole)"})
                fields["build_chain"] = "webhook -> re.sub(WEBHOOK_HERE) -> pyinstaller onefile"
                fields["MAIN_URL"] = "patched into babababa.py at build time (WEBHOOK_HERE token)"
                rep.ConfigNotes = "builder artifact: the stub's MAIN_URL placeholder is replaced by re.sub before the PyInstaller compile"
        default:
                if mainURL == "WEBHOOK_HERE" {
                        rep.Variant = "unbuilt_stub"
                        fields["MAIN_URL"] = mainURL
                        fields["MAIN_URL_placeholder"] = mainURL
                        rep.ConfigNotes = "unbuilt stub: MAIN_URL still carries the WEBHOOK_HERE placeholder (builder re.sub replaces exactly this token)"
                } else if mainURL != "" {
                        rep.Variant = "stub_source"
                        fields["MAIN_URL"] = mainURL
                        rep.AddIoc(mainURL)
                        rep.ConfigNotes = "built source: MAIN_URL carries the operator webhook"
                } else {
                        rep.Variant = "stub_source"
                }
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "stub",
                        Detail: "KRY Stealer stub source (babababa.py archetype; MAIN_URL webhook global, gofile+webhook exfil)"})
        }
        rep.Config["fields"] = fields
        if rep.ConfigNotes == "" {
                rep.ConfigNotes = "config = single plaintext MAIN_URL literal (no crypto); shipped builds carry it inside the PyInstaller pyc"
        }
        fmt.Printf("[KRYStealer] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// ---------------------------------------------------------- PyInstaller --

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
        fmt.Printf("[KRYStealer] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)

        // Inflate every member (entry scripts + binaries) and the PYZ modules;
        // collect marshal constants and ASCII strings.
        var strs []string
        entryScript := ""
        for _, e := range entries {
                if e.CmprLen > 32<<20 {
                        continue
                }
                if e.Type == 's' && strings.Contains(e.Name, "babababa") {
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
                fmt.Printf("[KRYStealer] entry script member: %q\n", entryScript)
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "entry-script",
                        Detail: "babababa entry member (the config-bearing stub pyc)"})
        }

        score, hits := scoreAnchors(strs)
        if !identified(score, hits) {
                fmt.Printf("[KRYStealer] PyInstaller archive without KRY Stealer anchors (%d points); not this family\n", score)
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[KRYStealer] identified victim build via %s (score %d)\n", strings.Join(hits, ","), score)
        rep.Variant = "built_sample"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "KRY Stealer PyInstaller onefile victim (MAIN_URL webhook constant inside the compiled pyc)"})

        fields := map[string]string{}
        // MAIN_URL value: the operator webhook literal among the constants.
        // Matches glued to the next marshal marker byte (ASCII scan) are dropped
        // when an exact-length match exists.
        webhooks := uniqueWebhooks(strs)
        for _, w := range webhooks {
                if fields["MAIN_URL"] == "" {
                        fields["MAIN_URL"] = w
                }
                rep.AddIoc(w)
        }
        if fields["MAIN_URL"] == "" {
                // Unbuilt/scrubbed build: the placeholder constant may survive.
                for _, s := range strs {
                        if s == "WEBHOOK_HERE" {
                                fields["MAIN_URL"] = "WEBHOOK_HERE"
                                fields["MAIN_URL_placeholder"] = "WEBHOOK_HERE"
                                rep.Variant = "unbuilt_stub"
                                break
                        }
                }
        }
        // Kit IOC constants.
        seenIoc := map[string]bool{}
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
                if abeKeyRe.MatchString(s) {
                        fields["abe_debug_keys"] = "present (Chrome-ABE v20 fallback keys)"
                        break
                }
        }
        rep.Config["fields"] = fields
        switch {
        case fields["MAIN_URL"] == "":
                rep.ConfigNotes = "identified victim build but the MAIN_URL constant not recovered (obfuscated loader)"
        case fields["MAIN_URL_placeholder"] != "":
                rep.ConfigNotes = "unbuilt stub inside a PyInstaller bundle: MAIN_URL still WEBHOOK_HERE"
        default:
                rep.ConfigNotes = "built sample: MAIN_URL webhook recovered from the marshalled pyc constants (plaintext, no crypto)"
        }
        fmt.Printf("[KRYStealer] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// uniqueWebhooks collects the webhook-shaped constants, deduping exact
// matches and dropping runs that merely extend an exact match by 1-2 bytes
// (the marshal marker byte of the next constant glued to an ASCII run).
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
