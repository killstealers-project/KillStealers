// EmpyreanExtractor — KillStealers family extractor for the Empyrean
// Python stealer (addi00000 lineage; Discord/browser token grabber).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [Empyrean] progress lines;
//      Empyrean_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/empyrean):
// the kit has a SINGLE config field — the Discord webhook URL. The
// builder (build.bat) does content.replace('WEBHOOK_URL', <input>) on
// main.py -> built.py -> PyInstaller --onefile --noconsole (UPX 3.96
// optional). In a shipped exe the webhook is a plain string constant of
// the main pyc inside the PyInstaller CArchive ("built" entry, zlib);
// the unbuilt template keeps the literal WEBHOOK_URL in main("WEBHOOK_URL").
// The same URL is re-embedded into the Discord injection payload via
// code.replace("%WEBHOOK%", webhook) at runtime.
//
// Identification anchors (anchors.json, all FP-checked corpus-wide):
// w3 "Empyrean /// Google Chrome Passwords" (exfil artifact header,
// survives into pyc constants), w3 "600 lines of gay code made by
// https://github.com/addi00000" (source comment), w3 "Empyrean" (reg
// value/embed author); w2 ihzoAWl (imgur avatar), addi00000; w1
// WEBHOOK_URL / %WEBHOOK% placeholders, dQw4w9WgXcQ: (generic token
// grabber marker, never identifying alone). PE rule from the analysis
// YARA rec: 2 x w3 or 1 x w3 + 1 x w2.
//
// The sample is parsed statically, never executed. No network. No
// writes outside the CWD JSON artifact.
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
        familyLabel = "Empyrean"
)

type anchor struct {
        val    string
        weight int // 3 = family-unique, 2 = strong, 1 = generic/lineage
}

var anchors = []anchor{
        {"Empyrean /// Google Chrome Passwords", 3}, // exfil artifact header constant
        {"600 lines of gay code made by https://github.com/addi00000", 3},
        {"Empyrean", 3}, // registry Run value / embed author string
        {"ihzoAWl", 2},  // imgur avatar id (https://i.imgur.com/ihzoAWl.jpeg)
        {"addi00000", 2},
        {"WEBHOOK_URL", 1}, // shared build placeholder (rose/toxsteal too)
        {"%WEBHOOK%", 1},   // shared injection placeholder
        {"dQw4w9WgXcQ", 1}, // generic encrypted-token marker
}

// documented kit IOCs (anchors.json §iocs) reported when present.
var kitIOCs = []string{
        "https://i.imgur.com/ihzoAWl.jpeg",
        "https://api.ipify.org",
}

var webhookRe = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+`)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[Empyrean] usage: empyreanextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[Empyrean] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[Empyrean] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                if start, entries, pyver := findCArchive(data); len(entries) > 0 {
                        return handlePyInstaller(data, start, entries, pyver, rep)
                }
                return handleNativePE(data, rep)
        }
        return handleText(data, rep)
}

// ------------------------------------------------------------- scoring --

// scoreAnchors scores the anchor set against a set of haystacks and
// returns (w3count, w2count, hits, score).
func scoreAnchors(hays []string) (int, int, []string, int) {
        w3, w2, score := 0, 0, 0
        var hits []string
        seen := map[string]bool{}
        for _, a := range anchors {
                for _, hay := range hays {
                        if strings.Contains(hay, a.val) && !seen[a.val] {
                                seen[a.val] = true
                                hits = append(hits, a.val)
                                score += a.weight
                                switch {
                                case a.weight >= 3:
                                        w3++
                                case a.weight == 2:
                                        w2++
                                }
                                break
                        }
                }
        }
        return w3, w2, hits, score
}

// identified per the analysis YARA recommendation: 2 x w3 or 1 x w3 + 1 x w2.
func identified(w3, w2 int) bool {
        return w3 >= 2 || (w3 >= 1 && w2 >= 1)
}

// --------------------------------------------------------- PyInstaller --

// findCArchive locates the PyInstaller CArchive robustly for both the
// classic 24-byte cookie and the newer 88-byte pylibname cookie; the
// TOC always sits immediately before the cookie and appended data
// (Authenticode chains) may trail it.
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
        if pkgLen <= 0 || pkgLen > len(data) || tocLen < 18 {
                return grabberkit.CArchive(data)
        }
        cookieLens := []int{24, 88}
        if bytes.HasPrefix(data[cookiePos+24:], []byte("python")) {
                cookieLens = []int{88, 24}
        }
        if cookiePos-tocLen >= 0 {
                if entries := parseTOCAt(data, cookiePos-tocLen, tocLen); len(entries) > 0 {
                        if start := cookiePos - tocLen - toc; start >= 0 {
                                return start, entries, pyver
                        }
                }
        }
        for _, cookieLen := range cookieLens {
                start := cookiePos + cookieLen - pkgLen
                if start < 0 || toc < 0 {
                        continue
                }
                if entries := parseTOCAt(data, start+toc, tocLen); len(entries) > 0 {
                        return start, entries, pyver
                }
        }
        return grabberkit.CArchive(data)
}

// parseTOCAt walks a CArchive TOC at tocAbs and requires exact
// consumption with sane fields.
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
                        return nil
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
        if p != end || len(entries) < 1 {
                return nil
        }
        return entries
}

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
        fmt.Printf("[Empyrean] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)

        // Collect the inflated script/module entries for anchor + webhook
        // scanning (config constants are plaintext in the pyc marshal data).
        var blobs [][]byte
        var mainName string
        for i := range entries {
                if entries[i].Type != 's' && entries[i].Type != 'm' {
                        continue
                }
                if entries[i].CmprLen > 8<<20 {
                        continue
                }
                buf, ok := grabberkit.EntryData(data, start, entries[i])
                if !ok || len(buf) == 0 {
                        continue
                }
                if entries[i].Type == 's' && !strings.HasPrefix(entries[i].Name, "pyi") &&
                        !strings.HasPrefix(entries[i].Name, "pyiboot") {
                        if mainName == "" {
                                mainName = entries[i].Name
                        }
                }
                blobs = append(blobs, buf)
        }
        hays := []string{string(data)}
        for _, b := range blobs {
                hays = append(hays, string(b))
        }
        w3, w2, hits, _ := scoreAnchors(hays)
        if !identified(w3, w2) {
                fmt.Println("[Empyrean] PyInstaller archive without Empyrean anchors; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[Empyrean] identified built exe via %s (w3=%d w2=%d)\n", strings.Join(hits, ","), w3, w2)
        rep.Variant = "built_sample"
        rep.Components = append(rep.Components, grabberkit.Comp{Type: "stub",
                Version: fmt.Sprintf("python %d", pyver),
                Detail:  fmt.Sprintf("PyInstaller onefile build of built.py (main entry %q), single-field webhook config", mainName)})

        fields := map[string]string{}
        var iocs []string
        // Preferred source: exact marshal string constants (proper string
        // boundaries; the raw regex can absorb an adjacent marshal tag byte).
        for _, b := range blobs {
                for _, s := range grabberkit.MarshalStringsFast(b) {
                        if m := webhookRe.FindString(s); m != "" {
                                if fields["webhook"] == "" {
                                        fields["webhook"] = m
                                }
                                iocs = append(iocs, m)
                        }
                        if s == "WEBHOOK_URL" && fields["webhook"] == "" {
                                fields["webhook"] = "WEBHOOK_URL"
                                rep.Variant = "unbuilt_stub"
                                rep.ConfigNotes = "template pyc with WEBHOOK_URL literal still intact (builder string-replace not applied)"
                        }
                }
        }
        // Fallback: regex over the raw inflated bytes (stripped/odd layouts).
        for _, b := range blobs {
                for _, m := range webhookRe.FindAllString(string(b), 4) {
                        if fields["webhook"] == "" {
                                fields["webhook"] = m
                        }
                        iocs = append(iocs, m)
                }
                if strings.Contains(string(b), "WEBHOOK_URL") && fields["webhook"] == "" {
                        fields["webhook"] = "WEBHOOK_URL"
                        rep.Variant = "unbuilt_stub"
                        rep.ConfigNotes = "template pyc with WEBHOOK_URL literal still intact (builder string-replace not applied)"
                }
        }
        for _, v := range dedupe(iocs) {
                rep.AddIoc(v)
        }
        if len(fields) > 0 {
                rep.Config["fields"] = fields
        } else {
                rep.ConfigNotes = "identified build; webhook constant not recovered (obfuscated or stripped pyc)"
        }
        reportKitIOCs(hays, rep)
        fmt.Printf("[Empyrean] identified=true variant=%s fields=%d iocs=%d\n", rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// reportKitIOCs adds the documented kit IOCs when present in the sample.
func reportKitIOCs(hays []string, rep *grabberkit.Report) {
        for _, ioc := range kitIOCs {
                for _, hay := range hays {
                        if strings.Contains(hay, strings.TrimPrefix(ioc, "https://")) || strings.Contains(hay, ioc) {
                                rep.AddIoc(ioc)
                                break
                        }
                }
        }
}

// ------------------------------------------------------------- native --

func handleNativePE(data []byte, rep *grabberkit.Report) error {
        if bytes.Contains(data, []byte("UPX!")) {
                fmt.Println("[Empyrean] PE without a PyInstaller CArchive but UPX-packed; run the UPX unpacker first")
                rep.ConfigNotes = "UPX-packed PE without a parseable PyInstaller CArchive; unpack (toolsrc/upxunpacker / upx -d) and re-run"
                return rep.EmitChecked()
        }
        fmt.Println("[Empyrean] PE without a PyInstaller CArchive; not this family")
        return rep.EmitChecked()
}

// --------------------------------------------------------------- text --

func handleText(data []byte, rep *grabberkit.Report) error {
        if !grabberkit.IsMostlyPrintable(data) {
                fmt.Println("[Empyrean] binary without known structure; not this family")
                return rep.EmitChecked()
        }
        text := string(data)
        hays := []string{text}
        w3, w2, hits, _ := scoreAnchors(hays)
        if !identified(w3, w2) {
                fmt.Println("[Empyrean] no Empyrean anchors in text artifact; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[Empyrean] identified source via %s (w3=%d w2=%d)\n", strings.Join(hits, ","), w3, w2)
        fields := map[string]string{}
        switch {
        case strings.Contains(text, `main("WEBHOOK_URL")`):
                rep.Variant = "unbuilt_source"
                fields["webhook"] = "WEBHOOK_URL"
                rep.ConfigNotes = "unbuilt template: main(\"WEBHOOK_URL\") placeholder intact (build.bat replaces the literal with the operator webhook, then PyInstaller builds built.py)"
                rep.Components = append(rep.Components, grabberkit.Comp{Type: "stub-template",
                        Detail: "Empyrean main.py source template (single webhook field; Chrome/Discord token grabber)"})
        case strings.Contains(text, "content.replace('WEBHOOK_URL'"):
                rep.Variant = "builder"
                rep.Components = append(rep.Components, grabberkit.Comp{Type: "builder",
                        Detail: "Empyrean build.bat builder (string-replace of WEBHOOK_URL -> built.py -> PyInstaller onefile --noconsole + UPX 3.96)"})
                fields["webhook"] = "%operator-input%"
        default:
                rep.Variant = "source"
                rep.Components = append(rep.Components, grabberkit.Comp{Type: "source",
                        Detail: "Empyrean kit source artifact"})
        }
        if m := webhookRe.FindString(text); m != "" {
                rep.Variant = "built_source"
                fields["webhook"] = m
                rep.AddIoc(m)
        }
        rep.Config["fields"] = fields
        reportKitIOCs(hays, rep)
        fmt.Printf("[Empyrean] identified=true variant=%s fields=%d iocs=%d\n", rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// ---------------------------------------------------------------- misc --

// dedupe removes duplicates and collapses regex overruns (entries that
// merely extend another entry with trailing marshal-tag bytes).
func dedupe(xs []string) []string {
        seen := map[string]bool{}
        var out []string
        for _, x := range xs {
                if x == "" || seen[x] {
                        continue
                }
                seen[x] = true
                // drop entries that are another entry + trailing overrun chars
                for _, y := range xs {
                        if y != x && len(y) < len(x) && strings.HasPrefix(x, y) {
                                delete(seen, x)
                                x = ""
                                break
                        }
                }
                if x == "" {
                        continue
                }
                out = append(out, x)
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
