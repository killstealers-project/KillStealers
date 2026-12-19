// HazardV2Extractor — KillStealers family extractor for the Hazard Token
// Grabber v2 kit (Rdimo lineage, S1LKT0UCH/Gumbobr0t repost; Python 3.10
// stub shipped as a PyInstaller onefile --noconsole EXE).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [HazardV2] progress lines;
//      HazardV2_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/hazard-v2): the
// victim payload hazard.py carries the operator config as a top-level dict
// literal `config = {...}` (lines 40-93): 'webhook' holds the plain
// placeholder "WEBHOOK_URL" that tools/builder.py substitutes with a plain
// data.replace("WEBHOOK_URL", webhook) (builder.py:23) — NO crypto at all —
// plus five boolean toggles (kill_processes, startup, hide_self,
// anti_debug, auto_buy_nitro) and the blackListedPrograms process list.
// In a shipped EXE those become plain marshal string/bool constants of the
// hazard.pyc entry member inside the PyInstaller CArchive (mirrored in
// PYZ-00.pyz). The extractor therefore (1) identifies via the family
// anchor strings (class name Hazard_Token_Grabber_V2, embed author "Just
// ran Hazard Token Grabber-v2", credit footer "Grabber By Rdimo", ...),
// (2) parses the CArchive/PYZ for the hazard member and walks its marshal
// constant stream for the config dict (webhook value / placeholder, five
// toggles, blacklisted programs), and (3) falls back to a whole-file
// webhook regex when the archive leg is unavailable. Source-level kit
// artifacts (hazard.py / builder.py) are handled by the same anchor gate
// and a source-dict parse.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "fmt"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.1.0"
        familyLabel = "HazardV2"
)

type anchor struct {
        val    string
        weight int
        uniq   bool
}

// Family-specific anchors (work/analysis/hazard-v2/anchors.json). The two
// weight-1 markers are cross-family generics (dQw4w9WgXcQ shared with
// kematian/kayzo/kry/krysa; WEBHOOK_URL a common Python-kit placeholder)
// and never count toward identification on their own.
var anchors = []anchor{
        {"Hazard_Token_Grabber_V2", 3, true},          // stub class name, survives into the pyc
        {"Just ran Hazard Token Grabber-v2", 3, true}, // exfil embed author
        {"Grabber By Rdimo", 3, true},                 // loot-file header/footer credit
        {"Rdmo1TheGoat", 2, true},                     // BetterDiscord anti-exfil tamper marker
        {"auto_buy__TRUE__injection.js", 2, true},     // Rose-Injector fetch path
        {"Hazard-v2-[", 2, true},                      // loot zip name prefix
        {"Hazard-Grabber", 2, true},                   // builder title / stub comment
        {"dQw4w9WgXcQ", 1, false},
        {"WEBHOOK_URL", 1, false},
}

// config dict keys in source order (hazard.py lines 40-93).
var (
        boolKeys = []string{"kill_processes", "startup", "hide_self", "anti_debug", "auto_buy_nitro"}
        listKey  = "blackListedPrograms"
        allKeys  = []string{"webhook", "kill_processes", "startup", "hide_self", "anti_debug", "auto_buy_nitro", "blackListedPrograms"}
)

var (
        webhookRe = regexp.MustCompile(`https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+`)
        // source-level dict parses
        srcWebhookRe = regexp.MustCompile(`'webhook'\s*:\s*"([^"]*)"`)
        srcBoolRe    = regexp.MustCompile(`'(kill_processes|startup|hide_self|anti_debug|auto_buy_nitro)'\s*:\s*(True|False)`)
        srcListRe    = regexp.MustCompile(`(?s)blackListedPrograms'?\s*:?\s*\[(.*?)\]`)
        srcItemRe    = regexp.MustCompile(`"([A-Za-z0-9_.-]+)"`)
        // kit IOC URLs referenced by the stub (charset stops at quotes/parens
        // so trailing Python syntax is not swallowed)
        iocRe = regexp.MustCompile(`https?://(?:raw\.githubusercontent\.com/DamagingRose/|ipinfo\.io/|cdn\.discordapp\.com/attachments/)[A-Za-z0-9_./%?=&#+~,;:-]*[A-Za-z0-9_./%?=&#+~-]`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[HazardV2] usage: hazardv2extractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[HazardV2] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[HazardV2] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                start, entries, pyver := grabberkit.CArchive(data)
                if start != 0 && len(entries) > 0 {
                        return handlePyInstaller(data, start, entries, pyver, rep)
                }
                // PE without a PyInstaller archive: anchors can only survive as
                // raw bytes in an uncompressed or appended region.
                score, hits := scoreAnchors([]string{string(data)})
                if !identified(score, hits) {
                        fmt.Println("[HazardV2] PE file without a PyInstaller CArchive and no Hazard anchors; not this family")
                        return rep.EmitChecked()
                }
                rep.Identified = true
                fmt.Printf("[HazardV2] identified via raw-byte anchors %s (score %d)\n", strings.Join(hits, ","), score)
                scanWebhookStrings(grabberkit.ASCIIStrings(data, 8), rep, "raw")
                return rep.EmitChecked()
        }
        return handleSource(data, rep)
}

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

// ------------------------------------------------------------------ source --

func handleSource(data []byte, rep *grabberkit.Report) error {
        text := string(data)
        score, hits := scoreAnchors([]string{text})
        if !identified(score, hits) {
                fmt.Println("[HazardV2] no Hazard Token Grabber v2 anchors; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[HazardV2] identified source artifact via %s (score %d)\n", strings.Join(hits, ","), score)

        fields := map[string]string{}
        var phs []string
        switch {
        case srcWebhookRe.MatchString(text):
                // hazard.py stub source: the config dict literal is intact.
                wh := srcWebhookRe.FindStringSubmatch(text)[1]
                for _, m := range srcBoolRe.FindAllStringSubmatch(text, -1) {
                        fields[m[1]] = m[2]
                }
                if m := srcListRe.FindStringSubmatch(text); m != nil {
                        n := 0
                        for range srcItemRe.FindAllStringSubmatch(m[1], -1) {
                                n++
                        }
                        fields[listKey] = fmt.Sprintf("list (%d process names)", n)
                }
                if wh == "WEBHOOK_URL" || wh == "" {
                        fields["webhook"] = "WEBHOOK_URL"
                        phs = append(phs, "WEBHOOK_URL")
                        rep.Variant = "unbuilt_stub"
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:   "stub",
                                Detail: "hazard.py source template with the config dict intact (webhook placeholder WEBHOOK_URL)",
                        })
                        rep.ConfigNotes = "unbuilt stub: config['webhook'] = \"WEBHOOK_URL\" placeholder intact; builder.py substitutes it via data.replace (no crypto)"
                } else {
                        fields["webhook"] = wh
                        rep.Variant = "built_sample"
                        rep.AddIoc(wh)
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:   "stub",
                                Detail: "hazard.py source with the operator webhook substituted",
                        })
                }
        case strings.Contains(text, "pyinstaller") && strings.Contains(text, "hazard.py"):
                // builder.py: interactive builder (window title 'Hazard-Grabber Builder').
                rep.Variant = "builder"
                fields["webhook"] = "WEBHOOK_URL"
                phs = append(phs, "WEBHOOK_URL")
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "builder",
                        Detail: "tools/builder.py interactive builder (WEBHOOK_URL replace + pyinstaller --noconsole --onefile)",
                })
                rep.ConfigNotes = "builder artifact: reads operator webhook, replaces WEBHOOK_URL in src/hazard.py, runs pyinstaller, then reverts the source"
        default:
                rep.Variant = "kit-artifact"
                rep.ConfigNotes = "family artifact without the config dict (identification-only)"
        }

        // Kit IOC URLs present in this artifact.
        for _, u := range iocRe.FindAllString(text, -1) {
                rep.AddIoc(u)
        }
        rep.Config["fields"] = fields
        if len(phs) > 0 {
                rep.Config["placeholder_fields"] = phs
        }
        fmt.Printf("[HazardV2] identified=true variant=%s fields=%d iocs=%d\n", rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// ------------------------------------------------------------- PyInstaller --

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
        fmt.Printf("[HazardV2] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)

        // Identification: family anchors inside the inflated members (the pyc
        // constants are zlib-compressed in the archive, so raw-byte scans miss
        // them); the module/entry name 'hazard' is only a location hint.
        var hazardBuf []byte
        var anchorHits []string
        for i := range entries {
                if entries[i].CmprLen > 8<<20 {
                        continue
                }
                buf, ok := grabberkit.EntryData(data, start, entries[i])
                if !ok || len(buf) == 0 {
                        continue
                }
                strs := grabberkit.MarshalStringsFast(buf)
                if entries[i].Name == "hazard" {
                        hazardBuf = buf
                }
                _, hits := scoreAnchors(strs)
                anchorHits = append(anchorHits, hits...)
                // PYZ-00.pyz: walk modules for the hazard member too.
                if strings.HasPrefix(entries[i].Name, "PYZ") {
                        for _, me := range grabberkit.PYZEntries(buf) {
                                if me.Name != "hazard" {
                                        continue
                                }
                                if pyc := grabberkit.PYZModuleData(buf, me); len(pyc) > 0 {
                                        hazardBuf = pyc
                                }
                        }
                }
        }
        anchorScore, hits := scoreAnchors(uniqueOf(anchorHits))
        if !identified(anchorScore, hits) {
                fmt.Println("[HazardV2] PyInstaller archive without Hazard Token Grabber v2 anchors; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[HazardV2] identified via %s\n", strings.Join(uniqueOf(anchorHits), ","))
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "Hazard Token Grabber v2 PyInstaller onefile (python " + fmt.Sprint(pyver) + ")"})

        if hazardBuf != nil {
                scanHazardPyc(hazardBuf, rep)
        } else {
                rep.Variant = "built_sample"
                rep.ConfigNotes = "hazard member not recovered from the archive; config lives in the hazard.pyc entry constants"
                scanWebhookStrings(grabberkit.ASCIIStrings(data, 8), rep, "whole-file fallback sweep")
        }
        fmt.Printf("[HazardV2] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// scanHazardPyc walks the marshalled constant stream of the hazard entry
// pyc for the config dict (layout-independent: works for both the
// LOAD_CONST key/value interleaved serialization and the
// BUILD_CONST_KEY_MAP keys-tuple layout), plus the kit IOC URLs.
func scanHazardPyc(pyc []byte, rep *grabberkit.Report) {
        items := constStream(pyc)
        var strs []string
        for _, it := range items {
                if it.kind == 's' {
                        strs = append(strs, it.s)
                }
        }
        strs = append(strs, grabberkit.MarshalStringsFast(pyc)...)

        fields := map[string]string{}
        wh := ""
        for _, s := range strs {
                if m := webhookRe.FindString(s); m != "" {
                        wh = m
                        break
                }
        }
        if wh == "" && containsStr(strs, "WEBHOOK_URL") {
                wh = "WEBHOOK_URL"
        }

        // Associate config keys with their constants. A dict literal compiles
        // one of two ways (CPython 3.x):
        //   (a) adjacent LOAD_CONST key / LOAD_CONST value pairs (older MAP
        //       opcodes) — handled by the adjacent pass below;
        //   (b) BUILD_CONST_KEY_MAP: the VALUE constants precede a folded
        //       keys tuple — webhook string, then the shared True/False
        //       const (the compiler dedups the five equal toggles into one
        //       entry), then the blackListedPrograms name strings, then the
        //       7-key run. Handled by the cluster pass below.
        assoc := map[string]string{}
        for i, it := range items {
                if it.kind != 's' || !isConfigKey(it.s) {
                        continue
                }
                if i+1 < len(items) {
                        nxt := items[i+1]
                        switch nxt.kind {
                        case 'b':
                                assoc[it.s] = nxt.s
                        case 's':
                                if !isConfigKey(nxt.s) {
                                        assoc[it.s] = nxt.s
                                }
                        }
                }
        }
        // (b) keys-run cluster: >=6 distinct config keys back-to-back (the
        // folded keys tuple); the values sit immediately before the run.
        c0 := keyRun(items)
        if c0 >= 0 {
                procs := 0
                i := c0 - 1
                for i >= 0 && items[i].kind == 's' && isProcName(items[i].s) {
                        procs++
                        i--
                }
                var boolVal string
                if i >= 0 && items[i].kind == 'b' {
                        boolVal = items[i].s
                        i--
                }
                var whVal string
                if i >= 0 && items[i].kind == 's' && (webhookRe.MatchString(items[i].s) || items[i].s == "WEBHOOK_URL") {
                        whVal = items[i].s
                }
                if boolVal != "" {
                        for _, k := range boolKeys {
                                if _, ok := assoc[k]; !ok {
                                        assoc[k] = boolVal + " (shared const)"
                                }
                        }
                }
                if whVal != "" {
                        if _, ok := assoc["webhook"]; !ok {
                                assoc["webhook"] = whVal
                        }
                }
                if procs > 3 {
                        assoc[listKey] = fmt.Sprintf("list (%d process names)", procs)
                }
        }
        for _, k := range allKeys {
                if v, ok := assoc[k]; ok {
                        fields[k] = v
                }
        }
        if wh != "" {
                fields["webhook"] = wh
        }
        // Config key constants at least prove the dict even when the value
        // association fails (obfuscated/older marshal layouts).
        for _, k := range allKeys {
                if _, ok := fields[k]; !ok && containsStr(strs, k) {
                        fields[k] = "present (value not recoverable)"
                }
        }

        switch {
        case wh == "WEBHOOK_URL":
                rep.Variant = "unbuilt_stub"
                rep.ConfigNotes = "webhook placeholder WEBHOOK_URL intact in the hazard.pyc constants (builder did not substitute)"
        case wh != "":
                rep.Variant = "built_sample"
                rep.AddIoc(wh)
        default:
                rep.Variant = "built_sample"
                rep.ConfigNotes = "no webhook constant recovered from the hazard.pyc constants"
        }

        // Kit IOC URLs (Rose-Injector fetch, ipinfo, cdn attachments).
        seenIoc := map[string]bool{}
        for _, s := range strs {
                for _, u := range iocRe.FindAllString(s, -1) {
                        if !seenIoc[u] {
                                seenIoc[u] = true
                                rep.AddIoc(u)
                        }
                }
        }
        if len(fields) > 0 {
                rep.Config["fields"] = fields
        }
}

// scanWebhookStrings regex-sweeps any string set (whole-file fallback).
func scanWebhookStrings(strs []string, rep *grabberkit.Report, via string) {
        for _, s := range strs {
                if m := webhookRe.FindString(s); m != "" {
                        rep.AddIoc(m)
                        rep.ConfigNotes += "webhook recovered via " + via + "; "
                        return
                }
        }
}

// ------------------------------------------------------------ marshal walk --

type mitem struct {
        kind byte // 's' string, 'b' bool
        s    string
}

// keyRun locates the BUILD_CONST_KEY_MAP keys run: at least six distinct
// config-key string items back-to-back (the folded keys tuple holds all
// seven keys consecutively). Returns the first item index of the run, or
// -1.
func keyRun(items []mitem) int {
        for a := 0; a < len(items); a++ {
                if items[a].kind != 's' || !isConfigKey(items[a].s) {
                        continue
                }
                seen := map[string]bool{items[a].s: true}
                for j := a + 1; j < len(items); j++ {
                        if items[j].kind != 's' || !isConfigKey(items[j].s) {
                                break
                        }
                        seen[items[j].s] = true
                }
                if len(seen) >= 6 {
                        return a
                }
        }
        return -1
}

// constStream extracts the ordered constant items (strings and booleans)
// from marshalled pyc data, skipping non-constant bytes one at a time —
// layout-independent across py3.4-3.13 (same tolerance contract as
// grabberkit.MarshalStringsFast, but preserving the bool items the hazard
// config dict needs and clearing the marshal ref flag bit 0x80 that marks
// interned strings — the config dict keys compile to 'Z'|0x80 = 0xda).
func constStream(m []byte) []mitem {
        var out []mitem
        for i := 0; i+1 < len(m); {
                c := m[i]
                switch c & 0x7f {
                case 'T':
                        out = append(out, mitem{'b', "true"})
                        i++
                        continue
                case 'F':
                        out = append(out, mitem{'b', "false"})
                        i++
                        continue
                case 'z', 'Z':
                        l := int(m[i+1])
                        if l >= 1 && i+2+l <= len(m) && grabberkit.IsMostlyPrintable(m[i+2:i+2+l]) {
                                out = append(out, mitem{'s', string(m[i+2 : i+2+l])})
                                i += 2 + l
                                continue
                        }
                case 'a', 'A', 's', 't', 'u':
                        if i+5 <= len(m) {
                                l := int(m[i+1]) | int(m[i+2])<<8 | int(m[i+3])<<16 | int(m[i+4])<<24
                                if l >= 1 && l < 1<<22 && i+5+l <= len(m) && grabberkit.IsMostlyPrintable(m[i+5:i+5+l]) {
                                        out = append(out, mitem{'s', string(m[i+5 : i+5+l])})
                                        i += 5 + l
                                        continue
                                }
                        }
                }
                i++
        }
        return out
}

func isConfigKey(s string) bool {
        for _, k := range allKeys {
                if s == k {
                        return true
                }
        }
        return false
}

func isProcName(s string) bool {
        if len(s) < 3 || len(s) > 30 {
                return false
        }
        for i := 0; i < len(s); i++ {
                c := s[i]
                if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
                        return false
                }
        }
        return true
}

func containsStr(xs []string, v string) bool {
        for _, x := range xs {
                if x == v {
                        return true
                }
        }
        return false
}

func uniqueOf(xs []string) []string {
        seen := map[string]bool{}
        var out []string
        for _, x := range xs {
                if !seen[x] {
                        seen[x] = true
                        out = append(out, x)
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
