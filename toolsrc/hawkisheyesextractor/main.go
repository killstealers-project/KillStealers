// HawkishEyesExtractor — KillStealers family extractor for the Hawkish-Eyes
// kit ("Hawkish-Eyes without Dual Hook" fork by SystemVll; original kit by
// Hawkishx/Nolay/M4T; Hazard Grabber / Wasp-stealer lineage).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [HawkishEyes] progress lines;
//      HawkishEyes_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/hawkish-eyes):
// the stub is main.py whose top-level dict `json_confg` (main.py:84-116)
// holds 31 build-time placeholders. builder.py mk_file() string-replaces
// them: `%_config_4888%` = base64(webhook) into the `webh_secret` key
// (the kit b64-encodes the webhook as an anti-AV trick, changelog v3.3),
// `%PC_CREATOR%` = builder-machine COMPUTERNAME (opsec leak), 29 more
// `%_config_NNN%` toggles/values including 9 clipper wallets under
// SSSSSSSSSS4..12 keys. A shipped build is a PyInstaller onefile whose
// main pyc constants carry the built dict (values plain, webhook b64);
// optionally the whole source is Py-Fuscate-obfuscated first
// (obfuscation.py: marshal.dumps(compile(source,'Py-Fuscate')) then a
// random compressor — lzma/gzip/bz2/zlib — or binascii base64 — chained
// recursively). Victim-side second-stage: inject.js %WEBHOOK% /
// %NAME_CREATOR% / %TRANSFER_URL% patched at runtime.
//
// Extractor legs:
//  1. text/source: identify via family anchors; parse json_confg pairs
//     (template => placeholders intact; leaked built .py => values);
//     inject.js / version.txt / builder.py component legs.
//  2. PyInstaller CArchive (robust cookie parse): inflate entries,
//     flag-aware marshal string scan of 's'/'m' entries; Py-Fuscate blob
//     peeling (zlib/gzip/bz2/base64; lzma layers are flagged, not
//     decoded — no stdlib lzma); pair the json_confg keys-run with the
//     preceding values run; b64-decode webh_secret -> webhook IOC.
//  3. native PE without a CArchive (e.g. UPX-packed build): identify via
//     version-info identity strings (Hawkish Compagny / Sordeal, wide);
//     config not recoverable without unpacking (documented boundary).
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "bytes"
        "compress/bzip2"
        "compress/gzip"
        "compress/zlib"
        "encoding/binary"
        "fmt"
        "io"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion  = "1.0.0"
        familyLabel  = "HawkishEyes"
        peelMaxDepth = 8
)

// anchors from work/analysis/hawkish-eyes/anchors.json. Only the
// family-exclusive entries (0 FP across the whole corpus) identify;
// `buff[3:15]` is a generic chromium-stealer pattern (weight 1, not used
// for identification).
type anchor struct {
        val    string
        weight int
}

var anchors = []anchor{
        {"%_config_4888%", 3}, // json_confg webhook b64 placeholder (main.py:86)
        {"webh_secret", 3},    // json_confg key (main.py:86,338,2187) — survives into built pyc
        {"SystemVll/Hawkish-Eyes/main/inject.js", 3},
        {"Hawkish Compagny", 3}, // version.txt CompanyName (InternalName "Sordeal")
        {"Hawkish Eyes - Builder", 2},
        {"rentry.co/shitonyourAV/raw", 2},
        {"Build Some Eyes", 2},
}

// fieldKeyMap maps json_confg dict keys to canonical config field names.
var fieldKeyMap = map[string]string{
        "creator":            "creator",
        "webh_secret":        "webhook",
        "browsers_files":     "browsers",
        "getav_files":        "antivirus",
        "minecraft_files":    "minecraft",
        "sys_files":          "sysinfo",
        "roblox_files":       "roblox",
        "screen_files":       "screenshot",
        "clipboard_files":    "clipboard",
        "w1f1_files":         "wifi",
        "hide_config":        "hide",
        "ping_config":        "ping",
        "pingtype_config":    "pingtype",
        "killdiscord_config": "kill_discord",
        "fake_error_config":  "fake_error",
        "startup_config":     "startup",
        "chromenject_config":  "chrome_extension_injector",
        "url_srdl":           "injection_url",
        "SSSSSSSSSS1":        "anti_debug",
        "SSSSSSSSSS2":        "disable_defender",
        "SSSSSSSSSS3":        "inject_all_discord_clients",
        "SSSSSSSSSS4":        "ada_wallet",
        "SSSSSSSSSS5":        "clipper_active",
        "SSSSSSSSSS6":        "btc_wallet",
        "SSSSSSSSSS7":        "dash_wallet",
        "SSSSSSSSSS8":        "eth_wallet",
        "SSSSSSSSSS9":        "xchain_wallet",
        "SSSSSSSSSS10":       "pchain_wallet",
        "SSSSSSSSSS11":       "cchain_wallet",
        "SSSSSSSSSS12":       "monero_wallet",
}

// placeholderMap maps the 31 builder placeholders to their json_confg keys
// (builder.py mk_file replace chain, exact order preserved).
var placeholderMap = map[string]string{
        "%_config_4888%":   "webh_secret",
        "%PC_CREATOR%":     "creator",
        "%_config_2211%":   "browsers_files",
        "%_config_6744%":   "getav_files",
        "%_config_6522%":   "minecraft_files",
        "%_config_4454%":   "sys_files",
        "%_config_498%":   "roblox_files",
        "%_config_777%":   "screen_files",
        "%_config_632%":   "ping_config",
        "%_config_555%":   "clipboard_files",
        "%_config_741%":   "w1f1_files",
        "%_config_546%":   "hide_config",
        "%_config_621%":   "pingtype_config",
        "%_config_45666%": "killdiscord_config",
        "%_config_687%":   "fake_error_config",
        "%_config_456%":   "startup_config",
        "%_config_169%":   "chromenject_config",
        "%_config_6511%":  "SSSSSSSSSS1",
        "%_config_141%":   "SSSSSSSSSS2",
        "%_config_119%":   "SSSSSSSSSS3",
        "%_config_41%":    "SSSSSSSSSS4",
        "%_config_118%":   "SSSSSSSSSS5",
        "%_config_185%":   "SSSSSSSSSS6",
        "%_config_1222%":  "SSSSSSSSSS7",
        "%_config_55%":    "SSSSSSSSSS8",
        "%_config_45%":    "SSSSSSSSSS9",
        "%_config_89%":    "SSSSSSSSSS10",
        "%_config_101%":   "SSSSSSSSSS11",
        "%_config_102%":   "SSSSSSSSSS12",
}

var (
        webhookRe  = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}`)
        pairRe     = regexp.MustCompile(`"([A-Za-z0-9_]+)"\s*:\s*f?["']([^"']*)["']`)
        rentryRe   = regexp.MustCompile(`https://rentry\.co/[A-Za-z0-9]+/raw`)
        githubRe   = regexp.MustCompile(`https://(?:raw\.)?githubusercontent?\.com/[^\s"'<>)}\]]+`)
        transferRe = regexp.MustCompile(`https://transfer\.sh/`)
        tmeRe      = regexp.MustCompile(`https://t\.me/\+[A-Za-z0-9_-]+`)
        sordealRe  = regexp.MustCompile(`panel\.sordeal\.com:3000`)
)

const rpcAppID = "1106609314430472224"

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[HawkishEyes] usage: hawkisheyesextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[HawkishEyes] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[HawkishEyes] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                if start, entries, pyver := findCArchive(data); len(entries) > 0 {
                        return handlePyInstaller(data, start, entries, pyver, rep)
                }
                return handleNative(data, rep)
        }
        if grabberkit.IsMostlyPrintable(data) {
                return handleText(data, rep)
        }
        fmt.Println("[HawkishEyes] binary without known structure; not this family")
        return rep.EmitChecked()
}

// ------------------------------------------------------- identification --

func scoreStrings(strs []string) (int, []string) {
        score := 0
        seen := map[string]bool{}
        var hits []string
        for _, s := range strs {
                for _, a := range anchors {
                        if strings.Contains(s, a.val) && !seen[a.val] {
                                seen[a.val] = true
                                hits = append(hits, a.val)
                                score += a.weight
                        }
                }
        }
        return score, hits
}

func identified(score int) bool { return score >= 3 }

// ------------------------------------------------------------ PyInstaller --

// findCArchive locates the PyInstaller CArchive robustly for both the
// classic 24-byte cookie and the newer 88-byte cookie (magic + pkglen +
// toc + toclen + pyvers + 64-byte pylibname). The TOC always sits
// immediately before the cookie; appended data (e.g. Authenticode
// certificates) may trail the cookie, so a whole-file magic search is
// used with the TOC-before-cookie method primary.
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

// parseTOCAt walks a CArchive TOC (big-endian fixed entries) at tocAbs
// and requires it to be consumed exactly with sane fields.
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
        if p != end || len(entries) < 2 {
                return nil
        }
        return entries
}

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
        fmt.Printf("[HawkishEyes] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)

        // Gather candidate strings: raw PE, wide version-info strings, TOC
        // names and inflated entries (main pyc constants + peeled Py-Fuscate
        // layers).
        strs := grabberkit.ASCIIStrings(data, 6)
        strs = append(strs, grabberkit.WideStrings(data, 5)...)
        for i := range entries {
                strs = append(strs, entries[i].Name)
        }
        type entryScan struct {
                name    string
                strs    []string
                layered bool
        }
        var scans []entryScan
        for i := range entries {
                if entries[i].CmprLen > 8<<20 {
                        continue
                }
                switch entries[i].Type {
                case 's', 'm':
                        buf, ok := grabberkit.EntryData(data, start, entries[i])
                        if !ok || len(buf) == 0 {
                                continue
                        }
                        es := entryScan{name: entries[i].Name, strs: scanPycStrings(buf)}
                        if inner, peeled := peelPyFuscate(buf, 0); peeled {
                                es.layered = true
                                es.strs = append(es.strs, inner...)
                        }
                        scans = append(scans, es)
                        strs = append(strs, es.strs...)
                case 'z':
                        buf, ok := grabberkit.EntryData(data, start, entries[i])
                        if !ok || len(buf) == 0 {
                                continue
                        }
                        for _, me := range grabberkit.PYZEntries(buf) {
                                mod := grabberkit.PYZModuleData(buf, me)
                                if len(mod) == 0 {
                                        continue
                                }
                                ms := scanPycStrings(mod)
                                scans = append(scans, entryScan{name: me.Name, strs: ms})
                                strs = append(strs, ms...)
                        }
                }
        }

        score, hits := scoreStrings(strs)
        if !identified(score) {
                fmt.Println("[HawkishEyes] PyInstaller archive without Hawkish markers; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[HawkishEyes] identified via %s (score %d)\n", strings.Join(hits, ","), score)
        rep.Variant = "built_sample"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type: "pyinstaller-stub", Version: fmt.Sprintf("python %d", pyver),
                Detail: fmt.Sprintf("Hawkish-Eyes victim stub, %d CArchive entries", len(entries))})

        // Prefer the entry whose strings carry the most json_confg keys
        // (main script); peeled layers win ties (Py-Fuscate build).
        best, bestKeys := -1, 0
        for j := range scans {
                n := 0
                for _, s := range scans[j].strs {
                        if _, ok := fieldKeyMap[s]; ok {
                                n++
                        }
                }
                if scans[j].layered {
                        n += 100
                }
                if n > bestKeys {
                        bestKeys = n
                        best = j
                }
        }
        fields := map[string]string{}
        placeholders := []string{}
        if best >= 0 {
                placeholders = extractConfigFromStrings(scans[best].strs, fields, rep)
                if scans[best].layered {
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:   "py-fuscate",
                                Detail: "Py-Fuscate-style obfuscation peeled (marshal + compressor chain, obfuscation.py)"})
                        rep.ConfigNotes = "config recovered through the Py-Fuscate layer (lzma layers unsupported by the Go stdlib are the one documented gap)"
                }
        }
        if len(fields) > 0 {
                rep.Config["fields"] = fields
        }
        if len(placeholders) > 0 {
                rep.Config["placeholders"] = placeholders
                rep.Variant = "unbuilt_stub"
                rep.ConfigNotes = "unbuilt template constants (placeholders intact) inside a PyInstaller archive"
        } else if len(fields) == 0 {
                rep.ConfigNotes = "identified by anchors; json_confg values not recoverable from this archive's constants"
        }
        harvestIOCs(strs, rep)
        fmt.Printf("[HawkishEyes] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// ------------------------------------------------------- Py-Fuscate peel --

// peelPyFuscate recovers strings from the inner layers of a
// Py-Fuscate-obfuscated pyc: every marshal TYPE_STRING blob ('s', 4-byte
// len) is pushed through zlib/gzip/bz2/base64 decompression; a result
// starting with a marshal code-object tag is recursively peeled again.
func peelPyFuscate(pyc []byte, depth int) ([]string, bool) {
        if depth > peelMaxDepth {
                return nil, false
        }
        var out []string
        found := false
        for _, blob := range scanMarshalBlobs(pyc) {
                for _, dec := range tryDecompress(blob) {
                        if len(dec) > 1 && (dec[0] == 'c' || dec[0] == 0xE3) {
                                out = append(out, scanPycStrings(dec)...)
                                found = true
                                if inner, ok := peelPyFuscate(dec, depth+1); ok {
                                        out = append(out, inner...)
                                }
                        }
                }
        }
        return out, found
}

// scanMarshalBlobs walks marshal data for TYPE_STRING blobs ('s' + 4-byte
// little-endian length), flag bit tolerated.
func scanMarshalBlobs(m []byte) [][]byte {
        var out [][]byte
        i := 0
        for i+5 <= len(m) {
                if m[i]&0x7f == 's' {
                        l := int(binary.LittleEndian.Uint32(m[i+1:]))
                        if l >= 24 && l < 1<<22 && i+5+l <= len(m) {
                                out = append(out, m[i+5:i+5+l])
                                i += 5 + l
                                continue
                        }
                }
                i++
        }
        return out
}

// tryDecompress pushes one blob through the Py-Fuscate compressors
// (binascii base64, gzip, zlib, bz2; lzma is unsupported by the Go
// stdlib — documented boundary) and returns every successful raw result.
func tryDecompress(blob []byte) [][]byte {
        var out [][]byte
        // binascii.b2a_base64 layer: the bytes literal is base64 text.
        if grabberkit.LooksBase64(string(blob)) {
                if dec, err := grabberkit.B64Std(strings.TrimSpace(string(blob))); err == nil && len(dec) > 1 {
                        out = append(out, dec)
                }
        }
        if zr, err := zlib.NewReader(bytes.NewReader(blob)); err == nil {
                if dec, err := io.ReadAll(zr); err == nil && len(dec) > 1 {
                        out = append(out, dec)
                }
        }
        if zr, err := gzip.NewReader(bytes.NewReader(blob)); err == nil {
                if dec, err := io.ReadAll(zr); err == nil && len(dec) > 1 {
                        out = append(out, dec)
                }
        }
        if dec, err := io.ReadAll(bzip2.NewReader(bytes.NewReader(blob))); err == nil && len(dec) > 1 {
                out = append(out, dec)
        }
        return out
}

// ---------------------------------------------------- marshal string scan --

// scanPycStrings is a flag-bit-aware linear marshal string scanner (a
// MarshalStringsFast twin that also matches type bytes with the marshal
// FLAG_REF bit set, which real pycs use for first occurrences). Strings
// keep file order, which the config pairing relies on.
func scanPycStrings(m []byte) []string {
        var out []string
        i := 0
        for i+2 < len(m) {
                c := m[i] & 0x7f
                switch c {
                case 'z', 'Z': // short ascii/interned (1-byte len)
                        l := int(m[i+1])
                        if l >= 1 && i+2+l <= len(m) && printableASCII(m[i+2:i+2+l]) {
                                out = append(out, string(m[i+2:i+2+l]))
                                i += 2 + l
                                continue
                        }
                case 'a', 'A', 's', 't', 'u': // 4-byte len
                        if i+5 <= len(m) {
                                l := int(binary.LittleEndian.Uint32(m[i+1:]))
                                if l >= 1 && l < 1<<22 && i+5+l <= len(m) && printableASCII(m[i+5:i+5+l]) {
                                        out = append(out, string(m[i+5:i+5+l]))
                                        i += 5 + l
                                        continue
                                }
                        }
                }
                i++
        }
        return out
}

func printableASCII(b []byte) bool {
        n := 0
        for _, c := range b {
                if c >= 0x20 && c < 0x7f {
                        n++
                }
        }
        return n*10 >= len(b)*9
}

// ------------------------------------------------- config from pyc consts --

// extractConfigFromStrings reconstructs the json_confg dict out of the
// marshal string stream. CPython 3.10/3.12 codegen emits a big dict
// literal as interleaved (key, value) const pairs for the head, then a
// trailing chunk of materialized value consts followed by one keys
// tuple (BUILD_CONST_KEY_MAP); interned values (yes/no/none) serialize
// as refs and are absent from a linear scan, so the trailing chunk is
// assigned by value shape (b64 webhook, wallet prefixes, inject.js
// URL). Returns the placeholder list when a template pyc is seen.
func extractConfigFromStrings(strs []string, fields map[string]string, rep *grabberkit.Report) []string {
        knownKey := func(s string) bool { _, ok := fieldKeyMap[s]; return ok }

        // Locate the longest consecutive run of known keys (the keys tuple).
        bestStart, bestLen := -1, 0
        for i := 0; i < len(strs); {
                if !knownKey(strs[i]) {
                        i++
                        continue
                }
                j := i
                for j < len(strs) && knownKey(strs[j]) {
                        j++
                }
                if j-i > bestLen {
                        bestStart, bestLen = i, j-i
                }
                i = j
        }
        placeholders := []string{}

        // Value block: materialized trailing-chunk values immediately before
        // the keys run (walking back over value-shaped, non-key strings).
        blockStart := -1
        if bestLen >= 5 {
                blockStart = bestStart
                for blockStart-1 >= 0 && valuePlausible(strs[blockStart-1]) && bestStart-blockStart < 32 {
                        blockStart--
                }
        }

        // Interleaved head pairs: key at i pairs with strs[i+1] when that
        // value sits before the trailing value block.
        headLimit := len(strs)
        if blockStart >= 0 {
                headLimit = blockStart
        }
        for i := 0; i+1 < headLimit; i++ {
                if !knownKey(strs[i]) {
                        continue
                }
                v := strs[i+1]
                if !valuePlausible(v) {
                        continue
                }
                field := fieldKeyMap[strs[i]]
                if _, isPh := placeholderMap[v]; isPh {
                        placeholders = append(placeholders, v)
                        fields[field] = v
                } else if field == "webhook" && grabberkit.LooksBase64(v) {
                        // webh_secret: base64(webhook) — decode before storing.
                        if raw, err := grabberkit.B64Std(v); err == nil {
                                wh := string(raw)
                                fields[field] = wh
                                recordValue("webhook", wh, rep)
                                if webhookRe.MatchString(v) {
                                        recordValue("webhook", v, rep)
                                }
                        } else {
                                fields[field] = v
                        }
                } else {
                        fields[field] = v
                        recordValue(field, v, rep)
                }
                i++ // consume the paired value
        }

        if bestLen >= 5 {
                // Trailing chunk: assign the materialized values by shape in
                // dict order (refs for yes/no toggles are not positionally
                // recoverable from a linear marshal scan — documented boundary).
                keys := strs[bestStart : bestStart+bestLen]
                values := strs[blockStart:bestStart]
                for _, v := range values {
                        if _, isPh := placeholderMap[v]; isPh {
                                placeholders = append(placeholders, v)
                        }
                        switch {
                        case grabberkit.IsHTTPURL(v):
                                if strings.Contains(v, "inject.js") {
                                        if _, seen := fields["injection_url"]; !seen {
                                                fields["injection_url"] = v
                                                recordValue("injection_url", v, rep)
                                        }
                                } else if _, seen := fields["url_value"]; !seen {
                                        fields["url_value"] = v
                                }
                        case walletKind(v) != "":
                                kind := walletKind(v)
                                if _, seen := fields[kind]; !seen {
                                        fields[kind] = v
                                        recordValue(kind, v, rep)
                                }
                        default:
                                if len(v) >= 24 && grabberkit.LooksBase64(v) {
                                        if raw, err := grabberkit.B64Std(v); err == nil {
                                                if wh := string(raw); webhookRe.MatchString(wh) {
                                                        if _, seen := fields["webhook"]; !seen {
                                                                fields["webhook"] = wh
                                                                recordValue("webhook", wh, rep)
                                                        }
                                                }
                                        }
                                }
                        }
                }
                _ = keys // key identity known from fieldKeyMap; shape assignment
        }
        return placeholders
}

// valuePlausible reports whether a string could be a json_confg value.
func valuePlausible(s string) bool {
        if s == "" || len(s) > 512 {
                return false
        }
        if _, ok := fieldKeyMap[s]; ok {
                return false
        }
        if _, ok := placeholderMap[s]; ok {
                return true
        }
        switch s {
        case "yes", "no", "none", "@everyone", "here":
                return true
        }
        if grabberkit.IsHTTPURL(s) || webhookRe.MatchString(s) {
                return true
        }
        if walletKind(s) != "" {
                return true
        }
        if grabberkit.LooksBase64(s) && len(s) >= 20 {
                return true
        }
        // machine-name / short token values (creator, pingtype)
        if len(s) <= 40 && !strings.ContainsAny(s, " \t\n\r") {
                ok := false
                for _, c := range s {
                        if c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '-' || c == '@' {
                                ok = true
                        } else {
                                return false
                        }
                }
                return ok
        }
        return false
}

// recordValue routes an extracted value into IOCs.
func recordValue(field, v string, rep *grabberkit.Report) {
        switch field {
        case "webhook":
                if webhookRe.MatchString(v) {
                        rep.AddIoc(v)
                }
        case "btc_wallet", "eth_wallet", "dash_wallet", "monero_wallet",
                "ada_wallet", "xchain_wallet", "pchain_wallet", "cchain_wallet":
                rep.AddIoc(v)
        case "creator":
                if v != "" && v != "%PC_CREATOR%" {
                        rep.AddIoc("builder machine COMPUTERNAME " + v + " (Hawkish %PC_CREATOR% opsec leak)")
                }
        case "injection_url":
                if grabberkit.IsHTTPURL(v) {
                        rep.AddIoc(v)
                }
        }
}

// walletKind classifies clipper wallet addresses by shape.
func walletKind(s string) string {
        switch {
        case strings.HasPrefix(s, "bc1") || (len(s) >= 26 && len(s) <= 42 && (s[0] == '1' || s[0] == '3')):
                return "btc_wallet"
        case strings.HasPrefix(s, "0x") && len(s) == 42:
                return "eth_wallet"
        case (strings.HasPrefix(s, "4") || strings.HasPrefix(s, "8")) && len(s) >= 90 && len(s) <= 110:
                return "monero_wallet"
        case strings.HasPrefix(s, "X") && len(s) >= 30 && len(s) <= 40 && !strings.HasPrefix(s, "X-"):
                return "dash_wallet"
        case strings.HasPrefix(s, "addr1") && len(s) >= 40:
                return "ada_wallet"
        case strings.HasPrefix(s, "X-") && len(s) >= 40:
                return "xchain_wallet"
        case strings.HasPrefix(s, "P-") && len(s) >= 40:
                return "pchain_wallet"
        case strings.HasPrefix(s, "C-") && len(s) >= 40:
                return "cchain_wallet"
        }
        return ""
}

// ---------------------------------------------------------------- native --

func handleNative(data []byte, rep *grabberkit.Report) error {
        strs := grabberkit.ASCIIStrings(data, 6)
        strs = append(strs, grabberkit.WideStrings(data, 5)...)
        score, hits := scoreStrings(strs)
        if !identified(score) {
                fmt.Println("[HawkishEyes] native PE without Hawkish markers; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[HawkishEyes] identified via %s (score %d)\n", strings.Join(hits, ","), score)
        rep.Variant = "packed_or_native"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "native-pe",
                Detail: "Hawkish identity strings present (version-info / raw); no PyInstaller CArchive visible (likely UPX-packed or non-stub artifact)"})
        rep.ConfigNotes = "no CArchive visible: config not recoverable without unpacking (documented boundary); version-info identity strings identified the family"
        harvestIOCs(strs, rep)
        fmt.Printf("[HawkishEyes] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// ------------------------------------------------------------------ text --

func handleText(data []byte, rep *grabberkit.Report) error {
        text := string(data)
        score, hits := scoreStrings([]string{text})
        if !identified(score) {
                fmt.Println("[HawkishEyes] no Hawkish anchors in text artifact; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[HawkishEyes] identified via %s (score %d)\n", strings.Join(hits, ","), score)

        switch {
        case strings.Contains(text, "json_confg"):
                return reportStubSource(text, rep)
        case strings.Contains(text, "%WEBHOOK%") && strings.Contains(text, "%TRANSFER_URL%"):
                return reportInjectionJS(text, rep)
        case strings.Contains(text, "Hawkish Compagny") || strings.Contains(text, "Sordeal"):
                return reportVersionResource(text, rep)
        case strings.Contains(text, "Hawkish Eyes - Builder") || strings.Contains(text, "Build Some Eyes"):
                return reportBuilderSource(text, rep)
        case strings.Contains(text, "%_config_4888%"):
                // builder.py carries the replace chain but no json_confg dict
                return reportBuilderSource(text, rep)
        }
        // Other identified text (e.g. kit README): keep as kit docs.
        rep.Variant = "kit_docs"
        rep.ConfigNotes = "identified text artifact; no config structure"
        harvestIOCs([]string{text}, rep)
        fmt.Printf("[HawkishEyes] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
        return rep.EmitChecked()
}

func reportStubSource(text string, rep *grabberkit.Report) error {
        fields, placeholders := parseJSONConfg(text)
        if len(placeholders) > 0 {
                rep.Variant = "unbuilt_stub"
                rep.ConfigNotes = "unbuilt main.py template: 31 json_confg placeholders intact; builder.py string-replaces them at build time (webhook b64 in webh_secret)"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "stub-source",
                        Detail: fmt.Sprintf("Hawkish-Eyes main.py template, %d placeholders intact", len(placeholders))})
        } else {
                rep.Variant = "built_sample"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "stub-source",
                        Detail: "Hawkish-Eyes built main.py (leaked build source with operator values)"})
        }
        if len(fields) > 0 {
                rep.Config["fields"] = fields
        }
        if len(placeholders) > 0 {
                rep.Config["placeholders"] = placeholders
        }
        for field, v := range fields {
                recordValue(field, v, rep)
        }
        harvestIOCs([]string{text}, rep)
        fmt.Printf("[HawkishEyes] identified=true variant=%s fields=%d placeholders=%d iocs=%d\n",
                rep.Variant, len(fields), len(placeholders), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

func reportInjectionJS(text string, rep *grabberkit.Report) error {
        rep.Variant = "injection_template"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "discord-injection",
                Detail: "inject.js victim-side injection payload (token grab + purchase interception, %WEBHOOK% runtime patch)"})
        rep.ConfigNotes = "runtime-patched template: %WEBHOOK%/%NAME_CREATOR%/%TRANSFER_URL% replaced by the stub at run time (main.py:1108-1113)"
        var ph []string
        for _, p := range []string{"%WEBHOOK%", "%NAME_CREATOR%", "%TRANSFER_URL%"} {
                if strings.Contains(text, p) {
                        ph = append(ph, p)
                }
        }
        if len(ph) > 0 {
                rep.Config["placeholders"] = ph
        }
        harvestIOCs([]string{text}, rep)
        fmt.Printf("[HawkishEyes] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
        return rep.EmitChecked()
}

func reportVersionResource(text string, rep *grabberkit.Report) error {
        rep.Variant = "version_resource"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "version-info",
                Detail: "version.txt identity: Hawkish Compagny / InternalName Sordeal / 'Hawkish ethical hacking' System"})
        rep.ConfigNotes = "PE version-info template used with pyinstaller --version-file; no operator config"
        if strings.Contains(text, "Sordeal") {
                rep.AddIoc("Hawkish version-info InternalName 'Sordeal' (kit identity)")
        }
        harvestIOCs([]string{text}, rep)
        fmt.Printf("[HawkishEyes] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
        return rep.EmitChecked()
}

func reportBuilderSource(text string, rep *grabberkit.Report) error {
        rep.Variant = "builder_source"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "builder",
                Detail: "customtkinter GUI builder (Hawkish Eyes - Builder); mk_file() string-replaces the 31 json_confg placeholders"})
        rep.ConfigNotes = "builder artifact: operator values are UI state, not embedded in the file; the replace chain documents the 31-placeholder stub config surface"
        // Collect the placeholder names present in the replace chain.
        var ph []string
        for p := range placeholderMap {
                if strings.Contains(text, p) {
                        ph = append(ph, p)
                }
        }
        if len(ph) > 0 {
                rep.Config["placeholders"] = ph
        }
        harvestIOCs([]string{text}, rep)
        fmt.Printf("[HawkishEyes] identified=true variant=%s placeholders=%d iocs=%d\n",
                rep.Variant, len(ph), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// parseJSONConfg parses the json_confg dict literal out of stub source
// text: pairs "key": 'value' / "key": f"value" inside the dict body.
func parseJSONConfg(text string) (map[string]string, []string) {
        fields := map[string]string{}
        var placeholders []string
        start := strings.Index(text, "json_confg")
        if start < 0 {
                return fields, placeholders
        }
        // Dict body ends at the first line that is just "}".
        end := len(text)
        if nl := strings.Index(text[start:], "\n}"); nl >= 0 {
                end = start + nl
        }
        body := text[start:end]
        for _, m := range pairRe.FindAllStringSubmatch(body, -1) {
                key, val := m[1], m[2]
                field, ok := fieldKeyMap[key]
                if !ok {
                        continue
                }
                if _, isPh := placeholderMap[val]; isPh {
                        placeholders = append(placeholders, val)
                        fields[field] = val
                        continue
                }
                fields[field] = val
        }
        return fields, placeholders
}

// -------------------------------------------------------------- IOC sweep --

// harvestIOCs sweeps known Hawkish IOC URLs/values out of any string set.
func harvestIOCs(strs []string, rep *grabberkit.Report) {
        seen := map[string]bool{}
        add := func(v string) {
                if v == "" || seen[v] {
                        return
                }
                seen[v] = true
                rep.AddIoc(v)
        }
        for _, s := range strs {
                for _, m := range rentryRe.FindAllString(s, 4) {
                        add(m)
                }
                for _, m := range githubRe.FindAllString(s, 8) {
                        if strings.Contains(m, "Hawkish") || strings.Contains(m, "hawkish") ||
                                strings.Contains(m, "SystemVll") || strings.Contains(m, "Hawkishx") {
                                add(m)
                        }
                }
                for _, m := range transferRe.FindAllString(s, 2) {
                        add(m)
                }
                for _, m := range tmeRe.FindAllString(s, 2) {
                        add("actor telegram " + m)
                }
                if sordealRe.MatchString(s) {
                        add("dual-hook panel https://panel.sordeal.com:3000/ (original kit, documented in README; this fork claims removal)")
                }
                if strings.Contains(s, rpcAppID) {
                        add("Discord RPC app id " + rpcAppID + " (Hawkish builder presence)")
                }
                for _, m := range webhookRe.FindAllString(s, 4) {
                        add(m)
                }
        }
}

// ------------------------------------------------------------------ misc --

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
