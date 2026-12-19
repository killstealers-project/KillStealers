// RiseProExtractor — KillStealers family extractor for RisePro Stealer
// (native MSVC x86 rewrite, 2023+; FlashPoint ties RisePro to the
// PrivateLoader PPI distribution chain — the shared UA/header lineage is
// handled as a supporting anchor, never as identification on its own).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [RisePro] progress lines;
//      RiseProStealer_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational
//      failures.
//
// Config storage (from the v0.3.2 analysis, work/analysis/risepro-stealer;
// byte-verified across the two MaxLoonaFest131 builds, 2023-11):
//
//   * String obfuscation is the xorstr archetype at density: 831 pxor eggs
//     (66 0F EF) in the first section of both builds. The runtime decryptor
//     is a bulk XOR (dst ^= key) over up-to-0x400-byte blocks that the
//     compiler ALSO inlines per use site — the ciphertext and key sit as
//     neighbouring .rdata blobs and this extractor recovers every
//     locally-paired string with a phase-free pairwise scan (delta 1..0x400,
//     strict ASCII/NUL gate). Strings whose key is only materialized on
//     the decrypt call stack are honestly reported as unrecovered.
//   * The C2 is stored in PLAIN TEXT as a bare IPv4 (openanalysis.net's
//     2023-06 triage documented the same choice: their sample carried
//     194.169.175.128; ours carries 194.49.94.152 at .rdata+0x1b870 —
//     byte-verified, deduped against version-string artifacts).
//   * The geolocation endpoints are plain UTF-16LE wide strings:
//     "https://ipinfo.io/" (.rdata+0x1b1fc in build 1) and
//     "https://www.maxmind.com/en/locate-my-ip-address".
//   * The PrivateLoader-lineage User-Agent is plain ASCII:
//     "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML,
//     like Gecko) Chrome/117.0.0.0 Safari/537.36 Edg/117.0.2045.36".
//   * Identification also uses the embedded toolchain fingerprints: the
//     compiled-in SQLite amalgamation ("SQLite format 3",
//     sqlite_master/…) and the Gilles Vollant minizip copyright
//     ("unzip 1.01 Copyright 1998-2004 Gilles Vollant").
//   * A VMProtect-packed delivery form (.vmp0/.vmp1) is identified with
//     surviving markers; its config is not statically recoverable.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "bytes"
        "fmt"
        "os"
        "regexp"
        "sort"
        "strings"
        "unicode/utf16"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "RiseProStealer"

        pxorMin       = 200 // family density floor (both real builds carry 831)
        pairScanDelta = 0x400
        minStrLen     = 6
        maxDecoded    = 250
)

var (
        pxorPat     = []byte{0x66, 0x0F, 0xEF}
        sqliteMark  = []byte("SQLite format 3")
        vollantMark = []byte("unzip 1.01 Copyright 1998-2004 Gilles Vollant")
        uaPrefix    = []byte("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

        ipinfoWide   = wideBytes("https://ipinfo.io/")
        maxmindWide  = wideBytes("https://www.maxmind.com/en/locate-my-ip-address")

        ipRe       = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}`)
        extIDRe    = regexp.MustCompile(`^[a-p]{32}$`)
        urlRe      = regexp.MustCompile(`https?://[ -~]{4,120}`)
        lower3Re   = regexp.MustCompile(`[a-z]{3}`)
        versionIpRe = regexp.MustCompile(`^\d{1,3}\.0\.0\.0$`)
)

func wideBytes(s string) []byte {
        enc := utf16.Encode([]rune(s))
        out := make([]byte, len(enc)*2)
        for i, r := range enc {
                out[i*2] = byte(r)
                out[i*2+1] = byte(r >> 8)
        }
        return out
}

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[RisePro] usage: riseproextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[RisePro] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[RisePro] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
                fmt.Println("[RisePro] not a PE file; nothing to do")
                return rep.EmitChecked()
        }
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[RisePro] %v\n", err)
                return rep.EmitChecked()
        }

        // ---- identification gates (family-specific anchors only) ---------------
        first := pe.Sections[0]
        firstBytes := data[first.RawPtr : first.RawPtr+first.RawSize]
        pxorCount := countPat(firstBytes, pxorPat)
        hasSQLite := bytes.Contains(data, sqliteMark)
        hasVollant := bytes.Contains(data, vollantMark)
        hasUA := bytes.Contains(data, uaPrefix)
        geoWide := bytes.Contains(data, ipinfoWide) || bytes.Contains(data, maxmindWide)

        vmp0, _ := pe.Section(".vmp0")
        vmp1, _ := pe.Section(".vmp1")
        isVMP := vmp0.RawSize > 0 || vmp1.RawSize > 0

        isNative := pxorCount >= pxorMin && hasSQLite && hasVollant && (geoWide || hasUA)
        isPacked := isVMP && hasUA && !isNative

        if !isNative && !isPacked {
                fmt.Printf("[RisePro] no RisePro markers (pxor=%d sqlite=%v vollant=%v geo-wide=%v ua=%v vmp=%v); not this family\n",
                        pxorCount, hasSQLite, hasVollant, geoWide, hasUA, isVMP)
                return rep.EmitChecked()
        }
        rep.Identified = true

        fields := map[string]any{}
        switch {
        case isNative:
                analyzeNative(rep, pe, data, fields, pxorCount)
        case isPacked:
                analyzePacked(rep, pe, fields, pxorCount)
        }

        rep.Config = fields
        fmt.Printf("[RisePro] identified=true variant=%s c2=%s pxor=%d decoded=%d\n",
                rep.Variant, strField(rep, "primary_c2"), pxorCount, numField(rep, "decoded_strings"))
        return rep.EmitChecked()
}

func analyzeNative(rep *grabberkit.Report, pe *grabberkit.PEFile, data []byte,
        fields map[string]any, pxorCount int) {
        rep.Variant = "native stub (MSVC x86, xorstr string table)"

        fields["pxor_density"] = pxorCount
        fields["embedded_sqlite"] = true
        fields["embedded_minizip"] = true

        // ---- plain-text C2: bare IPv4 census with artifact filters -------------
        c2s := bareIPv4s(data)
        if len(c2s) > 0 {
                fields["primary_c2"] = c2s[0]
                fields["c2_hosts"] = c2s
                for _, c := range c2s {
                        rep.Iocs.C2 = append(rep.Iocs.C2, c)
                }
        }

        // ---- wide (UTF-16LE) config strings -------------------------------------
        wideURLs := wideStringCensus(data)
        var geo []string
        for _, w := range wideURLs {
                if strings.Contains(w, "ipinfo.io") || strings.Contains(w, "maxmind.com") {
                        geo = append(geo, w)
                }
        }
        if len(geo) > 0 {
                fields["geo_apis"] = geo
        }
        if len(wideURLs) > 0 {
                fields["wide_urls"] = wideURLs
        }

        // ---- the PrivateLoader-lineage user agent --------------------------------
        if i := bytes.Index(data, uaPrefix); i >= 0 {
                end := i
                for end < len(data) && end-i < 200 && data[end] >= 0x20 && data[end] < 0x7f {
                        end++
                }
                fields["user_agent"] = string(data[i:end])
        }

        // ---- xorstr pairwise recovery (phase-free local pairs) -------------------
        decoded := pairScanRdata(pe, data)
        fields["decoded_strings"] = len(decoded)
        if len(decoded) > 0 {
                var urls, extIDs, display []string
                for _, s := range decoded {
                        if urlRe.MatchString(s) {
                                urls = append(urls, s)
                        }
                        if extIDRe.MatchString(s) {
                                extIDs = append(extIDs, s)
                        }
                        if isDisplayableText(s) {
                                display = append(display, s)
                        }
                }
                if len(urls) > 0 {
                        fields["decoded_urls"] = urls
                }
                if len(extIDs) > 0 {
                        fields["crypto_extension_ids"] = extIDs
                        for _, e := range extIDs {
                                rep.Iocs.Other = append(rep.Iocs.Other, "ext:"+e)
                        }
                }
                fields["decoded_stats"] = map[string]any{
                        "recovered":  len(decoded),
                        "urls":       len(urls),
                        "ext_ids":    len(extIDs),
                        "text_clean": len(display),
                }
        }

        var secs []string
        for _, s := range pe.Sections {
                secs = append(secs, fmt.Sprintf("%s(v %#x/r %#x)", s.Name, s.VirtualSize, s.RawSize))
        }
        fields["sections"] = secs

        rep.ConfigNotes = "Config layout: plain-text bare-IPv4 C2 in .rdata, " +
                "UTF-16 geolocation endpoints, PrivateLoader-lineage UA, and an " +
                "xorstr-archetype bulk string table (inlined pxor decryptors; " +
                "ciphertext/key as neighbouring .rdata blobs). The pairwise scan " +
                "recovers every locally-paired string; strings whose key material " +
                "is only built on the decrypt call stack (bulk 0x400-byte blocks " +
                "fed by the .data pointer tables) are documented as unrecovered — " +
                "the runtime decryptor XORs whole blocks at once (dst ^= key), so " +
                "this is a scope note, not a detection gap."
}

func analyzePacked(rep *grabberkit.Report, pe *grabberkit.PEFile,
        fields map[string]any, pxorCount int) {
        rep.Variant = "vmp-packed delivery form"
        fields["pxor_density"] = pxorCount
        var secs []string
        for _, s := range pe.Sections {
                secs = append(secs, fmt.Sprintf("%s(v %#x/r %#x)", s.Name, s.VirtualSize, s.RawSize))
        }
        fields["sections"] = secs
        rep.ConfigNotes = "VMProtect-packed RisePro delivery form: identified via " +
                "the .vmp section pair plus the surviving PrivateLoader-lineage UA; " +
                "the native stub and its config are inside the packed image — " +
                "statically out of scope (commercial protector, visibility only)."
}

// ------------------------------------------------------------ scanning ----

// bareIPv4s returns plain-text IPv4 literals with boundary checks, dropping
// version-string artifacts like "117.0.0.0" (a Chrome/Edg version in these
// builds) and reserved forms.
func bareIPv4s(data []byte) []string {
        seen := map[string]bool{}
        var out []string
        for _, loc := range ipRe.FindAllIndex(data, -1) {
                s, e := loc[0], loc[1]
                if s > 0 {
                        p := data[s-1]
                        if p >= '0' && p <= '9' || p == '.' || (p >= 'a' && p <= 'f') || (p >= 'A' && p <= 'F') {
                                continue
                        }
                }
                if e < len(data) {
                        n := data[e]
                        if n >= '0' && n <= '9' || n == '.' {
                                continue
                        }
                }
                ip := string(data[s:e])
                if versionIpRe.MatchString(ip) {
                        continue
                }
                if !seen[ip] {
                        seen[ip] = true
                        out = append(out, ip)
                }
        }
        return out
}

// wideStringCensus extracts interesting UTF-16LE strings (URLs first).
func wideStringCensus(data []byte) []string {
        var out []string
        seen := map[string]bool{}
        for _, w := range grabberkit.WideStrings(data, 6) {
                if !urlRe.MatchString(w) {
                        continue
                }
                if !seen[w] {
                        seen[w] = true
                        out = append(out, w)
                }
        }
        sort.Strings(out)
        return out
}

// pairScanRdata: phase-free pairwise XOR scan over .rdata (delta 1..0x400).
// A string is kept when the XOR of blob[i..] with blob[i+d..] is printable
// ASCII terminated by NUL, holds >= minStrLen letters, and contains a
// 3-letter lowercase run (drops pointer-table XOR artifacts).
func pairScanRdata(pe *grabberkit.PEFile, data []byte) []string {
        rd, ok := pe.Section(".rdata")
        if !ok {
                return nil
        }
        end := int(rd.RawPtr + rd.RawSize)
        if end > len(data) {
                end = len(data)
        }
        blob := data[rd.RawPtr:end]
        n := len(blob)
        var out []string
        seen := map[string]bool{}
        for dd := 1; dd < pairScanDelta && len(out) < maxDecoded; dd++ {
                for i := 0; i+minStrLen+dd < n && len(out) < maxDecoded; i++ {
                        // quick gate on the first minStrLen bytes
                        j := i + dd
                        ok := true
                        for k := 0; k < minStrLen; k++ {
                                c := blob[i+k] ^ blob[j+k]
                                if c < 0x20 || c >= 0x7f {
                                        ok = false
                                        break
                                }
                        }
                        if !ok {
                                i += minStrLen - 1
                                continue
                        }
                        // extend to NUL (max 200)
                        var sb strings.Builder
                        letters := 0
                        k := 0
                        for ; k < 200 && i+k < n && j+k < n; k++ {
                                c := blob[i+k] ^ blob[j+k]
                                if c == 0 {
                                        break
                                }
                                if c < 0x20 || c >= 0x7f {
                                        ok = false
                                        break
                                }
                                sb.WriteByte(c)
                                if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
                                        letters++
                                }
                        }
                        if !ok || sb.Len() < minStrLen {
                                continue
                        }
                        s := sb.String()
                        if letters < minStrLen || letters*2 < len(s) || !lower3Re.MatchString(s) {
                                continue
                        }
                        if isDoubledArtifact(s) {
                                continue
                        }
                        if !seen[s] {
                                seen[s] = true
                                out = append(out, s)
                        }
                        i += k
                }
        }
        sort.Slice(out, func(a, b int) bool { return out[a] < out[b] })
        return out
}

// ------------------------------------------------------------ helpers ----

func countPat(data, pat []byte) int {
        n := 0
        for off := 0; off+len(pat) <= len(data); {
                i := bytes.Index(data[off:], pat)
                if i < 0 {
                        break
                }
                n++
                off += i + 1
        }
        return n
}

// isDoubledArtifact rejects "nneeww lleell oo..."-style doubles produced by
// XORing two structurally similar pointer-table regions (not config text).
// Tests both pair alignments (doubles may be phase-shifted by one).
func isDoubledArtifact(s string) bool {
        if len(s) < 10 {
                return false
        }
        for _, phase := range []int{0, 1} {
                same := 0
                pairs := 0
                for i := phase; i+1 < len(s); i += 2 {
                        pairs++
                        if s[i] == s[i+1] {
                                same++
                        }
                }
                if pairs > 0 && same*3 >= pairs*2 {
                        return true
                }
        }
        return false
}

// hasInterleavedRun reports whether taking every second character yields a
// 5-char lowercase run — the signature of two strings cross-XOR'd into one
// (e.g. "Suunnddaayy" -> "Sunday").
func hasInterleavedRun(s string) bool {
        for _, phase := range []int{0, 1} {
                run := 0
                for i := phase; i < len(s); i += 2 {
                        if s[i] >= 'a' && s[i] <= 'z' {
                                run++
                                if run >= 5 {
                                        return true
                                }
                        } else {
                                run = 0
                        }
                }
        }
        return false
}

// isDisplayableText gates the sample display (not the count) to clean text:
// >=85% letters/digits/space, a 4-char lowercase run, no run punctuation,
// leading letter or digit.
func isDisplayableText(s string) bool {
        if len(s) < minStrLen || len(s) > 80 {
                return false
        }
        c := s[0]
        if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
                return false
        }
        good := 0
        for i := 0; i < len(s); i++ {
                b := s[i]
                if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == ' ' || b >= '0' && b <= '9' {
                        good++
                }
        }
        if good*20 < len(s)*17 {
                return false
        }
        if strings.Contains(s, "--") || strings.Contains(s, "__") ||
                strings.Contains(s, "!!") || strings.Contains(s, "==") {
                return false
        }
        if hasInterleavedRun(s) || isDoubledArtifact(s) {
                return false
        }
        for i := 0; i+4 <= len(s); i++ {
                if s[i] >= 'a' && s[i] <= 'z' && s[i+1] >= 'a' && s[i+1] <= 'z' &&
                        s[i+2] >= 'a' && s[i+2] <= 'z' && s[i+3] >= 'a' && s[i+3] <= 'z' {
                        return true
                }
        }
        return false
}

func firstN(ss []string, n int) []string {
        if len(ss) <= n {
                return ss
        }
        return ss[:n]
}

func strField(rep *grabberkit.Report, key string) string {
        if v, ok := rep.Config[key]; ok {
                if s, ok := v.(string); ok {
                        return s
                }
        }
        return "<none>"
}

func numField(rep *grabberkit.Report, key string) int {
        if v, ok := rep.Config[key]; ok {
                if n, ok := v.(int); ok {
                        return n
                }
        }
        return 0
}
