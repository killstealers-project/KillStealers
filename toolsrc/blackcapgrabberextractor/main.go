// BlackCapGrabberExtractor — KillStealers family extractor for the
// BlackCap-Grabber kit (CapingTeam; Hazard/Pirate-stealer lineage, Luna
// builder style, dual-hook backdoor).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [BlackCapGrabber] progress lines;
//      BlackCapGrabber_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/blackcap-grabber):
// builder.py replaces 17 %placeholders% in the main.py template (line-wise
// .replace chain, builder.py:283-305): %WEBHOOK_HERE%, %ping_enabled%,
// %ping_type%, %_address_replacer%, %_btc_address%, %_eth_address%,
// %_xchain_address%, %_pchain_address%, %_cchain_address%,
// %_monero_address%, %_ada_address%, %_dash_address%, %_error_enabled%,
// %_startup_enabled%, %_hide_script%, '%kill_discord_process%',
// '%_debugkiller%'. The generated .py is always wrapped as
// eval(compile(__import__('zlib').decompress(b'<zlib blob>'),
// filename='auoiwhgoawhg', mode='exec')) (builder.py:356) and optionally
// obfuscated by obfuscation.py: XOR(each char, key[-1]) with a random 4-8
// char ' '-prefixed key -> bz2 -> uu -> base64 -> split into 4 chunks ->
// codecs uu/rot13/hex/base85-of-hex with trailing tags 'u','r','h','x',
// embedded as \xHH/\NNN escape strings in an _0x711-storm loader. There is
// NO config encryption: webhook and wallet addresses are plaintext strings
// in the stub source inside the zlib blob / obfuscator layers.
//
// Inputs handled: (1) builder/obfuscator/README sources and generated .py
// (plain, zlib-eval wrapper, or obfuscated), (2) a PyInstaller onefile exe
// (CArchive constants scan + binary zlib sweep + chunk-chain decode),
// (3) non-matching files (identify nothing, exit 0). Identification gates
// on family-specific anchors (anchors.json): auoiwhgoawhg (w3), the author
// fallback ETH wallet, login.blackcap-grabber.com:3000, dezdmeqazl/fcpckk;
// %WEBHOOK_HERE% and the _0x711 identifier storm are lineage-generic and
// never identify on their own (a successful full chain decode is accepted
// as corroborating proof).
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "bytes"
        "compress/bzip2"
        "compress/zlib"
        "fmt"
        "io"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.1.0"
        familyLabel = "BlackCapGrabber"
)

// Family-specific identification anchors (analysis anchors.json).
type anchor struct {
        val    string
        weight int
        uniq   bool
}

var anchors = []anchor{
        {"auoiwhgoawhg", 3, true},                                      // zlib wrapper filename (every build + builder)
        {"0x4c305D9d4CdF740FF4f2166ecF65c1DF73e93472", 3, true},       // author fallback ETH wallet
        {"login.blackcap-grabber.com:3000", 3, true},                   // dual-hook backdoor gate
        {"dezdmeqazl", 2, true},                                        // builder junk print
        {"fcpckk", 2, true},                                             // obfuscator junk print
        {"CapingTeam", 2, true},                                         // team credit
        {"_0x711", 2, false},                                            // lineage-shared obfuscator identifiers
        {"%WEBHOOK_HERE%", 1, false},                                    // Hazard-lineage generic placeholder
}

// placeholder contract (17 fields, builder.py:283-305).
var placeholders = []string{
        "%WEBHOOK_HERE%", "%ping_enabled%", "%ping_type%", "%_address_replacer%",
        "%_btc_address%", "%_eth_address%", "%_xchain_address%", "%_pchain_address%",
        "%_cchain_address%", "%_monero_address%", "%_ada_address%", "%_dash_address%",
        "%_error_enabled%", "%_startup_enabled%", "%_hide_script%",
        "%kill_discord_process%", "%_debugkiller%",
}

var (
        webhookRe = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+`)
        ethRe     = regexp.MustCompile(`0x[0-9a-fA-F]{40}`)
        btcRe     = regexp.MustCompile(`(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})`)
        xmrRe     = regexp.MustCompile(`4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}`)
        adaRe     = regexp.MustCompile(`addr1[a-z0-9]{8,}`)
        dashRe    = regexp.MustCompile(`X[1-9A-HJ-NP-Za-km-z]{25,34}`)
        phRe      = regexp.MustCompile(`%[A-Za-z_]+%`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[BlackCapGrabber] usage: blackcapgrabberextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[BlackCapGrabber] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[BlackCapGrabber] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                if start, entries, pyver := grabberkit.CArchive(data); start != 0 && len(entries) > 0 {
                        return handlePyInstaller(data, start, entries, pyver, rep)
                }
                fmt.Println("[BlackCapGrabber] PE file without a PyInstaller CArchive; not this family")
                return rep.EmitChecked()
        }
        return handleSource(data, rep)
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
        layers, obfOK, err := unwrapAll(string(data))
        if err != nil {
                return err
        }
        score, hits := scoreAnchors(layers)
        chainDecoded := obfOK
        if !identified(score, hits) && !chainDecoded {
                if len(hits) > 0 {
                        fmt.Printf("[BlackCapGrabber] only weak markers (%s); below the anchor gate; not identified\n", strings.Join(hits, ","))
                } else {
                        fmt.Println("[BlackCapGrabber] no BlackCap-Grabber anchors; not this family")
                }
                return rep.EmitChecked()
        }
        // A full obfuscator-chain decode is kit proof: the 4-chunk u/r/h/x codec
        // pipeline only exists in BlackCap's obfuscation.py output.
        if !identified(score, hits) && chainDecoded {
                score, hits = 4, []string{"obfuscator-chain decode (u/r/h/x chunks + XOR+bz2+uu+b64)"}
        }
        rep.Identified = true
        fmt.Printf("[BlackCapGrabber] identified via %s (score %d)\n", strings.Join(hits, ","), score)
        return report(rep, layers, obfOK)
}

// unwrapAll peels every layer it can: obfuscation chain -> zlib-eval
// wrappers, returning the layer stack (outer first).
func unwrapAll(text string) (layers []string, obfOK bool, err error) {
        layers = append(layers, text)
        if strings.Contains(text, "_0x711") {
                if inner, ok := decodeObfuscation(text); ok {
                        layers = append(layers, inner)
                        obfOK = true
                }
        }
        for i := 0; i < 4; i++ {
                cur := layers[len(layers)-1]
                blob, ok := extractZlibLiteral(cur)
                if !ok {
                        break
                }
                inner, ok := zlibDecompress(blob)
                if !ok {
                        break
                }
                layers = append(layers, inner)
        }
        return layers, obfOK, nil
}

// extractZlibLiteral parses the b'...' bytes literal inside
// __import__('zlib').decompress(b'...') of a generated .py.
func extractZlibLiteral(src string) ([]byte, bool) {
        mk := strings.Index(src, "decompress(")
        if mk < 0 {
                return nil, false
        }
        p := mk + len("decompress(")
        for p < len(src) && (src[p] == ' ' || src[p] == '\n' || src[p] == '\t') {
                p++
        }
        if p >= len(src) || (src[p] != 'b' && src[p] != 'B') {
                return nil, false
        }
        p++
        if p >= len(src) || (src[p] != '\'' && src[p] != '"') {
                return nil, false
        }
        quote := src[p]
        p++
        var out []byte
        for p < len(src) {
                c := src[p]
                if c == quote {
                        return out, len(out) > 0
                }
                if c == '\\' && p+1 < len(src) {
                        n := src[p+1]
                        switch {
                        case n == '\\':
                                out = append(out, '\\')
                                p += 2
                        case n == quote:
                                out = append(out, quote)
                                p += 2
                        case n == 'n': // Python bytes-rep mnemonic escapes
                                out = append(out, '\n')
                                p += 2
                        case n == 'r':
                                out = append(out, '\r')
                                p += 2
                        case n == 't':
                                out = append(out, '\t')
                                p += 2
                        case n == 'a':
                                out = append(out, 7)
                                p += 2
                        case n == 'b':
                                out = append(out, 8)
                                p += 2
                        case n == 'f':
                                out = append(out, 12)
                                p += 2
                        case n == 'v':
                                out = append(out, 11)
                                p += 2
                        case n == 'x' && p+3 < len(src):
                                if b, ok := hexByte(src[p+2], src[p+3]); ok {
                                        out = append(out, b)
                                        p += 4
                                } else {
                                        return nil, false
                                }
                        case n >= '0' && n <= '7':
                                v := int(n - '0')
                                q := p + 2
                                for q < len(src) && q-p < 4 && src[q] >= '0' && src[q] <= '7' {
                                        v = v*8 + int(src[q]-'0')
                                        q++
                                }
                                out = append(out, byte(v))
                                p = q
                        default:
                                return nil, false
                        }
                        continue
                }
                if c == '\n' {
                        return nil, false // literal ended prematurely
                }
                out = append(out, c)
                p++
        }
        return nil, false
}

func hexByte(a, b byte) (byte, bool) {
        va, ok1 := hexVal(a)
        vb, ok2 := hexVal(b)
        if !ok1 || !ok2 {
                return 0, false
        }
        return byte(va<<4 | vb), true
}

func hexVal(c byte) (int, bool) {
        switch {
        case c >= '0' && c <= '9':
                return int(c - '0'), true
        case c >= 'a' && c <= 'f':
                return int(c-'a') + 10, true
        case c >= 'A' && c <= 'F':
                return int(c-'A') + 10, true
        }
        return 0, false
}

func zlibDecompress(blob []byte) (string, bool) {
        zr, err := zlib.NewReader(bytes.NewReader(blob))
        if err != nil {
                return "", false
        }
        defer zr.Close()
        out, err := io.ReadAll(io.LimitReader(zr, 64<<20))
        if err != nil && len(out) == 0 {
                return "", false
        }
        if len(out) == 0 {
                return "", false
        }
        return string(out), grabberkit.IsMostlyPrintable(out)
}

// ------------------------------------------------- obfuscation.py decode --

// decodeObfuscation statically reverses obfuscation.py's chain:
//
//      chunks = [uu(c0)+'u', rot13(c1)+'r', hex(c2)+'h', b85(hex(c3))+'x']
//      stub   = XOR_b64decode(uu_decode(b64decode(join(chunks))), key[-1])
//
// where each chunk/key is embedded in the loader as a maximal run of
// \xHH / \NNN escape sequences (obfuscation.py __encodestring). The XOR key
// is 4-8 random alnum chars with a ' ' prefix.
func decodeObfuscation(src string) (string, bool) {
        runs := escapeRuns(src)
        if len(runs) < 5 {
                return "", false
        }
        var key byte
        for _, r := range runs {
                if len(r) >= 5 && len(r) <= 9 && r[0] == ' ' && isAlnum(r[1:]) {
                        key = r[len(r)-1]
                }
        }
        if key == 0 {
                return "", false
        }
        var c0, c1, c2, c3 string
        for _, r := range runs {
                if len(r) < 8 {
                        continue
                }
                switch r[len(r)-1] {
                case 'u':
                        if strings.HasPrefix(r, "begin ") {
                                c0 = r[:len(r)-1]
                        }
                case 'r':
                        c1 = r[:len(r)-1]
                case 'h':
                        if isHex(r[:len(r)-1]) {
                                c2 = r[:len(r)-1]
                        }
                case 'x':
                        if isB85(r[:len(r)-1]) {
                                c3 = r[:len(r)-1]
                        }
                }
        }
        if c0 == "" || c1 == "" || c2 == "" || c3 == "" {
                return "", false
        }
        // chunk0: uu-encoded text (of base64 chunk0).
        d0, ok := uuDecode([]byte(c0))
        if !ok {
                return "", false
        }
        d1 := rot13(c1)
        d2, err := grabberkit.HexDecode(c2)
        if err != nil {
                return "", false
        }
        d3h, ok := b85Decode(c3)
        if !ok {
                return "", false
        }
        d3, err := grabberkit.HexDecode(string(d3h))
        if err != nil {
                return "", false
        }
        joined := string(d0) + d1 + string(d2) + string(d3)
        raw, err := grabberkit.B64Std(joined)
        if err != nil {
                return "", false
        }
        uuRaw, ok := uuDecode(raw)
        if !ok {
                return "", false
        }
        bz, err := io.ReadAll(io.LimitReader(bzip2.NewReader(bytes.NewReader(uuRaw)), 64<<20))
        if err != nil && len(bz) == 0 {
                return "", false
        }
        plain := make([]byte, len(bz))
        for i, b := range bz {
                plain[i] = b ^ key
        }
        if !grabberkit.IsMostlyPrintable(plain) {
                return "", false
        }
        return string(plain), true
}

// escapeRuns extracts every maximal run of \xHH / \NNN escape sequences
// (the obfuscator writes every character of its hidden strings escaped).
func escapeRuns(src string) []string {
        var out []string
        i := 0
        for i < len(src) {
                if src[i] != '\\' {
                        i++
                        continue
                }
                j := i
                var acc []byte
                for j < len(src) && src[j] == '\\' {
                        if j+3 < len(src) && src[j+1] == 'x' {
                                if b, ok := hexByte(src[j+2], src[j+3]); ok {
                                        acc = append(acc, b)
                                        j += 4
                                        continue
                                }
                        }
                        if j+1 < len(src) && src[j+1] >= '0' && src[j+1] <= '7' {
                                v := int(src[j+1] - '0')
                                k := j + 2
                                for k < len(src) && k-j < 4 && src[k] >= '0' && src[k] <= '7' {
                                        v = v*8 + int(src[k]-'0')
                                        k++
                                }
                                acc = append(acc, byte(v))
                                j = k
                                continue
                        }
                        break
                }
                if len(acc) >= 2 {
                        out = append(out, string(acc))
                }
                i += j - i
                if i == j { // no progress (lone backslash)
                        i = j + 1
                }
        }
        return out
}

// uuDecode decodes the full uu text ("begin ...\n<data>\n`\nend").
func uuDecode(b []byte) ([]byte, bool) {
        if !bytes.HasPrefix(b, []byte("begin ")) {
                return nil, false
        }
        nl := bytes.IndexByte(b, '\n')
        if nl < 0 {
                return nil, false
        }
        var out []byte
        p := nl + 1
        for p < len(b) {
                eol := bytes.IndexByte(b[p:], '\n')
                var line []byte
                if eol < 0 {
                        line = b[p:]
                        p = len(b)
                } else {
                        line = b[p : p+eol]
                        p += eol + 1
                }
                if len(line) == 0 {
                        continue
                }
                if line[0] == 'e' { // "end" trailer
                        break
                }
                n := (int(line[0]) - 32) & 0x3f
                if n == 0 { // '`' zero-length marker
                        break
                }
                body := line[1:]
                var lineOut []byte
                for k := 0; k+4 <= len(body); k += 4 {
                        v, ok := uu4(body[k : k+4])
                        if !ok {
                                return nil, false
                        }
                        lineOut = append(lineOut, v...)
                        if len(lineOut) >= n {
                                break
                        }
                }
                if len(lineOut) > n {
                        lineOut = lineOut[:n]
                }
                out = append(out, lineOut...)
        }
        return out, len(out) > 0
}

// uu4 decodes one 4-char uu group into 3 bytes.
func uu4(g []byte) ([]byte, bool) {
        if len(g) != 4 {
                return nil, false
        }
        v := make([]uint64, 4)
        for i, c := range g {
                d := (int(c) - 32) & 0x3f
                v[i] = uint64(d)
        }
        acc := v[0]<<18 | v[1]<<12 | v[2]<<6 | v[3]
        return []byte{byte(acc >> 16), byte(acc >> 8), byte(acc)}, true
}

const b85Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"

// b85Decode decodes python base64.b85encode output.
func b85Decode(s string) ([]byte, bool) {
        if len(s) == 0 {
                return nil, false
        }
        rev := map[byte]int{}
        for i := 0; i < len(b85Alphabet); i++ {
                rev[b85Alphabet[i]] = i
        }
        decode := func(seg string) (uint64, bool) {
                var acc uint64
                for i := 0; i < len(seg); i++ {
                        v, ok := rev[seg[i]]
                        if !ok {
                                return 0, false
                        }
                        acc = acc*85 + uint64(v)
                }
                return acc, true
        }
        var out []byte
        full := len(s) / 5 * 5
        for i := 0; i < full; i += 5 {
                acc, ok := decode(s[i : i+5])
                if !ok {
                        return nil, false
                }
                out = append(out, byte(acc>>24), byte(acc>>16), byte(acc>>8), byte(acc))
        }
        rem := len(s) - full
        if rem == 1 {
                return nil, false
        }
        if rem > 1 {
                acc, ok := decode(s[full:])
                if !ok {
                        return nil, false
                }
                // k chars encode k-1 bytes, most-significant first
                acc <<= uint((5-rem)*8) // align to 4 bytes
                for sh := 24; sh >= (rem-1)*8; sh -= 8 {
                        out = append(out, byte(acc>>uint(sh)))
                }
        }
        return out, true
}

func rot13(s string) string {
        var b strings.Builder
        for _, c := range []byte(s) {
                switch {
                case c >= 'a' && c <= 'z':
                        b.WriteByte((c-'a'+13)%26 + 'a')
                case c >= 'A' && c <= 'Z':
                        b.WriteByte((c-'A'+13)%26 + 'A')
                default:
                        b.WriteByte(c)
                }
        }
        return b.String()
}

func isAlnum(s string) bool {
        for _, c := range []byte(s) {
                if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
                        return false
                }
        }
        return len(s) > 0
}

func isHex(s string) bool {
        for _, c := range []byte(s) {
                if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
                        return false
                }
        }
        return len(s) > 0
}

func isB85(s string) bool {
        for _, c := range []byte(s) {
                if !strings.ContainsRune(b85Alphabet, rune(c)) {
                        return false
                }
        }
        return len(s) > 0
}

// --------------------------------------------------------------- report --

// report classifies the artifact and extracts the config from the deepest
// layer (the uncompressed stub source).
func report(rep *grabberkit.Report, layers []string, obfOK bool) error {
        outer := layers[0]
        inner := layers[len(layers)-1]
        fields := map[string]string{}
        var phs []string

        switch {
        case strings.Contains(outer, "dezdmeqazl") || (strings.Contains(outer, "%WEBHOOK_HERE%") && strings.Contains(outer, "auoiwhgoawhg") && !strings.Contains(outer, "decompress(")):
                rep.Variant = "builder"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "builder",
                        Detail: "BlackCap-Grabber console builder (17 %placeholder% .replace chain; zlib-eval wrapper; optional obfuscation.py + PyInstaller --onefile)"})
                for _, ph := range placeholders {
                        if strings.Contains(outer, ph) {
                                phs = append(phs, ph)
                                name := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(ph, "%"), "%"))
                                fields[name] = ph
                        }
                }
                rep.ConfigNotes = "builder artifact: the stub main.py is absent from the distribution; the 17-placeholder contract and the auoiwhgoawhg zlib wrapper are the config vector"
                if i := ethRe.FindString(outer); i != "" && strings.Contains(outer, "4c305D9d4CdF") {
                        fields["author_eth_wallet"] = i
                        rep.AddIoc(i)
                }
        case strings.Contains(outer, "__xorED") || strings.Contains(outer, "fcpckk"):
                rep.Variant = "obfuscator"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "obfuscator",
                        Detail: "obfuscation.py multi-codec chain (XOR(key[-1]) -> bz2 -> uu -> base64 -> 4 chunks u/r/h/x)"})
                rep.ConfigNotes = "obfuscator tool source (no operator config)"
        case strings.Contains(outer, "CapingTeam") && strings.Contains(outer, "login.blackcap-grabber.com:3000"):
                rep.Variant = "kit_documentation"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "docs",
                        Detail: "BlackCap-Grabber README (dual-hook investigation)"})
                rep.ConfigNotes = "kit documentation: dual-hook gate + vendor URLs; no operator config"
                dualHookIOCs(rep, outer)
        default:
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "stub",
                        Detail: "BlackCap-Grabber payload (zlib-eval wrapper" + obfNote(obfOK) + ")"})
                stubConfig(rep, inner, fields, &phs)
        }

        // Layer notes for chain builds.
        if obfOK {
                rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                        Scheme: "obfuscation.py chain",
                        Notes:  "XOR(key[-1]) + bz2 + uu + base64, 4 chunks (uu/rot13/hex/b85-of-hex) — statically decoded",
                })
        }
        if strings.Contains(layers[len(layers)-1], "decompress(b'") || strings.Contains(outer, "decompress(b'") {
                if len(rep.Crypto) == 0 {
                        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                                Scheme: "zlib + eval/compile wrapper",
                                Notes:  "eval(compile(__import__('zlib').decompress(blob),filename='auoiwhgoawhg',mode='exec'))",
                        })
                }
        }
        rep.Config["fields"] = fields
        if len(phs) > 0 {
                rep.Config["placeholder_fields"] = phs
        }
        fmt.Printf("[BlackCapGrabber] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

func obfNote(ok bool) string {
        if ok {
                return " + obfuscation.py codec chain"
        }
        return ""
}

// stubConfig scans the recovered stub source for webhook / wallets /
// placeholders / dual-hook gate.
func stubConfig(rep *grabberkit.Report, src string, fields map[string]string, phs *[]string) {
        if wh := webhookRe.FindString(src); wh != "" {
                fields["webhook"] = wh
                rep.AddIoc(wh)
                rep.Variant = "built_sample"
        } else if p := phRe.FindAllString(src, -1); len(p) > 0 {
                for _, x := range p {
                        if strings.HasPrefix(x, "%_") || strings.HasPrefix(x, "%W") {
                                *phs = append(*phs, x)
                                fields[strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(x, "%"), "%"))] = x
                        }
                }
                rep.Variant = "unbuilt_stub"
                rep.ConfigNotes = "stub template with %placeholders% intact (builder .replace chain not yet applied)"
        } else {
                rep.Variant = "stub"
        }
        if v := ethRe.FindString(src); v != "" && !strings.Contains(v, "4c305D9d4CdF") {
                fields["eth_address"] = v
                rep.AddIoc(v)
        } else if v != "" {
                fields["author_eth_wallet"] = v
                rep.AddIoc(v)
        }
        if v := btcRe.FindString(src); v != "" {
                fields["btc_address"] = v
                rep.AddIoc(v)
        }
        if v := xmrRe.FindString(src); v != "" {
                fields["monero_address"] = v
                rep.AddIoc(v)
        }
        if v := adaRe.FindString(src); v != "" {
                fields["ada_address"] = v
                rep.AddIoc(v)
        }
        if v := dashRe.FindString(src); v != "" {
                fields["dash_address"] = v
                rep.AddIoc(v)
        }
        dualHookIOCs(rep, src)
        // Toggles: the replaced values appear as standalone literals near the
        // template sites; recover the well-known enable/disable vocabulary.
        for _, t := range []string{"ping_enabled", "error_enabled", "startup_enabled", "kill_discord_process", "debugkiller"} {
                if strings.Contains(src, t) {
                        fields[t] = "present"
                }
        }
}

func dualHookIOCs(rep *grabberkit.Report, src string) {
        if strings.Contains(src, "login.blackcap-grabber.com:3000") {
                rep.AddIoc("https://login.blackcap-grabber.com:3000/premium/")
                rep.Config["dual_hook"] = true
        }
        if strings.Contains(src, "uwu") && strings.Contains(src, "premium") {
                rep.Config["dual_hook"] = true
        }
}

// ---------------------------------------------------------- PyInstaller --

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
        fmt.Printf("[BlackCapGrabber] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)
        var strs []string
        var bufs [][]byte
        for _, e := range entries {
                if e.CmprLen > 32<<20 {
                        continue
                }
                buf, ok := grabberkit.EntryData(data, start, e)
                if !ok || len(buf) == 0 {
                        continue
                }
                bufs = append(bufs, buf)
                ss := append(grabberkit.MarshalStringsFast(buf), grabberkit.ASCIIStrings(buf, 6)...)
                strs = append(strs, ss...)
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
                fmt.Printf("[BlackCapGrabber] PyInstaller archive without BlackCap anchors (%d points); not this family\n", score)
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[BlackCapGrabber] identified victim build via %s (score %d)\n", strings.Join(hits, ","), score)
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "BlackCap-Grabber PyInstaller onefile victim"})

        // Recover the stub source: the zlib blob rides in a marshal bytes
        // record (binary) or the obfuscated constants carry escaped chunks.
        var stubSrc string
        for _, b := range bufs {
                if s, ok := sweepZlib(b); ok && s != "" {
                        stubSrc = s
                }
        }
        if stubSrc == "" {
                // escaped chunk constants -> obfuscation decode
                joined := strings.Join(strs, "\n")
                if strings.Contains(joined, "_0x711") && strings.Contains(joined, "\\x") {
                        if inner, ok := decodeObfuscation(joined); ok {
                                layers, _, _ := unwrapAll(inner)
                                stubSrc = layers[len(layers)-1]
                                rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                                        Scheme: "obfuscation.py chain",
                                        Notes:  "XOR(key[-1]) + bz2 + uu + base64, 4 chunks (uu/rot13/hex/b85-of-hex) — statically decoded from marshalled constants"})
                        }
                }
        }
        fields := map[string]string{}
        var phs []string
        if stubSrc != "" {
                stubConfig(rep, stubSrc, fields, &phs)
        } else {
                rep.Variant = "victim_build"
                rep.ConfigNotes = "anchors present but stub source not recovered (layered blob outside the swept entries)"
        }
        rep.Config["fields"] = fields
        if len(phs) > 0 {
                rep.Config["placeholder_fields"] = phs
        }
        fmt.Printf("[BlackCapGrabber] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// sweepZlib finds a zlib stream in raw bytes (marshal 's' bytes record of
// the b'...' literal) and decompresses it when it looks like source.
func sweepZlib(b []byte) (string, bool) {
        for i := 0; i+1 < len(b); i++ {
                if b[i] != 0x78 {
                        continue
                }
                switch b[i+1] {
                case 0x01, 0x5e, 0x9c, 0xda:
                default:
                        continue
                }
                zr, err := zlib.NewReader(bytes.NewReader(b[i:]))
                if err != nil {
                        continue
                }
                out, err := io.ReadAll(io.LimitReader(zr, 64<<20))
                zr.Close()
                if err != nil && len(out) == 0 {
                        continue
                }
                if len(out) > 64 && grabberkit.IsMostlyPrintable(out) &&
                        (bytes.Contains(out, []byte("webhook")) || bytes.Contains(out, []byte("%WEBHOOK_HERE%")) ||
                                bytes.Contains(out, []byte("auoiwhgoawhg")) || bytes.Contains(out, []byte("blackcap"))) {
                        return string(out), true
                }
        }
        return "", false
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
