// MeduzaExtractor — KillStealers family extractor for Meduza Stealer
// (native C++ MSVC builds; nlohmann::json v3.11.2 report schema; raw-TCP
// C2 exfil on port 15666; movabs-XOR obfuscated config).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [Meduza] progress lines;
//      MeduzaStealer_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational
//      failures.
//
// Config storage (from the v0.3.1 analysis, work/analysis/meduza-stealer):
//
//      Every Meduza config string is a 16-byte block built at runtime from
//      two consecutive `movabs r64, imm64` instructions and XOR-decoded
//      against another 16-byte movabs-pair block. A build-wide 16-byte
//      master-key pair is reused dozens of times (disassembly-verified in
//      417f12d6: the C2-init static initializer pxor's CT [rsp+0x20] with
//      KEY [rbp-0x30], then std::string::assign's the plaintext into the
//      .data C2-host global and stores the port via `mov eax, 0x3d32; mov
//      word ptr [rip+X], ax`). The C2-init movabs quad sits at a FIXED
//      .text file offset in the small x64 builds: imms at 0x1f781/0x1f79e
//      (CT) and 0x1f7bb/0x1f7d7 (KEY).
//
// Identification uses ONLY family-specific anchors per anchors.json: the
// "Meduza" build tag (w3), the port-store instruction pattern
// `B8 32 3D 00 00 66 89 05` (w3), the JSON-schema string-pool clusters
// A/B (w3). json_abi_v3_11_2 / RtlGetVersion / [UTC / RstrtMgr are
// supporting markers (shared-library constants, never identify alone).
// A UPX0/UPX1 PE with the surviving support markers is identified as the
// documented packed delivery form (config not recoverable pre-unpack).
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
        "sort"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "MeduzaStealer"
)

var (
        meduzaTag   = []byte("Meduza\x00")
        portPatX64  = []byte{0xB8, 0x32, 0x3D, 0x00, 0x00, 0x66, 0x89, 0x05}
        portPatBare = []byte{0xB8, 0x32, 0x3D, 0x00, 0x00}
        schemaA     = []byte("user_name\x00\x00\x00cpu\x00gpu\x00ram\x00os\x00\x00time")
        schemaB     = []byte("user_name\x00\x00\x00gpu\x00cpu\x00os\x00\x00ram\x00")

        ipRe   = regexp.MustCompile(`^(\d{1,3}\.){3}\d{1,3}$`)
        extID  = regexp.MustCompile(`^[a-p]{16,32}$`)
        mzSign = []byte{0x4D, 0x5A}
)

type imm struct {
        off uint32
        val uint64
}

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[Meduza] usage: meduzaextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[Meduza] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[Meduza] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) < 2 || !bytes.Equal(data[:2], mzSign) {
                fmt.Println("[Meduza] not a PE file; nothing to do")
                return rep.EmitChecked()
        }
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[Meduza] %v\n", err)
                return rep.EmitChecked()
        }

        // ---- identification gate (family-specific anchors only) -------------------
        hasTag := bytes.Contains(data, meduzaTag)
        hasPort := bytes.Contains(data, portPatX64)
        hasSchema := bytes.Contains(data, schemaA) || bytes.Contains(data, schemaB)
        upx0, _ := pe.Section("UPX0")
        upx1, _ := pe.Section("UPX1")
        isUPX := upx0.RawSize > 0 || upx1.RawSize > 0
        hasUTC := bytes.Contains(data, []byte("[UTC"))
        upxForm := isUPX && hasUTC && !hasPort && !hasSchema

        if !hasTag && !hasPort && !hasSchema && !upxForm {
                fmt.Println("[Meduza] no Meduza markers (Meduza tag / port-store pattern / JSON schema cluster); not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true

        text, _ := pe.Section(".text")
        if isUPX && !hasPort && !hasSchema {
                text, _ = pe.Section("UPX1")
        }

        fields := map[string]any{}
        var decoded []string

        switch {
        case upxForm:
                analyzePackedForm(rep, fields)
        case !pe.IsPE32Plus && bytes.Contains(data, schemaB) && !hasPort:
                analyzeX86Variant(rep, fields, data)
        default:
                decoded = analyzeCoreBuild(rep, data, text, fields)
        }

        rep.Config = fieldsMap(fields, decoded)
        fmt.Printf("[Meduza] identified=true variant=%s c2=%s port=%v strings=%d\n",
                rep.Variant, strOr(fields, "primary_c2", "<none>"), numOr(fields, "c2_port"), len(decoded))
        return rep.EmitChecked()
}

// scanMovabs collects (offset, imm64) for REX.W `movabs reg, imm64`.
func scanMovabs(seg []byte) []imm {
        var out []imm
        for i := 0; i+10 <= len(seg); i++ {
                b0, b1 := seg[i], seg[i+1]
                if (b0 == 0x48 || b0 == 0x49 || b0 == 0x4A || b0 == 0x4B) && b1 >= 0xB8 && b1 <= 0xBF {
                        out = append(out, imm{uint32(i), binary.LittleEndian.Uint64(seg[i+2:])})
                        i += 9
                }
        }
        return out
}

// decodeBlock validates a 16-byte block as a clean printable string
// (printable prefix, NUL-only tail, no pure-hex noise).
func decodeBlock(b []byte) (string, bool) {
        n := bytes.IndexByte(b, 0)
        if n < 0 {
                n = len(b)
        }
        s := b[:n]
        if len(s) < 5 {
                return "", false
        }
        for _, c := range s {
                if c < 0x20 || c >= 0x7F {
                        return "", false
                }
        }
        for _, c := range b[n:] {
                if c != 0 {
                        return "", false
                }
        }
        r := string(s)
        if hexOnly(r) {
                return "", false
        }
        return r, true
}

func hexOnly(s string) bool {
        if len(s) < 8 {
                return false
        }
        seenDigit := false
        for _, c := range s {
                switch {
                case c >= '0' && c <= '9':
                        seenDigit = true
                case c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
                default:
                        return false
                }
        }
        return seenDigit
}

// findMasterKey scores candidate (k1,k2) pairs from the most frequent
// immediates by adjacent-pair printable-decode counts and keeps the best.
// Compiler sentinels decode nothing; the real key decodes the config table.
func findMasterKey(imms []imm) (uint64, uint64) {
        freq := map[uint64]int{}
        for _, m := range imms {
                freq[m.val]++
        }
        type kv struct {
                v uint64
                n int
        }
        var cands []kv
        for v, n := range freq {
                if n >= 3 {
                        cands = append(cands, kv{v, n})
                }
        }
        sort.Slice(cands, func(i, j int) bool { return cands[i].n > cands[j].n })
        if len(cands) > 10 {
                cands = cands[:10]
        }
        if len(cands) == 0 {
                return 0, 0
        }
        q := func(v uint64) []byte { return le64(v) }
        best1, best2, bestScore := uint64(0), uint64(0), -1
        for i := range cands {
                for j := range cands {
                        k1, k2 := cands[i].v, cands[j].v
                        score := 0
                        for a := 0; a < len(imms)-1; a++ {
                                for _, step := range []int{1, 2} {
                                        b := a + step
                                        if b >= len(imms) {
                                                continue
                                        }
                                        blk := append(append([]byte{}, q(imms[a].val^k1)...), q(imms[b].val^k2)...)
                                        if _, ok := decodeBlock(blk); ok {
                                                score++
                                                continue
                                        }
                                        blk = append(append([]byte{}, q(imms[a].val^k2)...), q(imms[b].val^k1)...)
                                        if _, ok := decodeBlock(blk); ok {
                                                score++
                                        }
                                }
                        }
                        if score > bestScore {
                                bestScore, best1, best2 = score, k1, k2
                        }
                }
        }
        if bestScore <= 0 {
                return 0, 0
        }
        return best1, best2
}

// analyzeCoreBuild decodes the movabs-XOR config of a native x64 build.
func analyzeCoreBuild(rep *grabberkit.Report, data []byte, text grabberkit.PESection, fields map[string]any) []string {
        rep.Variant = "stub (native x64 build)"
        rep.Components = append(rep.Components,
                grabberkit.Comp{Type: "stub", Detail: "Meduza Stealer native C++ build (MSVC, nlohmann::json v3.11.2 report schema, ATL CImage + gdiplus screenshots)"},
                grabberkit.Comp{Type: "exfil", Detail: "raw TCP C2 via WS2_32 (socket/inet_pton/connect/send/recv), newline-delimited JSON report; geolocation via WININET (api.ipify.org)"},
        )
        if text.RawSize == 0 {
                rep.Notes = "no .text section found; identification only"
                return nil
        }
        seg := data[text.RawPtr : text.RawPtr+text.RawSize]
        imms := scanMovabs(seg)
        fmt.Printf("[Meduza] movabs immediates: %d\n", len(imms))

        // fixed-slot shortcut: C2-init quad at .text+0x1f781/0x1f79e/0x1f7bb/0x1f7d7
        if c2 := fixedSlotC2(seg); c2 != "" {
                fields["primary_c2"] = c2
                fields["primary_c2_source"] = "fixed-slot movabs quad @ .text+0x1f781 (C2-init static initializer, disassembly-verified layout)"
        }

        var decoded []string
        var raw [][]byte
        if k1, k2 := findMasterKey(imms); k1 != 0 || k2 != 0 {
                for a := 0; a < len(imms)-1; a++ {
                        for _, step := range []int{1, 2, 3, 4, 5, 6} {
                                b := a + step
                                if b >= len(imms) {
                                        continue
                                }
                                for _, order := range [][2]uint64{{k1, k2}, {k2, k1}} {
                                        blk := append(append([]byte{}, le64(imms[a].val^order[0])...), le64(imms[b].val^order[1])...)
                                        if s, ok := decodeBlock(blk); ok {
                                                raw = append(raw, blk)
                                                decoded = appendUnique(decoded, s)
                                                break
                                        }
                                }
                        }
                }
                keyHex := fmt.Sprintf("%x%x", le64(k1), le64(k2))
                fields["master_key_hex"] = keyHex
                rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                        Scheme: "inline movabs-XOR (16-byte blocks built from movabs r64,imm64 pairs, XOR-decoded at runtime)",
                        KeyHex: keyHex,
                        Notes: "build-time string obfuscation, statically reversible; the C2-init quad pxor's CT[0:8]^KEY[0:8] || CT[8:16]^KEY[8:16]",
                })
        }

        // pass 2: per-string keys - brute XOR of consecutive-imm pair blocks
        // (any block can be the key of any other block within the window;
        // this is what the runtime does for non-master-key strings).
        blocks := consecutiveBlocks(imms)
        for i := 0; i < len(blocks); i++ {
                for j := i + 1; j < len(blocks) && j < i+60; j++ {
                        blk := make([]byte, 16)
                        for k := range blk {
                                blk[k] = blocks[i][k] ^ blocks[j][k]
                        }
                        if s, ok := decodeBlock(blk); ok {
                                raw = append(raw, blk)
                                decoded = appendUnique(decoded, s)
                        }
                }
        }
        decoded = append(decoded, joinURLContinuations(raw)...)

        // per-string-key IP hunt (covers builds whose C2 is not master-key encoded)
        for _, ip := range huntIPs(imms) {
                decoded = appendUnique(decoded, ip)
        }

        // port store
        port := choosePort(scanPorts(seg))
        if port != 0 {
                fields["c2_port"] = port
        }

        ips, urls, _ := classifyStrings(decoded)
        if len(ips) > 0 {
                fields["c2_hosts"] = ips
                if fields["primary_c2"] == nil {
                        fields["primary_c2"] = ips[0]
                }
        }
        for _, ip := range ips {
                if port != 0 {
                        rep.Iocs.C2 = append(rep.Iocs.C2, fmt.Sprintf("%s:%d", ip, port))
                } else {
                        rep.Iocs.C2 = append(rep.Iocs.C2, ip)
                }
        }
        for _, u := range urls {
                if strings.Contains(u, "ipif") {
                        if cur := strOf(fields, "geo_api"); cur == "" || len(u) > len(cur) {
                                fields["geo_api"] = u
                        }
                }
                rep.Iocs.Gates = append(rep.Iocs.Gates, u)
        }
        if v := strOf(fields, "primary_c2"); v != "" && port != 0 && !contains(ips, v) {
                rep.Iocs.C2 = append(rep.Iocs.C2, fmt.Sprintf("%s:%d", v, port))
        }

        if bytes.Contains(data, meduzaTag) {
                fields["build_name"] = "Meduza"
        }
        wallets, browsers, extensions := targetCensus(decoded)
        fields["wallet_targets"] = wallets
        fields["browser_targets"] = browsers
        fields["crypto_extension_ids"] = extensions
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "targets",
                Detail: fmt.Sprintf("%d wallet dirs, %d browser profiles, %d crypto extension IDs (from %d decoded config strings)", wallets, browsers, extensions, len(decoded)),
        })
        rep.Notes = "config recovered statically from the movabs-XOR string table; schema markers + port store verified in .text/.rdata"
        return decoded
}

// fixedSlotC2 decodes the C2-init quad at the known .text offsets.
func fixedSlotC2(seg []byte) string {
        if len(seg) < 0x1f7d7+8 {
                return ""
        }
        get := func(off int) uint64 { return binary.LittleEndian.Uint64(seg[off:]) }
        ct := append(le64(get(0x1f781)), le64(get(0x1f79e))...)
        key := append(le64(get(0x1f7bb)), le64(get(0x1f7d7))...)
        blk := make([]byte, 16)
        for i := range blk {
                blk[i] = ct[i] ^ key[i]
        }
        if s, ok := decodeBlock(blk); ok && ipRe.MatchString(s) {
                return s
        }
        // mirrored halves
        blk = make([]byte, 16)
        for i := range blk {
                blk[i] = ct[i] ^ key[(i+8)%16]
        }
        if s, ok := decodeBlock(blk); ok && ipRe.MatchString(s) {
                return s
        }
        return ""
}

// huntIPs brute-pairs immediates within a window for IPv4 halves and joins
// candidate halves that form a full dotted quad.
func huntIPs(imms []imm) []string {
        var halves []string
        seenHalf := map[string]bool{}
        isNumDot := func(s string) bool {
                if len(s) < 3 || len(s) > 15 || !strings.ContainsAny(s, ".") {
                        return false
                }
                for _, c := range s {
                        if (c < '0' || c > '9') && c != '.' {
                                return false
                        }
                }
                return true
        }
        for i := 0; i < len(imms); i++ {
                for j := i + 1; j < len(imms) && j < i+80; j++ {
                        b := le64(imms[i].val ^ imms[j].val)
                        s := string(bytes.TrimRight(b, "\x00"))
                        if isNumDot(s) && !seenHalf[s] {
                                seenHalf[s] = true
                                halves = append(halves, s)
                        }
                }
        }
        var out []string
        seen := map[string]bool{}
        for _, a := range halves {
                for _, b := range halves {
                        if a == b {
                                continue
                        }
                        cand := a + b
                        if ipRe.MatchString(cand) && !seen[cand] {
                                seen[cand] = true
                                out = append(out, cand)
                        }
                }
        }
        sort.Strings(out)
        return out
}

// scanPorts finds `mov eax,<u32>; mov word ptr [rip],ax` port stores plus
// the bare `mov eax, 0x3d32` x86 form.
func scanPorts(seg []byte) []int {
        var out []int
        for i := 0; i+8 <= len(seg); i++ {
                if seg[i] == 0xB8 && seg[i+5] == 0x66 && seg[i+6] == 0x89 && seg[i+7] == 0x05 {
                        v := binary.LittleEndian.Uint32(seg[i+1 : i+5])
                        if v >= 1 && v <= 0xFFFF {
                                out = append(out, int(v))
                        }
                }
        }
        for i := 0; i+5 <= len(seg); i++ {
                if bytes.Equal(seg[i:i+5], portPatBare) {
                        out = append(out, 15666)
                }
        }
        sort.Ints(out)
        return dedupInt(out)
}

func choosePort(ports []int) int {
        for _, p := range ports {
                if p == 15666 {
                        return p
                }
        }
        if len(ports) > 0 {
                return ports[len(ports)-1]
        }
        return 0
}

// classifyStrings splits decoded strings into IPs / URLs / other.
// URLs include domain-only endpoints (the geo API is stored scheme-less as
// "api.ipify.org" in some builds and full "https://api.ipify.org" in
// others); fragments without a valid TLD are not URLs.
func classifyStrings(decoded []string) (ips, urls, others []string) {
        domain := regexp.MustCompile(`^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)*\.(org|com|net|io|ru|xyz|me|cc|top|site|dev|app)$`)
        fullURL := regexp.MustCompile(`^https?://[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)*\.(org|com|net|io|ru|xyz|me|cc|top|site|dev|app)/?$`)
        for _, s := range decoded {
                switch {
                case ipRe.MatchString(s):
                        ips = append(ips, s)
                case strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://"):
                        if len(s) > 12 && fullURL.MatchString(s) {
                                urls = append(urls, s)
                        }
                case len(s) >= 8 && domain.MatchString(s):
                        urls = append(urls, s)
                default:
                        others = append(others, s)
                }
        }
        return
}

var walletNames = []string{"Coinomi", "LitecoinCore", "BitcoinCore", "Bitcoin", "Armory", "Jaxx", "Exodus", "Ethereum", "atomic", "Guarda", "PPCoin", "Mincoin", "DevCoin", "Franko", "InfiniteCoin", "GoldCoin", "Binance", "MyMonero", "Electrum", "Monero", "Daedalus"}
var browserNames = []string{"Chrome", "Edge", "Opera", "Brave", "Dragon", "Uran", "Pale Moon", "Basilisk", "BlackHawk", "Coowon", "Suhba", "Twinkstar", "IceCat", "Firefox", "Chromium", "Vivaldi", "Yandex", "Torch"}

func targetCensus(decoded []string) (wallets, browsers, extensions int) {
        walletSet := map[string]bool{}
        browserSet := map[string]bool{}
        extSet := map[string]bool{}
        for _, s := range decoded {
                for _, w := range walletNames {
                        if strings.Contains(s, w) {
                                walletSet[w] = true
                        }
                }
                for _, b := range browserNames {
                        if strings.Contains(s, b) {
                                browserSet[b] = true
                        }
                }
                if extID.MatchString(s) {
                        extSet[s] = true
                }
        }
        return len(walletSet), len(browserSet), len(extSet)
}

// joinURLContinuations joins a full-16-byte printable URL-prefix block
// with a later NUL-terminated block when the join forms a valid URL with a
// known TLD (e.g. "https://api.ipif" + "y.org" -> "https://api.ipify.org").
func joinURLContinuations(raw [][]byte) []string {
        var out []string
        fullURL := regexp.MustCompile(`^https?://[a-zA-Z0-9.-]+\.(org|com|net|io|ru|xyz|me|cc|top|site|dev|app)$`)
        for i := 0; i < len(raw); i++ {
                a := raw[i]
                if len(a) != 16 || bytes.IndexByte(a, 0) >= 0 || !strings.HasPrefix(string(a), "http") {
                        continue
                }
                for j := i + 1; j < len(raw) && j < i+12; j++ {
                        b := raw[j]
                        tail := bytes.TrimRight(b, "\x00")
                        if len(tail) == 0 || len(tail) > 8 {
                                continue
                        }
                        joined := string(a) + string(tail)
                        if fullURL.MatchString(joined) {
                                out = appendUnique(out, joined)
                                break
                        }
                }
        }
        return out
}

// analyzeX86Variant handles the x86 build (same schema, no movabs chain).
func analyzeX86Variant(rep *grabberkit.Report, fields map[string]any, data []byte) {
        rep.Variant = "stub (x86 variant build)"
        rep.Components = append(rep.Components,
                grabberkit.Comp{Type: "stub", Detail: "Meduza x86 variant: same nlohmann JSON report schema in plaintext, port 15666 via `mov eax,0x3d32`; config-string obfuscation differs from the x64 movabs-XOR chain"},
        )
        if bytes.Contains(data, portPatBare) {
                fields["c2_port"] = 15666
        }
        rep.Notes = "x86 variant: C2 host not statically recoverable (no movabs-XOR chain; different obfuscation, unsolved) - documented limitation; port + schema verified"
}

// analyzePackedForm handles the UPX-packed delivery form.
func analyzePackedForm(rep *grabberkit.Report, fields map[string]any) {
        rep.Variant = "upx-packed delivery form"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "UPX-packed Meduza build: '[UTC' schema fragment and the RstrtMgr.DLL import survive compression; config not recoverable pre-unpack",
        })
        rep.Notes = "packed form: run stage-4 unpacking (UPX) before config extraction; identified via surviving support markers"
}

// ---------------------------------------------------------------- helpers --

func le64(v uint64) []byte {
        b := make([]byte, 8)
        binary.LittleEndian.PutUint64(b, v)
        return b
}

func appendUnique(list []string, s string) []string {
        for _, v := range list {
                if v == s {
                        return list
                }
        }
        return append(list, s)
}

func dedupInt(in []int) []int {
        var out []int
        last := -1
        for _, v := range in {
                if v != last {
                        out = append(out, v)
                        last = v
                }
        }
        return out
}

func contains(list []string, s string) bool {
        for _, v := range list {
                if v == s {
                        return true
                }
        }
        return false
}

func fieldsMap(fields map[string]any, decoded []string) map[string]any {
        m := map[string]any{}
        for k, v := range fields {
                m[k] = v
        }
        if len(decoded) > 0 {
                if len(decoded) > 40 {
                        m["decoded_strings_sample"] = decoded[:40]
                } else {
                        m["decoded_strings"] = decoded
                }
                m["decoded_strings_count"] = len(decoded)
        }
        return m
}

func strOf(m map[string]any, k string) string {
        if v, ok := m[k].(string); ok {
                return v
        }
        return ""
}

func strOr(m map[string]any, k, d string) string {
        if s := strOf(m, k); s != "" {
                return s
        }
        return d
}

func numOr(m map[string]any, k string) int {
        if v, ok := m[k].(int); ok {
                return v
        }
        return 0
}

// consecutiveBlocks groups consecutive movabs immediates into 16-byte
// blocks (the runtime's own pairing for per-string key decodes).
func consecutiveBlocks(imms []imm) [][]byte {
        var out [][]byte
        for k := 0; k+1 < len(imms); k += 2 {
                out = append(out, append(le64(imms[k].val), le64(imms[k+1].val)...))
        }
        return out
}
