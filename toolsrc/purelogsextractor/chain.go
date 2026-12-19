// chain.go - format-chain decoders for the PureLogs extractor.
// Everything is reversed 100% statically; nothing is ever executed.
//
// BAT  : cmd hex-chunk carrier -> b64 PS stage-2 (env-var key discovery) ->
//        XOR chain stage-3 -> SHA256 self-gate -> 4-pass payload cascade
//        (custom rolling-XOR, RC4 variant, ROR+subtract, .NET-Random
//        substitution seeded via BitConverter.ToInt32) -> gzip -> stage-4
//        .bat -> ::CodeNotion:: tail-carved stage-5 module.
// PS1  : "PS Secure Loader" AES-CBC (inline base64 key/iv) -> stage-2 ->
//        ConvertFrom-MaskedBlob (b64 + repeating-XOR) -> in-memory loader
//        DLL (MACHINEE.WHORE.LAUNCHER) + payload PE byte array + hollowing
//        host path.
// MSI  : OLE compound with CJK-mangled table names + MSCF cabinet carrying
//        "AppModule" (expand.exe-tolerant corrupted cabinet).
// JS   : decoy-comment obfuscator + giant JSON line + ActiveXObject +
//        expand.exe extraction idiom.
package main

import (
        "bytes"
        "crypto/aes"
        "crypto/md5"
        "crypto/sha1"
        "crypto/sha256"
        "encoding/base64"
        "encoding/binary"
        "encoding/hex"
        "fmt"
        "regexp"
        "strings"
)

// ---------------------------------------------------------------- helpers ---

func decodeAnchor(name string) []byte {
        return A[name]
}

func hasA(data []byte, name string) bool {
        return bytes.Contains(data, A[name])
}

func shaHex(b []byte) string {
        s := sha256.Sum256(b)
        return hex.EncodeToString(s[:])
}

// ------------------------------------------------- .NET Random (Framework) --
// Faithful port of .NET Framework System.Random (Knuth subtractive):
// MSEED = 161803398, MBIG = Int32.MaxValue, seed array write-back.

type dotnetRandom struct {
        sa    [56]int32
        inext int
        inextp int
}

func newDotNetRandom(seed int32) *dotnetRandom {
        r := &dotnetRandom{}
        sub := int64(seed)
        if sub < 0 {
                sub = -sub
        }
        if sub == 0x80000000 {
                sub = 0x7FFFFFFF
        }
        mj := int32(161803398 - sub)
        r.sa[55] = mj
        mk := int32(1)
        for i := 1; i < 55; i++ {
                ii := (21 * i) % 55
                r.sa[ii] = mk
                mk = mj - mk
                if mk < 0 {
                        mk += 0x7FFFFFFF
                }
                mj = r.sa[ii]
        }
        for k := 1; k < 5; k++ {
                for i := 1; i < 56; i++ {
                        r.sa[i] -= r.sa[1+(i+30)%55]
                        if r.sa[i] < 0 {
                                r.sa[i] += 0x7FFFFFFF
                        }
                }
        }
        r.inext = 0
        r.inextp = 21
        return r
}

func (r *dotnetRandom) internal() int32 {
        ni := r.inext + 1
        if ni >= 56 {
                ni = 1
        }
        np := r.inextp + 1
        if np >= 56 {
                np = 1
        }
        ret := r.sa[ni] - r.sa[np]
        if ret == 0x7FFFFFFF {
                ret--
        }
        if ret < 0 {
                ret += 0x7FFFFFFF
        }
        r.sa[ni] = ret
        r.inext = ni
        r.inextp = np
        return ret
}

func (r *dotnetRandom) next(lo, hi int) int {
        sample := float64(r.internal()) * (1.0 / 2147483647.0)
        return int(sample*float64(hi-lo)) + lo
}

// --------------------------------------------------------- BAT chain dec. --

var reBgaChunk = regexp.MustCompile(`(?i)set\s+"_([A-Za-z0-9_]+?)(\d+)=([0-9a-f]+)"`)
var reSetVar = regexp.MustCompile(`(?i)set\s+"([A-Za-z0-9_]+)=([^"\r\n]*)"`)

type batChain struct {
        HexChunks       int    `json:"hex_chunks"`
        ChunkPrefix     string `json:"chunk_prefix"`
        TotalHex        int    `json:"total_hex_chars"`
        XORKeyVar       string `json:"xor_key_var,omitempty"`
        Stage2OK        bool   `json:"stage2_decoded"`
        Stage2PrefixVar string `json:"stage2_prefix_var,omitempty"`
        Stage3OK        bool   `json:"stage3_decoded"`
        Stage3Vars      string `json:"stage3_key_vars,omitempty"`
        GateVar         string `json:"gate_var,omitempty"`
        GateSelfVar     string `json:"gate_self_var,omitempty"`
        GateExpected    string `json:"gate_expected,omitempty"`
        GatePass        bool   `json:"gate_pass"`
        CascadeOK       bool   `json:"cascade_decoded"`
        Stage4Size      int    `json:"stage4_size,omitempty"`
        Stage4SHA256    string `json:"stage4_sha256,omitempty"`
        CodeNotionAt    int    `json:"codenotion_offset,omitempty"`
        Stage5Size      int    `json:"stage5_size,omitempty"`
        Stage5SHA256    string `json:"stage5_sha256,omitempty"`
        Stage5Radix93   int    `json:"stage5_radix93_blobs,omitempty"`
        Stage5Alphabet  string `json:"stage5_alphabet,omitempty"`
        Stage5Host      string `json:"stage5_host,omitempty"`
        EntryType       string `json:"stage5_entry_type,omitempty"`
        EntryPoint      string `json:"stage5_entry_method,omitempty"`
        PayloadSHA256   string `json:"decrypted_payload_sha256,omitempty"`
        Errors          []string `json:"errors,omitempty"`
}

func (c *batChain) err(s string) {
        c.Errors = append(c.Errors, s)
}

// decodeBATChain walks the whole PureLogs BAT carrier chain statically.
func decodeBATChain(data []byte) *batChain {
        c := &batChain{}
        text := string(data)

        // 1) hex chunk inventory: find the largest _PREFIXNNN=hex family
        bestCount := 0
        var chunks map[string]string
        var order []string
        var prefix string
        m := reBgaChunk.FindAllStringSubmatch(text, -1)
        fam := map[string]map[string]string{}
        for _, g := range m {
                p := g[1]
                if fam[p] == nil {
                        fam[p] = map[string]string{}
                }
                fam[p][g[2]] = g[3]
        }
        for p, f := range fam {
                if len(f) > bestCount {
                        bestCount, chunks, prefix = len(f), f, p
                }
        }
        if bestCount < 10 {
                c.err("no hex-chunk family found")
                return c
        }
        c.ChunkPrefix = prefix
        c.HexChunks = bestCount
        // numeric order == lexical order for zero-padded names; sort lexically
        order = chunksSorted(chunks)
        var sb strings.Builder
        for _, k := range order {
                sb.WriteString(chunks[k])
        }
        c.TotalHex = sb.Len()

        // 2) stage-2: b64 chunks of the -e PowerShell payload
        var reB64 = regexp.MustCompile(`set\s+"_([A-Za-z0-9_]+)=!_([A-Za-z0-9_]+)!"`) // hmm not this
        _ = reB64
        // find the concatenated b64 variable: it appears as set "_X=<b64>" then
        // extended with set "_X=!_X!<b64>" lines.
        chain := collectConcatVar(text)
        if chain == nil {
                c.err("stage-2 b64 variable not found")
                return c
        }
        ps2, err := decodePSB64(chain)
        if err != nil {
                c.err("stage-2 decode: " + err.Error())
                return c
        }
        c.Stage2OK = true

        // 3) from stage-2: prefix var + xor key var
        //    $pbzd=$env:<PREFIXVAR>; ... $kjha=$env:<KEYVAR>
        rePref := regexp.MustCompile(`\$pbzd=\$env:([A-Za-z0-9_]+)`)
        reKey := regexp.MustCompile(`\$kjha=\$env:([A-Za-z0-9_]+)`)
        pm := rePref.FindStringSubmatch(ps2)
        km := reKey.FindStringSubmatch(ps2)
        if pm == nil || km == nil {
                c.err("stage-2 env references not found")
                return c
        }
        c.Stage2PrefixVar = pm[1]
        c.XORKeyVar = km[1]

        // collect env values for the two vars from the carrier text
        vars := collectSetVars(text)
        keyHex, okK := vars[strings.ToLower(c.XORKeyVar)]
        pfx, okP := vars[strings.ToLower(c.Stage2PrefixVar)]
        if !okK || !okP {
                c.err("key/prefix env vars not found in carrier")
                return c
        }
        stage3, err := xorHexChain(text, pfx, keyHex)
        if err != nil {
                c.err("stage-3 decode: " + err.Error())
                return c
        }
        c.Stage3OK = true

        // 4) stage-3 discovery: gate + key material vars
        reGate := regexp.MustCompile(`\$env:([A-Za-z0-9_]+)\}\}`) // fallback
        _ = reGate
        // $pbzd=$env:XB... already have; gate: if($viluo -ne $env:GATEVAR){exit}
        reGateVar := regexp.MustCompile(`-ne \$env:([A-Za-z0-9_]+)\)`)
        gv := reGateVar.FindStringSubmatch(stage3)
        // self path var: FileStream($env:SELFVAR,...
        reSelf := regexp.MustCompile(`FileStream\(\$env:([A-Za-z0-9_]+),`)
        sv := reSelf.FindStringSubmatch(stage3)
        // key parts: $env:A+$env:B+$env:C (the method name is a per-build
        // index-built variable like $kwl/$jgox, so match the concat idiom only)
        reParts := regexp.MustCompile(`\$env:([A-Za-z0-9_]+)\+\$env:([A-Za-z0-9_]+)\+\$env:([A-Za-z0-9_]+)`)
        pts := reParts.FindStringSubmatch(stage3)
        if gv == nil || sv == nil || pts == nil {
                c.err("stage-3 gate/key vars not found")
                return c
        }
        c.GateVar = gv[1]
        c.GateSelfVar = sv[1]
        c.Stage3Vars = pts[1] + "," + pts[2] + "," + pts[3]
        gateExpected, _ := vars[strings.ToLower(c.GateVar)]
        c.GateExpected = gateExpected

        // gate: SHA256(first 256 bytes of the carrier) - the carrier IS this file
        got := fmt.Sprintf("%x", sha256.Sum256(data[:min(256, len(data))]))
        c.GatePass = gateExpected != "" && strings.EqualFold(got, gateExpected)

        kp1, _ := vars[strings.ToLower(pts[1])]
        kp2, _ := vars[strings.ToLower(pts[2])]
        kp3, _ := vars[strings.ToLower(pts[3])]
        keystr := kp1 + kp2 + kp3

        // 5) 4-pass cascade over the chunk payload
        payload, err := hex.DecodeString(sb.String())
        if err != nil {
                c.err("payload hex: " + err.Error())
                return c
        }
        adsag := sha256.Sum256([]byte(keystr))
        dno := sha256.Sum256(adsag[:])
        rgn := dno[:16]
        fst := dno[16:32]
        p := make([]byte, len(payload))
        copy(p, payload)
        pass1(p, adsag[:], rgn)
        pass2(p, adsag[:], rgn)
        pass3(p, adsag[:], rgn)
        pass4(p, fst)
        if len(p) < 2 || p[0] != 0x1f || p[1] != 0x8b {
                c.err("cascade output is not gzip (key material mismatch?)")
                return c
        }
        c.CascadeOK = true
        c.PayloadSHA256 = shaHex(p)
        stage4, err := gunzip(p)
        if err != nil {
                c.err("stage-4 gunzip: " + err.Error())
                return c
        }
        c.Stage4Size = len(stage4)
        c.Stage4SHA256 = shaHex(stage4)

        // 6) stage-4: ::CodeNotion:: tail carve
        at := bytes.Index(stage4, A["bat_codenotion"])
        if at < 0 {
                c.err("stage-4 marker missing")
                return c
        }
        c.CodeNotionAt = at
        stage5 := stage4[at+len(A["bat_codenotion"]):]
        c.Stage5Size = len(stage5)
        c.Stage5SHA256 = shaHex(stage5)
        s5 := string(stage5)
        // Radix93 blobs: count + alphabet + entry tokens + hollowing host
        n93 := strings.Count(s5, "-alphabet $streamAlphabet")
        c.Stage5Radix93 = n93
        if i := strings.Index(s5, "$streamAlphabet = '"); i >= 0 {
                j := strings.Index(s5[i+20:], "'")
                if j > 0 {
                        c.Stage5Alphabet = s5[i+20 : i+20+j]
                }
        }
        if i := strings.Index(s5, `Image = "C:\`); i >= 0 {
                start := i + len(`Image = "`)
                if j := strings.IndexByte(s5[start:], '"'); j > 0 {
                        c.Stage5Host = s5[start : start+j]
                }
        }
        // entry type + method: -join [char[]](...) twice
        c.EntryType, c.EntryPoint = decodeEntryTokens(s5)
        return c
}

func chunksSorted(m map[string]string) []string {
        keys := make([]string, 0, len(m))
        for k := range m {
                keys = append(keys, k)
        }
        // lexical sort matches PowerShell Sort-Object Name for zero-padded names
        for i := 0; i < len(keys); i++ {
                for j := i + 1; j < len(keys); j++ {
                        if keys[j] < keys[i] {
                                keys[i], keys[j] = keys[j], keys[i]
                        }
                }
        }
        return keys
}

// collectConcatVar reassembles set "_X=<v>" / set "_X=!_X!<v>" chains.
func collectConcatVar(text string) []string {
        reSet := regexp.MustCompile(`(?i)set\s+"([A-Za-z0-9_]+)=([A-Za-z0-9+/=]{8,})"`)
        type entry struct {
                vals []string
        }
        chains := map[string]*entry{}
        order := []string{}
        for _, m := range reSet.FindAllStringSubmatch(text, -1) {
                name := strings.ToLower(m[1])
                // continuation chunks contain "!" and cannot appear here (they are
                // captured by the second pass below); keep the first occurrence
                if strings.Contains(m[2], "!") {
                        continue
                }
                if chains[name] == nil {
                        chains[name] = &entry{}
                        order = append(order, name)
                }
                // only treat as first-chunk if not seen before
                if len(chains[name].vals) == 0 {
                        chains[name].vals = append(chains[name].vals, m[2])
                }
        }
        // continuation: set "_X=!_X!<chunk>" (RE2 has no backrefs; compare case-insensitively)
        reMore := regexp.MustCompile(`(?i)set\s+"([A-Za-z0-9_]+)=!([A-Za-z0-9_]+)!([A-Za-z0-9+/=]{2,})"`)
        for _, m := range reMore.FindAllStringSubmatch(text, -1) {
                if strings.EqualFold(m[1], m[2]) {
                        name := strings.ToLower(m[1])
                        if chains[name] == nil {
                                chains[name] = &entry{}
                                order = append(order, name)
                }
                        chains[name].vals = append(chains[name].vals, m[3])
                }
        }
        var best []string
        for _, name := range order {
                v := chains[name].vals
                if len(v) > len(best) {
                        best = v
                }
        }
        return best
}

func decodePSB64(chunks []string) (string, error) {
        all := strings.Join(chunks, "")
        for len(all)%4 == 1 {
                all += "A"
        }
        raw, err := base64.StdEncoding.DecodeString(all)
        if err != nil {
                return "", err
        }
        if len(raw)%2 != 0 {
                return "", fmt.Errorf("odd b64 body")
        }
        u := make([]uint16, 0, len(raw)/2)
        for i := 0; i+1 < len(raw); i += 2 {
                u = append(u, binary.LittleEndian.Uint16(raw[i:]))
        }
        return string(utf16Runes(u)), nil
}

func utf16Runes(u []uint16) []rune {
        r := make([]rune, len(u))
        for i, v := range u {
                r[i] = rune(v)
        }
        return r
}

// collectSetVars reads all `set "VAR=VALUE"` pairs (case-insensitive keys).
func collectSetVars(text string) map[string]string {
        out := map[string]string{}
        for _, m := range reSetVar.FindAllStringSubmatch(text, -1) {
                out[strings.ToLower(m[1])] = m[2]
        }
        return out
}

func xorHexChain(text, prefix, keyHex string) (string, error) {
        re := regexp.MustCompile(`(?i)set\s+"(` + regexp.QuoteMeta(prefix) + `\d+)=([0-9a-f]+)"`)
        parts := map[string]string{}
        for _, m := range re.FindAllStringSubmatch(text, -1) {
                parts[m[1]] = m[2]
        }
        if len(parts) == 0 {
                return "", fmt.Errorf("no %s* vars", prefix)
        }
        keys := chunksSorted(parts)
        var sb strings.Builder
        for _, k := range keys {
                sb.WriteString(parts[k])
        }
        pay, err := hex.DecodeString(sb.String())
        if err != nil {
                return "", err
        }
        kb, err := hex.DecodeString(keyHex)
        if err != nil || len(kb) == 0 {
                return "", fmt.Errorf("bad xor key hex")
        }
        out := make([]byte, len(pay))
        for i := range pay {
                out[i] = pay[i] ^ kb[i%len(kb)]
        }
        if printableRatio(out) < 0.85 {
                return "", fmt.Errorf("chain decode not text")
        }
        return string(out), nil
}

func printableRatio(b []byte) float64 {
        if len(b) == 0 {
                return 0
        }
        ok := 0
        for _, c := range b {
                if c >= 32 && c < 127 || c == '\n' || c == '\r' || c == '\t' {
                        ok++
                }
        }
        return float64(ok) / float64(len(b))
}

// ------------------------------------------- BAT cascade passes (verified) --

func pass1(p []byte, adsag, rgn []byte) {
        zfbu := rgn[0]
        n := len(p)
        for i := 0; i < n; i++ {
                lxuig := p[i]
                iezio := (rgn[(i+5)&15] ^ adsag[(i+3)&31] ^ byte(((i&255)*17)&255) ^ zfbu) & 255
                p[i] = lxuig ^ iezio
                zfbu = byte(((int(zfbu)*53)+int(lxuig)+int(adsag[(i+19)&31])+(i&255)) & 255)
        }
}

func pass2(p []byte, adsag, rgn []byte) {
        S := make([]int, 256)
        for i := range S {
                S[i] = i
        }
        dqt := 0
        for i := 0; i < 256; i++ {
                dqt = (dqt + S[i] + int(adsag[i&31]) + int(rgn[i&15])) & 255
                S[i], S[dqt] = S[dqt], S[i]
        }
        ij := 0
        dqt = 0
        for i := range p {
                ij = (ij + 1) & 255
                dqt = (dqt + S[ij]) & 255
                S[ij], S[dqt] = S[dqt], S[ij]
                p[i] ^= byte(S[(S[ij]+S[dqt]+ij)&255])
        }
}

func pass3(p []byte, adsag, rgn []byte) {
        for i := range p {
                kbbcs := int(adsag[(i+13)&31]%5) + 2
                iezio := byte((int(rgn[i&15]) ^ ((i&255)*29)) & 255)
                xzg := int(p[i]) ^ int(iezio)
                xzg = ((xzg >> kbbcs) | (xzg << (8 - kbbcs))) & 255
                p[i] = byte((xzg - int(adsag[i&31]) - ((i&255)*31)) & 255)
        }
}

func pass4(p []byte, fst []byte) {
        var gac int32
        binary.Read(bytes.NewReader(fst[:4]), binary.LittleEndian, &gac)
        icw := make([]int, 256)
        for i := range icw {
                icw[i] = i
        }
        r := newDotNetRandom(gac)
        for i := 255; i >= 1; i-- {
                dqt := r.next(0, i+1)
                icw[i], icw[dqt] = icw[dqt], icw[i]
        }
        jdxso := make([]int, 256)
        for i := 0; i < 256; i++ {
                jdxso[icw[i]] = i
        }
        for i := range p {
                p[i] = byte(jdxso[p[i]])
        }
}

// --------------------------------------------------------- PS1 chain dec. --

type ps1Chain struct {
        BannerFound  bool   `json:"banner_found"`
        PayloadSize  int    `json:"payload_size,omitempty"`
        KeySize      int    `json:"key_size,omitempty"`
        IVSize       int    `json:"iv_size,omitempty"`
        Stage2OK     bool   `json:"stage2_decoded"`
        Stage2Size   int    `json:"stage2_size,omitempty"`
        XORKey       string `json:"xor_key,omitempty"`
        LoaderSHA256  string `json:"loader_sha256,omitempty"`
        LoaderSize    int    `json:"loader_size,omitempty"`
        PayloadSHA256 string `json:"payload_sha256,omitempty"`
        PayloadSize2  int    `json:"payload_pe_size,omitempty"`
        HollowHost    string `json:"hollow_host,omitempty"`
        EntryType     string `json:"entry_type,omitempty"`
        EntryPoint    string `json:"entry_method,omitempty"`
        Errors        []string `json:"errors,omitempty"`
}

func (c *ps1Chain) err(s string) { c.Errors = append(c.Errors, s) }

func decodePS1Chain(data []byte) *ps1Chain {
        c := &ps1Chain{}
        text := string(data)
        c.BannerFound = hasA(data, "ps_banner")
        // here-strings
        reHere := regexp.MustCompile("(?s)\\$([A-Za-z][A-Za-z0-9_]*)\\s*=\\s*@'([^']{8,}?)'@")
        vars := map[string]string{}
        for _, m := range reHere.FindAllStringSubmatch(text, -1) {
                vars[strings.ToLower(m[1])] = m[2]
        }
        // base64 singles too
        reB64v := regexp.MustCompile(`\$(\w+)\s*=\s*'([A-Za-z0-9+/=]{24,})'`)
        for _, m := range reB64v.FindAllStringSubmatch(text, -1) {
                k := strings.ToLower(m[1])
                if _, seen := vars[k]; !seen {
                        vars[k] = m[2]
                }
        }
        // identify payload/key/iv by decoded size and name (keep original names
        // for the camelCase-aware iv detection: initializationVector, ivVector...)
        var payB64, keyB64, ivB64 string
        var paySize int
        for name, v := range vars {
                clean := stripWS(v)
                raw, err := base64.StdEncoding.DecodeString(clean)
                if err != nil {
                        continue
                }
                isIV := strings.Contains(strings.ToLower(name), "iv") || strings.Contains(strings.ToLower(name), "vector") || strings.Contains(strings.ToLower(name), "init")
                switch {
                case isIV && len(raw) == 16:
                        ivB64 = clean
                case len(raw) == 16 || len(raw) == 24 || len(raw) == 32:
                        if strings.Contains(strings.ToLower(name), "key") || keyB64 == "" {
                                keyB64 = clean
                        }
                case len(raw) > paySize && len(raw)%16 == 0:
                        paySize, payB64 = len(raw), clean
                }
        }
        if payB64 == "" || keyB64 == "" {
                c.err("payload/key not found")
                return c
        }
        pay, _ := base64.StdEncoding.DecodeString(payB64)
        key, _ := base64.StdEncoding.DecodeString(keyB64)
        var iv []byte
        if ivB64 != "" {
                iv, _ = base64.StdEncoding.DecodeString(ivB64)
                c.IVSize = len(iv)
        }
        c.PayloadSize, c.KeySize = len(pay), len(key)
        if len(iv) != 16 {
                c.err("iv missing")
                return c
        }
        pt := aesCBC(pay, key, iv)
        if printableRatio(pt[:min(512, len(pt))]) < 0.8 {
                c.err("stage-2 AES decode not text")
                return c
        }
        c.Stage2OK = true
        stage2 := string(pt)
        c.Stage2Size = len(stage2)

        // stage-2: xor key + encoded fragment + byte arrays
        reXK := regexp.MustCompile(`\$([A-Za-z0-9_]*[Kk]ey\w*)\s*=\s*"([^"]+)"`)
        var xk string
        for _, m := range reXK.FindAllStringSubmatch(stage2, -1) {
                if len(m[2]) <= 24 {
                        xk = m[2]
                }
        }
        c.XORKey = xk
        reFrag := regexp.MustCompile(`'([A-Za-z0-9+/=\r\n]{200,})'`)
        var frag string
        for _, m := range reFrag.FindAllStringSubmatch(stage2, -1) {
                frag = m[1]
        }
        if xk != "" && frag != "" {
                raw, err := base64.StdEncoding.DecodeString(stripWS(frag))
                if err == nil {
                        kb := []byte(xk)
                        dec := make([]byte, len(raw))
                        for i := range raw {
                                dec[i] = raw[i] ^ kb[i%len(kb)]
                        }
                        asm, err2 := base64.StdEncoding.DecodeString(string(dec))
                        if err2 == nil && len(asm) > 64 && asm[0] == 'M' && asm[1] == 'Z' {
                                c.LoaderSize = len(asm)
                                c.LoaderSHA256 = shaHex(asm)
                        }
                } else {
                        c.err("fragment b64: " + err.Error())
                }
        }
        // extraData byte array -> payload PE
        reArr := regexp.MustCompile(`\[byte\[\]\]\$(\w+)\s*=\s*\((\d+(?:\s*,\s*\d+){50,})\)`)
        if m := reArr.FindStringSubmatch(stage2); m != nil {
                parts := strings.Split(m[2], ",")
                b := make([]byte, 0, len(parts))
                for _, p := range parts {
                        var v int
                        fmt.Sscanf(strings.TrimSpace(p), "%d", &v)
                        b = append(b, byte(v))
                }
                if len(b) > 2 && b[0] == 'M' && b[1] == 'Z' {
                        c.PayloadSize2 = len(b)
                        c.PayloadSHA256 = shaHex(b)
                }
        }
        // hollowing host
        reHost := regexp.MustCompile(`'([A-Za-z]:\\\\[^']+\.(exe|dll))'`)
        for _, m := range reHost.FindAllStringSubmatch(stage2, -1) {
                if strings.Contains(m[1], "Microsoft.NET") || strings.Contains(m[1], "Windows") {
                        c.HollowHost = strings.ReplaceAll(m[1], `\\`, `\`)
                        break
                }
        }
        // entry type/method
        if i := strings.Index(stage2, "-TypeName '"); i >= 0 {
                j := strings.IndexByte(stage2[i+11:], '\'')
                if j > 0 {
                        c.EntryType = stage2[i+11 : i+11+j]
                }
        }
        if i := strings.Index(stage2, "-MethodName '"); i >= 0 {
                j := strings.IndexByte(stage2[i+13:], '\'')
                if j > 0 {
                        c.EntryPoint = stage2[i+13 : i+13+j]
                }
        }
        return c
}

func stripWS(s string) string {
        var b strings.Builder
        for _, c := range s {
                if c != ' ' && c != '\n' && c != '\r' && c != '\t' {
                        b.WriteRune(c)
                }
        }
        return b.String()
}

func aesCBC(data, key, iv []byte) []byte {
        blk, err := aes.NewCipher(key)
        if err != nil {
                return nil
        }
        if len(data)%16 != 0 {
                data = data[:len(data)/16*16]
        }
        out := make([]byte, len(data))
        prev := iv
        for i := 0; i < len(data); i += 16 {
                blk.Decrypt(out[i:i+16], data[i:i+16])
                for j := 0; j < 16; j++ {
                        out[i+j] ^= prev[j]
                }
                copy(prev, data[i:i+16])
        }
        // strip PKCS7 padding if valid
        if n := len(out); n >= 16 {
                pad := int(out[n-1])
                if pad > 0 && pad <= 16 {
                        ok := true
                        for j := n - pad; j < n; j++ {
                                if int(out[j]) != pad {
                                        ok = false
                                }
                        }
                        if ok {
                                out = out[:n-pad]
                        }
                }
        }
        return out
}

// ------------------------------------------------------ MSI / JS inventory --

type msiInventory struct {
        IsOLE       bool     `json:"is_ole"`
        Streams     int      `json:"streams"`
        MangledNames []string `json:"mangled_table_names,omitempty"`
        Cabinet     bool     `json:"has_cabinet"`
        CabinetSize int      `json:"cabinet_size,omitempty"`
        CabinetSHA  string   `json:"cabinet_sha256,omitempty"`
        AppModule   bool     `json:"carries_appmodule"`
        Errors      []string `json:"errors,omitempty"`
}

func inventoryMSI(data []byte) *msiInventory {
        m := &msiInventory{}
        if len(data) < 8 || !bytes.Equal(data[:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}) {
                return m
        }
        m.IsOLE = true
        // cheap OLE stream walk: scan sector-sized windows for MSCF / table names
        // (a full compound-file parser is unnecessary for inventory)
        at := bytes.Index(data, A["ms_cab_magic"])
        if at >= 0 {
                m.Cabinet = true
                if at+8 <= len(data) {
                        sz := binary.LittleEndian.Uint32(data[at+8:])
                        m.CabinetSize = int(sz)
                        end := at + int(sz)
                        if end > len(data) {
                                end = len(data)
                        }
                        m.CabinetSHA = shaHex(data[at:end])
                }
        }
        m.AppModule = bytes.Contains(data, A["ms_appmodule"])
        // mangled table names: UTF-16 strings containing codepoints > 0x2000
        for _, w := range utf16Windows(data) {
                for _, r := range []rune(w) {
                        if r > 0x2000 && r != 0x2026 {
                                m.MangledNames = append(m.MangledNames, w)
                                break
                        }
                }
                if len(m.MangledNames) > 4 {
                        break
                }
        }
        return m
}

func utf16Windows(data []byte) []string {
        var out []string
        var cur []rune
        for i := 0; i+1 < len(data); i += 2 {
                r := rune(binary.LittleEndian.Uint16(data[i:]))
                if r >= 32 && r < 0x10000 && r != 0 {
                        cur = append(cur, r)
                } else {
                        if len(cur) >= 2 {
                                out = append(out, string(cur))
                        }
                        cur = nil
                }
        }
        return out
}

type jsInventory struct {
        DecoyLines    int    `json:"decoy_comment_lines,omitempty"`
        GiantLine     bool   `json:"giant_line"`
        GiantLen      int    `json:"giant_line_size,omitempty"`
        ActiveX       bool   `json:"activexobject"`
        ExpandIDiom   bool   `json:"expand_idiom"`
        ScriptNameAPI bool   `json:"wscript_scriptname"`
        CmdLine       string `json:"decoded_cmd,omitempty"`
        RandomToken   string `json:"random_token,omitempty"`
        HexBlob       bool   `json:"hex_blob"`
        HexLabel      string `json:"hex_blob_label,omitempty"`
        HexChars      int    `json:"hex_blob_chars,omitempty"`
        Errors        []string `json:"errors,omitempty"`
}

func inventoryJS(data []byte) *jsInventory {
        j := &jsInventory{}
        text := string(data)
        lines := strings.Split(text, "\n")
        for _, l := range lines {
                t := strings.TrimSpace(l)
                if len(l) > j.GiantLen {
                        j.GiantLen = len(l)
                }
                if len(t) > 64 && len(t) == len(l) {
                        j.GiantLine = true
                }
                if len(t) > 4 && (t[:2] == "/*" || t[:2] == "//") {
                        j.DecoyLines++
                }
        }
        j.ActiveX = hasA(data, "js_activex_new")
        j.ScriptNameAPI = hasA(data, "js_scriptname")
        j.ExpandIDiom = hasA(data, "js_expand")
        // labeled hex-blob carrier: /*LABEL:\r\n<hex lines>\r\n(:LABEL)?*/
        reHex := regexp.MustCompile(`(?s)/\*([A-Za-z0-9_]{4,24}):[\s]{1,4}([\s0-9a-fA-F]{500,})(?::[A-Za-z0-9_]{4,24})?\s*\*/`)
        if m := reHex.FindStringSubmatch(text); m != nil && len(m[2]) > 2000 {
                j.HexBlob = true
                j.HexLabel = m[1]
                j.HexChars = len(strings.Map(func(r rune) rune {
                        if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
                                return -1
                        }
                        return r
                }, m[2]))
        }
        // random token: the most frequent 6+ letter identifier
        j.RandomToken = frequentToken(text)
        // decode the fromCharCode command array if present
        reArr := regexp.MustCompile(`\[([\d,]{30,})\][^\]]{0,80}?fromCharCode`)
        if m := reArr.FindStringSubmatch(text); m != nil {
                parts := strings.Split(m[1], ",")
                var sb strings.Builder
                for _, p := range parts {
                        var v int
                        if _, err := fmt.Sscanf(strings.TrimSpace(p), "%d", &v); err == nil {
                                sb.WriteByte(byte(v))
                        }
                }
                if sb.Len() > 8 {
                        j.CmdLine = sb.String()
                }
        }
        return j
}

func frequentToken(text string) string {
        // find the most repeated identifier-like token >= 6 chars
        counts := map[string]int{}
        for _, m := range regexp.MustCompile(`[A-Za-z]{6,14}`).FindAllString(text, -1) {
                counts[m]++
                if counts[m] > 200 {
                        return m
                }
        }
        best, n := "", 0
        for k, v := range counts {
                if v > n {
                        best, n = k, v
                }
        }
        if n >= 20 {
                return best
        }
        return ""
}

// --------------------------------------------------- AES matrix (stub res) --
// Attempts the cheap standard derivations over the #US key candidates and
// the encrypted managed resources; only exact-magic plaintext counts.

func aesMatrixProbe(res []byte, cands []string) string {
        for _, s := range cands {
                e := []byte(s)
                kdfs := []struct {
                        name string
                        key  []byte
                }{
                        {"md5", md5sum(e)},
                        {"sha256", sha256sum(e)},
                        {"sha1_16", sha1sum(e)[:16]},
                        {"utf8_16", padTo(e, 16)},
                }
                for _, k := range kdfs {
                        if len(k.key) != 16 && len(k.key) != 32 {
                                continue
                        }
                        // ECB first block
                        blk, err := aes.NewCipher(k.key)
                        if err != nil {
                                continue
                        }
                        first := make([]byte, 16)
                        if len(res) >= 16 {
                                blk.Decrypt(first, res[:16])
                                if first[0] == 'M' && first[1] == 'Z' && first[4] == 0 && (first[0x18] == 0x40 || first[0x18] == 0) {
                                        return k.name + ":" + s
                                }
                                if first[0] == 0x1f && first[1] == 0x8b {
                                        return k.name + ":" + s
                                }
                        }
                }
        }
        return ""
}

func md5sum(b []byte) []byte {
        s := md5.Sum(b)
        return s[:]
}
func sha1sum(b []byte) []byte {
        s := sha1.Sum(b)
        return s[:]
}
func sha256sum(b []byte) []byte {
        s := sha256.Sum256(b)
        return s[:]
}
func padTo(b []byte, n int) []byte {
        out := make([]byte, n)
        copy(out, b)
        return out
}
