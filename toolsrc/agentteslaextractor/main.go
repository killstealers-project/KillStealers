// AgentTeslaExtractor — KillStealers family extractor for Agent Tesla
// (.NET keylogger/infostealer, in operation since 2014; this round's material
// is the canonical theZoo 2018 build of the classic VB.NET crypter lineage).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [AgentTesla] progress lines;
//      AgentTesla_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// What this extractor targets (from the v0.3.4 analysis of the theZoo corpus,
// 100% static, emulation of arithmetic only - the sample is never executed):
//
//   * the classic AgentTesla + VB-crypter delivery form: a VB.NET stub
//     (My.* types + one obfuscated main type) whose string protection is a
//     late-bound RC4 chain. The crypter ships:
//       - a KEY-BUILDER method that allocates a Byte(1..512) array and fills
//         it element-by-element from ~N ldc constants (185 stores in this
//         build) - the per-build RC4 master key, ASCII "GEMR2VF4L..." here;
//       - a DECRYPTOR method (KSA + PRGA = textbook RC4 keyed with that
//         master key) invoked from the entry method at ~12 call sites, each
//         passing a 16-byte ciphertext built inline (newarr Byte(16) + 16
//         stelem stores) - the decrypted values are the reflection bootstrap
//         names (System.Reflection.Assembly, GetEntryAssembly,
//         System.Activator, CreateInstance, System.Resources.ResourceManager,
//         <Base>.Resources, GetObject, <resource key>, Load, ...).
//     The extractor recovers the master key table, every call-site ciphertext
//     and its RC4 plaintext, the derived resource base name / resource key,
//     and dumps the managed resource that the bootstrap loads via
//     ResourceManager.GetObject (the System.Object[] inner-payload container).
//
//   * identification is cryptographic, not cosmetic: a candidate is this
//     family only when the recovered master key + a 16-byte call-site block
//     RC4-decrypt to printable ASCII (the same gate style as the StealC
//     round's token/expiry proof). The inner payload carried by the Object[]
//     resource is Assembly.Load'd at runtime; its bytes are surfaced as an
//     artifact and the boundary is documented, not worked around.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact and the resource dump.
package main

import (
        "bytes"
        "encoding/binary"
        "fmt"
        "os"
        "sort"
        "strings"
        "unicode"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "AgentTesla"
)

// The reflection bootstrap names observed across this crypter lineage; used
// only to label recovered strings, never as an identification requirement.
var bootstrapNames = map[string]string{
        "System.Reflection.Assembly":       "assembly type",
        "GetEntryAssembly":                 "entry-assembly getter",
        "System.Activator":                 "activator type",
        "CreateInstance":                   "instance factory",
        "System.Resources.ResourceManager": "resource-manager type",
        "GetObject":                        "resource getter",
        "Load":                             "assembly loader",
        "GetType":                          "type resolver",
}

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[AgentTesla] usage: agentteslaextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[AgentTesla] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[AgentTesla] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
                fmt.Println("[AgentTesla] not a PE file; nothing to do")
                return rep.EmitChecked()
        }
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[AgentTesla] %v\n", err)
                return rep.EmitChecked()
        }
        if !pe.IsDotNet() {
                fmt.Println("[AgentTesla] not a .NET assembly; not this family")
                return rep.EmitChecked()
        }
        cli, err := grabberkit.CLIMetadata(pe)
        if err != nil || cli == nil {
                fmt.Println("[AgentTesla] CLR metadata unavailable; not this family")
                return rep.EmitChecked()
        }

        // ---- structural gates --------------------------------------------------
        vbLineage := cli.StringsHeapSubstring("MyProject") ||
                cli.StringsHeapSubstring("MyComputer") ||
                cli.StringsHeapSubstring("StandardModuleAttribute")

        // key-builder motif: a long run of inline stelem stores in the raw IL.
        seed, seedOff, stores := scanKeyBuilder(data)
        keyBlocks := scanCallSiteBlocks(data)

        if len(seed) < 32 || len(keyBlocks) == 0 {
                fmt.Printf("[AgentTesla] no crypter motif (vb=%v seedlen=%d callblocks=%d); not this family\n",
                        vbLineage, len(seed), len(keyBlocks))
                return rep.EmitChecked()
        }

        // ---- cryptographic identification --------------------------------------
        var decrypted []string
        for _, kb := range keyBlocks {
                out := grabberkit.RC4Crypt(seed, kb.key)
                if isPrintableASCII(out) {
                        decrypted = append(decrypted, string(out))
                }
        }
        if len(decrypted) == 0 {
                fmt.Printf("[AgentTesla] key-builder motif found (seedlen=%d blocks=%d) but RC4 roundtrip is not printable; not this family\n",
                        len(seed), len(keyBlocks))
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[AgentTesla] identified: seed=%d stores=%d call-sites=%d printable-decrypts=%d\n",
                len(seed), stores, len(keyBlocks), len(decrypted))

        fields := map[string]any{}
        rep.Variant = "VB.NET crypter delivery form (classic AgentTesla stub)"

        // ---- master key table --------------------------------------------------
        fields["master_key_len"] = len(seed)
        fields["master_key_hex"] = fmt.Sprintf("%x", seed)
        fields["master_key_ascii"] = string(seed)
        fields["master_key_offset"] = fmt.Sprintf("%#x", seedOff)
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "RC4",
                KeyHex: fmt.Sprintf("%x", seed),
                Notes: "per-build master key table, built element-by-element in the " +
                        "key-builder method (KSA/PRGA = textbook RC4, byte-verified against " +
                        "the reflection names this round recovers)",
        })

        // ---- call-site ciphertexts and plaintexts ------------------------------
        type siteRec struct {
                KeyHex    string `json:"key_hex"`
                Offset    string `json:"il_offset"`
                Plaintext string `json:"plaintext"`
                Role      string `json:"role,omitempty"`
        }
        var sites []siteRec
        for _, kb := range keyBlocks {
                out := grabberkit.RC4Crypt(seed, kb.key)
                rec := siteRec{KeyHex: fmt.Sprintf("%x", kb.key), Offset: fmt.Sprintf("%#x", kb.off)}
                if isPrintableASCII(out) {
                        rec.Plaintext = string(out)
                        if role, ok := bootstrapNames[string(out)]; ok {
                                rec.Role = role
                        }
                } else {
                        rec.Plaintext = fmt.Sprintf("%x", out)
                }
                sites = append(sites, rec)
        }
        fields["call_sites"] = sites

        // derived resource naming: "<Base>.Resources" + the short non-type token
        resBase, resKey := deriveResourceNames(decrypted)
        if resBase != "" {
                fields["resource_base_name"] = resBase
        }
        if resKey != "" {
                fields["resource_key"] = resKey
                rep.Iocs.Other = append(rep.Iocs.Other, "resource:"+resBase+"#"+resKey)
        }

        // ---- #US census --------------------------------------------------------
        usCount, usB64 := usCensus(cli)
        fields["us_b64_shaped_strings"] = usB64
        fields["us_total_strings"] = usCount

        // ---- the managed resource the bootstrap loads --------------------------
        if resBase != "" || resKey != "" {
                rn, blob := cliResourceBlob(pe, cli, resBase)
                if len(blob) > 0 {
                        hasObjArr := bytes.Contains(blob, []byte("System.Object[], mscorlib"))
                        fields["resource_name"] = rn
                        fields["resource_size"] = len(blob)
                        fields["resource_object_array"] = hasObjArr
                        // the System.Drawing element: the Object[] carries a PNG
                        // image (the stego/payload carrier of this crypter lineage).
                        pngStart := bytes.Index(blob, []byte("\x89PNG\r\n\x1a\n"))
                        if pngStart >= 0 {
                                iend := bytes.LastIndex(blob, []byte("IEND"))
                                if iend > pngStart {
                                        png := blob[pngStart : iend+8]
                                        fields["embedded_image"] = fmt.Sprintf("PNG %d bytes at resource+%#x", len(png), pngStart)
                                        dump := "AgentTesla_carrier_image.png"
                                        if err := os.WriteFile(dump, png, 0o644); err == nil {
                                                rep.Artifacts = append(rep.Artifacts, grabberkit.Artifact{
                                                        Kind:   "carrier-image",
                                                        Path:   dump,
                                                        Detail: fmt.Sprintf("PNG stego/payload carrier from %s (%d bytes; inner payload is extracted from its pixels at runtime)", rn, len(png)),
                                                })
                                                fmt.Printf("[AgentTesla] extracted carrier PNG (%d bytes)\n", len(png))
                                        }
                                }
                        }
                        dump := "AgentTesla_resource_" + strings.TrimSuffix(strings.TrimSuffix(rn, ".resources"), ".Resources") + ".bin"
                        if err := os.WriteFile(dump, blob, 0o644); err == nil {
                                rep.Artifacts = append(rep.Artifacts, grabberkit.Artifact{
                                        Kind:   "managed-resource",
                                        Path:   dump,
                                        Detail: fmt.Sprintf("%s (%d bytes, System.Object[] inner-payload container=%v)", rn, len(blob), hasObjArr),
                                })
                                fmt.Printf("[AgentTesla] dumped managed resource %s (%d bytes)\n", rn, len(blob))
                        }
                }
        }

        fields["sections"] = sectionCensus(pe)
        fields["vb_lineage"] = vbLineage

        rep.Config = fields
        rep.ConfigNotes = "Classic AgentTesla VB-crypter form: the stub decrypts its " +
                "reflection bootstrap with RC4 keyed by the per-build master table " +
                "(recovered above with every call-site ciphertext), then loads the real " +
                "payload from the System.Object[] managed resource via " +
                "ResourceManager.GetObject and Assembly.Load at runtime. The operator " +
                "configuration (C2 / SMTP / FTP / Telegram credentials) lives inside that " +
                "reflection-loaded inner payload; the resource bytes are dumped as an " +
                "artifact and the runtime boundary is documented rather than worked around."
        rep.Notes = "Material: theZoo Win32.AgentTesla.exe (sha256 699ec052…aa077f3) + the " +
                "shipped original-source WebPanel (PHP, tripledes-class.php / class-phpass.php). " +
                "Decryption chain byte-verified by running the same RC4 arithmetic on the " +
                "sample's own bytes."

        fmt.Printf("[AgentTesla] seed=%q call-sites=%d resource=%q\n",
                string(seed[:min(24, len(seed))]), len(sites), resBase)
        return rep.EmitChecked()
}

// ------------------------------------------------------------ IL motifs ----

type keyBlock struct {
        key []byte
        off int
}

// scanKeyBuilder looks for the key-builder method motif: `ldc.i4 N` +
// `newarr` followed by a long run of [ldloc][ldc idx][ldc val][stelem.i1]
// stores. Returns the filled table (N bytes), its file offset and the number
// of stores parsed. Only raw IL bytes are inspected - nothing is executed.
func scanKeyBuilder(data []byte) (seed []byte, off int, stores int) {
        best := map[int]byte{}
        bestStores, bestOff := 0, 0
        for i := 0; i+11 < len(data); i++ {
                if data[i] != 0x20 { // ldc.i4 imm32
                        continue
                }
                n := int(binary.LittleEndian.Uint32(data[i+1 : i+5]))
                if n < 32 || n > 1024 {
                        continue
                }
                if data[i+5] != 0x8D { // newarr
                        continue
                }
                // walk stores after the newarr instruction (1-byte opcode + 4-byte token)
                // plus an optional stloc that parks the array in a local.
                table := map[int]byte{}
                p := skipStloc(data, i+5+5)
                st := 0
                for p+8 < len(data) && st < n+16 {
                        idx, val, size, ok := parseStore(data, p)
                        if !ok {
                                break
                        }
                        if idx < n {
                                table[idx] = byte(val)
                        }
                        st++
                        p += size
                }
                if st > bestStores {
                        bestStores, best, bestOff = st, table, i
                }
                if st >= n { // complete table found
                        break
                }
        }
        if bestStores < 32 {
                return nil, 0, bestStores
        }
        out := make([]byte, maxKey(best)+1)
        for k, v := range best {
                out[k] = v
        }
        // trim trailing zeros (tables are filled contiguously)
        for len(out) > 0 && out[len(out)-1] == 0 && !isPrintableASCII(out) {
                out = out[:len(out)-1]
        }
        return out, bestOff, bestStores
}

func maxKey(t map[int]byte) int {
        m := 0
        for k := range t {
                if k > m {
                        m = k
                }
        }
        return m
}

// skipStloc advances past one optional stloc (FE 0E u16 / stloc.0-3 / stloc.s).
func skipStloc(data []byte, p int) int {
        if p+4 <= len(data) && data[p] == 0xFE && data[p+1] == 0x0E {
                return p + 4
        }
        if p < len(data) && data[p] >= 0x0A && data[p] <= 0x0D {
                return p + 1
        }
        if p+1 < len(data) && data[p] == 0x13 {
                return p + 2
        }
        return p
}

// parseStore parses one [ldloc...][ldc idx][ldc val][stelem.i1] motif at p.
// Returns index, value, consumed size, ok.
func parseStore(data []byte, p int) (int, int, int, bool) {
        q := p
        // ldloc variants
        if q+4 <= len(data) && data[q] == 0xFE && data[q+1] == 0x0C {
                q += 4 // ldloc u16
        } else if q < len(data) && (data[q] == 0x06 || data[q] == 0x07 || data[q] == 0x08 || data[q] == 0x09) {
                q++ // ldloc.0-3
        } else if q+1 < len(data) && data[q] == 0x11 {
                q += 2 // ldloc.s u8
        } else {
                return 0, 0, 0, false
        }
        idx, n1, ok := parseLdc(data, q)
        if !ok {
                return 0, 0, 0, false
        }
        q += n1
        val, n2, ok := parseLdc(data, q)
        if !ok {
                return 0, 0, 0, false
        }
        q += n2
        if q >= len(data) || (data[q] != 0x9C && data[q] != 0x9D && data[q] != 0xA2) {
                return 0, 0, 0, false
        }
        q++
        return idx, val & 0xFF, q - p, true
}

// parseLdc parses ldc.i4.0-8 / ldc.i4.s / ldc.i4 imm32.
func parseLdc(data []byte, p int) (int, int, bool) {
        if p >= len(data) {
                return 0, 0, false
        }
        switch c := data[p]; {
        case c >= 0x16 && c <= 0x1E:
                return int(c - 0x16), 1, true
        case c == 0x1F && p+1 < len(data):
                return int(int8(data[p+1])), 2, true
        case c == 0x20 && p+4 < len(data):
                return int(int32(binary.LittleEndian.Uint32(data[p+1 : p+5]))), 5, true
        }
        return 0, 0, false
}

// scanCallSiteBlocks finds the inline ciphertext blocks passed to the
// decryptor: `ldc.i4(.s) N; newarr` + N stores + `ldloc; call` motifs. The
// array length equals the plaintext string length (16 for
// "GetEntryAssembly", 32 for "System.Resources.ResourceManager", ...).
func scanCallSiteBlocks(data []byte) []keyBlock {
        var out []keyBlock
        n := -1
        for i := 0; i+8 < len(data); i++ {
                switch {
                case data[i] == 0x1F && i+2 < len(data) && data[i+2] == 0x8D:
                        n = int(int8(data[i+1]))
                        if n < 2 || n > 96 {
                                continue
                        }
                case data[i] == 0x20 && i+5 < len(data) && data[i+5] == 0x8D:
                        n = int(int32(binary.LittleEndian.Uint32(data[i+1 : i+5])))
                        if n < 2 || n > 96 {
                                continue
                        }
                default:
                        continue
                }
                p := skipStloc(data, i+5+5)
                if data[i] == 0x1F {
                        p = skipStloc(data, i+2+5)
                }
                table := map[int]byte{}
                st := 0
                for p+8 < len(data) && st < n+8 {
                        idx, val, size, ok := parseStore(data, p)
                        if !ok {
                                break
                        }
                        if idx < n {
                                table[idx] = byte(val)
                        }
                        st++
                        p += size
                }
                // the call must follow (optionally after one ldloc reloading the array)
                q := p
                if q+4 <= len(data) && data[q] == 0xFE && data[q+1] == 0x0C {
                        q += 4
                } else if q+1 < len(data) && data[q] == 0x11 {
                        q += 2
                } else if q < len(data) && data[q] >= 0x06 && data[q] <= 0x09 {
                        q++
                }
                if st >= n-1 && q < len(data) && data[q] == 0x28 && len(table) >= n-1 {
                        key := make([]byte, n)
                        for k := 0; k < n; k++ {
                                key[k] = table[k]
                        }
                        out = append(out, keyBlock{key: key, off: i})
                }
        }
        // de-duplicate identical ciphertexts (same name called twice)
        seen := map[string]bool{}
        var uniq []keyBlock
        for _, kb := range out {
                h := fmt.Sprintf("%x", kb.key)
                if !seen[h] {
                        seen[h] = true
                        uniq = append(uniq, kb)
                }
        }
        return uniq
}

// ------------------------------------------------------------ helpers -----

func isPrintableASCII(b []byte) bool {
        if len(b) == 0 {
                return false
        }
        for _, c := range b {
                if c < 0x20 || c > 0x7E {
                        return false
                }
        }
        return true
}

func deriveResourceNames(decrypted []string) (base, key string) {
        for _, s := range decrypted {
                if strings.HasSuffix(s, ".Resources") && len(s) > 10 {
                        base = strings.TrimSuffix(s, ".Resources")
                }
        }
        // the short numeric/alnum token that is not a known type/method name
        for _, s := range decrypted {
                if _, known := bootstrapNames[s]; known || strings.Contains(s, ".") {
                        continue
                }
                if len(s) <= 12 {
                        key = s
                }
        }
        return base, key
}


// cliResourceBlob reads the first managed resource blob directly from the
// CLR Resources region ([u32 length][data] at the COR20 Resources RVA) -
// this crypter lineage ships exactly one .resources stream.
func cliResourceBlob(pe *grabberkit.PEFile, cli *grabberkit.CLIMeta, base string) (string, []byte) {
        if cli == nil || cli.ResRVA == 0 {
                if names := manifestNames(cli); len(names) > 0 {
                        return names[0], nil
                }
                return "", nil
        }
        off, ok := pe.RVAToOff(cli.ResRVA)
        if !ok || off+4 > len(pe.Data) {
                return "", nil
        }
        n := int(binary.LittleEndian.Uint32(pe.Data[off:]))
        if off+4+n > len(pe.Data) || n <= 0 || n > 64<<20 {
                return "", nil
        }
        name := base + ".Resources.resources"
        if base == "" {
                name = "managed .resources stream"
        }
        return name, pe.Data[off+4 : off+4+n]
}

func manifestNames(cli *grabberkit.CLIMeta) []string {
        t, err := cli.T()
        if err != nil || t == nil {
                return nil
        }
        var names []string
        for _, r := range t.ManifestResources() {
                names = append(names, r.Name)
        }
        return names
}

func usCensus(cli *grabberkit.CLIMeta) (total, b64shaped int) {
        raw, ok := cli.Stream("#US")
        if !ok {
                return 0, 0
        }
        off := 1
        for off < len(raw) {
                l, n := compressedInt(raw, off)
                if n == 0 || l == 0 {
                        break
                }
                if l-1 > 0 && off+n+l-1 <= len(raw) {
                        blob := raw[off+n : off+n+l-1]
                        if len(blob)%2 == 0 && len(blob) >= 8 {
                                s := decodeUTF16(blob)
                                if len(s) >= 24 && grabberkit.LooksBase64(s) {
                                        b64shaped++
                                }
                        }
                }
                total++
                off += n + l
        }
        return total, b64shaped
}

func compressedInt(b []byte, off int) (int, int) {
        if off >= len(b) {
                return 0, 0
        }
        c := b[off]
        switch {
        case c&0x80 == 0:
                return int(c), 1
        case c&0xC0 == 0x80 && off+1 < len(b):
                return int(c&0x3F)<<8 | int(b[off+1]), 2
        case off+3 < len(b):
                return int(c&0x1F)<<24 | int(b[off+1])<<16 | int(b[off+2])<<8 | int(b[off+3]), 4
        }
        return 0, 0
}

func decodeUTF16(b []byte) string {
        var sb strings.Builder
        for i := 0; i+1 < len(b); i += 2 {
                r := rune(b[i]) | rune(b[i+1])<<8
                if unicode.IsPrint(r) {
                        sb.WriteRune(r)
                }
        }
        return sb.String()
}

func sectionCensus(pe *grabberkit.PEFile) []string {
        var secs []string
        for _, s := range pe.Sections {
                secs = append(secs, fmt.Sprintf("%s(v %#x/r %#x)", s.Name, s.VirtualSize, s.RawSize))
        }
        sort.Strings(secs)
        return secs
}

func min(a, b int) int {
        if a < b {
                return a
        }
        return b
}
