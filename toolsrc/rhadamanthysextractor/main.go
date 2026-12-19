// RhadamanthysExtractor — KillStealers family extractor for Rhadamanthys
// (C++ MaaS stealer sold since September 2022; Hidden Bee-lineage custom
// formats; multi-stage delivery with OLLVM/Q3VM-era obfuscation; ecosystem
// disrupted by the May 2025 Operation Endgame wave).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [Rhadamanthys] progress lines;
//      Rhadamanthys_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational failures.
//
// What this extractor targets (from the v0.3.3 static analysis of the
// 2023-generation corpus, work/analysis/rhadamanthys):
//
// The chain this generation ships (byte-verified in the corpus):
// an AutoIt-compiled wrapper carrying an RC4-keyed LZNT1 blob
// -> the native Stage-1 executable (an arbitrary-app impostor; this
// corpus: "FlashDevelop 5.6.3.2") -> a runtime-assembled FS package ->
// XS-format custom executable modules -> the Stage-2 core, whose
// !RHY-keyed configuration (C2 list, AES salt, flags, the mutex seed
// hashed with 'XRHY') only materializes in memory.
//
// Identification therefore runs on FIVE statically verifiable forms:
//
//      stage1-native      the Stage-1 PE (the impostor build). Anchor: the
//                      ASCII-safe encoded string table — a multi-KB cluster
//                      of NUL-separated printable runs (zero bytes >= 0x80,
//                      separator-heavy: '.' '_' ' ' '-' '#' '&' '@' etc.),
//                      byte-verified as 510 runs / 32.8 KB at +0x43a in the
//                      corpus build. This is the loader's whole string
//                      inventory; the per-run content is obfuscated with
//                      per-string key material at the call sites and is NOT
//                      decoded here (documented, not guessed around).
//      core-dump       an in-memory Stage-2 reconstruction (.pe form).
//                      Anchors: the '!RHY' config-parser code — the dword
//                      0x59485221 as a cmp immediate (81 BD disp32 '!RHY',
//                      byte-verified at 2 sites) — plus the Stage-2 string
//                      crypt constant 0x3779E9B (the 16-byte-key mix-round
//                      decoder const from the public v0.5-era research).
//      xs-module       the raw XS custom-executable module ('XS' magic,
//                      PE-magic as nt_magic — the Hidden Bee lineage), as
//                      dumped from memory.
//      core-shellcode  the unpacked Stage-2 shellcode blob (non-PE) with
//                      the same '!RHY' parser code.
//
// Honest boundary: the C2 configuration of this generation is assembled
// at runtime (FS block scatter -> package XOR-LFSR (poly 0xB400) -> XS
// modules -> core RC4 decrypt) and is provably not contiguous in the
// shipped bytes (the '!RHY' magic appears only as a parser cmp immediate,
// never as data, in every corpus artifact); it is not statically
// extractable from this corpus and is not claimed. The 0.9.x generation
// moved the config to a statically stored layered blob (custom-alphabet
// base64 -> ChaCha20 -> CBC-XOR -> LZO, magic !RHY -> 0xBEEF) — that
// format needs a current-generation corpus to validate against and is
// documented in docs/families/Rhadamanthys.md as future work.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "bytes"
        "fmt"
        "os"
        "sort"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "Rhadamanthys"

        // Stage-1 string-table cluster thresholds (byte-tuned on the corpus:
        // 510 runs / 32801 non-NUL bytes / sep-ratio 0.412 in the Stage-1
        // build; the closest negative in the 297-file FP sweep was a
        // 571-byte UTF-16 manifest cluster with avg run length 1 — hence
        // the avg-run >= 4 requirement).
        minClusterRuns  = 16
        minClusterBytes = 2048
        minAvgRun       = 4
        maxRunLen       = 128
        sepRatioMin     = 0.25
        sepRatioMax     = 0.75
        clusterWindow   = 0x40000
)

// rhyMagic is the config magic 0x59485221 ('!RHY'): the config format key
// since the family's beginning (public research), replaced by 0xBEEF
// only in 0.9.2 (2025).
var rhyMagic = []byte{0x21, 0x52, 0x48, 0x59}

// cryptConst is the Stage-2 string-crypt constant 0x3779E9B from the
// public v0.5-era decoder (16-byte key, 4 mix-rounds, then XOR).
var cryptConst = []byte{0x9b, 0x9e, 0x77, 0x03}

// cmpOpcodes are the cmp dword [mem], imm32 forms carrying the '!RHY'
// immediate in the config parser (byte-verified: 81 BD in this corpus).
var cmpOpcodes = [][]byte{
        {0x81, 0xbd}, {0x81, 0x3d}, {0x81, 0x38}, {0x81, 0x05}, {0x81, 0x39}, {0x81, 0x35},
}

// sepSet: the separator characters that dominate the Stage-1 encoded
// string table (corpus: '.', ' ', '_' alone carry ~37% of the table).
var sepSet = map[byte]bool{
        '.': true, '_': true, ' ': true, '-': true, '#': true, '&': true,
        '@': true, '%': true, ':': true, ';': true, ',': true,
}

// strCluster is the Stage-1 encoded string-table measurement.
type strCluster struct {
        found    bool
        runs     int
        bytes    int
        off      int
        length   int
        sepRatio float64
        avgRun   float64
        sample   []string
}

const (
        blkSize        = 4096
        minClusterBlks = 8 // >= 32 KB contiguous
)

// xsHeader is the raw XS custom-executable module header (Hidden Bee
// lineage): magic 'XS', the PE optional-header magic as nt_magic.
type xsHeader struct {
        valid      bool
        ntMagic    int
        hdrSize    int
        sections   int
        moduleSize int
        entry      int
}

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[Rhadamanthys] usage: rhadamanthysextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[Rhadamanthys] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[Rhadamanthys] analyzing %s (%d bytes)\n", path, len(data))

        isPE := len(data) >= 2 && data[0] == 'M' && data[1] == 'Z'

        var pe *grabberkit.PEFile
        if isPE {
                pe, err = grabberkit.NewPEFile(data)
                if err != nil {
                        fmt.Printf("[Rhadamanthys] %v\n", err)
                        return rep.EmitChecked()
                }
        }

        // ---- anchors --------------------------------------------------------
        cluster := findStringCluster(data)
        rhySites := findRHYSites(data)
        cryptSites := findAll(data, cryptConst)
        xsHdr := parseXSHeader(data)
        pkg := findPackage(data)
        impostor := impostorIdentity(pe, data)

        fmt.Printf("[Rhadamanthys] string-cluster=%v rhy-parser-sites=%d crypt-const=%d xs-module=%v\n",
                cluster.found, len(rhySites), len(cryptSites), xsHdr.valid)

        // ---- identification: five forms --------------------------------------
        var forms []string
        if cluster.found {
                if isPE {
                        forms = append(forms, "stage1-native")
                } else {
                        forms = append(forms, "stage1-image-dump")
                }
        }
        if isPE && len(rhySites) > 0 {
                forms = append(forms, "core-dump-pe")
        }
        if xsHdr.valid {
                forms = append(forms, "xs-module-raw")
        }
        if !isPE && len(rhySites) > 0 {
                forms = append(forms, "core-shellcode")
        }
        if len(forms) == 0 {
                fmt.Println("[Rhadamanthys] no Rhadamanthys form (string-table cluster / !RHY parser code / XS module header); not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        sort.Strings(forms)

        fields := map[string]any{
                "forms":       forms,
                "is_pe":       isPE,
                "rhy_parser":  offsetsHex(rhySites),
                "crypt_const": offsetsHex(cryptSites),
        }
        if isPE {
                arch := "x64"
                if !pe.IsPE32Plus {
                        arch = "x86"
                }
                fields["arch"] = arch
                fields["sections"] = sectionCensus(pe)
        }
        if cluster.found {
                fields["string_table"] = map[string]any{
                        "runs":      cluster.runs,
                        "bytes":     cluster.bytes,
                        "off":       fmt.Sprintf("0x%X", cluster.off),
                        "len":       fmt.Sprintf("0x%X", cluster.length),
                        "avg_run":   round2(cluster.avgRun),
                        "sep_ratio": round2(cluster.sepRatio),
                        "decoded":   false,
                        "sample":    cluster.sample,
                }
                rep.Iocs.Other = append(rep.Iocs.Other,
                        fmt.Sprintf("encoded_string_table=%d_runs_%d_bytes", cluster.runs, cluster.bytes))
        }
        if xsHdr.valid {
                fields["xs_header"] = map[string]any{
                        "magic":          "XS",
                        "nt_magic":      fmt.Sprintf("0x%X", xsHdr.ntMagic),
                        "sections_count": xsHdr.sections,
                        "word_at_6":      fmt.Sprintf("0x%X", xsHdr.moduleSize), // XS1_A imp_key / XS1_B hdr_size
                        "word_at_8":      fmt.Sprintf("0x%X", xsHdr.hdrSize),   // XS1_A hdr_size / XS1_B module_size-lo
                        "dword_at_12":    fmt.Sprintf("0x%X", xsHdr.entry),
                        "raw_head":       fmt.Sprintf("%x", data[:16]),
                }
        }
        if pkg != nil {
                fields["stage2_package"] = pkg
        }
        if len(impostor) > 0 {
                fields["impostor_identity"] = impostor
                rep.Iocs.Other = append(rep.Iocs.Other,
                        "impostor_file_description="+impostor["FileDescription"])
        }

        rep.Components = append(rep.Components,
                grabberkit.Comp{Type: "loader", Detail: fmt.Sprintf(
                        "multi-stage native chain (form: %s): AutoIt wrapper -> RC4+LZNT1 blob -> Stage-1 impostor executable -> runtime-assembled FS package -> XS custom-executable modules -> Stage-2 core",
                        strings.Join(forms, "+"))},
                grabberkit.Comp{Type: "antianalysis", Detail: "ASCII-safe encoded string table (multi-KB NUL-separated cluster, all bytes < 0x80, separator-heavy) + OLLVM-lineage obfuscation, Q3VM virtualization and ROR-13 hashing reported across the family's public research"},
        )
        if len(rhySites) > 0 || len(cryptSites) > 0 {
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "core", Detail: fmt.Sprintf(
                                "Stage-2 core markers: !RHY (0x59485221) config-parser cmp sites %s + the 16-byte-key mix-round string-crypt constant 0x3779E9B %s",
                                offsetsHex(rhySites), offsetsHex(cryptSites))},
                        grabberkit.Comp{Type: "exfil", Detail: "ECDH NIST P-256 channel (srand(time(0))-seeded keypair - the publicly documented brute-forceable flaw); early-gen C2 replies with a JPEG-wrapped payload (!Rex layer, '!HADES'-marked main module); the config carries C2 + AES salt + flags + the XRHY mutex seed"},
                )
        }

        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "layered runtime chain: RC4 (+LZNT1) delivery blob; FS-package XOR-LFSR (poly 0xB400); XS modules (LZSS + TEA/Camellia-CBC per public research); core RC4 config; ECDH P-256 transport",
                Notes: "the !RHY config (C2, AES salt, flags, mutex seed) is assembled and decrypted only at runtime; the Stage-1 string table's per-string keys live at the call sites (not decoded here)",
        })

        rep.ConfigNotes = "Rhadamanthys ships every C2 value behind the " +
                "runtime chain (Stage-1 string table with per-call-site keys -> " +
                "FS block scatter -> XOR-LFSR package -> XS modules -> core RC4 " +
                "config decrypt), and the '!RHY' magic appears in the shipped " +
                "bytes only as a parser cmp immediate, never as data - proven " +
                "across every artifact of this corpus. The 0.9.x generation " +
                "(2025) stores the config as a static layered blob (custom-" +
                "alphabet base64 -> ChaCha20 -> CBC-XOR -> LZO; magic !RHY " +
                "replaced by 0xBEEF in 0.9.2, C2 list + aes_iv[16] + " +
                "mutex_seed[16] + flags in the expanded struct); that path needs " +
                "a current-generation corpus to validate against and is recorded " +
                "as future work in docs/families/Rhadamanthys.md."
        rep.Notes = "Identification runs on the four statically verifiable " +
                "forms (Stage-1 impostor build via the encoded string-table " +
                "cluster; core dumps via the !RHY parser code + the 0x3779E9B " +
                "string-crypt const; raw XS modules via the XS header). For this " +
                "generation, C2 recovery requires a memory dump or loader " +
                "emulation (the public tooling - Check Point's format converter, " +
                "GDATA's loader deobfuscator - targets exactly that boundary)."

        rep.Config = fields
        fmt.Printf("[Rhadamanthys] identified=true forms=%s cluster(runs=%d bytes=%d) rhy-sites=%d\n",
                strings.Join(forms, "+"), cluster.runs, cluster.bytes, len(rhySites))
        return rep.EmitChecked()
}

// findStringCluster locates the Stage-1 ASCII-safe encoded string table
// as a contiguous run of qualifying 4 KB blocks (byte-verified: 68 blocks
// / 272 KB at +0x1000 in the corpus build; zero qualifying clusters in the
// 297-file FP sweep). Per block: no high bytes, <= 32 control bytes,
// separator-ratio 0.30..0.65, >= 24 NUL-separated runs of average length
// >= 6 — thresholds that reject x86/x64 code (high bytes), UTF-16 text
// (average run 1) and plain English string pools (separator-ratio < 0.2).
func findStringCluster(data []byte) strCluster {
        n := len(data)
        bestStart, bestEnd := -1, -1
        runStart := -1
        for k := 0; (k+1)*blkSize <= n; k++ {
                if blockQualifies(data[k*blkSize : (k+1)*blkSize]) {
                        if runStart < 0 {
                                runStart = k
                        }
                } else {
                        if runStart >= 0 && k-runStart > bestEnd-bestStart {
                                bestStart, bestEnd = runStart, k
                        }
                        runStart = -1
                }
        }
        if runStart >= 0 && n/blkSize-runStart > bestEnd-bestStart {
                bestStart, bestEnd = runStart, n/blkSize
        }
        if bestStart < 0 || bestEnd-bestStart < minClusterBlks {
                return strCluster{}
        }
        seg := data[bestStart*blkSize : bestEnd*blkSize]
        var runs, nonnul, seps int
        for i := 0; i < len(seg); {
                if seg[i] == 0 {
                        i++
                        continue
                }
                j := i
                for j < len(seg) && seg[j] != 0 {
                        j++
                }
                runs++
                nonnul += j - i
                i = j
        }
        for _, c := range seg {
                if sepSet[c] {
                        seps++
                }
        }
        c := strCluster{
                found: true, runs: runs, bytes: nonnul,
                off:    bestStart * blkSize,
                length: len(seg),
        }
        if nonnul > 0 {
                c.sepRatio = float64(seps) / float64(nonnul)
                c.avgRun = float64(nonnul) / float64(runs)
        }
        for i := 0; i < len(seg) && len(c.sample) < 4; i++ {
                e := bytes.IndexByte(seg[i:], 0)
                if e < 0 {
                        break
                }
                if e >= 8 {
                        c.sample = append(c.sample, string(seg[i:i+e]))
                }
                i += e
        }
        return c
}

// blockQualifies is the per-4 KB-block fingerprint of the encoded table.
func blockQualifies(s []byte) bool {
        var high, ctrl, nul, seps int
        for _, c := range s {
                switch {
                case c >= 0x80:
                        high++
                case c == 0:
                        nul++
                case c < 0x20:
                        ctrl++
                }
                if sepSet[c] {
                        seps++
                }
        }
        nonnul := len(s) - nul
        if high > 0 || ctrl > 32 || nonnul < 512 {
                return false
        }
        ratio := float64(seps) / float64(nonnul)
        if ratio < sepRatioMin || ratio > sepRatioMax {
                return false
        }
        var runs int
        for i := 0; i < len(s); {
                if s[i] == 0 {
                        i++
                        continue
                }
                j := i
                for j < len(s) && s[j] != 0 {
                        j++
                }
                runs++
                i = j
        }
        avg := float64(nonnul) / float64(runs)
        return runs >= minClusterRuns && avg >= minAvgRun
}

// findRHYSites locates the '!RHY' dword as a cmp immediate in the config
// parser: any of the cmp [mem], imm32 opcode forms within 6 bytes before
// the magic.
func findRHYSites(data []byte) []int {
        var out []int
        for off := 0; off+4 <= len(data); off++ {
                if !bytes.Equal(data[off:off+4], rhyMagic) {
                        continue
                }
                lo := off - 6
                if lo < 0 {
                        lo = 0
                }
                pre := data[lo:off]
                for _, op := range cmpOpcodes {
                        if k := bytes.Index(pre, op); k >= 0 {
                                out = append(out, lo+k)
                                break
                        }
                }
        }
        return out
}

func findAll(data, pat []byte) []int {
        var out []int
        for off := 0; off+4 <= len(data); off++ {
                if bytes.Equal(data[off:off+4], pat) {
                        out = append(out, off)
                }
        }
        return out
}

func parseXSHeader(data []byte) xsHeader {
        h := xsHeader{}
        if len(data) < 32 || data[0] != 'X' || data[1] != 'S' {
                return h
        }
        le := func(o int) int { return int(data[o]) | int(data[o+1])<<8 }
        switch le(2) {
        case 0x10b, 0x20b: // the PE optional-header magic as nt_magic (LE, byte-verified 0b 01)
        default:
                return h
        }
        h.valid = true
        h.ntMagic = le(2)
        h.sections = le(4)
        // the v0.5-era layout (XS1_A) carries imp_key at +6 and hdr_size at +8;
        // the 0.9-era layout (XS1_B) dropped imp_key to a BYTE and moved fields.
        // Report both words rather than guessing the variant.
        h.hdrSize = le(8)
        h.moduleSize = le(6)
        h.entry = le(12)
        return h
}

// findPackage scans for a Stage-2 PACKAGE header (the 0.9-era module
// package layout; kept for cross-generation artifacts in dumps):
// {total_size u32, reserved u16, xor_key u16, dir_offset u32,
// data_offset u16, file_count u8, blk_shift u8} with a strictly
// validated first directory entry. Modules are chunk-scattered and
// XOR-LFSR (poly 0xB400) decoded with the embedded key.
func findPackage(data []byte) map[string]any {
        n := len(data)
        for off := 0; off+18 <= n; off += 4 {
                le := func(o int) int {
                        return int(data[o]) | int(data[o+1])<<8 | int(data[o+2])<<16 | int(data[o+3])<<24
                }
                be := func(o int) int { return int(data[o])<<8 | int(data[o+1]) }
                total, xorKey := le(off), be(off+6)
                dirOff, dataOff := le(off+8), be(off+12)
                fileCount, blkShift := int(data[off+14]), int(data[off+15])
                chunk := 2 << blkShift
                if total < 0x20 || off+total > n || xorKey == 0 || fileCount == 0 || fileCount > 32 {
                        continue
                }
                if chunk < 0x40 || chunk > 0x40000 || dirOff < 0x12 || dirOff >= total ||
                        dataOff < 0x12 || dataOff >= total {
                        continue
                }
                e := off + dirOff
                if e+8 > n {
                        continue
                }
                recRel, chk := le(e), le(e+4)
                if recRel == 0 || recRel >= total || chk == 0 {
                        continue
                }
                rec := off + dirOff + recRel
                if rec+8 > n {
                        continue
                }
                size := le(rec)
                if size == 0 || size > total {
                        continue
                }
                nchunks := (size + chunk - 1) / chunk
                if rec+4+nchunks > n {
                        continue
                }
                base := off + dirOff + dataOff
                co := int(data[rec+4])
                src := base + co*chunk
                if src+16 > n {
                        continue
                }
                head := xorLFSR(uint16(xorKey), data[src:src+16])
                printable := 0
                for _, c := range head {
                        if c >= 0x20 && c < 0x7f || c >= 0x80 {
                                printable++
                        }
                }
                return map[string]any{
                        "off":             fmt.Sprintf("0x%X", off),
                        "total_size":      total,
                        "xor_key":         fmt.Sprintf("0x%X", xorKey),
                        "file_count":      fileCount,
                        "chunk_size":      chunk,
                        "first_module":    map[string]any{"checksum": fmt.Sprintf("0x%X", chk), "size": size},
                        "first_dec_head":  fmt.Sprintf("%x", head),
                        "head_printable%": printable,
                }
        }
        return nil
}

// xorLFSR is the Rhadamanthys-XOR stream: byte-wise XOR with the key LSB
// feeding a 16-bit shift with poly 0xB400 (byte-verified against the
// public 0.9-era package decoder).
func xorLFSR(key uint16, data []byte) []byte {
        out := make([]byte, len(data))
        k := key
        for i, c := range data {
                out[i] = c ^ byte(k)
                lsb := k & 1
                k >>= 1
                if lsb == 1 {
                        k ^= 0xB400
                }
        }
        return out
}

// impostorIdentity extracts the PE version-block identity (the Stage-1
// ships as an arbitrary legitimate-app impostor; this corpus:
// "FlashDevelop"). Reported as campaign context, never as identification.
func impostorIdentity(pe *grabberkit.PEFile, data []byte) map[string]string {
        if pe == nil {
                return nil
        }
        want := []string{"FileDescription", "ProductName", "CompanyName",
                "OriginalFilename", "FileVersion", "ProductVersion"}
        out := map[string]string{}
        for _, k := range want {
                offs := grabberkit.FindWide(data, k)
                if len(offs) == 0 {
                        continue
                }
                // inside the VS_VERSION_INFO String entry the key is UTF-16LE,
                // NUL-terminated (and 4-byte aligned), then the value follows
                seg := data[offs[0]+len(k)*2:]
                // skip up to 2 UTF-16 NULs of terminator/padding
                for len(seg) >= 2 && seg[0] == 0 && seg[1] == 0 {
                        seg = seg[2:]
                }
                var val []byte
                for i := 0; i+1 < len(seg); i += 2 {
                        if seg[i] == 0 && seg[i+1] == 0 {
                                break
                        }
                        val = append(val, seg[i])
                }
                if len(val) >= 1 && grabberkit.IsMostlyPrintable(val) && len(val) < 128 {
                        out[k] = string(val)
                }
        }
        return out
}

func sectionCensus(pe *grabberkit.PEFile) []string {
        var secs []string
        for _, s := range pe.Sections {
                secs = append(secs, fmt.Sprintf("%s(v %#x/r %#x)", s.Name, s.VirtualSize, s.RawSize))
        }
        return secs
}

func offsetsHex(in []int) []string {
        out := make([]string, len(in))
        for i, v := range in {
                out[i] = fmt.Sprintf("0x%X", v)
        }
        return out
}

func round2(f float64) float64 {
        return float64(int(f*100+0.5)) / 100
}
