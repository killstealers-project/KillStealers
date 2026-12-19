// mopsstealerextractor - static config/IOC extractor for the Mops Stealer
// modular botnet toolkit (aka RedHive; MalwareBazaar tag MopsStealer /
// "Mops Stealer V3"; MalwareBazaar corpus 2026-12).
//
// It reverses the toolkit's storage layers 100% statically:
//   - PE triage: sections, TLS, imports, overlay, Authenticode dir,
//     embedded PE resources (the Miner embeds the rootkit hook DLL as
//     RCDATA 101 - carved and hashed);
//   - the masquerade layer: VERSIONINFO identities observed across the
//     corpus (cliphist.exe "Credential Vault Proxy"/Litware Devices,
//     splhost.exe "Sync Engine Client"/Lucerne Publishing, SessionHost.exe
//     "Northwind Host Tools", RuntimeBroker.exe "System Configuration
//     Utility"/Microsoft Corporation);
//   - the packed delivery builds: the bootstrap's [16-byte XOR key][8-byte
//     own-section-name] tables are hunted across the whole file, the
//     record-compaction geometry (4 data bytes per record, per-build period
//     brute-forced over 60..146) is recovered and the stage-2 loader is
//     decrypted in place - x64 code-likeness scored, carved and hashed;
//   - the junk-spray string pool: per-region dominant fillers discovered
//     (20-byte core, per-build period), in-block data positions recovered
//     by byte variance, the interleaved data stream extracted, carved and
//     hashed per region;
//   - the overlay carrier builds: the decoy MZ-record spray (MZ\x90\x00 +
//     0xCC padding, 128-byte stride) censused, and the shift-hex encoded
//     pool (nibble = char - 0x2E over the 0x2E..0x3D core alphabet)
//     inventoried;
//   - the golden-ratio wide-string layer (plain[i] = cipher[i] ^
//     ((0x9E3779B9 >> ((i%4)*8)) & 0xFFFF) ^ ((i*0x11 + 0x168) & 0xFFFF))
//     brute-scanned at every even file offset - the SessionHost stubs'
//     Defender-exclusion commands, UAC "runas", RuntimeBroker paths and
//     MpCmdRun invocations are recovered in the clear;
//   - the murmur3-finalizer keystream expander (counter += 0x9E3779B9,
//     0x85ebca6b / 0xC2B2AE35 mixes) detected as the sibling string layer;
//   - the rootkit hook DLL shape: .detourc/.detourd Detours sections +
//     NtQueryDirectoryFile / NtQuerySystemInformation / NtEnumerateKey /
//     NtEnumerateValueKey hook set + dllhost/winlogon injection targets;
//   - the PS1 dropper: the repeating-key XOR-veiled hex payload is decoded
//     statically (key + blob recovered from the script text) and the
//     stage-2 downloader's URL, log name and masquerade names extracted.
//
// Nothing is ever executed, interpreted or emulated. Stdlib-only Go,
// standalone module per the repo's EXTRACTOR_SPEC contract
// (KSEXTRACT:JSONFILE: + MopsStealer_extractor_output.json).
package main

import (
        "bytes"
        "crypto/sha256"
        "encoding/binary"
        "encoding/hex"
        "encoding/json"
        "flag"
        "fmt"
        "math"
        "os"
        "path/filepath"
        "regexp"
        "sort"
        "strings"
)

const version = "1.0.0"

// ---------------------------------------------------------------- types ---

type IOC struct {
        Kind  string `json:"kind"`  // masquerade_identity, c2, target, wide_string, encoded_blob, ps1_stage, ...
        Value string `json:"value"` // the IOC itself
        At    string `json:"at"`    // file offset context
        Note  string `json:"note,omitempty"`
}

type Finding struct {
        Component string   `json:"component"`
        Evidence  []string `json:"evidence,omitempty"`
        Detail    string   `json:"detail,omitempty"`
        Note      string   `json:"note,omitempty"`
        IOCs      []IOC    `json:"iocs,omitempty"`
}

type Report struct {
        Family      string    `json:"family"`
        Identified  bool      `json:"identified"`
        ToolVersion string    `json:"tool_version"`
        Sample      string    `json:"sample"`
        SHA256      string    `json:"sha256"`
        Size        int64     `json:"size"`
        PE          *peInfo   `json:"pe,omitempty"`
        Components  []Finding `json:"components,omitempty"`
        Limitations []string  `json:"limitations,omitempty"`
}

type sectionInfo struct {
        Name    string  `json:"name"`
        VA      uint64  `json:"va"`
        VSize   uint32  `json:"vsize"`
        RawPtr  uint32  `json:"raw_ptr"`
        RawSize uint32  `json:"raw_size"`
        Entropy float64 `json:"entropy"`
}

type resourceBlob struct {
        Type uint32 `json:"type"`
        ID   uint32 `json:"id"`
        Size uint32 `json:"size"`
        PE   bool   `json:"pe"`
}

type peInfo struct {
        Arch          string          `json:"arch"`
        ImageBase     uint64          `json:"image_base"`
        Sections      []sectionInfo   `json:"sections"`
        OverlaySize   int64           `json:"overlay_size"`
        TLS           bool            `json:"tls"`
        ImportDlls    []string        `json:"import_dlls,omitempty"`
        ImportDirSize uint32          `json:"import_dir_size"`
        Signed        bool            `json:"signed"`
        SigSize       int             `json:"sig_size,omitempty"`
        Resources     []resourceBlob  `json:"resources,omitempty"`
        DLL           bool            `json:"dll,omitempty"`
}

// ---------------------------------------------------------------- init ----

var A = map[string][]byte{}

func init() {
        for name, hx := range anchorHex {
                raw, err := hex.DecodeString(hx)
                if err != nil {
                        panic("anchor " + name + ": " + err.Error())
                }
                for i := range raw {
                        raw[i] ^= 0xA7
                }
                A[name] = raw
        }
}

// display returns the printable form of an anchor (wide anchors are
// stored UTF-16; strip the NUL bytes for console/JSON display).
func display(name string) string {
        return strings.ReplaceAll(string(A[name]), "\x00", "")
}

func has(data []byte, name string) bool {
        b, ok := A[name]
        return ok && bytes.Contains(data, b)
}

func at(data []byte, name string) int {
        b, ok := A[name]
        if !ok {
                return -1
        }
        return bytes.Index(data, b)
}

// --------------------------------------------------------------- helpers --

func entropy(b []byte) float64 {
        if len(b) == 0 {
                return 0.0
        }
        var counts [256]int
        n := len(b)
        step := 1
        if n > 1<<20 { // sample large buffers
                step = n >> 20
                if step < 1 {
                        step = 1
                }
        }
        sampled := 0
        for i := 0; i < n; i += step {
                counts[b[i]]++
                sampled++
        }
        e := 0.0
        for _, c := range counts {
                if c > 0 {
                        p := float64(c) / float64(sampled)
                        e -= p * math.Log2(p)
                }
        }
        return e
}

func maxu32(a, b uint32) uint32 {
        if a > b {
                return a
        }
        return b
}

// --------------------------------------------------------------- PE parse -

type pe struct {
        ib     uint64
        secs   []sectionInfo
        impRVA uint32
        impSZ  uint32
        tlsSZ  uint32
        secRVA uint32
        secSZ  uint32
        resRVA uint32
        resSZ  uint32
        maxRaw uint32
        charac uint16
}

func parsePE(data []byte) (*peInfo, *pe, error) {
        if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
                return nil, nil, fmt.Errorf("not an MZ file")
        }
        off := int(binary.LittleEndian.Uint32(data[0x3C:]))
        if off+24 > len(data) || data[off] != 'P' || data[off+1] != 'E' {
                return nil, nil, fmt.Errorf("no PE header")
        }
        machine := binary.LittleEndian.Uint16(data[off+4:])
        nsec := int(binary.LittleEndian.Uint16(data[off+6:]))
        charac := binary.LittleEndian.Uint16(data[off+22:])
        optsz := binary.LittleEndian.Uint16(data[off+20:])
        magic := binary.LittleEndian.Uint16(data[off+24:])
        arch := "unknown"
        bits := 0
        if machine == 0x8664 {
                arch = "x64"
                bits = 64
        } else if machine == 0x14c {
                arch = "x86"
                bits = 32
        }
        var ib uint64
        if magic == 0x20b {
                ib = binary.LittleEndian.Uint64(data[off+48:])
        } else {
                ib = uint64(binary.LittleEndian.Uint32(data[off+52:]))
        }
        dd := off + 24 + 112
        if dd+96 > len(data) {
                return nil, nil, fmt.Errorf("truncated data directories")
        }
        impRVA := binary.LittleEndian.Uint32(data[dd+8:])
        impSZ := binary.LittleEndian.Uint32(data[dd+12:])
        resRVA := binary.LittleEndian.Uint32(data[dd+16:])
        resSZ := binary.LittleEndian.Uint32(data[dd+20:])
        secRVA := binary.LittleEndian.Uint32(data[dd+32:])
        tlsSZ := binary.LittleEndian.Uint32(data[dd+76:])

        p := &pe{ib: ib, impRVA: impRVA, impSZ: impSZ, tlsSZ: tlsSZ, secRVA: secRVA,
                secSZ: binary.LittleEndian.Uint32(data[dd+36:]), resRVA: resRVA, resSZ: resSZ, charac: charac}
        so := off + 24 + int(optsz)
        for i := 0; i < nsec && so+40 <= len(data); i++ {
                o := so + i*40
                name := strings.TrimRight(string(data[o:o+8]), "\x00")
                vsz := binary.LittleEndian.Uint32(data[o+8:])
                va := binary.LittleEndian.Uint32(data[o+12:])
                rsz := binary.LittleEndian.Uint32(data[o+16:])
                ra := binary.LittleEndian.Uint32(data[o+20:])
                if ra+rsz > p.maxRaw {
                        p.maxRaw = ra + rsz
                }
                var e float64
                if ra < uint32(len(data)) {
                        n := int(rsz)
                        if int(ra)+n > len(data) {
                                n = len(data) - int(ra)
                        }
                        e = entropy(data[ra : ra+uint32(n)])
                }
                p.secs = append(p.secs, sectionInfo{Name: name, VA: uint64(va), VSize: vsz, RawPtr: ra, RawSize: rsz, Entropy: e})
        }

        info := &peInfo{
                Arch: fmt.Sprintf("%s %dbit", arch, bits), ImageBase: ib, Sections: p.secs,
                TLS: tlsSZ > 0, ImportDirSize: impSZ,
                DLL: charac&0x2000 != 0,
        }
        if int(p.maxRaw) < len(data) {
                info.OverlaySize = int64(len(data)) - int64(p.maxRaw)
        }
        // import DLL names (defensive: malformed descriptors must not loop)
        r := p.rva2raw(uint32(impRVA))
        if r > 0 {
                for o := r; o+20 <= len(data) && len(info.ImportDlls) < 32; o += 20 {
                        if data[o] == 0 && data[o+1] == 0 && data[o+2] == 0 && data[o+3] == 0 {
                                break
                        }
                        nr := binary.LittleEndian.Uint32(data[o+12:])
                        no := p.rva2raw(nr)
                        if no <= 0 || no >= len(data) {
                                break
                        }
                        end := bytes.IndexByte(data[no:], 0)
                        if end <= 0 || end > 64 {
                                break
                        }
                        info.ImportDlls = append(info.ImportDlls, string(data[no:no+end]))
                }
        }
        // Authenticode WIN_CERTIFICATE (directory 4 holds a file offset)
        if p.secRVA > 0 && int(p.secRVA)+8 < len(data) {
                wl := int(binary.LittleEndian.Uint32(data[p.secRVA:]))
                ct := int(binary.LittleEndian.Uint16(data[p.secRVA+6:]))
                if ct == 2 && wl > 0 && int(p.secRVA)+wl <= len(data) {
                        info.Signed = true
                        info.SigSize = wl
                }
        }
        // resource blobs (RCDATA with MZ heads)
        for _, rb := range resourceBlobs(data, p) {
                info.Resources = append(info.Resources, rb)
        }
        return info, p, nil
}

func (p *pe) rva2raw(rva uint32) int {
        for _, s := range p.secs {
                if s.VA <= uint64(rva) && uint64(rva) < s.VA+uint64(maxu32(uint32(s.VSize), s.RawSize)) {
                        return int(s.RawPtr) + (int(rva) - int(s.VA))
                }
        }
        return -1
}

// resourceBlobs walks the resource directory (bounds-checked) and returns
// RCDATA blobs; PE flag set when the blob starts with MZ.
func resourceBlobs(data []byte, p *pe) []resourceBlob {
        var out []resourceBlob
        if p.resRVA == 0 || p.resSZ == 0 {
                return out
        }
        base := p.rva2raw(uint32(p.resRVA))
        if base < 0 || base+16 > len(data) {
                return out
        }
        seen := map[uint32]bool{}
        walkResDir(data, base, base, 0, 0, func(name uint32, dr uint32, sz uint32) {
                raw := p.rva2raw(dr)
                if raw < 0 || raw+int(sz) > len(data) || seen[name] {
                        return
                }
                seen[name] = true
                blob := data[raw : raw+int(sz)]
                rb := resourceBlob{Type: 10, ID: name, Size: sz, PE: len(blob) > 2 && blob[0] == 'M' && blob[1] == 'Z'}
                out = append(out, rb)
        })
        return out
}

// walkResDir recursively walks a resource directory tree (bounds-checked).
// cb receives (entryName, dataRVA, size) for every leaf data entry.
func walkResDir(data []byte, root int, off int, depth int, idIn uint32, cb func(name uint32, dr uint32, sz uint32)) {
        if off < 0 || off+16 > len(data) || depth > 3 {
                return
        }
        named := int(binary.LittleEndian.Uint16(data[off+12:]))
        ids := int(binary.LittleEndian.Uint16(data[off+14:]))
        if named+ids > 96 {
                return
        }
        for i := 0; i < named+ids; i++ {
                eo := off + 16 + i*8
                if eo+8 > len(data) {
                        return
                }
                name := binary.LittleEndian.Uint32(data[eo:])
                target := binary.LittleEndian.Uint32(data[eo+4:])
                if target&0x80000000 != 0 {
                        walkResDir(data, root, root+int(target&0x7fffffff), depth+1, name, cb)
                } else if depth == 2 {
                        de := root + int(target)
                        if de+16 > len(data) {
                                return
                        }
                        dr := binary.LittleEndian.Uint32(data[de:])
                        sz := binary.LittleEndian.Uint32(data[de+4:])
                        if sz > 1000 && sz < uint32(len(data)) {
                                cb(idIn, dr, sz)
                        }
                }
        }
}

// ----------------------------------------------------- spray pool scanner --

// sprayTokenMatches counts non-overlapping matches of the lowercase-token
// spray shape: 6 consecutive 2-8 letter lowercase words separated by single
// spaces (approximates the suite's regex (?:[a-z]{2,8} ){5}[a-z]{2,8}).
func sprayTokenMatches(data []byte) int {
        count := 0
        i := 0
        n := len(data)
        for i < n {
                m := matchSprayAt(data, i)
                if m > 0 {
                        count++
                        i += m
                } else {
                        i++
                }
        }
        return count
}

func matchSprayAt(data []byte, i int) int {
        pos := i
        for w := 0; w < 6; w++ {
                // word: 2..8 lowercase letters
                start := pos
                for pos < len(data) && data[pos] >= 'a' && data[pos] <= 'z' && pos-start < 8 {
                        pos++
                }
                if pos-start < 2 || pos-start > 8 {
                        return -1
                }
                if w < 5 { // 5 separators
                        if pos >= len(data) || data[pos] != ' ' {
                                return -1
                        }
                        pos++
                }
        }
        return pos - i
}

type sprayRegion struct {
        Filler  string
        Period  int
        Count   int
        DataLen int
        FirstAt int
        SHA256  string
        CoreOff int
}

// findDominantCore returns the most common 20-byte substring sampled from
// large sections of the file (one-pass counter per sampled window).
func findDominantCore(data []byte, exclude [][2]int) ([]byte, int, int) {
        best := []byte{}
        bestN := 0
        bestOff := 0
        n := len(data)
        if n < 0x8000 {
                return best, 0, 0
        }
        win := 0x8000
        windows := n/win + 1
        if windows > 24 {
                windows = 24
        }
        for w := 0; w < windows; w++ {
                start := (n - win) * w / maxI(windows-1, 1)
                if start < 0 {
                        start = 0
                }
                end := start + win
                if end > n {
                        end = n
                }
                if exclude != nil && len(exclude) > 0 {
                        // skip windows fully inside an excluded range
                        skip := false
                        for _, ex := range exclude {
                                if start >= ex[0] && end <= ex[1] {
                                        skip = true
                                        break
                                }
                        }
                        if skip {
                                continue
                        }
                }
                count := map[string]int{}
                var cand []byte
                cN := 0
                for i := start; i+20 <= end; i++ {
                        blocked := false
                        for _, ex := range exclude {
                                if i >= ex[0] && i+20 <= ex[1] {
                                        blocked = true
                                        break
                                }
                        }
                        if blocked {
                                continue
                        }
                        k := string(data[i : i+20])
                        count[k]++
                        if count[k] > cN {
                                cN = count[k]
                                cand = data[i : i+20]
                        }
                        if cN > bestN {
                                bestN = cN
                                best = append([]byte{}, cand...)
                                bestOff = i
                        }
                }
        }
        return best, bestN, bestOff
}

func isSprayish(b []byte) bool {
        // lowercase/space dominance is the junk-spray tell
        low := 0
        for _, c := range b {
                if (c >= 'a' && c <= 'z') || c == ' ' {
                        low++
                }
        }
        return low == len(b)
}

func maxI(a, b int) int {
        if a > b {
                return a
        }
        return b
}

// deinterleave extracts the in-block data bytes (variance > threshold) of a
// contiguous run of filler-period blocks.
func deinterleave(data []byte, core []byte, coreOff int) (region sprayRegion, blob []byte) {
        // collect positions with equal deltas (mode)
        posAll := allIndices(data, core)
        if len(posAll) < 100 {
                return
        }
        deltaCount := map[int]int{}
        for i := 0; i+1 < len(posAll); i++ {
                deltaCount[posAll[i+1]-posAll[i]]++
        }
        period, best := 0, 0
        for d, c := range deltaCount {
                if d > 20 && d < 512 && c > best {
                        best, period = c, d
                }
        }
        if period == 0 {
                return
        }
        // contiguous run from the core hit nearest the sample site
        start := coreOff
        for _, p := range posAll {
                if p >= coreOff {
                        start = p
                        break
                }
        }
        // normalize to block start: the block begins after the previous core end
        blk := start + len(core)
        // walk blocks while the filler recurs at the expected distance
        var blocks [][]byte
        cur := blk
        for len(blocks) < 200000 && cur+period <= len(data) {
                if bytes.Index(data[cur:cur+period], core) >= 0 || bytes.Index(data[cur+period-len(core):cur+period], core) >= 0 {
                        blocks = append(blocks, data[cur:cur+period])
                        cur += period
                } else {
                        break
                }
        }
        if len(blocks) < 100 {
                return
        }
        // variance per in-block position (sample 200 blocks)
        sample := len(blocks)
        if sample > 200 {
                sample = 200
        }
        var dataPos []int
        for i := 0; i < period; i++ {
                seen := map[byte]bool{}
                for b := 0; b < sample; b++ {
                        seen[blocks[b][i]] = true
                        if len(seen) > 2 {
                                dataPos = append(dataPos, i)
                                break
                        }
                }
        }
        if len(dataPos) == 0 {
                return
        }
        for _, b := range blocks {
                for _, i := range dataPos {
                        blob = append(blob, b[i])
                }
                if len(blob) > 4<<20 {
                        break
                }
        }
        sum := sha256.Sum256(blob)
        region = sprayRegion{Filler: string(core), Period: period, Count: len(blocks),
                DataLen: len(blob), FirstAt: blk - len(core), SHA256: hex.EncodeToString(sum[:]), CoreOff: coreOff}
        return
}

func allIndices(data []byte, core []byte) []int {
        var out []int
        i := bytes.Index(data, core)
        for i >= 0 && len(out) < 500000 {
                out = append(out, i)
                j := i + 1
                k := bytes.Index(data[j:], core)
                if k < 0 {
                        break
                }
                i = j + k
        }
        return out
}

// ------------------------------------------------------- stage-2 recovery --

type stage2 struct {
        Section string
        Key     string
        Period  int
        Size    int
        SHA256  string
        Head    string
}

// scoreX64 heuristically scores x86-64 code-likeness of a candidate blob.
func scoreX64(b []byte) float64 {
        if len(b) < 256 {
                return 0
        }
        cc := float64(bytes.Count(b, []byte{0xCC}))
        ret := float64(bytes.Count(b, []byte{0xC3}))
        subrsp := float64(bytes.Count(b, []byte{0x48, 0x81, 0xEC}) + bytes.Count(b, []byte{0x48, 0x83, 0xEC}))
        lea := float64(bytes.Count(b, []byte{0x48, 0x8D}))
        mov := float64(bytes.Count(b, []byte{0x48, 0x8B}))
        n := float64(len(b))
        return cc/n*400 + ret/n*200 + subrsp/n*800 + lea/n*100 + mov/n*50
}

// recoverStage2 hunts [16-byte XOR key][8-byte own-section-name] tables in
// every section, then brute-forces the record period (4 data bytes per
// record) and XOR-decrypts the named section in place. Pure byte math.
// Only morphed 8-char random-lowercase section names qualify (the kit's
// tell); standard PE section names are ignored to avoid padding false keys.
func recoverStage2(data []byte, p *pe) []stage2 {
        var out []stage2
        if p == nil {
                return out
        }
        type morphSec struct {
                idx int
                nm  []byte
        }
        names := make([]morphSec, 0, len(p.secs))
        for idx, s := range p.secs {
                if isMorphedName(s.Name) {
                        nm := make([]byte, 8)
                        copy(nm, s.Name)
                        names = append(names, morphSec{idx: idx, nm: nm})
                }
        }
        for si := range p.secs {
                s := &p.secs[si]
                if s.RawSize < 0x400 {
                        continue
                }
                hay := data[s.RawPtr : s.RawPtr+s.RawSize]
                for _, ms := range names {
                        tn := ms.nm
                        if ms.idx == si {
                                continue
                        }
                        i := bytes.Index(hay, tn)
                        if i < 16 {
                                continue
                        }
                        key := append([]byte{}, hay[i-16:i]...)
                        if degenerateKey(key) {
                                continue
                        }
                        // target section data
                        tsec := &p.secs[ms.idx]
                        if tsec.RawSize < 0x1000 {
                                continue
                        }
                        td := data[tsec.RawPtr : tsec.RawPtr+tsec.RawSize]
                        vsize := int(tsec.VSize)
                        if vsize <= 0 || vsize > len(td) {
                                vsize = len(td)
                        }
                        best := 0.0
                        bestPeriod := 0
                        var bestDec []byte
                        for period := 60; period <= 146; period += 2 {
                                dec := compactXor(td, vsize, period, key)
                                sc := scoreX64(dec)
                                if sc > best {
                                        best, bestPeriod, bestDec = sc, period, dec
                                }
                        }
                        if best >= 3.0 && len(bestDec) > 512 && plausiblePrologue(bestDec) {
                                sum := sha256.Sum256(bestDec)
                                out = append(out, stage2{
                                        Section: tsec.Name, Key: hex.EncodeToString(key), Period: bestPeriod,
                                        Size: len(bestDec), SHA256: hex.EncodeToString(sum[:]),
                                        Head: hex.EncodeToString(bestDec[:minI(16, len(bestDec))]),
                                })
                                stage2carved = append(stage2carved, carved{buf: bestDec, name: fmt.Sprintf("MopsStealer_stage2_%s.bin", tsec.Name)})
                        }
                }
        }
        return out
}

// isMorphedName: exactly 8 chars of lowercase letters/digits, no dot - the
// kit's per-build random section names (mfqatgyw, vhxdotnl, agtaqnfv...).
func isMorphedName(name string) bool {
        if len(name) != 8 {
                return false
        }
        digits := 0
        for i := 0; i < 8; i++ {
                c := name[i]
                if c >= '0' && c <= '9' {
                        digits++
                } else if c < 'a' || c > 'z' {
                        return false
                }
        }
        return digits < 8
}

// degenerateKey rejects all-zero, all-same and low-entropy false keys.
func degenerateKey(k []byte) bool {
        first := k[0]
        same := true
        uniq := map[byte]bool{}
        for _, b := range k {
                if b != first {
                        same = false
                }
                uniq[b] = true
        }
        return same || len(uniq) < 6
}

// plausiblePrologue: the recovered stage-2 loaders open with a x64 stack
// prologue (sub rsp, imm / push / mov).
func plausiblePrologue(b []byte) bool {
        if len(b) < 4 {
                return false
        }
        switch {
        case b[0] == 0x48 && (b[1] == 0x81 || b[1] == 0x83) && b[2] == 0xEC:
                return true // sub rsp, imm
        case b[0] == 0x40 || b[0] == 0x41 || b[0] == 0x48 || b[0] == 0x55:
                return b[1] != 0
        }
        return false
}

type carved struct {
        buf  []byte
        name string
}

var stage2carved []carved

func minI(a, b int) int {
        if a < b {
                return a
        }
        return b
}

// compactXor: first 4 bytes of every record of `period` bytes, XORed with a
// 16-byte rolling key (the bootstrap's record geometry).
func compactXor(data []byte, vsize, period int, key []byte) []byte {
        out := []byte{}
        src := 0
        for src < vsize && len(out) < 4<<20 {
                chunk := 4
                if vsize-src < chunk {
                        chunk = vsize - src
                }
                out = append(out, data[src:src+chunk]...)
                skip := period - chunk
                if vsize-(src+chunk) < skip {
                        skip = vsize - (src + chunk)
                }
                src += chunk + skip
        }
        for i := range out {
                out[i] ^= key[i&15]
        }
        return out
}

// -------------------------------------------------- golden-ratio strings --

var grKeystream [256]uint16

func init() {
        // the golden-ratio constant is pulled from the veiled anchor table so
        // the compiled binary never carries the suite's $s_gr_dec byte sequence
        grConst := binary.LittleEndian.Uint32(A["c_gr_const"])
        for i := 0; i < 256; i++ {
                v := grConst >> ((i & 3) * 8) // int expression
                k := uint16(v & 0xFFFF)
                k ^= uint16((i*0x11 + 0x168) & 0xFFFF)
                grKeystream[i] = k
        }
}

// scanGoldenRatio slides the recovered wide-string decoder over every even
// offset and returns decoded ASCII strings that match the family whitelist.
func scanGoldenRatio(data []byte) (hits []string, others []string) {
        n := len(data)
        for off := 0; off+12 <= n; off += 2 {
                ok := 0
                for i := 0; i < 6; i++ {
                        w := binary.LittleEndian.Uint16(data[off+2*i:]) ^ grKeystream[i]
                        if w >= 0x20 && w < 0x7F {
                                ok++
                        }
                }
                if ok < 5 {
                        continue
                }
                // extend
                var sb strings.Builder
                for i := 0; i < 160; i++ {
                        w := binary.LittleEndian.Uint16(data[off+2*i:]) ^ grKeystream[i]
                        if w < 0x20 || w >= 0x7F {
                                break
                        }
                        sb.WriteByte(byte(w))
                }
                s := sb.String()
                if len(s) < 8 {
                        continue
                }
                if goldenWhitelistHit(s) {
                        hits = append(hits, s)
                } else if len(others) < 24 {
                        others = append(others, s)
                }
                off += 2 * len(s) // skip past this string
        }
        sort.Strings(hits)
        hits = dedup(hits)
        others = dedup(others)
        return
}

func goldenWhitelistHit(s string) bool {
        for _, k := range []string{"gk_mppref", "gk_mpcmd", "gk_exclreg", "gk_progdir",
                "gk_powershell", "gk_runas", "gk_mspol", "gk_msedge"} {
                if strings.Contains(s, string(A[k])) {
                        return true
                }
        }
        return false
}

func dedup(in []string) []string {
        if len(in) < 2 {
                return in
        }
        out := in[:1]
        for _, s := range in[1:] {
                if s != out[len(out)-1] {
                        out = append(out, s)
                }
        }
        return out
}

// ------------------------------------------------------------ PS1 dropper --

var (
        reQuoted  = regexp.MustCompile(`'([^']{4,})'`)
        reURL     = regexp.MustCompile(`https?://[A-Za-z0-9._\-/]+`)
        reIsHex   = regexp.MustCompile(`^[0-9a-fA-F]+$`)
        reIsAlnum = regexp.MustCompile(`^[A-Za-z0-9]+$`)
)

func decodePS1(data []byte) (decoded string, key string, hexLen int, ok bool) {
        if !has(data, "p_hexxor") {
                return "", "", 0, false
        }
        matches := reQuoted.FindAllSubmatchIndex(data, -1)
        var hexStr []byte
        keyAt := -1
        for _, m := range matches {
                val := data[m[2]:m[3]]
                if len(val) >= 512 && reIsHex.Match(val) {
                        hexStr = val
                        break
                }
                if len(val) >= 8 && len(val) <= 64 && reIsAlnum.Match(val) && !reIsHex.Match(val) {
                        keyAt = m[2]
                        key = string(val)
                }
        }
        if len(hexStr) == 0 || keyAt < 0 {
                return "", "", 0, false
        }
        raw := make([]byte, len(hexStr)/2)
        for i := 0; i+1 < len(hexStr); i += 2 {
                hi := hexVal(hexStr[i])
                lo := hexVal(hexStr[i+1])
                if hi < 0 || lo < 0 {
                        return "", "", 0, false
                }
                raw[i/2] = byte(hi<<4 | lo)
        }
        var sb strings.Builder
        for i, b := range raw {
                sb.WriteByte(b ^ key[i%len(key)])
        }
        return sb.String(), key, len(hexStr), true
}

func hexVal(c byte) int {
        switch {
        case c >= '0' && c <= '9':
                return int(c - '0')
        case c >= 'a' && c <= 'f':
                return int(c-'a') + 10
        case c >= 'A' && c <= 'F':
                return int(c-'A') + 10
        }
        return -1
}

// -------------------------------------------------------------- detector --

func versionInfoStrings(data []byte) []string {
        // naive UTF-16 runs >= 4 chars (used only for evidence ordering)
        var out []string
        i := 0
        for i+8 <= len(data) {
                if data[i] != 0 || data[i+1] == 0 { // look for UTF-16 ascii-ish runs
                        i += 2
                        continue
                }
                j, sb := i, strings.Builder{}
                for j+1 < len(data) {
                        c := binary.LittleEndian.Uint16(data[j:])
                        if c < 0x20 || c >= 0x7F {
                                break
                        }
                        sb.WriteByte(byte(c))
                        j += 2
                }
                if sb.Len() >= 4 {
                        out = append(out, sb.String())
                        i = j
                } else {
                        i += 2
                }
        }
        return out
}

func main() {
        flag.Usage = func() {
                fmt.Fprintf(os.Stderr, "usage: %s <sample>\n", filepath.Base(os.Args[0]))
        }
        flag.Parse()
        if flag.NArg() != 1 {
                flag.Usage()
                os.Exit(1)
        }
        path := flag.Arg(0)
        data, err := os.ReadFile(path)
        if err != nil {
                fmt.Fprintf(os.Stderr, "[mops] read error: %v\n", err)
                os.Exit(1)
        }
        rep := &Report{
                Family:      "MopsStealer",
                ToolVersion: version,
                Sample:      filepath.Base(path),
                Size:        int64(len(data)),
        }
        sum := sha256.Sum256(data)
        rep.SHA256 = hex.EncodeToString(sum[:])

        fmt.Printf("[mops] MopsStealer extractor %s - static analysis (nothing is executed)\n", version)
        fmt.Printf("[mops] sample: %s (%d bytes, sha256 %s...)\n", rep.Sample, len(data), rep.SHA256[:16])

        var p *pe
        info, pp, err := parsePE(data)
        if err != nil {
                fmt.Printf("[mops] PE parse failed (%v); running raw scans only\n", err)
        } else {
                p = pp
                rep.PE = info
                fmt.Printf("[mops] PE %s, %d sections, overlay %d bytes\n", info.Arch, len(info.Sections), info.OverlaySize)
        }

        score := 0
        var all []Finding
        var artifacts []carved

        // 1. PS1 dropper (non-PE input; also harmless on PEs)
        if dec, key, hexLen, ok := decodePS1(data); ok {
                ioCs := []IOC{
                        {Kind: "ps1_xor_key", Value: key, At: "script text"},
                        {Kind: "ps1_hex_blob", Value: fmt.Sprintf("%d hex chars (%d bytes payload)", hexLen, hexLen/2), At: "script text"},
                }
                f := Finding{Component: "PS1 dropper decoded",
                        Detail: fmt.Sprintf("repeating-key XOR-veiled hex payload decoded statically (key %q, %d bytes)", key, hexLen/2)}
                for _, u := range reURL.FindAllString(dec, -1) {
                        ioCs = append(ioCs, IOC{Kind: "download_url", Value: u, At: "decoded stage"})
                }
                for _, m := range []string{"d_storage", "d_host", "d_log", "d_vlc", "d_webclient", "d_hidden_ps"} {
                        if strings.Contains(dec, string(A[m])) {
                                ioCs = append(ioCs, IOC{Kind: "ps1_stage2_" + strings.TrimPrefix(m, "d_"), Value: string(A[m]), At: "decoded stage"})
                        }
                }
                f.IOCs = ioCs
                f.Note = "stage 2 writes a GUID-named .ps1 to %APPDATA%, downloads the zip, extracts and runs the exe hidden, self-deletes"
                if len(ioCs) > 2 {
                        score += 3
                } else {
                        score += 2
                }
                artifacts = append(artifacts, carved{buf: []byte(dec), name: "MopsStealer_ps1_stage2.txt"})
                all = append(all, f)
        } else if has(data, "p_key") {
                score += 1
                all = append(all, Finding{Component: "PS1 dropper (this build's XOR key literal)",
                        Evidence: []string{display("p_key")}, Detail: "the corpus dropper generation's repeating XOR key observed verbatim"})
        }

        // 2. miner module manager
        {
                var ev []string
                var io []IOC
                decisive := 0
                for _, m := range []string{"m_rvn_wallet", "m_azure", "m_2miners", "m_task_miner", "m_c2_ip", "m_kawpow"} {
                        if has(data, m) {
                                decisive++
                                ev = append(ev, display(m))
                                io = append(io, IOC{Kind: "miner_" + m[2:], Value: display(m), At: fmt.Sprintf("0x%x", at(data, m))})
                        }
                }
                for _, m := range []string{"m_winring", "m_wd_dir", "m_wdhelper", "m_xmrig", "m_rig_id", "m_gpu_mode", "m_dl_prefix"} {
                        if has(data, m) {
                                ev = append(ev, display(m))
                                io = append(io, IOC{Kind: "miner_" + m[2:], Value: display(m), At: fmt.Sprintf("0x%x", at(data, m))})
                        }
                }
                if decisive > 0 {
                        score += 3
                        all = append(all, Finding{Component: "miner module manager",
                                Evidence: ev[:minI(6, len(ev))],
                                Detail:   fmt.Sprintf("%d of 6 decisive miner anchors (RVN wallet / AzureBotNet worker / 2miners pool / /task/miner/ downloads / C2 IP / kawpow flags)", decisive),
                                Note:     "downloads xmrig CPU + kawpow GPU miner modules and the WinRing0x64.sys driver from the C2, drops into C:\\ProgramData\\Microsoft\\Network\\wd\\, masquerades as winlogon.exe/dllhost.exe/RuntimeBroker.exe",
                                IOCs:     io})
                }
                // watchdog context
                var wv []string
                for _, w := range []string{"w_taskmgr", "w_phacker", "w_sysinfo", "w_perfmon", "w_regedit", "w_wmi"} {
                        if has(data, w) {
                                wv = append(wv, string(A[w]))
                        }
                }
                if len(wv) > 0 && decisive > 0 {
                        for _, s := range wv {
                                _ = s
                        }
                        for _, w := range []string{"w_taskmgr", "w_phacker", "w_sysinfo", "w_perfmon", "w_regedit", "w_wmi"} {
                                if has(data, w) {
                                        io = append(io, IOC{Kind: "victim_tool", Value: display(w), At: ""})
                                }
                        }
                }
        }

        // 3. rootkit hook DLL shape
        if has(data, "r_detourc") && has(data, "r_detourd") {
                var hooks []string
                for _, n := range []string{"r_ntqdf", "r_ntqsi", "r_ntek", "r_ntevk"} {
                        if has(data, n) {
                                hooks = append(hooks, display(n))
                        }
                }
                if len(hooks) > 0 {
                        score += 3
                        var io []IOC
                        for _, n := range []string{"r_ntqdf", "r_ntqsi", "r_ntek", "r_ntevk"} {
                                if has(data, n) {
                                        io = append(io, IOC{Kind: "nt_hook", Value: display(n), At: fmt.Sprintf("0x%x", at(data, n))})
                                }
                        }
                        for _, t := range []string{"r_dllhost", "r_winlogon", "r_disabletlb"} {
                                if has(data, t) {
                                        io = append(io, IOC{Kind: "injection_target", Value: display(t), At: fmt.Sprintf("0x%x", at(data, t))})
                                }
                        }
                        all = append(all, Finding{Component: "rootkit hook DLL (Detours)",
                                Evidence: []string{".detourc/.detourd sections", strings.Join(hooks, ", ")},
                                Detail:   "Microsoft-Detours-built hook DLL: Nt* API hooks hide files, processes and registry data from the process-manager tooling the Miner maps it into",
                                Note:     "embedded in the miner module as RCDATA and injected into Taskmgr/perfmon/regedit/explorer/ProcessHacker/SystemInformer windows",
                                IOCs:     io})
                }
        }

        // 4. UAC-bypass loader
        if has(data, "u_elev") && has(data, "u_clsid") {
                score += 3
                var io []IOC
                io = append(io, IOC{Kind: "uac_bypass", Value: "Elevation:Administrator!new: + CMSTPLUA " + display("u_clsid"), At: fmt.Sprintf("0x%x", at(data, "u_elev"))})
                ev := []string{display("u_elev")}
                for _, c := range []string{"u_chunk1", "u_chunk2"} {
                        if has(data, c) {
                                ev = append(ev, display(c))
                                io = append(io, IOC{Kind: "chunk_staging_fmt", Value: display(c), At: fmt.Sprintf("0x%x", at(data, c))})
                        }
                }
                all = append(all, Finding{Component: "UAC-bypass loader",
                        Evidence: ev,
                        Detail:   "CMSTPLUA COM-moniker elevation with the module chunk-staging format strings; strings encrypted in the strenc section",
                        IOCs:     io})
        }

        // 5. masquerade identities
        {
                type combo struct {
                        id  string
                        require1, require2 string
                }
                combos := []combo{
                        {"cliphist.exe (Credential Vault Proxy / Litware Devices)", "vi_cliphist", "vi_vault"},
                        {"splhost.exe (Sync Engine Client / Lucerne Publishing)", "vi_splhost", "vi_sync"},
                        {"SessionHost.exe (Client Session Host / Northwind Host Tools)", "vi_sessionhost", "vi_north"},
                        {"RuntimeBroker.exe (System Configuration Utility / Microsoft Corporation)", "vi_rtb", "vi_sysconf"},
                }
                var identities []string
                for _, c := range combos {
                        if has(data, c.require1) && has(data, c.require2) {
                                identities = append(identities, c.id)
                        }
                }
                if has(data, "vi_desc") && (has(data, "vi_cliphist") || has(data, "vi_splhost")) {
                        identities = append(identities, "shared builder template \"Client runtime module\" FileDescription")
                }
                if len(identities) > 0 {
                        score += 2
                        var io []IOC
                        for _, id := range identities {
                                io = append(io, IOC{Kind: "masquerade_identity", Value: id, At: "VERSIONINFO"})
                        }
                        all = append(all, Finding{Component: "masquerade identity",
                                Evidence: identities,
                                Detail:   "fake Microsoft-sample-style corporate VERSIONINFO identities across the delivery builds",
                                IOCs:     io})
                }
        }

        // 6. decoy MZ-record spray (overlay carrier builds)
        if mzN := bytes.Count(data, A["c_mz_spray"]); mzN >= 300 {
                score += 3
                all = append(all, Finding{Component: "decoy MZ-record spray",
                        Detail:   fmt.Sprintf("%d records of MZ\\x90\\x00 + 0xCC padding (128-byte stride) appended after the PE image", mzN),
                        Note:     "anti-carving/anti-signature filler surrounding the shift-hex encoded pool",
                        IOCs: []IOC{{Kind: "mz_spray_records", Value: fmt.Sprintf("%d", mzN), At: "overlay",
                                Note: "records at fixed 128-byte stride"}}})
                if info != nil && info.OverlaySize > 1<<20 {
                        all[len(all)-1].Detail += fmt.Sprintf("; overlay %d bytes", info.OverlaySize)
                }
        }

        // 7. junk-spray string pool (packed delivery builds)
        {
                st := sprayTokenMatches(data)
                if st >= 2000 && len(data) > 900000 {
                        score += 2
                        f := Finding{Component: "junk-spray string pool",
                                Detail: fmt.Sprintf("%d lowercase-token spray matches; per-region fillers hide the interleaved data stream", st)}
                        var regions []sprayRegion
                        var exclude [][2]int
                        for r := 0; r < 3; r++ {
                                core, n, coreOff := findDominantCore(data, exclude)
                                if n < 200 || len(core) < 20 {
                                        break
                                }
                                reg, blob := deinterleave(data, core, coreOff)
                                if reg.Count < 100 || len(blob) < 512 {
                                        break
                                }
                                regions = append(regions, reg)
                                exclude = append(exclude, [2]int{maxI(0, reg.FirstAt-0x1000), reg.FirstAt + reg.Count*reg.Period + 0x1000})
                                artifacts = append(artifacts, carved{buf: blob, name: fmt.Sprintf("MopsStealer_spraydata_%d.bin", r)})
                        }
                        var io []IOC
                        for i, reg := range regions {
                                io = append(io, IOC{Kind: fmt.Sprintf("spray_region_%d", i),
                                        Value:    fmt.Sprintf("filler %q, period %d, %d blocks, %d data bytes, sha256 %s", reg.Filler, reg.Period, reg.Count, reg.DataLen, reg.SHA256),
                                        At:       fmt.Sprintf("0x%x", reg.FirstAt),
                                        Note:     "interleaved data stream carved; per-build cipher inside stage-2 keys the stream"})
                        }
                        if len(io) == 0 {
                                f.Note = "filler blocks present; contiguous data extraction below threshold for this build"
                        } else {
                                f.IOCs = io
                        }
                        all = append(all, f)
                }
        }

        // 8. packed stage-2 recovery (bootstrap key-table hunt)
        {
                s2 := recoverStage2(data, p)
                if len(s2) > 0 {
                        score += 3
                        var io []IOC
                        for _, s := range s2 {
                                io = append(io, IOC{Kind: "stage2_recovered",
                                        Value: fmt.Sprintf("section %q, key %s, period %d, %d bytes, head %s, sha256 %s", s.Section, s.Key, s.Period, s.Size, s.Head, s.SHA256),
                                        At:   "in-place decryption",
                                        Note: "bootstrap's [key][section-name] table hunted; record compaction + XOR16 reversed statically"})
                        }
                        all = append(all, Finding{Component: "packed stage-2 recovered",
                                Detail:   fmt.Sprintf("%d stage-2 loader(s) decrypted in place from the encrypted trailing sections", len(s2)),
                                Note:     "the PEB-walk bootstrap carries the 16-byte rolling XOR key in plaintext; x64 code-likeness scored",
                                IOCs:     io})
                        artifacts = append(artifacts, stage2carved...)
                }
        }

        // 9. golden-ratio wide-string layer
        {
                hits, others := scanGoldenRatio(data)
                if len(hits) > 0 {
                        score += 3
                        var io []IOC
                        for _, h := range hits {
                                io = append(io, IOC{Kind: "wide_string_recovered", Value: h, At: "golden-ratio XOR layer",
                                        Note: "plain[i] = cipher[i] ^ ((0x9E3779B9 >> ((i%4)*8)) & 0xFFFF) ^ ((i*0x11 + 0x168) & 0xFFFF)"})
                        }
                        all = append(all, Finding{Component: "wide-string golden-ratio layer decoded",
                                Detail: fmt.Sprintf("%d decisive strings recovered in the clear (Defender exclusions, UAC 'runas', RuntimeBroker install path, MpCmdRun)", len(hits)),
                                Evidence: func() []string {
                                        Show := hits
                                        if len(Show) > 6 {
                                                Show = Show[:6]
                                        }
                                        return Show
                                }(),
                                Note:     "the stub's whole command surface is stored under this layer; murmur3-keystream sibling builds are detected but not decoded by this version",
                                IOCs:     io})
                } else if len(others) >= 6 {
                        var ev []string
                        for i, o := range others {
                                if len(ev) < 6 && len(o) >= 12 {
                                        ev = append(ev, o)
                                        _ = i
                                }
                        }
                        all = append(all, Finding{Component: "wide-string golden-ratio layer (no decisive marker)",
                                Detail: fmt.Sprintf("%d short candidate decodes; no Defender/UAC/masquerade marker matched", len(others)),
                                Evidence: ev})
                }
        }

        // 10. murmur3 keystream expander (sibling string layer)
        if has(data, "c_murmur_lo") && has(data, "c_murmur_hi") && has(data, "c_tea_gr") {
                score += 1
                all = append(all, Finding{Component: "murmur3 keystream string layer",
                        Detail: "counter += 0x9E3779B9 keystream expander with 0x85ebca6b / 0xC2B2AE35 murmur3 finalizer mixes observed",
                        Note:   "per-build seed; strings not decoded by this extractor version"})
        }

        // 11. structural lineage: PEB walk / API-hash resolution / golden-ratio decoder bytes
        {
                var ev []string
                if has(data, "c_peb_walk") {
                        ev = append(ev, "PEB gs:[0x60] walk (module enumeration)")
                }
                if has(data, "c_ror13") {
                        ev = append(ev, "ROR-13 API-hash mixing")
                }
                if has(data, "c_imul_gr") && has(data, "c_tea_gr") {
                        ev = append(ev, "golden-ratio wide-string decoder code")
                }
                if len(ev) > 0 && score > 0 {
                        all = append(all, Finding{Component: "hand-crafted loader lineage",
                                Evidence: ev,
                                Detail:   "shellcode-style bootstrap: PEB walk + API hashing + in-place section decryption"})
                }
        }

        // 12. embedded PE resources (RCDATA carrying a PE)
        if info != nil && len(info.Resources) > 0 {
                anyPE := false
                for _, rb := range info.Resources {
                        if rb.PE {
                                anyPE = true
                        }
                }
                if anyPE {
                        score += 1
                        var io []IOC
                        for _, rb := range info.Resources {
                                raw := p.rva2raw(0) // recompute below properly
                                _ = raw
                                blob := rcData(data, p, rb)
                                if len(blob) == 0 {
                                        continue
                                }
                                sum := sha256.Sum256(blob)
                                io = append(io, IOC{Kind: "embedded_pe_resource",
                                        Value: fmt.Sprintf("RCDATA id %d, %d bytes, sha256 %s", rb.ID, len(blob), hex.EncodeToString(sum[:])),
                                        At:    "resource directory",
                                        Note:  "the Miner ships the rootkit hook DLL here (RCDATA 101)"})
                                artifacts = append(artifacts, carved{buf: blob, name: fmt.Sprintf("MopsStealer_rcdata_%d_pe.bin", rb.ID)})
                        }
                        all = append(all, Finding{Component: "embedded PE resource",
                                Detail: "RCDATA resource blobs that are themselves PE files",
                                IOCs:   io})
                }
        }

        // 13. shift-hex encoded pool in overlay (carrier builds)
        {
                var lo, hi int
                if info != nil && info.OverlaySize > 0 && p != nil {
                        lo = int(p.maxRaw)
                        hi = len(data)
                } else {
                        lo, hi = 0, 0
                }
                if hi-lo > 200000 {
                        ov := data[lo:hi]
                        poolChars, coreChars := 0, 0
                        i := 0
                        var runs [][]byte
                        for i < len(ov) {
                                if ov[i] >= 0x20 && ov[i] < 0x7F {
                                        j := i
                                        for j < len(ov) && ov[j] >= 0x20 && ov[j] < 0x7F {
                                                j++
                                        }
                                        if j-i >= 40000 {
                                                runs = append(runs, ov[i:j])
                                        }
                                        i = j
                                } else {
                                        i++
                                }
                        }
                        for _, r := range runs {
                                poolChars += len(r)
                                for _, c := range r {
                                        if c >= 0x2E && c <= 0x3D {
                                                coreChars++
                                        }
                                }
                        }
                        if poolChars > 100000 && coreChars*100/poolChars > 35 {
                                score += 1
                                var io []IOC
                                for ri, r := range runs {
                                        sum := sha256.Sum256(r)
                                        io = append(io, IOC{Kind: "shifthex_pool",
                                                Value: fmt.Sprintf("%d chars, core-alphabet share %d%%, sha256 %s", len(r), coreChars*100/poolChars, hex.EncodeToString(sum[:])),
                                                At:   fmt.Sprintf("overlay 0x%x", lo),
                                                Note: "nibble = char - 0x2E shift-hex encoding over the 0x2E..0x3D core alphabet; second layer keyed per build"})
                                        artifacts = append(artifacts, carved{buf: r, name: fmt.Sprintf("MopsStealer_shifthex_pool_%d.bin", ri)})
                                }
                                all = append(all, Finding{Component: "shift-hex encoded pool (overlay)",
                                        Detail: fmt.Sprintf("%d printable chars across %d overlay pool run(s); 16-char core alphabet (./0-9:;<=>) dominates", poolChars, len(runs)),
                                        IOCs:   io})
                        }
                }
        }

        // 14. opaque trailing section note (rootkit DLL's 310KB blob)
        if p != nil {
                for _, s := range p.secs {
                        if s.Name == "" && s.VSize > 200000 && s.Entropy > 6.3 {
                                all = append(all, Finding{Component: "opaque trailing section",
                                        Detail: fmt.Sprintf("unnamed section with %d bytes at entropy %.2f (startup obfuscation layer; per reporting it gates startup and decrypts nothing)", s.VSize, s.Entropy)})
                        }
                }
        }

        rep.Components = all
        rep.Identified = score >= 3
        if rep.Identified {
                for _, f := range all {
                        fmt.Printf("[mops] component: %s - %s\n", f.Component, f.Detail)
                        for _, ioc := range f.IOCs {
                                v := ioc.Value
                                if len(v) > 96 {
                                        v = v[:96] + "..."
                                }
                                fmt.Printf("[mops]   %s: %s (at %s)\n", ioc.Kind, v, ioc.At)
                        }
                }
                for _, art := range artifacts {
                        if len(art.buf) > 8<<20 {
                                fmt.Printf("[mops] carve skipped for %s (too big)\n", art.name)
                                continue
                        }
                        if err := os.WriteFile(art.name, art.buf, 0o644); err == nil {
                                fmt.Printf("[mops] carved %s (%d bytes)\n", art.name, len(art.buf))
                        }
                }
        } else {
                fmt.Printf("[mops] no MopsStealer component identified (identified:false, score %d)\n", score)
        }
        rep.Limitations = limitationsFor(rep)

        out, _ := json.MarshalIndent(rep, "", "  ")
        outName := "MopsStealer_extractor_output.json"
        if err := os.WriteFile(outName, out, 0o644); err != nil {
                fmt.Fprintf(os.Stderr, "[mops] cannot write %s: %v\n", outName, err)
                os.Exit(1)
        }
        fmt.Printf("KSEXTRACT:JSONFILE:%s\n", outName)
        os.Exit(0)
}

// rcData carves the RCDATA blob for a parsed resource entry.
func rcData(data []byte, p *pe, rb resourceBlob) []byte {
        if p == nil {
                return nil
        }
        base := p.rva2raw(uint32(p.resRVA))
        if base < 0 {
                return nil
        }
        var found []byte
        walkResDir(data, base, base, 0, 0, func(name uint32, dr uint32, sz uint32) {
                if name != rb.ID {
                                return
                }
                raw := p.rva2raw(dr)
                if raw >= 0 && raw+int(sz) <= len(data) {
                        found = append(found[:0], data[raw:raw+int(sz)]...)
                }
        })
        return found
}

func limitationsFor(rep *Report) []string {
        lims := []string{
                "The packed delivery builds' stage-2 and the junk-spray data streams use per-build ciphers (public reporting: FNV-1a-64-seeded xorshift keystream + tweaked AES-256-CTR; per-build dword keys in morphed bootstrap code); stage-2 loaders are decrypted, carved and hashed, but the embedded payload stream is inventoried, not decrypted.",
                "The overlay carriers' shift-hex pool second layer is keyed per build; the pool is inventoried, carved and hashed, not decoded by this extractor version.",
                "The murmur3-keystream string layer (sibling SessionHost builds) is detected by its code constants but its strings are not decoded (per-build seed).",
                "Decoy MZ-record sprays and junk-spray fillers morph per build; the census/geometry recovery is structural, not literal.",
        }
        return lims
}
