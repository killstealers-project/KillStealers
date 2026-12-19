// funstealerextractor - static config/IOC extractor for the FunStealer
// crypter/stealer lineage (MalwareBazaar corpus 2026-12; kit artifacts
// "Fun_stealer_kit" - the family name comes from the kit/campaign naming;
// campaign C2s ambervalley.fun / localhost8000.fun, X-Campaign-ID header).
//
// The tool reverses every storage layer 100% statically:
//
//   Layer 0 - the crypter shell (MSVC, section-name masquerade pool,
//     per-build magic/seed/hash-finalizer randomized):
//       * payload section located by descriptor self-consistency
//         (magic qword, 32B AES-key material, 16B IV material, sizes,
//         chunk/stride interleave geometry, flags);
//       * the junk-spray interleave is reversed (take `chunk` data bytes,
//         skip `stride` zero padding per cycle);
//       * the per-build xorshift32 seed is recovered from the derive32/
//         derive16 call pair (mov edx,SEED; mov rcx,rax|rbx; call), the
//         AES-256 key and IV are derived exactly as the stub does
//         (xorshift32 keystream XOR key material; the IV chain runs 8
//         warmup steps), and the stage is decrypted with AES-256-CBC
//         (BCRYPT_BLOCK_PADDING semantics);
//       * the stage is decompressed with LZXPRESS-Huffman (Rtl format 4,
//         MS-XCA 2.2 geometry: 256-byte canonical Huffman table, 64 KiB
//         output blocks, 15-bit code lookups);
//       * the container is parsed (per-build magic, ImageBase 0x140000000,
//         SizeOfImage, entry RVA, import/reloc/TLS/exception directories,
//         28-byte section entries, headers blob, per-section data blobs
//         addressed from container start) and the mapped PE is rebuilt;
//       * the payload's .init self-decryptor stub is parsed (key byte via
//         rip-relative .data reference, XOR-encoded ".text" name, per-build
//         LCG constants in both observed encodings: x = mul*x - sub and
//         x = sub - mul*x) and the encrypted .text section is decrypted.
//
//   Layer 1 - the payload config: 57+ per-string splitmix64 decoders are
//     located by their movabs signature (movabs r9, 0xdaa66d2c7ddf743f
//     after the shared prologue), each decoder's 32-bit config seed and
//     .rdata blob pointer are recovered from its prologue, and every
//     string is decoded with the reversed keystream generator:
//     per output char w: two splitmix64 (3-step finalizer) chains over
//     (i*phi2 + Cslot) ^ seed with the toolkit-wide slot constant table,
//     7 chars per iteration - verified byte-exact against unicorn
//     emulation ground truth on 3 corpus builds.
//
//   The JSON report keeps the killstealers extractor contract
//   (KSEXTRACT:JSONFILE: + FunStealer_extractor_output.json). Nothing is
//   ever executed, interpreted or emulated; stdlib-only Go.
package main

import (
        "bytes"
        "crypto/aes"
        "crypto/cipher"
        "crypto/sha256"
        "encoding/binary"
        "encoding/hex"
        "encoding/json"
        "flag"
        "fmt"
        "math"
        "os"
        "path/filepath"
        "strings"
)

const version = "1.0.0"
const family = "FunStealer"

// ---------------------------------------------------------------- types ---

type IOC struct {
        Kind  string `json:"kind"`
        Value string `json:"value"`
        At    string `json:"at"`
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

type peInfo struct {
        Arch        string       `json:"arch"`
        ImageBase   uint64       `json:"image_base"`
        Sections    []sectionInfo `json:"sections"`
        OverlaySize int64        `json:"overlay_size"`
        VersionInfo []string     `json:"version_info,omitempty"`
}

type carved struct {
        buf  []byte
        name string
}

// --------------------------------------------------------------- helpers --

func entropy(b []byte) float64 {
        if len(b) == 0 {
                return 0.0
        }
        var counts [256]int
        n := len(b)
        step := 1
        if n > 1<<20 {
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

func min(a, b int) int {
        if a < b {
                return a
        }
        return b
}

// ---------------------------------------------------------------- PE ------

type pe struct {
        ib     uint64
        secs   []sectionInfo
        maxRaw uint32
        ep     uint32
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
        optsz := binary.LittleEndian.Uint16(data[off+20:])
        magic := binary.LittleEndian.Uint16(data[off+24:])
        arch := "unknown"
        if machine == 0x8664 {
                arch = "x64"
        } else if machine == 0x14c {
                arch = "x86"
        }
        var ib uint64
        if magic == 0x20b {
                ib = binary.LittleEndian.Uint64(data[off+48:])
        } else {
                ib = uint64(binary.LittleEndian.Uint32(data[off+52:]))
        }
        p := &pe{ib: ib, ep: binary.LittleEndian.Uint32(data[off+24+16:])}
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
                        if n > 0 {
                                e = entropy(data[ra : ra+uint32(n)])
                        }
                }
                p.secs = append(p.secs, sectionInfo{Name: name, VA: uint64(va), VSize: vsz, RawPtr: ra, RawSize: rsz, Entropy: e})
        }
        info := &peInfo{Arch: arch + " PE", ImageBase: ib, Sections: p.secs}
        if int(p.maxRaw) < len(data) {
                info.OverlaySize = int64(len(data)) - int64(p.maxRaw)
        }
        info.VersionInfo = versionInfoStrings(data)
        return info, p, nil
}

// rva2raw translates an RVA into a file offset via the section table.
func (p *pe) rva2raw(rva uint32) int {
        for _, s := range p.secs {
                if s.VA <= uint64(rva) && uint64(rva) < s.VA+uint64(maxu32(uint32(s.VSize), s.RawSize)) {
                        off := int(s.RawPtr) + int(uint64(rva)-s.VA)
                        if off >= 0 && off < 1<<30 {
                                return off
                        }
                }
        }
        // memory-mapped fallback: raw == rva
        return int(rva)
}

func sectionData(data []byte, p *pe, rva uint32, size uint32) []byte {
        off := int(rva)
        if p != nil {
                off = p.rva2raw(rva)
        }
        if off < 0 || off >= len(data) {
                return nil
        }
        n := int(size)
        if off+n > len(data) {
                n = len(data) - off
        }
        if n <= 0 {
                return nil
        }
        return data[off : off+n]
}

// ---------------------------------------------------- VERSIONINFO parse ---

func versionInfoStrings(data []byte) []string {
        var out []string
        marker := []byte{'S', 0, 't', 0, 'r', 0, 'i', 0, 'n', 0, 'g', 0, 'F', 0, 'i', 0, 'l', 0, 'e', 0, 'I', 0, 'n', 0, 'f', 0, 'o', 0}
        idx := bytes.Index(data, marker)
        if idx < 0 {
                return nil
        }
        keys := []string{"CompanyName", "FileDescription", "FileVersion", "InternalName", "OriginalFilename", "ProductName", "ProductVersion", "LegalCopyright"}
        region := data[idx:min(idx+0x800, len(data))]
        for _, k := range keys {
                wide := make([]byte, 0, len(k)*2)
                for i := 0; i < len(k); i++ {
                        wide = append(wide, k[i], 0)
                }
                i := bytes.Index(region, wide)
                if i >= 0 {
                        voff := i + len(wide) + 2
                        for voff%4 != 0 && voff < len(region) {
                                voff++
                        }
                        var sb []byte
                        for j := voff; j+1 < len(region); j += 2 {
                                c := region[j]
                                if c == 0 {
                                        break
                                }
                                sb = append(sb, c)
                        }
                        if len(sb) > 0 {
                                out = append(out, k+"="+string(sb))
                        }
                }
        }
        return out
}

// --------------------------------------------- crypter: payload section ---

type payloadDesc struct {
        Section    string
        Magic      uint64
        KeyMat     []byte
        IVMat      []byte
        CompSize   uint32
        DecompSize uint32
        Size       uint32
        Flags      uint32
        Chunk      uint16
        Stride     uint16
        Data       []byte
}

func findPayloadSection(data []byte, p *pe) *payloadDesc {
        for _, s := range p.secs {
                if s.VSize < 0x50 {
                        continue
                }
                d := sectionData(data, p, uint32(s.VA), 0x60)
                if len(d) < 0x54 {
                        continue
                }
                flags := binary.LittleEndian.Uint32(d[0x44:])
                chunk := binary.LittleEndian.Uint16(d[0x48:])
                stride := binary.LittleEndian.Uint16(d[0x4A:])
                size := binary.LittleEndian.Uint32(d[0x40:])
                csize := binary.LittleEndian.Uint32(d[0x38:])
                dsize := binary.LittleEndian.Uint32(d[0x3C:])
                if chunk == 0 || stride == 0 || chunk > 0x400 || stride > 0x400 {
                        continue
                }
                if flags&0x20 != 0 || flags&^uint32(0x7FFF) != 0 {
                        continue
                }
                if size == 0 || int64(size) > int64(len(data))*8 {
                        continue
                }
                if csize == 0 || csize > size || dsize <= size || dsize >= 0x2000000 {
                        continue
                }
                sec := sectionData(data, p, uint32(s.VA), s.RawSize)
                if len(sec) < 0x50 {
                        continue
                }
                return &payloadDesc{
                        Section:    s.Name,
                        Magic:      binary.LittleEndian.Uint64(d[0:8]),
                        KeyMat:     append([]byte{}, d[0x08:0x28]...),
                        IVMat:      append([]byte{}, d[0x28:0x38]...),
                        CompSize:   csize,
                        DecompSize: dsize,
                        Size:       size,
                        Flags:      flags,
                        Chunk:      chunk,
                        Stride:     stride,
                        Data:       sec,
                }
        }
        return nil
}

func deinterleave(data []byte, size uint32, chunk, stride uint16) []byte {
        out := make([]byte, 0, size)
        src := 0x50
        for uint32(len(out)) < size {
                n := uint32(chunk)
                if rem := size - uint32(len(out)); rem < n {
                        n = rem
                }
                if src+int(n) > len(data) {
                        break
                }
                out = append(out, data[src:src+int(n)]...)
                src += int(n) + int(stride)
        }
        return out[:min(len(out), int(size))]
}

// ------------------------------------------- crypter: key derivation -----

const m32 = 0xFFFFFFFF

func xorshift32(x uint32) uint32 {
        x &= m32
        x ^= (x << 13) & m32
        x ^= x >> 17
        x ^= (x << 5) & m32
        return x & m32
}

func derive32(mat []byte, seed uint32) []byte {
        out := make([]byte, 32)
        x := seed
        for i := 0; i < 8; i++ {
                x = xorshift32(x)
                for j := 0; j < 4; j++ {
                        out[i*4+j] = byte(x>>uint(8*j)) ^ mat[i*4+j]
                }
        }
        return out
}

func derive16(mat []byte, seed uint32) []byte {
        out := make([]byte, 16)
        x := seed
        for i := 0; i < 8; i++ {
                x = xorshift32(x)
        }
        for i := 0; i < 4; i++ {
                x = xorshift32(x)
                for j := 0; j < 4; j++ {
                        out[i*4+j] = byte(x>>uint(8*j)) ^ mat[i*4+j]
                }
        }
        return out
}

// findCrypterSeed recovers the per-build xorshift seed from the derive32/
// derive16 call pair inside load_pe:
//   mov edx,SEED ; mov rcx,rax|rbx ; call   ->  BA imm32 48 8B C8|CB E8
func findCrypterSeed(code []byte) (uint32, bool) {
        type hit struct {
                off  int
                seed uint32
        }
        var hits []hit
        for i := 0; i+11 < len(code); i++ {
                if code[i] == 0xBA && code[i+5] == 0x48 && code[i+6] == 0x8B &&
                        (code[i+7] == 0xC8 || code[i+7] == 0xCB) && code[i+8] == 0xE8 {
                        hits = append(hits, hit{i, binary.LittleEndian.Uint32(code[i+1:])})
                }
        }
        for i := 0; i+1 < len(hits); i++ {
                if hits[i].seed == hits[i+1].seed && hits[i+1].off-hits[i].off < 0x20 {
                        return hits[i].seed, true
                }
        }
        return 0, false
}

// --------------------------------------------- AES-256-CBC (BCrypt mode) ---

func aes256cbcDecrypt(key, iv, data []byte) []byte {
        if len(data)%16 != 0 {
                data = data[:len(data)/16*16]
        }
        blk, err := aes.NewCipher(key)
        if err != nil {
                return nil
        }
        out := make([]byte, len(data))
        cipher.NewCBCDecrypter(blk, iv).CryptBlocks(out, data)
        if len(out) >= 16 {
                pad := int(out[len(out)-1])
                if pad >= 1 && pad <= 16 {
                        ok := true
                        for _, b := range out[len(out)-pad:] {
                                if int(b) != pad {
                                        ok = false
                                        break
                                }
                        }
                        if ok {
                                out = out[:len(out)-pad]
                        }
                }
        }
        return out
}

// ---------------------------------------- LZXPRESS-Huffman (MS-XCA 2.2) ---

func xpressHuffDecode(src []byte, outSize uint32) ([]byte, error) {
        out := make([]byte, 0, outSize)
        pos := 0
        n := len(src)
        word := func(p int) uint16 {
                if p+2 <= n {
                        return binary.LittleEndian.Uint16(src[p:])
                }
                return 0
        }
        for uint32(len(out)) < outSize {
                if pos+256 > n {
                        return nil, fmt.Errorf("truncated huffman table")
                }
                decode, lengths, err := xpressTable(src[pos : pos+256])
                if err != nil {
                        return nil, err
                }
                pos += 256
                bits := uint32(word(pos))<<16 | uint32(word(pos+2))
                pos += 4
                extra := 16
                blockEnd := min(int(uint32(len(out))+65536), int(outSize))
                for len(out) < blockEnd {
                        sym := decode[bits>>17]
                        if sym < 0 {
                                return nil, fmt.Errorf("code not in table")
                        }
                        length := lengths[sym]
                        bits = (bits << uint(length)) & 0xFFFFFFFF
                        extra -= int(length)
                        if extra < 0 {
                                bits |= uint32(word(pos)) << uint(-extra)
                                extra += 16
                                pos += 2
                        }
                        if sym < 256 {
                                out = append(out, byte(sym))
                                continue
                        }
                        sym -= 256
                        mlen := int(sym & 15)
                        obits := int(sym >> 4)
                        if mlen == 15 {
                                if pos >= n {
                                        return nil, fmt.Errorf("truncated length")
                                }
                                mlen = int(src[pos])
                                pos++
                                if mlen == 255 {
                                        if pos+2 > n {
                                                return nil, fmt.Errorf("truncated length2")
                                        }
                                        mlen = int(binary.LittleEndian.Uint16(src[pos:]))
                                        pos += 2
                                        if mlen < 15 {
                                                return nil, fmt.Errorf("bad long length")
                                        }
                                        mlen -= 15
                                }
                                mlen += 15
                        }
                        mlen += 3
                        var moff int
                        if obits > 0 {
                                moff = int(bits>>uint(32-obits)) + (1 << obits)
                        } else {
                                moff = 1
                        }
                        bits = (bits << uint(obits)) & 0xFFFFFFFF
                        extra -= obits
                        if extra < 0 {
                                bits |= uint32(word(pos)) << uint(-extra)
                                extra += 16
                                pos += 2
                        }
                        if moff > len(out) {
                                return nil, fmt.Errorf("offset before start")
                        }
                        for i := 0; i < mlen && len(out) < int(outSize); i++ {
                                out = append(out, out[len(out)-moff])
                        }
                }
        }
        return out[:min(len(out), int(outSize))], nil
}

func xpressTable(table []byte) ([]int32, []int32, error) {
        lengths := make([]int32, 512)
        for i, b := range table {
                lengths[2*i] = int32(b & 0x0F)
                lengths[2*i+1] = int32(b >> 4)
        }
        decode := make([]int32, 1<<15)
        for i := range decode {
                decode[i] = -1
        }
        type sl struct {
                l int
                s int
        }
        var syms []sl
        for s, l := range lengths {
                if l > 0 {
                        syms = append(syms, sl{int(l), s})
                }
        }
        // canonical order: by length, then symbol
        for i := 1; i < len(syms); i++ {
                for j := i; j > 0; j-- {
                        if syms[j-1].l > syms[j].l || (syms[j-1].l == syms[j].l && syms[j-1].s > syms[j].s) {
                                syms[j-1], syms[j] = syms[j], syms[j-1]
                        } else {
                                break
                        }
                }
        }
        code := 0
        prevLen := 0
        for _, v := range syms {
                code <<= uint(v.l - prevLen)
                prevLen = v.l
                start := code << uint(15-v.l)
                end := (code + 1) << uint(15-v.l)
                if end > len(decode) {
                        return nil, nil, fmt.Errorf("over-subscribed table")
                }
                for k := start; k < end; k++ {
                        decode[k] = int32(v.s)
                }
                code++
        }
        if prevLen == 0 {
                return nil, nil, fmt.Errorf("empty table")
        }
        return decode, lengths, nil
}

// ---------------------------------------------------- container parsing ---

type containerHdr struct {
        Magic       uint64
        ImageBase   uint64
        SizeOfImage uint32
        EntryRVA    uint32
        HdrSize     uint32
        NumSections uint32
        ImpRVA      uint32
        ImpSize     uint32
        RelRVA      uint32
        RelSize     uint32
        TLSRVA      uint32
        TLSSize     uint32
        ExcRVA      uint32
        ExcSize     uint32
        IATRVA      uint32
        IATSize     uint32
}

type contSection struct {
        Name    string
        VA      uint32
        VSize   uint32
        Char    uint32
        DataOff uint32
        DataSize uint32
        Blob   []byte
}

func parseContainer(cont []byte) (*containerHdr, []contSection, []byte, error) {
        if len(cont) < 0x54 {
                return nil, nil, nil, fmt.Errorf("short container")
        }
        h := &containerHdr{
                Magic:       binary.LittleEndian.Uint64(cont[0:]),
                ImageBase:   binary.LittleEndian.Uint64(cont[8:]),
                SizeOfImage: binary.LittleEndian.Uint32(cont[0x10:]),
                EntryRVA:    binary.LittleEndian.Uint32(cont[0x14:]),
                HdrSize:     binary.LittleEndian.Uint32(cont[0x1C:]),
                NumSections: binary.LittleEndian.Uint32(cont[0x20:]),
                ImpRVA:      binary.LittleEndian.Uint32(cont[0x24:]),
                ImpSize:     binary.LittleEndian.Uint32(cont[0x28:]),
                RelRVA:      binary.LittleEndian.Uint32(cont[0x2C:]),
                RelSize:     binary.LittleEndian.Uint32(cont[0x30:]),
                TLSRVA:      binary.LittleEndian.Uint32(cont[0x34:]),
                TLSSize:     binary.LittleEndian.Uint32(cont[0x38:]),
                ExcRVA:      binary.LittleEndian.Uint32(cont[0x3C:]),
                ExcSize:     binary.LittleEndian.Uint32(cont[0x40:]),
                IATRVA:      binary.LittleEndian.Uint32(cont[0x44:]),
                IATSize:     binary.LittleEndian.Uint32(cont[0x48:]),
        }
        if h.ImageBase != 0x140000000 || h.NumSections == 0 || h.NumSections > 96 {
                return nil, nil, nil, fmt.Errorf("not a FunStealer container (base %#x, nsec %d)", h.ImageBase, h.NumSections)
        }
        off := 0x54
        var secs []contSection
        for i := uint32(0); i < h.NumSections; i++ {
                if off+0x1C > len(cont) {
                        return nil, nil, nil, fmt.Errorf("truncated section entries")
                }
                name := strings.TrimRight(string(cont[off:off+8]), "\x00")
                s := contSection{
                        Name:     name,
                        VA:       binary.LittleEndian.Uint32(cont[off+8:]),
                        VSize:    binary.LittleEndian.Uint32(cont[off+12:]),
                        Char:     binary.LittleEndian.Uint32(cont[off+16:]),
                        DataOff:  binary.LittleEndian.Uint32(cont[off+20:]),
                        DataSize: binary.LittleEndian.Uint32(cont[off+24:]),
                }
                if int(s.DataOff)+int(s.DataSize) <= len(cont) && s.DataSize > 0 {
                        s.Blob = cont[s.DataOff : s.DataOff+s.DataSize]
                }
                secs = append(secs, s)
                off += 0x1C
        }
        hoff := 0x54 + int(h.NumSections)*0x1C
        if hoff+int(h.HdrSize) > len(cont) {
                return nil, nil, nil, fmt.Errorf("truncated headers blob")
        }
        headers := append([]byte{}, cont[hoff:hoff+int(h.HdrSize)]...)
        return h, secs, headers, nil
}

func buildMappedPE(h *containerHdr, headers []byte, secs []contSection) []byte {
        img := make([]byte, h.SizeOfImage)
        n := min(len(headers), len(img))
        copy(img, headers[:n])
        for _, s := range secs {
                if s.VA >= h.SizeOfImage || len(s.Blob) == 0 {
                        continue
                }
                n := min(len(s.Blob), int(h.SizeOfImage)-int(s.VA))
                copy(img[s.VA:], s.Blob[:n])
        }
        // memory-dump semantics: raw pointers = VAs
        if e := int(binary.LittleEndian.Uint32(img[0x3C:])); e+24+112 < len(img) {
                optsz := int(binary.LittleEndian.Uint16(img[e+20:]))
                nsec := int(binary.LittleEndian.Uint16(img[e+6:]))
                so := e + 24 + optsz
                for i := 0; i < nsec && so+40 <= len(img); i++ {
                        o := so + i*40
                        va := binary.LittleEndian.Uint32(img[o+12:])
                        vs := binary.LittleEndian.Uint32(img[o+8:])
                        binary.LittleEndian.PutUint32(img[o+20:], va)
                        binary.LittleEndian.PutUint32(img[o+16:], (vs+0xFFF)&^uint32(0xFFF))
                }
        }
        return img
}

// ------------------------------------------- payload: .init LCG decrypt ---

type initStub struct {
        RVA       uint32
        Seed      uint32
        Mul       uint32
        Sub       uint32
        Form      string
        KeyByte   byte
        KeyRVA    uint32
        NameRVA   uint32
        Name      string
}

var initStubPat = []byte{0x48, 0x83, 0xEC, 0x28, 0x44, 0x0F, 0xB6, 0x15}

func findInitStub(img []byte, hint uint32) *initStub {
        start := -1
        if int(hint) < len(img) && bytes.HasPrefix(img[hint:], initStubPat) {
                start = int(hint)
        } else if i := bytes.Index(img, initStubPat); i >= 0 {
                start = i
        } else {
                return nil
        }
        st := &initStub{RVA: uint32(start)}
        if start+12 < len(img) && img[start+4] == 0x44 && img[start+5] == 0x0F && img[start+6] == 0xB6 && img[start+7] == 0x15 {
                d := int32(binary.LittleEndian.Uint32(img[start+8:]))
                st.KeyRVA = uint32(int64(start+12) + int64(d))
                if int(st.KeyRVA) < len(img) {
                        st.KeyByte = img[st.KeyRVA]
                }
        }
        if start+0x88 < len(img) && img[start+0x81] == 0x48 && img[start+0x82] == 0x8D && img[start+0x83] == 0x35 {
                d := int32(binary.LittleEndian.Uint32(img[start+0x84:]))
                st.NameRVA = uint32(int64(start+0x88) + int64(d))
                if int(st.NameRVA)+8 <= len(img) {
                        nm := make([]byte, 0, 6)
                        for i := 0; i < 6; i++ {
                                nm = append(nm, img[st.NameRVA+uint32(i)]^st.KeyByte)
                        }
                        st.Name = strings.TrimRight(string(nm), "\x00")
                }
        }
        body := img[start:min(start+0x140, len(img))]
        for i := 0; i+5 < len(body); i++ {
                if body[i] != 0xB9 {
                        continue
                }
                seed := binary.LittleEndian.Uint32(body[i+1:])
                for j := i + 5; j+6 < len(body); j++ {
                        if body[j] == 0x69 && body[j+1] == 0xC9 {
                                mul := binary.LittleEndian.Uint32(body[j+2:])
                                for k := j + 6; k+6 <= len(body); k++ {
                                        if body[k] == 0x81 && body[k+1] == 0xE9 {
                                                st.Seed, st.Mul, st.Sub = seed, mul, binary.LittleEndian.Uint32(body[k+2:])
                                                st.Form = "mul_minus"
                                                return st
                                        }
                                }
                        }
                        if body[j] == 0x69 && body[j+1] == 0xC1 {
                                mul := binary.LittleEndian.Uint32(body[j+2:])
                                for k := j + 6; k+7 < len(body); k++ {
                                        if body[k] == 0xB9 && body[k+5] == 0x2B && body[k+6] == 0xC8 {
                                                st.Seed, st.Mul, st.Sub = seed, mul, binary.LittleEndian.Uint32(body[k+1:])
                                                st.Form = "sub_minus"
                                                return st
                                        }
                                }
                        }
                }
        }
        return st
}

func lcgDecrypt(data []byte, seed, mul, sub uint32, form string) []byte {
        out := make([]byte, len(data))
        x := seed
        for i := 0; i < len(data); i++ {
                switch form {
                case "mul_minus":
                        x = (mul*x - sub) & m32
                default:
                        x = (sub - mul*x) & m32
                }
                out[i] = data[i] ^ byte(x>>24)
        }
        return out
}

// -------------------------------------------- payload: splitmix decoders -

const (
        fmixM1 = 0xBF58476D1CE4E5B9
        fmixM2 = 0x94D049BB133111EB
        gammaK = 0x9E3779B97F4A7C15
        phi2K  = 0x3C6EF372FE94F82A
        r9K    = 0xDAA66D2C7DDF743F
        m64    = uint64(0xFFFFFFFFFFFFFFFF)
)

func fmix3(x uint64) uint64 {
        x ^= x >> 30
        x *= fmixM1
        x ^= x >> 27
        x *= fmixM2
        return x
}

// toolkit-wide slot constant table (chain inputs = i*phi2 + C, i = 7k for
// char w = 7k+j): verified byte-exact against unicorn ground truth.
var slotLo = func() [7]uint64 {
        var a [7]uint64
        a[0], a[1] = gammaK, r9K
        a[2], a[3] = 0x1715609F7C746C69, 0x538454127B096493
        a[4] = 0x8FF34785799E5CBD
        a[5] = 0xCC623AF8783354E7 // (0x2E2AC13EF8E8D8D2 + gamma) mod 2^64
        a[6] = 0x08D12E6B76C84D11 // (0x6A99B4B1F77DD0FC + gamma) mod 2^64
        return a
}()
var slotHi = [7]uint64{phi2K, 0x78DDE6E5FD29F054, 0xB54CDA58FBBEE87E,
        0xF1BBCDCBFA53E0A8, 0x2E2AC13EF8E8D8D2, 0x6A99B4B1F77DD0FC, 0xA708A824F612C926}

func splitmixKSWord(w int, seed uint32) uint16 {
        k := w / 7
        i := uint64(uint64(7*k) * phi2K)
        lo := fmix3((i + slotLo[w%7]) ^ uint64(seed))
        hi := fmix3((i + slotHi[w%7]) ^ uint64(seed))
        lob := byte(lo ^ (lo >> 31))
        hib := byte(hi ^ (hi >> 31))
        return uint16(hib)<<8 | uint16(lob)
}

func decodeCfgString(blob []byte, seed uint32, nwords int) string {
        if nwords <= 0 || nwords > 2048 {
                nwords = 128
        }
        var sb []byte
        for w := 0; w < nwords; w++ {
                if w*2+2 > len(blob) {
                        break
                }
                bw := binary.LittleEndian.Uint16(blob[w*2:])
                dec := splitmixKSWord(w, seed) ^ bw
                if dec == 0 {
                        break
                }
                // the decoded stream is UTF-16LE with a zero high byte per char
                sb = append(sb, byte(dec))
                if dec>>8 != 0 {
                        sb = append(sb, byte(dec>>8))
                }
                if len(sb) > 1024 {
                        break
                }
        }
        return string(bytes.TrimRight(sb, "\x00"))
}

var decoderPrologue = []byte{0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10,
        0x48, 0x89, 0x74, 0x24, 0x18, 0x48, 0x89, 0x7C, 0x24, 0x20,
        0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57}

var r9Sig = func() []byte {
        b := []byte{0x49, 0xB9}
        v := uint64(r9K)
        return append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24),
                byte(v>>32), byte(v>>40), byte(v>>48), byte(v>>56))
}()

type cfgDecoder struct {
        Seed uint32
        Blob uint32
        NW   int
}

// findCfgDecoders scans the decrypted .text (offset by textBase RVA inside
// img) for the per-string splitmix decoders; seed and blob pointers are
// rip-relative RVAs resolved against the whole image (.data / .rdata).
func findCfgDecoders(img []byte, text []byte, textBase uint32) []cfgDecoder {
        var out []cfgDecoder
        for i := 0; i+len(r9Sig) < len(text); i++ {
                if !bytes.Equal(text[i:i+len(r9Sig)], r9Sig) {
                        continue
                }
                lo := i - 0x140
                if lo < 0 {
                        lo = 0
                }
                j := bytes.LastIndex(text[lo:i], decoderPrologue)
                if j < 0 {
                        continue
                }
                f := lo + j
                // mov ebx,[rip+d32] = 8B 1D (seed pointer, resolved to an RVA)
                m := bytes.Index(text[f:min(f+0x40, len(text))], []byte{0x8B, 0x1D})
                if m < 0 || f+m+6 > len(text) {
                        continue
                }
                off := f + m
                d := int32(binary.LittleEndian.Uint32(text[off+2:]))
                seedRVA := int64(textBase) + int64(off+6) + int64(d)
                if seedRVA < 0 || seedRVA+4 > int64(len(img)) {
                        continue
                }
                seed := binary.LittleEndian.Uint32(img[seedRVA:])
                // lea r15,[rip+d32] = 4C 8D 3D (blob pointer, resolved to an RVA)
                m2 := bytes.Index(text[f:min(f+0x60, len(text))], []byte{0x4C, 0x8D, 0x3D})
                if m2 < 0 || f+m2+7 > len(text) {
                        continue
                }
                off2 := f + m2
                d2 := int32(binary.LittleEndian.Uint32(text[off2+3:]))
                blobRVA := int64(textBase) + int64(off2+7) + int64(d2)
                if blobRVA < 0 || blobRVA >= int64(len(img)) {
                        continue
                }
                nw := 0
                if m3 := bytes.Index(text[f:min(f+0x400, len(text))], []byte{0x48, 0x83, 0xFF}); m3 >= 0 && f+m3+4 <= len(text) {
                        nw = int(text[f+m3+3])
                }
                out = append(out, cfgDecoder{Seed: seed, Blob: uint32(blobRVA), NW: nw})
        }
        return out
}

// ----------------------------------------------------- IOC classification -

func classifyCfg(s string) (kind, note string) {
        l := strings.ToLower(strings.TrimLeft(s, " \\"))
        switch {
        case strings.HasSuffix(l, ".fun") || strings.HasSuffix(l, ".top") || strings.HasSuffix(l, ".xyz") || strings.HasSuffix(l, ".shop"):
                return "c2_domain", "campaign C2 host (WinHTTP transport)"
        case strings.HasPrefix(s, "X-Campaign-ID"):
                return "campaign_header", "per-build campaign identifier HTTP header"
        case strings.HasPrefix(s, "Mozilla/5.0"):
                return "user_agent", "browser impersonation UA for WinHTTP exfil"
        case s == "__CFGLD_PTR":
                return "config_lander", "environment-variable handoff: the crypter publishes the config lander pointer, the payload reads it at startup"
        case strings.Contains(s, "user data") || strings.Contains(l, "yandexbrowser") || strings.Contains(l, "opera gx") ||
                strings.Contains(l, "chrome beta") || strings.Contains(l, "edge dev") || strings.Contains(l, "edge sxs") ||
                strings.Contains(l, "icedragon") || strings.Contains(l, "librewolf") || strings.Contains(l, "brave-browser"):
                return "browser_target", "Chromium-lineage browser profile path"
        case l == "msedge.exe" || l == "firefox.exe" || l == "vivaldi.exe" ||
                l == "icedragon.exe" || l == "librewolf.exe" || l == "centbrowser.exe" || l == "browser.exe":
                return "browser_target", "browser process name"
        case strings.Contains(s, "tdata") || strings.Contains(s, "Telegram"):
                return "telegram_target", "Telegram Desktop session store"
        case strings.Contains(s, "Steam") || strings.Contains(l, "config.vdf") || strings.Contains(l, "loginusers.vdf") ||
                strings.Contains(l, "installpath") || strings.Contains(l, "install directory"):
                return "steam_target", "Valve Steam session/config grab"
        case strings.Contains(l, "metamask") || strings.Contains(l, "storage.js"):
                return "wallet_target", "MetaMask extension storage"
        case strings.Contains(l, "cookies.sqlite") || strings.Contains(l, "formautofill.sqlite") || strings.Contains(l, "ls\\data.sqlite"):
                return "firefox_target", "Firefox Gecko SQLite stores"
        case strings.Contains(l, "indexeddb.leveldb") || strings.Contains(l, "chrome-extension_"):
                return "browser_target", "extension/IndexedDB leveldb scraping"
        case l == "winhttp.dll" || l == "crypt32.dll" || l == "shell32.dll":
                return "runtime_module", "runtime LoadLibrary target"
        case strings.HasPrefix(s, "--"):
                return "browser_spawn_flags", "command line used when the stealer spawns a browser instance"
        case strings.Contains(l, "programfiles"):
                return "env_var", "environment variable expansion"
        case strings.Contains(l, "software\\valve"):
                return "steam_target", "Steam registry key"
        case strings.Contains(l, "usercontextid") || strings.Contains(l, "idb"):
                return "firefox_target", "Firefox container/IndexedDB marker"
        case strings.Contains(l, "discord"):
                return "discord_target", "Discord session store"
        case strings.Contains(l, "msedge.exe"):
                return "browser_target", "browser process name"
        case strings.Contains(l, "no-first-run") || strings.Contains(l, "startup-window"):
                return "browser_spawn_flags", "command line used when the stealer spawns a browser instance"
        }
        return "config_string", ""
}

// --------------------------------------------------------------- main -----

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
                fmt.Fprintf(os.Stderr, "ops] read error: %v\n", err)
                os.Exit(1)
        }
        rep := &Report{
                Family:      family,
                ToolVersion: version,
                Sample:      filepath.Base(path),
                Size:        int64(len(data)),
        }
        sum := sha256.Sum256(data)
        rep.SHA256 = hex.EncodeToString(sum[:])

        fmt.Printf("ops] FunStealer extractor %s - static analysis (nothing is executed)\n", version)
        fmt.Printf("ops] sample: %s (%d bytes, sha256 %s...)\n", rep.Sample, len(data), rep.SHA256[:16])

        score := 0
        var components []Finding
        var artifacts []carved
        var mapped []byte
        var seed uint32

        var pePtr *pe
        if info, p, err := parsePE(data); err == nil {
                pePtr = p
                rep.PE = info
                fmt.Printf("ops] PE %s, %d sections, entry rva %#x\n", info.Arch, len(info.Sections), p.ep)
        }

        // ------------------------------ layer 0: crypter chain ---------------
        if pePtr != nil {
                if d := findPayloadSection(data, pePtr); d != nil {
                        f := Finding{Component: "crypter payload section",
                                Detail: fmt.Sprintf("section %q carries the magic-anchored descriptor: magic %#018x, %d-byte stage, chunk/stride %d/%d junk-spray, flags %#x, comp %#x -> decomp %#x", d.Section, d.Magic, d.Size, d.Chunk, d.Stride, d.Flags, d.CompSize, d.DecompSize),
                                Note:   "descriptor self-consistency reproduces the crypter's own section scan (VirtualSize>=0x50, first-qword per-build magic)"}
                        score += 2
                        components = append(components, f)

                        code := sectionData(data, pePtr, uint32(pePtr.secs[0].VA), uint32(pePtr.secs[0].RawSize))
                        var ok bool
                        seed, ok = findCrypterSeed(code)
                        if ok {
                                fmt.Printf("ops] per-build xorshift seed: %#x (hash finalizer %#x = seed^0xDEADC0DE)\n", seed, seed^0xDEADC0DE)
                        }
                        st1 := deinterleave(d.Data, d.Size, d.Chunk, d.Stride)
                        if len(st1) >= 16 {
                                key := derive32(d.KeyMat, seed)
                                iv := derive16(d.IVMat, seed)
                                dec := aes256cbcDecrypt(key, iv, st1)
                                if len(dec) >= 16 {
                                        if cont, err := xpressHuffDecode(dec[:min(int(d.CompSize), len(dec))], d.DecompSize); err == nil {
                                                score += 2
                                                f2 := Finding{Component: "crypter chain reversed",
                                                        Detail: fmt.Sprintf("junk-spray de-interleaved (%d bytes) -> xorshift32-derived AES-256-CBC (key %s, iv %s) -> LZXPRESS-Huffman decompressed to %d bytes", len(st1), hex.EncodeToString(key), hex.EncodeToString(iv), len(cont)),
                                                        Note:   "BCRYPT_BLOCK_PADDING semantics; the stage is an RtlDecompressBufferEx2 format-4 stream (MS-XCA 2.2, 64 KiB output blocks)"}
                                                if ok {
                                                        f2.Evidence = append(f2.Evidence, fmt.Sprintf("seed %#x, hash finalizer %#x (seed^0xDEADC0DE)", seed, seed^0xDEADC0DE))
                                                }
                                                components = append(components, f2)
                                                artifacts = append(artifacts, carved{buf: cont, name: "FunStealer_container.bin"})
                                                if h, secs, headers, err2 := parseContainer(cont); err2 == nil {
                                                        f3 := Finding{Component: "payload container parsed",
                                                                Detail: fmt.Sprintf("magic %#018x, ImageBase %#x, SizeOfImage %#x, EP %#x, %d sections, import dir %#x/%d, reloc %#x, TLS %#x, exception %#x", h.Magic, h.ImageBase, h.SizeOfImage, h.EntryRVA, h.NumSections, h.ImpRVA, h.ImpSize, h.RelRVA, h.TLSRVA, h.ExcRVA),
                                                                Note:   "custom pre-PE container; the crypter maps it manually, resolves the IAT with hash-resolved LoadLibraryA/GetProcAddress, wipes the import descriptors and hands control via NtContinue with a forged CONTEXT (EDR-unhooked call targets + 2 MB shadow stack)"}
                                                        for _, s := range secs {
                                                                f3.Evidence = append(f3.Evidence, fmt.Sprintf("%s VS %#x (%d bytes)", s.Name, s.VSize, len(s.Blob)))
                                                        }
                                                        score += 2
                                                        components = append(components, f3)
                                                        mapped = buildMappedPE(h, headers, secs)
                                                        artifacts = append(artifacts, carved{buf: mapped, name: "FunStealer_payload_mapped.exe"})
                                                        fmt.Printf("ops] mapped payload rebuilt: %d bytes\n", len(mapped))
                                                }
                                        } else {
                                                fmt.Printf("ops] xpress-huff: %v\n", err)
                                        }
                                }
                        }
                }
        }

        // container handed directly (kit artifact style)
        if mapped == nil && len(data) > 0x60 {
                if h, secs, headers, err := parseContainer(data); err == nil {
                        mapped = buildMappedPE(h, headers, secs)
                        score += 2
                        components = append(components, Finding{Component: "raw container input",
                                Detail: fmt.Sprintf("container magic %#018x rebuilt to a %d-byte mapped payload", h.Magic, len(mapped)),
                                Note:   "kit artifact (pre-unpacked container) recognized directly"})
                }
        }

        // payload already an on-disk or dumped image with encrypted .text
        if mapped == nil && pePtr != nil && len(pePtr.secs) > 0 {
                text := sectionData(data, pePtr, uint32(pePtr.secs[0].VA), uint32(pePtr.secs[0].RawSize))
                textHot := len(text) > 0x10000 && entropy(text) > 7.9
                // already-decrypted dumped payload: markers or the stub itself identify
                if !textHot && len(text) > 0x10000 &&
                        (bytes.Contains(data, []byte("petition_id")) || bytes.HasPrefix(sectionData(data, pePtr, pePtr.ep, 8), initStubPat)) {
                        // normalize to a memory-layout image and run the payload layer directly
                        var soi uint32
                        if e := int(binary.LittleEndian.Uint32(data[0x3C:])); e+24+112 < len(data) {
                                soi = binary.LittleEndian.Uint32(data[e+24+56:])
                        }
                        if soi == 0 {
                                last := pePtr.secs[len(pePtr.secs)-1]
                                soi = uint32(last.VA) + last.VSize
                        }
                        if int(soi) > len(data) {
                                mapped = append([]byte{}, data...)
                                if len(mapped) < int(soi) {
                                        mapped = append(mapped, make([]byte, int(soi)-len(mapped))...)
                                }
                        } else {
                                mapped = make([]byte, soi)
                                copy(mapped, data[:soi])
                        }
                        for _, s := range pePtr.secs {
                                if s.VA >= uint64(len(mapped)) {
                                        continue
                                }
                                n := min(int(s.RawSize), len(mapped)-int(s.VA))
                                if k := len(data) - int(s.RawPtr); k < n {
                                        n = k
                                }
                                if n > 0 {
                                        copy(mapped[s.VA:], data[s.RawPtr:s.RawPtr+uint32(n)])
                                }
                        }
                        score += 1
                        components = append(components, Finding{Component: "payload image (decrypted)",
                                Detail: fmt.Sprintf("memory dump / pre-unpacked payload recognized (%d-byte image normalized to memory layout)", len(mapped)),
                                Note:   "the .text entropy is already code-like; the payload layer runs directly"})
                }
                if textHot {
                        if st := findInitStub(data, pePtr.ep); st != nil && st.Seed != 0 {
                                dec := lcgDecrypt(text, st.Seed, st.Mul, st.Sub, st.Form)
                                // normalize to a memory-layout image (raw == rva)
                                var soi uint32
                                if e := int(binary.LittleEndian.Uint32(data[0x3C:])); e+24+112 < len(data) {
                                        soi = binary.LittleEndian.Uint32(data[e+24+56:])
                                }
                                if soi == 0 {
                                        last := pePtr.secs[len(pePtr.secs)-1]
                                        soi = uint32(last.VA) + last.VSize
                                }
                                if int(soi) > len(data) {
                                        mapped = append([]byte{}, data...)
                                        if len(mapped) < int(soi) {
                                                mapped = append(mapped, make([]byte, int(soi)-len(mapped))...)
                                        }
                                } else {
                                        mapped = make([]byte, soi)
                                        copy(mapped, data[:soi])
                                }
                                for _, s := range pePtr.secs {
                                        if s.VA >= uint64(len(mapped)) {
                                                continue
                                        }
                                        n := min(int(s.RawSize), len(mapped)-int(s.VA))
                                        if k := len(data) - int(s.RawPtr); k < n {
                                                n = k
                                        }
                                        if n > 0 {
                                                copy(mapped[s.VA:], data[s.RawPtr:s.RawPtr+uint32(n)])
                                        }
                                }
                                if int(pePtr.secs[0].VA)+len(dec) <= len(mapped) {
                                        copy(mapped[pePtr.secs[0].VA:], dec)
                                }
                                score += 2
                                components = append(components, Finding{Component: "payload .init LCG decrypt (in-place image)",
                                        Detail: fmt.Sprintf("stub at rva %#x: seed %#x, mul %#x, sub %#x (%s form), key byte %#x, encoded name %q", st.RVA, st.Seed, st.Mul, st.Sub, st.Form, st.KeyByte, st.Name),
                                        Note:   "the .init stub self-locates .text by XOR-encoded name and decrypts it with a per-build LCG before jumping to the real entry; image normalized to memory layout for RVA-true analysis"})
                        }
                }
        }

        // ------------------------------ layer 1: payload analysis ------------
        if len(mapped) > 0x400 {
                var mappedPE *pe
                if info, p, err := parsePE(mapped); err == nil {
                        mappedPE = p
                        if rep.PE == nil {
                                rep.PE = info
                        }
                }
                var textBytes []byte
                var textVA uint32
                if mappedPE != nil {
                        for _, s := range mappedPE.secs {
                                if s.Name == ".text" {
                                        textVA = uint32(s.VA)
                                        textBytes = sectionData(mapped, mappedPE, uint32(s.VA), uint32(s.RawSize))
                                }
                        }
                } else if len(mapped) > 0x2000 {
                        textVA = 0x1000
                        textBytes = mapped[0x1000:min(0x240000, len(mapped))]
                }
                textEnc := len(textBytes) > 0x1000 && entropy(textBytes) > 7.9
                var textDec []byte
                if textEnc {
                        ep := binary.LittleEndian.Uint32(mapped[0x28:])
                        if st := findInitStub(mapped, ep); st != nil && st.Seed != 0 {
                                textDec = lcgDecrypt(textBytes, st.Seed, st.Mul, st.Sub, st.Form)
                                score += 2
                                components = append(components, Finding{Component: "payload .init LCG decrypt",
                                        Detail: fmt.Sprintf("stub at rva %#x: seed %#x, mul %#x, sub %#x (%s form), key byte %#x at rva %#x, XOR-encoded target %q", st.RVA, st.Seed, st.Mul, st.Sub, st.Form, st.KeyByte, st.KeyRVA, st.Name),
                                        Note:   "entry-point stub self-locates .text by XOR-encoded name (key byte in .data) and decrypts it with a per-build LCG (keystream byte = state>>24) before jumping to the real entry"})
                                artifacts = append(artifacts, carved{buf: textDec, name: "FunStealer_text_decrypted.bin"})
                                full := append([]byte{}, mapped...)
                                off := int(textVA)
                                if mappedPE != nil {
                                        off = mappedPE.rva2raw(textVA)
                                }
                                copy(full[off:off+len(textDec)], textDec)
                                mapped = full
                                artifacts = append(artifacts, carved{buf: full, name: "FunStealer_payload_full.exe"})
                        }
                } else if len(textBytes) > 0x1000 {
                        textDec = textBytes
                }

                // payload plaintext markers
                markerList := []struct{ name, val string }{
                        {"report template", "petition_id"}, {"report template", "build_id"},
                        {"report template", "hwid"}, {"report template", "_meta.json"},
                        {"crypto blob types", "ECDH_P256"}, {"crypto blob types", "ECCPUBLICBLOB"},
                        {"ntdll callouts", "NtCreateSection"}, {"ntdll callouts", "NtMapViewOfSection"},
                        {"ntdll callouts", "NtQueryInformationProcess"},
                }
                var ev []string
                for _, m := range markerList {
                        if bytes.Contains(mapped, []byte(m.val)) || bytes.Contains(mapped, utf16(m.val)) {
                                ev = append(ev, m.val)
                        }
                }
                if len(ev) >= 4 {
                        score += 2
                        components = append(components, Finding{Component: "payload plaintext markers",
                                Detail: fmt.Sprintf("%d markers observed: %s", len(ev), strings.Join(ev, ", ")),
                                Note:   "JSON exfil report ({file_count, timestamp, petition_id, build_id, hwid, module} + _meta.json sidecar), BCrypt ECDH-P256 session crypto, section-mapping self-defense"})
                }

                // config decoders (splitmix64 strings)
                if len(textDec) > 0x1000 {
                        decs := findCfgDecoders(mapped, textDec, textVA)
                        if len(decs) >= 8 {
                                score += 3
                                var io []IOC
                                seen := map[string]bool{}
                                for _, d := range decs {
                                        blob := mapped[d.Blob:min(int(d.Blob)+1024, len(mapped))]
                                        s := decodeCfgString(blob, d.Seed, d.NW)
                                        if len(s) < 3 {
                                                continue
                                        }
                                        kind, note := classifyCfg(s)
                                        key := kind + "|" + s
                                        if seen[key] {
                                                continue
                                        }
                                        seen[key] = true
                                        io = append(io, IOC{Kind: kind, Value: s, At: fmt.Sprintf("blob rva %#x (seed %#x)", d.Blob, d.Seed), Note: note})
                                }
                                f := Finding{Component: "payload config decoded",
                                        Detail: fmt.Sprintf("%d splitmix64 string decoders located and replayed statically (%d unique strings recovered)", len(decs), len(io)),
                                        Note:   "per-char keystream: two 3-step splitmix64 chains over (i*phi2 + slot-const) ^ seed, 7 chars per iteration; toolkit-wide slot constant table; all decoders share one 32-bit config seed per build"}
                                f.IOCs = io
                                components = append(components, f)
                                var cfgOut bytes.Buffer
                                for _, ioc := range io {
                                        fmt.Fprintf(&cfgOut, "%s\n", ioc.Value)
                                }
                                artifacts = append(artifacts, carved{buf: cfgOut.Bytes(), name: "FunStealer_config_strings.txt"})
                        }
                }
        }

        // masquerade layer
        if rep.PE != nil && len(rep.PE.VersionInfo) > 0 {
                score += 1
                components = append(components, Finding{Component: "masquerade VERSIONINFO",
                        Detail: strings.Join(rep.PE.VersionInfo, "; "),
                        Note:   "hardware/audio-vendor identities observed across the corpus (EKWB EKConnect.exe, Creative Sound Blaster Command, iZotope Portal)"})
        }

        rep.Components = components
        rep.Identified = score >= 3
        if rep.Identified {
                for _, f := range components {
                        fmt.Printf("ops] component: %s - %s\n", f.Component, f.Detail)
                        for _, ioc := range f.IOCs {
                                v := ioc.Value
                                if len(v) > 96 {
                                        v = v[:96] + "..."
                                }
                                fmt.Printf("ops]   %s: %s\n", ioc.Kind, v)
                        }
                }
                for _, art := range artifacts {
                        if len(art.buf) > 12<<20 {
                                fmt.Printf("ops] carve skipped for %s (too big)\n", art.name)
                                continue
                        }
                        if err := os.WriteFile(art.name, art.buf, 0o644); err == nil {
                                fmt.Printf("ops] carved %s (%d bytes)\n", art.name, len(art.buf))
                        }
                }
        } else {
                fmt.Printf("ops] no FunStealer component identified (identified:false, score %d)\n", score)
        }
        rep.Limitations = []string{
                "the per-build magic constants, xorshift/LCG seeds, hash finalizers (seed^0xDEADC0DE) and encoded-string XOR keys are randomized per build; identification relies on the stable stub geometry and descriptor self-consistency instead",
                "campaign_id/build_id/petition_id values arrive at runtime via the __CFGLD_PTR environment-variable handoff (set by the crypter) and are not present in static files",
                "the WinHTTP transport and ECDH session setup resolve APIs at runtime; the static report recovers the transport DLL name and C2 domains from the config layer",
        }

        out, _ := json.MarshalIndent(rep, "", "  ")
        outName := "FunStealer_extractor_output.json"
        if err := os.WriteFile(outName, out, 0o644); err != nil {
                fmt.Fprintf(os.Stderr, "ops] cannot write %s: %v\n", outName, err)
                os.Exit(1)
        }
        fmt.Printf("KSEXTRACT:JSONFILE:%s\n", outName)
        os.Exit(0)
}

func utf16(s string) []byte {
        out := make([]byte, 0, len(s)*2)
        for i := 0; i < len(s); i++ {
                out = append(out, s[i], 0)
        }
        return out
}
