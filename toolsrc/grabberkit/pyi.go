package grabberkit

// PyInstaller static reader: CArchive cookie/TOC, PYZ archives and a
// layout-independent marshal string scanner for pyc constants (the
// config storage of most Python-kit stubs).

import (
        "bytes"
        "compress/zlib"
        "encoding/binary"
        "io"
)

var pyiMagics = [][]byte{
        {'M', 'E', 'I', 014, 013, 012, 013, 016},
}

// PyEntry is one CArchive/PYZ TOC entry.
type PyEntry struct {
        Type     byte // 's','m','M','z','b','d','x','Z','p','B'...
        Name     string
        Pos      int // relative to archive start (CArchive) / PYZ data (PYZ)
        CmprLen  int
        UncmprLen int
        Flag     byte // 1 = zlib
        CookieVer int
}

// CArchive parses the PyInstaller CArchive of an EXE file (returns nil
// when not PyInstaller). Supports the classic 24-byte and the newer
// cookies (magic + '!').
func CArchive(data []byte) (start int, entries []PyEntry, pyver int) {
        var cookiePos int = -1
        for _, magic := range pyiMagics {
                // cookie lives within the last 128 bytes
                lo := len(data) - 128
                if lo < 0 {
                        lo = 0
                }
                if i := bytes.LastIndex(data[lo:], magic); i >= 0 {
                        cookiePos = lo + i
                }
        }
        if cookiePos < 0 || cookiePos+24 > len(data) {
                return 0, nil, 0
        }
        // cookie: magic(8) pkgLen(4) toc(4) tocLen(4) pyvers(4), all BE
        pkgLen := int(binary.BigEndian.Uint32(data[cookiePos+8:]))
        toc := int(binary.BigEndian.Uint32(data[cookiePos+12:]))
        tocLen := int(binary.BigEndian.Uint32(data[cookiePos+16:]))
        pyver = int(binary.BigEndian.Uint32(data[cookiePos+20:]))
        if pkgLen <= 0 || pkgLen > len(data) {
                return 0, nil, 0
        }
        cookieLen := 24
        start = cookiePos + cookieLen - pkgLen
        if start < 0 {
                return 0, nil, 0
        }
        tocAbs := start + toc
        if tocAbs < 0 || tocAbs+tocLen > len(data) {
                return 0, nil, 0
        }
        p := tocAbs
        for p+18 <= tocAbs+tocLen {
                entryLen := int(binary.BigEndian.Uint32(data[p:]))
                if entryLen < 18 || p+entryLen > tocAbs+tocLen {
                        break
                }
                e := PyEntry{
                        Pos:        int(binary.BigEndian.Uint32(data[p+4:])),
                        CmprLen:    int(binary.BigEndian.Uint32(data[p+8:])),
                        UncmprLen:  int(binary.BigEndian.Uint32(data[p+12:])),
                        Flag:       data[p+16],
                        Type:       data[p+17],
                        Name:       string(bytes.TrimRight(data[p+18:p+entryLen], "\x00")),
                        CookieVer: pyver,
                }
                entries = append(entries, e)
                p += entryLen
        }
        return start, entries, pyver
}

// EntryData inflates the entry's payload (data = whole file).
func EntryData(data []byte, start int, e PyEntry) ([]byte, bool) {
        off := start + e.Pos
        if off < 0 || off+e.CmprLen > len(data) {
                return nil, false
        }
        raw := data[off : off+e.CmprLen]
        if e.Flag == 1 {
                zr, err := zlib.NewReader(bytes.NewReader(raw))
                if err != nil {
                        return raw, true // uncompressed fallback
                }
                defer zr.Close()
                out, err := io.ReadAll(zr)
                if err != nil && len(out) == 0 {
                        return nil, false
                }
                return out, true
        }
        return raw, true
}

// PYZHeader splits a PYZ blob into its marshalled TOC offset.
type PYZInfo struct {
        TOCOff int
        Magic  []byte
}

// ParsePYZ parses the PYZ header (magic 'PYZ\x00').
func ParsePYZ(pyz []byte) *PYZInfo {
        if len(pyz) < 12 || !bytes.HasPrefix(pyz, []byte("PYZ\x00")) {
                return nil
        }
        return &PYZInfo{
                Magic:  pyz[4:8],
                TOCOff: int(binary.BigEndian.Uint32(pyz[8:12])),
        }
}

// PYZEntries parses the marshalled PYZ TOC (list of tuples:
// (moduleType, name, position, length) in older; (name, (type, pos, len))
// variants exist — the tolerant parser handles both shapes).
func PYZEntries(pyz []byte) []PyEntry {
        info := ParsePYZ(pyz)
        if info == nil {
                return nil
        }
        obj, n := MLoad(pyz[info.TOCOff:], 0)
        if n <= 0 {
                return nil
        }
        list, ok := obj.(MList)
        if !ok {
                return nil
        }
        var out []PyEntry
        for _, it := range list.Items {
                var name string
                var typ byte = 'm'
                var pos, length int
                switch t := it.(type) {
                case MTuple:
                        if len(t.Items) >= 4 {
                                if s, ok := t.Items[1].(MStr); ok {
                                        name = string(s)
                                }
                                if b, ok := t.Items[0].(MInt); ok {
                                        typ = byte(b)
                                }
                                if p, ok := t.Items[2].(MInt); ok {
                                        pos = int(p)
                                }
                                if l, ok := t.Items[3].(MInt); ok {
                                        length = int(l)
                                }
                        }
                case MList:
                        if len(t.Items) >= 2 {
                                if s, ok := t.Items[0].(MStr); ok {
                                        name = string(s)
                                }
                                if inner, ok := t.Items[1].(MTuple); ok && len(inner.Items) >= 3 {
                                        if b, ok := inner.Items[0].(MInt); ok {
                                                typ = byte(b)
                                        }
                                        if p, ok := inner.Items[1].(MInt); ok {
                                                pos = int(p)
                                        }
                                        if l, ok := inner.Items[2].(MInt); ok {
                                                length = int(l)
                                        }
                                }
                        }
                }
                if name != "" && length > 0 && pos+12 < len(pyz) {
                        out = append(out, PyEntry{
                                Type: typ, Name: name, Pos: pos,
                                CmprLen: length, Flag: 1, CookieVer: 0,
                        })
                }
        }
        return out
}

// PYZModuleData inflates one PYZ module payload.
func PYZModuleData(pyz []byte, e PyEntry) []byte {
        off := 12 + e.Pos // data area begins after the 12-byte PYZ header
        if off+e.CmprLen > len(pyz) {
                off = e.Pos // some variants are already header-relative
                if off+e.CmprLen > len(pyz) {
                        return nil
                }
        }
        raw := pyz[off : off+e.CmprLen]
        zr, err := zlib.NewReader(bytes.NewReader(raw))
        if err != nil {
                return nil
        }
        defer zr.Close()
        out, _ := io.ReadAll(zr)
        return out
}

// -------------------------------------------------------- marshal scanner --

// MarshalStringsFast extracts every length-prefixed marshal string from a
// marshalled code object (pyc body or module blob) without needing exact
// version layout knowledge. Robust against 3.4-3.13 layout changes.
func MarshalStringsFast(m []byte) []string {
        var out []string
        // v1.1.0 hot-path bound (shared by every PyInstaller-kit extractor):
        // on non-marshal blobs (bundled Qt/crypto DLLs) 4-byte-length candidates
        // at density ~2% once advanced the scan by a single byte while each
        // verification scanned up to 4MB - O(n x 4M), 80+s for a 116MB inflate
        // on an off-family build. The per-call verification budget caps total
        // scanned candidate bytes at 8x the buffer (min 1MB), which real pyc
        // constant tables never approach; adversarial blobs are cut off and
        // return whatever was collected so far.
        budget := 8 * len(m)
        if budget < 1<<20 {
                budget = 1 << 20
        }
        for i := 0; i+2 < len(m); {
                c := m[i]
                switch c {
                case 'z', 'Z': // short ascii (1-byte len)
                        l := int(m[i+1])
                        if l >= 1 && i+2+l <= len(m) {
                                if budget-l < 0 {
                                        return out
                                }
                                if printableASCII(m[i+2:i+2+l]) {
                                        out = append(out, string(m[i+2:i+2+l]))
                                        i += 2 + l
                                        continue
                                }
                                budget -= l
                        }
                case 'a', 'A', 's', 't', 'u': // 4-byte len
                        if i+5 <= len(m) {
                                l := int(binary.LittleEndian.Uint32(m[i+1:]))
                                if l >= 1 && l < 1<<22 && i+5+l <= len(m) {
                                        if budget-l < 0 {
                                                return out
                                        }
                                        if printableASCII(m[i+5:i+5+l]) {
                                                out = append(out, decodeMarshalString(c, m[i+5:i+5+l]))
                                                i += 5 + l
                                                continue
                                        }
                                        budget -= l
                                }
                        }
                }
                i++
        }
        return out
}

func decodeMarshalString(kind byte, b []byte) string {
        if kind == 'u' {
                // UTF-16LE-ish: strip NULs
                var o []byte
                for j := 0; j < len(b); j++ {
                        if b[j] != 0 && b[j] >= 0x20 && b[j] < 0x7f {
                                o = append(o, b[j])
                        } else if b[j] != 0 {
                                return printableLoose(b)
                        }
                }
                return string(o)
        }
        return printableLoose(b)
}

func printableASCII(b []byte) bool {
        n := 0 // printable bytes seen so far
        for j := 0; j < len(b); j++ {
                if b[j] >= 0x20 && b[j] < 0x7f {
                        n++
                } else if (j+1-n)*10 > len(b) {
                        // exact early exit: bad*10 already exceeds len, and bad
                        // only grows - the final threshold n*10 >= len*9 (i.e.
                        // bad*10 <= len) can no longer be met.
                        return false
                }
        }
        return n*10 >= len(b)*9
}

func printableLoose(b []byte) string {
        var o []byte
        for _, c := range b {
                if c >= 0x20 && c < 0x7f {
                        o = append(o, c)
                }
        }
        return string(o)
}

// ------------------------------------------------- full marshal reader ----
// Minimal marshal object model for structured TOC reads.

type MInt int
type MStr string
type MTuple struct{ Items []interface{} }
type MList struct{ Items []interface{} }

// MLoad parses one marshal object from data; returns (object, consumed).
func MLoad(m []byte, depth int) (interface{}, int) {
        if depth > 16 || len(m) < 1 {
                return nil, 0
        }
        c := m[0]
        rest := m[1:]
        take := func(n int) ([]byte, bool) {
                if len(rest) >= n {
                        return rest[:n], true
                }
                return nil, false
        }
        switch c {
        case '0', 'N':
                return nil, 1
        case 'T':
                return MInt(1), 1
        case 'F':
                return MInt(0), 1
        case '.':
                return nil, 1
        case 'i':
                b, ok := take(4)
                if !ok {
                        return nil, 0
                }
                return MInt(int32(binary.LittleEndian.Uint32(b))), 5
        case 'g':
                if _, ok := take(8); ok {
                        return MInt(0), 9
                }
        case 'r': // ref
                if _, ok := take(4); ok {
                        return nil, 5
                }
        case 'z', 'Z':
                if len(rest) >= 1 {
                        l := int(rest[0])
                        if l >= 0 && 1+l <= len(rest) {
                                return MStr(rest[1 : 1+l]), 2 + l
                        }
                }
        case 'a', 'A', 's', 't', 'u':
                if len(rest) >= 4 {
                        l := int(binary.LittleEndian.Uint32(rest))
                        if l >= 0 && 4+l <= len(rest) {
                                return MStr(decodeMarshalString(c, rest[4:4+l])), 5 + l
                        }
                }
        case ')':
                if len(rest) >= 1 {
                        n := int(rest[0])
                        items, p := mloadSeq(rest[1:], n, depth)
                        if items != nil || p > 0 {
                                return MTuple{Items: items}, 2 + p
                        }
                }
        case '(', '[':
                if len(rest) >= 4 {
                        n := int(binary.LittleEndian.Uint32(rest))
                        items, p := mloadSeq(rest[4:], n, depth)
                        if items != nil || p > 0 {
                                return MTuple{Items: items}, 5 + p
                        }
                }
        case 'c':
                // code object: skip fixed ints then objects — not needed for TOCs;
                // treat as opaque (return consumed 0 so callers stop cleanly)
                return nil, 0
        }
        return nil, 0
}

func mloadSeq(m []byte, n int, depth int) ([]interface{}, int) {
        items := make([]interface{}, 0, n)
        p := 0
        for i := 0; i < n; i++ {
                obj, used := MLoad(m[p:], depth+1)
                if used <= 0 {
                        // tolerate dict-style NULL terminators etc.
                        if p < len(m) && m[p] == '0' {
                                p++
                                continue
                        }
                        break
                }
                items = append(items, obj)
                p += used
        }
        return items, p
}

