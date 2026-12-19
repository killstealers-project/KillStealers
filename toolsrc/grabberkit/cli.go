package grabberkit

import (
        "bytes"
        "encoding/binary"
        "fmt"
)

// .NET CLI metadata parsing: the metadata root, stream directory, the
// #~ table stream (ECMA-335 row sizes), and the #US user-string heap in
// BOTH serializations seen in kit material: the csc layout (length prefix
// includes the trailing 1-byte flag) and the dnlib-processed layout (no
// flag byte). DualWalkUS scores both walks and returns the clean one.

type CLIMeta struct {
        MD      []byte            // whole metadata root slice
        Base    int               // file offset of the root
        Streams map[string][2]int // name -> {off, size} relative to root
        ResRVA  uint32            // COR20 'Resources' RVA
        ResSize uint32
}

// CLIMetadata locates and parses the CLI metadata of a .NET PE.
func CLIMetadata(pe *PEFile) (*CLIMeta, error) {
        if pe.DataDirs[14].RVA == 0 {
                return nil, fmt.Errorf("no CLR directory")
        }
        corOff, ok := pe.RVAToOff(pe.DataDirs[14].RVA)
        if !ok || corOff+24 > len(pe.Data) {
                return nil, fmt.Errorf("bad COR20 header")
        }
        metaRVA := binary.LittleEndian.Uint32(pe.Data[corOff+8:])
        metaSize := binary.LittleEndian.Uint32(pe.Data[corOff+12:])
        m := &CLIMeta{Streams: map[string][2]int{},
                ResRVA:  binary.LittleEndian.Uint32(pe.Data[corOff+24:]),
                ResSize: binary.LittleEndian.Uint32(pe.Data[corOff+28:])}
        metaOff, ok := pe.RVAToOff(metaRVA)
        if !ok || metaOff+24 > len(pe.Data) {
                return nil, fmt.Errorf("bad metadata rva")
        }
        end := metaOff + int(metaSize)
        if end > len(pe.Data) {
                end = len(pe.Data)
        }
        m.Base = metaOff
        m.MD = pe.Data[metaOff:end]
        if len(m.MD) < 24 || binary.LittleEndian.Uint32(m.MD[0:]) != 0x424A5342 {
                return nil, fmt.Errorf("bad metadata root")
        }
        verLen := int(binary.LittleEndian.Uint32(m.MD[12:]))
        p := 16 + ((verLen + 3) &^ 3)
        if p+4 > len(m.MD) {
                return nil, fmt.Errorf("truncated stream dir")
        }
        nStreams := int(binary.LittleEndian.Uint16(m.MD[p+2:]))
        q := p + 4
        for i := 0; i < nStreams && q+8 <= len(m.MD); i++ {
                off := binary.LittleEndian.Uint32(m.MD[q:])
                size := binary.LittleEndian.Uint32(m.MD[q+4:])
                q += 8
                ns := q
                for q < len(m.MD) && m.MD[q] != 0 {
                        q++
                }
                name := string(m.MD[ns:q])
                q++
                q = (q + 3) &^ 3
                m.Streams[name] = [2]int{int(off), int(size)}
        }
        return m, nil
}

// Stream returns the named stream bytes.
func (m *CLIMeta) Stream(name string) ([]byte, bool) {
        s, ok := m.Streams[name]
        if !ok || s[0] > len(m.MD) {
                return nil, false
        }
        end := s[0] + s[1]
        if end > len(m.MD) {
                end = len(m.MD)
        }
        return m.MD[s[0]:end], true
}

// StringsHeapSubstring reports whether the #Strings heap contains sub.
func (m *CLIMeta) StringsHeapSubstring(sub string) bool {
        h, ok := m.Stream("#Strings")
        return ok && bytes.Contains(h, []byte(sub))
}

// StringsHeapAll returns every null-terminated string in #Strings.
func (m *CLIMeta) StringsHeapAll() []string {
        h, ok := m.Stream("#Strings")
        if !ok {
                return nil
        }
        var out []string
        start := 1 // byte 0 is the mandatory NUL
        for i := start; i < len(h); {
                end := bytes.IndexByte(h[i:], 0)
                if end < 0 {
                        if i < len(h) {
                                out = append(out, string(h[i:]))
                        }
                        break
                }
                out = append(out, string(h[i:i+end]))
                i += end + 1
        }
        return out
}

// ---------------------------------------------------------------- #US heap --

type USString struct {
        Off  int    // heap-relative offset of the length prefix
        Text string
}

// DualWalkUS walks the #US heap in both layouts and returns the entries of
// the interpretation that consumes the heap cleanly (or, failing that, the
// one that yields more entries).
func DualWalkUS(us []byte) []USString {
        a, aOK := walkUS(us, true)  // csc: length includes trailing flag byte
        b, bOK := walkUS(us, false) // dnlib-processed: no flag byte
        switch {
        case aOK && !bOK:
                return a
        case bOK && !aOK:
                return b
        case aOK && bOK:
                if len(a) >= len(b) {
                        return a
                }
                return b
        default:
                if len(a) >= len(b) {
                        return a
                }
                return b
        }
}

func walkUS(us []byte, withFlag bool) ([]USString, bool) {
        var out []USString
        p := 1 // byte 0 is the mandatory NUL
        for p < len(us) {
                ln, hdr := compressedUint(us[p:])
                if ln <= 0 || p+hdr+ln > len(us) {
                        return out, false
                }
                data := us[p+hdr : p+hdr+ln]
                if withFlag {
                        if len(data) < 1 {
                                return out, false
                        }
                        data = data[:len(data)-1] // strip terminal flag byte
                }
                out = append(out, USString{Off: p, Text: utf16z(data)})
                p += hdr + ln
        }
        return out, p == len(us)
}

// compressedUint decodes an ECMA-335 compressed unsigned integer; returns
// (value, prefixLen, ok).
func compressedUint(b []byte) (int, int) {
        if len(b) == 0 {
                return 0, 0
        }
        if b[0]&0x80 == 0 {
                return int(b[0]), 1
        }
        if len(b) >= 2 && b[0]&0xC0 == 0x80 {
                return int(b[0]&0x3F)<<8 | int(b[1]), 2
        }
        if len(b) >= 4 {
                return int(b[0]&0x1F)<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3]), 4
        }
        return 0, 0
}

func utf16z(b []byte) string {
        // UTF-16LE decode, NUL runes stripped
        var out []rune
        for i := 0; i+1 < len(b); i += 2 {
                r := rune(binary.LittleEndian.Uint16(b[i:]))
                if r != 0 {
                        out = append(out, r)
                }
        }
        return string(out)
}

// USStringAt decodes a single #US entry at heap offset tok (with flag byte).
func USStringAt(us []byte, tok int) (string, bool) {
        if tok <= 0 || tok >= len(us) {
                return "", false
        }
        ln, hdr := compressedUint(us[tok:])
        if ln <= 1 || tok+hdr+ln > len(us) {
                if ln == 1 {
                        return "", true
                }
                return "", false
        }
        return utf16z(us[tok+hdr : tok+hdr+ln-1]), true
}

// ------------------------------------------------------------- #~ tables ---

const numTables = 0x2D

type Tables struct {
        meta     *CLIMeta
        raw      []byte
        heapSizes byte
        sidx, gidx, bidx int
        exportSz int
        rows  [numTables]int
        sizes [numTables]int
        starts [numTables]int
}

// T parses the #~ stream of m.
func (m *CLIMeta) T() (*Tables, error) {
        raw, ok := m.Stream("#~")
        if !ok || len(raw) < 24 {
                return nil, fmt.Errorf("no #~ stream")
        }
        t := &Tables{meta: m, raw: raw}
        t.heapSizes = raw[6]
        valid := binary.LittleEndian.Uint64(raw[8:])
        t.sidx, t.gidx, t.bidx = 2, 2, 2
        if t.heapSizes&1 != 0 {
                t.sidx = 4
        }
        if t.heapSizes&2 != 0 {
                t.gidx = 4
        }
        if t.heapSizes&4 != 0 {
                t.bidx = 4
        }
        p := 24
        for i := 0; i < numTables; i++ {
                if valid&(1<<uint(i)) != 0 {
                        t.rows[i] = int(binary.LittleEndian.Uint32(raw[p:]))
                        p += 4
                }
        }
        t.computeSizes()
        q := 24 + 4*countBits(valid, numTables)
        for i := 0; i < numTables; i++ {
                if t.rows[i] > 0 {
                        t.starts[i] = q
                        q += t.sizes[i] * t.rows[i]
                }
        }
        return t, nil
}

func countBits(v uint64, n int) int {
        c := 0
        for i := 0; i < n; i++ {
                if v&(1<<uint(i)) != 0 {
                        c++
                }
        }
        return c
}

func (t *Tables) rowCnt(ids ...int) int {
        mx := 0
        for _, id := range ids {
                if t.rows[id] > mx {
                        mx = t.rows[id]
                }
        }
        return mx
}

func (t *Tables) idxSz(ids ...int) int {
        if t.rowCnt(ids...) >= 0x10000 {
                return 4
        }
        return 2
}

func (t *Tables) coded(groups [][]int, bits int) int {
        mx := 0
        for _, g := range groups {
                if t.rowCnt(g...) > mx {
                        mx = t.rowCnt(g...)
                }
        }
        if mx<<uint(bits) >= 0x10000 {
                return 4
        }
        return 2
}

func (t *Tables) computeSizes() {
        sidx, gidx, bidx := t.sidx, t.gidx, t.bidx
        I := t.idxSz
        C := t.coded
        tdor := C([][]int{{0x02}, {0x01}, {0x1B}}, 2)
        rscope := C([][]int{{0x00}, {0x1A}, {0x23}, {0x01}}, 2)
        hasconst := C([][]int{{0x04}, {0x08}, {0x17}}, 2)
        hassem := C([][]int{{0x14}, {0x17}}, 1)
        mdor := C([][]int{{0x06}, {0x0A}}, 1)
        memfw := C([][]int{{0x04}, {0x06}}, 1)
        export := C([][]int{{0x26}, {0x23}, {0x27}}, 2)
        hasdeclsec := C([][]int{{0x02}, {0x06}}, 1)
        hasfmarshal := C([][]int{{0x04}, {0x08}}, 1)
        hasCAttr := C([][]int{
                {0x06, 0x04, 0x01, 0x02}, {0x08, 0x09, 0x0A, 0x00},
                {0x0E, 0x11, 0x14, 0x16}, {0x17, 0x18, 0x19, 0x1A},
                {0x1B, 0x1C, 0x1D, 0x1E}, {0x1F, 0x22, 0x23, 0x26},
                {0x27, 0x28, 0x29, 0x2A}, {0x2B},
        }, 5)

        sz := func(id, n int) { t.sizes[id] = n }
        sz(0x00, 2+sidx+3*gidx)                    // Module: Generation + Name + Mvid + EncId + EncBaseId
        sz(0x01, rscope+sidx+sidx)                 // TypeRef: ResolutionScope + Name + Namespace
        sz(0x02, 4+sidx+sidx+tdor+I(0x04)+I(0x06)) // TypeDef: Flags + Name + Namespace + Extends + FieldList + MethodList
        sz(0x03, I(0x04))                          // FieldPtr: Field
        sz(0x04, 2+sidx+bidx)                      // Field: Flags + Name + Signature
        sz(0x05, I(0x06))                          // MethodPtr: MethodDef
        sz(0x06, 4+2+2+sidx+bidx+I(0x08))          // MethodDef: RVA + ImplFlags + Flags + Name + Sig + ParamList
        sz(0x07, I(0x08))                          // ParamPtr: Param
        sz(0x08, 2+2+sidx)                         // Param: Flags + Sequence + Name
        sz(0x09, I(0x02)+tdor)                     // InterfaceImpl: Class + Interface
        sz(0x0A, tdor+sidx+bidx)                   // MemberRef: Class + Name + Signature
        sz(0x0B, 2+hasconst+bidx)                  // Constant: Type + Padding + Parent + Value
        sz(0x0C, hasCAttr+2+bidx)                  // CustomAttribute: Parent + Type + Value
        sz(0x0D, hasfmarshal+bidx)                 // FieldMarshal: Parent + NativeType
        sz(0x0E, 2+hasdeclsec+bidx)                // DeclSecurity: Action + Parent + PermissionSet
        sz(0x0F, 2+4+I(0x02))                      // ClassLayout: PackingSize + ClassSize + Parent
        sz(0x10, 4+I(0x04))                        // FieldLayout: Offset + Field
        sz(0x11, bidx)                             // StandAloneSig: Signature
        sz(0x12, I(0x02)+I(0x14))                  // EventMap: Parent + EventList
        sz(0x13, I(0x14))                          // EventPtr: Event
        sz(0x14, 2+sidx+tdor)                      // Event: EventFlags + Name + EventType
        sz(0x15, I(0x02)+I(0x17))                  // PropertyMap: Parent + PropertyList
        sz(0x16, I(0x17))                          // PropertyPtr: Property
        sz(0x17, 2+sidx+bidx)                      // Property: Flags + Name + Type
        sz(0x18, 2+I(0x06)+hassem)                 // MethodSemantics: Semantics + Method + Association
        sz(0x19, I(0x02)+mdor+mdor)                // MethodImpl: Class + MethodBody + MethodDeclaration
        sz(0x1A, sidx)                             // ModuleRef: Name
        sz(0x1B, bidx)                             // TypeSpec: Signature
        sz(0x1C, 2+memfw+sidx+I(0x1A))             // ImplMap: MappingFlags + MemberForwarded + ImportName + ImportScope
        sz(0x1D, 4+I(0x04))                        // FieldRva: RVA + Field
        sz(0x1E, 4)                                // ENCLog
        sz(0x1F, 4)                                // ENCMap
        sz(0x20, 4+2+2+2+2+4+bidx+sidx+sidx)       // Assembly
        sz(0x21, 4)                                // AssemblyProcessor
        sz(0x22, 4+4+4)                            // AssemblyOS
        sz(0x23, 2+2+2+2+4+bidx+sidx+sidx+bidx)    // AssemblyRef
        sz(0x24, 4+I(0x23))                        // AssemblyRefProcessor
        sz(0x25, 4+4+4+I(0x23))                    // AssemblyRefOS
        sz(0x26, 4+bidx+sidx)                      // File: Flags + Name + HashValue
        sz(0x27, 4+4+sidx+sidx+export)             // ExportedType
        sz(0x28, 4+4+sidx+export)                  // ManifestResource: Offset + Flags + Name + Implementation
        t.exportSz = export
        sz(0x29, I(0x02)+I(0x02))                  // NestedClass: NestedClass + EnclosingClass
        sz(0x2A, 2+2+memfw+sidx)                   // GenericParam: Number + Flags + Owner + Name
        sz(0x2B, mdor+bidx)                        // MethodSpec: Method + Instantiation
        sz(0x2C, I(0x2A)+tdor)                     // GenericParamConstraint: Owner + Constraint
}

// RowData exposes one raw row of a metadata table (v0.3.5: extractors walk
// the FieldRVA table 0x1D to find mapped static arrays). rid is 1-based.
func (t *Tables) RowData(id, rid int) []byte {
        return t.rowData(id, rid)
}

// Rows exposes the row count of a metadata table.
func (t *Tables) Rows(id int) int {
        if id < 0 || id >= numTables {
                return 0
        }
        return t.rows[id]
}

func (t *Tables) rowData(id, rid int) []byte {
        if rid <= 0 || rid > t.rows[id] {
                return nil
        }
        off := t.starts[id] + (rid-1)*t.sizes[id]
        if off+t.sizes[id] > len(t.raw) {
                return nil
        }
        return t.raw[off : off+t.sizes[id]]
}

// Str resolves a #Strings heap index.
func (t *Tables) Str(idx int) string {
        heap, ok := t.meta.Stream("#Strings")
        if !ok || idx < 0 || idx >= len(heap) {
                return ""
        }
        end := bytes.IndexByte(heap[idx:], 0)
        if end < 0 {
                return string(heap[idx:])
        }
        return string(heap[idx : idx+end])
}

// BlobAt resolves a #Blob heap index.
func (t *Tables) BlobAt(idx int) []byte {
        heap, ok := t.meta.Stream("#Blob")
        if !ok || idx >= len(heap) {
                return nil
        }
        p := idx
        first := heap[p]
        var ln int
        switch {
        case first&0x80 == 0:
                ln = int(first)
                p++
        case first&0xC0 == 0x80:
                if p+1 >= len(heap) {
                        return nil
                }
                ln = int(first&0x3F)<<8 | int(heap[p+1])
                p += 2
        default:
                if p+3 >= len(heap) {
                        return nil
                }
                ln = int(first&0x1F)<<24 | int(heap[p+1])<<16 | int(heap[p+2])<<8 | int(heap[p+3])
                p += 4
        }
        if p+ln > len(heap) {
                return nil
        }
        return heap[p : p+ln]
}

// u16or32 reads a heap/table index of the given byte size.
func u16or32(sz int, b []byte) uint32 {
        if sz == 4 {
                return binary.LittleEndian.Uint32(b)
        }
        return uint32(binary.LittleEndian.Uint16(b))
}

// TypeDefName returns the name of TypeDef row rid (namespaced, dotted).
func (t *Tables) TypeDefName(rid int) string {
        r := t.rowData(0x02, rid)
        if r == nil {
                return ""
        }
        name := t.Str(int(u16or32(t.sidx, r[4:4+t.sidx])))
        ns := t.Str(int(u16or32(t.sidx, r[4+t.sidx:4+2*t.sidx])))
        if ns != "" {
                return ns + "." + name
        }
        return name
}

// TypeDefs lists all full type names.
func (t *Tables) TypeDefs() []string {
        var out []string
        for i := 1; i <= t.rows[0x02]; i++ {
                if n := t.TypeDefName(i); n != "" {
                        out = append(out, n)
                }
        }
        return out
}

// ManifestResourceRow is a row of the 0x28 table.
type ManifestResourceRow struct {
        Name   string
        Offset uint32
        Flags  uint32
        Impl   uint32 // raw coded value
}

// ManifestResources lists the 0x28 table (standalone resources have
// Impl&0 == 0 (nil)).
func (t *Tables) ManifestResources() []ManifestResourceRow {
        var out []ManifestResourceRow
        for i := 1; i <= t.rows[0x28]; i++ {
                r := t.rowData(0x28, i)
                if r == nil {
                        continue
                }
                impl := uint32(0)
                if len(r) >= 8+t.sidx+t.exportSz {
                        impl = u16or32(t.exportSz, r[8+t.sidx:8+t.sidx+t.exportSz])
                }
                out = append(out, ManifestResourceRow{
                        Offset: binary.LittleEndian.Uint32(r[0:]),
                        Name:   t.Str(int(u16or32(t.sidx, r[4:4+t.sidx]))),
                        Flags:  binary.LittleEndian.Uint32(r[4+t.sidx:]),
                        Impl:   impl,
                })
        }
        return out
}

// ManagedResourceBlob returns the standalone managed resource bytes of
// name (COR20 Resources data dir + manifest offset). pe is needed to map
// the RVA; t must come from the same metadata.
func (t *Tables) ManagedResourceBlob(pe *PEFile, name string) []byte {
        for _, r := range t.ManifestResources() {
                if r.Name != name || r.Impl&0x3 != 0 {
                        continue
                }
                off, ok := pe.RVAToOff(t.meta.ResRVA + r.Offset)
                if !ok {
                        return nil
                }
                // resource blob = [4-byte length][data]
                if off+4 > len(pe.Data) {
                        return nil
                }
                n := int(binary.LittleEndian.Uint32(pe.Data[off:]))
                if off+4+n > len(pe.Data) {
                        return pe.Data[off+4:]
                }
                return pe.Data[off+4 : off+4+n]
        }
        return nil
}
