package grabberkit

import (
        "bytes"
        "encoding/binary"
        "errors"
)

// PE parsing: sections, data directories, overlay, and enough of the
// resource directory to pull RCDATA blobs (the common native-kit config
// store). Ported from the v0.2.0 unixextractor parser, generalized.

type PEFile struct {
        Data          []byte
        ImageBase    uint64
        IsPE32Plus   bool
        Sections     []PESection
        DataDirs     [16]DataDir
        ResourceDir  []byte // resource tree bytes (mapped)
        OverlayOff   int64  // first byte after the last section's raw data
        OverlaySize  int64
}

type PESection struct {
        Name         string
        VirtualSize  uint32
        VirtualAddr  uint32
        RawSize      uint32
        RawPtr       uint32
        Characteris  uint32
}

type DataDir struct {
        RVA  uint32
        Size uint32
}

var ErrNotPE = errors.New("not a PE file (MZ/PE headers missing)")

// NewPEFile parses the DOS+NT headers and section table of data.
func NewPEFile(data []byte) (*PEFile, error) {
        if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
                return nil, ErrNotPE
        }
        peOff := int(binary.LittleEndian.Uint32(data[0x3c:]))
        if peOff+24 > len(data) || string(data[peOff:peOff+4]) != "PE\x00\x00" {
                return nil, ErrNotPE
        }
        f := &PEFile{Data: data}
        machine := binary.LittleEndian.Uint16(data[peOff+4:])
        if machine == 0x8664 || machine == 0xaa64 {
                f.IsPE32Plus = true
        }
        // optional header
        optOff := peOff + 24
        if optOff+64 > len(data) {
                return nil, ErrNotPE
        }
        magic := binary.LittleEndian.Uint16(data[optOff:])
        if magic != 0x10b && magic != 0x20b {
                return nil, ErrNotPE
        }
        f.IsPE32Plus = magic == 0x20b
        ddOff := optOff
        if f.IsPE32Plus {
                ddOff += 112
        } else {
                ddOff += 96
        }
        if ddOff+128 <= len(data) {
                for i := 0; i < 16; i++ {
                        f.DataDirs[i] = DataDir{
                                RVA:  binary.LittleEndian.Uint32(data[ddOff+i*8:]),
                                Size: binary.LittleEndian.Uint32(data[ddOff+i*8+4:]),
                        }
                }
        }
        if f.IsPE32Plus {
                f.ImageBase = binary.LittleEndian.Uint64(data[optOff+24:])
        } else {
                f.ImageBase = uint64(binary.LittleEndian.Uint32(data[optOff+28:]))
        }
        // sections
        numSec := int(binary.LittleEndian.Uint16(data[peOff+6:]))
        optSize := int(binary.LittleEndian.Uint16(data[peOff+20:]))
        secOff := peOff + 24 + optSize
        end := int64(0)
        for i := 0; i < numSec; i++ {
                so := secOff + i*40
                if so+40 > len(data) {
                        break
                }
                name := string(bytes.TrimRight(data[so:so+8], "\x00"))
                s := PESection{
                        Name:        name,
                        VirtualSize: binary.LittleEndian.Uint32(data[so+8:]),
                        VirtualAddr: binary.LittleEndian.Uint32(data[so+12:]),
                        RawSize:     binary.LittleEndian.Uint32(data[so+16:]),
                        RawPtr:      binary.LittleEndian.Uint32(data[so+20:]),
                        Characteris: binary.LittleEndian.Uint32(data[so+36:]),
                }
                f.Sections = append(f.Sections, s)
                if s.RawPtr > 0 && int64(s.RawPtr)+int64(s.RawSize) > end && int64(s.RawPtr)+int64(s.RawSize) <= int64(len(data)) {
                        end = int64(s.RawPtr) + int64(s.RawSize)
                }
        }
        f.OverlayOff = end
        f.OverlaySize = int64(len(data)) - end
        // map the resource tree bytes if present (data dir index 2)
        if r := f.DataDirs[2]; r.RVA != 0 {
                if off, ok := f.RVAToOff(r.RVA); ok && int64(off)+int64(r.Size) <= int64(len(data)) {
                        f.ResourceDir = data[off : off+int(r.Size)]
                } else if off, ok := f.RVAToOff(r.RVA); ok {
                        f.ResourceDir = data[off:]
                }
        }
        return f, nil
}

// RVAToOff translates an RVA into a file offset.
func (f *PEFile) RVAToOff(rva uint32) (int, bool) {
        for _, s := range f.Sections {
                if rva >= s.VirtualAddr && rva < s.VirtualAddr+s.VirtualSize {
                        off := int(s.RawPtr) + int(rva-s.VirtualAddr)
                        if off < len(f.Data) {
                                return off, true
                        }
                }
        }
        return 0, false
}

// IsDotNet reports whether the PE carries a CLR header.
func (f *PEFile) IsDotNet() bool {
        return f.DataDirs[14].RVA != 0
}

// Section returns the section with the given name (prefix-trimmed).
func (f *PEFile) Section(name string) (PESection, bool) {
        for _, s := range f.Sections {
                if s.Name == name {
                        return s, true
                }
        }
        return PESection{}, false
}

// RCDATABlobs walks the resource tree and returns every named/ID RCDATA
// blob as {idOrName, fileOffset, size}.
type RCDataBlob struct {
        ID    string
        Off   int
        Size  int
}

// RCDATA extracts all top-level resource blobs (typical kit pattern: a
// single RCDATA entry holding the stub or config).
func (f *PEFile) RCDATA() []RCDataBlob {
        var out []RCDataBlob
        if len(f.ResourceDir) == 0 {
                return nil
        }
        var walk func(dirOff int, level int, path string)
        walk = func(dirOff, level int, path string) {
                if dirOff+16 > len(f.ResourceDir) {
                        return
                }
                named := binary.LittleEndian.Uint16(f.ResourceDir[dirOff+12:])
                ided := binary.LittleEndian.Uint16(f.ResourceDir[dirOff+14:])
                for i := 0; i < int(named+ided); i++ {
                        e := dirOff + 16 + i*8
                        if e+8 > len(f.ResourceDir) {
                                return
                        }
                        nameOff := binary.LittleEndian.Uint32(f.ResourceDir[e:])
                        dataOff := binary.LittleEndian.Uint32(f.ResourceDir[e+4:])
                        var id string
                        if nameOff&0x80000000 != 0 && level != 2 { // NAME_IS_STRING, leaf entries use ID
                                s := int(nameOff & 0x7fffffff)
                                if s+2 <= len(f.ResourceDir) {
                                        l := int(binary.LittleEndian.Uint16(f.ResourceDir[s:]))
                                        id = string(f.ResourceDir[s+2 : s+2+l*2 : s+2+l*2])
                                }
                        } else {
                                id = itoa(int(nameOff & 0x7fffffff))
                        }
                        if dataOff&0x80000000 != 0 {
                                walk(int(dataOff&0x7fffffff), level+1, path+"/"+id)
                        } else if level == 2 {
                                d := int(dataOff)
                                if d+16 <= len(f.ResourceDir) {
                                        rva := binary.LittleEndian.Uint32(f.ResourceDir[d:])
                                        sz := int(binary.LittleEndian.Uint32(f.ResourceDir[d+4:]))
                                        if off, ok := f.RVAToOff(rva); ok && off+sz <= len(f.Data) {
                                                out = append(out, RCDataBlob{ID: path + "/" + id, Off: off, Size: sz})
                                        }
                                }
                        }
                }
        }
        walk(0, 0, "")
        return out
}

func itoa(n int) string {
        if n == 0 {
                return "0"
        }
        var b [12]byte
        i := len(b)
        for n > 0 {
                i--
                b[i] = byte('0' + n%10)
                n /= 10
        }
        return string(b[i:])
}
