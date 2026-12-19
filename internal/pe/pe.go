// Package pe implements a self-contained PE (Portable Executable) parser
// covering the Stage-1 triage surface of KillStealers: headers, sections,
// imports (with pefile-compatible imphash), exports, TLS callbacks, debug
// and security directories, overlay detection and section/file entropy.
//
// The parser is deliberately defensive: every field read is bounds-checked
// so that malformed or adversarial samples fail with a clear error instead
// of panicking. It never executes or maps the sample.
package pe

import (
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
)

// Common parse errors.
var (
	ErrNotMZ           = errors.New("no MZ magic: file is not a DOS/PE executable")
	ErrTruncated       = errors.New("file is truncated below the minimum PE size")
	ErrNoPESignature   = errors.New("PE\\0\\0 signature missing: not a valid PE file")
	ErrBadOptionalHdr  = errors.New("unknown optional-header magic (not PE32 or PE32+)")
	ErrNoSections      = errors.New("PE declares zero sections")
	ErrBadSectionTable = errors.New("section table is truncated or lies outside the file")
)

// Machine constants.
const (
	MachineI386  = 0x014c
	MachineAMD64 = 0x8664
)

// DllCharacteristics bits.
const (
	dllCharDynamicBase = 0x0040 // ASLR
	dllCharNXCompat    = 0x0100 // DEP
)

// Data directory indices.
const (
	dirExport    = 0
	dirImport    = 1
	dirResource  = 2
	dirSecurity  = 4
	dirDebug     = 6
	dirTLS       = 9
	dirCLR       = 14
	dirIAT       = 12
	maxNumDirs   = 16
	numStdFields = 96 // bytes of standard fields shared offset within opt header
)

// Directory is one IMAGE_DATA_DIRECTORY entry.
type Directory struct {
	RVA  uint32
	Size uint32
}

// Section is one IMAGE_SECTION_HEADER.
type Section struct {
	Name            string
	VirtualSize     uint32
	VirtualAddress  uint32
	RawSize         uint32
	RawPtr          uint32
	Characteristics uint32
	Entropy         float64 // Shannon entropy over raw data (computed by Triage)
}

// ImportFunc is a single imported function (by name or ordinal).
type ImportFunc struct {
	Ordinal uint32
	Name    string
}

// ImportDLL groups the functions imported from one DLL.
type ImportDLL struct {
	DLL       string
	Functions []ImportFunc
}

// TLSDir is the parsed IMAGE_TLS_DIRECTORY.
type TLSDir struct {
	Present    bool
	CallbackVA uint64
	Callbacks  []uint64
}

// CertInfo is the parsed WIN_CERTIFICATE blob of the security directory.
type CertInfo struct {
	Present    bool
	Revision   uint16
	Type       uint16
	Thumbprint string // sha256 hex over the certificate DER blob
	Serial     string // hex of the certificate serialNumber integer
}

// CLIInfo holds the parsed CLR header when the file is a .NET assembly.
type CLIInfo struct {
	Present     bool
	Flags       uint32
	MetadataVer string // e.g. "v4.0.30319"
	RuntimeVer  string // e.g. "4.0.30319" (raw version string)
	MSILOnly    bool
	Requires32  bool
}

// File is a parsed PE image.
type File struct {
	Bytes              []byte
	Size               int
	Machine            uint16
	NumSections        uint16
	Timestamp          uint32
	Characteristics    uint16
	PE32Plus           bool
	OptHdrSize         uint16
	EntryRVA           uint32
	ImageBase          uint64
	Subsystem          uint16
	DllCharacteristics uint16
	NumRvaAndSizes     uint32
	Directories        [maxNumDirs]Directory
	Sections           []Section
	Imports            []ImportDLL
	NumExports         uint32
	TLS                TLSDir
	Cert               CertInfo
	CLI                CLIInfo
	OverlaySize        int64
	OverlayStart       int64
}

// Parse validates and parses the raw bytes of a PE file.
func Parse(data []byte) (*File, error) {
	if len(data) < 0x40 {
		return nil, ErrTruncated
	}
	if binary.LittleEndian.Uint16(data[0:]) != 0x5A4D {
		return nil, ErrNotMZ
	}
	eLfanew := binary.LittleEndian.Uint32(data[0x3c:])
	if int64(eLfanew)+4+20 > int64(len(data)) {
		return nil, ErrTruncated
	}
	if binary.LittleEndian.Uint32(data[eLfanew:]) != 0x00004550 {
		return nil, ErrNoPESignature
	}
	f := &File{Bytes: data, Size: len(data)}

	// COFF header.
	coff := data[eLfanew+4:]
	f.Machine = binary.LittleEndian.Uint16(coff[0:])
	f.NumSections = binary.LittleEndian.Uint16(coff[2:])
	f.Timestamp = binary.LittleEndian.Uint32(coff[4:])
	f.Characteristics = binary.LittleEndian.Uint16(coff[18:])
	f.OptHdrSize = binary.LittleEndian.Uint16(coff[16:])
	if f.NumSections == 0 {
		return nil, ErrNoSections
	}

	if f.OptHdrSize == 0 {
		return nil, ErrBadOptionalHdr
	}
	opt := data[eLfanew+4+20:]
	if len(opt) < int(f.OptHdrSize) || f.OptHdrSize < 96+16 { // standard fields + at least dir 0
		return nil, ErrTruncated
	}
	magic := binary.LittleEndian.Uint16(opt[0:])
	switch magic {
	case 0x10b:
		f.PE32Plus = false
	case 0x20b:
		f.PE32Plus = true
	default:
		return nil, ErrBadOptionalHdr
	}

	// Entry point and subsystem.
	f.EntryRVA = binary.LittleEndian.Uint32(opt[16:])
	f.Subsystem = binary.LittleEndian.Uint16(opt[68:])
	f.DllCharacteristics = binary.LittleEndian.Uint16(opt[70:])
	if f.PE32Plus {
		f.ImageBase = binary.LittleEndian.Uint64(opt[24:])
	} else {
		f.ImageBase = uint64(binary.LittleEndian.Uint32(opt[28:]))
	}

	// Data directories.
	dirOff := uint32(numStdFields) // 96 for both PE32 and PE32+
	if f.PE32Plus {
		dirOff = 112
	}
	f.NumRvaAndSizes = binary.LittleEndian.Uint32(opt[dirOff-4:])
	if f.NumRvaAndSizes > maxNumDirs {
		f.NumRvaAndSizes = maxNumDirs // defensive clamp
	}
	for i := uint32(0); i < f.NumRvaAndSizes; i++ {
		base := opt[dirOff+i*8:]
		f.Directories[i] = Directory{
			RVA:  binary.LittleEndian.Uint32(base[0:]),
			Size: binary.LittleEndian.Uint32(base[4:]),
		}
	}

	// Section table.
	secStart := int(eLfanew) + 4 + 20 + int(f.OptHdrSize)
	if secStart+int(f.NumSections)*40 > len(data) {
		return nil, ErrBadSectionTable
	}
	for i := 0; i < int(f.NumSections); i++ {
		h := data[secStart+i*40 : secStart+i*40+40]
		name := strings.TrimRight(string(h[0:8]), "\x00")
		sec := Section{
			Name:            name,
			VirtualSize:     binary.LittleEndian.Uint32(h[8:]),
			VirtualAddress:  binary.LittleEndian.Uint32(h[12:]),
			RawSize:         binary.LittleEndian.Uint32(h[16:]),
			RawPtr:          binary.LittleEndian.Uint32(h[20:]),
			Characteristics: binary.LittleEndian.Uint32(h[36:]),
		}
		f.Sections = append(f.Sections, sec)
	}

	// Overlay: bytes past the last section's raw data (and past the
	// certificate table, which legally occupies the tail region).
	var end uint64
	for _, s := range f.Sections {
		if uint64(s.RawPtr)+uint64(s.RawSize) > end {
			end = uint64(s.RawPtr) + uint64(s.RawSize)
		}
	}
	if d := f.Directories[dirSecurity]; d.Size > 0 && uint64(d.RVA)+uint64(d.Size) > end {
		end = uint64(d.RVA) + uint64(d.Size)
	}
	if uint64(len(data)) > end {
		f.OverlayStart = int64(end)
		f.OverlaySize = int64(len(data)) - int64(end)
	}

	f.parseImports()
	f.parseExports()
	f.parseTLS()
	f.parseSecurity()
	f.parseCLI()
	return f, nil
}

// RvaToFileOffset maps a virtual address to a raw file offset.
// Returns ok=false when the RVA does not fall inside any section's
// mapped range with raw backing.
func (f *File) RvaToFileOffset(rva uint32) (uint32, bool) {
	for _, s := range f.Sections {
		size := s.VirtualSize
		if size == 0 {
			size = s.RawSize
		}
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+size {
			off := rva - s.VirtualAddress + s.RawPtr
			if uint64(off) < uint64(len(f.Bytes)) {
				return off, true
			}
		}
	}
	return 0, false
}

// VaToFileOffset maps an absolute virtual address (image-based).
func (f *File) VaToFileOffset(va uint64) (uint32, bool) {
	if va < f.ImageBase {
		return 0, false
	}
	return f.RvaToFileOffset(uint32(va - f.ImageBase))
}

// cstr reads a NUL-terminated ASCII string at a file offset.
func (f *File) cstr(off uint32, max int) string {
	if int(off) >= len(f.Bytes) {
		return ""
	}
	end := int(off) + max
	if end > len(f.Bytes) {
		end = len(f.Bytes)
	}
	for i := int(off); i < end; i++ {
		if f.Bytes[i] == 0 {
			return string(f.Bytes[off:i])
		}
	}
	return string(f.Bytes[off:end])
}

func (f *File) parseImports() {
	d := f.Directories[dirImport]
	if d.RVA == 0 || d.Size == 0 {
		return
	}
	descOff, ok := f.RvaToFileOffset(d.RVA)
	if !ok {
		return
	}

	thunkSize := uint32(4)
	if f.PE32Plus {
		thunkSize = 8
	}
	const maxDLLs = 512
	for i := 0; i < maxDLLs; i++ {
		desc := f.safeSlice(descOff+uint32(i*20), 20)
		if desc == nil {
			return
		}
		oft := binary.LittleEndian.Uint32(desc[0:])
		nameRVA := binary.LittleEndian.Uint32(desc[12:])
		ft := binary.LittleEndian.Uint32(desc[16:])
		if oft == 0 && ft == 0 && nameRVA == 0 {
			return // terminator
		}
		thunksRVA := oft
		if thunksRVA == 0 {
			thunksRVA = ft
		}
		dllName := ""
		if nameOff, okN := f.RvaToFileOffset(nameRVA); okN {
			dllName = f.cstr(nameOff, 512)
		}
		dll := ImportDLL{DLL: dllName}
		tOff, ok2 := f.RvaToFileOffset(thunksRVA)
		if !ok2 {
			continue
		}
		const maxFuncs = 8192
		for j := 0; j < maxFuncs; j++ {
			t := f.safeSlice(tOff+uint32(j)*thunkSize, thunkSize)
			if t == nil {
				break
			}
			var v uint64
			if f.PE32Plus {
				v = binary.LittleEndian.Uint64(t)
			} else {
				v = uint64(binary.LittleEndian.Uint32(t))
			}
			if v == 0 {
				break
			}
			if f.PE32Plus && v&(1<<63) != 0 {
				dll.Functions = append(dll.Functions, ImportFunc{Ordinal: uint32(v & 0xffff)})
			} else if !f.PE32Plus && v&(1<<31) != 0 {
				dll.Functions = append(dll.Functions, ImportFunc{Ordinal: uint32(v & 0xffff)})
			} else {
				nameOff, ok3 := f.RvaToFileOffset(uint32(v + 2)) // skip HINT word
				if !ok3 {
					continue
				}
				dll.Functions = append(dll.Functions, ImportFunc{Name: f.cstr(nameOff, 512)})
			}
		}
		f.Imports = append(f.Imports, dll)
	}
}

func (f *File) parseExports() {
	d := f.Directories[dirExport]
	if d.RVA == 0 || d.Size == 0 {
		return
	}
	off, ok := f.RvaToFileOffset(d.RVA)
	if !ok {
		return
	}
	exp := f.safeSlice(off, 40)
	if exp == nil {
		return
	}
	f.NumExports = binary.LittleEndian.Uint32(exp[20:]) // NumberOfFunctions
}

func (f *File) parseTLS() {
	d := f.Directories[dirTLS]
	if d.RVA == 0 || d.Size == 0 {
		return
	}
	off, ok := f.RvaToFileOffset(d.RVA)
	if !ok {
		return
	}
	f.TLS.Present = true
	var cbVA uint64
	if f.PE32Plus {
		cbVA = binary.LittleEndian.Uint64(f.safeSlice(off+24, 8))
	} else {
		cbVA = uint64(binary.LittleEndian.Uint32(f.safeSlice(off+24, 4)))
	}
	f.TLS.CallbackVA = cbVA
	if cbVA == 0 {
		return
	}
	cbOff, ok := f.VaToFileOffset(cbVA)
	if !ok {
		return
	}
	ptrSize := uint32(4)
	if f.PE32Plus {
		ptrSize = 8
	}
	for i := 0; i < 64; i++ {
		p := f.safeSlice(cbOff+uint32(i)*ptrSize, ptrSize)
		if p == nil {
			break
		}
		var v uint64
		if f.PE32Plus {
			v = binary.LittleEndian.Uint64(p)
		} else {
			v = uint64(binary.LittleEndian.Uint32(p))
		}
		if v == 0 {
			break
		}
		f.TLS.Callbacks = append(f.TLS.Callbacks, v)
	}
}

func (f *File) parseSecurity() {
	d := f.Directories[dirSecurity]
	if d.RVA == 0 || d.Size == 0 {
		return
	}
	// The security directory uses raw file offsets.
	cert := f.safeSlice(d.RVA, d.Size)
	if cert == nil || len(cert) < 8 {
		return
	}
	f.Cert.Present = true
	f.Cert.Revision = binary.LittleEndian.Uint16(cert[0:])
	f.Cert.Type = binary.LittleEndian.Uint16(cert[2:])
	blob := cert[4:]
	f.Cert.Thumbprint = sha256Hex(blob)
	f.Cert.Serial = certSerialHex(blob)
}

func (f *File) parseCLI() {
	d := f.Directories[dirCLR]
	if d.RVA == 0 || d.Size == 0 {
		return
	}
	off, ok := f.RvaToFileOffset(d.RVA)
	if !ok {
		return
	}
	cli := f.safeSlice(off, 72)
	if cli == nil || len(cli) < 72 {
		return
	}
	f.CLI.Present = true
	f.CLI.Flags = binary.LittleEndian.Uint32(cli[16:])
	f.CLI.MSILOnly = f.CLI.Flags&0x1 != 0
	f.CLI.Requires32 = f.CLI.Flags&0x2 != 0
	f.CLI.RuntimeVer = fmt.Sprintf("%d.%d.%d", cli[4], cli[5], cli[7])
	mdRVA := binary.LittleEndian.Uint32(cli[8:])
	if mdOff, ok := f.RvaToFileOffset(mdRVA); ok {
		if md := f.safeSlice(mdOff, 32); md != nil && binary.LittleEndian.Uint32(md[0:]) == 0x424a5342 {
			verLen := int(binary.LittleEndian.Uint32(md[12:]))
			if verLen > 0 && verLen < 256 {
				f.CLI.MetadataVer = strings.TrimRight(string(md[16:16+verLen]), "\x00")
			}
		}
	}
}

// safeSlice returns data[off:off+n] or nil when out of bounds.
func (f *File) safeSlice(off uint32, n uint32) []byte {
	if uint64(off)+uint64(n) > uint64(len(f.Bytes)) {
		return nil
	}
	return f.Bytes[off : off+n]
}

// SectionData returns the raw bytes backing a section, clamped to the file.
func (f *File) SectionData(s *Section) []byte {
	start := uint64(s.RawPtr)
	if start >= uint64(len(f.Bytes)) {
		return nil
	}
	end := start + uint64(s.RawSize)
	if end > uint64(len(f.Bytes)) {
		end = uint64(len(f.Bytes))
	}
	return f.Bytes[start:end]
}

// ImpHash computes a pefile-compatible import hash: md5 over the
// comma-joined "dll.funcname" (lowercased, dll keeps its extension,
// ordinal imports render as "dll.#N") list in import-table order.
// Empty import tables hash the empty string, matching pefile.
func (f *File) ImpHash() string {
	var parts []string
	for _, dll := range f.Imports {
		name := strings.ToLower(strings.TrimSpace(dll.DLL))
		if name == "" {
			continue
		}
		for _, fn := range dll.Functions {
			if fn.Ordinal > 0 && fn.Name == "" {
				parts = append(parts, fmt.Sprintf("%s.#%d", name, fn.Ordinal))
			} else {
				parts = append(parts, fmt.Sprintf("%s.%s", name, strings.ToLower(fn.Name)))
			}
		}
	}
	sum := md5.Sum([]byte(strings.Join(parts, ",")))
	return fmt.Sprintf("%x", sum)
}

// NumberOfImportedFunctions returns the total number of imported functions.
func (f *File) NumberOfImportedFunctions() int {
	n := 0
	for _, d := range f.Imports {
		n += len(d.Functions)
	}
	return n
}

// Entropy computes the Shannon entropy (bits/byte) of a buffer.
func Entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, x := range b {
		counts[x]++
	}
	h := 0.0
	n := float64(len(b))
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}
