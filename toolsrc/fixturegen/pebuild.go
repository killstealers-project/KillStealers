// Command fixturegen builds the deterministic, inert synthetic PE corpus
// used by KillStealers tests. Fixtures carry only headers, string data and
// marker byte patterns: NO executable code, NO real malware, nothing that
// runs. They exist so the detection/scoring/dispatch logic can be tested
// end-to-end against byte patterns that the YARA suites actually key on.
//
// Usage: go run ./toolsrc/fixturegen -out testdata/fixtures
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"strings"
)

const fileAlign = uint32(0x200)
const sectAlign = uint32(0x1000)

type secSpec struct {
	name string
	data []byte
	char uint32
	// virtualExtra inflates VirtualSize beyond the raw data (slack).
	virtualExtra uint32
}

type impFunc struct {
	name    string
	ordinal uint32
}

type impDLL struct {
	name string
	fns  []impFunc
}

type Builder struct {
	machine        uint16
	dll            bool
	pe32plus       bool
	subsystem      uint16
	dllChars       uint16
	timestamp      uint32
	sections       []secSpec
	richEntries    [][2]uint32 // (productID<<16|build, count)
	imports        []impDLL
	importInto     string // existing section name for the import table
	exportNames    []string
	exportOrdinals int
	tlsCallbacks   bool
	debugDir       bool
	certDER        []byte
	cli            bool
	cliFlags       uint32
	cliVersion     string
	overlay        []byte
}

func NewBuilder(machine uint16, pe32plus bool) *Builder {
	return &Builder{machine: machine, pe32plus: pe32plus, subsystem: 2, timestamp: 0x5C000000}
}

func (b *Builder) DLL() *Builder               { b.dll = true; return b }
func (b *Builder) Subsystem(s uint16) *Builder { b.subsystem = s; return b }
func (b *Builder) DllChars(d uint16) *Builder  { b.dllChars = d; return b }
func (b *Builder) Rich(pairs ...uint32) *Builder {
	for i := 0; i+1 < len(pairs); i += 2 {
		b.richEntries = append(b.richEntries, [2]uint32{pairs[i], pairs[i+1]})
	}
	return b
}
func (b *Builder) Section(name string, data []byte, char uint32) *Builder {
	b.sections = append(b.sections, secSpec{name: name, data: data, char: char})
	return b
}
func (b *Builder) Imports(dlls ...impDLL) *Builder { b.imports = dlls; return b }
func (b *Builder) ImportsInto(sec string, dlls ...impDLL) *Builder {
	b.imports = dlls
	b.importInto = sec
	return b
}
func (b *Builder) ExportNames(names ...string) *Builder { b.exportNames = names; return b }
func (b *Builder) ExportOrdinals(n int) *Builder        { b.exportOrdinals = n; return b }
func (b *Builder) DebugDir() *Builder                   { b.debugDir = true; return b }
func (b *Builder) TLSCallbacks() *Builder               { b.tlsCallbacks = true; return b }
func (b *Builder) CertDER(der []byte) *Builder          { b.certDER = der; return b }
func (b *Builder) CLI(flags uint32, version string) *Builder {
	b.cli = true
	b.cliFlags = flags
	b.cliVersion = version
	return b
}
func (b *Builder) Overlay(o []byte) *Builder { b.overlay = o; return b }

func imp(dll string, names ...string) impDLL {
	var fs []impFunc
	for _, n := range names {
		fs = append(fs, impFunc{name: n})
	}
	return impDLL{name: dll, fns: fs}
}

func ascii(s string) []byte { return append([]byte(s), 0) }
func utf16(s string) []byte {
	var out []byte
	for _, c := range s {
		out = append(out, byte(c), byte(c>>8))
	}
	return append(out, 0, 0)
}
func both(s string) []byte { return append(ascii(s), utf16(s)...) }

func repeat(n int, patterns ...[]byte) []byte {
	var out []byte
	for i := 0; i < n; i++ {
		for _, p := range patterns {
			out = append(out, p...)
		}
	}
	return out
}

func noise(n int, seed int64) []byte {
	r := rand.New(rand.NewSource(seed))
	out := make([]byte, n)
	r.Read(out)
	return out
}

// layout is the computed section placement.
type layout struct {
	spec    secSpec
	rva     uint32
	raw     uint32
	rawSize uint32
}

// computeLayout places every section (VA from 0x1000, raw from 0x400).
func (b *Builder) computeLayout() []layout {
	var out []layout
	va := uint32(0x1000)
	raw := uint32(0x400)
	for _, s := range b.sections {
		rawSize := align(uint32(len(s.data)), fileAlign)
		out = append(out, layout{spec: s, rva: va, raw: raw, rawSize: rawSize})
		grow := maxu(rawSize, align(s.virtualExtra, fileAlign))
		va = align(va+grow, sectAlign)
		raw += rawSize
	}
	return out
}

// Build emits the PE bytes.
func (b *Builder) Build() []byte {
	dirs := [16][2]uint32{} // [rva, size] per data directory

	rvaOf := func(name string) uint32 {
		for _, si := range b.computeLayout() {
			if si.spec.name == name {
				return si.rva
			}
		}
		return 0
	}

	ensureSection := func(name string) {
		for _, s := range b.sections {
			if s.name == name {
				return
			}
		}
		b.sections = append(b.sections, secSpec{name: name, char: 0xC0000040})
	}

	// ---- CLR (.NET) header -------------------------------------------
	if b.cli {
		ensureSection(".text")
		metadata := make([]byte, 48)
		copy(metadata, "BSJB")
		ver := b.cliVersion
		binary.LittleEndian.PutUint32(metadata[12:], uint32(len(ver)))
		copy(metadata[16:], ver)
		// CLI header (72 bytes) followed by the metadata root
		cliHdr := make([]byte, 72)
		binary.LittleEndian.PutUint32(cliHdr[0:], 72)
		binary.LittleEndian.PutUint16(cliHdr[4:], 4)
		binary.LittleEndian.PutUint32(cliHdr[16:], b.cliFlags)
		for i := range b.sections {
			if b.sections[i].name == ".text" {
				b.sections[i].data = append(append(cliHdr, metadata...), b.sections[i].data...)
			}
		}
		dirs[14] = [2]uint32{rvaOf(".text"), 72}
		// patch the metadata RVA now that .text's RVA is known
		textRVA := rvaOf(".text")
		for i := range b.sections {
			if b.sections[i].name == ".text" {
				binary.LittleEndian.PutUint32(b.sections[i].data[8:], textRVA+72)
			}
		}
	}

	// ---- Import table --------------------------------------------------
	if len(b.imports) > 0 {
		target := b.importInto
		if target == "" {
			target = ".idata"
			ensureSection(target)
		}
		base := rvaOf(target)
		var sec *secSpec
		for i := range b.sections {
			if b.sections[i].name == target {
				sec = &b.sections[i]
			}
		}
		idataOffset := uint32(len(sec.data))
		descCount := len(b.imports) + 1
		ptr := uint32(4)
		if b.pe32plus {
			ptr = 8
		}

		var idata []byte
		idata = append(idata, make([]byte, descCount*20)...)
		cur := base + idataOffset + uint32(descCount*20)

		type dllEntry struct {
			nameRVA, thunkRVA uint32
		}
		var entries []dllEntry
		for _, d := range b.imports {
			nameRVA := cur
			idata = append(idata, append([]byte(strings.ToLower(d.name)), 0)...)
			cur += uint32(len(d.name) + 1)
			thunkRVA := cur
			thunkOff := len(idata)
			idata = append(idata, make([]byte, int(ptr)*len(d.fns))...)
			cur += ptr * uint32(len(d.fns))

			namePtrs := make([]uint32, len(d.fns))
			for j, f := range d.fns {
				if f.name != "" {
					namePtrs[j] = cur
					idata = append(idata, 0, 0) // HINT
					idata = append(idata, []byte(f.name)...)
					idata = append(idata, 0)
					if len(idata)%2 == 1 {
						idata = append(idata, 0)
					}
					cur = base + idataOffset + uint32(len(idata))
				}
			}
			for j, f := range d.fns {
				off := thunkOff + j*int(ptr)
				if f.name != "" {
					if ptr == 4 {
						binary.LittleEndian.PutUint32(idata[off:], namePtrs[j])
					} else {
						binary.LittleEndian.PutUint64(idata[off:], uint64(namePtrs[j]))
					}
				} else if ptr == 4 {
					binary.LittleEndian.PutUint32(idata[off:], uint32(0x80000000|f.ordinal))
				} else {
					binary.LittleEndian.PutUint64(idata[off:], (uint64(1)<<63)|uint64(f.ordinal))
				}
			}
			entries = append(entries, dllEntry{nameRVA: nameRVA, thunkRVA: thunkRVA})
		}
		for i, e := range entries {
			off := i * 20
			binary.LittleEndian.PutUint32(idata[off+0:], e.thunkRVA) // OFT
			binary.LittleEndian.PutUint32(idata[off+12:], e.nameRVA)
			binary.LittleEndian.PutUint32(idata[off+16:], e.thunkRVA) // FT
		}
		sec.data = append(sec.data, idata...)
		dirs[1] = [2]uint32{base + idataOffset, uint32(len(idata))}
	}

	// ---- Export table ----------------------------------------------------
	if len(b.exportNames) > 0 || b.exportOrdinals > 0 {
		ensureSection(".edata")
		base := rvaOf(".edata")
		var sec *secSpec
		for i := range b.sections {
			if b.sections[i].name == ".edata" {
				sec = &b.sections[i]
			}
		}
		n := len(b.exportNames)
		nFunc := n
		if b.exportOrdinals > 0 {
			nFunc = b.exportOrdinals
			n = 0
		}
		var edata []byte
		dir := make([]byte, 40)
		binary.LittleEndian.PutUint32(dir[20:], uint32(nFunc))
		binary.LittleEndian.PutUint32(dir[24:], uint32(n))
		binary.LittleEndian.PutUint32(dir[16:], base+40) // AddressOfNames? no - AddressOfFunctions
		edata = append(edata, dir...)
		funcArrayOff := uint32(len(edata))
		edata = append(edata, make([]byte, 4*nFunc)...)
		textRVA := rvaOf(".text")
		for i := 0; i < nFunc; i++ {
			binary.LittleEndian.PutUint32(edata[funcArrayOff+uint32(i)*4:], textRVA+0x10+uint32(i)*4)
		}
		binary.LittleEndian.PutUint32(edata[16:], base+funcArrayOff) // AddressOfFunctions
		if n > 0 {
			// layout: [dir][funcs][name ptrs][ordinals][name strings]
			namesOff := uint32(len(edata))
			strOffGuess := namesOff + uint32(6*n)
			strBase := base + strOffGuess
			ptrs := make([]byte, 0, 4*n)
			var nameBytes []byte
			run := strBase
			for _, nm := range b.exportNames {
				ptrs = binary.LittleEndian.AppendUint32(ptrs, run)
				nameBytes = append(nameBytes, append([]byte(nm), 0)...)
				run += uint32(len(nm) + 1)
			}
			ords := make([]byte, 2*n)
			for i := 0; i < n; i++ {
				binary.LittleEndian.PutUint16(ords[i*2:], uint16(i))
			}
			edata = append(edata, ptrs...)
			edata = append(edata, ords...)
			edata = append(edata, nameBytes...)
		}
		sec.data = append(sec.data, edata...)
		dirs[0] = [2]uint32{base, uint32(len(edata))}
	}

	// ---- TLS directory ------------------------------------------------------
	if b.tlsCallbacks {
		ensureSection(".tls")
		base := rvaOf(".tls")
		var sec *secSpec
		for i := range b.sections {
			if b.sections[i].name == ".tls" {
				sec = &b.sections[i]
			}
		}
		tlsOff := uint32(len(sec.data))
		tls := make([]byte, 64) // IMAGE_TLS_DIRECTORY (padded)
		cbArrayRVA := base + tlsOff + 64
		var cbVA uint64
		if b.pe32plus {
			cbVA = 0x140000000 + uint64(cbArrayRVA)
		} else {
			cbVA = 0x400000 + uint64(cbArrayRVA)
		}
		binary.LittleEndian.PutUint64(tls[24:], cbVA)
		sec.data = append(sec.data, tls...)
		// callbacks array: one callback + terminator
		if b.pe32plus {
			sec.data = binary.LittleEndian.AppendUint64(sec.data, 0x140000000+uint64(rvaOf(".text"))+0x40)
			sec.data = binary.LittleEndian.AppendUint64(sec.data, 0)
		} else {
			sec.data = binary.LittleEndian.AppendUint32(sec.data, 0x400000+rvaOf(".text")+0x40)
			sec.data = binary.LittleEndian.AppendUint32(sec.data, 0)
		}
		dirs[9] = [2]uint32{base + tlsOff, 64}
	}

	// ---- Debug directory ----------------------------------------------
	if b.debugDir {
		ensureSection(".debug")
		base := rvaOf(".debug")
		var sec *secSpec
		for i := range b.sections {
			if b.sections[i].name == ".debug" {
				sec = &b.sections[i]
			}
		}
		off := uint32(len(sec.data))
		dbg := make([]byte, 28)
		binary.LittleEndian.PutUint32(dbg[12:], base+off) // AddressOfRawData
		dbg[24] = 2                                       // type: CODEVIEW
		sec.data = append(sec.data, dbg...)
		dirs[6] = [2]uint32{base + off, 28}
	}

	// ---- Headers ---------------------------------------------------------------
	infos := b.computeLayout()
	optSize := uint16(224)
	if b.pe32plus {
		optSize = 240
	}
	eLfanew := uint32(0x80)

	var out bytes.Buffer
	dos := make([]byte, 0x80)
	binary.LittleEndian.PutUint16(dos[0:], 0x5A4D)
	binary.LittleEndian.PutUint32(dos[0x3c:], eLfanew)
	copy(dos[0x40:], []byte("This program cannot be run in DOS mode.\r\r\n$"))
	if len(b.richEntries) > 0 {
		key := uint32(0xA17C5F3D)
		var rich []byte
		rich = binary.LittleEndian.AppendUint32(rich, 0x536E6144^key) // DanS
		rich = binary.LittleEndian.AppendUint32(rich, key)            // checksum
		for _, e := range b.richEntries {
			rich = binary.LittleEndian.AppendUint32(rich, e[0]^key)
			rich = binary.LittleEndian.AppendUint32(rich, e[1]^key)
		}
		rich = append(rich, "Rich"...)
		rich = binary.LittleEndian.AppendUint32(rich, key)
		copy(dos[0x40:], rich)
	}
	out.Write(dos)

	out.WriteString("PE\x00\x00")
	coff := make([]byte, 20)
	binary.LittleEndian.PutUint16(coff[0:], b.machine)
	binary.LittleEndian.PutUint16(coff[2:], uint16(len(b.sections)))
	binary.LittleEndian.PutUint32(coff[4:], b.timestamp)
	binary.LittleEndian.PutUint16(coff[16:], optSize)
	chars := uint16(0x0102)
	if b.dll {
		chars |= 0x2000
	}
	if b.pe32plus {
		chars &^= 0x0100
	}
	binary.LittleEndian.PutUint16(coff[18:], chars)
	out.Write(coff)

	opt := make([]byte, optSize)
	magic := uint16(0x10B)
	if b.pe32plus {
		magic = 0x20B
	}
	binary.LittleEndian.PutUint16(opt[0:], magic)
	binary.LittleEndian.PutUint32(opt[16:], rvaOf(".text")+0x10)
	if b.pe32plus {
		binary.LittleEndian.PutUint64(opt[24:], 0x140000000)
	} else {
		binary.LittleEndian.PutUint32(opt[28:], 0x400000)
	}
	binary.LittleEndian.PutUint32(opt[32:], sectAlign)
	binary.LittleEndian.PutUint32(opt[36:], fileAlign)
	binary.LittleEndian.PutUint16(opt[68:], b.subsystem)
	binary.LittleEndian.PutUint16(opt[70:], b.dllChars)
	dirOff := uint32(96)
	if b.pe32plus {
		dirOff = 112
	}
	binary.LittleEndian.PutUint32(opt[dirOff-4:], 16)
	for i, d := range dirs {
		if d[0] == 0 && d[1] == 0 {
			continue
		}
		binary.LittleEndian.PutUint32(opt[dirOff+uint32(i*8):], d[0])
		binary.LittleEndian.PutUint32(opt[dirOff+uint32(i*8)+4:], d[1])
	}
	out.Write(opt)

	for _, si := range infos {
		hdr := make([]byte, 40)
		name := si.spec.name
		if len(name) > 8 {
			name = name[:8]
		}
		copy(hdr[0:], name)
		binary.LittleEndian.PutUint32(hdr[8:], uint32(len(si.spec.data))+si.spec.virtualExtra)
		binary.LittleEndian.PutUint32(hdr[12:], si.rva)
		binary.LittleEndian.PutUint32(hdr[16:], si.rawSize)
		binary.LittleEndian.PutUint32(hdr[20:], si.raw)
		binary.LittleEndian.PutUint32(hdr[36:], si.spec.char)
		out.Write(hdr)
	}

	if out.Len() > 0x400 {
		panic(fmt.Sprintf("headers (%d bytes, %d sections) exceed the fixed raw region", out.Len(), len(b.sections)))
	}
	out.Write(make([]byte, 0x400-out.Len()))

	for _, si := range infos {
		out.Write(si.spec.data)
		pad := int(si.rawSize) - len(si.spec.data)
		if pad > 0 {
			out.Write(make([]byte, pad))
		}
	}

	// Certificate table (raw file offsets).
	if len(b.certDER) > 0 {
		certOff := uint32(out.Len())
		winCert := make([]byte, 4)
		binary.LittleEndian.PutUint16(winCert[0:], 0x0200)
		binary.LittleEndian.PutUint16(winCert[2:], 0x0002)
		blob := append(winCert, b.certDER...)
		out.Write(blob)
		binary.LittleEndian.PutUint32(out.Bytes()[eLfanew+4+20+dirOff+4*8:], certOff)
		binary.LittleEndian.PutUint32(out.Bytes()[eLfanew+4+20+dirOff+4*8+4:], uint32(len(blob)))
	}

	out.Write(b.overlay)
	return out.Bytes()
}

func align(v, a uint32) uint32 {
	if v%a == 0 {
		return v
	}
	return v + (a - v%a)
}

func maxu(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}
