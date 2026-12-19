// pe.go — from-scratch minimal PE parsing for the Penumbra extractor:
// section table, RVA→file-offset mapping and a full resource-directory
// walk (needed to locate the loader's embedded RCDATA payload and the
// 44-byte key handoff resource). Re-derived from the kit documentation
// (the kit's own pe.go did the same; stdlib debug/pe does not expose
// resources).
package main

import (
	"encoding/binary"
	"fmt"
)

type sectionInfo struct {
	name           string
	virtualAddress uint32
	virtualSize    uint32
	rawSize        uint32
	rawOffset      uint32
}

type peInfo struct {
	data       []byte
	pe32plus   bool
	machine    uint16
	sections   []sectionInfo
	resources  []*resourceEntry
	rsrcOffset uint32 // file offset of the resource directory root
	rsrcSize   uint32
}

// resourceEntry is one leaf of the resource directory.
type resourceEntry struct {
	typeID     uint32 // level-1 ID (10 = RT_RCDATA, 11 = handoff type in the kit build)
	nameID     uint32 // level-2 ID (kit: id 1 for both resources)
	langID     uint32 // level-3 ID (0x409 in kit builds)
	dataRVA    uint32
	dataSize   uint32
	fileOffset uint32 // resolved file offset of the data blob
	sha256     string
}

// label renders the resource location the way the kit transcripts do.
func (r *resourceEntry) label() string {
	if r.typeID == 10 {
		return fmt.Sprintf("RT_RCDATA id %d", r.nameID)
	}
	return fmt.Sprintf("RT_RCDATA type %d id %d", r.typeID, r.nameID)
}

// parsePE parses headers + sections and walks the resource directory.
// It never fails the run: on any structural problem it returns nil and
// the caller falls back to raw byte scanning.
func parsePE(data []byte) *peInfo {
	if len(data) < 0x40 || !isMZ(data) {
		return nil
	}
	eLfanew := binary.LittleEndian.Uint32(data[0x3C:])
	if eLfanew == 0 || uint64(eLfanew)+24 > uint64(len(data)) {
		return nil
	}
	if string(data[eLfanew:eLfanew+4]) != "PE\x00\x00" {
		return nil
	}
	machine := binary.LittleEndian.Uint16(data[eLfanew+4:])
	numSections := binary.LittleEndian.Uint16(data[eLfanew+6:])
	optSize := binary.LittleEndian.Uint16(data[eLfanew+20:])
	optStart := eLfanew + 24
	if uint64(optStart)+uint64(optSize) > uint64(len(data)) {
		return nil
	}
	magic := binary.LittleEndian.Uint16(data[optStart:])
	pi := &peInfo{data: data, machine: machine}
	switch magic {
	case 0x20B:
		pi.pe32plus = true
	case 0x10B:
	default:
		return nil
	}

	// data directories
	var numDirs uint32
	var dirOff uint32
	if pi.pe32plus {
		numDirs = binary.LittleEndian.Uint32(data[optStart+108:])
		dirOff = optStart + 112
	} else {
		numDirs = binary.LittleEndian.Uint32(data[optStart+92:])
		dirOff = optStart + 96
	}
	if numDirs > 16 {
		numDirs = 16
	}
	var resRVA, resSize uint32
	if numDirs > 2 {
		resRVA = binary.LittleEndian.Uint32(data[dirOff+2*8:])
		resSize = binary.LittleEndian.Uint32(data[dirOff+2*8+4:])
	}

	// section table
	secStart := optStart + uint32(optSize)
	if uint64(secStart)+uint64(numSections)*40 > uint64(len(data)) {
		return nil
	}
	for i := 0; i < int(numSections); i++ {
		h := secStart + uint32(i*40)
		name := trimName(data[h : h+8])
		pi.sections = append(pi.sections, sectionInfo{
			name:           name,
			virtualSize:    binary.LittleEndian.Uint32(data[h+8:]),
			virtualAddress: binary.LittleEndian.Uint32(data[h+12:]),
			rawSize:        binary.LittleEndian.Uint32(data[h+16:]),
			rawOffset:      binary.LittleEndian.Uint32(data[h+20:]),
		})
	}

	// resource walk
	if resRVA != 0 && resSize != 0 {
		off, ok := pi.rvaToOffset(resRVA)
		if ok {
			pi.rsrcOffset = off
			pi.rsrcSize = resSize
			walkResourceDir(pi, off, resRVA, 1, 0, 0, off, resSize)
		}
	}
	return pi
}

func trimName(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// rvaToOffset maps an RVA into the file through the section table.
func (p *peInfo) rvaToOffset(rva uint32) (uint32, bool) {
	for _, s := range p.sections {
		size := s.virtualSize
		if size == 0 || size < s.rawSize {
			size = s.rawSize
		}
		if rva >= s.virtualAddress && rva < s.virtualAddress+size {
			delta := rva - s.virtualAddress
			if delta >= s.rawSize && s.rawSize > 0 {
				// pointer into virtual slack — not present on disk
				return 0, false
			}
			return s.rawOffset + delta, true
		}
	}
	return 0, false
}

// walkResourceDir recurses the three-level IMAGE_RESOURCE_DIRECTORY tree.
// level 1 = type IDs, level 2 = name/ID entries, level 3 = language IDs →
// data entries. All offsets inside the tree are relative to dirBase
// (the file offset of the resource root); RVAs inside data entries are
// mapped through the section table.
func walkResourceDir(p *peInfo, dirFileOff, dirRVA uint32, level int, typeID, nameID uint32, dirBase, dirSize uint32) {
	limit := func(off, size uint32) bool {
		return off >= dirBase && uint64(off)+uint64(size) <= uint64(dirBase)+uint64(dirSize) &&
			uint64(off)+uint64(size) <= uint64(len(p.data))
	}
	_ = limit

	if uint64(dirFileOff)+16 > uint64(len(p.data)) {
		return
	}
	numNamed := binary.LittleEndian.Uint16(p.data[dirFileOff+12:])
	numID := binary.LittleEndian.Uint16(p.data[dirFileOff+14:])
	total := int(numNamed) + int(numID)
	if total == 0 || total > 4096 {
		return
	}
	entryBase := dirFileOff + 16
	if uint64(entryBase)+uint64(total*8) > uint64(len(p.data)) {
		return
	}
	for i := 0; i < total; i++ {
		e := entryBase + uint32(i*8)
		nameField := binary.LittleEndian.Uint32(p.data[e:])
		offsetField := binary.LittleEndian.Uint32(p.data[e+4:])
		if offsetField&0x80000000 != 0 {
			subOff := dirBase + (offsetField & 0x7FFFFFFF)
			if uint64(subOff) >= uint64(len(p.data)) {
				continue
			}
			switch level {
			case 1:
				walkResourceDir(p, subOff, dirRVA, 2, nameField&0xFFFF, 0, dirBase, dirSize)
			case 2:
				walkResourceDir(p, subOff, dirRVA, 3, typeID, nameField&0xFFFF, dirBase, dirSize)
			}
			continue
		}
		if level < 3 {
			continue // leaf at wrong level
		}
		// data entry (16 bytes): RVA, size, codepage, reserved
		de := dirBase + offsetField
		if uint64(de)+16 > uint64(len(p.data)) {
			continue
		}
		dataRVA := binary.LittleEndian.Uint32(p.data[de:])
		dataSize := binary.LittleEndian.Uint32(p.data[de+4:])
		fileOff, ok := p.rvaToOffset(dataRVA)
		if !ok {
			continue
		}
		if uint64(fileOff)+uint64(dataSize) > uint64(len(p.data)) {
			continue
		}
		lang := nameField & 0xFFFF
		p.resources = append(p.resources, &resourceEntry{
			typeID: typeID & 0xFFFF, nameID: nameID, langID: lang,
			dataRVA: dataRVA, dataSize: dataSize, fileOffset: fileOff,
		})
	}
}

// findPayloadResource locates the loader's embedded final payload: the
// kit walk found it as the RCDATA entry (type,id) == (10,1); any large
// MZ-starting resource also qualifies for robustness.
func findPayloadResource(p *peInfo, data []byte) *resourceEntry {
	var best *resourceEntry
	for _, r := range p.resources {
		if r.dataSize < 1024 || uint64(r.fileOffset)+uint64(r.dataSize) > uint64(len(data)) {
			continue
		}
		if data[r.fileOffset] != 'M' || data[r.fileOffset+1] != 'Z' {
			continue
		}
		if best == nil || (r.typeID == 10 && best.typeID != 10) {
			best = r
		}
	}
	return best
}

// findKeyResource locates the 44-byte AES key + GCM nonce handoff
// resource. The kit's refined walk (progress.md) identified it as
// (type,id) == (11,1); the earlier transcript labelled it "RT_RCDATA id
// 11". Both layouts (type 11, or id 11 under RCDATA) are accepted, then
// any 44-byte resource as a last resort.
func findKeyResource(p *peInfo) *resourceEntry {
	var type11, id11, any *resourceEntry
	for _, r := range p.resources {
		if r.dataSize != 44 {
			continue
		}
		switch {
		case r.typeID == 11:
			if type11 == nil {
				type11 = r
			}
		case r.typeID == 10 && r.nameID == 11:
			if id11 == nil {
				id11 = r
			}
		default:
			if any == nil {
				any = r
			}
		}
	}
	switch {
	case type11 != nil:
		return type11
	case id11 != nil:
		return id11
	default:
		return any
	}
}
