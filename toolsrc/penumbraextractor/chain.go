// chain.go — LNK shell-link parsing for the Penumbra deployment chain
// (target / LocalBase / WorkDir extraction as shown in the kit
// transcript extract_lnk.txt), plus the small chain-file helpers.
package main

import (
	"bytes"
	"encoding/binary"
	"strings"
)

// lnkCLSID is the shell-link CLSID 00021401-0000-0000-C000-000000000046.
var lnkCLSID = []byte{
	0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
	0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
}

// LNK LinkFlags bits (MS-SHLLINK 2.1.1).
const (
	lnkHasLinkTargetIDList = 0x00000001
	lnkHasLinkInfo         = 0x00000002
	lnkHasName             = 0x00000004
	lnkHasRelativePath     = 0x00000008
	lnkHasWorkingDir       = 0x00000010
	lnkHasArguments        = 0x00000020
	lnkHasIconLocation     = 0x00000040
	lnkIsUnicode           = 0x00000080
)

type lnkInfo struct {
	linkFlags    uint32
	description  string
	relativePath string
	workDir      string
	arguments    string
	iconLocation string
	localBase    string
}

func (l *lnkInfo) target() string { return firstNonEmpty(l.relativePath, l.localBase) }

// lnkFamilyHit reports whether any parsed path names Penumbra.
func lnkFamilyHit(l *lnkInfo) bool {
	fields := []string{l.description, l.relativePath, l.workDir, l.arguments, l.iconLocation, l.localBase}
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), "penumbra") {
			return true
		}
	}
	return false
}

// parseLNK parses the shell-link header, optional LinkTargetIDList,
// optional LinkInfo and the StringData series. Returns nil when the
// bytes are not a shell link.
func parseLNK(data []byte) *lnkInfo {
	if len(data) < 0x4C {
		return nil
	}
	if binary.LittleEndian.Uint32(data[0:]) != 0x4C {
		return nil
	}
	if !bytes.Equal(data[4:20], lnkCLSID) {
		return nil
	}
	l := &lnkInfo{linkFlags: binary.LittleEndian.Uint32(data[0x14:])}

	pos := uint32(0x4C)
	// LinkTargetIDList (sequence of SHITEMIDs terminated by a zero size)
	if l.linkFlags&lnkHasLinkTargetIDList != 0 {
		for {
			if uint64(pos)+2 > uint64(len(data)) {
				return nil
			}
			size := binary.LittleEndian.Uint16(data[pos:])
			if size == 0 {
				pos += 2
				break
			}
			pos += uint32(size)
			if pos >= uint32(len(data)) {
				return nil
			}
		}
	}
	// LinkInfo (MS-SHLLINK 2.1.2: 28-byte header, LocalBasePathOffset at +0x10)
	if l.linkFlags&lnkHasLinkInfo != 0 {
		if uint64(pos)+28 > uint64(len(data)) {
			return nil
		}
		liSize := binary.LittleEndian.Uint32(data[pos:])
		if liSize < 28 || uint64(pos)+uint64(liSize) > uint64(len(data)) {
			return nil
		}
		liStart := pos
		liFlags := binary.LittleEndian.Uint32(data[pos+8:])
		localBasePathOffset := binary.LittleEndian.Uint32(data[pos+16:])
		if liFlags&0x1 != 0 && localBasePathOffset > 0 && localBasePathOffset < liSize {
			// bit 0: VolumeIDAndLocalBasePath — ANSI LocalBasePath follows
			l.localBase = readCString(data, liStart+localBasePathOffset)
		}
		pos += liSize
	}
	// StringData series in documented flag order
	unicode := l.linkFlags&lnkIsUnicode != 0
	strFlag := []struct {
		flag uint32
		dst  *string
	}{
		{lnkHasName, &l.description},
		{lnkHasRelativePath, &l.relativePath},
		{lnkHasWorkingDir, &l.workDir},
		{lnkHasArguments, &l.arguments},
		{lnkHasIconLocation, &l.iconLocation},
	}
	for _, sf := range strFlag {
		if l.linkFlags&sf.flag == 0 {
			continue
		}
		if uint64(pos)+2 > uint64(len(data)) {
			break
		}
		count := binary.LittleEndian.Uint16(data[pos:])
		pos += 2
		if uint64(pos)+uint64(count) > uint64(len(data)) {
			break
		}
		raw := data[pos : pos+uint32(count)]
		pos += uint32(count)
		if unicode {
			*sf.dst = utf16LEToString(raw)
		} else {
			*sf.dst = string(raw)
		}
	}
	return l
}

func readCString(data []byte, off uint32) string {
	if off >= uint32(len(data)) {
		return ""
	}
	end := bytes.IndexByte(data[off:], 0)
	if end < 0 {
		return string(data[off:])
	}
	return string(data[off : off+uint32(end)])
}

func utf16LEToString(b []byte) string {
	var sb strings.Builder
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		sb.WriteRune(rune(c))
	}
	return sb.String()
}

// uint16LE is re-exported here for the LNK parser; cfg.go owns the helper.
var _ = uint16LE
