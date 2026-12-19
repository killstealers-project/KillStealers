package pe

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

// richHeader is the decoded MSVC Rich header.
type richHeader struct {
	entries     int
	lastProduct uint16
	lastBuild   uint16
}

// detectRich locates and decodes the MSVC Rich header in the DOS stub.
// Layout: series of (id, count) dwords XORed with a key, terminated by
// "Rich" + key, beginning (after XOR) with "DanS".
func (f *File) detectRich() *richHeader {
	eLfanew := binary.LittleEndian.Uint32(f.Bytes[0x3c:])
	region := f.Bytes[0x40:eLfanew]
	pos := bytes.Index(region, []byte("Rich"))
	if pos < 0 || pos%4 != 0 && pos+8 > len(region) {
		return nil
	}
	if pos+8 > len(region) {
		return nil
	}
	key := binary.LittleEndian.Uint32(region[pos+4:])
	if key == 0 {
		return nil
	}
	// Walk backwards decoding dwords until "DanS" (0x536E6144 ^ key) is found.
	sans := 0x536E6144 ^ key
	end := pos / 4
	found := false
	for i := end; i > 0; i-- {
		if binary.LittleEndian.Uint32(region[(i-1)*4:]) == sans {
			found = true
			break
		}
	}
	if !found {
		return nil
	}
	r := &richHeader{}
	// Entries between DanS and Rich, in pairs (id, count).
	start := 0
	for i := 0; i < end; i++ {
		if binary.LittleEndian.Uint32(region[i*4:]) == sans {
			start = i + 2 // DanS dword + checksum dword precede the (id, count) pairs
			break
		}
	}
	for i := start; i+1 < end; i += 2 {
		id := binary.LittleEndian.Uint32(region[i*4:]) ^ key
		_ = binary.LittleEndian.Uint32(region[(i+1)*4:]) ^ key // count
		if id == 0 {
			continue
		}
		r.entries++
		r.lastProduct = uint16(id >> 16)
		r.lastBuild = uint16(id & 0xffff)
	}
	return r
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// certSerialHex extracts the serialNumber INTEGER from a DER certificate
// using a minimal walk: SEQUENCE { SEQUENCE { [version], INTEGER serial } }.
// Returns "" when the structure cannot be walked.
func certSerialHex(cert []byte) string {
	der, ok := derExpect(cert, 0x30)
	if !ok {
		return ""
	}
	tbs, ok := derExpect(der, 0x30)
	if !ok {
		return ""
	}
	// Optional [0] EXPLICIT version tag.
	if len(tbs) > 0 && tbs[0] == 0xA0 {
		if _, inner, ok := derTLV(tbs); ok {
			tbs = inner
		}
	}
	_, serial, ok := derExpect2(tbs, 0x02)
	if !ok {
		return ""
	}
	return hex.EncodeToString(serial)
}

// derTLV reads one TLV record, returning tag, value and ok.
func derTLV(b []byte) (byte, []byte, bool) {
	if len(b) < 2 {
		return 0, nil, false
	}
	tag := b[0]
	l := int(b[1])
	if l&0x80 != 0 {
		n := l & 0x7f
		if n == 0 || n > 4 || len(b) < 2+int(n) {
			return 0, nil, false
		}
		l = 0
		for i := 0; i < int(n); i++ {
			l = l<<8 | int(b[2+i])
		}
		b = b[2+int(n):]
	} else {
		b = b[2:]
	}
	if len(b) < l {
		return 0, nil, false
	}
	return tag, b[:l], true
}

// derExpect asserts the first TLV has the wanted tag and returns its value.
func derExpect(b []byte, tag byte) ([]byte, bool) {
	t, v, ok := derTLV(b)
	if !ok || t != tag {
		return nil, false
	}
	return v, true
}

// derExpect2 is derExpect with the raw TLV prefix returned as well.
func derExpect2(b []byte, tag byte) ([]byte, []byte, bool) {
	if len(b) == 0 {
		return nil, nil, false
	}
	_, v, ok := derTLV(b)
	if !ok {
		return nil, nil, false
	}
	t, _, _ := derTLV(b)
	if t != tag {
		return nil, nil, false
	}
	return b[:0], v, true
}
