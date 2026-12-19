// Raven (Raven Stealer v1.3 kit) family extractor for KillStealers.
//
// Implements the KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1]           = working sample path (no other flags)
//	stdout            = free-form progress lines, prefix "[raven] "
//	Raven_extractor_output.json written to the CURRENT WORKING DIRECTORY,
//	then the marker  KSEXTRACT:JSONFILE:<path>  is printed exactly once.
//	Exit codes: 0 = ran to completion (also when the sample is NOT Raven —
//	identified:false is reported in the JSON), non-zero = operational
//	failure. Budget: linear scans, <120s on 50MB input (measured: <1s).
//	The sample is parsed, NEVER executed; no network; no writes outside
//	the CWD JSON artifact (extracted payloads are summarised + hashed in
//	the JSON, not written loose).
//
// Detected lineages (all static, per the raven_suite.yar analysis):
//
//	[B] MSVC x64 stub/loader ("NORMAL.exe" class) — RCDATA "PAYLOAD_DLL"
//	    carrying a ChaCha20(IETF)-encrypted core DLL, RCDATA 102 =
//	    Telegram bot token, RCDATA 103 = Telegram chat id, .fptable
//	    section, \\.\pipe\ChromeDecryptIPC_ named pipe, Tartarus-Gate
//	    style indirect syscalls (ZwAllocateVirtualMemory/ZwCreateThreadEx
//	    log strings), whole-.text div-based opaque-predicate mutation.
//	[C] UPX delivery form of [B] — UPX0/UPX1 sections; UPX copies .rsrc
//	    verbatim so the 102/103 config and the encrypted PAYLOAD_DLL
//	    resource survive packing.
//	[A] Raven Stealer v1.3 Delphi builder (x86, AlphaControls GUI) —
//	    embedded stub template in RCDATA "RESOURCE_1" (placeholder tokens
//	    in its own RCDATA 102/103), captions "Build Payload [ Telegram ]",
//	    "Pack With (UPX)", "Get Logs By  GoFile.IO ~ No File Size Limit!",
//	    MemoBotToken/MemoChatID component names.
//	[D] Chromium core payload DLL — decrypted here from the PAYLOAD_DLL
//	    resource: ReflectiveLoader export, .fptable section, Chrome v139+
//	    APPB app_bound_encrypted_key handling (IElevator + AES-GCM), and
//	    cookies/logins/credit_cards SQLite extraction queries.
//
// Crypto / key recovery (the heart of this extractor):
//
//	The PAYLOAD_DLL resource is encrypted with ChaCha20 in the IETF
//	construction (RFC 7539 state: 32-byte key, 96-bit nonce, 32-bit block
//	counter starting at 0 — verified by decrypting to a valid MZ/PE).
//	The 32-byte key and 12-byte nonce live as ONE contiguous 44-byte blob
//	in the stub's .rdata (file offset 0x284608 in NORMAL.exe, rva
//	0x285A08). The kit template ships a FIXED default — the djb ChaCha20
//	test-vector key 1b275564738b9f4d584a7d678c797746be6b4e0c5457cd9518de7e2147667c94
//	and nonce 4a5178628d2d4a5488e53c50; the builder patches only the
//	RCDATA 102/103 config and the optional UPX pack step, never the key,
//	so every builder output shares that key unless the operator replaces
//	the embedded template. Key-recovery strategy (in order):
//	  1. search the sample for the known 44-byte kit keyblob,
//	  2. else scan low-entropy data sections for any 44-byte window whose
//	     ChaCha20 stream decrypts the resource head to a valid MZ start
//	     (catches re-keyed templates),
//	  3. else (the UPX-packed form compresses .rdata, so the blob is
//	     absent from the file) fall back to the kit template constant,
//	     recorded with key_provenance explaining where the key lives and
//	     that it is NOT present in the packed file; MZ-verified. If even
//	     that fails, payload.decrypted=false and the key location is
//	     documented in payload.notes.
//
// Provenance: the ZAI extractor kit shipped NO extractor source for Raven
// (Raven_Extractor_Work contained only the 4-file "Raven Suite.zip" sample
// suite). This logic was derived fresh by static analysis of those samples
// (KillStealers family task 4-raven-resume, GLM-authored, 2026-12-15):
// PE/resource layout re-derived from the binaries, ChaCha20 key recovered
// from .rdata and verified cryptographically — the decrypted PAYLOAD_DLL
// of NORMAL.exe is a valid x64 PE with a ReflectiveLoader export and a
// .fptable section, sha256
// 95b04300d363b18bb8bcc48b621987a67fe0d2e4203ae6fb8964dcb1175344d3.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const version = "1.0.0"

// ---------------------------------------------------------------------------
// kit constants (provenance in header)
// ---------------------------------------------------------------------------

// kitKeyBlob = key[32] || nonce[12]: djb ChaCha20 test-vector constants as
// baked into the kit's stub template (verified at file offset 0x284608 in
// NORMAL.exe and, shifted by its embedding offset, inside the builder's
// RCDATA RESOURCE_1 stub template).
var kitKeyBlob = []byte{
	0x1b, 0x27, 0x55, 0x64, 0x73, 0x8b, 0x9f, 0x4d,
	0x58, 0x4a, 0x7d, 0x67, 0x8c, 0x79, 0x77, 0x46,
	0xbe, 0x6b, 0x4e, 0x0c, 0x54, 0x57, 0xcd, 0x95,
	0x18, 0xde, 0x7e, 0x21, 0x47, 0x66, 0x7c, 0x94,
	0x4a, 0x51, 0x78, 0x62, 0x8d, 0x2d, 0x4a, 0x54,
	0x88, 0xe5, 0x3c, 0x50,
}

// builder GUI captions / markers (ASCII, live in the TPF0 DFM forms and
// the resource directory) — lineage [A] identification and reporting of
// the builder's configured strings.
var builderCaptions = []string{
	"Build Payload [ Telegram ]",
	"About Raven Stealer",
	"Pack With (UPX)",
	"Raven Stealer 1.3",
	"Get Logs By  GoFile.IO ~ No File Size Limit!", // note: double space, as shipped
	"Chrome v139+ [ Cookies, Passwords, Payments ]",
	"Edge v138+ [ Cookies,Passwords, Payments ]",
	"RavenStealer.exe",
	"Raven Botnet - 1",
	"Raven Botnet (1)",
	"MemoChatID",
	"MemoBotToken",
	"YOUR_CHAT_ID ",
	"YOUR_BOT_TOKEN ",
	"TPF0",
}

// payload-DLL trait strings for lineage [D] classification and the
// suite-rule mapping (must mirror raven_suite.yar RAVEN_Payload_Core_DLL).
var payloadAppB = []string{
	"\"app_bound_encrypted_key\":\"",
	"app_bound_encrypted_key not found.",
	"Malformed app_bound_encrypted_key.",
	"IElevator->DecryptData failed. HRESULT: 0x",
	"APPBv20",
}
var payloadSQL = []string{
	"SELECT host_key, name, encrypted_value FROM cookies;",
	"SELECT origin_url, username_value, password_value FROM logins;",
	"SELECT guid, name_on_card, expiration_month, expiration_year, card_number_encrypted FROM credit_cards;",
}
var payloadBrowsersWide = []string{"chrome.exe", "brave.exe", "msedge.exe"}

// staging paths / pipe / service probes (kit constants, config-independent)
var stagingPaths = []string{
	"C:\\Users\\Public\\RavenStealer",
	"C:\\Windows\\Temp\\RavenStealer",
	"\\AppData\\Local\\RavenStealer",
}
var pipePrefix = "\\\\.\\pipe\\ChromeDecryptIPC_"
var serviceProbes = []string{
	"Viber", "QTox", "Telegram", "Minecraft", "Epic Games", "Ubisoft",
	"Electronic Arts", "Growtopia", "Battle.net", "Steam", "ProtonVPN",
	"Surfshark", "OpenVPN",
}

// ---------------------------------------------------------------------------
// minimal PE parser (stdlib only; debug/pe exposes no resource tree)
// ---------------------------------------------------------------------------

type section struct {
	Name             string
	VirtualAddress   uint32
	VirtualSize      uint32
	PointerToRawData uint32
	SizeOfRawData    uint32
	Entropy          float64
}

type resEntry struct {
	TypeID uint32
	NameID uint32
	Name   string // e.g. "PAYLOAD_DLL", "RESOURCE_1"; empty for numeric ids
	RVA    uint32
	Size   uint32
	Offset int64 // file offset of the data (dataEntryOffset + 16)
}

type peFile struct {
	Data      []byte
	Machine   uint16
	Sections  []*section
	Resources []*resEntry
	exports   []string
}

func entropyOf(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var freq [256]int
	for _, c := range b {
		freq[c]++
	}
	n := float64(len(b))
	var e float64
	for _, c := range freq {
		if c > 0 {
			p := float64(c) / n
			e -= p * math.Log2(p)
		}
	}
	return e
}

func (p *peFile) rvaToOff(rva uint32) (int64, bool) {
	for _, s := range p.Sections {
		sz := s.VirtualSize
		if s.SizeOfRawData > sz {
			sz = s.SizeOfRawData
		}
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+sz {
			delta := uint64(rva) - uint64(s.VirtualAddress)
			if delta >= uint64(s.SizeOfRawData) {
				return 0, false
			}
			return int64(s.PointerToRawData) + int64(delta), true
		}
	}
	return 0, false
}

// parsePE parses headers, sections, the resource tree and the export
// directory of a PE file image held in memory.
func parsePE(data []byte) (*peFile, error) {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return nil, fmt.Errorf("no MZ signature")
	}
	e := int(binary.LittleEndian.Uint32(data[0x3C:0x40]))
	if e < 0 || e+24 > len(data) || data[e] != 'P' || data[e+1] != 'E' || data[e+2] != 0 || data[e+3] != 0 {
		return nil, fmt.Errorf("no PE signature")
	}
	coff := e + 4
	p := &peFile{Data: data}
	p.Machine = binary.LittleEndian.Uint16(data[coff:])
	nsec := int(binary.LittleEndian.Uint16(data[coff+2:]))
	optsz := int(binary.LittleEndian.Uint16(data[coff+16:]))
	opt := coff + 20
	if opt+optsz > len(data) {
		return nil, fmt.Errorf("truncated optional header")
	}
	secOff := opt + optsz
	if secOff+nsec*40 > len(data) {
		return nil, fmt.Errorf("truncated section table")
	}
	for i := 0; i < nsec; i++ {
		o := secOff + i*40
		name := strings.TrimRight(string(data[o:o+8]), "\x00")
		s := &section{
			Name: name,
			// IMAGE_SECTION_HEADER: Name[8]@0, VirtualSize@8,
			// VirtualAddress@12, SizeOfRawData@16, PointerToRawData@20
			VirtualSize:      binary.LittleEndian.Uint32(data[o+8:]),
			VirtualAddress:   binary.LittleEndian.Uint32(data[o+12:]),
			SizeOfRawData:    binary.LittleEndian.Uint32(data[o+16:]),
			PointerToRawData: binary.LittleEndian.Uint32(data[o+20:]),
		}
		if s.PointerToRawData > 0 && int(s.PointerToRawData)+int(s.SizeOfRawData) <= len(data) && s.SizeOfRawData > 0 {
			s.Entropy = entropyOf(data[s.PointerToRawData : s.PointerToRawData+s.SizeOfRawData])
		}
		p.Sections = append(p.Sections, s)
	}
	// data directory 2 = resource table (dirs start at opt+96 / PE32,
	// opt+112 / PE32+, exactly like exportsDirOffset computes)
	var resRVA, resSize uint32
	ddOff := exportsDirOffset(data, opt)
	if ddOff+3*8+8 <= len(data) {
		resRVA = binary.LittleEndian.Uint32(data[ddOff+2*8:])
		resSize = binary.LittleEndian.Uint32(data[ddOff+2*8+4:])
	}
	if resRVA != 0 && resSize != 0 {
		if base, ok := p.rvaToOff(resRVA); ok {
			p.Resources = walkResources(p, base)
		}
	}
	p.parseExports(opt, optsz)
	return p, nil
}

// dataDirOffset/dataDirDelta intentionally not present: the data-
// directory offset depends on the optional-header magic and is computed
// by exportsDirOffset(data, opt) (opt+96 for PE32, opt+112 for PE32+).

// ---------------------------------------------------------------------------
// ChaCha20 (IETF / RFC 7539): 32-byte key, 96-bit nonce, 32-bit counter
// starting at 0 — verified against the kit's PAYLOAD_DLL resource
// (decryption yields a valid MZ/PE image, see header provenance).
// ---------------------------------------------------------------------------

func rotl(x uint32, n uint) uint32 { return x<<n | x>>(32-n) }

func chachaQR(s *[16]uint32, a, b, c, d int) {
	s[a] += s[b]
	s[d] ^= s[a]
	s[d] = rotl(s[d], 16)
	s[c] += s[d]
	s[b] ^= s[c]
	s[b] = rotl(s[b], 12)
	s[a] += s[b]
	s[d] ^= s[a]
	s[d] = rotl(s[d], 8)
	s[c] += s[d]
	s[b] ^= s[c]
	s[b] = rotl(s[b], 7)
}

// chachaBlock computes one 64-byte keystream block.
func chachaBlock(key, nonce []byte, counter uint32, out *[64]byte) {
	var k [8]uint32
	for i := 0; i < 8; i++ {
		k[i] = binary.LittleEndian.Uint32(key[i*4:])
	}
	var n [3]uint32
	for i := 0; i < 3; i++ {
		n[i] = binary.LittleEndian.Uint32(nonce[i*4:])
	}
	s := [16]uint32{
		0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
		k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7],
		counter, n[0], n[1], n[2],
	}
	w := s
	for i := 0; i < 10; i++ {
		chachaQR(&w, 0, 4, 8, 12)
		chachaQR(&w, 1, 5, 9, 13)
		chachaQR(&w, 2, 6, 10, 14)
		chachaQR(&w, 3, 7, 11, 15)
		chachaQR(&w, 0, 5, 10, 15)
		chachaQR(&w, 1, 6, 11, 12)
		chachaQR(&w, 2, 7, 8, 13)
		chachaQR(&w, 3, 4, 9, 14)
	}
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], w[i]+s[i])
	}
}

// chachaXOR returns data XOR keystream (fresh slice).
func chachaXOR(key, nonce, data []byte) []byte {
	out := make([]byte, len(data))
	var blk [64]byte
	for off, ctr := 0, uint32(0); off < len(data); off, ctr = off+64, ctr+1 {
		chachaBlock(key, nonce, ctr, &blk)
		n := len(data) - off
		if n > 64 {
			n = 64
		}
		for i := 0; i < n; i++ {
			out[off+i] = data[off+i] ^ blk[i]
		}
	}
	return out
}

// looksLikePEHead: is the (decrypted) buffer a plausible MZ start?
// Checks the MZ magic and a sane 4-aligned e_lfanew (block 0 covers 0x40).
func looksLikePEHead(head []byte) bool {
	if len(head) < 0x40 || head[0] != 'M' || head[1] != 'Z' {
		return false
	}
	lfa := binary.LittleEndian.Uint32(head[0x3C:0x40])
	return lfa >= 0x40 && lfa <= 0x4000 && lfa%4 == 0
}

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// cleanASCII returns a printable single-line value (trailing NULs/spaces
// trimmed) or "" if the bytes contain non-printable characters.
func cleanASCII(b []byte) string {
	s := strings.TrimRight(string(b), "\x00 ")
	if s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return ""
		}
	}
	return s
}

func countMatches(hay []byte, needles []string) int {
	n := 0
	for _, s := range needles {
		if bytes.Contains(hay, []byte(s)) {
			n++
		}
	}
	return n
}

func hasWide(hay []byte, s string) bool {
	return bytes.Contains(hay, utf16le(s))
}

func utf16le(s string) []byte {
	out := make([]byte, len(s)*2)
	for i := 0; i < len(s); i++ {
		out[i*2] = s[i]
		out[i*2+1] = 0
	}
	return out
}

func sectionNames(p *peFile) []string {
	out := make([]string, 0, len(p.Sections))
	for _, s := range p.Sections {
		out = append(out, s.Name)
	}
	return out
}

func isUPXForm(p *peFile) bool {
	n := map[string]bool{}
	for _, s := range p.Sections {
		n[s.Name] = true
	}
	return n["UPX0"] && n["UPX1"]
}

func rvaForOffset(p *peFile, off int64) uint32 {
	for _, s := range p.Sections {
		if off >= int64(s.PointerToRawData) && off < int64(s.PointerToRawData)+int64(s.SizeOfRawData) {
			return s.VirtualAddress + uint32(off-int64(s.PointerToRawData))
		}
	}
	return 0
}

// ---------------------------------------------------------------------------
// export table (data directory 0)
// ---------------------------------------------------------------------------

// exportsDirOffset returns the file offset of data directory 0 based on
// the optional-header magic (0x10b = PE32 -> dirs at opt+96, 0x20b = PE32+
// -> opt+112).
func exportsDirOffset(data []byte, opt int) int {
	magic := binary.LittleEndian.Uint16(data[opt:])
	switch magic {
	case 0x20b:
		return opt + 112
	default:
		return opt + 96
	}
}

func (p *peFile) parseExports(opt, optsz int) {
	if optsz < 8 {
		return
	}
	dd := exportsDirOffset(p.Data, opt)
	if dd+8 > len(p.Data) {
		return
	}
	expRVA := binary.LittleEndian.Uint32(p.Data[dd:])
	expSize := binary.LittleEndian.Uint32(p.Data[dd+4:])
	if expRVA == 0 || expSize == 0 {
		return
	}
	off, ok := p.rvaToOff(expRVA)
	if !ok || int(off)+40 > len(p.Data) {
		return
	}
	d := p.Data[off : off+40]
	nNames := binary.LittleEndian.Uint32(d[24:])
	namesRVA := binary.LittleEndian.Uint32(d[32:])
	offNames, ok := p.rvaToOff(namesRVA)
	if !ok {
		return
	}
	for i := uint32(0); i < nNames; i++ {
		o := offNames + int64(i*4)
		if o+4 > int64(len(p.Data)) {
			break
		}
		nrva := binary.LittleEndian.Uint32(p.Data[o:])
		if no, ok := p.rvaToOff(nrva); ok {
			end := no
			for end < int64(len(p.Data)) && p.Data[end] != 0 && end-no < 256 {
				end++
			}
			if end > no {
				p.exports = append(p.exports, string(p.Data[no:end]))
			}
		}
	}
	sort.Strings(p.exports)
}

// ---------------------------------------------------------------------------
// resource tree walk (3 levels: type / name / language)
// ---------------------------------------------------------------------------

func walkResources(p *peFile, base int64) []*resEntry {
	var out []*resEntry
	var walk func(dirOff int64, level int, typeID uint32, id uint32, name string)
	walk = func(dirOff int64, level int, typeID uint32, id uint32, name string) {
		if level > 3 || dirOff+16 > int64(len(p.Data)) {
			return
		}
		entries := int(binary.LittleEndian.Uint16(p.Data[dirOff+12:])) +
			int(binary.LittleEndian.Uint16(p.Data[dirOff+14:]))
		if dirOff+16+int64(entries)*8 > int64(len(p.Data)) {
			return
		}
		for i := 0; i < entries; i++ {
			o := dirOff + 16 + int64(i)*8
			nameOrID := binary.LittleEndian.Uint32(p.Data[o:])
			offsetField := binary.LittleEndian.Uint32(p.Data[o+4:])
			// per-entry locals: name/id established at level 1
			// must not leak into sibling entries of this loop
			entryName, entryID := name, id
			entryType := typeID
			if nameOrID&0x80000000 != 0 {
				// UTF-16 name: first WORD at the string offset is the
				// character COUNT (do not read past it — trailing bytes
				// are other entries' data).
				strOff := base + int64(nameOrID&0x7fffffff)
				var sb strings.Builder
				if strOff+2 <= int64(len(p.Data)) {
					slen := int(binary.LittleEndian.Uint16(p.Data[strOff:]))
					if slen > 256 {
						slen = 256
					}
					for j := 0; j < slen; j++ {
						so := strOff + 2 + int64(j*2)
						if so+2 > int64(len(p.Data)) {
							break
						}
						ch := binary.LittleEndian.Uint16(p.Data[so:])
						if ch == 0 {
							break
						}
						sb.WriteRune(rune(ch))
					}
				}
				if level == 1 {
					entryName = sb.String()
				}
				// level 0: named resource types — not used by this kit.
			} else {
				if level == 0 {
					entryType = nameOrID
				} else if level == 1 {
					entryID = nameOrID
				}
				// level >= 2 (language) ids do NOT overwrite the
				// resource name/id established at level 1.
			}
			if offsetField&0x80000000 != 0 {
				walk(base+int64(offsetField&0x7fffffff), level+1, entryType, entryID, entryName)
			} else {
				// leaf: OffsetToData at the language level is an
				// IMAGE_RESOURCE_DATA_ENTRY located SECTION-RELATIVE
				// (all offsets inside the resource directory are relative
				// to the resource section base, per the PE spec). The data
				// entry itself then holds the absolute DataRVA.
				eo := base + int64(offsetField&0x7fffffff)
				if eo+16 <= int64(len(p.Data)) {
					dataRVA := binary.LittleEndian.Uint32(p.Data[eo:])
					size := binary.LittleEndian.Uint32(p.Data[eo+4:])
					if lo, ok := p.rvaToOff(dataRVA); ok {
						out = append(out, &resEntry{
							TypeID: entryType, NameID: entryID, Name: entryName,
							RVA: dataRVA, Size: size, Offset: lo,
						})
					}
				}
			}
		}
	}
	walk(base, 0, 0, 0, "")
	sort.Slice(out, func(i, j int) bool {
		if out[i].TypeID != out[j].TypeID {
			return out[i].TypeID < out[j].TypeID
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].NameID < out[j].NameID
	})
	return out
}

// resourceData returns the bytes of a resource entry, bounds-checked with
// a 64MB sanity cap.
func (p *peFile) resourceData(e *resEntry) []byte {
	if e.Offset < 0 || e.Offset >= int64(len(p.Data)) {
		return nil
	}
	n := uint64(e.Size)
	if n > uint64(len(p.Data))-uint64(e.Offset) {
		n = uint64(len(p.Data)) - uint64(e.Offset)
	}
	if n > 64<<20 {
		n = 64 << 20
	}
	return p.Data[e.Offset : uint64(e.Offset)+n]
}

// ---------------------------------------------------------------------------
// key recovery
// ---------------------------------------------------------------------------

type keyHit struct {
	Key        []byte
	Nonce      []byte
	FileOffset int64 // -1 when the key is not present in this file
	RVA        uint32
	Provenance string
}

// findKitKeyBlob returns the file offset of the fixed kit keyblob or -1.
func findKitKeyBlob(data []byte) int64 {
	return int64(bytes.Index(data, kitKeyBlob))
}

// scanForPayloadKey brute-scans 8-byte-aligned 44-byte windows of the
// low-entropy data sections for a key||nonce that decrypts encHead to a
// valid MZ start. Bounded to maxCandidates windows (cheap: one ChaCha
// block per candidate).
func scanForPayloadKey(p *peFile, encHead []byte, maxCandidates int) *keyHit {
	if len(encHead) < 64 {
		return nil
	}
	tried := 0
	var blk [64]byte
	head := make([]byte, 64)
	for _, s := range p.Sections {
		if s.SizeOfRawData == 0 || s.Entropy > 7.0 || s.SizeOfRawData > 8<<20 {
			continue
		}
		if strings.HasPrefix(s.Name, "UPX") || s.Name == ".rsrc" || s.Name == ".pdata" {
			continue
		}
		start := int64(s.PointerToRawData)
		end := int64(s.PointerToRawData) + int64(s.SizeOfRawData) - 44
		for off := start; off <= end; off += 8 {
			if tried++; tried > maxCandidates {
				return nil
			}
			key := p.Data[off : off+32]
			nonce := p.Data[off+32 : off+44]
			chachaBlock(key, nonce, 0, &blk)
			for i := 0; i < 64; i++ {
				head[i] = encHead[i] ^ blk[i]
			}
			if looksLikePEHead(head) {
				return &keyHit{
					Key:        append([]byte(nil), key...),
					Nonce:      append([]byte(nil), nonce...),
					FileOffset: off,
					RVA:        s.VirtualAddress + uint32(off-int64(s.PointerToRawData)),
					Provenance: "generic data-section scan: 44-byte key||nonce window decrypts the resource head to a valid MZ (re-keyed template?)",
				}
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// payload (lineage D) classification — mirrors raven_suite.yar
// ---------------------------------------------------------------------------

type payloadTraits struct {
	FptableSection   bool
	ReflectiveExport bool
	APPBStrings      int
	SQLQueries       int
	BrowserNames     int
	ChainingModeGCM  bool
	UnsupportedHost  bool
}

func classifyPayload(p *peFile) (payloadTraits, bool) {
	t := payloadTraits{}
	for _, s := range p.Sections {
		if s.Name == ".fptable" {
			t.FptableSection = true
		}
	}
	for _, e := range p.exports {
		if e == "ReflectiveLoader" {
			t.ReflectiveExport = true
		}
	}
	t.APPBStrings = countMatches(p.Data, payloadAppB)
	t.SQLQueries = countMatches(p.Data, payloadSQL)
	for _, b := range payloadBrowsersWide {
		if hasWide(p.Data, b) {
			t.BrowserNames++
		}
	}
	t.ChainingModeGCM = hasWide(p.Data, "ChainingModeGCM")
	t.UnsupportedHost = bytes.Contains(p.Data, []byte("Unsupported host process: "))
	matched := p.Machine == 0x8664 && t.FptableSection && t.ReflectiveExport &&
		t.APPBStrings >= 3 && t.SQLQueries >= 2 && t.BrowserNames >= 2 &&
		t.ChainingModeGCM && t.UnsupportedHost
	return t, matched
}

// ---------------------------------------------------------------------------
// IOC collection (observed bytes only)
// ---------------------------------------------------------------------------

func otherIOCs(p *peFile) []string {
	var o []string
	d := p.Data
	for _, sp := range stagingPaths {
		if bytes.Contains(d, []byte(sp)) || hasWide(d, sp) {
			o = append(o, "staging_path:"+sp)
		}
	}
	if hasWide(d, pipePrefix) {
		o = append(o, "named_pipe:"+pipePrefix)
	}
	var probes []string
	for _, s := range serviceProbes {
		if bytes.Contains(d, []byte(s+"\x00")) {
			probes = append(probes, s)
		}
	}
	if len(probes) > 0 {
		o = append(o, "service_probe_table:"+strings.Join(probes, ","))
	}
	for _, s := range []string{"RavenStealer Report for ", "RavenStealer execution completed"} {
		if bytes.Contains(d, []byte(s)) {
			o = append(o, "report_marker:"+s)
		}
	}
	return o
}

func campaignList(token, chat string) []string {
	var c []string
	if token != "" {
		c = append(c, "telegram_bot_token:"+token+" (config-supplied per build, RCDATA 102)")
	}
	if chat != "" {
		c = append(c, "telegram_chat_id:"+chat+" (config-supplied per build, RCDATA 103)")
	}
	return c
}

// ---------------------------------------------------------------------------
// per-form analysis
// ---------------------------------------------------------------------------

// handleStubConfig extracts RCDATA 102/103, then handles the PAYLOAD_DLL.
func handleStubConfig(p *peFile, out map[string]any, notes *[]string, form string) {
	cfg := map[string]any{}
	out["config"] = cfg

	var payloadRes, res102, res103 *resEntry
	for _, r := range p.Resources {
		if r.TypeID != 10 {
			continue
		}
		switch {
		case r.Name == "PAYLOAD_DLL":
			payloadRes = r
		case r.Name == "" && r.NameID == 102:
			res102 = r
		case r.Name == "" && r.NameID == 103:
			res103 = r
		}
	}
	token, chat := "", ""
	if res102 != nil {
		if v := cleanASCII(p.resourceData(res102)); v != "" {
			token = v
			cfg["telegram_bot_token"] = v
			cfg["telegram_bot_token_resource"] = map[string]any{"resource": "RCDATA/102", "size": res102.Size}
		}
	}
	if res103 != nil {
		if v := cleanASCII(p.resourceData(res103)); v != "" {
			chat = v
			cfg["telegram_chat_id"] = v
			cfg["telegram_chat_id_resource"] = map[string]any{"resource": "RCDATA/103", "size": res103.Size}
		}
	}
	// The built-stub convention is 102=token / 103=chat id; the shipped
	// template has SWAPPED placeholders. Report contents verbatim and
	// flag shape anomalies instead of silently re-labelling.
	if token != "" && chat != "" && !strings.Contains(token, ":") && strings.HasPrefix(chat, "-100") {
		*notes = append(*notes, "resource 102/103 contents look swapped relative to the built-stub convention (102=token, 103=chat id); values reported verbatim")
	}
	*notes = append(*notes, "exfil channel: Telegram Bot API (api.telegram.org) with the config-supplied bot token + chat id; no hard-coded C2 host in the sample")
	out["iocs"] = map[string]any{
		"c2":       []string{},
		"campaign": campaignList(token, chat),
		"other":    otherIOCs(p),
	}
	if payloadRes != nil {
		handlePayloadResource(p, payloadRes, out, notes, form)
	}
}

// handlePayloadResource: hash the encrypted resource, recover the key,
// decrypt, verify MZ, classify the inner DLL, map to suite rules.
func handlePayloadResource(p *peFile, res *resEntry, out map[string]any, notes *[]string, form string) {
	enc := p.resourceData(res)
	if len(enc) < 64 {
		*notes = append(*notes, "PAYLOAD_DLL resource present but too small to analyse")
		return
	}
	encSHA := sha256Hex(enc)
	fmt.Printf("[raven] PAYLOAD_DLL resource: %d bytes, sha256 %s\n", len(enc), encSHA)

	// ---- key recovery (strategy 1: kit constant; 2: generic scan;
	// 3: documented kit fallback for the UPX form) ----
	var hit *keyHit
	if off := findKitKeyBlob(p.Data); off >= 0 {
		hit = &keyHit{
			Key:        append([]byte(nil), kitKeyBlob[:32]...),
			Nonce:      append([]byte(nil), kitKeyBlob[32:]...),
			FileOffset: off,
			RVA:        rvaForOffset(p, off),
			Provenance: "kit template keyblob present in this file (fixed 44-byte key||nonce, djb ChaCha20 test-vector constants)",
		}
	}
	if hit == nil {
		hit = scanForPayloadKey(p, enc[:64], 1_000_000)
	}
	if hit == nil && isUPXForm(p) {
		hit = &keyHit{
			Key:        append([]byte(nil), kitKeyBlob[:32]...),
			Nonce:      append([]byte(nil), kitKeyBlob[32:]...),
			FileOffset: -1,
			Provenance: "kit_template_constant fallback (key NOT present in this packed file: UPX0/UPX1 compress .rdata; the key lives in the unpacked stub .rdata — file offset 0x284608 / rva 0x285A08 — and in the builder's embedded RESOURCE_1 template); decryption is attempted and MZ-verified below (verification fails if this build was re-keyed)",
		}
	}

	payload := map[string]any{
		"resource_name": "PAYLOAD_DLL",
		"resource_type": "RCDATA",
		"resource_size": len(enc),
		"encrypted": map[string]any{
			"sha256": encSHA, "size": len(enc),
			"entropy_head": math.Round(entropyOf(enc[:64])*1000) / 1000,
		},
		"cipher":          "ChaCha20 (IETF RFC7539 construction, 96-bit nonce, counter starts at 0)",
		"key_derivable":   hit != nil,
		"key_file_offset": nil,
		"key_rva":         nil,
		"key_provenance":  "",
		"decrypted":       false,
		"mz_verified":     false,
		"sha256":          nil,
		"size":            0,
		"inner_pe":        nil,
		"suite_rules":     []string{},
		"notes":           "",
	}
	if hit != nil {
		payload["key_sha256"] = sha256Hex(hit.Key)
		payload["key_hex"] = hex.EncodeToString(hit.Key)
		payload["nonce_hex"] = hex.EncodeToString(hit.Nonce)
		payload["key_provenance"] = hit.Provenance
		if hit.FileOffset >= 0 {
			payload["key_file_offset"] = fmt.Sprintf("0x%X", hit.FileOffset)
			if hit.RVA != 0 {
				payload["key_rva"] = fmt.Sprintf("0x%X", hit.RVA)
			}
		}
		fmt.Printf("[raven] chacha20 key recovered: %s\n", hit.Provenance)

		dec := chachaXOR(hit.Key, hit.Nonce, enc)
		if looksLikePEHead(dec[:64]) {
			payload["decrypted"] = true
			payload["mz_verified"] = true
			payload["key_derivable"] = true
			payload["sha256"] = sha256Hex(dec)
			payload["size"] = len(dec)
			fmt.Printf("[raven] payload decrypted and MZ-verified: sha256 %v (%d bytes)\n", payload["sha256"], len(dec))
			if inner, err := parsePE(dec); err == nil {
				traits, matched := classifyPayload(inner)
				payload["inner_pe"] = map[string]any{
					"machine":  fmt.Sprintf("0x%X", inner.Machine),
					"sections": sectionNames(inner),
					"exports":  inner.exports,
					"fptable":  traits.FptableSection,
					"traits": map[string]any{
						"appb_strings":         traits.APPBStrings,
						"sqlite_queries":       traits.SQLQueries,
						"wide_browser_names":   traits.BrowserNames,
						"chaining_mode_gcm":    traits.ChainingModeGCM,
						"unsupported_host_msg": traits.UnsupportedHost,
					},
				}
				if matched {
					payload["suite_rules"] = []string{"RAVEN_Payload_Core_DLL (weight 5)"}
					*notes = append(*notes, "inner payload DLL satisfies RAVEN_Payload_Core_DLL (expected family-score contribution: 5)")
				} else {
					*notes = append(*notes, "inner payload DLL decrypted and MZ-verified but did not satisfy the full RAVEN_Payload_Core_DLL trait set (see payload.inner_pe.traits)")
				}
			} else {
				*notes = append(*notes, "decrypted payload has an MZ/PE head but full PE parse failed: "+err.Error())
			}
		} else {
			// the recovered/fallback key did NOT decrypt this payload: the
			// key is NOT statically derivable from this sample.
			payload["key_derivable"] = false
			if isUPXForm(p) {
				payload["notes"] = "key not statically derivable from the packed file: UPX0/UPX1 compress .rdata (the 44-byte key||nonce lives in the UNPACKED stub .rdata, file offset 0x284608 / rva 0x285A08 in the unpacked form; also present in the builder's embedded RESOURCE_1). This build is NOT encrypted with the kit template default — it carries a re-keyed template; obtain the key from the unpacked stub or the builder's embedded template"
				*notes = append(*notes, "payload NOT decrypted: this packed build carries a re-keyed template; key not statically derivable from the packed file (see payload.notes for the documented key location)")
			} else {
				payload["notes"] = "key recovery produced a key but decryption failed the MZ check — treat the key as NOT derivable from this sample"
				*notes = append(*notes, "key recovery produced a key but decryption failed the MZ check (unexpected; treat as not verified)")
			}
		}
	} else {
		payload["notes"] = "no ChaCha20 key statically derivable from this sample: kit keyblob not found and no data-section candidate window decrypts the resource head to a valid MZ"
		*notes = append(*notes, "payload NOT decrypted: key not statically derivable (see payload.notes)")
	}
	if form == "delphi_builder" {
		out["embedded_stub_payload"] = payload
	} else {
		out["payload"] = payload
	}
	arts, _ := out["artifacts"].([]map[string]any)
	out["artifacts"] = append(arts, map[string]any{
		"type": "encrypted_payload_rcdata",
		"detail": fmt.Sprintf("RCDATA/PAYLOAD_DLL %d bytes sha256 %s; decrypted=%v mz_verified=%v",
			len(enc), encSHA, payload["decrypted"], payload["mz_verified"]),
	})
}

// handleBuilder analyses lineage [A]: the Delphi builder + embedded stub.
func handleBuilder(p *peFile, out map[string]any, notes *[]string, embedded *resEntry) {
	out["components"] = append(out["components"].([]string), "delphi_builder")

	found := []string{}
	for _, c := range builderCaptions {
		if bytes.Contains(p.Data, []byte(c)) {
			found = append(found, c)
		}
	}
	out["builder"] = map[string]any{
		"gui":                "Delphi (TPF0 forms, AlphaControls skin set, x86)",
		"captions_found":     found,
		"output_file_name":   "RavenStealer.exe",
		"pack_option":        "Pack With (UPX) — the kit ships the stock UPX 5.0.1 upx.exe alongside the builder",
		"exfil_option_names": []string{"Build Payload [ Telegram ]", "Get Logs By  GoFile.IO ~ No File Size Limit!"},
	}
	out["config"] = map[string]any{
		"note": "builder carries no live operator config; the embedded stub template ships placeholder tokens in its own RCDATA 102/103",
	}

	if embedded != nil {
		blob := p.resourceData(embedded)
		fmt.Printf("[raven] embedded stub template: %d bytes in RCDATA/RESOURCE_1\n", len(blob))
		out["builder"].(map[string]any)["embedded_stub_template"] = map[string]any{
			"resource": "RCDATA/RESOURCE_1",
			"size":     len(blob),
			"sha256":   sha256Hex(blob),
		}
		if tpl, err := parsePE(blob); err == nil {
			cfg := map[string]any{}
			var tres102, tres103 *resEntry
			for _, r := range tpl.Resources {
				if r.TypeID == 10 {
					if r.Name == "" && r.NameID == 102 {
						tres102 = r
					}
					if r.Name == "" && r.NameID == 103 {
						tres103 = r
					}
				}
			}
			if tres102 != nil {
				if v := cleanASCII(tpl.resourceData(tres102)); v != "" {
					cfg["template_rcdata_102"] = v
				}
			}
			if tres103 != nil {
				if v := cleanASCII(tpl.resourceData(tres103)); v != "" {
					cfg["template_rcdata_103"] = v
				}
			}
			cfg["note"] = "template placeholders are shipped swapped vs the built-stub convention (102=\"YOUR_CHAT_ID \", 103=\"YOUR_BOT_TOKEN \"); the builder writes the real token to 102 and the chat id to 103 in its output"
			out["config"] = cfg
			for _, r := range tpl.Resources {
				if r.TypeID == 10 && r.Name == "PAYLOAD_DLL" {
					handlePayloadResource(tpl, r, out, notes, "delphi_builder")
					break
				}
			}
		} else {
			*notes = append(*notes, "embedded stub template is not a parseable PE (unexpected)")
		}
	} else {
		*notes = append(*notes, "builder identified by captions only: no RCDATA RESOURCE_1 embedded template found (variant?)")
	}
	out["iocs"] = map[string]any{
		"c2":       []string{},
		"campaign": []string{"builder icon set markers \"Raven Botnet (1)\" / \"Raven Botnet - 1\""},
		"other":    otherIOCs(p),
	}
}

// handleStandalonePayload: the input itself is the lineage [D] core DLL.
func handleStandalonePayload(p *peFile, out map[string]any, notes *[]string) {
	traits, matched := classifyPayload(p)
	out["form"] = "payload_core_dll"
	out["components"] = []string{"payload_core_dll"}
	out["config"] = map[string]any{
		"note": "core payload DLL carries no static config; it receives the Telegram token/chat id from the stub over the ChromeDecryptIPC_ pipe",
	}
	payload := map[string]any{
		"sha256": sha256Hex(p.Data),
		"size":   len(p.Data),
		"inner_pe": map[string]any{
			"machine":  fmt.Sprintf("0x%X", p.Machine),
			"sections": sectionNames(p),
			"exports":  p.exports,
			"fptable":  traits.FptableSection,
			"traits": map[string]any{
				"appb_strings":         traits.APPBStrings,
				"sqlite_queries":       traits.SQLQueries,
				"wide_browser_names":   traits.BrowserNames,
				"chaining_mode_gcm":    traits.ChainingModeGCM,
				"unsupported_host_msg": traits.UnsupportedHost,
			},
		},
		"suite_rules": []string{},
	}
	if matched {
		payload["suite_rules"] = []string{"RAVEN_Payload_Core_DLL (weight 5)"}
	}
	out["payload"] = payload
	out["iocs"] = map[string]any{
		"c2":       []string{},
		"campaign": []string{},
		"other":    otherIOCs(p),
	}
	*notes = append(*notes, "input classified as the Raven Chromium core payload DLL (ReflectiveLoader export + .fptable + APPB trait set)")
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[raven] usage: ravenextractor <sample-path>")
		os.Exit(2)
	}
	path := os.Args[1]
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[raven] cannot read %s: %v\n", path, err)
		os.Exit(2)
	}
	fmt.Printf("[raven] RavenExtractor %s — %s (%d bytes)\n", version, path, len(data))

	out := map[string]any{
		"tool":    "RavenExtractor",
		"version": version,
		"input": map[string]any{
			"path":   path,
			"size":   len(data),
			"sha256": sha256Hex(data),
		},
		"family":     "Raven",
		"identified": false,
		"form":       "unknown",
		"components": []string{},
		"config":     map[string]any{},
		"iocs":       map[string]any{"c2": []string{}, "campaign": []string{}, "other": []string{}},
		"artifacts":  []map[string]any{},
		"notes":      "",
	}
	notes := []string{}

	p, perr := parsePE(data)
	if perr != nil {
		notes = append(notes, "not a parseable PE: "+perr.Error())
		fmt.Printf("[raven] %s\n", notes[len(notes)-1])
	} else {
		var payloadRes, embeddedStub *resEntry
		for _, r := range p.Resources {
			if r.TypeID == 10 {
				if r.Name == "PAYLOAD_DLL" {
					payloadRes = r
				}
				if r.Name == "RESOURCE_1" && r.Size > 0x100000 {
					embeddedStub = r
				}
			}
		}
		switch {
		case payloadRes != nil:
			form, comps := "stub_loader", []string{"stub_loader"}
			if isUPXForm(p) {
				form, comps = "upx_packed_stub", []string{"upx_packed_stub", "stub_loader"}
				notes = append(notes, "UPX-packed delivery form: the .rsrc tree (102/103/PAYLOAD_DLL) survives packing verbatim; generic UPX detection + unpacking are upstream pipeline stages")
			}
			out["form"] = form
			out["components"] = comps
			out["identified"] = true
			fmt.Printf("[raven] form: %s (RCDATA PAYLOAD_DLL + config resources present)\n", form)
			handleStubConfig(p, out, &notes, form)
		case embeddedStub != nil:
			out["identified"] = true
			out["form"] = "delphi_builder"
			fmt.Printf("[raven] form: delphi_builder (RCDATA RESOURCE_1 embedded stub template)\n")
			handleBuilder(p, out, &notes, embeddedStub)
		default:
			hits := 0
			for _, c := range builderCaptions[:7] {
				if bytes.Contains(data, []byte(c)) {
					hits++
				}
			}
			if _, matched := classifyPayload(p); matched {
				out["identified"] = true
				fmt.Printf("[raven] form: payload_core_dll (standalone)\n")
				handleStandalonePayload(p, out, &notes)
			} else if hits >= 3 {
				out["identified"] = true
				out["form"] = "delphi_builder"
				fmt.Printf("[raven] form: delphi_builder (caption cluster)\n")
				handleBuilder(p, out, &notes, nil)
			} else {
				notes = append(notes, "no Raven structures found: no RCDATA PAYLOAD_DLL, no RCDATA 102/103, no builder caption cluster, no .fptable+ReflectiveLoader+APPB payload traits")
			}
		}
		if off := findKitKeyBlob(data); off >= 0 {
			arts, _ := out["artifacts"].([]map[string]any)
			out["artifacts"] = append(arts, map[string]any{
				"type":        "chacha20_keyblob",
				"note":        "fixed kit 44-byte key||nonce blob present in file bytes",
				"file_offset": fmt.Sprintf("0x%X", off),
			})
		}
	}
	out["notes"] = strings.Join(notes, "; ")

	blob, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "[raven] json marshal failed: %v\n", err)
		os.Exit(3)
	}
	name := "Raven_extractor_output.json"
	if err := os.WriteFile(name, blob, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "[raven] cannot write %s: %v\n", name, err)
		os.Exit(3)
	}
	abs, _ := filepath.Abs(name)
	fmt.Printf("[raven] wrote %s (%d bytes), identified=%v\n", name, len(blob), out["identified"])
	fmt.Printf("KSEXTRACT:JSONFILE:%s\n", abs)
}
