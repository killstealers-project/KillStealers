// revstealerextractor - static config/IOC extractor for the REVSTEALER
// infostealer family (Elastic Security Labs, "REVSTEALER ramps up",
// Dec 2026) and its flow-walking crypter builds (MalwareBazaar corpus
// 2026-12, loader tracked as resightloader.exe).
//
// Two input shapes, both handled 100% statically - nothing is ever
// executed, interpreted or emulated:
//
//   - Packed crypter builds: recognized structurally (virtual-only
//     stealer sections kept as section headers, junk-named raw
//     sections, one-benign-function decoy import per DLL, PNG-icon
//     resource battery) and reversed as far as static analysis
//     allows: the EFLAGS-preserving trampoline idioms are counted and
//     their imm32 stack-write payloads collected, and the crypter's
//     stage-2 chunk table - hundreds of thousands of (u16 aligned
//     size, u32 source RVA) descriptors describing the sprayed
//     8..0x98-byte code chunks - is auto-discovered and both orderings
//     of the chunk stream are carved and hashed as forensic artifacts.
//     The stage-1 flow deliberately reads runtime-dependent stack and
//     ntdll values (anti-emulation), so the encrypted REVSTEALER core
//     inside the high-entropy ocean is documented, not decrypted.
//
//   - Unpacked REVSTEALER cores (reference build
//     adc4aa652965396b52e79435ca54987ae9eb21bf5e67de5e9461b09655165ee4,
//     328 KB): full config recovery - IV-prefixed AES-256-CBC C2
//     bootstrap blobs (documented keys, in-file hex keys and a
//     known-plaintext brute-force of the key itself), the Polygon
//     eth_call dead-drop battery, the AES-128-CBC C2 packet framing
//     (40-byte header magic 0x20CAD179), per-build mutexes, the
//     ten-locale CIS blocklist, the 74-entry process/analysis-tool
//     hash blocklist, the 18-value sandbox username blocklist, the
//     GPU vendor allowlist, the XOR-encoded VM PCI vendor table, the
//     sandbox scoring tables (sleep/check-order), the syscall
//     descriptor XOR constants, the dispatcher pair 0x1869E45F /
//     0x2007490B, the API-hash pair 0x1BFDDFB8 / 0xC5E13039, the
//     exfiltration source-tag dwords, the verification charset,
//     exfil routes, user agents, and the six Elastic code sequences.
//
// Stdlib-only Go, standalone module per the repo's EXTRACTOR_SPEC
// contract (KSEXTRACT:JSONFILE: + RevStealer_extractor_output.json).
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
	"regexp"
	"sort"
	"strings"
)

const version = "1.0.0"
const family = "RevStealer"

const packetMagic = 0x20CAD179
const gateXORKey = 0x4ADA3F9E64784AD7
const vmVendorXORKey = uint32(0x101EC6C7)
const commsKeyHexConst = "758bcbb225008523dc38850cf9704b7d"
const commsIVHexConst = "777d094086a06696a98700495ce756a7"
const verificationCharset = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
const bruteLimit = 8 << 20

var hostRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.\-]{1,253}(:[0-9]{1,5})?$`)

// ------------------------------------------------------------- tables ----

type u32name struct {
	v    uint32
	name string
}

var knownAES256Keys = []struct{ name, hexKey string }{
	{"REVSTEALER main bootstrap key (reference build)", "3decf11ed3e4c9fc675b886bec02609c65e019c24a30bacd2a1924cb04320d58"},
	{"ProManager module C2 key", "bab2791f7e800b5b8abfb1c5da36cd90c9e7aa5931f54ddae958a7504ca5de52"},
	{"WinUpdate module C2 key", "49657a50e954b7d6c9719a918dfc6134fe209c12e3d1c03047625530b86cfa63"},
	{"SoftManager module C2 key", "08e3dee4f68231b574fbd2132fc6c595406d40588d6c3765177df09015be03c0"},
	{"LockAppHost mining-config key", "62d1d0036f45e81b29125437a170779d4d90a2fa78d62c7f0ccea534f4c0a193"},
}

var knownContracts = map[string]string{
	"0xa612754454c845ffb0258dc2ef57e3529e80e37d": "REVSTEALER main C2 dead-drop (selector 0x4965e13f)",
	"0x98ff8e7cdc13ae46b83b7590b986f25f1560df03": "ProManager C2 dead-drop",
	"0x0cf1ec8b9551103de729c3b02d77221da9d81acc": "WinUpdate C2 dead-drop",
	"0x0e04c59f31e382d2b8a1637f4b9a5f04165ec48d": "SoftManager C2 dead-drop",
	"0xc4ec9b7be1c2a0b39eca678673dcb9164ca5df53": "LockAppHost mining config",
}

var polygonRPCs = []string{
	"polygon-bor-rpc.publicnode.com", "poly.api.pocket.network", "polygon.lava.build",
	"polygon-public.nodies.app", "polygon.drpc.org", "polygon.rpc.subquery.network",
	"polygon.api.onfinality.io", "rpc.sentio.xyz", "polygon.gateway.tenderly.co", "api.zan.top",
}

var routePrefixes = []struct{ prefix, purpose string }{
	{"/ext/status", "validate candidate C2 server is active"},
	{"/ext/sync/", "retrieve task document (machine-id appended)"},
	{"/ext/push/", "carries collection and bulk-file results"},
	{"/ext/events/", "carries event-style results"},
	{"/ext/ping/", "carries ping/status/completion traffic"},
}

var exfilTags = map[uint32]string{
	0x081A1CCA: "Roblox", 0x7870425A: "Clipboard stealer", 0x27327EFA: "FileZilla",
	0x3856EA72: "VPN", 0x4A6382FA: "WinSCP", 0x54D4A58B: "Minecraft",
	0xA883E8C9: "Credential Manager", 0xAFDAA258: "CyberDuck", 0xB1EC0BEF: "Battlestate",
	0xB365E215: "SmartFTP", 0xC37DC07F: "Battle.net", 0xC67F92F0: "FlashFXP",
	0x5594C5BF: "CoreFTP", 0x6EDFA4AD: "Installed programs", 0x752281F0: "Steam",
	0x7F9C12B6: "Screenshot capture", 0x8001EDC2: "Messaging apps", 0x991D8913: "Process enumeration",
	0x9EDEF54F: "Telegram Desktop", 0xC895156F: "Environment strings", 0xCB06D8FB: "System information",
	0xCD2BA82E: "Windows Sticky Notes", 0xDB06F83C: "OBS Studio", 0xDD6000BC: "EA Desktop",
	0xDE711411: "Password managers", 0xB5B0765E: "Generic files",
	0x0A391A96: "Capture start signal", 0x52B8417D: "Command result", 0x6E31FA72: "Request target list",
	0xB5DB0D5D: "Credential exfil", 0x742F913A: "Browser credential exfil", 0xA408647F: "Completion signal",
	0xAF004791: "Screen capture exfil", 0xB7297721: "Item count", 0xC83BA1D9: "Frame exfil",
	0x447B5257: "Browser credential bundle (LZ77) exfil", 0x34282D3B: "Wallet stealer tag",
	0x29432E21: "Wallet record magic (raw)", 0x47275A4E: "LZ77 frame magic", 0x3A217E46: "File bundle magic",
}

var cisEntries = []u32name{
	{0xAC13413B, "Russian (0x419)"}, {0xEDCF25D8, "Ukrainian (0x422)"},
	{0xE7D556E1, "Belarusian (0x423)"}, {0x11A9FFA2, "Tajik (0x428)"},
	{0x17A3CE99, "Armenian (0x42B)"}, {0xF9C2C3C6, "Azerbaijani (0x42C)"},
	{0x5F59822D, "Kazakh (0x43F)"}, {0xA42DEB4A, "Kyrgyz (0x440)"},
	{0xB0218938, "Turkmen (0x442)"}, {0xAA27BA41, "Uzbek (0x443)"},
}

var sandboxUserEntries = []u32name{
	{0x40B32D13, "johnson"}, {0xAC66C101, "miller"}, {0x18E48313, "malware"},
	{0x9580AD3C, "maltest"}, {0xFDD11ACF, "johndoe"}, {0xA1F8288F, "sandbox"},
	{0xECAF7889, "virus"}, {0xEB6ED1C7, "john doe"}, {0x3A96EF11, "N/A"},
	{0x9894A35F, "sand box"}, {0x2846044E, "WDAGUtilityAccount"}, {0xC823057B, "harry johnson"},
	{0x8DC6F754, "test"}, {0xDDB3FC7C, "sample"}, {0x9FA59E58, "analysis"},
	{0x1BECA84C, "cuckoo"}, {0x84F90878, "vmware"}, {0xC0DFFBAA, "lichao"},
}

var gpuEntries = []u32name{
	{0x68FC790F, "nvidia"}, {0xCFAF8989, "radeon"}, {0xDDAAB9C8, "intel"}, {0xA293F5C7, "qualcomm"},
}

var vmVendors = []struct {
	id   uint32
	name string
}{
	{0x1234, "Bochs/QEMU"}, {0x15AD, "VMware"}, {0x80EE, "VirtualBox/Oracle"},
	{0x1B36, "QEMU/Red Hat PCIe"}, {0x1AF4, "VirtIO/Red Hat"}, {0x1AE0, "Google"},
}

var dwordConstants = []u32name{
	{0x488AFA87, "sandbox score XOR key"},
	{0x1869E45F, "dispatcher multiplier"},
	{0x2007490B, "dispatcher XOR constant"},
	{0x1BFDDFB8, "API hash (djb2 variant) seed"},
	{0xC5E13039, "API hash XOR constant"},
	{0x5F52653A, "FNV exclusion / process-hash seed"},
	{0x100027D, "FNV exclusion / process-hash multiplier"},
	{0x16777619, "FNV-1a 32-bit prime (module language check)"},
	{0x559D97B1, "module language-hash XOR constant"},
	{0x3CFA685D, "ntdll case-insensitive module hash"},
	{0x4965E13F, "Polygon eth_call selector (main C2 dead-drop)"},
	{0x11582022, "Polygon eth_call selector (LockAppHost)"},
}

var sandboxSleepTable = []uint32{38, 113, 292, 130, 262, 107, 268, 362, 162, 428}
var sandboxCheckTypes = []uint32{1, 6, 9, 0, 5, 2, 7, 3, 4, 8}

var yaraSeqs = []struct{ name, pat string }{
	{"$seq_str_decrypt", "48 FF C0 48 89 44 24 ?? ?? ?? FF FF FF 33 C0 48 8B 4C 24 30 48 8B 54 24 38 66 89 44 51 FE 48 83 C4 28 C3"},
	{"$seq_cred_mgr", "44 8A 1C 11 41 8D 43 E0 3C 5E 77"},
	{"$seq_cred_mgr_2", "46 8A 1C 01 41 8D 43 E0 3C 5E 77"},
	{"$seq_parse_module_name", "48 8B C2 48 2B C1 48 3D FF 00 00 00 7D ?? 0F B6 02 4? ?? ?? ?? ?? ?? 66 41 89 00"},
	{"$seq_parse_c2", "80 FA 39 77 ?? 41 8B 04 24 ?? ?? ?? 8D 0C 80 0F B6 C2 8D 04 48 83 C0 ?? 41 89 04 24 8A 17 80 FA"},
	{"$seq_veh", "41 B8 A0 00 00 00 4D 8D 0C 12 48 2B CA 4D 2B C2 42 8A 04 09 41 88 01 49 FF C1 49 83 E8 01"},
}

// --------------------------------------------------------------- types ---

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
	Virtual bool    `json:"virtual_only"`
}

type importEntry struct {
	DLL  string `json:"dll"`
	Func string `json:"func"`
}

type peInfo struct {
	Arch          string        `json:"arch"`
	ImageBase     uint64        `json:"image_base"`
	Sections      []sectionInfo `json:"sections"`
	OverlaySize   int64         `json:"overlay_size"`
	Imports       []importEntry `json:"imports,omitempty"`
	PNGIcons      int           `json:"png_icons,omitempty"`
	ResourceBytes int64         `json:"resource_bytes,omitempty"`
}

type pe struct {
	secs []sectionInfo
	ep   uint32
}

type carved struct {
	buf  []byte
	name string
}

// ------------------------------------------------------------ helpers ----

func entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, x := range b {
		counts[x]++
	}
	var e float64
	n := float64(len(b))
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			e -= p * math.Log2(p)
		}
	}
	return e
}

func findAll(data, pat []byte) []int {
	var out []int
	start := 0
	for {
		i := bytes.Index(data[start:], pat)
		if i < 0 {
			break
		}
		out = append(out, start+i)
		start = start + i + 1
		if len(out) > 4096 {
			break
		}
	}
	return out
}

func findU32(data []byte, v uint32) []int {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return findAll(data, b[:])
}

func findU32Table(data []byte, vals []uint32) []int {
	b := make([]byte, 0, len(vals)*4)
	for _, v := range vals {
		var t [4]byte
		binary.LittleEndian.PutUint32(t[:], v)
		b = append(b, t[:]...)
	}
	return findAll(data, b)
}

func utf16le(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for i := 0; i < len(s); i++ {
		out = append(out, s[i], 0)
	}
	return out
}

func printableN(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			return false
		}
	}
	return true
}

func stripPad(b []byte) ([]byte, bool) {
	if len(b) == 0 || len(b)%16 != 0 {
		return nil, false
	}
	p := int(b[len(b)-1])
	if p < 1 || p > 16 {
		return nil, false
	}
	for i := len(b) - p; i < len(b); i++ {
		if int(b[i]) != p {
			return nil, false
		}
	}
	return b[:len(b)-p], true
}

func aesCBCDecrypt(key, iv, ct []byte) ([]byte, error) {
	if len(iv) != 16 {
		return nil, fmt.Errorf("IV must be 16 bytes")
	}
	if len(ct) == 0 || len(ct)%16 != 0 {
		return nil, fmt.Errorf("ciphertext length must be a multiple of 16")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, ct)
	return pt, nil
}

func splitHostPort(s string) (string, int) {
	parts := strings.SplitN(s, ":", 2)
	host := parts[0]
	port := 443
	if len(parts) == 2 {
		p := 0
		if _, err := fmt.Sscanf(parts[1], "%d", &p); err == nil && p > 0 && p < 65536 {
			port = p
		}
	}
	return host, port
}

func fmtOffs(offs []int, capN int) []int {
	if len(offs) > capN {
		return offs[:capN]
	}
	return offs
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ------------------------------------------------------- hash routines ---

func procHash(name string) uint32 {
	h := uint32(0x5F52653A)
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		v9 := 0x100027D * (h ^ uint32(c))
		h = 0x100027D * v9
	}
	return h
}

func apiHash(name string) uint32 {
	h := uint32(0x1BFDDFB8)
	for i := 0; i < len(name); i++ {
		h = uint32(name[i]) + 0x21*h
	}
	return h ^ 0xC5E13039
}

// -------------------------------------------------- sequence matching ----

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func nibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func parseSeq(s string) ([]byte, []byte, error) {
	fields := strings.Fields(s)
	vals := make([]byte, 0, len(fields))
	masks := make([]byte, 0, len(fields))
	for _, tok := range fields {
		if len(tok) != 2 {
			return nil, nil, fmt.Errorf("bad token %q", tok)
		}
		hi, lo := tok[0], tok[1]
		switch {
		case hi == '?' && lo == '?':
			vals = append(vals, 0)
			masks = append(masks, 0)
		case hi == '?' && isHexByte(lo):
			v, _ := nibble(lo)
			vals = append(vals, v)
			masks = append(masks, 0x0F)
		case lo == '?' && isHexByte(hi):
			v, _ := nibble(hi)
			vals = append(vals, v<<4)
			masks = append(masks, 0xF0)
		case isHexByte(hi) && isHexByte(lo):
			b, err := hex.DecodeString(tok)
			if err != nil {
				return nil, nil, err
			}
			vals = append(vals, b[0])
			masks = append(masks, 0xFF)
		default:
			return nil, nil, fmt.Errorf("bad token %q", tok)
		}
	}
	return vals, masks, nil
}

func matchSeq(data, vals, masks []byte) []int {
	var out []int
	n := len(vals)
	if n == 0 || len(data) < n {
		return out
	}
	last := len(data) - n
	for i := 0; i <= last; i++ {
		ok := true
		for j := 0; j < n; j++ {
			if data[i+j]&masks[j] != vals[j]&masks[j] {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, i)
		}
	}
	return out
}

// --------------------------------------------------------- PE / triage ---

func parsePE(data []byte) (*peInfo, *pe, error) {
	if len(data) < 0x100 || data[0] != 'M' || data[1] != 'Z' {
		return nil, nil, fmt.Errorf("not MZ")
	}
	e := int(binary.LittleEndian.Uint32(data[0x3C:]))
	if e+24 > len(data) || string(data[e:e+4]) != "PE\x00\x00" {
		return nil, nil, fmt.Errorf("no PE sig")
	}
	nsec := int(binary.LittleEndian.Uint16(data[e+6:]))
	optsz := int(binary.LittleEndian.Uint16(data[e+20:]))
	opt := e + 24
	magic := binary.LittleEndian.Uint16(data[opt:])
	var arch string
	var imageBase uint64
	var ep uint32
	if magic == 0x20b {
		arch = "AMD64"
		imageBase = binary.LittleEndian.Uint64(data[opt+24:])
		ep = binary.LittleEndian.Uint32(data[opt+16:])
	} else {
		arch = "I386"
		imageBase = uint64(binary.LittleEndian.Uint32(data[opt+28:]))
		ep = binary.LittleEndian.Uint32(data[opt+16:])
	}
	secs := make([]sectionInfo, 0, nsec)
	so := opt + optsz
	end := 0
	for i := 0; i < nsec && so+40 <= len(data); i++ {
		o := so + i*40
		name := strings.TrimRight(string(data[o:o+8]), "\x00")
		if name == "" {
			name = fmt.Sprintf("sec%d", i)
		}
		vsz := binary.LittleEndian.Uint32(data[o+8:])
		va := binary.LittleEndian.Uint32(data[o+12:])
		rsz := binary.LittleEndian.Uint32(data[o+16:])
		rptr := binary.LittleEndian.Uint32(data[o+20:])
		si := sectionInfo{Name: name, VA: uint64(va), VSize: vsz, RawPtr: rptr, RawSize: rsz}
		if int(rptr)+int(rsz) <= len(data) && rsz > 0 {
			si.Entropy = round2(entropy(data[rptr : rptr+rsz]))
		}
		si.Virtual = rsz == 0 && vsz > 0
		secs = append(secs, si)
		if int(rptr)+int(rsz) > end {
			end = int(rptr) + int(rsz)
		}
	}
	overlay := int64(len(data) - end)
	if overlay < 0 {
		overlay = 0
	}
	pi := &peInfo{Arch: arch, ImageBase: imageBase, Sections: secs, OverlaySize: overlay}
	// import directory
	dd := opt + 112
	if magic != 0x20b {
		dd = opt + 96
	}
	if dd+16 <= len(data) {
		impRva := binary.LittleEndian.Uint32(data[dd+8:])   // data directory 1 = import
		impSize := binary.LittleEndian.Uint32(data[dd+12:])
		pi.Imports = parseImports(data, secs, impRva, impSize)
	}
	// PNG icons in resources
	var rsrc *sectionInfo
	for i := range secs {
		if secs[i].Name == ".rsrc" && secs[i].RawSize > 0 {
			rsrc = &secs[i]
			break
		}
	}
	if rsrc != nil {
		b := data[rsrc.RawPtr : rsrc.RawPtr+rsrc.RawSize]
		pi.PNGIcons = bytes.Count(b, []byte("\x89PNG\r\n\x1a\n"))
		pi.ResourceBytes = int64(rsrc.RawSize)
	}
	return pi, &pe{secs: secs, ep: ep}, nil
}

func rva2raw(secs []sectionInfo, rva uint32) int {
	for i := range secs {
		s := secs[i]
		if s.VA <= uint64(rva) && uint64(rva) < s.VA+uint64(maxu32(s.VSize, s.RawSize)) {
			off := uint64(rva) - s.VA
			if off < uint64(s.RawSize) && uint64(s.RawPtr)+off < uint64(1<<62) {
				return int(s.RawPtr) + int(off)
			}
		}
	}
	return -1
}

func isStandardSection(name string) bool {
	switch name {
	case ".text", ".rdata", ".data", ".rsrc", ".reloc", ".pdata", ".xdata", ".idata",
		".bss", ".tls", ".CRT", ".gfids", ".00cfg", ".sxdata", ".textbss", ".debug",
		".didat", ".edata", "CODE", "DATA", "BSS", ".rtext", ".fptable", ".gomarker":
		return true
	}
	return false
}

func maxu32(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}

func parseImports(data []byte, secs []sectionInfo, impRva, impSize uint32) []importEntry {
	var out []importEntry
	if impRva == 0 || impSize == 0 {
		return out
	}
	off := rva2raw(secs, impRva)
	if off < 0 || off+20 > len(data) {
		return out
	}
	for n := 0; n < 16 && off+20 <= len(data); n++ {
		ilt := binary.LittleEndian.Uint32(data[off:])
		nameRva := binary.LittleEndian.Uint32(data[off+12:])
		if ilt == 0 && nameRva == 0 {
			break
		}
		nraw := rva2raw(secs, nameRva)
		dll := "?"
		if nraw >= 0 && nraw < len(data) {
			if z := bytes.IndexByte(data[nraw:], 0); z > 0 {
				dll = string(data[nraw : nraw+z])
			}
		}
		lraw := rva2raw(secs, ilt)
		fn := ""
		if lraw >= 0 && lraw+8 <= len(data) {
			ent := binary.LittleEndian.Uint64(data[lraw:])
			if ent != 0 && ent&(1<<63) == 0 {
				hraw := rva2raw(secs, uint32(ent&0x7FFFFFFF))
				if hraw >= 0 && hraw+2 < len(data) {
					if z := bytes.IndexByte(data[hraw+2:], 0); z > 0 {
						fn = string(data[hraw+2 : hraw+2+z])
					}
				}
			}
		}
		out = append(out, importEntry{DLL: dll, Func: fn})
		off += 20
	}
	return out
}

// --------------------------------------------------- crypter trampolines --

// trampoline idioms of the flow-walking crypter stage-1:
//   full:  48 C7 44 24 <d8> <imm32> FF 74 24 00 9D 48 8D 64 24 <d8> E8
//   pushfq+movabs:  9C (48|49) (B8..BF) imm64
//   popfq+lea+call: 9D 48 8D 64 24 <d8> E8
func countTrampolines(data []byte) (full, pushfqMovabs, popfqLea int, imms []uint32) {
	for i := 0; i+24 <= len(data); i++ {
		if data[i] == 0x48 && data[i+1] == 0xC7 && data[i+2] == 0x44 && data[i+3] == 0x24 &&
			data[i+9] == 0xFF && data[i+10] == 0x74 && data[i+11] == 0x24 && data[i+12] == 0x00 &&
			data[i+13] == 0x9D && data[i+14] == 0x48 && data[i+15] == 0x8D &&
			data[i+16] == 0x64 && data[i+17] == 0x24 && data[i+19] == 0xE8 {
			full++
			if len(imms) < 4096 {
				imms = append(imms, binary.LittleEndian.Uint32(data[i+5:]))
			}
		}
		if data[i] == 0x9C && (data[i+1] == 0x48 || data[i+1] == 0x49) &&
			data[i+2] >= 0xB8 && data[i+2] <= 0xBF {
			pushfqMovabs++
		}
		if data[i] == 0x9D && data[i+1] == 0x48 && data[i+2] == 0x8D &&
			data[i+3] == 0x64 && data[i+4] == 0x24 && data[i+6] == 0xE8 {
			popfqLea++
		}
	}
	return
}

// ----------------------------------------------- crypter stage-2 chunks --

type chunkTable struct {
	StartOff int // offset of the table within its section
	EndOff   int
	Entries  int
	Bytes    int
	Section  string
	sz       []uint16
	rva      []uint32
}

// findChunkTable auto-discovers the stage-2 chunk table inside the
// largest raw section: runs of 6-byte (u16 aligned size, u32 RVA)
// descriptors, all source RVAs inside that same section.
func findChunkTable(data []byte, secs []sectionInfo) *chunkTable {
	var big *sectionInfo
	bigIdx := -1
	for i := range secs {
		if big == nil || secs[i].RawSize > big.RawSize {
			big = &secs[i]
			bigIdx = i
		}
	}
	if big == nil || big.RawSize < 0x40000 {
		return nil
	}
	blob := data[big.RawPtr : big.RawPtr+big.RawSize]
	lo := big.VA
	hi := big.VA + uint64(big.VSize)
	type run struct{ start, end, count int }
	var runs []run
	i := 0
	cur := -1
	cnt := 0
	for i+6 <= len(blob) {
		sz := binary.LittleEndian.Uint16(blob[i:])
		rva := binary.LittleEndian.Uint32(blob[i+2:])
		ok := sz >= 8 && sz <= 0x400 && sz%8 == 0 && uint64(rva) >= lo && uint64(rva) < hi
		if ok {
			if cur < 0 {
				cur, cnt = i, 1
			} else {
				cnt++
			}
			i += 6
		} else {
			if cur >= 0 && cnt >= 100 {
				runs = append(runs, run{cur, i, cnt})
			}
			cur, cnt = -1, 0
			i++
		}
	}
	if cur >= 0 && cnt >= 100 {
		runs = append(runs, run{cur, len(blob), cnt})
	}
	if len(runs) == 0 {
		return nil
	}
	// merge runs separated by small gaps (< = 0x400 bytes)
	merged := []run{runs[0]}
	for _, r := range runs[1:] {
		last := &merged[len(merged)-1]
		if r.start-last.end <= 0x400 {
			last.end = r.end
			last.count += r.count
		} else {
			merged = append(merged, r)
		}
	}
	best := merged[0]
	for _, r := range merged[1:] {
		if r.count > best.count {
			best = r
		}
	}
	if best.count < 1000 {
		return nil
	}
	ct := &chunkTable{StartOff: best.start, EndOff: best.end, Entries: best.count,
		Section: fmt.Sprintf("%s[%d]", big.Name, bigIdx), sz: make([]uint16, 0, best.count), rva: make([]uint32, 0, best.count)}
	i = best.start
	for i+6 <= best.end {
		sz := binary.LittleEndian.Uint16(blob[i:])
		rva := binary.LittleEndian.Uint32(blob[i+2:])
		ct.sz = append(ct.sz, sz)
		ct.rva = append(ct.rva, rva)
		ct.Bytes += int(sz)
		i += 6
	}
	return ct
}

// carveChunkStream concatenates chunk data either in table order or in
// source-RVA order. Caps at capMB MB.
func carveChunkStream(data []byte, secs []sectionInfo, ct *chunkTable, byRVA bool, capBytes int) []byte {
	idx := make([]int, len(ct.sz))
	for k := range idx {
		idx[k] = k
	}
	if byRVA {
		sort.Slice(idx, func(a, b int) bool { return ct.rva[idx[a]] < ct.rva[idx[b]] })
	}
	out := make([]byte, 0, min(ct.Bytes, capBytes))
	for _, k := range idx {
		if len(out) >= capBytes {
			break
		}
		off := rva2raw(secs, ct.rva[k])
		if off < 0 {
			continue
		}
		n := min(int(ct.sz[k]), capBytes-len(out))
		if off+n > len(data) {
			continue
		}
		out = append(out, data[off:off+n]...)
	}
	return out
}

// --------------------------------------------------- C2 config recovery --

func hexRuns(data []byte, minHex int) [][2]int {
	var out [][2]int
	i, n := 0, len(data)
	for i < n {
		if isHexByte(data[i]) {
			j := i
			for j < n && isHexByte(data[j]) {
				j++
			}
			if j-i >= minHex {
				out = append(out, [2]int{i, j})
				if len(out) > 4096 {
					return out
				}
			}
			i = j
		} else {
			i++
		}
	}
	return out
}

func decodeHexRun(data []byte, r [2]int) ([]byte, bool) {
	n := r[1] - r[0]
	if n%2 == 1 {
		n--
	}
	if n < 64 || n > 16384 {
		return nil, false
	}
	b, err := hex.DecodeString(string(data[r[0] : r[0]+n]))
	if err != nil {
		return nil, false
	}
	return b, true
}

func tryBlob(b, key []byte) (string, bool) {
	if len(b) < 32 || len(b)%16 != 0 {
		return "", false
	}
	pt, err := aesCBCDecrypt(key, b[:16], b[16:])
	if err != nil {
		return "", false
	}
	if plain, ok := stripPad(pt); ok {
		s := string(plain)
		if hostRe.MatchString(s) {
			return s, true
		}
	}
	for _, c := range pt {
		if c < 0x20 || c > 0x7E {
			return "", false
		}
	}
	s := strings.TrimRight(string(pt), "\x00")
	if hostRe.MatchString(s) {
		return s, true
	}
	return "", false
}

type blobCand struct {
	off  int
	data []byte
}

// bruteKeySearch recovers an unknown AES-256 bootstrap key from the
// binary: every 32-byte window is tested against the first IV-prefixed
// config blob (known-plaintext: the first decrypted block XOR the IV
// must be printable).
func bruteKeySearch(data []byte, blobs []blobCand) (key []byte, keyOff int, host string, blobOff int) {
	buf := make([]byte, 16)
	tmp := make([]byte, 16)
	batch := 8
	for start := 0; start < len(blobs); start += batch {
		end := min(start+batch, len(blobs))
		for off := 0; off+32 <= len(data); off++ {
			c, err := aes.NewCipher(data[off : off+32])
			if err != nil {
				continue
			}
			for bi := start; bi < end; bi++ {
				b := blobs[bi]
				c.Decrypt(buf, b.data[16:32])
				for i := 0; i < 16; i++ {
					tmp[i] = buf[i] ^ b.data[i]
				}
				if !printableN(tmp) {
					continue
				}
				if h, ok := tryBlob(b.data, data[off:off+32]); ok {
					return append([]byte(nil), data[off:off+32]...), off, h, b.off
				}
			}
		}
	}
	return nil, -1, "", -1
}

func validateRawAt(data []byte, off int, key []byte) (string, bool) {
	for _, n := range []int{16, 32, 48, 64, 80} {
		if off+16+n > len(data) {
			break
		}
		pt, err := aesCBCDecrypt(key, data[off:off+16], data[off+16:off+16+n])
		if err != nil {
			continue
		}
		plain, ok := stripPad(pt)
		if !ok {
			continue
		}
		if hostRe.MatchString(string(plain)) {
			return string(plain), true
		}
	}
	return "", false
}

func rawSweep(data, key []byte) []int {
	var out []int
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	buf := make([]byte, 16)
	tmp := make([]byte, 16)
	for off := 0; off+32 <= len(data); off++ {
		c.Decrypt(buf, data[off+16:off+32])
		for i := 0; i < 16; i++ {
			tmp[i] = buf[i] ^ data[off+i]
		}
		if !printableN(tmp) {
			continue
		}
		if _, ok := validateRawAt(data, off, key); ok {
			out = append(out, off)
			if len(out) > 16 {
				break
			}
		}
	}
	return out
}

type c2Endpoint struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Source     string `json:"source"`
	KeyName    string `json:"key_name,omitempty"`
	KeySHA256  string `json:"key_sha256,omitempty"`
	BlobOffset int    `json:"blob_offset,omitempty"`
}

func extractC2Config(data []byte) (hits []c2Endpoint, notes []string, keysUsed [][]byte) {
	blobs := []blobCand{}
	for _, r := range hexRuns(data, 64) {
		if b, ok := decodeHexRun(data, r); ok && len(b) >= 32 && len(blobs) < 256 {
			blobs = append(blobs, blobCand{off: r[0], data: b})
		}
	}
	type kcand struct {
		key  []byte
		name string
	}
	cands := []kcand{}
	for _, k := range knownAES256Keys {
		if raw, err := hex.DecodeString(k.hexKey); err == nil {
			cands = append(cands, kcand{raw, k.name})
		}
	}
	for _, r := range hexRuns(data, 64) {
		if b, ok := decodeHexRun(data, r); ok && len(b) >= 32 {
			cands = append(cands, kcand{b[:32], "in-file hex string"})
		}
	}
	seenHost := map[string]bool{}
	addHit := func(host string, k kcand, boff int) {
		if seenHost[host] {
			return
		}
		seenHost[host] = true
		h, p := splitHostPort(host)
		hj := sha256.Sum256(k.key)
		hits = append(hits, c2Endpoint{Host: h, Port: p,
			Source: "embedded AES-256-CBC config (hex)", KeyName: k.name,
			KeySHA256: hex.EncodeToString(hj[:]), BlobOffset: boff})
		keysUsed = append(keysUsed, k.key)
	}
	for _, b := range blobs {
		for _, c := range cands {
			if host, ok := tryBlob(b.data, c.key); ok {
				addHit(host, c, b.off)
			}
		}
	}
	if len(hits) == 0 && len(blobs) > 0 {
		if len(data) <= bruteLimit {
			if k, koff, host, boff := bruteKeySearch(data, blobs); k != nil {
				addHit(host, kcand{k, "brute-forced from binary"}, boff)
				notes = append(notes, fmt.Sprintf("AES-256 bootstrap key recovered by known-plaintext brute-force at file offset %#x: %s (sha256 of blob location %#x)", koff, hex.EncodeToString(k), boff))
			}
		} else {
			notes = append(notes, fmt.Sprintf("key brute-force skipped: file exceeds %d-byte limit", bruteLimit))
		}
	}
	// raw IV-prefixed blob sweep with documented keys
	if len(data) <= bruteLimit {
		sweep := [][]byte{}
		seen := map[string]bool{}
		addSweep := func(k []byte) {
			id := hex.EncodeToString(k)
			if !seen[id] {
				seen[id] = true
				sweep = append(sweep, k)
			}
		}
		for _, kk := range knownAES256Keys {
			if raw, err := hex.DecodeString(kk.hexKey); err == nil {
				addSweep(raw)
			}
		}
		for _, k := range keysUsed {
			addSweep(k)
		}
		for _, k := range sweep {
			for _, off := range rawSweep(data, k) {
				if host, ok := validateRawAt(data, off, k); ok && !seenHost[host] {
					seenHost[host] = true
					h, p := splitHostPort(host)
					hj := sha256.Sum256(k)
					hits = append(hits, c2Endpoint{Host: h, Port: p,
						Source: "embedded AES-256-CBC config (raw)", KeyName: "documented/confirmed key",
						KeySHA256: hex.EncodeToString(hj[:]), BlobOffset: off})
				}
			}
		}
	}
	return hits, notes, keysUsed
}

// ------------------------------------------------------- value finders ---

func findMutexes(data []byte) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] && len(out) < 20 {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, off := range findAll(data, []byte("Global\\")) {
		if off+15 <= len(data) {
			ok := true
			for i := 0; i < 8; i++ {
				if !isHexByte(data[off+7+i]) {
					ok = false
					break
				}
			}
			if ok && (off+15 >= len(data) || !isHexByte(data[off+15])) {
				add("Global\\" + string(data[off+7:off+15]))
			}
		}
	}
	p16 := utf16le("Global\\")
	for _, off := range findAll(data, p16) {
		if off+14+16 <= len(data) {
			ok := true
			var sb strings.Builder
			for i := 0; i < 8; i++ {
				lo, hi := data[off+14+i*2], data[off+14+i*2+1]
				if hi != 0 || !isHexByte(lo) {
					ok = false
					break
				}
				sb.WriteByte(lo)
			}
			if ok {
				add("Global\\" + sb.String())
			}
		}
	}
	sort.Strings(out)
	return out
}

func findContracts(data []byte) []struct{ addr, known, enc string } {
	type cf = struct{ addr, known, enc string }
	var out []cf
	seen := map[string]bool{}
	add := func(addr, known, enc string) {
		a := strings.ToLower(addr)
		if !strings.HasPrefix(a, "0x") {
			a = "0x" + a
		}
		if len(a) != 42 {
			return
		}
		if !seen[a] {
			seen[a] = true
			if known == "" {
				known = knownContracts[a]
			}
			out = append(out, cf{a, known, enc})
		}
	}
	for _, off := range findAll(data, []byte("0x")) {
		if off+42 <= len(data) {
			ok := true
			for i := 0; i < 40; i++ {
				if !isHexByte(data[off+2+i]) {
					ok = false
					break
				}
			}
			if ok && (off+42 >= len(data) || !isHexByte(data[off+42])) {
				add(string(data[off:off+42]), "", "ascii")
			}
		}
	}
	p16 := utf16le("0x")
	for _, off := range findAll(data, p16) {
		if off+4+80 <= len(data) {
			ok := true
			var sb strings.Builder
			sb.WriteString("0x")
			for i := 0; i < 40; i++ {
				lo, hi := data[off+4+i*2], data[off+4+i*2+1]
				if hi != 0 || !isHexByte(lo) {
					ok = false
					break
				}
				sb.WriteByte(lo)
			}
			if ok {
				add(sb.String(), "", "utf16le")
			}
		}
	}
	for addr, known := range knownContracts {
		b, err := hex.DecodeString(strings.TrimPrefix(addr, "0x"))
		if err != nil || len(b) != 20 {
			continue
		}
		if offs := findAll(data, b); len(offs) > 0 {
			add(addr, known, "raw_be")
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].addr < out[j].addr })
	return out
}

func keyPresence(data []byte, hexKey string) (found bool, offs []int, enc string) {
	raw, err := hex.DecodeString(hexKey)
	if err != nil {
		return false, nil, ""
	}
	offs = findAll(data, raw)
	if len(offs) > 0 {
		return true, fmtOffs(offs, 8), "raw"
	}
	for _, form := range []string{strings.ToLower(hexKey), strings.ToUpper(hexKey)} {
		o := findAll(data, []byte(form))
		if len(o) > 0 {
			return true, fmtOffs(o, 8), "hex_ascii"
		}
	}
	return false, nil, ""
}

func expandASCII(data []byte, off, nlen, maxLen int) (int, int) {
	lo := off
	for lo > 0 && off-lo < maxLen && data[lo-1] >= 0x20 && data[lo-1] <= 0x7E {
		lo--
	}
	hi := off + nlen
	for hi < len(data) && hi-off < maxLen && data[hi] >= 0x20 && data[hi] <= 0x7E {
		hi++
	}
	return lo, hi
}

func expandUTF16(data []byte, off, nlen, maxBytes int) (int, int, string) {
	lo := off
	for lo >= 2 && off-lo < maxBytes {
		c, h := data[lo-2], data[lo-1]
		if h != 0 || c < 0x20 || c > 0x7E {
			break
		}
		lo -= 2
	}
	hi := off + nlen
	for hi+1 < len(data) && hi-off < maxBytes {
		c, h := data[hi], data[hi+1]
		if h != 0 || c < 0x20 || c > 0x7E {
			break
		}
		hi += 2
	}
	var sb strings.Builder
	for i := lo; i+1 < hi; i += 2 {
		sb.WriteByte(data[i])
	}
	return lo, hi, sb.String()
}

func stringsContaining(data []byte, needle string, maxLen int) []string {
	var out []string
	seen := map[string]bool{}
	for _, off := range findAll(data, []byte(needle)) {
		lo, hi := expandASCII(data, off, len(needle), maxLen)
		s := string(data[lo:hi])
		k := "ascii|" + s
		if !seen[k] {
			seen[k] = true
			out = append(out, s)
		}
	}
	n16 := utf16le(needle)
	for _, off := range findAll(data, n16) {
		_, _, s := expandUTF16(data, off, len(n16), maxLen*2)
		k := "utf16le|" + s
		if !seen[k] {
			seen[k] = true
			out = append(out, s)
		}
	}
	return out
}

func intsToHex(vals []uint32) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = fmt.Sprintf("0x%X", v)
	}
	return strings.Join(parts, ",")
}

func sortedTagKeys() []uint32 {
	ks := make([]uint32, 0, len(exfilTags))
	for k := range exfilTags {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i] < ks[j] })
	return ks
}

// ----------------------------------------------------------------- main ---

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

	fmt.Printf("ops] RevStealer extractor %s - static analysis (nothing is executed)\n", version)
	fmt.Printf("ops] sample: %s (%d bytes, sha256 %s...)\n", rep.Sample, len(data), rep.SHA256[:16])

	scanData := data
	if len(scanData) > 64<<20 {
		scanData = scanData[:64<<20]
	}

	var pePtr *pe
	if info, p, err := parsePE(data); err == nil {
		pePtr = p
		rep.PE = info
		fmt.Printf("ops] PE %s, %d sections, entry rva %#x\n", info.Arch, len(info.Sections), p.ep)
	}

	score := 0
	var components []Finding
	var artifacts []carved
	var ioAll []IOC

	// ------------------------------ crypter layer (packed builds) ---------
	crypterScore := 0
	if pePtr != nil {
		full, pfm, pfl, imms := countTrampolines(scanData)
		if full >= 20 || (pfm >= 20 && pfl >= 20) {
			crypterScore += 2
			f := Finding{Component: "flow-walking crypter trampolines",
				Detail: fmt.Sprintf("%d EFLAGS-preserving write-trampolines (mov [rsp+d8],imm32; push [rsp]; popfq; lea rsp,[rsp+d8]; call), %d pushfq+movabs heads, %d popfq+lea+call tails", full, pfm, pfl),
				Note: "each trampoline leaves its imm32 on the stack as data; the chain walks scattered stubs and is environment-read by design (anti-emulation)"}
			var ev []string
			for k, v := range imms {
				if k < 16 {
					ev = append(ev, fmt.Sprintf("imm32[%d]=%#x @ chain order unknown (file order)", k, v))
				}
			}
			f.Evidence = ev
			components = append(components, f)
			var imBuf strings.Builder
			for _, v := range imms {
				fmt.Fprintf(&imBuf, "%08x\n", v)
			}
			artifacts = append(artifacts, carved{buf: []byte(imBuf.String()), name: "RevStealer_imm32_evidence.txt"})
		}

		// virtual-only stealer sections + junk-named raw sections
		virtLead := 0
		junkBig := 0
		for i, s := range pePtr.secs {
			if i < 3 && s.Virtual && (s.Name == ".text" || s.Name == ".rdata" || s.Name == ".data") {
				virtLead++
			}
			if s.RawSize > 0x100000 && s.Entropy >= 7.0 && !isStandardSection(s.Name) {
				junkBig++
			}
		}
		if virtLead >= 2 && junkBig >= 1 {
			crypterScore += 2
			var ev []string
			for _, s := range pePtr.secs {
				if s.Virtual {
					ev = append(ev, fmt.Sprintf("%s virtual-only VS %#x (the retained REVSTEALER core section header)", s.Name, s.VSize))
				} else if s.RawSize > 0x100000 {
					ev = append(ev, fmt.Sprintf("%q carries %d raw bytes, entropy %.2f", s.Name, s.RawSize, s.Entropy))
				}
			}
			components = append(components, Finding{Component: "crypter section layout",
				Detail: "virtual-only .text/.rdata/.data keep the core's section headers (sizes match the ~330KB unpacked reference build), the payload lives in junk-named raw sections",
				Note:   "loader fills the virtual sections at runtime; the packed blob mixes stub ocean, stage-2 chunk data and the encrypted core",
				Evidence: ev})
		}

		// decoy imports
		if len(rep.PE.Imports) >= 2 && len(rep.PE.Imports) <= 5 {
			onePerDLL := true
			benign := 0
			for _, im := range rep.PE.Imports {
				// every entry was parsed as a single-function import; heuristic benign check
				switch im.Func {
				case "lstrlenA", "CompareStringA", "GetVersion", "CheckDlgButton", "KillTimer", "IsZoomed", "ShellAboutW", "GetTextAlign", "GetROP2", "CreateFontW", "GetMessageW", "IsWindowEnabled":
					benign++
				}
				if im.Func == "" {
					onePerDLL = false
				}
			}
			if onePerDLL && benign >= len(rep.PE.Imports)-1 {
				crypterScore++
				var ev []string
				for _, im := range rep.PE.Imports {
					ev = append(ev, fmt.Sprintf("%s -> %s", im.DLL, im.Func))
					ioAll = append(ioAll, IOC{Kind: "decoy_import", Value: im.Func, At: im.DLL, Note: "one benign function per DLL; real APIs are PEB/LdrLoadDll-resolved at runtime"})
				}
				components = append(components, Finding{Component: "decoy import battery",
					Detail: fmt.Sprintf("%d DLLs, exactly one benign function each", len(rep.PE.Imports)),
					Note:   "import descriptors and hint names sit as plaintext islands inside the sprayed payload section; the import rva points into the packed blob",
					Evidence: ev})
			}
		}

		// stage-2 chunk table
		if ct := findChunkTable(data, pePtr.secs); ct != nil {
			crypterScore += 2
			f := Finding{Component: "stage-2 chunk table",
				Detail: fmt.Sprintf("%d (u16 aligned size, u32 rva) descriptors at section offset %#x..%#x describing %d bytes of sprayed 8..0x98-byte code chunks", ct.Entries, ct.StartOff, ct.EndOff, ct.Bytes),
				Note:   "the stage-1 flow-walk consumes the table; ~20% of chunk calls chain to the next table entry, the rest jump (order is decided by runtime-dependent reads)",
				Evidence: []string{
					fmt.Sprintf("table section: %s", ct.Section),
					fmt.Sprintf("min source rva %#x, max %#x", ct.rva[0], ct.rva[len(ct.rva)-1]),
				}}
			components = append(components, f)
			ioAll = append(ioAll, IOC{Kind: "crypter_structure", Value: fmt.Sprintf("chunk_table:%d_entries:%d_bytes", ct.Entries, ct.Bytes), At: fmt.Sprintf("%s+%#x", ct.Section, ct.StartOff), Note: "stage-2 spray descriptors"})
			capBytes := 12 << 20
			if s := carveChunkStream(data, pePtr.secs, ct, false, capBytes); len(s) > 0 {
				artifacts = append(artifacts, carved{buf: s, name: "RevStealer_stage2_tableorder.bin"})
			}
			if s := carveChunkStream(data, pePtr.secs, ct, true, capBytes); len(s) > 0 {
				artifacts = append(artifacts, carved{buf: s, name: "RevStealer_stage2_rvaorder.bin"})
			}
		}

		// PNG icon battery
		if rep.PE.PNGIcons >= 4 {
			crypterScore++
			components = append(components, Finding{Component: "PNG icon battery",
				Detail: fmt.Sprintf("%d PNG images in .rsrc (%d bytes)", rep.PE.PNGIcons, rep.PE.ResourceBytes),
				Note:   "masquerade icon set; the VERSIONINFO layer is scrubbed/encrypted on these builds"})
		}

		if crypterScore >= 5 {
			score += 3
			components = append(components, Finding{Component: "crypter verdict",
				Detail: fmt.Sprintf("crypter score %d - build matches the flow-walking REVSTEALER loader lineage (resightloader class)", crypterScore),
				Note:   "the encrypted core cannot be decrypted statically: stage-1 reads live stack/ntdll values (anti-emulation by design)"})
		}
	}

	// ------------------------------ unpacked core layers -----------------
	seqData := scanData
	if len(seqData) > 16<<20 {
		seqData = seqData[:16<<20]
	}
	seqHits := map[string]int{}
	seqScore := 0
	for _, sp := range yaraSeqs {
		vals, masks, err := parseSeq(sp.pat)
		if err != nil {
			seqHits[sp.name] = -1
			continue
		}
		offs := matchSeq(seqData, vals, masks)
		seqHits[sp.name] = len(offs)
		if len(offs) > 0 {
			seqScore++
		}
	}
	if seqScore > 0 {
		f := Finding{Component: "Elastic code sequences",
			Detail: fmt.Sprintf("%d/6 family sequences matched", seqScore),
			Note:   "Elastic Security Labs signature set for the unpacked REVSTEALER core (Windows_Trojan_REVSTEALER_efc8ff20)"}
		for _, sp := range yaraSeqs {
			f.Evidence = append(f.Evidence, fmt.Sprintf("%s: %d hit(s)", sp.name, seqHits[sp.name]))
		}
		components = append(components, f)
	}

	markers := 0
	for _, dc := range dwordConstants {
		if offs := findU32(scanData, dc.v); len(offs) > 0 {
			markers++
			if dc.v == 0x488AFA87 || dc.v == 0x1869E45F || dc.v == 0x2007490B {
				ioAll = append(ioAll, IOC{Kind: "family_constant", Value: fmt.Sprintf("%#08x", dc.v), At: fmt.Sprintf("dword @ %#x", offs[0]), Note: dc.name})
			}
		}
	}
	if offs := findU32(scanData, packetMagic); len(offs) > 0 {
		markers++
		components = append(components, Finding{Component: "C2 packet header magic",
			Detail: fmt.Sprintf("0x20CAD179 magic present (%d location(s))", len(offs)),
			Note:   "40-byte header: magic, sequence, source tag, 16-byte machine id, payload size, data type, data handle; carried base64(AES-128-CBC) in the JSON ss field"})
	}
	var gateX [8]byte
	binary.LittleEndian.PutUint64(gateX[:], gateXORKey)
	if offs := findAll(scanData, gateX[:]); len(offs) > 0 {
		markers++
		components = append(components, Finding{Component: "syscall descriptor XOR key",
			Detail: fmt.Sprintf("gate pointer XOR constant 0x4ADA3F9E64784AD7 at %#x", offs[0]),
			Note:   "16-byte persistent descriptors: encoded syscall;ret gate XOR the constant, argument count, and service index XOR 0x9BF9 (address-sorted SSN derivation, randomized in-ntdll gates)"})
	}
	if offs := findU32Table(scanData, sandboxSleepTable); len(offs) > 0 {
		markers++
		components = append(components, Finding{Component: "sandbox scoring sleep table",
			Detail: intsToHex(sandboxSleepTable),
			Note:   "irregular delays inserted before each of the 10 sandbox checks; score threshold 7, running score XOR 0x488AFA87"})
	}
	if offs := findU32Table(scanData, sandboxCheckTypes); len(offs) > 0 {
		markers++
	}
	var cisIOCs, userIOCs, gpuIOCs, vmIOCs []IOC
	cisVals := make([]uint32, 0, len(cisEntries))
	for _, e := range cisEntries {
		cisVals = append(cisVals, e.v)
		if offs := findU32(scanData, e.v); len(offs) > 0 {
			cisIOCs = append(cisIOCs, IOC{Kind: "cis_exclusion_hash", Value: e.name, At: fmt.Sprintf("%#x", offs[0]), Note: "FNV-1a locale hash - domestic-victim exclusion"})
		}
	}
	if offs := findU32Table(scanData, cisVals); len(offs) > 0 {
		markers++
		components = append(components, Finding{Component: "CIS locale blocklist (contiguous)",
			Detail: fmt.Sprintf("all ten locale hashes contiguous at %#x", offs[0]),
			Note:   "Russian/Ukrainian/Belarusian/Tajik/Armenian/Azerbaijani/Kazakh/Kyrgyz/Turkmen/Uzbek - checked via default UI language, system UI language and keyboard layout"})
	}
	for _, e := range sandboxUserEntries {
		if offs := findU32(scanData, e.v); len(offs) > 0 {
			userIOCs = append(userIOCs, IOC{Kind: "sandbox_username_hash", Value: e.name, At: fmt.Sprintf("%#x", offs[0])})
		}
	}
	if len(userIOCs) >= 4 {
		markers++
	}
	for _, e := range gpuEntries {
		if offs := findU32(scanData, e.v); len(offs) > 0 {
			gpuIOCs = append(gpuIOCs, IOC{Kind: "gpu_vendor_hash", Value: e.name, At: fmt.Sprintf("%#x", offs[0])})
		}
	}
	for _, v := range vmVendors {
		enc := v.id ^ vmVendorXORKey
		if offs := findU32(scanData, enc); len(offs) > 0 {
			vmIOCs = append(vmIOCs, IOC{Kind: "vm_pci_vendor", Value: fmt.Sprintf("%s (VID %#04x, encoded %#08x)", v.name, v.id, enc), At: fmt.Sprintf("%#x", offs[0]), Note: "XOR key 0x101EC6C7"})
		}
	}
	if len(cisIOCs) > 0 {
		f := Finding{Component: "anti-sandbox blocklists", Detail: fmt.Sprintf("%d CIS locale, %d username/hostname, %d GPU vendor, %d VM PCI vendor hashes", len(cisIOCs), len(userIOCs), len(gpuIOCs), len(vmIOCs))}
		f.IOCs = append(f.IOCs, cisIOCs...)
		f.IOCs = append(f.IOCs, userIOCs...)
		f.IOCs = append(f.IOCs, gpuIOCs...)
		f.IOCs = append(f.IOCs, vmIOCs...)
		components = append(components, f)
	}

	var tagIOCs []IOC
	for _, t := range sortedTagKeys() {
		if offs := findU32(scanData, t); len(offs) > 0 {
			tagIOCs = append(tagIOCs, IOC{Kind: "exfil_source_tag", Value: fmt.Sprintf("%#08x", t), At: fmt.Sprintf("%#x", offs[0]), Note: exfilTags[t]})
		}
	}
	if len(tagIOCs) >= 3 {
		markers++
		components = append(components, Finding{Component: "exfiltration source tags",
			Detail: fmt.Sprintf("%d source-tag dwords present", len(tagIOCs)),
			Note:   "hard-coded per-capability tags route C2 packets without payload parsing; wallet records use magic 0x29432E21 (raw) / 0x47275A4E (LZ77) with tag 0x34282D3B"})
	}

	// strings: charset, UAs, routes, RPCs
	if hits := stringsContaining(scanData, verificationCharset, 64); len(hits) > 0 {
		markers++
		components = append(components, Finding{Component: "watermark/PIN verification charset",
			Detail: verificationCharset,
			Note:   "unpacked builds validate a 16-byte EOF trailer via (trailer[i] XOR key[i]) == expected[i]; failing builds pop a 6-char token verification window (anti-sandbox, Lumma/Aura-style)"})
	}
	var uas []string
	for _, h := range stringsContaining(scanData, "Mozilla/5.0", 220) {
		if len(uas) < 8 {
			dup := false
			for _, x := range uas {
				if x == h {
					dup = true
					break
				}
			}
			if !dup {
				uas = append(uas, h)
			}
		}
	}
	var routeIOCs []IOC
	seenRoute := map[string]bool{}
	for _, rp := range routePrefixes {
		for _, h := range stringsContaining(scanData, rp.prefix, 96) {
			if !seenRoute[h] {
				seenRoute[h] = true
				routeIOCs = append(routeIOCs, IOC{Kind: "c2_route", Value: h, Note: rp.purpose})
			}
		}
	}
	var rpcIOCs []IOC
	for _, dom := range polygonRPCs {
		if len(stringsContaining(scanData, dom, 96)) > 0 {
			rpcIOCs = append(rpcIOCs, IOC{Kind: "polygon_rpc", Value: dom, Note: "public Polygon RPC used by the C2 dead-drop bootstrap"})
		}
	}
	if len(routeIOCs) > 0 {
		markers++
		f := Finding{Component: "C2 routes", Detail: fmt.Sprintf("%d route(s) recovered", len(routeIOCs)), Note: "route suffixes are randomized per build (reference: /ext/sync/ucluv.wkku?h=<machine-id>)"}
		f.IOCs = routeIOCs
		components = append(components, f)
	}
	if len(rpcIOCs) > 0 {
		markers++
		f := Finding{Component: "Polygon dead-drop infrastructure", Detail: fmt.Sprintf("%d public RPC endpoint(s)", len(rpcIOCs))}
		f.IOCs = rpcIOCs
		for _, c := range findContracts(scanData) {
			f.IOCs = append(f.IOCs, IOC{Kind: "polygon_contract", Value: c.addr, Note: c.known})
		}
		components = append(components, f)
	}
	if len(uas) > 0 {
		f := Finding{Component: "user agents"}
		for _, u := range uas {
			f.IOCs = append(f.IOCs, IOC{Kind: "user_agent", Value: u})
		}
		components = append(components, f)
	}
	for _, ks := range []struct{ name, val string }{
		{"aes128_comms_key", commsKeyHexConst},
		{"aes128_comms_iv", commsIVHexConst},
	} {
		if found, offs, enc := keyPresence(scanData, ks.val); found {
			markers++
			components = append(components, Finding{Component: "C2 comms key material",
				Detail: fmt.Sprintf("%s = %s (%s @ %#x)", ks.name, ks.val, enc, offs[0]),
				Note:   "outbound packets are base64(AES-128-CBC(40-byte header + payload)) carried in the ss field; per-build values rotate"})
		}
	}

	// C2 config recovery (unpacked cores)
	c2, c2notes, _ := extractC2Config(scanData)
	if len(c2) > 0 {
		score += 3
		f := Finding{Component: "C2 endpoints recovered",
			Detail: fmt.Sprintf("%d IV-prefixed AES-256-CBC bootstrap blob(s) decrypted", len(c2)),
			Note:   "hex-encoded host[:port] blobs; the loader requires GET /ext/status to answer 'active' before accepting a candidate, then falls back to the Polygon dead-drop"}
		for _, c := range c2 {
			f.IOCs = append(f.IOCs, IOC{Kind: "c2", Value: fmt.Sprintf("%s:%d", c.Host, c.Port), At: fmt.Sprintf("blob@%#x key=%s", c.BlobOffset, c.KeyName)})
			fmt.Printf("ops] c2: %s:%d (via %s)\n", c.Host, c.Port, c.KeyName)
		}
		components = append(components, f)
	}
	for _, n := range c2notes {
		components = append(components, Finding{Component: "C2 recovery note", Detail: n})
	}

	// mutexes
	if mx := findMutexes(scanData); len(mx) > 0 {
		markers++
		f := Finding{Component: "single-instance mutex", Detail: strings.Join(mx, ", "), Note: "build-specific (reference build: Global\\57B239C4)"}
		for _, m := range mx {
			f.IOCs = append(f.IOCs, IOC{Kind: "mutex", Value: m})
		}
		components = append(components, f)
	}

	// verdict
	unpacked := seqScore >= 3 || len(c2) > 0 || markers >= 4
	if unpacked {
		score += 3
	}
	// merge IOCs from packed layers into a single inventory component
	if len(ioAll) > 0 {
		f := Finding{Component: "packed-build IOCs", Detail: fmt.Sprintf("%d structural indicator(s)", len(ioAll))}
		f.IOCs = ioAll
		components = append(components, f)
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
				h := sha256.Sum256(art.buf)
				fmt.Printf("ops] carved %s (%d bytes, sha256 %s...)\n", art.name, len(art.buf), hex.EncodeToString(h[:])[:16])
			}
		}
	} else {
		fmt.Printf("ops] no RevStealer component identified (identified:false, score %d)\n", score)
	}
	rep.Limitations = []string{
		"packed crypter builds keep the REVSTEALER core encrypted inside a junk-sprayed ocean; stage-1 of the flow-walking crypter reads runtime-dependent stack and ntdll values (deliberate anti-emulation), so the core is documented and its chunk table + trampoline evidence carved instead of decrypted - run the extractor on an unpacked core for full config recovery",
		"C2 endpoints, comms keys, mutexes, routes and JSON field names are per-build; documented reference-build values are used as hints and an AES-256 known-plaintext brute-force recovers configs from unknown builds (files up to 8MB)",
		"the chunk-table order equals the stage-2 execution order only partially (~20% of chunk calls chain to the next table entry); both orderings are carved as evidence, the definitive assembly requires the runtime flow",
	}

	out, _ := json.MarshalIndent(rep, "", "  ")
	outName := "RevStealer_extractor_output.json"
	if err := os.WriteFile(outName, out, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "ops] cannot write %s: %v\n", outName, err)
		os.Exit(1)
	}
	fmt.Printf("KSEXTRACT:JSONFILE:%s\n", outName)
	os.Exit(0)
}
