// TitanStealer family extractor for KillStealers.
//
// Implements the KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1]           = working sample path
//	stdout            = free-form progress lines (prefix "[TitanStealer]")
//	TitanStealer_extractor_output.json written to the CWD,
//	KSEXTRACT:JSONFILE:<path> marker announces the JSON artifact,
//	exit 0 = ran to completion (even if "not my family / nothing
//	extracted"), non-zero = operational failure.
//
// What it detects / parses (static analysis only — the sample is NEVER
// executed, no network, no writes outside the CWD JSON artifact):
//
//	TITAN Stealer .NET payloads (built victim binaries, the pre-compiled
//	"IClrStrongName.exe" stub template, and unpacked builders that embed
//	it). The TITAN builder (VB.NET WinForms, "TITAN Stealer (Free)"
//	v1.5.0.0, ConfuserEx2-wrapped) bakes per-victim config into the C#
//	source as string literals; the compiler emits them into the .NET
//	#US (user strings) metadata heap as plain UTF-16LE length-prefixed
//	blobs. This tool locates the CLR directory, walks the metadata
//	streams, parses the #US heap and recovers:
//	  - C2 IP / port (TCP builder-as-C2 endpoint, with IPv4 version-string
//	    false-positive filtering),
//	  - clipboard-monitoring and auto-start toggles (ONCLIP/OFFCLIP,
//	    ONAUTO/OFFAUTO),
//	  - the persistence flag,
//	  - the 9 crypto clipper slots (BTC/ETH/XMR/XLM/XRP/LTC/NEC/BCH/DASH)
//	    with per-crypto address-format verification, block-explorer URLs
//	    and abuse-report URLs (chainabuse.com, bitcoinabuse.com,
//	    etherscan.io address lookup),
//	  - geolocation beacon (https://ipinfo.io/json),
//	  - stealer categories, wallet labels, grab patterns, the baked-in
//	    anti-analysis process blocklist, and the raw config-region
//	    strings for manual review.
//
// Provenance of the logic:
//
//	Ported from the ZAI extractor kit's scripts/titan_config_extractor.py
//	(v3, with clipper support) in "ZAI_Extractors - Stealers_only/
//	Titan_Extractor_Work/Titan Stealer Analysis/", authored by GLM-5.x
//	in the ZAI extractor kit. The #US heap layout, clipper slot order
//	and recogniser constants are kept 1:1; the PE/CLR/metadata parsing
//	was re-implemented on the Go standard library (encoding/binary)
//	instead of Python pefile.
//	Port-time fix over the Python original: the raw stub template ships
//	the bracketed placeholders "[ BTC ADDRESS ]" / "[ ETH ADDRESS ]" /
//	"[ DASH ADDRESS ]" in the three substitutable slots (the builder
//	replaces them with the default label or the attacker's address at
//	build time); these are now classified as clipper-OFF template
//	values instead of attacker addresses (the Python version only
//	recognized the built-payload default labels, so it mis-reported
//	the raw stub template as a clipper-ON build).
//
// Reference samples (from the kit writeups, verified by the kit author):
//
//	Built payload, no clipper (dead config 127.0.0.1:6666):
//	  T211b1186c1ee4579b6b3021fd92203b8.exe
//	  sha256 e0aec7cff6ad2bdacfe1c395b17a251570d6133a95df4154610a5473718a652f
//	Built payload, clipper ON with junk BTC/ETH/DASH addresses:
//	  T1a948541ba7f4217a3d63c03399b8abd.exe
//	  sha256 66c0964b77e33645728970c36372795f180b27a553f956ba588388e67ff68fa7
//	Stub template (embedded in the builder, byte-identical to the
//	standalone file; this is the on-disk validation target):
//	  IClrStrongName / builder_embedded_stub.bin
//	  sha256 5b2875f1cb248ea66d1f6362c88c21a2855eed562c2ce59622cb7427e741c364
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	toolName    = "TitanStealer"
	toolVersion = "1.1.0"
	familyLabel = "TitanStealer"
	outFileName = "TitanStealer_extractor_output.json"
)

// ---------------------------------------------------------------------
// Recogniser constants (ported 1:1 from titan_config_extractor.py)
// ---------------------------------------------------------------------

// Toggle strings used by the builder. Exactly one of each pair appears
// per build (the raw stub template carries all variants).
var togglePairs = []struct {
	Key     string
	On, Off string
}{
	{"clipboard_monitoring", "ONCLIP", "OFFCLIP"},
	{"auto_start", "ONAUTO", "OFFAUTO"},
}

// Config-region boundary markers in the #US heap.
var configRegionStartMarkers = map[string]bool{
	"ONCLIP": true, "OFFCLIP": true,
}

// Anti-analysis / analysis-tool process names the kit extractor looked
// for (a subset of the full 60+ entry builder blocklist).
var analysisTools = map[string]bool{
	"dnspy": true, "Mega Dumper": true, "Dumper": true, "PE-bear": true,
	"de4dot": true, "TCPView": true, "Resource Hacker": true,
	"Pestudio": true, "HxD": true, "Scylla": true, "Fakenet-NG": true,
	"ProcessExplorer": true, "SoftICE": true, "ILSpy": true,
	"dump": true, "proxy": true, "de4dotmodded": true,
	"StringDecryptor": true, "Centos": true, "httpanalyzer": true,
	"httpdebug": true, "httpdebugger": true, "http debugger": true,
	"httpnetworksniffer": true, "httpdebbugerui": true,
}

// Targeted data categories (labels in the exfil report template).
var stealerCategories = []string{
	"Passwords:", "Cookies:", "Credit Cards:", "AutoFills:",
	"Extensions", "Wallets:", "Files:", "Antivirus products:",
}

// Targeted files / patterns.
var dataPatterns = []string{
	"*.txt", "*seed*", "*.dat", "*.mafile", "wallet.dat",
	"encrypted_key", "dQw4w9WgXcQ:", "*.ldb", "tdata", "*ssfn*",
}

// Geolocation beacon(s).
var beaconURLs = []string{"https://ipinfo.io/json"}

// The 9 clipper slots in fixed source-code order: crypto code, the
// default label the builder emits when clipper is OFF for that crypto,
// the raw-stub template label (port-time addition, see header), the
// exact #US regex literal bundled in every build (used for the
// clipper_regex_pack component check), and the Go-side equivalent of
// the Python verification regex for that crypto.
type clipperSlot struct {
	Crypto        string
	DefaultLabel  string
	TemplateLabel string // extra OFF-marker seen in the raw stub template
	Literal       string // exact #US regex literal emitted by the builder
	Re            *regexp.Regexp
}

var clipperSlots = []clipperSlot{
	{"btc", "BTC Address", "[ BTC ADDRESS ]",
		"(?:^(bc1|[13])[a-zA-HJ-NP-Z0-9]{26,35}$)",
		regexp.MustCompile(`^(bc1|[13])[a-zA-HJ-NP-Z0-9]{26,35}$`)},
	{"eth", "Eth Address", "[ ETH ADDRESS ]",
		"(?:^0x[a-fA-F0-9]{40}$)",
		regexp.MustCompile(`^0x[a-fA-F0-9]{40}$`)},
	{"xmr", "[ XMR ADDRESS ]", "",
		"(?:^4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}$)",
		regexp.MustCompile(`^4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}$`)},
	{"xlm", "[ XLM ADDRESS ]", "",
		"(?:^G[0-9a-zA-Z]{55}$)",
		regexp.MustCompile(`^G[0-9a-zA-Z]{55}$`)},
	{"xrp", "[ XRP ADDRESS ]", "",
		"(?:^r[0-9a-zA-Z]{24,34}$)",
		regexp.MustCompile(`^r[0-9a-zA-Z]{24,34}$`)},
	{"ltc", "[ LTC ADDRESS ]", "",
		"(?:^[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}$)",
		regexp.MustCompile(`^[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}$`)},
	{"nec", "[ NEC ADDRESS ]", "",
		"(?:^A[0-9a-zA-Z]{33}$)",
		regexp.MustCompile(`^A[0-9a-zA-Z]{33}$`)},
	{"bch", "[ BCH ADDRESS ]", "",
		"^((bitcoincash:)?(q|p)[a-z0-9]{41})",
		regexp.MustCompile(`^(bitcoincash:)?(q|p)[a-z0-9]{41}$`)},
	{"dash", "Dash Address", "[ DASH ADDRESS ]",
		"(?:^X[1-9A-HJ-NP-Za-km-z]{33}$)",
		regexp.MustCompile(`^X[1-9A-HJ-NP-Za-km-z]{33}$`)},
}

// Wallet-label set = clipper default labels + "GreenAddress" (the extra
// wallet report label the builder emits).
var walletLabels = func() map[string]bool {
	m := map[string]bool{}
	for _, s := range clipperSlots {
		m[s.DefaultLabel] = true
	}
	m["GreenAddress"] = true
	return m
}()

// All slot label literals (defaults + raw-stub template labels), used
// to locate the builder run GUID that follows slot 9.
var allSlotLabels = func() map[string]bool {
	m := map[string]bool{}
	for _, s := range clipperSlots {
		m[s.DefaultLabel] = true
		if s.TemplateLabel != "" {
			m[s.TemplateLabel] = true
		}
	}
	return m
}()

// Block-explorer URL prefix per crypto (analyst convenience).
var explorerURLs = map[string]string{
	"btc":  "https://www.blockchain.com/btc/address/",
	"eth":  "https://etherscan.io/address/",
	"xmr":  "https://xmrchain.net/search?value=",
	"xlm":  "https://stellar.expert/explorer/public/account/",
	"xrp":  "https://livenet.xrpl.org/accounts/",
	"ltc":  "https://live.blockcypher.com/ltc/address/",
	"nec":  "", // NEC is not on major explorers
	"bch":  "https://www.blockchain.com/bch/address/",
	"dash": "https://www.blockchain.com/dash/address/",
}

// Abuse-report endpoints per crypto.
var abuseReportURLs = map[string][]string{
	"btc":  {"https://www.bitcoinabuse.com/reports", "https://chainabuse.com/"},
	"eth":  {"https://chainabuse.com/", "https://etherscamdb.info/"},
	"ltc":  {"https://chainabuse.com/"},
	"xmr":  {"https://chainabuse.com/"},
	"xlm":  {"https://chainabuse.com/"},
	"xrp":  {"https://chainabuse.com/"},
	"bch":  {"https://chainabuse.com/"},
	"dash": {"https://chainabuse.com/"},
	"nec":  {},
}

var (
	reIPv4 = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$`)
	rePort = regexp.MustCompile(`^[0-9]{1,5}$`)
	reGUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// ---------------------------------------------------------------------
// PE / CLR / metadata parsing (Go stdlib re-implementation of the
// pefile + struct usage in titan_config_extractor.py)
// ---------------------------------------------------------------------

type peSection struct {
	name        string
	virtualSize uint32
	virtualAddr uint32
	rawSize     uint32
	rawOffset   uint32
}

type peInfo struct {
	sections []peSection
	clrRVA   uint32
	clrSize  uint32
}

func parsePE(data []byte) (*peInfo, error) {
	if len(data) < 0x40 {
		return nil, fmt.Errorf("file too small to be a PE (%d bytes)", len(data))
	}
	if binary.LittleEndian.Uint16(data[0:2]) != 0x5A4D {
		return nil, fmt.Errorf("no MZ signature (not a PE file)")
	}
	peOff := int(binary.LittleEndian.Uint32(data[0x3c:0x40]))
	if peOff+24 > len(data) || !bytes.Equal(data[peOff:peOff+4], []byte("PE\x00\x00")) {
		return nil, fmt.Errorf("no PE\\0\\0 signature at e_lfanew")
	}
	nSections := int(binary.LittleEndian.Uint16(data[peOff+6 : peOff+8]))
	optSize := int(binary.LittleEndian.Uint16(data[peOff+20 : peOff+22]))
	opt := peOff + 24
	if opt+optSize > len(data) {
		return nil, fmt.Errorf("truncated optional header")
	}
	magic := binary.LittleEndian.Uint16(data[opt : opt+2])
	var ddBase int
	switch magic {
	case 0x10b: // PE32
		ddBase = opt + 96
	case 0x20b: // PE32+
		ddBase = opt + 112
	default:
		return nil, fmt.Errorf("unknown optional-header magic 0x%x", magic)
	}
	if ddBase+16*8 > len(data) {
		return nil, fmt.Errorf("truncated data directories")
	}
	clrRVA := binary.LittleEndian.Uint32(data[ddBase+14*8 : ddBase+14*8+4])
	clrSize := binary.LittleEndian.Uint32(data[ddBase+14*8+4 : ddBase+14*8+8])

	secBase := opt + optSize
	secs := make([]peSection, 0, nSections)
	for i := 0; i < nSections; i++ {
		s := secBase + i*40
		if s+40 > len(data) {
			break
		}
		name := strings.TrimRight(string(data[s:s+8]), "\x00")
		vs := binary.LittleEndian.Uint32(data[s+8 : s+12])
		va := binary.LittleEndian.Uint32(data[s+12 : s+16])
		rs := binary.LittleEndian.Uint32(data[s+16 : s+20])
		ro := binary.LittleEndian.Uint32(data[s+20 : s+24])
		secs = append(secs, peSection{name, vs, va, rs, ro})
	}
	return &peInfo{sections: secs, clrRVA: clrRVA, clrSize: clrSize}, nil
}

func (p *peInfo) rvaToOffset(rva uint32) (int, error) {
	if rva == 0 {
		return 0, fmt.Errorf("rva is 0")
	}
	for _, s := range p.sections {
		span := s.virtualSize
		if s.rawSize > span {
			span = s.rawSize
		}
		if s.virtualAddr <= rva && rva < s.virtualAddr+span {
			return int(rva - s.virtualAddr + s.rawOffset), nil
		}
	}
	return 0, fmt.Errorf("rva 0x%x not mapped by any section", rva)
}

// clrHeader mirrors the first 40 bytes of IMAGE_COR20_HEADER.
type clrHeader struct {
	cb, major, minor, mdRVA, mdSize, flags, entryToken,
	resRVA, resSize, snRVA, snSize uint32
}

func parseCLRHeader(data []byte, off int) (*clrHeader, error) {
	if off+40 > len(data) {
		return nil, fmt.Errorf("truncated CLR header")
	}
	u16 := func(o int) uint16 { return binary.LittleEndian.Uint16(data[off+o : off+o+2]) }
	u32 := func(o int) uint32 { return binary.LittleEndian.Uint32(data[off+o : off+o+4]) }
	return &clrHeader{
		cb: u32(0), major: uint32(u16(4)), minor: uint32(u16(6)),
		mdRVA: u32(8), mdSize: u32(12), flags: u32(16), entryToken: u32(20),
		resRVA: u32(24), resSize: u32(28), snRVA: u32(32), snSize: u32(36),
	}, nil
}

// usHeapInfo records where the #US stream lives (for progress output
// and the artifacts list).
type usHeapInfo struct {
	mdOff, mdSize, usOff, usSize int
}

// extractUSHeap locates the CLR metadata, walks the stream headers and
// returns the parsed user-string entries plus heap location info.
func extractUSHeap(data []byte, pe *peInfo) ([]useEntry, *usHeapInfo, error) {
	if pe.clrRVA == 0 {
		return nil, nil, fmt.Errorf("no CLR data directory (not a .NET assembly)")
	}
	clrOff, err := pe.rvaToOffset(pe.clrRVA)
	if err != nil {
		return nil, nil, fmt.Errorf("CLR header rva: %v", err)
	}
	ch, err := parseCLRHeader(data, clrOff)
	if err != nil {
		return nil, nil, err
	}
	if ch.mdRVA == 0 {
		return nil, nil, fmt.Errorf("CLR header has no metadata directory")
	}
	mdOff, err := pe.rvaToOffset(ch.mdRVA)
	if err != nil {
		return nil, nil, fmt.Errorf("metadata rva: %v", err)
	}
	if mdOff < 0 || mdOff+int(ch.mdSize) > len(data) {
		return nil, nil, fmt.Errorf("metadata directory out of file bounds")
	}
	md := data[mdOff : mdOff+int(ch.mdSize)]
	if len(md) < 16 || !bytes.Equal(md[0:4], []byte("BSJB")) {
		return nil, nil, fmt.Errorf("bad metadata signature %q", string(md[0:min(4, len(md))]))
	}
	verLen := int(binary.LittleEndian.Uint32(md[12:16]))
	pos := 16 + verLen
	if pos%4 != 0 {
		pos += 4 - (pos % 4)
	}
	if pos+4 > len(md) {
		return nil, nil, fmt.Errorf("truncated metadata stream header")
	}
	nStreams := int(binary.LittleEndian.Uint16(md[pos+2 : pos+4]))
	pos += 4
	streams := map[string][2]int{}
	for i := 0; i < nStreams; i++ {
		if pos+8 > len(md) {
			return nil, nil, fmt.Errorf("truncated stream table")
		}
		off := int(binary.LittleEndian.Uint32(md[pos : pos+4]))
		sz := int(binary.LittleEndian.Uint32(md[pos+4 : pos+8]))
		pos += 8
		end := bytes.IndexByte(md[pos:], 0x00)
		if end < 0 {
			return nil, nil, fmt.Errorf("unterminated stream name")
		}
		name := string(md[pos : pos+end])
		pos += end + 1
		if pos%4 != 0 {
			pos += 4 - (pos % 4)
		}
		streams[name] = [2]int{off, sz}
	}
	st, ok := streams["#US"]
	if !ok {
		return nil, nil, fmt.Errorf("no #US stream in metadata")
	}
	usOff, usSize := st[0], st[1]
	if usOff+usSize > len(md) {
		return nil, nil, fmt.Errorf("#US stream out of metadata bounds")
	}
	info := &usHeapInfo{mdOff: mdOff, mdSize: int(ch.mdSize), usOff: usOff, usSize: usSize}
	entries := parseUSHeapBlob(md[usOff : usOff+usSize])
	return entries, info, nil
}

type useEntry struct {
	offset int // offset of the string blob inside the #US stream
	length int // serialized blob length (bytes, incl. trailing terminator)
	str    string
}

// parseUSHeapBlob walks every length-prefixed UTF-16LE user string in a
// #US heap blob (ECMA-335 II.23.2 compressed-uint lengths; the blob
// length includes a trailing 1-byte terminator; the first byte of the
// heap is always 0x00).
func parseUSHeapBlob(us []byte) []useEntry {
	out := []useEntry{}
	pos := 1
	n := len(us)
	for pos < n {
		b0 := us[pos]
		if b0 == 0 {
			pos++
			continue
		}
		var length int
		switch {
		case b0 < 0x80:
			length = int(b0)
			pos++
		case b0 < 0xc0:
			if pos+2 > n {
				return out
			}
			length = (int(b0&0x3f) << 8) | int(us[pos+1])
			pos += 2
		default:
			if pos+4 > n {
				return out
			}
			length = (int(b0&0x1f) << 24) | (int(us[pos+1]) << 16) |
				(int(us[pos+2]) << 8) | int(us[pos+3])
			pos += 4
		}
		if length <= 0 || pos+length > n {
			return out
		}
		blob := us[pos : pos+length]
		start := pos
		pos += length
		if len(blob) == 0 {
			continue
		}
		// The blob is UTF-16LE characters plus a trailing 1-byte
		// terminator; drop the last byte before decoding.
		body := blob
		if len(body)%2 == 1 {
			body = body[:len(body)-1]
		}
		units := make([]uint16, 0, len(body)/2)
		for i := 0; i+1 < len(body); i += 2 {
			units = append(units, binary.LittleEndian.Uint16(body[i:i+2]))
		}
		out = append(out, useEntry{offset: start, length: length, str: string(utf16.Decode(units))})
	}
	return out
}

// ---------------------------------------------------------------------
// Config extraction (port of titan_config_extractor.py extract_config)
// ---------------------------------------------------------------------

type clipperInfo struct {
	Crypto       string   `json:"crypto"`
	Enabled      bool     `json:"enabled"`
	Address      *string  `json:"address"`
	DefaultLabel string   `json:"default_label"`
	MatchesRegex *bool    `json:"matches_regex"`
	ExplorerURL  *string  `json:"explorer_url"`
	AbuseURLs    []string `json:"abuse_urls"`
}

type titanConfig struct {
	C2IP                *string       `json:"c2_ip"`
	C2Port              *int          `json:"c2_port"`
	C2Endpoint          *string       `json:"c2_endpoint"`
	ExtraIPs            []string      `json:"extra_ips"`
	ExtraPorts          []int         `json:"extra_ports"`
	ClipboardMonitoring *bool         `json:"clipboard_monitoring"`
	AutoStart           *bool         `json:"auto_start"`
	PersistenceFlag     *bool         `json:"persistence_flag"`
	Clipper             []clipperInfo `json:"clipper"`
	BeaconURLs          []string      `json:"beacon_urls"`
	AnalysisToolsSeen   []string      `json:"analysis_tools_seen"`
	StealerCategories   []string      `json:"stealer_categories"`
	WalletLabels        []string      `json:"wallet_labels"`
	DataPatterns        []string      `json:"data_patterns"`
	ConfigRegionStrings []string      `json:"config_region_strings"`
}

// isRealC2IP filters version-like / broadcast / multicast IPv4 strings
// (the stub's heap carries "1.0.0.0" as a framework version literal).
func isRealC2IP(s string) bool {
	if !reIPv4.MatchString(s) {
		return false
	}
	parts := strings.Split(s, ".")
	octets := make([]int, 4)
	for i, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil {
			return false
		}
		if v > 255 {
			return false
		}
		octets[i] = v
	}
	switch s {
	case "0.0.0.0", "1.0.0.0", "2.0.0.0", "255.255.255.255":
		return false
	}
	// "X.0.0.0" looks like a version string unless it is loopback.
	if octets[1] == 0 && octets[2] == 0 && octets[3] == 0 && octets[0] != 127 {
		return false
	}
	if octets[0] == 0 {
		return false
	}
	if octets[0] >= 224 && octets[0] <= 239 {
		return false
	}
	return true
}

func validPort(s string) (int, bool) {
	if !rePort.MatchString(s) || len(s) < 2 {
		return 0, false
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func extractConfig(entries []useEntry) *titanConfig {
	cfg := &titanConfig{
		ExtraIPs:            []string{},
		ExtraPorts:          []int{},
		Clipper:             []clipperInfo{},
		BeaconURLs:          []string{},
		AnalysisToolsSeen:   []string{},
		StealerCategories:   []string{},
		WalletLabels:        []string{},
		DataPatterns:        []string{},
		ConfigRegionStrings: []string{},
	}

	// ---- Config region: from the first ONCLIP/OFFCLIP to the first
	//      wallet label after it (or +50 strings as the fallback).
	regionStart, regionEnd := -1, -1
	for i, e := range entries {
		s := strings.TrimSpace(e.str)
		if regionStart == -1 {
			if configRegionStartMarkers[s] {
				regionStart = i
			}
		} else if walletLabels[s] {
			regionEnd = i
			break
		}
	}
	if regionStart != -1 && regionEnd == -1 {
		regionEnd = len(entries)
		if regionStart+50 < regionEnd {
			regionEnd = regionStart + 50
		}
	}

	// ---- Persistence flag + the 9 clipper slots that follow it ----
	persistenceIdx := -1
	for i, e := range entries {
		s := strings.ToLower(strings.TrimSpace(e.str))
		if (s == "false" || s == "true") && regionStart != -1 && i > regionStart {
			persistenceIdx = i
			flag := s == "true"
			cfg.PersistenceFlag = &flag
			break
		}
	}
	if persistenceIdx != -1 {
		for slotOffset, slot := range clipperSlots {
			idx := persistenceIdx + 1 + slotOffset
			if idx >= len(entries) {
				continue
			}
			value := strings.TrimSpace(entries[idx].str)
			if value == "" {
				continue
			}
			isDefault := value == slot.DefaultLabel ||
				(slot.TemplateLabel != "" && value == slot.TemplateLabel)
			if isDefault {
				// Clipper OFF for this crypto (default label in built
				// payloads, bracketed template label in the raw stub).
				cfg.Clipper = append(cfg.Clipper, clipperInfo{
					Crypto: slot.Crypto, Enabled: false,
					DefaultLabel: slot.DefaultLabel, AbuseURLs: []string{},
				})
				continue
			}
			// Clipper ON: the value is the attacker's address.
			ok := slot.Re.MatchString(value)
			addr := value
			info := clipperInfo{
				Crypto: slot.Crypto, Enabled: true,
				Address: &addr, MatchesRegex: &ok,
				DefaultLabel: slot.DefaultLabel,
				AbuseURLs:    []string{},
			}
			info.AbuseURLs = append(info.AbuseURLs, abuseReportURLs[slot.Crypto]...)
			if prefix := explorerURLs[slot.Crypto]; prefix != "" {
				url := prefix + value
				info.ExplorerURL = &url
			}
			cfg.Clipper = append(cfg.Clipper, info)
		}
	}

	// ---- Stream-order walk for the remaining recognisers ----
	for i, e := range entries {
		s := strings.TrimSpace(e.str)
		if s == "" {
			continue
		}
		if reIPv4.MatchString(s) && isRealC2IP(s) {
			if cfg.C2IP == nil {
				cfg.C2IP = &s
			} else if !contains(cfg.ExtraIPs, s) {
				cfg.ExtraIPs = append(cfg.ExtraIPs, s)
			}
			// Port from an adjacent neighbor string.
			for _, ni := range []int{i - 1, i + 1} {
				if ni >= 0 && ni < len(entries) {
					nb := strings.TrimSpace(entries[ni].str)
					if p, ok2 := validPort(nb); ok2 {
						if cfg.C2Port == nil {
							cfg.C2Port = &p
						}
						break
					}
				}
			}
		} else if p, ok2 := validPort(s); ok2 {
			prevIP := i > 0 && isRealC2IP(strings.TrimSpace(entries[i-1].str))
			nextIP := i+1 < len(entries) && isRealC2IP(strings.TrimSpace(entries[i+1].str))
			if prevIP || nextIP {
				if cfg.C2Port == nil {
					cfg.C2Port = &p
				} else if !containsInt(cfg.ExtraPorts, p) {
					cfg.ExtraPorts = append(cfg.ExtraPorts, p)
				}
			}
		}

		for _, tp := range togglePairs {
			var v bool
			matched := false
			switch s {
			case tp.On:
				v, matched = true, true
			case tp.Off:
				v, matched = false, true
			}
			if matched {
				switch tp.Key {
				case "clipboard_monitoring":
					cfg.ClipboardMonitoring = &v
				case "auto_start":
					cfg.AutoStart = &v
				}
			}
		}

		if contains(beaconURLs, s) && !contains(cfg.BeaconURLs, s) {
			cfg.BeaconURLs = append(cfg.BeaconURLs, s)
		}
		if analysisTools[s] && !contains(cfg.AnalysisToolsSeen, s) {
			cfg.AnalysisToolsSeen = append(cfg.AnalysisToolsSeen, s)
		}
		if contains(stealerCategories, s) && !contains(cfg.StealerCategories, s) {
			cfg.StealerCategories = append(cfg.StealerCategories, s)
		}
		if walletLabels[s] && !contains(cfg.WalletLabels, s) {
			cfg.WalletLabels = append(cfg.WalletLabels, s)
		}
		if contains(dataPatterns, s) && !contains(cfg.DataPatterns, s) {
			cfg.DataPatterns = append(cfg.DataPatterns, s)
		}
	}

	// ---- Raw config-region strings for manual review ----
	if regionStart != -1 {
		end := regionEnd
		if end == -1 {
			end = len(entries)
			if regionStart+50 < end {
				end = regionStart + 50
			}
		}
		for j := regionStart; j < end && j < len(entries); j++ {
			s := strings.TrimSpace(entries[j].str)
			if s != "" && len(s) < 80 {
				cfg.ConfigRegionStrings = append(cfg.ConfigRegionStrings, s)
			}
		}
	}

	if cfg.C2IP != nil && cfg.C2Port != nil {
		ep := fmt.Sprintf("%s:%d", *cfg.C2IP, *cfg.C2Port)
		cfg.C2Endpoint = &ep
	}
	return cfg
}

// ---------------------------------------------------------------------
// KillStealers report contract
// ---------------------------------------------------------------------

type reportInput struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type reportIocs struct {
	C2       []string `json:"c2"`
	Campaign []string `json:"campaign"`
	Other    []string `json:"other"`
}

type reportArtifact struct {
	Kind        string `json:"kind"`
	Description string `json:"description"`
	Offset      int    `json:"offset,omitempty"`
	Size        int    `json:"size,omitempty"`
}

type report struct {
	Tool       string           `json:"tool"`
	Version    string           `json:"version"`
	Input      reportInput      `json:"input"`
	Family     string           `json:"family"`
	Identified bool             `json:"identified"`
	Components []string         `json:"components"`
	Config     *titanConfig     `json:"config"`
	IoCs       reportIocs       `json:"iocs"`
	Artifacts  []reportArtifact `json:"artifacts"`
	Notes      string           `json:"notes"`
}

func utf16le(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for _, r := range s {
		if r < 0x10000 {
			out = append(out, byte(r), byte(r>>8))
		} else {
			r1, r2 := utf16.EncodeRune(r)
			out = append(out, byte(r1), byte(r1>>8), byte(r2), byte(r2>>8))
		}
	}
	return out
}

func hasWideString(data []byte, s string) bool {
	return bytes.Contains(data, utf16le(s))
}

func boolPtrString(p *bool) string {
	if p == nil {
		return "<unknown>"
	}
	return strconv.FormatBool(*p)
}

func writeReportAndExit(rep *report, code int) {
	blob, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "[TitanStealer] json marshal failed: %v\n", err)
		os.Exit(3)
	}
	if err := os.WriteFile(outFileName, blob, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "[TitanStealer] cannot write %s: %v\n", outFileName, err)
		os.Exit(3)
	}
	fmt.Printf("[TitanStealer] wrote %s (%d bytes)\n", outFileName, len(blob))
	abs, _ := filepath.Abs(outFileName)
	fmt.Printf("KSEXTRACT:JSONFILE:%s\n", abs)
	os.Exit(code)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: TitanStealer <sample-path>")
		os.Exit(1)
	}
	samplePath := os.Args[1]
	data, err := os.ReadFile(samplePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[TitanStealer] cannot read %s: %v\n", samplePath, err)
		os.Exit(2)
	}
	sum := sha256.Sum256(data)
	rep := report{
		Tool: toolName + "Extractor", Version: toolVersion,
		Input: reportInput{
			Path:   samplePath,
			SHA256: fmt.Sprintf("%x", sum),
			Size:   int64(len(data)),
		},
		Family:     familyLabel,
		Components: []string{},
		IoCs:       reportIocs{C2: []string{}, Campaign: []string{}, Other: []string{}},
		Artifacts:  []reportArtifact{},
		Notes:      "",
	}
	fmt.Printf("[TitanStealer] analyzing: %s\n", samplePath)
	fmt.Printf("[TitanStealer] file size: %d bytes\n", len(data))

	// Parse the PE; on any structural failure we still emit a valid
	// "not identified" report and exit 0 per the contract.
	pe, err := parsePE(data)
	if err != nil {
		rep.Notes = fmt.Sprintf("not a parseable PE: %v", err)
		writeReportAndExit(&rep, 0)
	}
	if pe.clrRVA == 0 {
		rep.Notes = "PE without a CLR data directory (not a .NET assembly)"
		writeReportAndExit(&rep, 0)
	}
	entries, info, err := extractUSHeap(data, pe)
	if err != nil {
		// Typical case: ConfuserEx2/198-protector-wrapped sample with the
		// real assembly hidden inside the encrypted blob. Check for the
		// surviving builder decoy / branding markers before giving up.
		rep.Notes = fmt.Sprintf("no parsable .NET #US heap (%v)", err)
		if bytes.Contains(data, []byte("198-Protector-V2")) {
			rep.Components = append(rep.Components, "builder_decoy_watermark_198")
			rep.Notes += "; found the '198-Protector-V2' decoy watermark - likely the ConfuserEx2-wrapped TITAN builder; unpack the inner assembly and re-run"
		}
		if hasWideString(data, "TITAN Stealer") {
			rep.Components = append(rep.Components, "titan_branding_rsrc")
			rep.Notes += "; found 'TITAN Stealer' branding in resources (RT_VERSION survives wrapping)"
		}
		writeReportAndExit(&rep, 0)
	}

	fmt.Printf("[TitanStealer] .NET metadata at file offset 0x%x, size %d\n", info.mdOff, info.mdSize)
	fmt.Printf("[TitanStealer] #US heap at file offset 0x%x, size %d\n", info.mdOff+info.usOff, info.usSize)
	fmt.Printf("[TitanStealer] parsed %d user strings from #US heap\n", len(entries))
	rep.Artifacts = append(rep.Artifacts, reportArtifact{
		Kind:        "dotnet_us_heap",
		Description: "plain .NET #US (user strings) heap holding the TITAN builder-baked config",
		Offset:      info.mdOff + info.usOff,
		Size:        info.usSize,
	})

	cfg := extractConfig(entries)
	rep.Config = cfg

	// ---- identification + component attribution ----
	togglesSeen := 0
	for _, t := range []string{"ONCLIP", "OFFCLIP", "ONAUTO", "OFFAUTO"} {
		for _, e := range entries {
			if strings.TrimSpace(e.str) == t {
				togglesSeen++
				break
			}
		}
	}
	hasClientTag, hasStartupName := false, false
	hasClientIP, hasClientPort := false, false
	for _, e := range entries {
		switch strings.TrimSpace(e.str) {
		case "[ CLIENT TAG ]":
			hasClientTag = true
		case "[ STARTUP NAME ]":
			hasStartupName = true
		case "[ CLIENT IP ]":
			hasClientIP = true
		case "[ CLIENT PORT ]":
			hasClientPort = true
		}
	}
	clipperOn := 0
	for _, c := range cfg.Clipper {
		if c.Enabled {
			clipperOn++
		}
	}

	// Identified = the TITAN config layout is present: builder toggle
	// constants + report-template labels + stealer categories (with or
	// without a recovered C2 - the raw stub template carries no C2).
	rep.Identified = togglesSeen >= 2 &&
		(hasClientTag || hasStartupName) &&
		len(cfg.StealerCategories) >= 3

	if rep.Identified {
		if hasClientIP && hasClientPort {
			rep.Components = append(rep.Components, "stub_template")
			rep.Notes = "pre-compiled TITAN stub template (builder placeholders [ CLIENT IP ] / [ CLIENT PORT ] not yet substituted); the clipper slots hold default/template labels and no C2 is baked in"
		} else {
			rep.Components = append(rep.Components, "built_payload")
			rep.Notes = "built TITAN Stealer payload with plain #US config"
		}
		if clipperOn > 0 {
			rep.Components = append(rep.Components, "clipper_enabled")
		} else if len(cfg.Clipper) > 0 {
			rep.Components = append(rep.Components, "clipper_module")
		}
	}
	if bytes.Contains(data, []byte("IClrStrongName.exe")) {
		rep.Components = append(rep.Components, "iclrstrongname_module_name")
	}
	clipperRegexes := 0
	for _, slot := range clipperSlots {
		for _, e := range entries {
			if e.str == slot.Literal {
				clipperRegexes++
				break
			}
		}
	}
	if clipperRegexes >= 5 {
		rep.Components = append(rep.Components, "clipper_regex_pack")
	}
	if len(cfg.AnalysisToolsSeen) >= 8 {
		rep.Components = append(rep.Components, "anti_analysis_blocklist")
	}
	if bytes.Contains(data, []byte("198-Protector-V2")) {
		rep.Components = append(rep.Components, "builder_decoy_watermark_198")
	}

	// ---- IOCs ----
	if cfg.C2Endpoint != nil {
		rep.IoCs.C2 = append(rep.IoCs.C2, *cfg.C2Endpoint)
	} else if cfg.C2IP != nil {
		rep.IoCs.C2 = append(rep.IoCs.C2, *cfg.C2IP)
	}
	rep.IoCs.C2 = append(rep.IoCs.C2, cfg.ExtraIPs...)
	// builder run GUID baked right after clipper slot 9 (kit-observed
	// value c77c106b-0e2c-4bbb-a8ba-20aaf9751567)
	for i, e := range entries {
		s := strings.TrimSpace(e.str)
		if reGUID.MatchString(s) && i > 0 &&
			allSlotLabels[strings.TrimSpace(entries[i-1].str)] {
			rep.IoCs.Campaign = append(rep.IoCs.Campaign, "builder_run_guid:"+s)
			break
		}
	}
	if hasWideString(data, "t.me/titanadminsecure") {
		rep.IoCs.Other = append(rep.IoCs.Other, "author_telegram:https://t.me/titanadminsecure")
	}
	for _, b := range cfg.BeaconURLs {
		rep.IoCs.Other = append(rep.IoCs.Other, "geolocation_beacon:"+b)
	}
	for _, c := range cfg.Clipper {
		if c.Enabled {
			entry := fmt.Sprintf("clipper_%s_address:%s", c.Crypto, *c.Address)
			if c.MatchesRegex != nil && !*c.MatchesRegex {
				entry += " (malformed for " + c.Crypto + " - verify before abuse reporting)"
			}
			rep.IoCs.Other = append(rep.IoCs.Other, entry)
		}
	}
	if cfg.PersistenceFlag != nil && *cfg.PersistenceFlag {
		rep.IoCs.Other = append(rep.IoCs.Other,
			"persistence:enabled (SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run)")
	}
	// v1.1.0 (v0.4.2 double-check): the ConfuserEx2-wrapped TITAN
	// Stealer (Free) builder parses a degenerate 64-byte #US heap (one
	// string), so the config-layout gate never fires on it - yet the
	// YARA suite identifies it via the RT_VERSION branding and the
	// '198-Protector-V2' builder decoy, both of which survive the
	// protector. Give the extractor the same reach (suite:
	// TITANSTEALER_Has_Branding / Builder_Decoy_Watermark).
	if !rep.Identified {
		branding := 0
		for _, b := range []string{"TITAN Stealer (Free)", "TITAN Stealer", "t.me/titanadminsecure", "titanadminsecure", "Copyright Titan Admin"} {
			if hasWideString(data, b) {
				branding++
			}
		}
		decoy := bytes.Contains(data, []byte("198-Protector-V2"))
		if branding >= 2 || (branding >= 1 && decoy) {
			rep.Identified = true
			rep.Components = append(rep.Components, "titan_branding_rsrc")
			rep.Notes = "ConfuserEx2-wrapped TITAN Stealer (Free) builder (or wrapped payload): branding/authorship wide strings survive the protector in RT_VERSION; unpack via stage 4 to expose the embedded IClrStrongName stub and the #US config battery"
		}
	}
	if !rep.Identified && rep.Notes == "" {
		rep.Notes = "no TITAN Stealer config layout found in the #US heap"
	}

	// ---- human-readable summary ----
	fmt.Println()
	fmt.Println("================================================================")
	fmt.Println(" TITAN Stealer - extracted configuration")
	fmt.Println("================================================================")
	ipStr, portStr, epStr := "<not found>", "<not found>", "<not found>"
	if cfg.C2IP != nil {
		ipStr = *cfg.C2IP
	}
	if cfg.C2Port != nil {
		portStr = strconv.Itoa(*cfg.C2Port)
	}
	if cfg.C2Endpoint != nil {
		epStr = *cfg.C2Endpoint
	}
	fmt.Printf("-- C2 / network --\n  C2 IP        : %s\n  C2 port      : %s\n  C2 endpoint  : %s\n", ipStr, portStr, epStr)
	if len(cfg.ExtraIPs) > 0 {
		fmt.Printf("  Other IPs    : %s\n", strings.Join(cfg.ExtraIPs, ", "))
	}
	fmt.Printf("\n-- Builder toggles --\n  Clipboard monitoring : %s\n  Auto-start           : %s\n  Persistence flag     : %s\n",
		boolPtrString(cfg.ClipboardMonitoring), boolPtrString(cfg.AutoStart), boolPtrString(cfg.PersistenceFlag))
	fmt.Println("\n-- Clipper config (attacker wallet addresses) --")
	if len(cfg.Clipper) == 0 {
		fmt.Println("  <no clipper slots found>")
	} else if clipperOn == 0 {
		fmt.Println("  Clipper: DISABLED for all supported cryptos (BTC/ETH/DASH)")
	} else {
		fmt.Printf("  Clipper: ENABLED for %d crypto(s)\n", clipperOn)
		for _, c := range cfg.Clipper {
			if c.Enabled {
				regexStr := "n/a"
				if c.MatchesRegex != nil {
					regexStr = strconv.FormatBool(*c.MatchesRegex)
				}
				fmt.Printf("  %-5s ON  regex-ok=%-5s %s\n", c.Crypto, regexStr, *c.Address)
				if c.ExplorerURL != nil {
					fmt.Printf("        explorer : %s\n", *c.ExplorerURL)
				}
				for _, u := range c.AbuseURLs {
					fmt.Printf("        report at: %s\n", u)
				}
			}
		}
	}
	if len(cfg.BeaconURLs) > 0 {
		fmt.Println("\n-- Geolocation beacons --")
		for _, u := range cfg.BeaconURLs {
			fmt.Printf("  %s\n", u)
		}
	}
	fmt.Printf("\n-- Stealer categories targeted (%d) --\n", len(cfg.StealerCategories))
	for _, c := range cfg.StealerCategories {
		fmt.Printf("  %s\n", c)
	}
	fmt.Printf("-- Anti-analysis blocklist entries seen (%d) --\n", len(cfg.AnalysisToolsSeen))
	for _, t := range cfg.AnalysisToolsSeen {
		fmt.Printf("  %s\n", t)
	}
	fmt.Println("================================================================")

	writeReportAndExit(&rep, 0)
}
