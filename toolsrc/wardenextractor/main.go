// wardenextractor - static config/IOC extractor for the Warden Stealer
// kit (Rust MaaS infostealer, Gen Threat Labs Oct-2026; MalwareBazaar
// corpus 2026-12).
//
// It reverses the kit's storage layers 100% statically:
//   - PE triage: sections, TLS, import-directory and Rust lazy-binding
//     API-name tables (kernel32/user32/ntdll name clusters), overlay,
//     UPX delivery forms;
//   - the masquerade layer: VERSIONINFO identities observed across the
//     corpus (ExodusUpdate, Idrumex, Enidrind, Spostant, Kaclakadara);
//   - the self-signed "Exodus Movement, Inc." code-signing certificate
//     (serial 64205A85...) faked onto the standalone build;
//   - the weakly-obfuscated build's plaintext target battery (wallets,
//     Telegram/Discord forks, SSH/infra configs, persistence, anti-VM);
//   - the single-byte-XOR string layer (key 0x63 observed) hiding the
//     Chromium target file names - every table entry is brute-forced
//     over all 256 keys and scored for English/domain-likeness;
//   - the morphed builds' encoded string pools: (VA,len) qword tables
//     pointing at printable custom-base64-like blobs (per-build alphabet,
//     per-blob shift, entropy-coded stream), inventoried and hashed;
//   - the loader payload blobs (>=100KB printable runs) are carved and
//     sha256'd as artifacts.
//
// Nothing is ever executed, interpreted or emulated. Stdlib-only Go,
// standalone module per the repo's EXTRACTOR_SPEC contract
// (KSEXTRACT:JSONFILE: + WardenStealer_extractor_output.json).
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
)

const version = "1.2.0"

// ---------------------------------------------------------------- types ---

type IOC struct {
	Kind  string `json:"kind"`  // masquerade_identity, signer_cert, target, persistence, anti_vm, encoded_blob, xored_string, ...
	Value string `json:"value"` // the IOC itself
	At    string `json:"at"`    // file offset context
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
}

type peInfo struct {
	Arch          string        `json:"arch"`
	ImageBase     uint64        `json:"image_base"`
	Sections      []sectionInfo `json:"sections"`
	OverlaySize   int64         `json:"overlay_size"`
	UPX           bool          `json:"upx"`
	UPXTampered   bool          `json:"upx_tampered,omitempty"`
	TLS           bool          `json:"tls"`
	ImportDlls    []string      `json:"import_dlls,omitempty"`
	ImportDirSize uint32        `json:"import_dir_size"`
	Signed        bool          `json:"signed"`
	SigSize       int           `json:"sig_size,omitempty"`
	WinCertType   int           `json:"win_cert_type,omitempty"`
	RichNames     []string      `json:"api_name_tables,omitempty"` // lazy-binding name clusters found
}

// ---------------------------------------------------------------- init ----

var A = map[string][]byte{}

func init() {
	for name, hx := range anchorHex {
		raw, err := hex.DecodeString(hx)
		if err != nil {
			panic("anchor " + name + ": " + err.Error())
		}
		for i := range raw {
			raw[i] ^= 0xA7
		}
		A[name] = raw
	}
}

func has(data []byte, name string) bool {
	b, ok := A[name]
	return ok && bytes.Contains(data, b)
}

func at(data []byte, name string) int {
	b, ok := A[name]
	if !ok {
		return -1
	}
	return bytes.Index(data, b)
}

// --------------------------------------------------------------- PE parse -

type pe struct {
	ib     uint64
	secs   []sectionInfo
	impRVA uint32
	impSZ  uint32
	tlsSZ  uint32
	secRVA uint32
	secSZ  uint32
	maxRaw uint32
}

func parsePE(data []byte) (*peInfo, *pe, error) {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return nil, nil, fmt.Errorf("not an MZ file")
	}
	off := int(binary.LittleEndian.Uint32(data[0x3C:]))
	if off+24 > len(data) || data[off] != 'P' || data[off+1] != 'E' {
		return nil, nil, fmt.Errorf("no PE header")
	}
	machine := binary.LittleEndian.Uint16(data[off+4:])
	nsec := int(binary.LittleEndian.Uint16(data[off+6:]))
	optsz := binary.LittleEndian.Uint16(data[off+20:])
	magic := binary.LittleEndian.Uint16(data[off+24:])
	arch := "unknown"
	bits := 0
	if machine == 0x8664 {
		arch = "x64"
		bits = 64
	} else if machine == 0x14c {
		arch = "x86"
		bits = 32
	}
	var ib uint64
	if magic == 0x20b {
		ib = binary.LittleEndian.Uint64(data[off+48:])
	} else {
		ib = uint64(binary.LittleEndian.Uint32(data[off+52:]))
	}
	dd := off + 24 + 112
	if dd+96 > len(data) {
		return nil, nil, fmt.Errorf("truncated data directories")
	}
	impRVA := binary.LittleEndian.Uint32(data[dd+8:])
	impSZ := binary.LittleEndian.Uint32(data[dd+12:])
	tlsSZ := binary.LittleEndian.Uint32(data[dd+76:])
	secRVA := binary.LittleEndian.Uint32(data[dd+32:])
	secSZ := binary.LittleEndian.Uint32(data[dd+36:])

	p := &pe{ib: ib, impRVA: impRVA, impSZ: impSZ, tlsSZ: tlsSZ, secRVA: secRVA, secSZ: secSZ}
	so := off + 24 + int(optsz)
	for i := 0; i < nsec && so+40 <= len(data); i++ {
		o := so + i*40
		name := strings.TrimRight(string(data[o:o+8]), "\x00")
		vsz := binary.LittleEndian.Uint32(data[o+8:])
		va := binary.LittleEndian.Uint32(data[o+12:])
		rsz := binary.LittleEndian.Uint32(data[o+16:])
		ra := binary.LittleEndian.Uint32(data[o+20:])
		if ra+rsz > p.maxRaw {
			p.maxRaw = ra + rsz
		}
		var e float64
		if ra < uint32(len(data)) {
			n := int(rsz)
			if int(ra)+n > len(data) {
				n = len(data) - int(ra)
			}
			e = entropy(data[ra : ra+uint32(n)])
		}
		p.secs = append(p.secs, sectionInfo{Name: name, VA: uint64(va), VSize: vsz, RawPtr: ra, RawSize: rsz, Entropy: e})
	}

	info := &peInfo{
		Arch: fmt.Sprintf("%s %dbit", arch, bits), ImageBase: ib, Sections: p.secs,
		TLS: tlsSZ > 0, ImportDirSize: impSZ,
	}
	if int(p.maxRaw) < len(data) {
		info.OverlaySize = int64(len(data)) - int64(p.maxRaw)
	}
	for _, s := range p.secs {
		if strings.HasPrefix(s.Name, "UPX") {
			info.UPX = true
		}
	}
	if bytes.Contains(data, []byte("UPX!")) {
		info.UPX = true
		// standard UPX keeps its magic; a packed build without it is tampered
		if !info.UPX {
			info.UPXTampered = true
		}
	}
	// import DLL names (defensive: morphed descriptors may fail)
	r := p.rva2raw(uint32(impRVA))
	if r > 0 {
		for o := r; o+20 <= len(data); o += 20 {
			if data[o] == 0 && data[o+1] == 0 && data[o+2] == 0 && data[o+3] == 0 {
				break
			}
			nr := binary.LittleEndian.Uint32(data[o+12:])
			no := p.rva2raw(nr)
			if no <= 0 || no >= len(data) {
				break
			}
			end := bytes.IndexByte(data[no:], 0)
			if end <= 0 || end > 64 {
				break
			}
			info.ImportDlls = append(info.ImportDlls, string(data[no:no+end]))
		}
	}
	// Authenticode WIN_CERTIFICATE
	if p.secRVA > 0 && int(p.secRVA)+8 < len(data) {
		wl := int(binary.LittleEndian.Uint32(data[p.secRVA:]))
		ct := int(binary.LittleEndian.Uint16(data[p.secRVA+6:]))
		if ct == 2 && wl > 0 && int(p.secRVA)+wl <= len(data) {
			info.Signed = true
			info.SigSize = wl
			info.WinCertType = ct
		}
	}
	return info, p, nil
}

func (p *pe) rva2raw(rva uint32) int {
	for _, s := range p.secs {
		if s.VA <= uint64(rva) && uint64(rva) < s.VA+uint64(maxu32(s.VSize, s.RawSize)) {
			return int(s.RawPtr) + (int(rva) - int(s.VA))
		}
	}
	return -1
}

func maxu32(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}

func entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var f [256]int
	for _, c := range b {
		f[c]++
	}
	n := float64(len(b))
	e := 0.0
	for _, c := range f {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		e -= p * math.Log2(p)
	}
	return e
}

// -------------------------------------------------------------- analysis --

// poolStats inventories the morphed builds' encoded string pools:
// consecutive 16-byte (VA, len) header tables whose targets are long,
// high-diversity printable blobs (the custom-base64 + entropy-coded pool).
type poolStats struct {
	Runs      int `json:"runs"`
	Entries   int `json:"entries"`
	Chars     int `json:"chars"`
	MaxRunLen int `json:"max_run_len"`
	UniqMax   int `json:"uniq_max"`
	FirstOff  int `json:"first_off"`
}

// printableRatio reports the printable ratio and the distinct-symbol
// count of b. v1.1.0: exact early exit - once bad*10 > len(b) the ratio
// can no longer reach 0.9, every caller's ratio gate fails, so the scan
// stops there (uniq is only consumed when the ratio gate passes in all
// call sites; scanBlobs feeds all-printable runs by construction).
func printableRatio(b []byte) (float64, int) {
	pr, uniq, _ := printableRatioCost(b)
	return pr, uniq
}

// printableRatioCost is printableRatio plus the number of bytes it
// actually scanned (for the scanPool budget accounting).
func printableRatioCost(b []byte) (float64, int, int) {
	n := 0
	for i, c := range b {
		if c >= 0x21 && c <= 0x7e {
			n++
		} else if (i+1-n)*10 > len(b) {
			return 0, 0, i + 1
		}
	}
	if len(b) == 0 {
		return 0, 0, 0
	}
	pr := float64(n) / float64(len(b))
	if pr < 0.9 {
		return pr, 0, len(b)
	}
	set := make(map[byte]struct{}, 96)
	for _, c := range b {
		set[c] = struct{}{}
	}
	return pr, len(set), len(b)
}

func scanPool(data []byte, p *pe) poolStats {
	var st poolStats
	n := len(data)
	// v1.1.0: bound the verification volume - off-family binaries send
	// many in-range-but-garbage (VA,len) probes into printableRatio; each
	// is now cheap (exact early exit) and charged by bytes really scanned
	// against a 64x-file-size budget, so a 10MB binary costs ~1s worst
	// case instead of ~10s. Real pool tables sit far below it.
	scanBudget := 64 * n
	entryValid := func(i int) bool {
		q := binary.LittleEndian.Uint64(data[i:])
		l := binary.LittleEndian.Uint64(data[i+8:])
		if q < p.ib || q >= p.ib+2*uint64(n) || l < 512 || l >= 500000 {
			return false
		}
		raw := p.rva2raw(uint32(q - p.ib))
		if raw <= 0 || raw+int(l) > n {
			return false
		}
		if scanBudget <= 0 {
			return false
		}
		pr, uniq, cost := printableRatioCost(data[raw : raw+int(l)])
		scanBudget -= cost
		if pr < 0.9 || uniq < 24 || uniq > 90 {
			return false
		}
		if uniq > st.UniqMax {
			st.UniqMax = uniq
		}
		return true
	}
	run := 0
	i := 0x400
	for i+16 <= n {
		if entryValid(i) {
			run++
			st.Entries++
			st.Chars += int(binary.LittleEndian.Uint64(data[i+8:]))
			if st.FirstOff == 0 {
				st.FirstOff = i
			}
			if run > st.MaxRunLen {
				st.MaxRunLen = run
			}
			i += 16
		} else {
			if run >= 8 {
				st.Runs++
			}
			run = 0
			i += 8
		}
	}
	if run >= 8 {
		st.Runs++
	}
	return st
}

// blobStat: a big contiguous printable run (the loader payload containers).
type blobStat struct {
	Off    int    `json:"off"`
	Len    int    `json:"len"`
	Uniq   int    `json:"uniq"`
	SHA256 string `json:"sha256"`
}

func scanBlobs(data []byte) []blobStat {
	var out []blobStat
	start := -1
	for i := 0; i <= len(data); i++ {
		var c byte
		if i < len(data) {
			c = data[i]
		}
		if c >= 0x21 && c <= 0x7e {
			if start < 0 {
				start = i
			}
		} else {
			if start >= 0 && i-start >= 100000 {
				seg := data[start:i]
				_, uniq := printableRatio(seg)
				if uniq >= 50 && uniq <= 90 {
					sum := sha256.Sum256(seg)
					out = append(out, blobStat{Off: start, Len: len(seg), Uniq: uniq, SHA256: hex.EncodeToString(sum[:])})
				}
			}
			start = -1
		}
	}
	return out
}

// xoredStringEntries: brute-force all 256 single-byte keys over the short
// binary table entries; keep only keyword-bearing decodes (the key-0x63 build
// hides "Login Data For Account" etc. this way).
type xoredString struct {
	Key     byte   `json:"key"`
	RawOff  int    `json:"raw_off"`
	Decoded string `json:"decoded"`
}

// plausibleString keeps only decodes that carry a config-relevant keyword
// and look like real English/path text (kills pattern-junk like "4P1PPPP").
var decodeKeywords = []string{
	"login", "data", "preferences", "secure", "account", "history", "cookies",
	"wallet", "seed", "password", "token", "profile", "browser", "chrome",
	"firefox", "opera", "edge", "telegram", "discord", "steam", "vault",
	"credential", "storage", "appdata",
}

func unxor63(b []byte) string {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = c ^ 0x63
	}
	return string(out)
}

func plausibleString(s string) bool {
	if len(s) < 4 {
		return false
	}
	distinct := map[byte]struct{}{}
	counts := map[byte]int{}
	for i := 0; i < len(s); i++ {
		distinct[s[i]] = struct{}{}
		counts[s[i]]++
	}
	if len(distinct)*2 < len(s) { // half the chars must be distinct
		return false
	}
	for _, n := range counts { // no single char dominates (kills 'AAAA' junk)
		if n*5 > len(s)*2 {
			return false
		}
	}
	low := strings.ToLower(s)
	for _, kw := range decodeKeywords {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func scanXoredStrings(data []byte, p *pe) []xoredString {
	var out []xoredString
	n := len(data)
	seen := map[string]bool{}
	for i := 0x400; i+16 <= n && len(out) < 48; i += 8 {
		q := binary.LittleEndian.Uint64(data[i:])
		l := binary.LittleEndian.Uint64(data[i+8:])
		if q < p.ib || q >= p.ib+2*uint64(n) || l < 4 || l > 256 {
			continue
		}
		raw := p.rva2raw(uint32(q - p.ib))
		if raw <= 0 || raw+int(l) > n {
			continue
		}
		seg := data[raw : raw+int(l)]
		pr, _ := printableRatio(seg)
		if pr > 0.3 { // plaintext-ish entries are not this layer
			continue
		}
		bestKey := -1
		bestScore := 0.0
		for k := 1; k < 256; k++ {
			dec := make([]byte, len(seg))
			letters := 0
			printable := 0
			for j, c := range seg {
				d := c ^ byte(k)
				dec[j] = d
				if (d >= 'a' && d <= 'z') || (d >= 'A' && d <= 'Z') {
					letters++
					printable++
				} else if (d >= '0' && d <= '9') || d == ' ' || d == '.' || d == '/' || d == '\\' || d == '_' || d == '-' {
					printable++
				}
			}
			ratio := float64(printable) / float64(len(seg))
			lr := float64(letters) / float64(len(seg))
			score := ratio*2.0 + lr*3.0
			if lr >= 0.55 && ratio >= 0.92 && score > bestScore {
				bestScore = score
				bestKey = k
			}
		}
		if bestKey > 0 {
			dec := make([]byte, len(seg))
			for j, c := range seg {
				dec[j] = c ^ byte(bestKey)
			}
			s := string(dec)
			if !plausibleString(s) || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, xoredString{Key: byte(bestKey), RawOff: raw, Decoded: s})
		}
	}
	return out
}

// versionInfo: extract the UTF-16 StringFileInfo key/value pairs.
func versionInfo(data []byte) map[string]string {
	out := map[string]string{}
	keys := []string{"CompanyName", "FileDescription", "FileVersion", "InternalName",
		"OriginalFilename", "ProductName", "ProductVersion", "LegalCopyright"}
	for _, k := range keys {
		kb := utf16le(k)
		idx := bytes.Index(data, kb)
		if idx < 0 {
			continue
		}
		after := data[idx+len(kb):]
		s, ok := firstUtf16String(after)
		if ok {
			out[k] = s
		}
	}
	return out
}

func utf16le(s string) []byte {
	b := make([]byte, len(s)*2)
	for i := 0; i < len(s); i++ {
		b[i*2] = s[i]
		b[i*2+1] = 0
	}
	return b
}

func utf16Strings(data []byte) []string {
	var out []string
	i := 0
	for i+2 <= len(data) {
		if data[i+1] == 0 && data[i] >= 0x20 && data[i] < 0x7f {
			j := i
			var sb strings.Builder
			for j+2 <= len(data) && data[j+1] == 0 && data[j] >= 0x20 && data[j] < 0x7f {
				sb.WriteByte(data[j])
				j += 2
			}
			if sb.Len() >= 3 {
				out = append(out, sb.String())
				i = j
				continue
			}
		}
		i += 2
	}
	return out
}

var carvedBlobs []blobStat

func firstUtf16String(b []byte) (string, bool) {
	i := 0
	// skip padding zeros
	for i+2 <= len(b) && b[i] == 0 && b[i+1] == 0 {
		i += 2
	}
	var sb strings.Builder
	for i+2 <= len(b) && b[i+1] == 0 && b[i] >= 0x20 && b[i] < 0x7f {
		sb.WriteByte(b[i])
		i += 2
	}
	return sb.String(), sb.Len() >= 3
}

// --------------------------------------------------------------- scoring --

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
		fmt.Fprintf(os.Stderr, "[warden] read error: %v\n", err)
		os.Exit(1)
	}
	rep := &Report{
		Family:      "WardenStealer",
		ToolVersion: version,
		Sample:      filepath.Base(path),
		Size:        int64(len(data)),
	}
	sum := sha256.Sum256(data)
	rep.SHA256 = hex.EncodeToString(sum[:])

	fmt.Printf("[warden] WardenStealer extractor %s - static analysis (nothing is executed)\n", version)
	fmt.Printf("[warden] sample: %s (%d bytes, sha256 %s...)\n", rep.Sample, len(data), rep.SHA256[:16])

	var p *pe
	info, pp, err := parsePE(data)
	if err != nil {
		fmt.Printf("[warden] PE parse failed (%v); running raw scans only\n", err)
	} else {
		p = pp
		rep.PE = info
		fmt.Printf("[warden] PE %s, %d sections, overlay %d bytes\n", info.Arch, len(info.Sections), info.OverlaySize)
		if info.Signed {
			fmt.Printf("[warden] Authenticode signature present (%d bytes)\n", info.SigSize)
		}
	}

	score := 0
	strong := false // v1.1.0: a score>=2 anchor fired; weak (score-1) anchors only corroborate
	addScore := func(n int) {
		score += n
		if n >= 2 {
			strong = true
		}
	}
	var all []Finding

	// 1. masquerade identities
	vi := versionInfo(data)
	masq := []string{
		"vi_exodus_update", "vi_exodus_update_e", "vi_idrumex", "vi_idrumex_client",
		"vi_hustu", "vi_enidrind", "vi_enidrind_client", "vi_spostant",
		"vi_spostant_app", "vi_kaclakadara", "vi_kaclakadara_app",
		// 2026-11/12 wave (v0.5.0 corpus): rotated identities
		"vi_dusnial", "vi_dusnial_app", "vi_trobru", "vi_zifimio",
		"vi_kisniekotex", "vi_kisniekotex_app", "vi_ufoleo", "vi_ufoleo_app",
		"vi_ofloark",
	}
	var masqIOCs []IOC
	var masqEvidence []string
	for _, a := range masq {
		if has(data, a) {
			lbl := string(A[a])
			masqEvidence = append(masqEvidence, lbl)
			masqIOCs = append(masqIOCs, IOC{Kind: "masquerade_identity", Value: lbl, At: fmt.Sprintf("0x%x", at(data, a))})
		}
	}
	if len(masqEvidence) > 0 {
		addScore(3)
		detail := strings.Join(masqEvidence, ", ")
		note := ""
		if len(vi) > 0 {
			keys := make([]string, 0, len(vi))
			for k := range vi {
				keys = append(keys, k)
			}
			note = fmt.Sprintf("VERSIONINFO: %v", vi)
		}
		all = append(all, Finding{Component: "masquerade identity", Evidence: masqEvidence,
			Detail: "fake corporate product identities observed across the corpus: " + detail,
			Note:   note, IOCs: masqIOCs})
	}

	// 2. fake Exodus signer certificate
	if has(data, "cert_serial") {
		addScore(3)
		off := at(data, "cert_serial")
		all = append(all, Finding{Component: "self-signed signer certificate",
			Evidence: []string{"serial " + hex.EncodeToString(A["cert_serial"])},
			Detail:   "Authenticode blob signed by a self-signed certificate claiming the Exodus Movement corporate identity (US/NY subject, valid 2026-12-07 to 2036-12-04)",
			IOCs: []IOC{
				{Kind: "signer_cert", Value: "self-signed certificate masquerading as the Exodus wallet vendor", At: fmt.Sprintf("0x%x", off), Note: "subject and fingerprint in the family doc"},
				{Kind: "cert_serial", Value: hex.EncodeToString(A["cert_serial"]), At: fmt.Sprintf("0x%x", off)},
			}})
	}

	// 3. internal build markers (weakly-obfuscated builds)
	intAnchors := []string{"int_orca_dbg", "int_steal_rs", "int_persist_rs", "int_seed_key", "int_building", "int_log_v1"}
	var intEv []string
	var intIOCs []IOC
	for _, a := range intAnchors {
		if has(data, a) {
			intEv = append(intEv, string(A[a]))
			intIOCs = append(intIOCs, IOC{Kind: "internal_marker", Value: string(A[a]), At: fmt.Sprintf("0x%x", at(data, a))})
		}
	}
	if len(intEv) > 0 {
		addScore(3)
		if len(intEv) >= 3 {
			addScore(1)
		}
		all = append(all, Finding{Component: "stealer core (weakly-obfuscated build)",
			Evidence: intEv,
			Detail:   "internal source paths and the log envelope visible in the clear (see evidence)",
			IOCs:     intIOCs})
	}

	// 4. XOR-0x63 raw forms of the Chromium target strings
	var xorEv []string
	var xorIOCs []IOC
	if has(data, "x_login_bytes") {
		v := unxor63(A["x_login_bytes"])
		xorEv = append(xorEv, v+" (key 0x63)")
		xorIOCs = append(xorIOCs, IOC{Kind: "xored_target", Value: v, At: fmt.Sprintf("0x%x", at(data, "x_login_bytes")), Note: "stored XOR key 0x63"})
		addScore(3)
	}
	if has(data, "x_secure_prefs") {
		v := unxor63(A["x_secure_prefs"])
		xorEv = append(xorEv, v+" (key 0x63)")
		xorIOCs = append(xorIOCs, IOC{Kind: "xored_target", Value: v, At: fmt.Sprintf("0x%x", at(data, "x_secure_prefs")), Note: "stored XOR key 0x63"})
	}
	// generic per-entry brute force
	var xss []xoredString
	if p != nil {
		xss = scanXoredStrings(data, p)
	}
	if len(xss) > 0 {
		for _, xs := range xss {
			xorIOCs = append(xorIOCs, IOC{Kind: "xored_string", Value: xs.Decoded, At: fmt.Sprintf("0x%x", xs.RawOff), Note: fmt.Sprintf("single-byte key 0x%02x", xs.Key)})
		}
		// v1.1.0: the decoded entries must look like the finding they feed
		// (Chromium target file names / wallet paths) - a 4MB libcrypto-3.dll
		// produced two chance decodes that reached the plain-ASCII bar and,
		// with the 3-byte bech32 clipper magic, an identification.
		targetWord := false
		for _, xs := range xss {
			for _, kw := range []string{"AppData", "Wallet", "wallet", "Login", "Cookies", "Discord", "Telegram", "Software\\"} {
				if strings.Contains(xs.Decoded, kw) {
					targetWord = true
					break
				}
			}
			if targetWord {
				break
			}
		}
		if len(xss) >= 2 && targetWord {
			addScore(2)
		}
	}
	if len(xorIOCs) > 0 {
		all = append(all, Finding{Component: "XOR-keyed target strings",
			Evidence: xorEv,
			Detail:   fmt.Sprintf("%d table entries decode under a single-byte XOR key to clean ASCII (Chromium target file names, wallet paths)", len(xss)),
			IOCs:     xorIOCs})
	}

	// 5. plaintext target battery
	cats := []struct {
		name    string
		anchors []string
	}{
		{"wallet extensions", []string{"tg_atomic_list", "tg_walletwasabi", "tg_trezor_suite", "tg_ledger_live", "tg_zecwallet", "tg_bitbox"}},
		{"messenger targets", []string{"tg_telegram_desktop", "tg_ayugram", "tg_64gram", "tg_kotatogram", "tg_lightcord", "tg_disc_leveldb"}},
		{"developer/infra credentials", []string{"tg_kh", "int_storage"}},
		{"steam targets", []string{"tg_steam1", "tg_steam2"}},
		{"persistence", []string{"per_sched", "per_trigger", "per_run_key", "per_startup", "per_mssettings"}},
		{"anti-vm battery", []string{"av_tok1", "av_tok2", "av_tok3", "av_tok4", "av_tok5", "av_virtio"}},
		{"uac bypass", []string{"per_uac_clsid"}},
	}
	catsHit := 0
	var tgIOCs []IOC
	var tgEvidence []string
	for _, c := range cats {
		hits := 0
		for _, a := range c.anchors {
			if has(data, a) {
				hits++
				tgEvidence = append(tgEvidence, string(A[a]))
				tgIOCs = append(tgIOCs, IOC{Kind: "target", Value: string(A[a]), At: fmt.Sprintf("0x%x", at(data, a)), Note: c.name})
			}
		}
		if hits >= 2 {
			catsHit++
		}
	}
	if catsHit > 0 {
		addScore(catsHit)
		if score > 0 && len(tgEvidence) > 0 {
			all = append(all, Finding{Component: "plaintext target battery",
				Evidence: tgEvidence,
				Detail:   fmt.Sprintf("%d target categories visible in the clear", catsHit),
				IOCs:     tgIOCs})
		}
	}

	// 6. encoded string pool (morphed builds)
	if p != nil {
		st := scanPool(data, p)
		if st.Runs > 0 && st.Entries >= 24 || (st.Entries >= 40 && st.Chars >= 100000) {
			addScore(2)
			all = append(all, Finding{Component: "encoded string pool",
				Detail: fmt.Sprintf("%d pool tables, %d entries, %d encoded chars (largest table %d entries); charset up to %d distinct symbols",
					st.Runs, st.Entries, st.Chars, st.MaxRunLen, st.UniqMax),
				Note: "custom per-build base64-like alphabet + per-blob shift over an entropy-coded stream (deflate-family diagnostics present in sibling builds); C2 domains live inside this pool",
				IOCs: []IOC{{Kind: "encoded_pool", Value: fmt.Sprintf("%d entries / %d chars", st.Entries, st.Chars),
					At: fmt.Sprintf("0x%x", st.FirstOff), Note: "per-build alphabet; see limitations"}}})
		}
	}

	// 7. .fptable section (fully-morphed standalone builds)
	//    v1.1.0 FP guard: .fptable alone is a generic MSVC toolchain
	//    section - the corpus carries 13 binaries with it (ucrtbase.dll,
	//    WebView2Loader.dll, PyInstaller loaders, native builders) that
	//    all mis-identified. The Warden morphed builds pair .fptable
	//    with the Rust-flavored _RDATA section and ship no .rsrc;
	//    requiring that combination keeps both real morphed builds
	//    (265771fe, da451486) and rejects all 13 corpus FPs.
	if p != nil {
		hasRDATA, hasRsrc := false, false
		for _, s := range p.secs {
			if s.Name == "_RDATA" {
				hasRDATA = true
			}
			if s.Name == ".rsrc" {
				hasRsrc = true
			}
		}
		for _, s := range p.secs {
			if s.Name == ".fptable" && hasRDATA && !hasRsrc {
				addScore(3)
				all = append(all, Finding{Component: "morphed standalone build",
					Detail: "the corpus's fully-morphed builds carry the unusual .fptable section (CFI function-pointer table) alongside _RDATA",
					Note:   "all strings hidden in the per-build encoded pool; only the Rust lazy-binding API-name tables remain in the clear"})
			}
		}
	}

	// 8. payload blobs
	if p != nil {
		blobs := scanBlobs(data)
		if len(blobs) > 0 {
			addScore(2)
			var bio []IOC
			for _, b := range blobs {
				bio = append(bio, IOC{Kind: "encoded_payload_blob", Value: fmt.Sprintf("%d bytes at 0x%x, sha256 %s", b.Len, b.Off, b.SHA256),
					At: fmt.Sprintf("0x%x", b.Off), Note: fmt.Sprintf("%d distinct symbols; carved artifact", b.Uniq)})
				// carve for identified samples below
			}
			all = append(all, Finding{Component: "encoded payload container",
				Detail: fmt.Sprintf("%d large printable payload blobs (loader-injection mode reconstructs the stealer DLL from these)", len(blobs)),
				Note:   "container carved and hashed; per-build alphabet boundary documented",
				IOCs:   bio})
			carvedBlobs = blobs
		}
	}

	// 9. bc1 clipper prefix
	if has(data, "cl_bech32") {
		addScore(1)
		all = append(all, Finding{Component: "cryptocurrency clipper",
			Evidence: []string{string(A["cl_bech32"])},
			Detail:   "Bitcoin bech32 substitution prefix present (built-in clipper, BTC/ETH/TRX/XMR/SOL/TON by default; LTC/XRP/ADA/BCH from v1.7)",
			IOCs:     []IOC{{Kind: "clipper_prefix", Value: string(A["cl_bech32"]), At: fmt.Sprintf("0x%x", at(data, "cl_bech32"))}}})
	}

	// 10. UPX delivery form
	if info != nil && info.UPX {
		addScore(1)
		all = append(all, Finding{Component: "UPX delivery form",
			Detail: "UPX-packed build; anchors expose only after stage-4 unpacking"})
	}

	// 11. Rust lazy-binding API cluster + TLS (weak structural bonus)
	if has(data, "sys_kernel32") && has(data, "sys_loadliba") && p != nil && p.tlsSZ > 0 {
		addScore(1)
	}

	rep.Components = all
	// v1.1.0 (v0.4.2 double-check): weak shape anchors (3-byte clipper
	// magic, UPX form, Rust lazy-binding cluster) never accumulate to an
	// identification on their own; at least one score>=2 anchor must fire.
	rep.Identified = score >= 3 && strong
	if rep.Identified {
		for _, f := range all {
			fmt.Printf("[warden] component: %s - %s\n", f.Component, f.Detail)
			for _, ioc := range f.IOCs {
				v := ioc.Value
				if len(v) > 72 {
					v = v[:72] + "..."
				}
				fmt.Printf("[warden]   %s: %s (at %s)\n", ioc.Kind, v, ioc.At)
			}
		}
		// carve blobs as artifacts
		for _, b := range carvedBlobs {
			fn := fmt.Sprintf("WardenStealer_payload_%x.bin", b.Off)
			if err := os.WriteFile(fn, data[b.Off:b.Off+b.Len], 0o644); err == nil {
				fmt.Printf("[warden] carved %s (%d bytes)\n", fn, b.Len)
			}
		}
	} else {
		fmt.Printf("[warden] no WardenStealer component identified (identified:false, score %d)\n", score)
	}
	carvedBlobs = nil
	rep.Limitations = limitationsFor(rep)

	out, _ := json.MarshalIndent(rep, "", "  ")
	outName := "WardenStealer_extractor_output.json"
	if err := os.WriteFile(outName, out, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "[warden] cannot write %s: %v\n", outName, err)
		os.Exit(1)
	}
	fmt.Printf("KSEXTRACT:JSONFILE:%s\n", outName)
	os.Exit(0)
}

func limitationsFor(rep *Report) []string {
	lims := []string{
		"The encoded string pools and payload blobs use a per-build custom base64-like alphabet (order and charset morph per build) plus a per-blob shift and an entropy-coded stream (deflate-family per the sibling builds' own diagnostics); the alphabet is materialized by morphed code, so pool contents are inventoried and hashed, not decoded, in this round.",
		"Hardcoded C2 domains live inside the encoded pool and are therefore not recovered statically by this extractor version.",
		"The UPX delivery form exposes anchors only post-unpack (pipeline stage 4).",
	}
	return lims
}
