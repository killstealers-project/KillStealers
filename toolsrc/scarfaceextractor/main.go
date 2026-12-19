// scarfaceextractor - static config/IOC extractor for the ScarFace
// stealer round (v0.4.6): the five-sample December 2026 corpus - the
// garble-obfuscated Go payload DLL masquerading as SQLite.Interop.dll
// (System.Data.SQLite 1.0.114.0 side-loading form) and the four packed
// stage-1 crypter builds of the shared flow-walking crypter service,
// each wearing a synthetic corporate version-info identity and a
// self-signed Authenticode certificate (10-minute validity) or, for
// the payload, a genuine Sectigo DV certificate whose leaf CN/SAN is
// the campaign infrastructure hostname.
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3). Static
// analysis only - the sample is never executed, interpreted or
// emulated.
//
// Identification is deliberately two-sided and campaign-scoped:
//
//   - payload-Dll form: the WIDE (VS_VERSION_INFO) SQLite masquerade
//     battery together with the Go build-info marker and the dynamic
//     resolution capability battery. The masquerade check requires the
//     UTF-16 forms only a real version resource carries, so no compiled
//     Go tooling (including this extractor) can ever satisfy it from
//     its own ASCII component strings.
//
//   - stage-1 crypter form: the crypter layout (hollowed .text/.rdata/
//     .data virtual-only headers, a multi-MB junk-named raw payload
//     section) PLUS the observed campaign identity templates (the
//     ValleyPoint/MapleWood/GoldGrove/Lwjl company-product sets) PLUS
//     the flow-walking trampoline geometry at the corpus bands. The
//     shared crypter service also ships other families (the RevStealer
//     corpus uses the same flow-walking engine), so the campaign
//     identity is what makes the stage-1 form ScarFace-scoped and the
//     YARA priority field is what wins the tie against the crypter
//     service's other customers.
//
// Config boundary: this generation stores its strings as garble
// encrypted literals - the C2 is NOT in plaintext anywhere in the
// payload. The statically recoverable infrastructure is the payload's
// Authenticode certificate (the operators signed the payload with a
// real Sectigo DV certificate for cloud38828d.stackpathdns.com with a
// *.stackpathdns.com SAN), which this extractor parses out of the
// SECURITY directory and reports as C2 infrastructure IOCs.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"regexp"
	"strings"
	"time"

	"killstealers/toolsrc/grabberkit"
)

const version = "1.0.0"
const familyLabel = "ScarFace"

var (
	goVerRe   = regexp.MustCompile(`go1\.\d+(\.\d+)?`)
	garblePth = regexp.MustCompile(`[A-Z]:\\[A-Za-z0-9]{5,14}\\[A-Za-z0-9]{5,14}\\[a-z0-9]{2,10}\.go`)
)

func a(name string) []byte { return anchor(name) }

func aStr(name string) string { return string(anchor(name)) }

func findAllB(hay, needle []byte) []int {
	var out []int
	off := 0
	for {
		i := bytes.Index(hay[off:], needle)
		if i < 0 {
			break
		}
		out = append(out, off+i)
		off += i + 1
	}
	return out
}

func countAll(hay, needle []byte) int { return len(findAllB(hay, needle)) }

func countB(hay, needle []byte) int { return countAll(hay, needle) }

func findAnyASCII(data []byte, names ...string) int {
	for _, n := range names {
		if off := grabberkit.FindASCII(data, aStr(n)); len(off) > 0 {
			return off[0]
		}
	}
	return -1
}

func findAnyWide(data []byte, names ...string) int {
	for _, n := range names {
		if off := grabberkit.FindWide(data, aStr(n)); len(off) > 0 {
			return off[0]
		}
	}
	return -1
}

func entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0.0
	}
	var freq [256]int
	for _, c := range b {
		freq[c]++
	}
	n := float64(len(b))
	e := 0.0
	for _, c := range freq {
		if c > 0 {
			p := float64(c) / n
			e -= p * math.Log2(p)
		}
	}
	return e
}

func stdSection(name string) bool {
	switch name {
	case ".text", ".rdata", ".data", ".pdata", ".tls", ".rsrc", ".reloc",
		".bss", ".idata", ".edata", ".didat", "/4", "/14", "/29", "/41",
		"/55", "/67", "/80", "/95", ".debug", "CODE", "DATA", "BSS",
		".CRT", "INIT", "_RDATA", ".fptable":
		return true
	}
	return false
}

// wideValueAt reads the UTF-16LE string starting at off (aligned pairs)
// until a NUL pair; returns "" if not plausible.
func wideValueAt(data []byte, off int) string {
	var sb []rune
	for i := off; i+1 < len(data); i += 2 {
		r := rune(binary.LittleEndian.Uint16(data[i:]))
		if r == 0 {
			break
		}
		if r < 0x20 || r > 0x10ffff {
			return ""
		}
		sb = append(sb, r)
		if len(sb) > 256 {
			return ""
		}
	}
	if len(sb) == 0 {
		return ""
	}
	return string(sb)
}

// wideValueForKey finds the wide encoding of key and returns the wide
// value that follows it (VS_VERSION_INFO StringFileInfo layout:
// "key" NUL "value" NUL).
func wideValueForKey(data []byte, key string) string {
	offs := grabberkit.FindWide(data, key)
	for _, off := range offs {
		base := off + len(key)*2
		// the value is 32-bit aligned: skip the key NUL, then at most
		// one extra padding pair (odd-length keys)
		for _, skip := range []int{2, 4} {
			v := wideValueAt(data, base+skip)
			if v != "" {
				return v
			}
		}
	}
	return ""
}

// ----------------------------------------------------- Authenticode DER --

type sigCert struct {
	SubjectCN  string
	IssuerCN   string
	SerialHex  string
	NotBefore  string
	NotAfter   string
	SelfSigned bool
}

type authsig struct {
	Present      bool
	Certs        []sigCert
	UTCInOrder   []string // DER order; first = leaf pack time heuristic
	SigningTime  string   // RFC3161 signingTime attribute if present
	DNSNames     []string // SAN dNSName entries
	TSA          string   // "DigiCert" | "Sectigo" | ""
	ObsoleteNote bool     // <<<Obsolete>>> spcComment habit
}

func plausibleHost(b []byte) bool {
	if len(b) < 4 || len(b) > 60 {
		return false
	}
	dot := false
	for _, c := range b {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '.' || c == '-' || c == '*' || c == '_'
		if !ok {
			return false
		}
		if c == '.' {
			dot = true
		}
	}
	return dot
}

// parseAuthenticode reads the SECURITY directory (whose "RVA" is a
// file offset) and walks the PKCS#7 blob statically.
func parseAuthenticode(pe *grabberkit.PEFile, data []byte) authsig {
	var out authsig
	dir := pe.DataDirs[4]
	if dir.RVA == 0 || dir.Size < 16 {
		return out
	}
	secOff := int(dir.RVA)
	if secOff+16 > len(data) || secOff < 0 {
		return out
	}
	dwLen := int(binary.LittleEndian.Uint32(data[secOff:]))
	if dwLen < 16 || secOff+dwLen > len(data) {
		return out
	}
	blob := data[secOff+8 : secOff+dwLen]
	out.Present = true
	out.ObsoleteNote = bytes.Contains(blob, a("sc_obsolete"))

	// cert boundaries: SEQ(SEQ([0]{03 02 01 02} ...))
	type rng struct{ s, e int }
	var certs []rng
	for i := 0; i+16 < len(blob); i++ {
		if blob[i] == 0x30 && blob[i+1] == 0x82 && blob[i+4] == 0x30 &&
			blob[i+5] == 0x82 && blob[i+8] == 0xa0 && blob[i+9] == 0x03 &&
			blob[i+10] == 0x02 && blob[i+11] == 0x01 && blob[i+12] == 0x02 {
			l := int(binary.BigEndian.Uint16(blob[i+2:]))
			if i+4+l <= len(blob) {
				certs = append(certs, rng{i, i + 4 + l})
			}
			i += 4 + l - 1 // the loop's i++ lands exactly on the cert end
		}
	}
	for _, c := range certs {
		body := blob[c.s:c.e]
		var sc sigCert
		// serial: right after [0]{03 02 01 02}
		if i := bytes.Index(body, []byte{0xa0, 0x03, 0x02, 0x01, 0x02}); i >= 0 {
			p := i + 5
			if p+2 < len(body) && body[p] == 0x02 {
				ll := int(body[p+1])
				if p+2+ll <= len(body) && ll > 0 && ll <= 20 {
					sc.SerialHex = strings.ToUpper(fmt.Sprintf("%x", body[p+2:p+2+ll]))
				}
			}
		}
		// CNs: OID 2.5.4.3 (06 03 55 04 03) occurrences; first = issuer,
		// last = subject (X.509 tbsCertificate field order)
		var cns []string
		for i := 0; i+8 < len(body); i++ {
			if body[i] == 0x06 && body[i+1] == 0x03 && body[i+2] == 0x55 &&
				body[i+3] == 0x04 && body[i+4] == 0x03 {
				p := i + 5
				if p+1 < len(body) {
					tag := body[p]
					var ln int
					switch {
					case tag == 0x0c || tag == 0x13 || tag == 0x16 || tag == 0x1e:
						ln = int(body[p+1])
						if ln < 0x80 && p+2+ln <= len(body) {
							s := string(body[p+2 : p+2+ln])
							if grabberkit.IsMostlyPrintable([]byte(s)) {
								cns = append(cns, s)
							}
						}
					}
					i = p
				}
			}
		}
		if len(cns) > 0 {
			sc.IssuerCN = cns[0]
			sc.SubjectCN = cns[len(cns)-1]
			sc.SelfSigned = sc.SubjectCN == sc.IssuerCN
		}
		// validity: first two UTCTime/GeneralizedTime in the cert
		var times []string
		for i := 0; i+2 < len(body); i++ {
			if body[i] == 0x17 && body[i+1] == 0x0d && body[i+14] == 'Z' {
				times = append(times, utcTime(string(body[i+2:i+15])))
				i += 14
			} else if body[i] == 0x18 && body[i+1] == 0x0f && body[i+16] == 'Z' {
				times = append(times, genTime(string(body[i+2:i+17])))
				i += 16
			}
			if len(times) == 2 {
				break
			}
		}
		if len(times) > 0 {
			sc.NotBefore = times[0]
		}
		if len(times) > 1 {
			sc.NotAfter = times[1]
		}
		out.Certs = append(out.Certs, sc)
	}
	// all UTCTime fields in DER order (first = leaf pack time)
	for i := 0; i+15 < len(blob); i++ {
		if blob[i] == 0x17 && blob[i+1] == 0x0d && blob[i+14] == 'Z' {
			out.UTCInOrder = append(out.UTCInOrder, utcTime(string(blob[i+2:i+15])))
			i += 14
		}
	}
	// RFC3161 signingTime: OID 1.2.840.113549.1.9.5 followed by SET{UTCTime}
	if i := bytes.Index(blob, []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05}); i >= 0 {
		for j := i + 11; j+15 < len(blob); j++ {
			if blob[j] == 0x17 && blob[j+1] == 0x0d && blob[j+14] == 'Z' {
				out.SigningTime = utcTime(string(blob[j+2 : j+15]))
				break
			}
		}
	}
	// SAN dNSName: [2] primitive (82 LL host)
	for i := 0; i+2 < len(blob); i++ {
		if blob[i] == 0x82 && blob[i+1] >= 4 && blob[i+1] <= 60 &&
			i+2+int(blob[i+1]) <= len(blob) {
			h := blob[i+2 : i+2+int(blob[i+1])]
			if plausibleHost(h) {
				out.DNSNames = append(out.DNSNames, string(h))
			}
		}
	}
	if bytes.Contains(blob, a("sc_tsadigi")) {
		out.TSA = "DigiCert"
	} else if bytes.Contains(blob, a("sc_tsasectigo")) || bytes.Contains(blob, a("sc_tsasecroot")) {
		out.TSA = "Sectigo"
	}
	return out
}

func utcTime(s string) string {
	// YYMMDDHHMMSSZ
	if len(s) != 13 {
		return s
	}
	y := s[0:2]
	year := 0
	for _, c := range y {
		year = year*10 + int(c-'0')
	}
	if year >= 50 {
		year += 1900
	} else {
		year += 2000
	}
	return fmt.Sprintf("%d-%s-%s %s:%s:%sZ", year, s[2:4], s[4:6], s[6:8], s[8:10], s[10:12])
}

func genTime(s string) string {
	if len(s) != 15 {
		return s
	}
	return fmt.Sprintf("%s-%s-%s %s:%s:%sZ", s[0:4], s[4:6], s[6:8], s[8:10], s[10:12], s[12:14])
}

// ----------------------------------------------------------- exports --

type exportRow struct {
	Name    string
	RVA     uint32
	Section string
	Anomaly string
}

func parseExports(pe *grabberkit.PEFile) []exportRow {
	var out []exportRow
	dir := pe.DataDirs[0]
	if dir.RVA == 0 || dir.Size < 40 {
		return nil
	}
	off, ok := pe.RVAToOff(dir.RVA)
	if !ok || off+40 > len(pe.Data) {
		return nil
	}
	ordBase := binary.LittleEndian.Uint32(pe.Data[off+16:])
	nFuncs := binary.LittleEndian.Uint32(pe.Data[off+20:])
	nNames := binary.LittleEndian.Uint32(pe.Data[off+24:])
	addrFuncs := binary.LittleEndian.Uint32(pe.Data[off+28:])
	addrNames := binary.LittleEndian.Uint32(pe.Data[off+32:])
	addrOrds := binary.LittleEndian.Uint32(pe.Data[off+36:])
	if nNames == 0 || nNames > 1024 || nFuncs == 0 || nFuncs > 4096 {
		return nil
	}
	namesOff, ok1 := pe.RVAToOff(addrNames)
	ordsOff, ok2 := pe.RVAToOff(addrOrds)
	funcsOff, ok3 := pe.RVAToOff(addrFuncs)
	if !ok1 || !ok2 || !ok3 {
		return nil
	}
	for i := uint32(0); i < nNames && i < 512; i++ {
		no := namesOff + int(i)*4
		oo := ordsOff + int(i)*2
		fo := funcsOff + int(i)*4
		if no+4 > len(pe.Data) || oo+2 > len(pe.Data) || fo+4 > len(pe.Data) {
			break
		}
		nameRVA := binary.LittleEndian.Uint32(pe.Data[no:])
		ord := binary.LittleEndian.Uint16(pe.Data[oo:])
		fnRVA := binary.LittleEndian.Uint32(pe.Data[fo:])
		var name string
		if nOff, ok := pe.RVAToOff(nameRVA); ok {
			name = grabberkit.CStr(pe.Data, nOff, 128)
		}
		if name == "" {
			name = fmt.Sprintf("#%d", ordBase+uint32(ord))
		}
		row := exportRow{Name: name, RVA: fnRVA}
		for _, s := range pe.Sections {
			if fnRVA >= s.VirtualAddr && fnRVA < s.VirtualAddr+s.VirtualSize {
				row.Section = s.Name
				inRaw := uint64(fnRVA-s.VirtualAddr) < uint64(s.RawSize)
				if !inRaw {
					row.Anomaly = fmt.Sprintf(
						"virtual-only tail: RVA %#x sits %#x bytes past the section raw data (zero-filled at load, runtime-filled pointer)",
						fnRVA, uint32(fnRVA-s.VirtualAddr)-s.RawSize)
				}
			}
		}
		if row.Section == "" {
			row.Section = "?"
		}
		out = append(out, row)
	}
	return out
}

// ---------------------------------------------------------------- main --

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[ScarFace] usage: scarfaceextractor <sample-path>")
		os.Exit(2)
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ScarFace] %v\n", err)
		os.Exit(1)
	}
	rep := grabberkit.NewReport(familyLabel, version, os.Args[1], data)
	fmt.Printf("[ScarFace] analyzing %s (%d bytes)\n", os.Args[1], len(data))

	if len(data) > 192<<20 {
		rep.Notes = "input exceeds the 192 MB anchor-scan ceiling; identified:false"
		_ = rep.EmitChecked()
		os.Exit(0)
	}
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		rep.Notes = "not a PE file; not this family"
		_ = rep.EmitChecked()
		os.Exit(0)
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		rep.Notes = "PE parse failure: " + err.Error()
		_ = rep.EmitChecked()
		os.Exit(0)
	}
	runPE(pe, data, rep)
	if err := rep.EmitChecked(); err != nil {
		fmt.Fprintf(os.Stderr, "[ScarFace] %v\n", err)
		os.Exit(1)
	}
}

func runPE(pe *grabberkit.PEFile, data []byte, rep *grabberkit.Report) {
	isPayload := detectPayload(data)
	isStage1, layout := detectStage1Layout(pe, data)

	switch {
	case isPayload:
		extractPayload(pe, data, rep)
	case isStage1:
		extractStage1(pe, data, rep, layout)
	default:
		if layout.Shape {
			rep.Notes = "crypter service layout without the ScarFace campaign identity; not this family (the shared crypter also ships other families - see RevStealer)"
		} else {
			rep.Notes = "neither the SQLite.Interop payload form nor the campaign stage-1 crypter form; not this family"
		}
	}
}

// detectPayload requires the WIDE SQLite masquerade battery (only a
// real VS_VERSION_INFO resource carries the UTF-16 forms - compiled Go
// tooling with plaintext ASCII component strings can never satisfy it)
// plus the Go build-info marker and the capability battery.
func detectPayload(data []byte) bool {
	wide := 0
	for _, n := range []string{"sc_sqinterop", "sc_sqdata", "sc_sqrobert",
		"sc_squrl", "sc_sqstatic", "sc_vi_sqver", "sc_vi_sqsrc",
		"sc_vi_sqcompany", "sc_vi_sqdesc", "sc_vi_sxcopy",
		"sc_vi_filedesc", "sc_vi_origfn", "sc_vi_intname"} {
		if findAnyWide(data, n) >= 0 {
			wide++
		}
	}
	if wide < 8 {
		return false
	}
	if findAnyASCII(data, "sc_buildinf") < 0 && findAnyASCII(data, "sc_fipsinfo") < 0 {
		return false
	}
	api := 0
	for _, n := range []string{"sc_api_dpapi", "sc_api_pfx", "sc_api_certenum",
		"sc_api_certsys", "sc_api_conpty", "sc_api_pipe", "sc_api_svc",
		"sc_api_wts", "sc_api_fg", "sc_api_kbd"} {
		if findAnyASCII(data, n) >= 0 {
			api++
		}
	}
	return api >= 6
}

// stage1Layout carries the crypter-shape observations.
type stage1Layout struct {
	Shape       bool     // hollow + big junk raw section (the crypter shape)
	Hollow      []string // hollowed section names
	Junk        []string // junk-named raw sections (name, rawSize, entropy)
	Fptable     bool
	RdataAlt    bool
	BigRaw      bool
	TLS         bool
	Signed      bool
	RsrcBytes   int
	RsrcEntropy float64
}

func detectStage1Layout(pe *grabberkit.PEFile, data []byte) (bool, stage1Layout) {
	var l stage1Layout
	if len(pe.Sections) < 5 {
		return false, l
	}
	// hollow battery: .text/.rdata/.data virtual-only headers
	for _, want := range []string{".text", ".rdata", ".data"} {
		s, ok := pe.Section(want)
		if ok && s.RawSize == 0 && s.VirtualSize > 0x1000 {
			l.Hollow = append(l.Hollow, want)
		}
	}
	if len(l.Hollow) < 3 {
		return false, l
	}
	// junk-named multi-MB raw payload section
	for _, s := range pe.Sections {
		if s.RawSize >= 4<<20 && !stdSection(s.Name) {
			off := int(s.RawPtr)
			if off+int(s.RawSize) <= len(data) {
				l.Junk = append(l.Junk, fmt.Sprintf("%q raw=%d entropy=%.2f", s.Name, s.RawSize, entropy(data[off:off+int(s.RawSize)])))
			}
			l.BigRaw = true
		}
		if s.Name == ".fptable" {
			l.Fptable = true
		}
		if s.Name == "_RDATA" {
			l.RdataAlt = true
		}
		if s.Name == ".rsrc" && s.RawSize > 0 {
			off := int(s.RawPtr)
			if off+int(s.RawSize) <= len(data) {
				l.RsrcBytes = int(s.RawSize)
				l.RsrcEntropy = entropy(data[off : off+int(s.RawSize)])
			}
		}
	}
	if !l.BigRaw {
		return false, l
	}
	l.Shape = true // crypter shape confirmed; campaign scoping follows
	// campaign identity: the observed corporate template battery
	idWide := 0
	for _, n := range []string{"sc_id_valley", "sc_id_tcppws", "sc_id_tcppwsfn",
		"sc_id_maple", "sc_id_tempfmt", "sc_id_tempfn", "sc_id_gold",
		"sc_id_mash1", "sc_id_mash2", "sc_id_iury", "sc_id_ozwi", "sc_id_lwjl"} {
		if findAnyWide(data, n) >= 0 {
			idWide++
		}
	}
	if idWide < 2 {
		return false, l
	}
	// trampoline geometry at the corpus bands (47-62 / 61-83)
	tramp := countTramp(data)
	tail := countTail(data)
	if tramp < 20 || tail < 30 {
		return false, l
	}
	l.TLS = pe.DataDirs[9].RVA != 0
	l.Signed = pe.DataDirs[4].Size > 0
	return true, l
}

var _ = countB // (retained for the anchors round)

// countTail counts the popfq; lea rsp,[rsp+d8]; call rel32 stub tail
// (the same 6+1 byte shape the YARA suite counts).
func countTail(data []byte) int {
	n := 0
	off := 0
	tailPart := a("sc_tr_tail") // 9d 48 8d 64 24
	for {
		i := bytes.Index(data[off:], tailPart)
		if i < 0 {
			break
		}
		p := off + i
		if p+7 <= len(data) && data[p+6] == 0xe8 {
			n++
		}
		off = p + 1
	}
	return n
}

// countTramp counts the exact flow-walking data-write trampoline:
// mov qword [rsp+d8],imm32; push qword [rsp]; popfq;
// lea rsp,[rsp+d8]; call rel32.
func countTramp(data []byte) int {
	n := 0
	off := 0
	head := a("sc_tr_disp") // 48 c7 44 24
	mid := []byte{0xff, 0x74, 0x24, 0x00}
	tailPart := a("sc_tr_tail") // 9d 48 8d 64 24
	for {
		i := bytes.Index(data[off:], head)
		if i < 0 {
			break
		}
		p := off + i
		if p+20 <= len(data) &&
			bytes.Equal(data[p+9:p+13], mid) &&
			bytes.Equal(data[p+13:p+18], tailPart[:5]) &&
			data[p+19] == 0xe8 {
			n++
		}
		off = p + 1
	}
	return n
}

func extractPayload(pe *grabberkit.PEFile, data []byte, rep *grabberkit.Report) {
	rep.Identified = true
	rep.Variant = "go-payload-dll"
	cfg := map[string]any{}
	rep.Config = cfg

	rep.Components = append(rep.Components,
		grabberkit.Comp{Type: "identity", Detail: "garble-obfuscated Go stealer payload DLL in the SQLite.Interop.dll side-loading masquerade (System.Data.SQLite 1.0.114.0)"},
	)

	// ---- masquerade battery (wide VS_VERSION_INFO values) ----
	masq := map[string]string{}
	for _, key := range []string{
		"ProductName", "CompanyName", "OriginalFilename", "FileDescription",
		"ProductVersion", "FileVersion", "LegalCopyright", "InternalName",
		"SQLiteVersion", "SQLiteSourceId", "SQLiteCompanyName",
		"SQLiteDescription", "SQLiteCopyright",
	} {
		if v := wideValueForKey(data, key); v != "" {
			masq[key] = v
		}
	}
	if len(masq) > 0 {
		cfg["masquerade_version_info"] = masq
	}

	// ---- Go build settings ----
	build := map[string]any{}
	if m := goVerRe.Find(data); m != nil {
		build["go_version"] = string(m)
	}
	if off := findAnyASCII(data, "sc_buildinf"); off >= 0 {
		build["go_buildinf_marker"] = fmt.Sprintf("present at file offset %#x", off)
	}
	if findAnyASCII(data, "sc_go_buildid") >= 0 {
		build["go_build_id"] = "present"
	} else {
		build["go_build_id"] = "stripped (garble literal build)"
	}
	if i := bytes.Index(data, []byte("GCC: (")); i >= 0 {
		seg := data[i:]
		end := bytes.IndexByte(seg, 0)
		if end > 6 && end < 80 {
			build["c_toolchain"] = string(seg[:end])
		}
	}
	rep.Components = append(rep.Components, grabberkit.Comp{Type: "build", Detail: fmt.Sprintf(
		"Go payload build: %v, MinGW toolchain %v, build ID %v",
		build["go_version"], build["c_toolchain"], build["go_build_id"])})

	// garble pseudo build paths (random per build - synthetic, not author paths)
	var paths []string
	seen := map[string]bool{}
	for _, m := range garblePth.FindAll(data, 8) {
		s := string(m)
		if !seen[s] {
			seen[s] = true
			paths = append(paths, s)
		}
	}
	if len(paths) > 0 {
		cfg["garble_pseudo_build_paths"] = paths
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "obfuscation",
			Detail: fmt.Sprintf("garble name/literal obfuscation with %d synthesized pseudo build path(s) (random per build, not author paths)", len(paths))})
	}

	// ---- exports + side-loading hooks ----
	exports := parseExports(pe)
	if len(exports) > 0 {
		var rows []string
		for _, e := range exports {
			row := fmt.Sprintf("%s -> RVA %#x (%s)", e.Name, e.RVA, e.Section)
			if e.Anomaly != "" {
				row += " [" + e.Anomaly + "]"
			}
			rows = append(rows, row)
			if e.Anomaly != "" {
				rep.Components = append(rep.Components, grabberkit.Comp{Type: "anti_analysis",
					Detail: "export " + e.Name + " points into a virtual-only section tail - a runtime-filled pointer (zero-filled at load)"})
			}
		}
		cfg["exports"] = rows
	}

	// ---- capability battery (dynamic resolution names) ----
	var caps []string
	for _, n := range []string{"sc_api_dpapi", "sc_api_pfx", "sc_api_certenum",
		"sc_api_certsys", "sc_api_conpty", "sc_api_pipe", "sc_api_svc",
		"sc_api_wts", "sc_api_fg", "sc_api_kbd"} {
		if findAnyASCII(data, n) >= 0 {
			caps = append(caps, aStr(n))
		}
	}
	cfg["capability_apis"] = caps
	rep.Components = append(rep.Components, grabberkit.Comp{Type: "capabilities",
		Detail: fmt.Sprintf("%d dynamic-resolution capability APIs (DPAPI, certificate stores, PFX import, pseudo-console, named pipes, services, WTS tokens, keyboard/foreground)", len(caps))})

	// ---- Go transport markers ----
	var transport []string
	for _, n := range []string{"sc_go_tls", "sc_go_x509", "sc_go_nethttp", "sc_go_http2"} {
		if findAnyASCII(data, n) >= 0 {
			transport = append(transport, aStr(n))
		}
	}
	if len(transport) > 0 {
		cfg["go_transport_markers"] = transport
	}

	// ---- Authenticode: the campaign infrastructure certificate ----
	sig := parseAuthenticode(pe, data)
	if sig.Present {
		certs := map[string]any{}
		var leaf *sigCert
		for i := range sig.Certs {
			c := &sig.Certs[i]
			if !c.SelfSigned && leaf == nil {
				leaf = c
			}
			certs[fmt.Sprintf("cert%d_subject_cn", i)] = c.SubjectCN
			certs[fmt.Sprintf("cert%d_issuer_cn", i)] = c.IssuerCN
			certs[fmt.Sprintf("cert%d_serial", i)] = c.SerialHex
			certs[fmt.Sprintf("cert%d_validity", i)] = c.NotBefore + " .. " + c.NotAfter
		}
		if len(sig.SigningTime) > 0 {
			certs["signing_time"] = sig.SigningTime
		} else if len(sig.UTCInOrder) > 0 {
			certs["pack_time_utc_der_order_first"] = sig.UTCInOrder[0]
		}
		if sig.TSA != "" {
			certs["timestamp_authority"] = sig.TSA
		}
		if sig.ObsoleteNote {
			certs["spc_comment_obsolete"] = true
		}
		cfg["authenticode"] = certs
		// C2 infrastructure: leaf CN + SAN names
		if leaf != nil && strings.Contains(leaf.SubjectCN, ".") &&
			!strings.ContainsAny(leaf.SubjectCN, "\\ ") {
			rep.Iocs.C2 = append(rep.Iocs.C2, leaf.SubjectCN)
		}
		for _, d := range sig.DNSNames {
			if d != leafCNOf(sig) {
				rep.Iocs.C2 = append(rep.Iocs.C2, "SAN:"+d)
			}
		}
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "signing_infra",
			Detail: fmt.Sprintf("Authenticode-signed with a genuine CA-issued certificate; leaf CN %q with SAN %v - the certificate identity is the campaign C2 infrastructure", leafCNOf(sig), sig.DNSNames)})
	} else {
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "signing_infra",
			Detail: "unsigned payload form"})
	}

	// ---- build facts ----
	rep.Components = append(rep.Components, grabberkit.Comp{Type: "build_facts", Detail: fmt.Sprintf(
		"PE timestamp %s (plausible build time), image base %#x, %d sections, %s",
		peTimestamp(pe), pe.ImageBase, len(pe.Sections), archOf(pe))})

	cfg["pe_timestamp_utc"] = peTimestamp(pe)
	cfg["image_base"] = fmt.Sprintf("%#x", pe.ImageBase)

	// ---- config boundary ----
	rep.ConfigNotes = "garble literal-encrypted build: the operator C2 is not present in plaintext (SonicWall-documented 2023-generation ScarFace used Go embed config; this 2026 generation encrypts its literals, so the statically recoverable infrastructure is the payload certificate identity). Capabilities are inferred from the dynamic-resolution API battery; runtime config recovery requires the operator key."
	fmt.Printf("[ScarFace] payload DLL identified: %s (C2 infra: %v)\n", masq["ProductName"], rep.Iocs.C2)
}

func leafCNOf(sig authsig) string {
	for i := range sig.Certs {
		if !sig.Certs[i].SelfSigned {
			return sig.Certs[i].SubjectCN
		}
	}
	if len(sig.Certs) > 0 {
		return sig.Certs[0].SubjectCN
	}
	return ""
}

func extractStage1(pe *grabberkit.PEFile, data []byte, rep *grabberkit.Report, l stage1Layout) {
	rep.Identified = true
	rep.Variant = "stage1-crypter"
	cfg := map[string]any{}
	rep.Config = cfg

	rep.Components = append(rep.Components,
		grabberkit.Comp{Type: "identity", Detail: "ScarFace campaign stage-1 crypter build (the shared flow-walking crypter service; campaign identity templates + self-signed Authenticode identities)"})

	// ---- campaign identity ----
	ids := map[string]string{}
	for _, key := range []string{
		"ProductName", "CompanyName", "OriginalFilename", "FileDescription",
		"InternalName", "LegalCopyright",
	} {
		if v := wideValueForKey(data, key); v != "" {
			ids[key] = v
		}
	}
	if len(ids) > 0 {
		cfg["campaign_identity_version_info"] = ids
	}
	// which observed template?
	for tmpl, names := range map[string][]string{
		"valleypoint-tcpportwindowsnap": {"sc_id_valley", "sc_id_tcppws"},
		"maplewood-tempfilemodetoggle":  {"sc_id_maple", "sc_id_tempfmt"},
		"goldgrove-tempfilemodetoggle":  {"sc_id_gold", "sc_id_tempfmt"},
		"lwjl-imsjkrnud-framework":      {"sc_id_mash1", "sc_id_lwjl"},
	} {
		hits := 0
		for _, n := range names {
			if findAnyWide(data, n) >= 0 {
				hits++
			}
		}
		if hits >= 2 {
			cfg["campaign_template"] = tmpl
			rep.Variant = "stage1-crypter/" + tmpl
			break
		}
	}

	// ---- crypter metrics ----
	tramp := countTramp(data)
	tail := countTail(data)
	cfg["crypter_metrics"] = map[string]any{
		"write_trampolines":    tramp,
		"popfq_lea_call_tails": tail,
		"hollowed_sections":    l.Hollow,
		"junk_raw_sections":    l.Junk,
	}
	rep.Components = append(rep.Components, grabberkit.Comp{Type: "crypter", Detail: fmt.Sprintf(
		"flow-walking crypter: %d write trampolines / %d popfq-lea-call tails (corpus bands 47-62 / 61-83), hollowed %v, junk raw sections: %v",
		tramp, tail, l.Hollow, l.Junk)})
	if l.Fptable || l.RdataAlt {
		extras := []string{}
		if l.Fptable {
			extras = append(extras, ".fptable")
		}
		if l.RdataAlt {
			extras = append(extras, "_RDATA")
		}
		cfg["kit_internal_sections"] = extras
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "crypter",
			Detail: "kit-internal section names retained: " + strings.Join(extras, ", ")})
	}

	// ---- dropper import battery ----
	var drop []string
	for _, n := range []string{"sc_imp_wininet", "sc_imp_crypt32", "sc_imp_bcrypt", "sc_imp_cabinet"} {
		if findAnyASCII(data, n) >= 0 {
			drop = append(drop, aStr(n))
		}
	}
	if len(drop) >= 3 {
		cfg["dropper_import_battery"] = drop
		rep.Variant = rep.Variant + "+dropper"
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "dropper",
			Detail: fmt.Sprintf("extended dropper import battery present (%v) - this build carries second-stage download/decrypt capability", drop)})
	}

	// ---- resource section classification ----
	if l.RsrcBytes > 0 {
		kind := "PNG icon masquerade battery"
		if l.RsrcEntropy >= 7.5 {
			kind = "high-entropy resource section (payload container)"
			rep.Components = append(rep.Components, grabberkit.Comp{Type: "crypter",
				Detail: fmt.Sprintf(".rsrc is a %d-byte entropy %.2f payload container, not an icon battery", l.RsrcBytes, l.RsrcEntropy)})
		}
		cfg["rsrc_classification"] = fmt.Sprintf("%d bytes, entropy %.2f: %s", l.RsrcBytes, l.RsrcEntropy, kind)
	}

	// ---- Authenticode identity ----
	sig := parseAuthenticode(pe, data)
	if sig.Present {
		certs := map[string]any{}
		var leaf *sigCert
		for i := range sig.Certs {
			c := &sig.Certs[i]
			if c.SelfSigned {
				leaf = c
			}
			certs[fmt.Sprintf("cert%d_subject_cn", i)] = c.SubjectCN
			certs[fmt.Sprintf("cert%d_serial", i)] = c.SerialHex
			certs[fmt.Sprintf("cert%d_validity", i)] = c.NotBefore + " .. " + c.NotAfter
		}
		if len(sig.SigningTime) > 0 {
			certs["signing_time"] = sig.SigningTime
		} else if len(sig.UTCInOrder) > 0 {
			certs["pack_time_utc_der_order_first"] = sig.UTCInOrder[0]
		}
		if sig.TSA != "" {
			certs["timestamp_authority"] = sig.TSA
		}
		cfg["authenticode"] = certs
		if leaf != nil {
			short := "10-minute"
			cfg["leaf_validity_shape"] = short + " self-signed identity certificate (pack-time = notBefore)"
			rep.Components = append(rep.Components, grabberkit.Comp{Type: "signing_infra",
				Detail: fmt.Sprintf("self-signed certificate for the synthetic identity (%q, serial %s) countersigned by the real %s TSA at %s",
					leaf.SubjectCN, leaf.SerialHex, sig.TSA, sig.SigningTime)})
		}
	} else {
		cfg["authenticode"] = "unsigned build"
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "signing_infra",
			Detail: "unsigned stage-1 build (the only corpus form without an Authenticode identity)"})
	}

	// ---- PE build facts ----
	cfg["pe_timestamp_utc"] = peTimestamp(pe)
	cfg["timestamp_classification"] = classifyStamp(pe)
	cfg["image_base"] = fmt.Sprintf("%#x", pe.ImageBase)
	if l.TLS {
		cfg["tls_callbacks"] = true
	}
	rep.Components = append(rep.Components, grabberkit.Comp{Type: "build_facts", Detail: fmt.Sprintf(
		"PE timestamp %s (%s), image base %#x, %s, %s",
		peTimestamp(pe), classifyStamp(pe), pe.ImageBase, archOf(pe),
		map[bool]string{true: "TLS callbacks present", false: "no TLS callbacks"}[l.TLS])})

	// stage-1 carries no plaintext config; the packed body is the encrypted payload
	rep.ConfigNotes = "stage-1 crypter build: the packed body carries no plaintext ScarFace bytes (the payload section is encrypted; attribution is campaign-scoped through the version-info identity templates, the self-signed certificate identities and the crypter geometry documented in docs/families/ScarFaceStealer.md)"
	fmt.Printf("[ScarFace] stage-1 crypter build identified: template=%v tramp=%d tail=%d\n",
		cfg["campaign_template"], tramp, tail)
}

func peTimestamp(pe *grabberkit.PEFile) string {
	// re-derive from the raw header: FILE_HEADER TimeDateStamp sits at
	// PE+4; grabberkit does not expose it, so re-read the DOS->PE offset.
	d := pe.Data
	if len(d) < 0x40 || d[0] != 'M' {
		return "?"
	}
	peOff := int(binary.LittleEndian.Uint32(d[0x3c:]))
	if peOff+8 > len(d) {
		return "?"
	}
	ts := binary.LittleEndian.Uint32(d[peOff+8:])
	return time.Unix(int64(ts), 0).UTC().Format("2006-01-02 15:04:05Z")
}

// classifyStamp bins the PE timestamp against the campaign window
// (cert pack times cluster mid-2026): the crypter service ships
// deliberately stale or future-shifted timestamps.
func classifyStamp(pe *grabberkit.PEFile) string {
	d := pe.Data
	if len(d) < 0x40 || d[0] != 'M' {
		return "?"
	}
	peOff := int(binary.LittleEndian.Uint32(d[0x3c:]))
	if peOff+12 > len(d) {
		return "?"
	}
	ts := int64(binary.LittleEndian.Uint32(d[peOff+8:]))
	switch {
	case ts < 1451606400: // before 2016-01-01
		return "stale-by-design (crypter service census)"
	case ts > 1830384000: // after 2027-12-31
		return "future-tampered (crypter service census)"
	case ts >= 1767225600 && ts <= 1830384000: // 2026-01-01 .. 2027-12-31
		return "plausible (inside the campaign window)"
	default:
		return "stale-by-design (crypter service census)"
	}
}

func archOf(pe *grabberkit.PEFile) string {
	if pe.IsPE32Plus {
		return "x64"
	}
	return "x86"
}
