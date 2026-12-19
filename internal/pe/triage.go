package pe

import (
	"bytes"
	"fmt"
	"strings"
)

// standardSections lists section names emitted by mainstream compilers and
// linkers. Anything else contributes to the ANOM-SECTIONS flag.
var standardSections = map[string]bool{
	".text": true, ".data": true, ".rdata": true, ".bss": true, ".idata": true,
	".edata": true, ".rsrc": true, ".tls": true, ".reloc": true, ".debug": true,
	".pdata": true, ".xdata": true, ".gfids": true, ".didat": true, ".crt": true,
	".CRT": true, ".rodata": true, ".got": true, ".idata4": true, ".idata5": true,
	".idata6": true, ".didxe": true, ".sxdata": true, ".rdata$": true, ".textbss": true,
}

// Language is the Stage-1 source-language heuristic result.
type Language struct {
	Name       string // e.g. ".NET (C#/VB.NET)"
	Detail     string // e.g. "CLR metadata v4.0.30319, AnyCPU"
	Confidence string // high | medium | low
}

// Triage assembles the full Stage-1 picture of a parsed PE file.
type Triage struct {
	Hashes         Hashes
	Language       Language
	FileEntropy    float64
	SectionEntropy []SectionEntropy
	Flags          []string
	ArchFlag       string // x86 | x64 | x86+x64
}

// SectionEntropy pairs a section name with its raw-data entropy.
type SectionEntropy struct {
	Name    string
	Entropy float64
}

// Hashes is filled by the pipeline (hashing lives in internal/pipeline to
// keep this package free of I/O); the struct is here so Triage is complete.
type Hashes struct {
	MD5     string
	SHA1    string
	SHA256  string
	ImpHash string
}

// Analyze computes entropy, language and flags for a parsed file.
func (f *File) Analyze() Triage {
	t := Triage{}

	// Whole-file entropy.
	t.FileEntropy = Entropy(f.Bytes)

	// Per-section entropy.
	for i := range f.Sections {
		data := f.SectionData(&f.Sections[i])
		e := Entropy(data)
		f.Sections[i].Entropy = e
		t.SectionEntropy = append(t.SectionEntropy, SectionEntropy{Name: f.Sections[i].Name, Entropy: e})
	}

	// Language heuristics, in the spec's priority order.
	switch {
	case f.CLI.Present:
		lang := ".NET (C#/VB.NET)"
		if f.CLI.MetadataVer != "" {
			lang = fmt.Sprintf(".NET (C#/VB.NET), CLR %s", f.CLI.MetadataVer)
		}
		t.Language = Language{Name: lang, Confidence: "high", Detail: f.cliDetail()}
	case f.detectGo().present:
		g := f.detectGo()
		t.Language = Language{Name: "Go", Confidence: g.conf, Detail: g.detail}
	case f.detectDelphi():
		t.Language = Language{Name: "Delphi (Borland)", Confidence: "medium", Detail: "Borland/Delphi markers present"}
	case f.detectRich() != nil:
		r := f.detectRich()
		t.Language = Language{Name: "C/C++ (MSVC)", Confidence: "medium",
			Detail: fmt.Sprintf("rich header, %d entries, last product 0x%04x build %d", r.entries, r.lastProduct, r.lastBuild)}
	default:
		t.Language = Language{Name: "Unknown / native", Confidence: "low", Detail: "no language markers"}
	}

	// Architecture flag.
	switch {
	case f.CLI.Present && f.CLI.MSILOnly && !f.CLI.Requires32:
		t.ArchFlag = "x86+x64" // .NET AnyCPU
	case f.Machine == MachineAMD64:
		t.ArchFlag = "x64"
	case f.Machine == MachineI386:
		t.ArchFlag = "x86"
	default:
		t.ArchFlag = "other"
	}

	// Flags.
	flags := []string{t.ArchFlag}

	packed := false
	for _, se := range t.SectionEntropy {
		if se.Entropy > 7.2 {
			packed = true
		}
	}
	if packed {
		flags = append(flags, "PACKED?")
	}

	if f.Cert.Present {
		flags = append(flags, "SIGNED")
	} else {
		flags = append(flags, "UNSIGNED")
	}

	if f.DllCharacteristics&dllCharDynamicBase != 0 {
		flags = append(flags, "ASLR")
	} else {
		flags = append(flags, "NO-ASLR")
	}
	if f.DllCharacteristics&dllCharNXCompat != 0 {
		flags = append(flags, "DEP")
	} else {
		flags = append(flags, "NO-DEP")
	}

	if len(f.TLS.Callbacks) > 0 {
		flags = append(flags, fmt.Sprintf("TLS-CALLBACKS(%d)", len(f.TLS.Callbacks)))
	}

	if f.OverlaySize > 512 {
		flags = append(flags, fmt.Sprintf("OVERLAY(%d KB)", f.OverlaySize/1024))
	}

	if f.Directories[dirDebug].Size > 0 {
		flags = append(flags, "HAS-DEBUG-DIR")
	} else {
		flags = append(flags, "STRIPPED-DEBUG")
	}

	if f.anomalousSections() {
		flags = append(flags, "ANOM-SECTIONS")
	}

	t.Flags = flags
	return t
}

// CheckCertBlocklist matches the certificate thumbprint/serial against a
// blocklist loaded from config/cert_blocklist.json. It returns the matched
// label and true when a hit occurs.
func (f *File) CheckCertBlocklist(bl *CertBlocklist) (string, bool) {
	if !f.Cert.Present || bl == nil {
		return "", false
	}
	if name, ok := bl.Thumbprints[strings.ToLower(f.Cert.Thumbprint)]; ok {
		return name, true
	}
	if name, ok := bl.Serials[strings.ToLower(f.Cert.Serial)]; ok {
		return name, true
	}
	return "", false
}

// CertBlocklist mirrors config/cert_blocklist.json.
type CertBlocklist struct {
	Thumbprints map[string]string `json:"thumbprints"`
	Serials     map[string]string `json:"serials"`
}

func (f *File) cliDetail() string {
	var parts []string
	if f.CLI.Requires32 {
		parts = append(parts, "32-bit required (x86)")
	} else if f.CLI.MSILOnly {
		parts = append(parts, "AnyCPU")
	}
	if f.CLI.MetadataVer != "" {
		parts = append(parts, "metadata "+f.CLI.MetadataVer)
	}
	if len(parts) == 0 {
		return "COM descriptor present"
	}
	return strings.Join(parts, ", ")
}

// anomalousSections implements the ANOM-SECTIONS heuristic: unusual section
// count, non-standard names, or an entry point outside any declared section.
func (f *File) anomalousSections() bool {
	if f.NumSections > 10 {
		return true
	}
	for _, s := range f.Sections {
		if !standardSections[s.Name] {
			return true
		}
	}
	if !f.rvaInAnySection(f.EntryRVA) {
		return true
	}
	return false
}

func (f *File) rvaInAnySection(rva uint32) bool {
	for _, s := range f.Sections {
		size := s.VirtualSize
		if size == 0 {
			size = s.RawSize
		}
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+size {
			return true
		}
	}
	return false
}

// goMarkers is the result of Go language detection.
type goMarkers struct {
	present bool
	conf    string
	detail  string
}

var goPclntabMagics = [][]byte{
	{0xF1, 0xFF, 0xFF, 0xFF, 0x00, 0x00}, // go 1.20+
	{0xFB, 0xFF, 0xFF, 0xFF},             // go 1.18+
	{0xFA, 0xFF, 0xFF, 0xFF},             // go 1.16+
	{0xF0, 0xFF, 0xFF, 0xFF},             // go 1.12 (approx)
}

func (f *File) detectGo() goMarkers {
	magic := []byte("\xff Go buildinf:")
	idx := bytes.Index(f.Bytes, magic)
	if idx >= 0 {
		// Version string usually sits shortly after the buildinfo magic.
		window := f.Bytes[idx:imin(idx+128, len(f.Bytes))]
		ver := ""
		if v := bytes.Index(window, []byte("go1.")); v >= 0 {
			end := v + 4
			for end < len(window) && (window[end] >= '0' && window[end] <= '9' || window[end] == '.') {
				end++
			}
			ver = strings.TrimSuffix(string(window[v:end]), ".")
		}
		if ver != "" {
			return goMarkers{present: true, conf: "high", detail: "Go buildinfo, " + ver}
		}
		return goMarkers{present: true, conf: "medium", detail: "Go buildinfo magic"}
	}
	for _, m := range goPclntabMagics {
		if bytes.Contains(f.Bytes, m) {
			return goMarkers{present: true, conf: "low", detail: "Go pclntab magic"}
		}
	}
	return goMarkers{}
}

func imin(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (f *File) detectDelphi() bool {
	if !bytes.Contains(f.Bytes, []byte("Borland")) {
		return false
	}
	for _, m := range [][]byte{[]byte("Delphi"), []byte("PACKAGEINFO"), []byte("TObject")} {
		if bytes.Contains(f.Bytes, m) {
			return true
		}
	}
	return false
}
