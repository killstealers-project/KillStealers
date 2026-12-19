package pe

import (
	"crypto/md5"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

const fixturesDir = "../../testdata/fixtures"

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fixturesDir, name))
	if err != nil {
		t.Fatalf("fixture %s: %v", name, err)
	}
	return data
}

func parseFixture(t *testing.T, name string) *File {
	t.Helper()
	f, err := Parse(loadFixture(t, name))
	if err != nil {
		t.Fatalf("fixture %s did not parse: %v", name, err)
	}
	return f
}

func TestParseRejectsNonPE(t *testing.T) {
	for _, name := range []string{"not_a_pe.bin", "truncated_pe.bin"} {
		if _, err := Parse(loadFixture(t, name)); err == nil {
			t.Errorf("%s: expected parse error, got none", name)
		}
	}
}

func TestBasicHeaderFields(t *testing.T) {
	tests := []struct {
		fixture  string
		machine  uint16
		sections int
		pe32plus bool
		dll      bool
	}{
		{"clean_msvc_hello.bin", MachineAMD64, 5, true, false},
		{"salat_upx_loader.bin", MachineAMD64, 3, true, false},
		{"salat_molax.bin", MachineI386, 4, false, false},
		{"acr_amatera.dll.bin", MachineI386, 6, false, true},
		{"aura_stealer.bin", MachineAMD64, 4, true, false},
		{"acr_crypter2025.exe.bin", MachineI386, 5, false, false},
	}
	for _, tc := range tests {
		f := parseFixture(t, tc.fixture)
		if f.Machine != tc.machine {
			t.Errorf("%s: machine = %#x, want %#x", tc.fixture, f.Machine, tc.machine)
		}
		if int(f.NumSections) != tc.sections {
			t.Errorf("%s: sections = %d, want %d", tc.fixture, f.NumSections, tc.sections)
		}
		if f.PE32Plus != tc.pe32plus {
			t.Errorf("%s: pe32plus = %v", tc.fixture, f.PE32Plus)
		}
		if (f.Characteristics&0x2000 != 0) != tc.dll {
			t.Errorf("%s: dll flag = %v", tc.fixture, f.Characteristics&0x2000 != 0)
		}
	}
}

func TestSectionNames(t *testing.T) {
	f := parseFixture(t, "salat_upx_loader.bin")
	want := []string{"UPX0", "UPX1", "UPX2"}
	for i, w := range want {
		if f.Sections[i].Name != w {
			t.Errorf("section %d = %q, want %q", i, f.Sections[i].Name, w)
		}
	}
	f2 := parseFixture(t, "acr_amatera.dll.bin")
	names := map[string]bool{}
	for _, s := range f2.Sections {
		names[s.Name] = true
	}
	for _, w := range []string{".gfids2", ".rdata2", ".tls2"} {
		if !names[w] {
			t.Errorf("acr fixture missing section %q", w)
		}
	}
}

// TestImpHashPefileVector pins the pefile-compatible algorithm: the
// UPX stub imports exactly the four canonical kernel32 functions.
func TestImpHashPefileVector(t *testing.T) {
	f := parseFixture(t, "salat_upx_loader.bin")
	if len(f.Imports) != 1 || f.Imports[0].DLL != "kernel32.dll" {
		t.Fatalf("imports = %+v, want one kernel32.dll", f.Imports)
	}
	wantFuncs := []string{"LoadLibraryA", "GetProcAddress", "VirtualProtect", "ExitProcess"}
	if len(f.Imports[0].Functions) != len(wantFuncs) {
		t.Fatalf("import count = %d", len(f.Imports[0].Functions))
	}
	for i, w := range wantFuncs {
		if f.Imports[0].Functions[i].Name != w {
			t.Errorf("import %d = %q, want %q", i, f.Imports[0].Functions[i].Name, w)
		}
	}
	// Verify the hash against an independently computed md5 of the
	// pefile imphash input string.
	got := f.ImpHash()
	want := md5HexOf("kernel32.dll.loadlibrarya,kernel32.dll.getprocaddress,kernel32.dll.virtualprotect,kernel32.dll.exitprocess")
	if got != want {
		t.Errorf("imphash = %s, want %s", got, want)
	}
	// Empty import table must hash the empty string (pefile behavior).
	f2 := parseFixture(t, "acr_crypter2025.exe.bin")
	if len(f2.Imports) != 0 {
		t.Fatalf("crypter2025 should have no imports, got %d", len(f2.Imports))
	}
	if got, want := f2.ImpHash(), md5HexOf(""); got != want {
		t.Errorf("empty imphash = %s, want %s", got, want)
	}
}

func TestFlagsAndDirectories(t *testing.T) {
	tests := []struct {
		fixture      string
		wantFlags    []string // flags that must be present
		notFlags     []string // flags that must be absent
		numExports   uint32
		signed       bool
		tlsCallbacks int
		overlayGrew  bool
	}{
		{"acr_crypter2025.exe.bin", []string{"SIGNED", "TLS-CALLBACKS(1)", "NO-ASLR", "NO-DEP"}, nil, 264, true, 1, true},
		{"clean_msvc_hello.bin", []string{"UNSIGNED", "ASLR", "DEP", "HAS-DEBUG-DIR", "x64"}, []string{"ANOM-SECTIONS", "PACKED?", "OVERVIEW"}, 0, false, 0, false},
		{"acr_amatera.dll.bin", []string{"ANOM-SECTIONS", "ASLR", "NO-DEP", "x86"}, nil, 9, false, 0, false},
		{"salat_upx_loader.bin", []string{"ANOM-SECTIONS"}, []string{"SIGNED"}, 0, false, 0, false},
	}
	for _, tc := range tests {
		f := parseFixture(t, tc.fixture)
		tri := f.Analyze()
		have := map[string]bool{}
		for _, fl := range tri.Flags {
			have[fl] = true
		}
		for _, w := range tc.wantFlags {
			if !have[w] {
				t.Errorf("%s: missing flag %q (have %v)", tc.fixture, w, tri.Flags)
			}
		}
		for _, w := range tc.notFlags {
			if have[w] {
				t.Errorf("%s: unexpected flag %q", tc.fixture, w)
			}
		}
		if f.NumExports != tc.numExports {
			t.Errorf("%s: exports = %d, want %d", tc.fixture, f.NumExports, tc.numExports)
		}
		if f.Cert.Present != tc.signed {
			t.Errorf("%s: signed = %v, want %v", tc.fixture, f.Cert.Present, tc.signed)
		}
		if len(f.TLS.Callbacks) != tc.tlsCallbacks {
			t.Errorf("%s: tls callbacks = %d, want %d", tc.fixture, len(f.TLS.Callbacks), tc.tlsCallbacks)
		}
		if tc.overlayGrew && f.OverlaySize <= 0 {
			t.Errorf("%s: expected overlay", tc.fixture)
		}
	}
}

func TestEntropyPackedFlag(t *testing.T) {
	f := parseFixture(t, "acr_crypter2025.exe.bin")
	tri := f.Analyze() // populates per-section entropy
	found := false
	for _, se := range tri.SectionEntropy {
		if se.Entropy > 7.2 {
			found = true
		}
	}
	if !found {
		t.Error("crypter .data noise section should exceed entropy 7.2")
	}
	if !contains(tri.Flags, "PACKED?") {
		t.Errorf("expected PACKED? flag, got %v", tri.Flags)
	}
}

func TestCertThumbprintAndSerial(t *testing.T) {
	f := parseFixture(t, "acr_crypter2025.exe.bin")
	if !f.Cert.Present {
		t.Fatal("expected signed fixture")
	}
	if len(f.Cert.Serial) != 8 || f.Cert.Serial != "2a15927f" {
		t.Errorf("serial = %q, want 2a15927f", f.Cert.Serial)
	}
	if len(f.Cert.Thumbprint) != 64 {
		t.Errorf("thumbprint len = %d", len(f.Cert.Thumbprint))
	}
}

func TestLanguageDetection(t *testing.T) {
	tests := []struct {
		fixture, lang, conf string
	}{
		{"clean_msvc_hello.bin", "C/C++ (MSVC)", "medium"},
		{"clean_go.bin", "Go", "high"},
		{"redline_confuserex2.bin", ".NET", "high"},
		{"meta_stub.bin", ".NET", "high"},
	}
	for _, tc := range tests {
		f := parseFixture(t, tc.fixture)
		tri := f.Analyze()
		if !containsStr(tri.Language.Name, tc.lang) {
			t.Errorf("%s: language = %q, want prefix %q", tc.fixture, tri.Language.Name, tc.lang)
		}
		if tri.Language.Confidence != tc.conf {
			t.Errorf("%s: confidence = %q, want %q", tc.fixture, tri.Language.Confidence, tc.conf)
		}
	}
}

func TestGoVersionString(t *testing.T) {
	f := parseFixture(t, "clean_go.bin")
	g := f.detectGo()
	if !g.present || g.conf != "high" {
		t.Fatalf("go detection = %+v", g)
	}
	if !containsStr(g.detail, "go1.22.0") {
		t.Errorf("go detail = %q, want go1.22.0", g.detail)
	}
}

func TestDotNetDetails(t *testing.T) {
	f := parseFixture(t, "redline_confuserex2.bin")
	if !f.CLI.Present {
		t.Fatal("redline fixture should be .NET")
	}
	if f.CLI.MetadataVer != "v4.0.30319" {
		t.Errorf("metadata version = %q", f.CLI.MetadataVer)
	}
	if !f.CLI.MSILOnly || f.CLI.Requires32 {
		t.Errorf("AnyCPU flags wrong: %+v", f.CLI)
	}
	tri := f.Analyze()
	if tri.ArchFlag != "x86+x64" {
		t.Errorf("arch flag = %q, want x86+x64 (AnyCPU)", tri.ArchFlag)
	}
}

func TestRichHeaderDecode(t *testing.T) {
	f := parseFixture(t, "clean_msvc_hello.bin")
	r := f.detectRich()
	if r == nil {
		t.Fatal("expected decoded rich header")
	}
	if r.entries != 2 {
		t.Errorf("rich entries = %d, want 2", r.entries)
	}
}

func TestOverlayDetection(t *testing.T) {
	f := parseFixture(t, "salat_stageB_join.bin")
	if f.OverlaySize != 12 {
		t.Errorf("JOIN trailer overlay = %d, want 12", f.OverlaySize)
	}
}

// Regression: the original salat_upx fixture had a separate .idata
// section; imports must now live inside UPX1 with exactly 3 sections.
func TestUPXSectionLayout(t *testing.T) {
	f := parseFixture(t, "salat_upx_loader.bin")
	if int(f.NumSections) != 3 {
		t.Errorf("sections = %d, want 3 (imports must live inside UPX1)", f.NumSections)
	}
	if f.Directories[1].RVA == 0 {
		t.Error("import directory must be set")
	}
}

func contains(hay []string, needle string) bool {
	for _, s := range hay {
		if s == needle {
			return true
		}
	}
	return false
}

func containsStr(hay, needle string) bool {
	return len(hay) >= len(needle) && (hay == needle || len(hay) > 0 && indexOf(hay, needle) >= 0)
}

func indexOf(hay, needle string) int {
	for i := 0; i+len(needle) <= len(hay); i++ {
		if hay[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}

func md5HexOf(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}
