package config

import (
	"os"
	"path/filepath"
	"testing"
)

func repoConfig(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join("..", "..", "config", name)
	if _, err := os.Stat(p); err != nil {
		t.Skipf("config %s not present", name)
	}
	return p
}

func TestLoadFamiliesRepo(t *testing.T) {
	f, err := LoadFamilies(repoConfig(t, "families.json"))
	if err != nil {
		t.Fatal(err)
	}
	s, ok := f.Lookup("redmeta_suite.yar")
	if !ok {
		t.Fatal("redmeta_suite mapping missing")
	}
	if s.Family != "RedMeta" || s.Extractor != "RedMetaSuite" {
		t.Errorf("mapping = %+v", s)
	}
	s2, _ := f.Lookup("SalatStealer_Suite.yar")
	if s2.Extractor != "SalatStealer_Extractor" {
		t.Errorf("salat mapping = %+v", s2)
	}
	if _, ok := f.Lookup("unknown-suite.yar"); ok {
		t.Error("unexpected mapping for unknown suite")
	}
}

func TestLoadUnpackersRepo(t *testing.T) {
	u, err := LoadUnpackers(repoConfig(t, "unpackers.json"))
	if err != nil {
		t.Fatal(err)
	}
	up, ok := u.Lookup("ConfuserEx2")
	if !ok {
		t.Fatal("ConfuserEx2 mapping missing")
	}
	if up.Tool != "tools/CE2-Unpacker.exe" {
		t.Errorf("tool = %q", up.Tool)
	}
	if up.TimeoutSeconds != 120 {
		t.Errorf("timeout = %d", up.TimeoutSeconds)
	}
	// case-insensitive fallback
	if _, ok := u.Lookup("confuserex2"); !ok {
		t.Error("case-insensitive lookup failed")
	}
	// Commercial protectors must NOT carry mappings (by design).
	if _, ok := u.Lookup("VMProtect"); ok {
		t.Error("VMProtect must not have an unpacker mapping (flag-only scope)")
	}
	if _, ok := u.Lookup("Themida"); ok {
		t.Error("Themida must not have an unpacker mapping (flag-only scope)")
	}
}

func TestMissingFilesGiveEmptyConfigs(t *testing.T) {
	dir := t.TempDir()
	f, err := LoadFamilies(filepath.Join(dir, "nope.json"))
	if err != nil || len(f.Suites) != 0 {
		t.Errorf("families: %+v %v", f, err)
	}
	u, err := LoadUnpackers(filepath.Join(dir, "nope.json"))
	if err != nil || len(u) != 0 {
		t.Errorf("unpackers: %+v %v", u, err)
	}
}

func TestCertBlocklist(t *testing.T) {
	b, err := LoadCertBlocklist(repoConfig(t, "cert_blocklist.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Thumbprints) == 0 {
		t.Error("thumbprint blocklist empty (placeholder entry expected)")
	}
}
