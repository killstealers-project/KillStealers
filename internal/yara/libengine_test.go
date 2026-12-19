//go:build libyara

package yara

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLibEngineScan(t *testing.T) {
	wd, _ := os.Getwd()
	rules := filepath.Join(wd, "..", "..", "rules", "redmeta_suite.yar")
	target := filepath.Join(wd, "..", "..", "testdata", "fixtures", "meta_stub.bin")
	if _, err := os.Stat(rules); err != nil {
		t.Skip("rules missing")
	}
	eng, err := NewLibEngine()
	if err != nil {
		t.Fatal(err)
	}
	res := eng.ScanFile(target, RuleFile{Path: rules})
	if res.CompileError != "" {
		t.Fatalf("compile: %s", res.CompileError)
	}
	if res.ScanError != "" {
		t.Fatalf("scan: %s", res.ScanError)
	}
	found := map[string]bool{}
	for _, m := range res.Matches {
		found[m.Rule] = true
		if len(m.Metas) == 0 {
			t.Errorf("%s: metas not extracted", m.Rule)
		}
	}
	for _, want := range []string{
		"META_STUB_HIGH_CONF", "META_AES_VAULT_KEYS", "META_HOMOGLYPH_MARKER_DIR",
	} {
		if !found[want] {
			t.Errorf("missing match %s (got %v)", want, found)
		}
	}
	if len(res.Matches) != 6 {
		t.Errorf("match count = %d, want 6 (parity with the CLI engine)", len(res.Matches))
	}
}
