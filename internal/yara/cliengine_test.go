package yara

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseCLILineMeta(t *testing.T) {
	// Exact 4.5.2 output verified empirically:
	// default:TestRule [family="SalatStealer",weight =5,deep="with \"quotes\" and stuff"] t.bin
	m, ok := parseCLILine(`default:TestRule [family="SalatStealer",weight =5,deep="with \"quotes\" and stuff"] t.bin`)
	if !ok {
		t.Fatal("line not parsed")
	}
	if m.Rule != "TestRule" {
		t.Errorf("rule = %q", m.Rule)
	}
	if m.MetaString("family") != "SalatStealer" {
		t.Errorf("family meta = %q", m.MetaString("family"))
	}
	if got := m.MetaInt("weight", 0); got != 5 {
		t.Errorf("weight = %d, want 5", got)
	}
	if d := m.MetaString("deep"); d != `with "quotes" and stuff` {
		t.Errorf("deep = %q", d)
	}
}

func TestParseCLILineNoMeta(t *testing.T) {
	m, ok := parseCLILine("default:SomeRule /path/to/sample.bin")
	if !ok || m.Rule != "SomeRule" {
		t.Fatalf("parse = %+v ok=%v", m, ok)
	}
	if len(m.Metas) != 0 {
		t.Errorf("unexpected metas %v", m.Metas)
	}
}

func TestParseCLILineBracketInValue(t *testing.T) {
	m, ok := parseCLILine(`ns1:X [desc="array [1]"] /p`)
	if !ok {
		t.Fatal("bracketed value broke the parser")
	}
	if m.MetaString("desc") != "array [1]" {
		t.Errorf("desc = %q", m.MetaString("desc"))
	}
}

func TestSanitizeFamilyName(t *testing.T) {
	tests := []struct{ in, want string }{
		{"SalatStealer", "SalatStealer"},
		{"RedLine/Meta", "RedLine_Meta"},
		{"Meta (RedLine successor)", "Meta_RedLine_successor_"},
		{"../../etc/passwd", "_etc_passwd"},
		{"", ""},
	}
	for _, tc := range tests {
		got := SanitizeFamilyName(tc.in)
		if got != tc.want {
			t.Errorf("SanitizeFamilyName(%q) = %q, want %q", tc.in, got, tc.want)
		}
		for _, r := range got {
			ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-'
			if !ok {
				t.Errorf("unsanitized rune %q in %q", r, got)
			}
		}
	}
}

// Weight: meta.weight > confidence map > 1.
func TestWeightResolution(t *testing.T) {
	mk := func(metas ...Meta) Match {
		return Match{Metas: metas}
	}
	if w := Weight(mk(Meta{Key: "weight", IsInt: true, Int: 7})); w != 7 {
		t.Errorf("explicit weight = %d", w)
	}
	if w := Weight(mk(Meta{Key: "confidence", Value: "high"})); w != 3 {
		t.Errorf("high conf weight = %d", w)
	}
	if w := Weight(mk(Meta{Key: "confidence", Value: "low - candidate: any UPX PE"})); w != 1 {
		t.Errorf("low-prefix conf weight = %d", w)
	}
	if w := Weight(mk()); w != 1 {
		t.Errorf("default weight = %d", w)
	}
}

func TestScoreGroupsAndOrders(t *testing.T) {
	resolve := func(file string, m Match) SuiteResolution {
		switch {
		case strings.HasPrefix(file, "suiteA"):
			return SuiteResolution{Family: "FamilyA", Extractor: "A"}
		case strings.HasPrefix(file, "suiteB"):
			return SuiteResolution{Family: "FamilyB", Extractor: "B"}
		}
		return SuiteResolution{Family: "Unknown", Extractor: "Unknown"}
	}
	results := []ScanResult{
		{RuleFile: RuleFile{Path: "suiteA.yar"}, Matches: []Match{
			{Rule: "A1", Metas: []Meta{{Key: "confidence", Value: "high"}}},
			{Rule: "A2"},
		}},
		{RuleFile: RuleFile{Path: "suiteB.yar"}, Matches: []Match{
			{Rule: "B1", Metas: []Meta{{Key: "weight", IsInt: true, Int: 9}}},
		}},
		{RuleFile: RuleFile{Path: "bad.yar"}, CompileError: "boom"},
	}
	scores := Score(results, resolve)
	if len(scores) != 2 {
		t.Fatalf("families = %d, want 2", len(scores))
	}
	if scores[0].Family != "FamilyB" || scores[0].Score != 9 {
		t.Errorf("top = %+v, want FamilyB score 9", scores[0])
	}
	if scores[1].Family != "FamilyA" || scores[1].Score != 4 {
		t.Errorf("second = %+v, want FamilyA score 4 (3+1)", scores[1])
	}
	if Tied(scores) != nil {
		t.Error("unexpected tie")
	}
}

func TestTieDetection(t *testing.T) {
	resolve := func(file string, m Match) SuiteResolution {
		return SuiteResolution{Family: m.Rule[:1], Extractor: m.Rule[:1]}
	}
	results := []ScanResult{
		{Matches: []Match{{Rule: "X1"}, {Rule: "X2"}}},
		{Matches: []Match{{Rule: "Y1"}, {Rule: "Y2"}}},
		{Matches: []Match{{Rule: "Z1"}}},
	}
	scores := Score(results, resolve)
	tied := Tied(scores)
	if tied == nil || len(tied) != 2 {
		t.Fatalf("ties = %+v, want X and Y", tied)
	}
	// Priority breaks the tie: X has a priority-10 rule.
	results[0].Matches[0].Metas = []Meta{{Key: "priority", IsInt: true, Int: 10}}
	scores = Score(results, resolve)
	if Tied(scores) != nil {
		t.Error("priority must break the tie")
	}
	if scores[0].Family != "X" {
		t.Errorf("winner = %s, want X (priority)", scores[0].Family)
	}
}

// TestCLIEngineLiveScan runs the real yara binary when available.
func TestCLIEngineLiveScan(t *testing.T) {
	bin, err := exec.LookPath("yara")
	if err != nil {
		t.Skip("yara binary not on PATH")
	}
	wd, _ := os.Getwd()
	rules := filepath.Join(wd, "..", "..", "rules", "redmeta_suite.yar")
	target := filepath.Join(wd, "..", "..", "testdata", "fixtures", "meta_stub.bin")
	if _, err := os.Stat(rules); err != nil {
		t.Skip("repo rules not found")
	}
	eng := NewCLIEngine(bin)
	res := eng.ScanFile(target, RuleFile{Path: rules})
	if res.CompileError != "" {
		t.Fatalf("compile: %s", res.CompileError)
	}
	found := map[string]bool{}
	for _, m := range res.Matches {
		found[m.Rule] = true
	}
	for _, want := range []string{"META_STUB_HIGH_CONF", "META_HOMOGLYPH_MARKER_DIR"} {
		if !found[want] {
			t.Errorf("missing match %s (got %v)", want, found)
		}
	}
}
