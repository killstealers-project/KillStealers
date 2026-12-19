package yara

import (
	"path/filepath"
	"sort"
	"strings"
)

// FamilyScore aggregates the weighted evidence for one malware family.
type FamilyScore struct {
	Family   string   // scoring group label (from families.json, else meta.family)
	Extract  string   // extractor dispatch name
	Score    int      // sum of matched rule weights
	Priority int      // max meta.priority among matching rules (tie-breaker)
	Rules    []string // matching rule identifiers
	Suites   []string // rule files that produced the matches
}

// SuiteResolution is the per-suite mapping resolved for one match.
type SuiteResolution struct {
	Family    string
	Extractor string
}

// SuiteResolver maps (rule file, match) -> (family, extractor). The
// pipeline supplies one backed by config/families.json with meta.family
// and file-name fallbacks.
type SuiteResolver func(ruleFile string, m Match) SuiteResolution

// Weight returns the effective score weight of one matched rule:
// meta.weight if declared, else the confidence map (high=3, medium=2,
// low=1), else 1.
func Weight(m Match) int {
	if w := m.MetaInt("weight", 0); w > 0 {
		return int(w)
	}
	conf := strings.ToLower(strings.TrimSpace(m.MetaString("confidence")))
	switch {
	case strings.HasPrefix(conf, "high"):
		return 3
	case strings.HasPrefix(conf, "medium"):
		return 2
	case strings.HasPrefix(conf, "low"):
		return 1
	}
	return 1
}

// Score aggregates scan results into per-family scores, sorted best
// first (score desc, priority desc, name asc). Results with compile or
// scan errors are skipped.
func Score(results []ScanResult, resolve SuiteResolver) []FamilyScore {
	byFamily := map[string]*FamilyScore{}
	for _, r := range results {
		if len(r.Matches) == 0 {
			continue
		}
		suite := filepath.Base(r.RuleFile.Path)
		for _, m := range r.Matches {
			res := resolve(suite, m)
			fs, ok := byFamily[res.Family]
			if !ok {
				fs = &FamilyScore{Family: res.Family, Extract: res.Extractor}
				byFamily[res.Family] = fs
			}
			fs.Score += Weight(m)
			if p := int(m.MetaInt("priority", 0)); p > fs.Priority {
				fs.Priority = p
			}
			fs.Rules = append(fs.Rules, m.Rule)
			if !contains(fs.Suites, suite) {
				fs.Suites = append(fs.Suites, suite)
			}
		}
	}
	out := make([]FamilyScore, 0, len(byFamily))
	for _, fs := range byFamily {
		sort.Strings(fs.Rules)
		sort.Strings(fs.Suites)
		out = append(out, *fs)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		return out[i].Family < out[j].Family
	})
	return out
}

// Tied returns the leading families when the top score is shared and
// priority cannot break the tie.
func Tied(scores []FamilyScore) []FamilyScore {
	if len(scores) == 0 {
		return nil
	}
	top := scores[0]
	var tied []FamilyScore
	for _, s := range scores {
		if s.Score == top.Score && s.Priority == top.Priority {
			tied = append(tied, s)
		}
	}
	if len(tied) <= 1 {
		return nil
	}
	return tied
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
