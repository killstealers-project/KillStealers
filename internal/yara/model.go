// Package yara defines the rule-matching engine abstraction used by the
// KillStealers pipeline and two interchangeable backends:
//
//   - CLIEngine: shells out to the yara binary (diec-style), the default
//     for pure-Go/cross-compiled builds;
//   - LibEngine (build tag "libyara"): in-process libyara via CGo.
//
// Both backends are 100% YARA 4.x rule-compatible because both use the
// real YARA engine, and both scan one rule file per invocation so that
// matches can be attributed to a suite file and a compile error in one
// file never kills the whole stage.
package yara

// Meta is one metadata entry of a matched rule, with its YARA type kept.
type Meta struct {
	Key   string
	Value string // string form for reporting
	Int   int64  // valid when IsInt
	IsInt bool
}

// Match is one matching rule from one rule file.
type Match struct {
	Rule  string
	Tags  []string
	Metas []Meta
}

// MetaString returns the string value of a meta key, or "".
func (m Match) MetaString(key string) string {
	for _, mt := range m.Metas {
		if mt.Key == key {
			return mt.Value
		}
	}
	return ""
}

// MetaInt returns the integer value of a meta key, or def.
func (m Match) MetaInt(key string, def int64) int64 {
	for _, mt := range m.Metas {
		if mt.Key == key && mt.IsInt {
			return mt.Int
		}
	}
	return def
}

// RuleFile is one .yar source to scan with.
type RuleFile struct {
	Path string
	// Namespace is the YARA namespace for this file. When empty the
	// backend uses "default".
	Namespace string
}

// ScanResult is the outcome of scanning one rule file against one target.
type ScanResult struct {
	RuleFile     RuleFile
	Matches      []Match
	CompileError string // non-empty when the rules file failed to compile
	ScanError    string // non-empty when the scan itself failed (I/O, timeout)
}

// Matched reports whether at least one public (non-private) rule matched.
func (r ScanResult) Matched() bool { return len(r.Matches) > 0 }

// Engine scans targets against rule files.
type Engine interface {
	Name() string
	// ScanFile scans target against a single rules file.
	ScanFile(target string, rules RuleFile) ScanResult
}
