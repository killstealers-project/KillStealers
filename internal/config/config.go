// Package config loads the data-driven mapping files that keep the
// pipeline generic: families.json (rule suite -> family/extractor),
// unpackers.json (generic packer -> unpacker tool) and
// cert_blocklist.json (known-bad Authenticode identities).
//
// JSON is used rather than TOML so the main binary stays on the Go
// standard library only (no third-party modules, builds fully offline);
// the spec explicitly allows either format for the mapping config.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// FamilySuite maps one rules file to its family scoring group and
// extractor binary name.
type FamilySuite struct {
	Family    string `json:"family"`
	Extractor string `json:"extractor"`
}

// Families is the parsed families.json.
type Families struct {
	Suites map[string]FamilySuite
}

// Unpacker describes one mapped unpacker tool.
type Unpacker struct {
	Tool           string   `json:"tool"`
	Args           []string `json:"args"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

// Unpackers maps a generic rule name to its unpacker mapping.
type Unpackers map[string]Unpacker

// CertBlocklistEntry is one known-bad certificate identity.
type CertBlocklistEntry struct {
	Name string `json:"name"`
}

// CertBlocklist is the parsed cert_blocklist.json.
type CertBlocklist struct {
	Thumbprints map[string]CertBlocklistEntry
	Serials     map[string]CertBlocklistEntry
}

// LoadFamilies reads families.json. Missing file -> empty config (the
// pipeline falls back to meta.family / file-name grouping).
func LoadFamilies(path string) (*Families, error) {
	f := &Families{Suites: map[string]FamilySuite{}}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return f, nil
		}
		return nil, err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	suitesRaw, ok := top["suites"]
	if !ok {
		return f, nil
	}
	var suites map[string]FamilySuite
	if err := json.Unmarshal(suitesRaw, &suites); err != nil {
		return nil, fmt.Errorf("%s: suites: %w", path, err)
	}
	f.Suites = suites
	return f, nil
}

// Lookup returns the mapping for a rules file (by exact name, or by base
// name when the key carries a directory).
func (f *Families) Lookup(ruleFile string) (FamilySuite, bool) {
	if f == nil {
		return FamilySuite{}, false
	}
	if s, ok := f.Suites[ruleFile]; ok {
		return s, true
	}
	base := filepath.Base(ruleFile)
	if s, ok := f.Suites[base]; ok {
		return s, true
	}
	return FamilySuite{}, false
}

// LoadUnpackers reads unpackers.json. Missing file -> empty mapping
// (generic detections are reported but no unpacker runs).
func LoadUnpackers(path string) (Unpackers, error) {
	u := Unpackers{}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return u, nil
		}
		return nil, err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for k, v := range top {
		if strings.HasPrefix(k, "_") {
			continue
		}
		var up Unpacker
		if err := json.Unmarshal(v, &up); err != nil {
			return nil, fmt.Errorf("%s: %s: %w", path, k, err)
		}
		if up.Tool == "" {
			continue
		}
		if up.TimeoutSeconds <= 0 {
			up.TimeoutSeconds = 120
		}
		u[k] = up
	}
	return u, nil
}

// Lookup matches a generic rule name case-insensitively.
func (u Unpackers) Lookup(ruleName string) (Unpacker, bool) {
	if up, ok := u[ruleName]; ok {
		return up, true
	}
	for k, v := range u {
		if strings.EqualFold(k, ruleName) {
			return v, true
		}
	}
	return Unpacker{}, false
}

// LoadCertBlocklist reads cert_blocklist.json.
func LoadCertBlocklist(path string) (*CertBlocklist, error) {
	b := &CertBlocklist{Thumbprints: map[string]CertBlocklistEntry{}, Serials: map[string]CertBlocklistEntry{}}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return b, nil
		}
		return nil, err
	}
	var top struct {
		Thumbprints map[string]CertBlocklistEntry `json:"thumbprints"`
		Serials     map[string]CertBlocklistEntry `json:"serials"`
	}
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if top.Thumbprints != nil {
		b.Thumbprints = top.Thumbprints
	}
	if top.Serials != nil {
		b.Serials = top.Serials
	}
	return b, nil
}
