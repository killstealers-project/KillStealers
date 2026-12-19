// report.go — result model, transcript-shaped human report, KillStealers
// contract JSON and the kit-parity --json output (the captured kit JSON
// in extract_json_exe_payload.json).
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
)

// ---------------------------------------------------------------------
// result model
// ---------------------------------------------------------------------

type component struct {
	Kind   string `json:"kind"`
	Detail string `json:"detail,omitempty"`
}

type artifact struct {
	Type        string `json:"type"`
	Resource    string `json:"resource,omitempty"`
	Offset      int    `json:"offset"`
	Size        int    `json:"size"`
	SHA256      string `json:"sha256"`
	Description string `json:"description,omitempty"`
}

type result struct {
	sample             string
	size               int
	sha256             string
	identified         bool
	kind               string
	role               string
	roleLine2          []string
	components         []component
	artifacts          []artifact
	config             *configResult
	warnings           []string
	sentinelCandidates []sentinelCandidate
	iocsCampaign       []string
	iocsOther          []string
	notes              string
}

// ---------------------------------------------------------------------
// human report (transcript shape)
// ---------------------------------------------------------------------

// fieldLabel renders the fixed-width labels used by the kit transcripts.
func fieldLabel(role string) string {
	label := ""
	switch role {
	case "webhook":
		label = "Webhook"
	case "webhook2":
		label = "Webhook2"
	case "mutex":
		label = "Mutex"
	case "version":
		label = "Version"
	case "killurl":
		label = "Killurl"
	case "delay":
		label = "Delay"
	default:
		label = role
	}
	return label + spaces(12-len(label)) + ": "
}

func spaces(n int) string {
	if n < 0 {
		n = 0
	}
	return string(bytes.Repeat([]byte{' '}, n))
}

func printHumanReport(res *result, opts *options) {
	if cfg := res.config; cfg != nil {
		fmt.Println("-- Penumbra Config --")
		for _, role := range []string{"webhook", "webhook2", "mutex", "version", "killurl", "delay"} {
			for _, f := range cfg.Fields {
				if f.Role == role && f.Plaintext != "" {
					fmt.Println(fieldLabel(role) + f.Plaintext)
				}
			}
		}
		fmt.Println("---")
	}
	if res.role != "" {
		fmt.Println("Role        : " + res.role)
	}
	for _, line := range res.roleLine2 {
		fmt.Println(line)
	}
	if res.config != nil && opts.verbose {
		cfg := res.config
		fmt.Printf("Sentinel    : 0x%X (UMRBLCFG struct, %d bytes)\n", cfg.SentinelOffset, cfg.StructSize)
		fmt.Printf("AES key     : %x\n", cfg.Key)
		fmt.Printf("GCM nonce   : %x\n", cfg.Nonce)
		fmt.Println("Key source  : " + cfg.KeySource)
	}
	for _, w := range res.warnings {
		fmt.Println("[penumbra] warning: " + w)
	}
	if !res.identified {
		fmt.Println("[penumbra] no Penumbra structures recognized — not a Penumbra family sample")
	}
}

// ---------------------------------------------------------------------
// KillStealers contract JSON
// ---------------------------------------------------------------------

type contractInput struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

type contractConfigDetail struct {
	ConfigVersion   string          `json:"config_version"`
	StructSize      int             `json:"struct_size"`
	SentinelOffset  int             `json:"sentinel_offset"`
	KeySource       string          `json:"key_source"`
	KeySourceOffset int             `json:"key_source_offset,omitempty"`
	AES256Key       string          `json:"aes256_key,omitempty"`
	GCMNonce        string          `json:"gcm_nonce,omitempty"`
	AuthAttempts    int             `json:"auth_attempts"`
	Fields          []contractField `json:"fields"`
}

type contractField struct {
	Role           string `json:"role"`
	Offset         int    `json:"offset"`
	RelativeOffset int    `json:"relative_offset"`
	Tentative      bool   `json:"tentative"`
	Plaintext      string `json:"plaintext"`
}

type contractJSON struct {
	Tool         string                `json:"tool"`
	Version      string                `json:"version"`
	Input        contractInput         `json:"input"`
	Family       string                `json:"family"`
	Identified   bool                  `json:"identified"`
	Kind         string                `json:"kind"`
	Components   []component           `json:"components"`
	Config       map[string]string     `json:"config"`
	ConfigDetail *contractConfigDetail `json:"config_detail,omitempty"`
	IOCs         contractIOCs          `json:"iocs"`
	Artifacts    []artifact            `json:"artifacts"`
	Warnings     []string              `json:"warnings"`
	Notes        string                `json:"notes"`
}

type contractIOCs struct {
	C2       []string `json:"c2"`
	Campaign []string `json:"campaign"`
	Other    []string `json:"other"`
}

func buildContractJSON(res *result) []byte {
	out := contractJSON{
		Tool:       toolName,
		Version:    version,
		Input:      contractInput{Path: res.sample, SHA256: res.sha256, Size: res.size},
		Family:     family,
		Identified: res.identified,
		Kind:       res.kind,
		Components: res.components,
		IOCs:       contractIOCs{C2: []string{}, Campaign: []string{}, Other: []string{}},
		Artifacts:  res.artifacts,
		Warnings:   res.warnings,
		Notes:      res.notes,
	}
	cfgMap := map[string]string{}
	if res.config != nil {
		c := res.config
		detail := &contractConfigDetail{
			ConfigVersion:   "UMRBLCFG-1",
			StructSize:      c.StructSize,
			SentinelOffset:  c.SentinelOffset,
			KeySource:       c.KeySource,
			KeySourceOffset: c.KeySourceOff,
			AES256Key:       fmt.Sprintf("%x", c.Key),
			GCMNonce:        fmt.Sprintf("%x", c.Nonce),
			AuthAttempts:    c.Attempts,
		}
		for _, f := range c.Fields {
			cfgMap[f.Role] = f.Plaintext
			detail.Fields = append(detail.Fields, contractField{
				Role: f.Role, Offset: f.Offset, RelativeOffset: f.RelOffset,
				Tentative: f.Tentative, Plaintext: f.Plaintext,
			})
		}
		out.ConfigDetail = detail
		for _, role := range []string{"webhook", "webhook2", "killurl"} {
			if v := cfgMap[role]; v != "" {
				out.IOCs.C2 = append(out.IOCs.C2, v)
			}
		}
		for _, role := range []string{"mutex", "version", "delay"} {
			if v := cfgMap[role]; v != "" {
				out.IOCs.Other = append(out.IOCs.Other, fmt.Sprintf("config %s: %s", role, v))
			}
		}
		if v := cfgMap["version"]; v != "" {
			out.IOCs.Other = append(out.IOCs.Other, "fake OS build string reported as stealer version: "+v)
		}
	}
	out.Config = cfgMap
	out.IOCs.Campaign = append(out.IOCs.Campaign, res.iocsCampaign...)
	out.IOCs.Other = append(out.IOCs.Other, res.iocsOther...)

	if res.notes == "" {
		switch {
		case res.config != nil:
			out.Notes = "UMRBLCFG config recovered via tag-authenticated AES-256-GCM scan; every reported field passed GCM verification"
		case res.identified:
			out.Notes = "Penumbra bundle member recognized; no encrypted config present in this component"
		}
	}
	blob, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return []byte("{}")
	}
	return blob
}

// ---------------------------------------------------------------------
// kit-parity --json output (mirrors extract_json_exe_payload.json)
// ---------------------------------------------------------------------

func buildKitJSON(res *result) []byte {
	type kitJSON struct {
		Family        string            `json:"family"`
		ToolVersion   string            `json:"tool_version"`
		SHA256        string            `json:"sha256"`
		ConfigVersion string            `json:"config_version"`
		Kind          string            `json:"kind"`
		Fields        map[string]string `json:"fields"`
		Offsets       map[string]any    `json:"offsets"`
		Keys          map[string]any    `json:"keys"`
		Warnings      []string          `json:"warnings"`
	}
	out := kitJSON{
		Family:      family,
		ToolVersion: "1.0",
		SHA256:      res.sha256,
		Kind:        res.kind,
		Fields:      map[string]string{},
		Offsets:     map[string]any{},
		Keys:        map[string]any{},
		Warnings:    res.warnings,
	}
	if res.config != nil {
		c := res.config
		out.ConfigVersion = "UMRBLCFG-1"
		for _, f := range c.Fields {
			out.Fields[f.Role] = f.Plaintext
			out.Offsets[f.Role] = f.Offset
			if f.Tentative {
				out.Offsets[f.Role+".tentative"] = true
			}
		}
		out.Offsets["sentinel_offset"] = c.SentinelOffset
		out.Keys["aes256_key"] = fmt.Sprintf("%x", c.Key)
		out.Keys["gcm_nonce"] = fmt.Sprintf("%x", c.Nonce)
		out.Keys["key_source"] = c.KeySource
	}
	blob, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return []byte("{}")
	}
	return blob
}

// sortStrings is a helper kept for deterministic IOC ordering in future
// extensions (Go maps are unordered; slices built above stay ordered).
func sortStrings(s []string) []string {
	sort.Strings(s)
	return s
}
