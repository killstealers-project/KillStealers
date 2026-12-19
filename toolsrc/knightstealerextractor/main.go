// KnightStealerExtractor — KillStealers family extractor for KnightStealer
// (Win32.KnightStealer.Builder / stealer_cli_v2; garble-obfuscated Go CLI
// file-grabber shipped as x64 PE + x64 ELF twins).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [KnightStealer] progress
//	lines; KnightStealer_extractor_output.json written to the CWD and
//	announced with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to
//	completion (even when the sample is not this family); non-zero only
//	for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/knight-stealer):
// an EXTERNAL sibling file `config.json` — plaintext, unencrypted JSON,
// read at runtime; the config struct field names survive garble name
// obfuscation verbatim in the Go type metadata of both shipped binaries:
//
//	{"PathList":["/"], "PackPrefixName":"knight", "FileMaxSize":500,
//	 "FileSplitSize":20, "FileNameList":["key.txt","password.txt"],
//	 "FileExtensionList":[".txt",".jpg",".sql"],
//	 "ResultFile":"knight_result.txt"}
//
// Identification anchors (family-unique, FP-checked across 11 family dirs):
// the Go type-metadata strings PackPrefixName + FileSplitSize (weight 3,
// survive garble), FileExtensionList (w2), and the GoFile-API json tag set
// (downloadPage/autoDelete/directLink/maxDownloads/parentFolder — the
// exfil-channel indicator). Upload host URL/API key hide inside garble
// literal obfuscation (decFunc runtime) — not statically recoverable.
//
// The extractor handles: the PE/ELF binaries (identification + sibling
// config.json parse), and a config.json handed over directly. Parsed
// statically, never executed. No network. No writes outside the CWD JSON
// artifact.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "KnightStealer"
)

// knightConfig is the 7-field config.json contract (verified verbatim in
// the Go type metadata of both shipped binaries).
type knightConfig struct {
	PathList          []string `json:"PathList"`
	PackPrefixName    string   `json:"PackPrefixName"`
	FileMaxSize       int      `json:"FileMaxSize"`
	FileSplitSize     int      `json:"FileSplitSize"`
	FileNameList      []string `json:"FileNameList"`
	FileExtensionList []string `json:"FileExtensionList"`
	ResultFile        string   `json:"ResultFile"`
}

// GoFile-API struct tags (type metadata; exfil channel indicator).
var goFileTags = []string{
	`json:"downloadPage"`, `json:"autoDelete"`, `json:"directLink"`,
	`json:"maxDownloads"`, `json:"parentFolder"`,
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[KnightStealer] usage: knightstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[KnightStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[KnightStealer] analyzing %s (%d bytes)\n", path, len(data))

	text := string(data)
	hasPack := strings.Contains(text, "PackPrefixName")
	hasSplit := strings.Contains(text, "FileSplitSize")

	// config.json handed over directly.
	if strings.HasPrefix(strings.TrimSpace(text), "{") && (hasPack || hasSplit) {
		return handleConfigFile(path, data, rep)
	}

	// PE/ELF binary leg: the two weight-3 type-metadata anchors (they
	// survive garble; required together per the anchor table).
	isBin := (len(data) > 2 && data[0] == 'M' && data[1] == 'Z') ||
		(len(data) > 4 && data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F')
	if isBin && hasPack && hasSplit {
		return handleBinary(path, data, rep, text)
	}
	fmt.Println("[KnightStealer] no KnightStealer type-metadata anchor pair (PackPrefixName+FileSplitSize); not this family")
	return rep.EmitChecked()
}

// handleBinary identifies a shipped stealer_cli_v2 PE/ELF and pulls the
// external sibling config.json when it is present next to the sample.
func handleBinary(path string, data []byte, rep *grabberkit.Report, text string) error {
	rep.Identified = true
	fmt.Println("[KnightStealer] identified via PackPrefixName + FileSplitSize (Go type metadata, garble-proof)")
	arch := "PE32+ x64"
	if data[0] == 0x7f {
		arch = "ELF x64"
	}
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "cli-stealer",
		Detail: fmt.Sprintf("stealer_cli_v2 (%s, garble-obfuscated Go, %d bytes)", arch, len(data)),
	})
	if strings.Contains(text, "decFunc") {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "obfuscator",
			Detail: "garble literal obfuscation runtime (decFunc symbol references; upload host URL/API key not statically recoverable)",
		})
	}
	tagHits := 0
	for _, t := range goFileTags {
		if strings.Contains(text, t) {
			tagHits++
		}
	}
	if tagHits >= 2 {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "exfil-channel",
			Detail: fmt.Sprintf("GoFile-compatible upload API json tags (%d of 5: downloadPage/autoDelete/directLink/maxDownloads/parentFolder)", tagHits),
		})
	}

	// External sibling config.json (the config storage).
	cfgPath := filepath.Join(filepath.Dir(path), "config.json")
	cfgData, err := os.ReadFile(cfgPath)
	if err != nil {
		rep.Variant = "built_sample"
		fields := map[string]string{}
		for _, f := range []string{"PathList", "PackPrefixName", "FileMaxSize", "FileSplitSize", "FileNameList", "FileExtensionList", "ResultFile"} {
			if strings.Contains(text, f) {
				fields[f] = "external config.json not adjacent to this sample"
			}
		}
		rep.Config["fields"] = fields
		rep.ConfigNotes = "config is the external plaintext sibling config.json (not embedded); the 7 config struct field names survive garble in the Go type metadata"
		fmt.Printf("[KnightStealer] identified=true variant=%s (no sibling config.json)\n", rep.Variant)
		return rep.EmitChecked()
	}
	fmt.Printf("[KnightStealer] sibling config found: %s (%d bytes)\n", cfgPath, len(cfgData))
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "config",
		Detail: fmt.Sprintf("external sibling config.json (%s)", cfgPath),
	})
	return reportConfig(cfgData, rep, "built_sample")
}

// handleConfigFile reports a config.json handed over directly.
func handleConfigFile(path string, data []byte, rep *grabberkit.Report) error {
	rep.Identified = true
	fmt.Println("[KnightStealer] identified via KnightStealer config.json field vocabulary")
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "config",
		Detail: "external plaintext config.json (the CLI's config storage)",
	})
	return reportConfig(data, rep, "config_file")
}

// reportConfig parses the 7-field JSON and reports it.
func reportConfig(cfgData []byte, rep *grabberkit.Report, variant string) error {
	var cfg knightConfig
	if err := json.Unmarshal(cfgData, &cfg); err != nil {
		rep.Variant = variant
		rep.ConfigNotes = "config.json present but not valid JSON: " + err.Error()
		return rep.EmitChecked()
	}
	rep.Variant = variant
	fields := map[string]string{
		"PathList":          strings.Join(cfg.PathList, ", "),
		"PackPrefixName":    cfg.PackPrefixName,
		"FileMaxSize":       fmt.Sprint(cfg.FileMaxSize),
		"FileSplitSize":     fmt.Sprint(cfg.FileSplitSize),
		"FileNameList":      strings.Join(cfg.FileNameList, ", "),
		"FileExtensionList": strings.Join(cfg.FileExtensionList, ", "),
		"ResultFile":        cfg.ResultFile,
	}
	rep.Config["fields"] = fields
	if cfg.PackPrefixName == "knight" && cfg.ResultFile == "knight_result.txt" {
		rep.ConfigNotes = "shipped default config (PackPrefixName=knight, ResultFile=knight_result.txt); upload backend (gofile.io-compatible API) and key hide in garble literals"
	} else {
		rep.ConfigNotes = "operator config; upload backend (gofile.io-compatible API) and key hide in garble literals"
		rep.AddIoc("pack prefix: " + cfg.PackPrefixName)
		if cfg.ResultFile != "" {
			rep.AddIoc("result file: " + cfg.ResultFile)
		}
		for _, p := range cfg.PathList {
			if strings.HasPrefix(p, "\\\\") || strings.HasPrefix(p, "/") {
				rep.AddIoc("grab path: " + p)
			}
		}
	}
	fmt.Printf("[KnightStealer] identified=true variant=%s fields=7\n", rep.Variant)
	return rep.EmitChecked()
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
