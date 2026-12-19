// KrysaMiniExtractor — KillStealers family extractor for Krysa Mini Stealer
// (Rust edition-2024 kit; native x64 windowsgui stub, no packer; Telegram
// + Gofile WinInet exfil; ABE shellcode Chromium bypass).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [KrysaMini] progress lines;
//	KrysaMini_extractor_output.json written to the CWD and announced
//	with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even
//	when the sample is not this family); non-zero only for operational
//	failures.
//
// Config storage (from the v0.3 analysis, work/analysis/krysa-mini):
// `const implanted_Settings: &str` (main.rs:43) — in the shipped exe a
// 1664-char slot at file offset 0x5b2e48 inside the first section's raw
// range. The builder implants the operator config as
// base64(JSON) padded with spaces to the slot length; the stub truncates
// at the first space, base64-decodes, serde_json-parses (main.rs:16-23).
// NO crypto (base64 is an encoding). Config schema (7 sections):
//
//	data_options{target_package,seedphrases,clipboard,screenshot},
//	application_options{extract_discord,extract_telegram,extract_crypto,
//	  extract_ftp,extract_vpn,extract_gaming},
//	browser_options{extract_cookies,extract_downloads,extract_logins,
//	  extract_cards,extract_autofill,extract_history,extract_extensions},
//	file_options{extract_common_files},
//	upload_options{upload_gofile,upload_telegram},
//	bot_options{bot_token,bot_chat_id},
//	gofile_options{gofile_token,gofile_folder_id}
//
// The shipped stock exe is UNCONFIGURED: the slot still holds
// "ABCDEFGHIJKLMNOPQRSTUVWXYZ" x64 (the stock placeholder). The
// extractor scans for base64 runs (not the fixed offset — the slot length
// is a compile-time const that can move between builds), decodes, and
// keeps the JSON dict with the krysa section keys; the alphabet run
// locates unconfigured stock stubs.
//
// Identification anchors (corpus-unique, weight 3): the custom WinInet
// user agents "GofileUploader/1.0" / "TelegramUploader/1.0", the
// "-----------------------------TelegramBoundary" multipart boundary, the
// "File uploaded via Windows API" caption and the
// "Failed to serialize target package: " error constant; weight 2:
// the 32-byte ABE shellcode head + the gofile_folder_id serde literal.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "KrysaMini"
)

type anchor struct {
	val    string
	weight int
}

// Family anchors (work/analysis/krysa-mini/anchors.json).
var anchors = []anchor{
	{"GofileUploader/1.0", 3},   // custom WinInet UA
	{"TelegramUploader/1.0", 3}, // custom WinInet UA
	{"-----------------------------TelegramBoundary", 3},
	{"File uploaded via Windows API", 3},
	{"Failed to serialize target package: ", 3},
	{"gofile_folder_id", 2},   // serde field literal survives stripping
	{"implanted_Settings", 2}, // the config slot const name (unique to krysa)
	{"ipwho.is", 1},
	{"upload.gofile.io", 1},
	{"system_info.json", 1},
}

// abeHead is the first 32 bytes of the embedded ABE elevation shellcode
// (chromium_shellcode.bin, 176230 B, sha256 ddca4f3d...).
var abeHead = []byte{
	0xe8, 0x00, 0x00, 0x00, 0x00, 0x59, 0x49, 0x89, 0xc8, 0x56, 0x48,
	0x89, 0xe6, 0x48, 0x83, 0xe4, 0xf0, 0x48, 0x83, 0xec, 0x30, 0x48,
	0x89, 0x4c, 0x24, 0x20, 0x48, 0x83, 0x6c, 0x24, 0x20, 0x05,
}

const abeShellcodeLen = 176230

var (
	stockSlot = strings.Repeat("ABCDEFGHIJKLMNOPQRSTUVWXYZ", 4) // >=4 repeats = the stock slot marker
	b64RunRe  = regexp.MustCompile(`[A-Za-z0-9+/]{200,}`)
	sections  = []string{"data_options", "application_options", "browser_options", "file_options", "upload_options", "bot_options", "gofile_options"}
	strFields = []string{"bot_token", "bot_chat_id", "gofile_token", "gofile_folder_id"}
	infraIOCs = []string{"api.telegram.org", "upload.gofile.io", "ipwho.is"}
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[KrysaMini] usage: krysaminiextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[KrysaMini] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[KrysaMini] analyzing %s (%d bytes)\n", path, len(data))

	text := string(data)
	// Identification: any weight-3 anchor; or the weight-2 pair
	// (gofile_folder_id + ABE shellcode head).
	w3 := 0
	var hits []string
	for _, a := range anchors {
		if strings.Contains(text, a.val) {
			hits = append(hits, a.val)
			if a.weight == 3 {
				w3++
			}
		}
	}
	hasABE := bytes.Contains(data, abeHead)
	hasFolderID := strings.Contains(text, "gofile_folder_id")
	hasSlot := strings.Contains(text, "implanted_Settings")
	isBin := (len(data) > 2 && data[0] == 'M' && data[1] == 'Z') ||
		(len(data) > 4 && data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F')
	if w3 == 0 && !(hasABE && hasFolderID) && !(hasSlot && hasFolderID) {
		fmt.Println("[KrysaMini] no Krysa Mini anchors (need a w3 UA/boundary constant, gofile_folder_id + ABE shellcode, or implanted_Settings source); not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[KrysaMini] identified via %s (ABE shellcode: %v)\n", strings.Join(hits, ","), hasABE)
	if !isBin {
		return handleSource(rep, text, hasABE)
	}

	// Components.
	if hasABE {
		detail := fmt.Sprintf("embedded ABE elevation shellcode head (chromium_shellcode.bin lineage, %d B)", abeShellcodeLen)
		if off := bytes.Index(data, abeHead); off >= 0 && off+abeShellcodeLen <= len(data) {
			sha := grabberkit.SHA256HexOf(data[off : off+abeShellcodeLen])
			detail = fmt.Sprintf("embedded ABE elevation shellcode (%d B, sha256 %s) injected into the browser process via hidden desktop", abeShellcodeLen, sha)
		}
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "shellcode", Detail: detail})
	}
	for _, ua := range []string{"GofileUploader/1.0", "TelegramUploader/1.0"} {
		if strings.Contains(text, ua) {
			rep.Components = append(rep.Components, grabberkit.Comp{
				Type:   "exfil-uploader",
				Detail: fmt.Sprintf("hand-rolled WinInet uploader, UA %q (gofile uploadFile / telegram sendDocument)", ua),
			})
		}
	}

	// Config: scan for the implanted_Settings base64 slot.
	fields := map[string]string{}
	config, slotOff, note := findImplantedConfig(data, text)
	if slotOff >= 0 {
		fmt.Printf("[KrysaMini] config slot located at file offset 0x%x\n", slotOff)
	}
	switch {
	case config != nil:
		rep.Variant = "built_sample"
		flattenConfig(config, fields, rep)
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "config",
			Detail: fmt.Sprintf("implanted_Settings base64(JSON) slot @0x%x (bot_options/gofile_options/upload_options)", slotOff),
		})
		rep.ConfigNotes = note
	case slotOff >= 0:
		rep.Variant = "unbuilt_stub"
		fields["config_slot"] = fmt.Sprintf("stock placeholder (alphabet run) @0x%x — unconfigured stub", slotOff)
		for _, f := range strFields {
			fields[f] = "not present (stock build)"
		}
		rep.ConfigNotes = "unconfigured stock stub: implanted_Settings slot holds the alphabet placeholder x64; no operator bot token/gofile credentials embedded"
	default:
		rep.Variant = "built_sample"
		rep.ConfigNotes = "neither a decodable base64 JSON config nor the stock alphabet slot found (re-linked shorter slot?)"
	}

	// Infrastructure IOCs (strings present in this artifact).
	seen := map[string]bool{}
	for _, s := range grabberkit.ASCIIStrings(data, 6) {
		for _, ioc := range infraIOCs {
			if strings.Contains(s, ioc) && !seen[ioc] {
				seen[ioc] = true
				rep.AddIoc(s)
			}
		}
	}
	rep.Config["fields"] = fields
	fmt.Printf("[KrysaMini] identified=true variant=%s fields=%d iocs=%d\n", rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// handleSource reports kit source artifacts (main.rs config carrier /
// uploader modules).
func handleSource(rep *grabberkit.Report, text string, hasABE bool) error {
	fields := map[string]string{}
	if m := regexp.MustCompile(`implanted_Settings[^=]*=\s*"([^"]*)"`).FindStringSubmatch(text); m != nil {
		lit := m[1]
		if strings.Contains(lit, "ABCDEFGH") && len(lit) >= 104 {
			rep.Variant = "unbuilt_source_template"
			fields["config_slot"] = fmt.Sprintf("implanted_Settings stock placeholder literal (%d chars; alphabet run)", len(lit))
			rep.ConfigNotes = "source template: the implanted_Settings const holds the stock alphabet placeholder; the builder implants base64(JSON) padded with spaces"
		} else if len(lit) > 40 {
			if raw, err := grabberkit.B64Std(padB64(lit)); err == nil {
				var cfg map[string]any
				if err := json.Unmarshal(raw, &cfg); err == nil && hasKrysaSections(cfg) {
					rep.Variant = "built_source"
					flattenConfig(cfg, fields, rep)
					rep.ConfigNotes = "implanted_Settings literal decoded (base64 -> JSON)"
				}
			}
		}
	}
	if rep.Variant == "" {
		rep.Variant = "kit-source"
		rep.ConfigNotes = "kit source artifact (uploader module / extractor source; no config literal in this file)"
	}
	for _, ua := range []string{"GofileUploader/1.0", "TelegramUploader/1.0"} {
		if strings.Contains(text, ua) {
			rep.Components = append(rep.Components, grabberkit.Comp{
				Type:   "exfil-uploader",
				Detail: fmt.Sprintf("hand-rolled WinInet uploader, UA %q", ua),
			})
		}
	}
	if strings.Contains(text, "chromium_shellcode.bin") {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "shellcode",
			Detail: "ABE elevation shellcode include (chromium_shellcode.bin, injector_s.rs)",
		})
	}
	rep.Config["fields"] = fields
	fmt.Printf("[KrysaMini] identified=true variant=%s fields=%d\n", rep.Variant, len(fields))
	return rep.EmitChecked()
}

// findImplantedConfig mirrors the main.rs decode logic: the
// implanted_Settings literal is base64(JSON) padded with spaces; the stub
// truncates at the first space before decoding. Returns the parsed config,
// the slot offset (alphabet placeholder or base64 run), and a note.
func findImplantedConfig(data []byte, text string) (map[string]any, int, string) {
	// 1) Long base64 runs (the implanted config; scan, never a fixed offset
	// — the slot length is a compile-time const that moves between builds).
	for _, m := range b64RunRe.FindAllStringIndex(text, -1) {
		run := m[0]
		// take up to the first space (padding terminator) within the literal
		end := run
		for end < len(text) && text[end] != ' ' && text[end] != 0 &&
			(text[end] >= 'A' && text[end] <= 'Z' || text[end] >= 'a' && text[end] <= 'z' ||
				text[end] >= '0' && text[end] <= '9' || text[end] == '+' || text[end] == '/' || text[end] == '=') {
			end++
		}
		blob := text[run:end]
		if len(blob) < 40 {
			continue
		}
		raw, err := grabberkit.B64Std(padB64(blob))
		if err != nil {
			continue
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			continue
		}
		if hasKrysaSections(cfg) {
			return cfg, run, "implanted_Settings decoded via the main.rs chain (truncate at first space -> base64 -> JSON)"
		}
	}
	// 2) Long ASCII strings whose first token is a decodable base64 JSON
	// (slot split across string-table entries with padding inside).
	for _, s := range grabberkit.ASCIIStrings(data, 200) {
		tok := s
		if i := strings.IndexByte(s, ' '); i >= 40 {
			tok = s[:i]
		}
		if len(tok) < 40 || !isB64ish(tok) {
			continue
		}
		raw, err := grabberkit.B64Std(padB64(tok))
		if err != nil {
			continue
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			continue
		}
		if hasKrysaSections(cfg) {
			return cfg, strings.Index(text, tok), "implanted_Settings decoded from a padded string literal (first-space truncation -> base64 -> JSON)"
		}
	}
	// 3) The stock alphabet placeholder (unconfigured slot — a stock exe has
	// one run in .text and a second compiled-literal copy in .rdata; a
	// built exe's config scan above succeeds first).
	if off := strings.Index(text, stockSlot); off >= 0 {
		return nil, off, ""
	}
	return nil, -1, ""
}

func hasKrysaSections(cfg map[string]any) bool {
	n := 0
	for _, s := range sections {
		if _, ok := cfg[s]; ok {
			n++
		}
	}
	return n >= 2
}

func isB64ish(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
			return false
		}
	}
	return true
}

func padB64(s string) string {
	switch len(s) % 4 {
	case 2:
		return s + "=="
	case 3:
		return s + "="
	}
	return s
}

// flattenConfig reports the seven sections plus the credential fields.
func flattenConfig(cfg map[string]any, fields map[string]string, rep *grabberkit.Report) {
	for _, sec := range sections {
		v, ok := cfg[sec]
		if !ok {
			continue
		}
		m, ok := v.(map[string]any)
		if !ok {
			continue
		}
		for k, val := range m {
			switch t := val.(type) {
			case bool:
				if t {
					fields[k] = "true"
				} else {
					fields[k] = "false"
				}
			case string:
				fields[k] = t
			default:
				fields[k] = fmt.Sprint(t)
			}
		}
	}
	if bt, ok := cfg["bot_options"].(map[string]any); ok {
		if tok, ok := bt["bot_token"].(string); ok && tok != "" {
			fields["bot_token"] = tok
			rep.AddIoc(tok)
		}
		if chat, ok := bt["bot_chat_id"].(string); ok && chat != "" {
			fields["bot_chat_id"] = chat
			rep.AddIoc(chat)
		}
	}
	if gf, ok := cfg["gofile_options"].(map[string]any); ok {
		if tok, ok := gf["gofile_token"].(string); ok && tok != "" && tok != "none" {
			fields["gofile_token"] = tok
			rep.AddIoc("gofile token: " + tok)
		}
		if fol, ok := gf["gofile_folder_id"].(string); ok && fol != "" && fol != "none" {
			fields["gofile_folder_id"] = fol
		}
	}
}

func containsStr(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
