// KematianC2Extractor — KillStealers family extractor for the Kematian
// Stealer/C2 kit (Kematian-Standalone; Go agent + Rust compat-layer.dll +
// Flask panel; actor channel t.me/electronic_sex).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [KematianC2] progress lines;
//	KematianC2_extractor_output.json written to the CWD and announced
//	with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even
//	when the sample is not this family); non-zero only for operational
//	failures.
//
// Config storage (from the v0.3 analysis, work/analysis/kematianc2): the
// operator config is baked into the Go agent source at build time via
// exact-string replacement (panel/builder.py L234-249, final/
// build_final.bat L132-146):
//
//	native/recovery/exfil/panel.go:
//	    PanelEndpoint = "http://127.0.0.1:5000/api/ingest" -> buyer URL
//	    PanelAuth     = "CHANGE-ME"                        -> ingest key
//	    PanelPubKey   = "" (optional, else fetched at runtime)
//	native/cmd/exfil/main.go:
//	    defaultBotToken = "YOUR_BOT_TOKEN_HERE"  (placeholder disables TG)
//	    defaultChatID   = "YOUR_CHAT_ID_HERE"
//
// In a shipped kematian.exe these are plaintext Go .rodata literals (Go
// does not obfuscate them); the E2EE exfil uses the constant HKDF salt
// "kematian-e2ee-salt" and info "kematian-e2ee-v1" which are stable family
// anchors. The Rust compat-layer.dll is polymorphic per build
// (Feistel-XOR string obfuscation, no plaintext strings); it is
// identified via the .edata export pair DllMain+ReflectiveLoader and the
// KEY:/EXIT browser-key pipe-protocol fragments, per the analysis anchor
// table. The extractor handles: shipped Go agent PE (rodata leg), the
// shipped Rust DLL (export leg), and kit source artifacts (panel.go /
// main.go / panel.env / builders / panel).
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "KematianC2"
)

type anchor struct {
	val    string
	weight int
}

// Family anchors (work/analysis/kematianc2/anchors.json). Weight-1 markers
// never identify on their own. The DLL leg uses the export pair +
// KEY:/EXIT fragments instead of raw strings (see handlePEDLL).
var anchors = []anchor{
	{"kematian-e2ee-salt", 3}, // HKDF salt, plaintext in every Go agent
	{"kematian-e2ee-v1", 3},   // HKDF info
	{"kematian.log", 3},       // agent log artifact name
	{"PANEL_INGEST_KEY", 2},   // panel env var
	{"kematian-ingest-key-CHANGE-ME", 2},
	{"YOUR_BOT_TOKEN_HERE", 2}, // telegram template placeholder
	{"YOUR_CHAT_ID_HERE", 2},
	{"kmtn-", 2},           // live ingest-key prefix (panel.env)
	{"kematian-build-", 1}, // builder tempdir prefix
	{"api.telegram.org/bot%s/sendDocument", 1},
}

var (
	endpointRe = regexp.MustCompile(`https?://[!-~]+/api/ingest`)
	tgTokenRe  = regexp.MustCompile(`\d{8,10}:AA[A-Za-z0-9_-]{33,40}`)
	digitRunRe = regexp.MustCompile(`\d{6,15}`)
	keyShapeRe = regexp.MustCompile(`[A-Za-z0-9_-]{16,64}`)
	// source-level config parses
	srcEndpointRe = regexp.MustCompile(`PanelEndpoint\s*=\s*"([^"]*)"`)
	srcAuthRe     = regexp.MustCompile(`PanelAuth\s*=\s*"([^"]*)"`)
	srcPubKeyRe   = regexp.MustCompile(`PanelPubKey\s*=\s*"([^"]*)"`)
	srcBotTokRe   = regexp.MustCompile(`defaultBotToken\s*=\s*"([^"]*)"`)
	srcChatIDRe   = regexp.MustCompile(`defaultChatID\s*=\s*"([^"]*)"`)
	// panel.env parses
	envIngestRe = regexp.MustCompile(`(?m)^PANEL_INGEST_KEY=(\S+)`)
	envSecretRe = regexp.MustCompile(`(?m)^PANEL_SECRET=(\S+)`)
)

// goNumericConsts filters Go runtime numeric literals that show up as
// digit runs in every Go binary.
var goNumericConsts = map[string]bool{
	"1000000": true, "10000000": true, "100000000": true, "1000000000": true,
	"1048575": true, "65535": true, "65536": true, "2147483647": true,
	"4294967295": true, "9007199254740992": true, "333333": true,
	"999999": true, "123456789": true, "987654321": true,
	"9999999999": true, "1000000000000": true, "1000000000000000": true,
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[KematianC2] usage: kematianc2extractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[KematianC2] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[KematianC2] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		pe, err := grabberkit.NewPEFile(data)
		if err != nil {
			fmt.Printf("[KematianC2] %v\n", err)
			return rep.EmitChecked()
		}
		// DLL leg: export pair + pipe-protocol fragments (polymorphic Rust
		// compat-layer.dll; strings do not survive but exports/protocol do).
		exports := exportNames(pe)
		if hasExport(exports, "DllMain") && hasExport(exports, "ReflectiveLoader") &&
			strings.Contains(string(data), "KEY:") && strings.Contains(string(data), "EXIT") {
			return handlePEDLL(data, pe, rep)
		}
		// Go agent leg: stable E2EE constants in plaintext .rodata (Go
		// pools strings without NUL separators, so presence checks run on
		// the raw bytes, not on exact ASCII-string runs).
		text := string(data)
		if strings.Contains(text, "kematian-e2ee-salt") && strings.Contains(text, "kematian-e2ee-v1") {
			return handlePEAgent(pe, rep, text)
		}
		fmt.Println("[KematianC2] no kematian-e2ee constants, no DllMain+ReflectiveLoader export pair; not this family")
		return rep.EmitChecked()
	}
	return handleSource(data, rep)
}

// exportNames parses the PE export directory (.edata) name table.
func exportNames(pe *grabberkit.PEFile) []string {
	dir := pe.DataDirs[0]
	if dir.RVA == 0 {
		return nil
	}
	off, ok := pe.RVAToOff(dir.RVA)
	if !ok || off+40 > len(pe.Data) {
		return nil
	}
	nNames := int(binary.LittleEndian.Uint32(pe.Data[off+24:]))
	aoNames := binary.LittleEndian.Uint32(pe.Data[off+32:])
	if nNames == 0 || nNames > 4096 {
		return nil
	}
	namesOff, ok := pe.RVAToOff(aoNames)
	if !ok || namesOff+nNames*4 > len(pe.Data) {
		return nil
	}
	var out []string
	for i := 0; i < nNames; i++ {
		nrva := binary.LittleEndian.Uint32(pe.Data[namesOff+i*4:])
		if no, ok := pe.RVAToOff(nrva); ok && no < len(pe.Data) {
			end := no
			for end < len(pe.Data) && pe.Data[end] != 0 {
				end++
			}
			s := string(pe.Data[no:end])
			if s != "" && len(s) < 64 {
				out = append(out, s)
			}
		}
	}
	return out
}

func hasExport(exports []string, name string) bool {
	for _, e := range exports {
		if e == name {
			return true
		}
	}
	return false
}

// handlePEDLL reports the shipped Rust compat-layer.dll.
func handlePEDLL(data []byte, pe *grabberkit.PEFile, rep *grabberkit.Report) error {
	rep.Identified = true
	rep.Variant = "rust_extract_dll"
	rep.Components = append(rep.Components,
		grabberkit.Comp{
			Type:   "reflective-dll",
			Detail: fmt.Sprintf("compat-layer.dll: %d sections, exports DllMain+ReflectiveLoader, %d bytes", len(pe.Sections), len(data)),
		},
		grabberkit.Comp{
			Type:   "pipe-protocol",
			Detail: "KEY:/EXIT browser-key pipe protocol fragments present (Feistel-XOR obfuscated strings; constants rotate per build)",
		})
	rep.ConfigNotes = "polymorphic Rust extractor DLL: string constants are compile-time encrypted and rotate per build; carries no operator config (reflectively injected into browsers by the Go agent)"
	rep.AddIoc("compat-layer.dll: DllMain+ReflectiveLoader exports + KEY:/EXIT pipe protocol (polymorphic per-build strings)")
	fmt.Printf("[KematianC2] identified=true variant=%s sections=%d\n", rep.Variant, len(pe.Sections))
	return rep.EmitChecked()
}

// handlePEAgent extracts the baked Go literals from a shipped agent exe.
// text is the raw bytes as a string (Go .rodata pools strings without NUL
// separators, so presence checks and regexes run over the merged text).
func handlePEAgent(pe *grabberkit.PEFile, rep *grabberkit.Report, text string) error {
	rep.Identified = true
	fmt.Println("[KematianC2] identified via kematian-e2ee-salt + kematian-e2ee-v1 (Go agent)")
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "agent",
		Detail: "Kematian Go agent (panel E2EE exfil: X25519+HKDF+ChaCha20-Poly1305)",
	})

	fields := map[string]string{}
	// Panel endpoint literal.
	endpoint := endpointRe.FindString(text)
	switch endpoint {
	case "":
		fields["panel_endpoint"] = "not found"
	case "http://127.0.0.1:5000/api/ingest":
		fields["panel_endpoint"] = endpoint + " (default, unbuilt)"
	default:
		fields["panel_endpoint"] = endpoint
		rep.AddIoc(endpoint)
	}

	// PanelAuth: ingest-key literal pooled near the endpoint in .rodata
	// (Go pools literals of the same size class adjacently, but without NUL
	// separators — candidates are substring-level runs, ranked kmtn- first).
	auth := ""
	if endpoint != "" {
		if off := strings.Index(text, endpoint); off >= 0 {
			lo, hi := off-0x2000, off+len(endpoint)+0x2000
			if lo < 0 {
				lo = 0
			}
			if hi > len(text) {
				hi = len(text)
			}
			for _, m := range keyShapeRe.FindAllString(text[lo:hi], -1) {
				if m == endpoint || strings.Contains(endpoint, m) ||
					strings.Contains(m, "kematian-e2ee") || strings.Contains(m, "kematian.log") ||
					strings.Contains(m, "api/ingest") || tgTokenRe.MatchString(m) {
					continue
				}
				if strings.HasPrefix(m, "kmtn-") && len(m) > 37 {
					m = m[:37] // shipped key shape: kmtn- + 32 hex (pooled-literal tail)
				}
				if strings.HasPrefix(m, "kmtn-") || len(m) >= len(auth) {
					if strings.HasPrefix(m, "kmtn-") || !strings.HasPrefix(auth, "kmtn-") {
						auth = m
					}
				}
			}
		}
	}
	// Template defaults win over pooled garbage: when the CHANGE-ME
	// placeholder is still present the agent is unbuilt.
	switch {
	case strings.Contains(text, "kematian-ingest-key-CHANGE-ME"):
		fields["panel_auth"] = "kematian-ingest-key-CHANGE-ME (default, unbuilt)"
	case strings.Contains(text, "CHANGE-ME"):
		fields["panel_auth"] = "CHANGE-ME (default, unbuilt)"
	case auth == "":
		fields["panel_auth"] = "not found (rodata pooling window)"
	default:
		fields["panel_auth"] = auth
		rep.AddIoc("panel ingest key: " + auth)
		if strings.HasPrefix(auth, "kmtn-") {
			rep.AddIoc("kmtn- ingest key prefix")
		}
	}

	// Telegram fallback (tokens are <id>:<35-char hash>; the greedy rodata
	// regex can append adjacent pooled-literal chars, so the hash is
	// truncated to the canonical 35 characters).
	botTok := ""
	if m := tgTokenRe.FindString(text); m != "" {
		if i := strings.Index(m, ":"); i > 0 && len(m) > i+1 {
			hash := m[i+1:]
			if len(hash) > 35 {
				hash = hash[:35]
			}
			botTok = m[:i+1] + hash
		}
	}
	chatID := ""
	// Chat id: Go materializes boxed string constants as (ptr,len) string
	// headers in read-only sections — recover digit-shaped headers directly
	// (defaultChatID is a 6-15 digit literal). Fallback: whole-binary
	// maximal digit-run sweep with runtime-constant filtering.
	var chatCands []string
	if botTok != "" {
		idPart := botTok[:strings.Index(botTok, ":")]
		chatCands = digitStringHeaders(pe)
		if len(chatCands) == 0 {
			for _, m := range digitRunRe.FindAllString(text, -1) {
				if m == idPart || isDateShaped(m) || goNumericConsts[m] || containsStr(chatCands, m) {
					continue
				}
				chatCands = append(chatCands, m)
			}
		}
		for i := 0; i < len(chatCands); i++ {
			if chatCands[i] == idPart || isDateShaped(chatCands[i]) || goNumericConsts[chatCands[i]] {
				chatCands = append(chatCands[:i], chatCands[i+1:]...)
				i--
			}
		}
		if len(chatCands) > 0 {
			chatID = chatCands[0]
		}
	}
	if strings.Contains(text, "YOUR_BOT_TOKEN_HERE") {
		fields["telegram_bot_token"] = "YOUR_BOT_TOKEN_HERE (placeholder: telegram disabled)"
		fields["telegram_chat_id"] = "YOUR_CHAT_ID_HERE (placeholder)"
	} else if botTok != "" {
		fields["telegram_bot_token"] = botTok
		rep.AddIoc(botTok)
		if chatID != "" {
			fields["telegram_chat_id"] = chatID
			rep.AddIoc(chatID)
			if len(chatCands) > 1 {
				fields["telegram_chat_id"] += fmt.Sprintf(" (first of %d digit-run candidates)", len(chatCands))
			}
		}
	} else {
		fields["telegram_bot_token"] = "not present"
	}

	// Loot markers.
	if strings.Contains(text, "kematian.log") {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "artifact",
			Detail: "agent log 'kematian.log' + loot zip prefix 'kematian_' (20060102_150405 layout)",
		})
	}

	switch {
	case strings.HasPrefix(fields["panel_endpoint"], "http://127.0.0.1:5000/api/ingest (default") &&
		strings.HasPrefix(fields["telegram_bot_token"], "YOUR_BOT_TOKEN_HERE"):
		rep.Variant = "unbuilt_stub"
		rep.ConfigNotes = "template agent: default PanelEndpoint + CHANGE-ME PanelAuth + telegram placeholders intact (builder replaces them by exact text substitution)"
	default:
		rep.Variant = "built_sample"
	}
	rep.Config["fields"] = fields
	fmt.Printf("[KematianC2] identified=true variant=%s fields=%d iocs=%d\n", rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// ------------------------------------------------------------------ source --

func handleSource(data []byte, rep *grabberkit.Report) error {
	text := string(data)
	seen := map[string]bool{}
	score := 0
	var hits []string
	for _, a := range anchors {
		if strings.Contains(text, a.val) && !seen[a.val] {
			seen[a.val] = true
			hits = append(hits, a.val)
			score += a.weight
		}
	}
	// Identification gate: one weight-3 anchor, or two weight-2 anchors.
	w3, w2 := 0, 0
	for _, a := range anchors {
		if seen[a.val] {
			switch a.weight {
			case 3:
				w3++
			case 2:
				w2++
			}
		}
	}
	if w3 == 0 && w2 < 2 {
		fmt.Println("[KematianC2] no Kematian anchors (need w3 or 2x w2); not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[KematianC2] identified source artifact via %s (score %d)\n", strings.Join(hits, ","), score)

	fields := map[string]string{}
	switch {
	case srcEndpointRe.MatchString(text) && strings.Contains(text, "e2eeSalt"):
		// native/recovery/exfil/panel.go — config vector.
		fields["panel_endpoint"] = srcEndpointRe.FindStringSubmatch(text)[1]
		if m := srcAuthRe.FindStringSubmatch(text); m != nil {
			fields["panel_auth"] = m[1]
		}
		if m := srcPubKeyRe.FindStringSubmatch(text); m != nil {
			fields["panel_pubkey"] = m[1]
		}
		if fields["panel_endpoint"] == "http://127.0.0.1:5000/api/ingest" && fields["panel_auth"] == "CHANGE-ME" {
			rep.Variant = "unbuilt_stub"
			rep.ConfigNotes = "template agent source: PanelEndpoint/PanelAuth defaults intact (builder.py / build_final.bat replace them by exact text substitution; the bat's auth pattern mismatches source — documented kit bug)"
		} else {
			rep.Variant = "built_source"
			if fields["panel_endpoint"] != "" {
				rep.AddIoc(fields["panel_endpoint"])
			}
			if fields["panel_auth"] != "" && fields["panel_auth"] != "CHANGE-ME" {
				rep.AddIoc("panel ingest key: " + fields["panel_auth"])
			}
		}
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "agent-config",
			Detail: "panel.go PanelEndpoint/PanelAuth/PanelPubKey literals (E2EE seal: X25519+HKDF+ChaCha20-Poly1305)",
		})
	case srcBotTokRe.MatchString(text) && strings.Contains(text, "kematian.log"):
		// native/cmd/exfil/main.go — telegram fallback config.
		fields["telegram_bot_token"] = srcBotTokRe.FindStringSubmatch(text)[1]
		if m := srcChatIDRe.FindStringSubmatch(text); m != nil {
			fields["telegram_chat_id"] = m[1]
		}
		if fields["telegram_bot_token"] == "YOUR_BOT_TOKEN_HERE" {
			rep.Variant = "unbuilt_stub"
			rep.ConfigNotes = "template agent entry: defaultBotToken/defaultChatID placeholders intact (placeholders disable the telegram fallback)"
		} else {
			rep.Variant = "built_source"
			rep.AddIoc(fields["telegram_bot_token"])
			if fields["telegram_chat_id"] != "" {
				rep.AddIoc(fields["telegram_chat_id"])
			}
		}
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "agent-entry",
			Detail: "cmd/exfil/main.go defaultBotToken/defaultChatID literals (agent entry, kematian.log logging)",
		})
	case envIngestRe.MatchString(text):
		// panel/panel.env — live panel secrets.
		ing := envIngestRe.FindStringSubmatch(text)[1]
		fields["panel_ingest_key"] = ing
		rep.AddIoc("panel ingest key: " + ing)
		if m := envSecretRe.FindStringSubmatch(text); m != nil {
			fields["panel_secret"] = m[1]
		}
		rep.Variant = "panel_env"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "panel",
			Detail: "panel.env live ingest key + session secret (kmtn- prefix = shipped default key)",
		})
		rep.ConfigNotes = "panel-side environment with live secrets"
	case (strings.Contains(text, "PanelEndpoint") || strings.Contains(text, "api/ingest")) &&
		(strings.Contains(text, "defaultBotToken") || strings.Contains(text, "PanelAuth")):
		// builder.py / build_final.bat — the config patch vector.
		rep.Variant = "builder"
		var vec []string
		for _, m := range regexp.MustCompile(`(PanelEndpoint|PanelAuth|PanelPubKey|defaultBotToken|defaultChatID)`).FindAllString(text, -1) {
			if !containsStr(vec, m) {
				vec = append(vec, m)
			}
		}
		fields["config_vector"] = strings.Join(vec, ",")
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "builder",
			Detail: "agent builder: exact-string replacement of " + strings.Join(vec, "/") + " into the Go source before go build",
		})
		rep.ConfigNotes = "builder artifact: patch sites PanelEndpoint/PanelAuth/defaultBotToken/defaultChatID (build_final.bat's PanelAuth pattern mismatches panel.go — documented kit bug)"
	case strings.Contains(text, "kematian-e2ee-salt") && strings.Contains(text, "kematian-e2ee-v1"):
		rep.Variant = "panel"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "panel",
			Detail: "panel E2EE crypto (HKDF salt kematian-e2ee-salt / info kematian-e2ee-v1)",
		})
		rep.ConfigNotes = "panel-side component (no agent config)"
	default:
		rep.Variant = "kit-artifact"
		rep.ConfigNotes = "family artifact without config literals (identification-only)"
	}
	rep.Config["fields"] = fields
	fmt.Printf("[KematianC2] identified=true variant=%s fields=%d iocs=%d\n", rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// digitStringHeaders scans read-only sections for Go string headers
// (ptr, len) whose target bytes are a 6-15 digit run — the compiled
// defaultChatID literal (boxed string constants get static headers in
// .rdata/.rodata; runtime tables with digit strings live in .data).
func digitStringHeaders(pe *grabberkit.PEFile) []string {
	var out []string
	for _, s := range pe.Sections {
		if s.RawPtr == 0 || s.RawSize < 16 {
			continue
		}
		if !strings.Contains(s.Name, "rdata") && !strings.Contains(s.Name, "rodata") {
			continue
		}
		for off := 0; off+16 <= int(s.RawSize); off += 8 {
			ptr := binary.LittleEndian.Uint64(pe.Data[int(s.RawPtr)+off:])
			ln := binary.LittleEndian.Uint64(pe.Data[int(s.RawPtr)+off+8:])
			if ln < 6 || ln > 15 || ptr < pe.ImageBase || ptr-pe.ImageBase > 0xFFFFFFFF {
				continue
			}
			rva := uint32(ptr - pe.ImageBase)
			tgt, ok := pe.RVAToOff(rva)
			if !ok || tgt+int(ln) > len(pe.Data) {
				continue
			}
			seg := pe.Data[tgt : tgt+int(ln)]
			allDigits := true
			for _, c := range seg {
				if c < '0' || c > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				str := string(seg)
				if !containsStr(out, str) {
					out = append(out, str)
				}
			}
		}
	}
	return out
}

// isDateShaped filters yyyymmddhhmmss-style build timestamps.
func isDateShaped(s string) bool {
	if len(s) != 14 || !isDigits(s) {
		return false
	}
	yy := s[:4]
	if yy < "1990" || yy > "2099" {
		return false
	}
	mm := s[4:6]
	if mm < "01" || mm > "12" {
		return false
	}
	return true
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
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
