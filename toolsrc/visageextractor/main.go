// VisageExtractor — KillStealers family extractor for the Visage Stealer
// kit ("Stealer by @visage24wr"; Go stub + PyQt6 builder).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [Visage] progress lines;
//      Visage_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/visage):
// NO config crypto — the builder (gui.py build_go_script L254-346)
// text-replaces the operator values straight into go_client/main.go:
//
//      "YOUR_TELEGRAM_BOT_TOKEN_PLACEHOLDER" -> operator Bot Token
//      "YOUR_TELEGRAM_CHAT_ID_PLACEHOLDER"   -> operator Chat ID
//
// A compiled client.exe (go build -ldflags "-s -w -H=windowsgui") carries
// them as plain UTF-8 Go string literals in .rodata next to the fixed
// constants TELEGRAM_API_BASE_URL="https://api.telegram.org/bot" and
// MUTEX_NAME="Global\FuckRAT_Client_Default_Mutex_Placeholder452".
//
// Identification anchors (anchors.json): FuckRAT_Client_Default_Mutex_
// Placeholder452 / @visage24wr.zip / "made by @visage24wr" /
// "Stealer by @visage24wr" (all w3, 0 FP across 6 other corpora),
// discord.gg/un1x / "USB Audio Driver.exe" / "Service Host.exe" /
// CoreMonitorTask / telegram_extract_temp_ / SystemWatcher (w2).
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "Visage"
)

type anchor struct {
	val    string
	weight int
}

var anchors = []anchor{
	{"FuckRAT_Client_Default_Mutex_Placeholder452", 3}, // MUTEX_NAME in every shipped client.exe
	{"@visage24wr.zip", 3},                              // combined exfil archive name
	{"made by @visage24wr", 3},                          // TG sendDocument caption footer
	{"Stealer by @visage24wr", 3},                       // builder GUI title
	{"discord.gg/un1x", 2},                              // seller community
	{"USB Audio Driver.exe", 2},                         // persistence payload name (settings.ServerFile)
	{"Service Host.exe", 2},                              // watchdog name
	{"CoreMonitorTask", 2},                               // schtasks task name
	{"telegram_extract_temp_", 2},                       // temp dir prefix
	{"SystemWatcher", 2},                                 // AppInstanceName
	{"YOUR_TELEGRAM_BOT_TOKEN_PLACEHOLDER", 2},         // builder-side placeholder
}

var (
	tgTokenRe = regexp.MustCompile(`[0-9]{8,10}:[A-Za-z0-9_-]{35}`)
	tgChatRe  = regexp.MustCompile(`^-?[0-9]{6,15}$`)
	// go source const declarations (main.go L26-30)
	goConstRe = map[string]*regexp.Regexp{
		"TELEGRAM_BOT_TOKEN":    regexp.MustCompile(`TELEGRAM_BOT_TOKEN\s*=\s*"([^"]*)"`),
		"TELEGRAM_CHAT_ID":     regexp.MustCompile(`TELEGRAM_CHAT_ID\s*=\s*"([^"]*)"`),
		"TELEGRAM_API_BASE_URL": regexp.MustCompile(`TELEGRAM_API_BASE_URL\s*=\s*"([^"]*)"`),
		"MUTEX_NAME":           regexp.MustCompile(`MUTEX_NAME\s*(?:string\s*)?=\s*"([^"]*)"`),
	}
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Visage] usage: visageextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Visage] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[Visage] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		return handlePE(data, rep)
	}
	return handleSource(data, rep)
}

// ------------------------------------------------------------- identify ----

func scoreAnchors(data []byte) (int, []string) {
	score := 0
	var hits []string
	for _, a := range anchors {
		if bytes.Contains(data, []byte(a.val)) {
			hits = append(hits, a.val)
			score += a.weight
		}
	}
	return score, hits
}

// identified: any w3 OR two w2 (per the anchors.json FP table).
func identified(hits []string) bool {
	w3, w2 := 0, 0
	for _, a := range anchors {
		for _, h := range hits {
			if h == a.val {
				if a.weight >= 3 {
					w3++
				} else {
					w2++
				}
			}
		}
	}
	return w3 >= 1 || w2 >= 2
}

// ------------------------------------------------------------------- PE ----

// handlePE covers a compiled client.exe (Go, symbols stripped): plain
// UTF-8 Go string literals in .rodata — mutex/brand anchors + the Telegram
// bot-token regex + chat-id literal.
func handlePE(data []byte, rep *grabberkit.Report) error {
	score, hits := scoreAnchors(data)
	if !identified(hits) {
		fmt.Println("[Visage] no Visage anchors in the PE; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[Visage] identified client.exe via %s (score %d)\n", strings.Join(hits, ","), score)
	rep.Variant = "built_sample"
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "client",
		Detail: "Visage Go stub (telegram/discord/steam harvesting, watchdog persistence, RunPE)"})

	fields := map[string]string{}

	// Telegram bot token: Go rodata plaintext, regex per analysis §5.
	strs := grabberkit.ASCIIStrings(data, 6)
	for _, s := range strs {
		if m := tgTokenRe.FindString(s); m != "" {
			fields["telegram_bot_token"] = m
			rep.AddIoc(m)
			break
		}
	}
	// Telegram chat id: numeric literal of the right shape (raw-byte scan
	// with digit boundaries — Go packs string consts contiguously, so the
	// literal may sit inside a larger rodata run).
	if _, ok := fields["telegram_bot_token"]; ok {
		if c := chatIDNear(data, fields["telegram_bot_token"]); c != "" {
			fields["telegram_chat_id"] = c
			rep.AddIoc(c)
		}
	}
	// Fixed constants.
	if bytes.Contains(data, []byte("https://api.telegram.org/bot")) {
		fields["telegram_api_base_url"] = "https://api.telegram.org/bot"
	}
	if i := bytes.Index(data, []byte("Global\\FuckRAT_Client_Default_Mutex_Placeholder452")); i >= 0 {
		fields["mutex"] = "Global\\FuckRAT_Client_Default_Mutex_Placeholder452"
	}
	if bytes.Contains(data, []byte("YOUR_TELEGRAM_BOT_TOKEN_PLACEHOLDER")) {
		rep.Variant = "unbuilt_stub"
		fields["telegram_bot_token"] = "YOUR_TELEGRAM_BOT_TOKEN_PLACEHOLDER"
		fields["telegram_chat_id"] = "YOUR_TELEGRAM_CHAT_ID_PLACEHOLDER"
		rep.ConfigNotes = "unbuilt kit: builder placeholders intact (gui.py replaces them at build)"
	}
	persistenceComponents(data, rep)
	if fields["telegram_bot_token"] == "" {
		rep.ConfigNotes = strings.TrimPrefix(rep.ConfigNotes+"; no Telegram bot-token literal found (regex [0-9]{8,10}:[A-Za-z0-9_-]{35})", "; ")
	}
	rep.Config["fields"] = fields
	fmt.Printf("[Visage] identified=true variant=%s fields=%d iocs=%d\n", rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

func persistenceComponents(data []byte, rep *grabberkit.Report) {
	if bytes.Contains(data, []byte("USB Audio Driver.exe")) {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "persistence",
			Detail: "'USB Audio Driver.exe' dropped into 14 app dirs (settings.ServerFile)"})
	}
	if bytes.Contains(data, []byte("Service Host.exe")) {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "watchdog",
			Detail: "'Service Host.exe' watchdog process (settings.WatchDogFile)"})
	}
	if bytes.Contains(data, []byte("CoreMonitorTask")) {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "persistence",
			Detail: "schtasks task 'CoreMonitorTask' (every 1 min)"})
	}
	if bytes.Contains(data, []byte("@visage24wr.zip")) {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "exfil",
			Detail: "combined exfil archive '@visage24wr.zip' sent via sendDocument with 'made by @visage24wr' caption"})
	}
}


// chatIDCandidates finds standalone Telegram chat-id literals in raw
// bytes: -?[0-9]{6,15} with non-alnum boundaries, not inside the bot-token
// match (Go packs string consts contiguously in .rodata).
func chatIDCandidates(data []byte, token string) [][2]int { // [2]int = {offset, end}
	var out [][2]int
	lo := 0
	for lo < len(data) {
		i := lo
		for i < len(data) && (data[i] < '0' || data[i] > '9') && data[i] != '-' {
			i++
		}
		if i >= len(data) {
			break
		}
		j := i
		if data[j] == '-' {
			j++
		}
		for j < len(data) && data[j] >= '0' && data[j] <= '9' {
			j++
		}
		n := j - i
		if n >= 6 && n <= 16 {
			okBefore := i == 0 || !isAlnum(data[i-1])
			okAfter := j == len(data) || !isAlnum(data[j])
			inToken := false
			if token != "" {
				s := i - len(token) - 2
				e := j + len(token) + 2
				if s < 0 {
					s = 0
				}
				if e > len(data) {
					e = len(data)
				}
				inToken = bytes.Contains(data[s:e], []byte(token))
			}
			if okBefore && okAfter && !inToken {
				out = append(out, [2]int{i, j})
			}
		}
		lo = j
	}
	return out
}

// chatIDNear picks the chat-id candidate closest to the bot-token literal
// in .rodata (the consts of one Go package cluster together), falling back
// to the first candidate.
func chatIDNear(data []byte, token string) string {
	cands := chatIDCandidates(data, token)
	if len(cands) == 0 {
		return ""
	}
	tokOff := bytes.Index(data, []byte(token))
	if tokOff < 0 {
		return string(data[cands[0][0]:cands[0][1]])
	}
	best := cands[0]
	bestDist := absDist(tokOff, cands[0][0])
	for _, c := range cands {
		if d := absDist(tokOff, c[0]); d < bestDist {
			bestDist = d
			best = c
		}
	}
	if bestDist > 8192 {
		// Go's linker merges string literals into shared blobs, so the
		// chat-id const may not sit next to the token; distant matches are
		// flagged as candidates (Go runtime tables also carry digit runs).
		return string(data[best[0]:best[1]]) + " (candidate; heuristic)"
	}
	return string(data[best[0]:best[1]])
}

func absDist(a, b int) int {
	if a > b {
		return a - b
	}
	return b - a
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}


// ---------------------------------------------------------------- source --

// handleSource covers the kit sources: go_client/main.go (config consts),
// gui.py (builder with placeholders) and the other Go module files.
func handleSource(data []byte, rep *grabberkit.Report) error {
	text := string(data)
	score, hits := scoreAnchors(data)
	if !identified(hits) {
		fmt.Printf("[Visage] anchors insufficient (score %d); not this family\n", score)
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[Visage] identified source via %s (score %d)\n", strings.Join(hits, ","), score)

	fields := map[string]string{}
	switch {
	case strings.Contains(text, "YOUR_TELEGRAM_BOT_TOKEN_PLACEHOLDER") || strings.Contains(text, "Stealer by @visage24wr"):
		rep.Variant = "builder"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "builder",
			Detail: "PyQt6 builder GUI (build_go_script replaces TELEGRAM placeholders, rewrites go.mod, go build -ldflags -s -w -H=windowsgui)"})
		fields["placeholder_bot_token"] = "YOUR_TELEGRAM_BOT_TOKEN_PLACEHOLDER"
		fields["placeholder_chat_id"] = "YOUR_TELEGRAM_CHAT_ID_PLACEHOLDER"
		rep.ConfigNotes = "builder-side source (operator bot token/chat id injected at build; no crypto anywhere)"
	case strings.Contains(text, "TELEGRAM_BOT_TOKEN"):
		// main.go config const block.
		for name, re := range goConstRe {
			if m := re.FindStringSubmatch(text); m != nil {
				fields[strings.ToLower(name)] = m[1]
			}
		}
		if v, ok := fields["telegram_bot_token"]; ok {
			switch {
			case v == "YOUR_TELEGRAM_BOT_TOKEN_PLACEHOLDER" || v == "":
				rep.Variant = "unbuilt_stub"
				rep.ConfigNotes = "pristine kit: YOUR_TELEGRAM_*_PLACEHOLDER tokens intact (gui.py L282-283 substitutes them)"
			case grabberkit.IsTelegramToken(v):
				rep.Variant = "built_sample"
				rep.AddIoc(v)
				if c, ok := fields["telegram_chat_id"]; ok && grabberkit.IsTelegramChatID(c) {
					rep.AddIoc(c)
				}
			default:
				// corpus snapshot: post-replacement test values ("1"/"1").
				rep.Variant = "built_sample"
				rep.ConfigNotes = fmt.Sprintf("post-replacement snapshot: TELEGRAM_BOT_TOKEN=%q is a test value, not a live token (corpus main.go holds 1/1 per analysis §5)", v)
			}
		}
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "stub",
			Detail: "Visage Go client main.go (TELEGRAM_* consts + MUTEX_NAME; builder text-replaces the placeholders)"})
		persistenceComponents(data, rep)
	default:
		rep.Variant = "builder"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "go-module",
			Detail: "Visage go_client module source (persistence/telegram/discord/steam/memory_exec/uacbypass)"})
		persistenceComponents(data, rep)
		rep.ConfigNotes = "kit-side Go module source (no operator config)"
	}
	if strings.Contains(text, "discord.gg/un1x") {
		rep.AddIoc("discord.gg/un1x")
	}
	if strings.Contains(text, "made by @visage24wr") || strings.Contains(text, "@visage24wr.zip") {
		rep.AddIoc("actor handle @visage24wr (Telegram t.me/visage24wr)")
	}
	rep.Config["fields"] = fields
	fmt.Printf("[Visage] identified=true variant=%s fields=%d iocs=%d\n", rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
