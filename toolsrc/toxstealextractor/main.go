// ToxStealExtractor — KillStealers family extractor for the ToxSteal
// standalone kit ("Toxi stealer Payload Builder", developer @tcixt) — a
// batch builder wrapping the Intelix/CvMega "Stealerv37" C# payload.
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [ToxSteal] progress lines;
//	ToxSteal_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/toxsteal):
// compile-time C# string constants in CvMega/Plugin.cs Main() —
// `string botToken = "ur token"; string chatId = "1781548144";` — baked by
// the builder into the payload, so in the shipped built exe the operator
// values sit as UTF-16LE literals in the #US user-string heap, immediately
// before the '--run-once' / 'crashreport.txt' cluster (verified on the
// shipped Builds/Stealerv37.exe: token @999458, chatId @999494). The
// builder itself carries its state in builder_config.json with the
// BOT_TOKEN_PLACEHOLDER_DO_NOT_CHANGE_THIS_STRING_12345 placeholder set.
// Config = plaintext literals; no crypto on config.
//
// Identification uses ONLY family-specific markers per anchors.json:
// the wide 'tcixt' developer handle (w3, zero hits across the corpus incl.
// the Intelix parent kit) and the builder placeholder strings (w3). The
// CvMega / Stealerv37 / crashreport.txt / --run-once markers are SHARED
// with the Intelix lineage — they are reported as lineage components but
// NEVER used for identification (documented lineage overlap: Intelix).
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "ToxSteal"
)

var (
	tgTokenRe = regexp.MustCompile(`\d{8,10}:[A-Za-z0-9_-]{30,}`)
	tgChatRe  = regexp.MustCompile(`-100\d{6,10}`)
	tgChat2Re = regexp.MustCompile(`^-?\d{8,12}$`)
	devHandle = "@tcixt"
)

// builder placeholder set (builder_config.json / build_payload.bat)
var builderPlaceholders = []string{
	"BOT_TOKEN_PLACEHOLDER_DO_NOT_CHANGE_THIS_STRING_12345",
	"CHAT_ID_PLACEHOLDER_DO_NOT_CHANGE_THIS_STRING_67890",
	"WEBHOOK_URL_PLACEHOLDER_DO_NOT_CHANGE_THIS_STRING_ABCDE",
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[ToxSteal] usage: toxstealextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[ToxSteal] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[ToxSteal] analyzing %s (%d bytes)\n", path, len(data))

	// ---- identification gate (family-specific only) ------------------------
	hasDevHandle := len(grabberkit.FindWide(data, "tcixt")) > 0
	var phHits []string
	for _, p := range builderPlaceholders {
		if strings.Contains(string(data), p) {
			phHits = append(phHits, p)
		}
	}
	if !hasDevHandle && len(phHits) == 0 {
		fmt.Println("[ToxSteal] no ToxSteal markers (tcixt handle / builder placeholders); not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	if hasDevHandle {
		rep.AddIoc(devHandle)
	}

	fields := map[string]string{}
	if len(phHits) > 0 {
		// ---- builder-side artifact (builder_config.json / build_payload.bat) --
		rep.Variant = "builder_state"
		for _, p := range phHits {
			fields[strings.ToLower(strings.SplitN(p, "_PLACEHOLDER", 2)[0])] = p
		}
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "builder",
			Detail: "ToxSteal batch builder (build_payload.bat + builder_config.json): dotnet/msbuild compile of New/aoStealerv35_c6.sln, replaces the placeholder set with the operator's Telegram token/chat or Discord webhook",
		})
		rep.ConfigNotes = "builder artifact with intact placeholder set — operator values not yet baked"
	}

	// ---- .NET payload path ---------------------------------------------------
	if len(data) > 1 && data[0] == 'M' && data[1] == 'Z' {
		if pe, err := grabberkit.NewPEFile(data); err == nil && pe.IsDotNet() {
			if meta, err := grabberkit.CLIMetadata(pe); err == nil {
				if us, ok := meta.Stream("#US"); ok {
					strs := grabberkit.DualWalkUS(us)
					fmt.Printf("[ToxSteal] #US heap: %d user strings\n", len(strs))
					token, chat := extractTokenChat(strs)
					if token != "" {
						fields["bottoken"] = token
						rep.AddIoc(token)
					}
					if chat != "" {
						fields["chatid"] = chat
						rep.AddIoc(chat)
					}
					webhook := findWebhook(strs)
					if webhook != "" {
						fields["webhook"] = webhook
						rep.AddIoc(webhook)
					}
					if token != "" || chat != "" {
						if rep.Variant == "" {
							rep.Variant = "built_sample"
						}
						rep.ConfigNotes = "compile-time constants from Plugin.cs Main() recovered from the #US heap as the literals adjacent to the --run-once/crashreport.txt cluster"
					}
					// lineage markers (SHARED with the Intelix line — components only)
					lineage := 0
					for _, s := range strs {
						if s.Text == "crashreport.txt" || s.Text == "--run-once" {
							lineage++
						}
					}
					if lineage > 0 || strings.Contains(string(data), "CvMega") {
						rep.Components = append(rep.Components, grabberkit.Comp{
							Type:   "lineage",
							Detail: "Intelix/CvMega Stealerv37 lineage markers present (shared with the parent kit; not used for identification)",
						})
					}
					if len(grabberkit.FindWide(data, "https://api.telegram.org/bot")) > 0 {
						rep.Components = append(rep.Components, grabberkit.Comp{
							Type:   "exfil",
							Detail: "Telegram sendDocument exfil (zip upload with caption)",
						})
					}
				}
			}
		}
	}
	rep.Config["fields"] = fields

	fmt.Printf("[ToxSteal] identified=true variant=%s token=%s chat=%s\n",
		rep.Variant, clip(fields["bottoken"], 22), clip(fields["chatid"], 14))
	return rep.EmitChecked()
}

// extractTokenChat recovers the bot token and chat id per the analysis:
// the two literals adjacent (immediately before) the '--run-once' /
// 'crashreport.txt' cluster, with pattern fallbacks for shifted layouts.
func extractTokenChat(strs []grabberkit.USString) (token, chat string) {
	runOnce := -1
	for i, s := range strs {
		if s.Text == "--run-once" || s.Text == "crashreport.txt" {
			runOnce = i
			break
		}
	}
	// adjacency: [token, chat, --run-once, crashreport.txt]
	if runOnce >= 2 {
		candTok := strs[runOnce-2].Text
		candChat := strs[runOnce-1].Text
		if isTokenLike(candTok) && isChatLike(candChat) {
			return candTok, candChat
		}
	}
	// pattern fallback over all entries
	for _, s := range strs {
		if token == "" {
			if grabberkit.IsTelegramToken(s.Text) {
				token = s.Text
			} else if m := tgTokenRe.FindString(s.Text); m != "" {
				token = m
			}
		}
		if chat == "" {
			if grabberkit.IsTelegramChatID(s.Text) {
				chat = s.Text
			} else if m := tgChatRe.FindString(s.Text); m != "" {
				chat = m
			}
		}
	}
	return token, chat
}

func findWebhook(strs []grabberkit.USString) string {
	for _, s := range strs {
		if grabberkit.IsDiscordWebhook(s.Text) {
			return s.Text
		}
	}
	return ""
}

func isTokenLike(s string) bool {
	if s == "" {
		return false
	}
	if grabberkit.IsTelegramToken(s) {
		return true
	}
	// as-shipped truncated token (17 chars in the analysis' example)
	m := tgTokenRe.FindString(s)
	return m != "" && len(s) <= 48
}

func isChatLike(s string) bool {
	return s != "" && tgChat2Re.MatchString(s)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
