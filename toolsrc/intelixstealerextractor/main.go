// IntelixStealerExtractor — KillStealers family extractor for the Intelix
// stealer kit (by t.me/junk_code; Stealerv37-derived; two UTF-16 #US
// placeholder archetype).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = sample
// path, [IntelixStealer] progress lines, IntelixStealer_extractor_output.json
// + KSEXTRACT:JSONFILE marker, exit 0 unless operationally broken.
//
// Config storage (from the v0.3 analysis, work/analysis/intelix-stealer):
// the stub's whole operator config is TWO UTF-16LE placeholder strings in
// the #US heap — 'TOKENNNNNNNNNNNN' (telegram bot token, file offset
// 0x3991c in the shipped stub) and 'IDDDDDDDDDDD' (I+13xD, chat id, file
// offset 0x3993e). The dnlib builder locates the two ldstr operands, patches
// them and writes plikan.exe. No crypto on the config. The builder exe
// carries the same two placeholder strings as its dnlib search strings plus
// the title 'intelix builder by t.me/junk_code'.
//
// (Task note: the dispatch line mentioned a 'LOLREPLACEMETOO' chat-id
// placeholder; that literal is absent from both the corpus and the analysis
// — the byte-verified chat-id placeholder is IDDDDDDDDDDD, used here.)
//
// Identification only via family-specific markers: CvMega / Intelix.Targets
// namespaces (#Strings, survive into any shipped build), the placeholder
// strings (wide), 'intelix builder by t.me/junk_code' (builder title), full
// 't.me/junk_code'. The Stealerv37 lineage token and the generic
// api.telegram.org constant are weight-1 supporting markers only.
//
// Static byte-level parsing only; the sample is never executed.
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
	familyLabel = "IntelixStealer"
)

const (
	phToken  = "TOKENNNNNNNNNNNN"
	phChatID = "IDDDDDDDDDDD"
	builderTitle = "intelix builder by t.me/junk_code"
	actorHandle = "t.me/junk_code"
)

var (
	tgTokenRe = regexp.MustCompile(`^\d{8,10}:[A-Za-z0-9_\-]{33,40}$`)
	chatIDRe  = regexp.MustCompile(`^-?\d{8,13}$`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[IntelixStealer] usage: intelixstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[IntelixStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[IntelixStealer] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[IntelixStealer] not a PE file; not this family")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[IntelixStealer] %v\n", err)
		return rep.EmitChecked()
	}
	if !pe.IsDotNet() {
		fmt.Println("[IntelixStealer] not a .NET assembly; not this family")
		return rep.EmitChecked()
	}
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		fmt.Printf("[IntelixStealer] %v\n", err)
		return rep.EmitChecked()
	}

	// ---- identification (family markers per anchors.json) ----
	us, hasUS := meta.Stream("#US")
	usStrings := grabberkit.DualWalkUS(us)
	usHas := func(sub string) bool {
		for _, s := range usStrings {
			if strings.Contains(s.Text, sub) {
				return true
			}
		}
		return false
	}
	score := 0
	var found []string
	add := func(w int, name string) {
		score += w
		found = append(found, name)
	}
	if meta.StringsHeapSubstring("CvMega") {
		add(3, "CvMega")
	}
	if meta.StringsHeapSubstring("Intelix.Targets") {
		add(3, "Intelix.Targets")
	}
	if hasUS && usHas(phToken) {
		add(3, phToken+" (wide #US)")
	}
	if hasUS && usHas(phChatID) {
		add(3, phChatID+" (wide #US)")
	}
	isBuilder := false
	if hasUS && usHas(builderTitle) {
		add(3, builderTitle)
		isBuilder = true
	}
	if hasUS && usHas(actorHandle) {
		add(2, actorHandle)
	}
	if meta.StringsHeapSubstring("Stealerv37") || (hasUS && usHas("Stealerv37")) {
		add(1, "Stealerv37 (lineage)")
	}
	if hasUS && usHas("telegram_error.log") {
		add(1, "telegram_error.log")
	}
	if score < 3 {
		fmt.Printf("[IntelixStealer] marker score %d < 3; not this family\n", score)
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[IntelixStealer] identified via markers: %v (score=%d)\n", found, score)

	fields := map[string]string{}
	if isBuilder {
		rep.Variant = "builder"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "builder", Detail: "Intelix builder (dnlib ModuleDefMD ldstr patcher; UI 'intelix builder by t.me/junk_code'; default output plikan.exe)"})
		rep.AddIoc(actorHandle)
		for _, s := range usStrings {
			if strings.Contains(s.Text, "plikan.exe") {
				fields["build_output"] = "plikan.exe"
			}
		}
		if hasUS && usHas(phToken) && usHas(phChatID) {
			fields["tg_token"] = phToken + " (dnlib search string)"
			fields["tg_chatid"] = phChatID + " (dnlib search string)"
		}
		rep.Config["fields"] = fields
		rep.ConfigNotes = "builder artifact: patches the stub's TOKENNNNNNNNNNNN/IDDDDDDDDDDD ldstr placeholders with operator values"
		fmt.Printf("[IntelixStealer] builder artifact; iocs=%d\n", countIocs(rep.Iocs))
		return rep.EmitChecked()
	}

	// ---- stub / built sample ----
	rep.Components = append(rep.Components,
		grabberkit.Comp{Type: "stub", Detail: "Intelix stub (CvMega.Program SendToTelegram, Intelix.Targets.* namespaces, Stealerv37-derived core)"})

	if hasUS && usHas(phToken) {
		// unpatched template: placeholders intact
		fields["tg_token"] = phToken
		if hasUS && usHas(phChatID) {
			fields["tg_chatid"] = phChatID
		}
		rep.Variant = "unbuilt_stub"
		rep.ConfigNotes = "unpatched template stub: the two #US placeholders (TOKENNNNNNNNNNNN / IDDDDDDDDDDD) are intact; the dnlib builder replaces them with the operator token + chat id"
	} else {
		// built sample: token in place of the TOKENNNNNNNNNNNN ldstr
		tokenOff := -1
		for i, s := range usStrings {
			t := strings.TrimSpace(s.Text)
			if tgTokenRe.MatchString(t) {
				fields["tg_token"] = t
				tokenOff = i
				fmt.Printf("[IntelixStealer] live bot token = %q\n", trunc(t, 50))
				break
			}
		}
		if tokenOff >= 0 {
			base := usStrings[tokenOff].Off
			for _, s := range usStrings {
				t := strings.TrimSpace(s.Text)
				if chatIDRe.MatchString(t) && abs(s.Off-base) <= 0x100 {
					if fields["tg_chatid"] == "" {
						fields["tg_chatid"] = t
						fmt.Printf("[IntelixStealer] chat id near token = %q\n", t)
					}
				}
			}
		} else {
			// last resort: wide whole-image scan for the token shape
			for _, s := range grabberkit.WideStrings(data, 30) {
				if tgTokenRe.MatchString(strings.TrimSpace(s)) {
					fields["tg_token"] = strings.TrimSpace(s)
					fmt.Printf("[IntelixStealer] wide-scan token = %q\n", trunc(s, 50))
					break
				}
			}
		}
		if fields["tg_token"] != "" {
			rep.Variant = "built_sample"
			rep.ConfigNotes = "operator token recovered from the patched #US slot (chat id is the digit ldstr within +/-0x100 bytes)"
		} else {
			rep.Variant = "stub"
			rep.ConfigNotes = "identified stub without recoverable token (heavily modified build)"
		}
	}
	if v, ok := fields["tg_token"]; ok && !strings.HasPrefix(v, phToken) {
		rep.AddIoc(v)
	}
	if v, ok := fields["tg_chatid"]; ok && chatIDRe.MatchString(v) && !strings.HasPrefix(v, phChatID) {
		rep.AddIoc(v)
	}
	if hasUS && usHas(actorHandle) {
		rep.AddIoc(actorHandle)
	}
	rep.Config["fields"] = fields
	fmt.Printf("[IntelixStealer] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
	return rep.EmitChecked()
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
