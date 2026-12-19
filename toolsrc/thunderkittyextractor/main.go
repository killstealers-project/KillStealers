// thunderkittyextractor - static config/IOC extractor for the
// ThunderKitty Go stealer kit (the TaxMachine/EvilBytecode open-source
// lineage, v0.4.5 round).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3). Static
// analysis only - the sample is never executed, interpreted or
// emulated.
//
// Input shapes:
//
//   - the generated Go stub (module path ThunderKitty-Grabber in the
//     pclntab function names): the telebottoken/telechatid build
//     constants (recovered as literal Telegram tokens / chat ids in
//     the Go string tables), the EvilBytecode/GoDefender anti-VM
//     battery, the live EvilBytecode GitHub defender-script delivery
//     URL, the AMSI/ETW patcher, the fake-error MessageBoxW pair, the
//     localhost:6969/yoink dev endpoint, the Defender exclusion drop,
//     DisableTaskMgr and the reagentc factory-reset kill.
//
//   - the Fyne builder binary: the widget labels (Enter Telegram Bot
//     Token / ThunderKitty Builder / Trollware / File Pumper
//     configuration) - reported as the builder component.
//
//   - the Go source form (main_gui.go / utils/*): the embedded stub
//     template and the module surface.
package main

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const version = "1.0.0"
const familyLabel = "ThunderKitty"

var (
	tgTokenRe = regexp.MustCompile(`\b\d{8,10}:AA[A-Za-z0-9_-]{30,40}\b`)
	tgChatRe  = regexp.MustCompile(`^-?\d{6,15}$`)
	goVerRe   = regexp.MustCompile(`go1\.\d+(\.\d+)?`)
)

func a(name string) []byte { return anchor(name) }

func has(data []byte, name string) bool {
	return bytes.Contains(data, a(name))
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[ThunderKitty] usage: thunderkittyextractor <sample-path>")
		os.Exit(2)
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ThunderKitty] %v\n", err)
		os.Exit(1)
	}
	rep := grabberkit.NewReport(familyLabel, version, os.Args[1], data)
	fmt.Printf("[ThunderKitty] analyzing %s (%d bytes)\n", os.Args[1], len(data))

	if len(data) > 192<<20 {
		rep.Notes = "input exceeds the 192 MB anchor-scan ceiling; identified:false"
		_ = rep.EmitChecked()
		os.Exit(0)
	}

	if len(data) > 1 && data[0] == 'M' && data[1] == 'Z' {
		runPE(data, rep)
	} else {
		runSource(data, rep)
	}
	if err := rep.EmitChecked(); err != nil {
		fmt.Fprintf(os.Stderr, "[ThunderKitty] %v\n", err)
		os.Exit(1)
	}
}

func runPE(data []byte, rep *grabberkit.Report) {
	if !has(data, "tk_module") {
		// garble -literals=false keeps string literals; the module
		// path survives only in the symbol table. The support battery
		// alone never identifies.
		score := 0
		for _, n := range []string{"tk_fake_t", "tk_fake_x", "tk_defender",
			"tk_yoink_ep", "tk_amsi", "tk_etw", "tk_reagentc", "tk_godefender"} {
			if has(data, n) {
				score++
			}
		}
		if score < 4 {
			rep.Notes = "no ThunderKitty module-path identity; not this family"
			return
		}
		rep.Identified = true
		rep.Variant = "stub-strings-only"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "identity", Detail: "ThunderKitty literal battery without the module path (garble or strip suspect)"})
	} else {
		rep.Identified = true
		rep.Variant = "stub"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "module", Detail: "ThunderKitty-Grabber Go module (pclntab function names)"})
		if has(data, "tk_grab") {
			rep.Components = append(rep.Components, grabberkit.Comp{Type: "grabber", Detail: "browsers.ThunderKittyGrab"})
		}
		if has(data, "tk_antidbg") {
			rep.Components = append(rep.Components,
				grabberkit.Comp{Type: "anti_vm", Detail: "AntiDebugVMAnalysis.ThunderKitty (GoDefender battery incl. TriageDetection)"})
		}
	}

	// builder identity?
	builderScore := 0
	for _, n := range []string{"tk_builder_title", "tk_cfg_label", "tk_troll_label",
		"tk_pumper_label", "tk_token_ph", "tk_chat_ph"} {
		if has(data, n) {
			builderScore++
		}
	}
	if builderScore >= 4 {
		rep.Variant = "builder"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "builder", Detail: "Fyne builder GUI (ThunderKitty Builder window, Grabber/Trollware/File Pumper tabs)"})
		rep.ConfigNotes = "this is the builder: the token/chat-id entries are UI placeholders, not compiled stub credentials"
	}

	// ---- config: the stamp-in constants + literal tokens ----
	cfg := map[string]any{}
	if has(data, "tk_bottoken") || has(data, "tk_chatid") {
		cfg["builder_constants"] = "telebottoken / telechatid (the builder-stamped stub constants)"
	}
	// Go string-table scan for live values
	seen := map[string]bool{}
	for _, s := range grabberkit.ASCIIStrings(data, 6) {
		for _, m := range tgTokenRe.FindAllString(s, 4) {
			if !seen[m] {
				seen[m] = true
				rep.Iocs.TelegramTokens = append(rep.Iocs.TelegramTokens, m)
			}
		}
		if tgChatRe.MatchString(s) && !seen[s] && (has(data, "tk_chatid") || strings.HasPrefix(s, "-")) {
			if len(s) >= 7 {
				seen[s] = true
				rep.Iocs.TelegramChats = append(rep.Iocs.TelegramChats, s)
			}
		}
	}

	// ---- component anchors ----
	for _, pair := range [][2]string{
		{"defender_delivery", "tk_defender"},
		{"amsi_etw_patch", "tk_amsi"},
		{"dev_endpoint", "tk_yoink"},
		{"exclusion_drop", "tk_mppref"},
		{"taskmgr_kill", "tk_taskmgr"},
		{"factory_reset_kill", "tk_reagentc"},
		{"fake_error", "tk_fake_t"},
		{"telegram_send", "tk_senddoc"},
		{"godefender", "tk_godefender"},
	} {
		if has(data, pair[1]) {
			rep.Components = append(rep.Components, grabberkit.Comp{Type: pair[0], Detail: string(a(pair[1]))})
		}
	}
	if off := grabberkit.FindASCII(data, string(a("tk_defender"))); len(off) > 0 && !seen["defender"] {
		rep.AddIoc(string(a("tk_defender")))
		seen["defender"] = true
	}
	if has(data, "tk_yoink") {
		rep.AddIoc(string(a("tk_yoink")))
	}

	// ---- Go build info ----
	if v := goVerRe.FindString(string(data)); v != "" {
		cfg["go_version"] = v
	}
	if off := grabberkit.FindASCII(data, string(a("tk_go_buildid"))); len(off) > 0 {
		start := off[0] + len(a("tk_go_buildid"))
		end := start
		for end < len(data) && data[end] != '"' && end < start+256 {
			end++
		}
		if end > start {
			cfg["go_build_id"] = string(data[start:end])
		}
	}
	if len(cfg) > 0 {
		rep.Config = cfg
	}
	if _, ok := cfg["go_version"]; !ok && len(cfg) == 0 {
		rep.ConfigNotes = "Go string-table constants recovered; see iocs/components"
	}
}

func runSource(data []byte, rep *grabberkit.Report) {
	// source forms are text; compiled binaries (ELF, other non-MZ
	// formats) are not source material - reject before scoring so a
	// compiled extractor/kit binary can never identify as source.
	if !grabberkit.IsMostlyPrintable(data) {
		rep.Notes = "non-PE binary input is not a source form; not this family"
		return
	}
	score := 0
	for _, n := range []string{"tk_module", "tk_builder_title", "tk_cfg_label",
		"tk_troll_label", "tk_pumper_label", "tk_token_ph", "tk_chat_ph",
		"tk_grab", "tk_importreq", "tk_setcreds", "tk_pump", "tk_defender"} {
		if has(data, n) {
			score++
		}
	}
	if score < 3 {
		rep.Notes = "no ThunderKitty source identity; not this family"
		return
	}
	rep.Identified = true
	rep.Variant = "source"
	rep.Components = append(rep.Components,
		grabberkit.Comp{Type: "source", Detail: fmt.Sprintf("ThunderKitty Go source (%d anchors)", score)})
	if bytes.Contains(data, a("tk_grab")) {
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "stub_template", Detail: "the builder's embedded stub template (telebottoken/telechatid stamp-in)"})
	}
	for _, m := range tgTokenRe.FindAllString(string(data), 8) {
		rep.AddIoc(m)
	}
	if has(data, "tk_defender") {
		rep.AddIoc(string(a("tk_defender")))
	}
	rep.ConfigNotes = "source form: the telegram credentials exist as template placeholders until the builder stamps them"
}
