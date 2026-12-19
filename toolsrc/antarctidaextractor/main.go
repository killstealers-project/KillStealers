// AntarctidaExtractor — KillStealers family extractor for the Antarctida
// Stealer kit (.NET Framework stub, #US-heap placeholder archetype).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [Antarctida] progress lines;
//	Antarctida_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/antarctida):
// the static class AntarctidaStub.Config holds one string per feature in
// the #US user-string heap. The unbuilt stub ships %Token% placeholders
// (%BotToken% %ChatID% %Mutex% ... 27 fields); the builder substitutes
// UTF-16LE values in place. The extractor walks the #US heap in both
// serializations (csc flag-byte layout and the dnlib-processed no-flag
// layout) and reports placeholders or the built values + IOCs.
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
	familyLabel = "Antarctida"
)

var placeholderRe = regexp.MustCompile(`^%[A-Za-z0-9_]+%$`)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Antarctida] usage: antarctidaextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Antarctida] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[Antarctida] analyzing %s (%d bytes)\n", path, len(data))

	isPE := len(data) > 2 && data[0] == 'M' && data[1] == 'Z'
	if !isPE {
		fmt.Println("[Antarctida] not a PE file; nothing to do")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[Antarctida] %v\n", err)
		return rep.EmitChecked()
	}
	if !pe.IsDotNet() {
		fmt.Println("[Antarctida] not a .NET assembly")
		return rep.EmitChecked()
	}
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		fmt.Printf("[Antarctida] %v\n", err)
		return rep.EmitChecked()
	}
	if !meta.StringsHeapSubstring("AntarctidaStub") && !meta.StringsHeapSubstring("Antarctida") {
		fmt.Println("[Antarctida] no Antarctida metadata markers; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true

	us, ok := meta.Stream("#US")
	if !ok {
		rep.ConfigNotes = "no #US heap"
		return rep.EmitChecked()
	}
	strs := grabberkit.DualWalkUS(us)
	fmt.Printf("[Antarctida] #US heap: %d user strings\n", len(strs))

	var placeholders []string
	var values []string
	for _, s := range strs {
		if placeholderRe.MatchString(s.Text) {
			placeholders = append(placeholders, s.Text)
			continue
		}
		if grabberkit.IsTelegramToken(s.Text) || grabberkit.IsTelegramChatID(s.Text) ||
			grabberkit.IsDiscordWebhook(s.Text) || grabberkit.IsHTTPURL(s.Text) {
			values = append(values, s.Text)
		}
	}

	fields := map[string]string{}
	switch {
	case len(placeholders) > 0:
		rep.Variant = "unbuilt_stub"
		for _, p := range placeholders {
			name := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(p, "%"), "%"))
			fields[name] = p
		}
		rep.ConfigNotes = "unbuilt stub: %...% placeholder literals intact in the #US heap; the builder replaces them with operator values"
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "stub", Detail: "AntarctidaStub unbuilt template"})
	default:
		rep.Variant = "built_sample"
	}
	for _, v := range values {
		rep.AddIoc(v)
		if grabberkit.IsTelegramToken(v) {
			fields["bottoken"] = v
		}
		if grabberkit.IsTelegramChatID(v) {
			fields["chatid"] = v
		}
	}
	rep.Config["fields"] = fields
	if len(placeholders) > 0 {
		rep.Config["placeholder_fields"] = placeholders
	}
	fmt.Printf("[Antarctida] identified=true variant=%s placeholders=%d iocs=%d\n",
		rep.Variant, len(placeholders), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
