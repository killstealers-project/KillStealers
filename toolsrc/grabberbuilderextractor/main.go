// GrabberBuilderExtractor — KillStealers family extractor for the
// grabberBuilder kit (2020-era Discord-injection token grabber; #US ldstr
// webhook archetype).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = sample
// path, [GrabberBuilder] progress lines, GrabberBuilder_extractor_output.json
// + KSEXTRACT:JSONFILE marker, exit 0 unless operationally broken.
//
// Config storage (from the v0.3 analysis, work/analysis/grabberbuilder):
// the stub's whole operator config is a single ldstr operand in the #US heap
// (file offset 0x25A6 in the shipped BinTrue/BinFlase stubs) holding the C2
// Discord webhook URL; the builder rewrites it with Mono.Cecil
// set_Operand. The shipped stubs carry the kit author's live default
// webhook, plus the JS self-spread URL 'https://plethora.uno/suck/cock'
// inside the nice.epic.Injec/Mod .resources blobs. No crypto anywhere.
//
// Identification follows the anchors.json weighting: any weight-3 anchor
// (default webhook, spread URL, JS obfuscator seed line), or two weight-2
// stub anchors (nice.epic.*.resources / removeEdShittery), or the builder
// anchor BuildGrabberAsync + the (shared, weight-1) Beds-Protector marker.
// Beds-Protector / 'module.exports require core.asar' alone never identify
// this family (lineage-shared constants).
//
// Static byte-level parsing only; the sample is never executed.
package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "GrabberBuilder"
)

// Kit-author default webhook shipped in the un-patched stub (analysis IOC).
const kitDefaultWebhook = "https://discord.com/api/webhooks/787688515436544021/n3meUqyqN_iUu_pJQZCSqOMGDfYxG2G7ydBEauvc5jTQ_PuFdnRYzM39aiL3U3lwP-V-"

var (
	// weight-3 anchors (whole-corpus unique per analysis FP scans)
	w3 = []string{
		kitDefaultWebhook,                  // wide in #US (checked separately)
		"https://plethora.uno/suck/cock",   // ASCII in JS resource
		"const _0x72088d=function(){const _0x5316c5={", // JS obfuscator seed
	}
	// weight-2 stub anchors (#Strings heap of the stub)
	w2Strings = []string{
		"nice.epic.Injec.resources",
		"nice.epic.Mod.resources",
		"removeEdShittery",
	}
	// weight-2 builder anchor (raw ASCII; the Beds-faked #Strings heap is 4 bytes)
	w2Builder = "BuildGrabberAsync"
	// weight-1 lineage-shared markers — never sufficient alone
	w1Markers = []string{
		"#Beds-Protector", // public protector, also on sircookie/vulturi
	}
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[GrabberBuilder] usage: grabberbuilderextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[GrabberBuilder] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[GrabberBuilder] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[GrabberBuilder] not a PE file; not this family")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[GrabberBuilder] %v\n", err)
		return rep.EmitChecked()
	}
	if !pe.IsDotNet() {
		fmt.Println("[GrabberBuilder] not a .NET assembly; not this family")
		return rep.EmitChecked()
	}
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		fmt.Printf("[GrabberBuilder] %v\n", err)
		return rep.EmitChecked()
	}

	// ---- anchor scoring (family-specific markers per anchors.json) ----
	score := 0
	var found []string
	// w3: ASCII anchors in the raw image (JS resources / any serialization)
	for _, a := range w3 {
		if a == kitDefaultWebhook {
			continue // handled below as wide
		}
		if bytes.Contains(data, []byte(a)) {
			score += 3
			found = append(found, a)
		}
	}
	// w3: the default webhook, wide (#US of the stub) or ASCII anywhere
	if hasWide(data, kitDefaultWebhook) {
		score += 3
		found = append(found, kitDefaultWebhook)
	} else if bytes.Contains(data, []byte(kitDefaultWebhook)) {
		score += 3
		found = append(found, kitDefaultWebhook)
	}
	// w2: stub namespace anchors from the real #Strings heap
	for _, a := range w2Strings {
		if meta.StringsHeapSubstring(a) {
			score += 2
			found = append(found, a)
		}
	}
	// w2: builder anchor (raw ASCII — the builder's #Strings heap is faked)
	isBuilder := false
	if bytes.Contains(data, []byte(w2Builder)) {
		score += 2
		found = append(found, w2Builder)
		isBuilder = true
	}
	// w1: lineage-shared markers (supporting only)
	beds := false
	for _, a := range w1Markers {
		if _, ok := meta.Streams["#Beds-Protector"]; ok && a == "#Beds-Protector" {
			score++
			found = append(found, a)
			beds = true
		} else if bytes.Contains(data, []byte(a)) {
			score++
			found = append(found, a)
			beds = true
		}
	}
	// w1: generic Discord-injection marker (never sufficient)
	coreAsar := false
	if us, ok := meta.Stream("#US"); ok {
		for _, s := range grabberkit.DualWalkUS(us) {
			if strings.Contains(s.Text, "module.exports = require('./core.asar')") {
				score++
				found = append(found, "module.exports = require('./core.asar');")
				coreAsar = true
				break
			}
		}
	}
	if score < 3 {
		fmt.Printf("[GrabberBuilder] anchor score %d < 3; not this family\n", score)
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[GrabberBuilder] identified via anchors: %v (score=%d)\n", found, score)

	fields := map[string]string{}

	if isBuilder {
		rep.Variant = "builder"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "builder", Detail: "grabberBuilder.exe — Mono.Cecil Ldstr set_Operand webhook rewriter" + bedsSuffix(beds)})
		rep.ConfigNotes = "builder artifact (Beds Protector v1.4.1); config lives in the stub's #US webhook ldstr which this builder rewrites"
		rep.Config["fields"] = fields
		return rep.EmitChecked()
	}

	// ---- stub: extract the webhook ldstr from #US ----
	rep.Components = append(rep.Components,
		grabberkit.Comp{Type: "stub", Detail: "nice/nice.epic Discord-injection stub (epic.Injec/epic.Mod JS payload resources)"})

	webhook := ""
	if us, ok := meta.Stream("#US"); ok {
		for _, s := range grabberkit.DualWalkUS(us) {
			if grabberkit.IsDiscordWebhook(s.Text) {
				webhook = s.Text
				fmt.Printf("[GrabberBuilder] #US webhook ldstr = %q\n", trunc(webhook, 90))
				break
			}
		}
	}
	if webhook == "" {
		// fallback: wide scan of the whole image
		for _, s := range grabberkit.WideStrings(data, 24) {
			if grabberkit.IsDiscordWebhook(s) {
				webhook = s
				fmt.Printf("[GrabberBuilder] wide-scan webhook = %q\n", trunc(webhook, 90))
				break
			}
		}
	}
	if webhook != "" {
		fields["webhook"] = webhook
		rep.AddIoc(webhook)
		if webhook == kitDefaultWebhook {
			rep.Variant = "unbuilt_stub"
			rep.ConfigNotes = "un-patched stub: webhook ldstr still holds the kit author's live default webhook (every un-patched build exfiltrates to the author)"
		} else {
			rep.Variant = "built_sample"
			rep.ConfigNotes = "operator webhook recovered from the #US ldstr slot (0x25A6 in shipped stubs)"
		}
	} else {
		rep.Variant = "stub"
		rep.ConfigNotes = "no webhook ldstr found (heavily rebuilt stub); anchors carried by JS payload / namespace constants"
	}

	// JS payload constants -> spread URL IOC + payload component
	if bytes.Contains(data, []byte("https://plethora.uno/suck/cock")) {
		rep.AddIoc("https://plethora.uno/suck/cock")
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "js-payload", Detail: "javascript-obfuscator payload with self-spread URL plethora.uno/suck/cock (nice.epic.Injec/Mod resources)"})
	}
	if coreAsar {
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "injection", Detail: "writes Discord modules\\discord_desktop_core\\index.js requiring core.asar"})
	}
	rep.Config["fields"] = fields
	fmt.Printf("[GrabberBuilder] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
	return rep.EmitChecked()
}

func hasWide(data []byte, s string) bool {
	for _, off := range grabberkit.FindWide(data, s) {
		_ = off
		return true
	}
	return false
}

func bedsSuffix(beds bool) string {
	if beds {
		return " (Beds Protector v1.4.1 wrapped)"
	}
	return ""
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
