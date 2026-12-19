// InterselExtractor — KillStealers family extractor for the Intersel kit
// (stub-based Discord injector; builder gates on auth.gg; WebhookProtection
// prefix + placeholder swap archetype).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = sample
// path, [Intersel] progress lines, Intersel_extractor_output.json +
// KSEXTRACT:JSONFILE marker, exit 0 unless operationally broken.
//
// Config storage (from the v0.3 analysis, work/analysis/intersel):
//   * Builder artifact: the whole stub template (Resources/Stub.cs, Settings
//     class) is embedded as ASCII text; it ships WebhookProtection =
//     "https://discord.com/api/webhooks/" (constant prefix), Webhook =
//     "intersel-webhook" (placeholder) and Payload =
//     "https://pastebin.com/raw/qNmtShd8" (JS payload fetch). auth.gg
//     licensing constants live as UTF-16 #US literals in the builder.
//   * Shipped stub: Form3 strips the prefix from the operator webhook and
//     replaces the placeholder, then compiles on the fly — the built EXE
//     carries the webhook as TWO UTF-16 #US literals (prefix + id part),
//     so full webhook = WebhookProtection literal + Webhook literal.
//
// Identification only via family-specific markers (InterselStubVersion1,
// intersel-webhook, qNmtShd8, PirateStealerBTW, AsteroidLLC_client, the
// BetterDiscord hex patch pair); the generic %SCR% placeholder is weight-1.
//
// Static byte-level parsing only; the sample is never executed.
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
	familyLabel = "Intersel"
)

const (
	phWebhook     = "intersel-webhook"
	webhookPrefix = "https://discord.com/api/webhooks/"
	pastebinURL   = "https://pastebin.com/raw/qNmtShd8"
	hexPatchOld   = "6170692f776562686f6f6b73" // "api/webhooks"
	hexPatchNew   = "7374616e6c65796973676f64" // "stanleyisgod"
)

var (
	webhookTailRe = regexp.MustCompile(`^[0-9A-Za-z/_\-]{20,}$`)
	pastebinRe   = regexp.MustCompile(`^https://(?:www\.)?pastebin\.com/raw/[A-Za-z0-9]+$`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Intersel] usage: interselextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Intersel] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[Intersel] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[Intersel] not a PE file; not this family")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[Intersel] %v\n", err)
		return rep.EmitChecked()
	}
	if !pe.IsDotNet() {
		fmt.Println("[Intersel] not a .NET assembly; not this family")
		return rep.EmitChecked()
	}
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		fmt.Printf("[Intersel] %v\n", err)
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
	asciiHas := func(sub string) bool { return bytes.Contains(data, []byte(sub)) }

	score := 0
	var found []string
	add := func(w int, name string) {
		score += w
		found = append(found, name)
	}
	if asciiHas("InterselStubVersion1") {
		add(3, "InterselStubVersion1")
	}
	if asciiHas(phWebhook) || (hasUS && usHas(phWebhook)) {
		add(3, phWebhook)
	}
	if asciiHas("qNmtShd8") || (hasUS && usHas("qNmtShd8")) {
		add(3, "qNmtShd8")
	}
	if asciiHas("PirateStealerBTW") || (hasUS && usHas("PirateStealerBTW")) {
		add(2, "PirateStealerBTW")
	}
	if meta.StringsHeapSubstring("AsteroidLLC_client") || asciiHas("AsteroidLLC_client") {
		add(2, "AsteroidLLC_client")
	}
	if asciiHas(hexPatchOld) && asciiHas(hexPatchNew) {
		add(2, "hex patch pair api/webhooks->stanleyisgod")
	}
	if asciiHas("%SCR%") || (hasUS && usHas("%SCR%")) {
		add(1, "%SCR%")
	}
	if score < 3 {
		fmt.Printf("[Intersel] marker score %d < 3; not this family\n", score)
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[Intersel] identified via markers: %v (score=%d)\n", found, score)

	fields := map[string]string{}

	// Builder artifact: the placeholder / AsteroidLLC markers only exist on
	// the builder side (shipped stubs are freshly compiled from the patched
	// template and contain no "intersel-webhook" literal).
	isBuilder := asciiHas(phWebhook) || meta.StringsHeapSubstring("AsteroidLLC_client") || asciiHas("AsteroidLLC_client")

	if isBuilder {
		rep.Variant = "builder"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "builder", Detail: "Intersel builder (auth.gg-gated WinForms; CSharpCodeProvider on-the-fly stub compiler; AsteroidLLC_client/InterselClient_API namespaces)"})
		fields["webhook"] = phWebhook + " (unpatched template placeholder)"
		fields["webhook_prefix"] = webhookPrefix
		if asciiHas(pastebinURL) {
			fields["payload_url"] = pastebinURL
			rep.AddIoc(pastebinURL)
		} else if hasUS && usHas(pastebinURL) {
			fields["payload_url"] = pastebinURL
			rep.AddIoc(pastebinURL)
		}
		if asciiHas(hexPatchOld) && asciiHas(hexPatchNew) {
			rep.Components = append(rep.Components,
				grabberkit.Comp{Type: "patch", Detail: "BetterDiscord asar hex replace api/webhooks -> stanleyisgod"})
		}
		// auth.gg licensing constants from the builder #US heap.
		if hasUS {
			for _, s := range usStrings {
				switch {
				case s.Text == "79248":
					fields["authgg_app_id"] = s.Text
				case s.Text == "l5eSecq7rYGQUuVDZpOBWYlxFGcRtrSb837":
					fields["authgg_secret"] = s.Text
				case s.Text == "https://api.auth.gg/csharp/":
					fields["licensing_api"] = s.Text
					rep.AddIoc(s.Text)
				case s.Text == "intersel":
					fields["authgg_app_name"] = s.Text
				}
			}
		}
		rep.Config["fields"] = fields
		rep.ConfigNotes = "builder artifact: embedded Stub.cs template ships the intersel-webhook placeholder (unbuilt); auth.gg licensing constants recovered"
		fmt.Printf("[Intersel] builder artifact; iocs=%d\n", countIocs(rep.Iocs))
		return rep.EmitChecked()
	}

	// ---- shipped stub: webhook = prefix literal + id literal in #US ----
	rep.Components = append(rep.Components,
		grabberkit.Comp{Type: "stub", Detail: "Intersel shipped stub (InterselStubVersion1 namespace; BetterDiscord patch + Discord index.js injection)"})
	if !hasUS {
		rep.Variant = "stub"
		rep.ConfigNotes = "stub without #US heap (obfuscated build)"
		rep.Config["fields"] = fields
		return rep.EmitChecked()
	}
	webhook := ""
	for i, s := range usStrings {
		if s.Text == webhookPrefix {
			// the operator webhook id part is a nearby #US literal that
			// completes the prefix into a full webhook URL
			for j, t := range usStrings {
				if j == i || len(t.Text) < 20 || !webhookTailRe.MatchString(t.Text) {
					continue
				}
				full := webhookPrefix + t.Text
				if grabberkit.IsDiscordWebhook(full) {
					webhook = full
					fields["webhook_id_part"] = t.Text
					fmt.Printf("[Intersel] webhook = prefix + %q\n", trunc(t.Text, 60))
					break
				}
			}
			if webhook != "" {
				break
			}
		}
	}
	if webhook != "" {
		fields["webhook"] = webhook
		rep.AddIoc(webhook)
	}
	// pastebin payload URL literal
	for _, s := range usStrings {
		if pastebinRe.MatchString(strings.TrimSpace(s.Text)) {
			fields["payload_url"] = strings.TrimSpace(s.Text)
			rep.AddIoc(strings.TrimSpace(s.Text))
			fmt.Printf("[Intersel] payload url = %q\n", trunc(s.Text, 60))
			break
		}
	}
	if webhook != "" {
		rep.Variant = "built_sample"
		rep.ConfigNotes = "operator webhook recovered (WebhookProtection prefix literal + Webhook id literal in #US); payload pastebin URL literal"
	} else if usHas(phWebhook) {
		fields["webhook"] = phWebhook + " (unpatched placeholder)"
		rep.Variant = "unbuilt_stub"
		rep.ConfigNotes = "template compiled without patching: intersel-webhook placeholder intact"
	} else {
		rep.Variant = "stub"
		rep.ConfigNotes = "identified stub; webhook pair not present (modified build)"
	}
	rep.Config["fields"] = fields
	fmt.Printf("[Intersel] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
	return rep.EmitChecked()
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
