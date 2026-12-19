// SirCookieExtractor — KillStealers family extractor for the SirCookie kit
// (Roblox .ROBLOSECURITY cookie stealer, "NULLED | Made by ClickBait Cracked
// by TrustCode" edition, builder SirTrust.exe).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [SirCookie] progress lines;
//	SirCookie_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/sircookie):
// the kit's config is a single field — the operator's Discord webhook URL.
// The builder (SirTrust.exe, .NET WinForms) embeds the COMPLETE stub source
// as one ~8KB Ldstr in its #US heap (#US[53], "namespace SirCookie { class
// Program ... }") with the webhook placeholders "CustomHook" (player variant)
// and "DISCORD_WEBHOOK" (studio variant); the operator's webhook is
// substituted before the CodeDom compile, so a built SirCookieStub.exe
// carries the webhook as a plaintext Ldstr in its #US heap. No crypto
// anywhere (webhook, markers and hijack logic all plaintext).
//
// Victim-side persistence: the stub hijacks %localappdata%\Roblox\Versions\
// <ver>\RobloxPlayerLauncher.exe (original renamed to Launcher.exe) and
// appends the ASCII marker "Infected" at EOF — a hijacked launcher is
// detected by that trailing marker.
//
// Identification uses ONLY family-specific markers per anchors.json: the
// nulled-edition title, "RBXAuthenticationNegotiation", the spaced
// "RobloxStudio/0. 275. 0. 101727" UA (all w3), plus the w2 set
// (SirCookieStub.exe, Nom Nom Nom! :), Credit to Moltres, and the
// .ROBLOSECURITY+Negotiate.ashx combo for built stubs). The generic word
// "Infected" alone never identifies anything.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"fmt"
	"os"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "SirCookie"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[SirCookie] usage: sircookieextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[SirCookie] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[SirCookie] analyzing %s (%d bytes)\n", path, len(data))

	// ---- identification gate (family-specific anchors only) -------------
	nulledTitle := len(grabberkit.FindWide(data, "SirCookie NULLED | Made by ClickBait Cracked by TrustCode")) > 0
	rbxHeader := len(grabberkit.FindWide(data, "RBXAuthenticationNegotiation")) > 0
	spacedUA := len(grabberkit.FindWide(data, "RobloxStudio/0. 275. 0. 101727")) > 0
	cookieNegotiate := len(grabberkit.FindWide(data, ".ROBLOSECURITY")) > 0 &&
		len(grabberkit.FindWide(data, "Negotiate.ashx?suggest=")) > 0
	stubName := len(grabberkit.FindWide(data, "SirCookieStub.exe")) > 0
	nomNom := len(grabberkit.FindWide(data, "Nom Nom Nom! :)")) > 0
	moltres := len(grabberkit.FindWide(data, "Credit to Moltres")) > 0

	strong := nulledTitle || rbxHeader || spacedUA
	supporting := cookieNegotiate || stubName || nomNom || moltres
	if !strong && !supporting {
		fmt.Println("[SirCookie] no SirCookie family markers; not this family")
		return rep.EmitChecked()
	}
	// A single weak marker alone is not identification: require the
	// Roblox stealer context for the .ROBLOSECURITY combo.
	if !strong && !cookieNegotiate && !stubName && !(nomNom && moltres) {
		fmt.Println("[SirCookie] weak marker without Roblox context; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true

	// ---- hijacked launcher check (EOF 'Infected' marker) ------------------
	hijacked := endsWithInfectedMarker(data)

	// ---- #US extraction ----------------------------------------------------
	fields := map[string]string{}
	var placeholders []string
	if len(data) > 1 && data[0] == 'M' && data[1] == 'Z' {
		if pe, err := grabberkit.NewPEFile(data); err == nil && pe.IsDotNet() {
			if meta, err := grabberkit.CLIMetadata(pe); err == nil {
				if us, ok := meta.Stream("#US"); ok {
					strs := grabberkit.DualWalkUS(us)
					fmt.Printf("[SirCookie] #US heap: %d user strings\n", len(strs))
					for _, s := range strs {
						// built stub: webhook is a plaintext Ldstr
						if grabberkit.IsDiscordWebhook(s.Text) && fields["webhook"] == "" {
							fields["webhook"] = s.Text
							rep.AddIoc(s.Text)
						}
						// builder: the embedded CodeDom stub source Ldstr
						if strings.Contains(s.Text, "namespace SirCookie") {
							placeholders = extractWebhookPlaceholders(s.Text)
							rep.Components = append(rep.Components, grabberkit.Comp{
								Type:   "embedded_stub_source",
								Detail: fmt.Sprintf("CodeDom stub source embedded as a %d-char Ldstr (Roblox auth-ticket cookie theft, launcher hijack + 'Infected' EOF marker, Discord exfil)", len(s.Text)),
							})
						}
						// builder UI confirmation strings
						if strings.Contains(s.Text, "Invalid webhook") {
							rep.Components = append(rep.Components, grabberkit.Comp{
								Type:   "builder_ui",
								Detail: "webhook validation present (ERROR: Invalid webhook!)",
							})
						}
					}
				}
			}
		}
	}

	// ---- variant -----------------------------------------------------------
	switch {
	case hijacked:
		rep.Variant = "hijacked_launcher"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "persistence",
			Detail: "RobloxPlayerLauncher.exe hijack: original moved to Launcher.exe, stub copied over and 'Infected' marker appended at EOF",
		})
		if fields["webhook"] != "" {
			rep.ConfigNotes = "hijacked Roblox launcher (Infected EOF marker) carrying the built stub's webhook"
		} else {
			rep.ConfigNotes = "hijacked Roblox launcher (Infected EOF marker); webhook slot not present/recovered in this artifact"
		}
	case nulledTitle || stubName || len(placeholders) > 0:
		rep.Variant = "builder"
		if nulledTitle {
			rep.Components = append(rep.Components, grabberkit.Comp{
				Type:   "builder",
				Detail: "SirTrust.exe builder, 'SirCookie NULLED | Made by ClickBait Cracked by TrustCode' edition (UI webhook box, CodeDom compile of embedded stub source, /optimize /target:winexe)",
			})
		}
		for _, p := range placeholders {
			fields[p] = p
			rep.AddIoc("placeholder:" + p)
		}
		if len(placeholders) > 0 {
			rep.ConfigNotes = "builder with embedded CodeDom stub source: webhook placeholders " + strings.Join(placeholders, ", ") + " substituted with the operator's Discord webhook at build time (plaintext, no crypto)"
		}
	default:
		rep.Variant = "built_stub"
	}

	if fields["webhook"] == "" && rep.Variant == "built_stub" {
		rep.ConfigNotes = "built stub identified via Roblox steal markers; webhook Ldstr not recovered (variant without live webhook or non-.NET carrier)"
	}
	rep.Config["fields"] = fields
	if len(placeholders) > 0 {
		rep.Config["webhook_placeholders"] = placeholders
	}

	// ---- family IOCs (endpoints documented in the analysis) ----------------
	rep.AddIoc("https://www.roblox.com/Login/Negotiate.ashx?suggest=")
	rep.AddIoc("http://setup.roblox.com/version")
	rep.AddIoc("http://api.ipify.org")

	fmt.Printf("[SirCookie] identified=true variant=%s webhook=%s placeholders=%d\n",
		rep.Variant, redact(fields["webhook"]), len(placeholders))
	return rep.EmitChecked()
}

// extractWebhookPlaceholders pulls the webhook slot names out of the
// embedded stub source (player variant "CustomHook", studio variant
// "DISCORD_WEBHOOK" — both inside SendDiscordWebHook(...) calls).
func extractWebhookPlaceholders(src string) []string {
	var out []string
	for _, ph := range []string{"CustomHook", "DISCORD_WEBHOOK"} {
		if strings.Contains(src, "SendDiscordWebHook(\""+ph+"\"") {
			out = append(out, ph)
		}
	}
	return out
}

// endsWithInfectedMarker reports whether the file ends with the ASCII
// "Infected" marker (optionally preceded by NUL slack bytes), as written by
// the stub's BinaryWriter at fs.Length+1.
func endsWithInfectedMarker(data []byte) bool {
	n := len(data)
	for n > 0 && data[n-1] == 0 {
		n--
	}
	if n < len("Infected") {
		return false
	}
	return string(data[n-len("Infected"):n]) == "Infected"
}

func redact(s string) string {
	if s == "" {
		return "-"
	}
	if len(s) > 28 {
		return s[:28] + "..."
	}
	return s
}
