// SentinelStealerExtractor — KillStealers family extractor for the Sentinel
// Stealer / SentinelGrabber kit (.NET stub + native COM-elevator payload).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [Sentinel] progress lines;
//	Sentinel_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/sentinel-stealer):
// the stub template (Stub/SentinelStealer.exe) carries its operator config
// as UTF-16LE literals in the #US user-string heap — %BotToken% @753872 and
// %ChatID% @753894 — which the WPF builder replaces byte-for-byte with the
// operator's Telegram values (plain literal replacement, no crypto). The
// FilePatterns (*.txt *seed* *.dat *.mafile) are plain #US literals too.
// The native ChromiumDecryptor.dll side carries no config; it is identified
// by the \\.\pipe\SentinelPipe IPC name and the IElevator COM-elevation
// payload family marker "app_bound_encrypted_key".
//
// Identification uses ONLY family-specific markers per anchors.json:
// "SentinelStealer" in the #Strings heap (w3) for the .NET side (the
// WPF builder assembly names itself "SentinelStealerBuilder"), and the
// wide "SentinelPipe" name for the native payload (w3). The %BotToken%/
// %ChatID% placeholder pair is NOT used for identification: those generic
// placeholder names are shared with other Telegram exfil kits (e.g.
// Antarctida's stub template). Generic ConfuserEx markers and IElevator
// CLSIDs (shared app-bound-encryption lineage) are never used either.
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
	familyLabel = "Sentinel"
)

var (
	placeholderRe = regexp.MustCompile(`^%[A-Za-z0-9_]+%$`)
	tgTokenRe     = regexp.MustCompile(`\d{8,10}:[A-Za-z0-9_-]{30,}`)
	tgChatRe      = regexp.MustCompile(`-100\d{6,10}`)
	filePatternRe = regexp.MustCompile(`^\*\.[A-Za-z0-9]+$|\*seed\*$`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Sentinel] usage: sentinelstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Sentinel] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[Sentinel] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[Sentinel] not a PE file; nothing to do")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[Sentinel] %v\n", err)
		return rep.EmitChecked()
	}

	if !pe.IsDotNet() {
		return analyzeNativeDLL(rep, data)
	}
	return analyzeDotNet(rep, pe, data)
}

// analyzeNativeDLL handles the ChromiumDecryptor.dll side of the kit: a
// native x64 DLL whose only family marker is the wide "SentinelPipe" named
// pipe used for the IElevator COM-elevation IPC.
func analyzeNativeDLL(rep *grabberkit.Report, data []byte) error {
	if len(grabberkit.FindWide(data, "SentinelPipe")) == 0 {
		fmt.Println("[Sentinel] native PE without SentinelPipe; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	rep.Variant = "com_elevator_payload"
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "native_dll",
		Detail: "ChromiumDecryptor.dll-style COM-elevation payload (SentinelPipe named-pipe IPC, IElevator app-bound decryption)",
	})
	rep.ConfigNotes = "native COM-elevator payload carries no kit config; credentials are decrypted per-victim (AES-GCM/ChaCha20/DPAPI over the app_bound_encrypted_key path)"
	if len(grabberkit.FindASCII(data, "app_bound_encrypted_key")) > 0 {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "feature",
			Detail: "Chromium app-bound-encryption key unprotect (app_bound_encrypted_key marker present)",
		})
	}
	rep.AddIoc("pipe:SentinelPipe")
	fmt.Printf("[Sentinel] identified=true variant=%s (native COM-elevator payload, SentinelPipe wide present)\n", rep.Variant)
	return rep.EmitChecked()
}

// analyzeDotNet handles the .NET stub template, built samples and the
// WPF builder assembly (SentinelStealerBuilder.dll holds the same
// placeholder pair in its own #US heap).
func analyzeDotNet(rep *grabberkit.Report, pe *grabberkit.PEFile, data []byte) error {
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		fmt.Printf("[Sentinel] %v\n", err)
		return rep.EmitChecked()
	}
	// Family gate (w3): the namespace marker in #Strings (also matches the
	// "SentinelStealerBuilder" assembly name of the WPF builder).
	if !meta.StringsHeapSubstring("SentinelStealer") {
		fmt.Println("[Sentinel] .NET assembly without SentinelStealer namespace marker; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	hasPlaceholders := len(grabberkit.FindWide(data, "%BotToken%")) > 0 &&
		len(grabberkit.FindWide(data, "%ChatID%")) > 0

	// Builder detection: the WPF builder assembly names itself.
	isBuilder := meta.StringsHeapSubstring("SentinelStealerBuilder")

	var strs []grabberkit.USString
	if us, ok := meta.Stream("#US"); ok {
		strs = grabberkit.DualWalkUS(us)
	}
	fmt.Printf("[Sentinel] #US heap: %d user strings\n", len(strs))

	var placeholders, patterns, values []string
	for _, s := range strs {
		if placeholderRe.MatchString(s.Text) {
			placeholders = append(placeholders, s.Text)
			continue
		}
		if filePatternRe.MatchString(s.Text) {
			patterns = append(patterns, s.Text)
		}
		if grabberkit.IsTelegramToken(s.Text) || grabberkit.IsTelegramChatID(s.Text) {
			values = append(values, s.Text)
		}
	}
	// Built samples: values may sit inside one #US literal together with
	// length-prefixed neighbours, so also regex the individual entries.
	for _, s := range strs {
		if m := tgTokenRe.FindString(s.Text); m != "" && !contains(values, m) {
			values = append(values, m)
		}
		if m := tgChatRe.FindString(s.Text); m != "" && !contains(values, m) {
			values = append(values, m)
		}
	}

	fields := map[string]string{}
	switch {
	case isBuilder:
		rep.Variant = "builder"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "builder",
			Detail: "WPF SentinelStealerBuilder (reads stub, replaces %BotToken%/%ChatID%, phones home token records)",
		})
		if hasPlaceholders {
			for _, p := range placeholders {
				name := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(p, "%"), "%"))
				fields[name+"_template"] = p
			}
			rep.ConfigNotes = "builder assembly carrying the unpatched %BotToken%/%ChatID% template pair in its #US heap"
		}
	case len(placeholders) > 0:
		rep.Variant = "unbuilt_stub"
		for _, p := range placeholders {
			name := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(p, "%"), "%"))
			fields[name] = p
		}
		rep.ConfigNotes = "unbuilt stub template: %...% placeholder literals intact in the #US heap; the builder substitutes the operator's Telegram values in place (plain UTF-16 replacement, no crypto)"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "stub",
			Detail: "ConfuserEx-protected stub template awaiting builder patch",
		})
	default:
		rep.Variant = "built_sample"
	}

	for _, v := range values {
		rep.AddIoc(v)
		if grabberkit.IsTelegramToken(v) || tgTokenRe.MatchString(v) {
			fields["bottoken"] = v
		}
		if grabberkit.IsTelegramChatID(v) || tgChatRe.MatchString(v) {
			fields["chatid"] = v
		}
	}
	if len(patterns) > 0 {
		fields["filepatterns"] = strings.Join(patterns, ",")
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "grabber",
			Detail: "file grabber patterns " + strings.Join(patterns, ",") + " (GrabberFileSize=5, GrabberDepth=2 per source)",
		})
	}
	rep.Config["fields"] = fields
	if len(placeholders) > 0 {
		rep.Config["placeholder_fields"] = placeholders
	}

	fmt.Printf("[Sentinel] identified=true variant=%s placeholders=%d values=%d patterns=%d\n",
		rep.Variant, len(placeholders), len(values), len(patterns))
	return rep.EmitChecked()
}

func contains(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}
