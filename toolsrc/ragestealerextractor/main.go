// RageStealerExtractor — KillStealers family extractor for the Rage Stealer
// kit ("RAGE"/"Sheet Rat Stealer" .NET plugin stealer; StormKitty-lineage
// loot format with a family-unique raw-TCP plugin transport).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [RageStealer] progress lines;
//	RageStealer_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/rage-stealer): this
// kit ships NO stored config inside the plugin assembly — the C2
// coordinates arrive as method arguments Plugin.Run(IP, Hwid, Pack) from
// the loader and are stored in the statics Plugin.host ("ip:port") /
// Plugin.hwid (Client.cs splits host on ':'). In a shipped/self-contained
// .NET build the caller's ldstr constants land in the #US metadata heap,
// so the extractor walks #US for
//
//	host = ^\d{1,3}(\.\d{1,3}){3}:\d{2,5}$   (raw TCP c2, split on ':')
//	hwid = the neighboring short #US literal
//
// Compiled-in behavior knobs (RageStealer.Helper.Config): FileSizeLimit
// 5120, GrabberSizeLimit 26214400 + grabber file-type lists. Transport
// framing (not crypto): [int32 LE length][gzip payload], 5000-byte chunks;
// first client message "StartRecovery<@>" + hwid; error frames
// "Error<@>Stealer: " prefix. No config crypto; loot zip unpassworded.
//
// Identification gates (anchors.json, unique:true corpus-wide — never the
// lineage-shared Counter/GetLValue report style): the TCP protocol token
// "StartRecovery<@>", the alternate banner "Sheet Rat Stealer", the RAGE
// ASCII banner line "| |_/ /__ _| |_ ", the error-frame prefix
// "Error<@>Stealer: ", the assembly Guid
// "e178e007-d57b-40f4-b4bb-ea39e1394927", or a .NET assembly whose
// #Strings heap carries the RageStealer namespace together with a
// StartRecovery literal.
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
	familyLabel = "RageStealer"
)

// Family-specific identification markers (anchors.json, all unique:true;
// the StormKitty-lineage GetLValue report style is NOT a gate).
var famMarkers = []string{
	"StartRecovery<@>",
	"Sheet Rat Stealer",
	"| |_/ /__ _| |_ ",
	"Error<@>Stealer: ",
	"e178e007-d57b-40f4-b4bb-ea39e1394927",
}

var (
	ipPortRe   = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}:\d{2,5}$`)
	hostPortRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(\.[A-Za-z]{2,}){1,2}:\d{2,5}$`)
	guidRe     = regexp.MustCompile(`Guid\("([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"\)`)
	intKnobRe  = regexp.MustCompile(`(?m)^\s*public\s+static\s+int\s+(\w+)\s*=\s*(\d+)\s*;`)
	ipPortText = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}\b`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[RageStealer] usage: ragestealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[RageStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[RageStealer] analyzing %s (%d bytes)\n", path, len(data))

	fields := map[string]string{}

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		runPE(rep, data, fields)
	} else {
		runSource(rep, data, fields)
	}
	if len(fields) > 0 {
		rep.Config["fields"] = fields
	}
	fmt.Printf("[RageStealer] identified=%v variant=%s fields=%d iocs=%d\n",
		rep.Identified, rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// presentASCIIOrWide reports whether s occurs in data as ASCII or UTF-16LE.
func presentASCIIOrWide(data []byte, s string) bool {
	return bytes.Contains(data, []byte(s)) || len(grabberkit.FindWide(data, s)) > 0
}

// ------------------------------------------------------------------ PE form --

func runPE(rep *grabberkit.Report, data []byte, fields map[string]string) {
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[RageStealer] %v\n", err)
		return
	}
	if !pe.IsDotNet() {
		fmt.Println("[RageStealer] not a .NET assembly; not this family")
		return
	}
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		fmt.Printf("[RageStealer] %v\n", err)
		return
	}

	// Gate 1: family-specific raw markers; Gate 2 (analysis pseudocode):
	// #Strings carries the RageStealer namespace AND a StartRecovery
	// literal exists in the user-string heap.
	hasMarker := false
	for _, m := range famMarkers {
		if presentASCIIOrWide(data, m) {
			hasMarker = true
			break
		}
	}
	var usTexts []string
	if us, ok := meta.Stream("#US"); ok {
		for _, s := range grabberkit.DualWalkUS(us) {
			usTexts = append(usTexts, s.Text)
		}
	}
	nsGate := meta.StringsHeapSubstring("RageStealer") && containsAny(usTexts, "StartRecovery")
	if !hasMarker && !nsGate {
		fmt.Println("[RageStealer] no Rage Stealer markers (StartRecovery<@> / Sheet Rat Stealer / RAGE banner / Error<@>Stealer: / assembly Guid / RageStealer namespace + StartRecovery); not this family")
		return
	}
	rep.Identified = true
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "stub",
		Detail: "Rage Stealer .NET plugin (net40): Chromium/Edge/Firefox creds+cards, Discord/Telegram/Pidgin/Outlook/Skype/Element/Signal/Tox/ICQ, Steam/Uplay/BattleNET/Minecraft, wallets, VPN configs, file grabber (StormKitty-lineage loot layout, vendored Ionic.Zip)",
	})

	fmt.Printf("[RageStealer] PE form: %d #US strings\n", len(usTexts))

	// c2: "ip:port" split on ':' by Client.InitializeClient.
	for i, s := range usTexts {
		if ipPortRe.MatchString(s) || hostPortRe.MatchString(s) {
			if _, ok := fields["c2_host"]; !ok {
				fields["c2_host"] = s
				rep.AddIoc(s)
				// hwid: neighboring short literal (Plugin.Run arg order).
				for _, j := range []int{i - 1, i + 1} {
					if j >= 0 && j < len(usTexts) && looksHwid(usTexts[j]) {
						fields["hwid"] = usTexts[j]
						break
					}
				}
			}
		}
	}
	// assembly Guid from the #Strings heap (attribute blob survives there
	// for compiled assemblies as raw text) or #US.
	if meta.StringsHeapSubstring("e178e007-d57b-40f4-b4bb-ea39e1394927") {
		fields["assembly_guid"] = "e178e007-d57b-40f4-b4bb-ea39e1394927"
	}
	for _, s := range usTexts {
		if g := guidRe.FindStringSubmatch(s); g != nil {
			fields["assembly_guid"] = strings.ToLower(g[1])
			break
		}
	}
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "none for config (C2 arrives via Plugin.Run method args)",
		Notes:  "transport framing: [int32 LE length][gzip payload], 5000-byte chunks; first frame 'StartRecovery<@>'+hwid; errors 'Error<@>Stealer: <msg>'; loot zip unpassworded; victim browser crypto = DPAPI master key + AES-GCM v10/v11 (standard)",
	})
	switch {
	case fields["c2_host"] != "":
		rep.Variant = "built_sample"
		rep.ConfigNotes = "self-contained build: c2 host:port + hwid recovered from the #US heap (loader ldstr constants)"
	default:
		rep.Variant = "plugin_stub_no_config"
		rep.ConfigNotes = "plugin assembly without embedded config: c2/hwid are supplied at runtime via Plugin.Run(IP, Hwid, Pack)"
	}
}

// -------------------------------------------------------------- source form --

// runSource handles the decompiled stub source form (the corpus form).
func runSource(rep *grabberkit.Report, data []byte, fields map[string]string) {
	text := string(data)
	hasMarker := false
	for _, m := range famMarkers {
		if strings.Contains(text, m) {
			hasMarker = true
			break
		}
	}
	if !hasMarker && !(strings.Contains(text, "RageStealer") && strings.Contains(text, "StartRecovery")) {
		fmt.Println("[RageStealer] no Rage Stealer markers in text sample; not this family")
		return
	}
	rep.Identified = true
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "stub-source",
		Detail: "decompiled Rage Stealer plugin source (net40, ILSpy IL comments, vendored Ionic.Zip + GCM helper)",
	})

	// Static behavior knobs (RageStealer.Helper.Config).
	for _, m := range intKnobRe.FindAllStringSubmatch(text, -1) {
		fields[strings.ToLower(m[1])] = m[2]
	}
	// Assembly Guid (Properties/AssemblyInfo.cs).
	if g := guidRe.FindStringSubmatch(text); g != nil {
		fields["assembly_guid"] = strings.ToLower(g[1])
	}
	// Any ip:port literals in the text (none in the decompiled corpus — the
	// values are loader-supplied; this catches built variants).
	seen := map[string]bool{}
	for _, m := range ipPortText.FindAllString(text, -1) {
		if !seen[m] {
			seen[m] = true
			if _, ok := fields["c2_host"]; !ok {
				fields["c2_host"] = m
				rep.AddIoc(m)
			}
		}
	}

	// Protocol confirmation details.
	if strings.Contains(text, "StartRecovery<@>") || strings.Contains(text, "Error<@>Stealer: ") {
		fields["tcp_protocol"] = "StartRecovery<@> greeting; [int32 LE len][gzip] frames"
	}
	if strings.Contains(text, "Sheet Rat Stealer") {
		fields["banner"] = "Sheet Rat Stealer"
	}
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "none for config (c2/hwid runtime-supplied via Plugin.Run)",
		Notes:  "transport framing: [int32 LE len][gzip], 5000-byte chunks; StartRecovery<@>+hwid greeting; Error<@>Stealer: error frames",
	})
	switch {
	case fields["c2_host"] != "":
		rep.Variant = "built_sample_source"
		rep.ConfigNotes = "source with embedded c2 ip:port values"
	default:
		rep.Variant = "decompiled_source"
		rep.ConfigNotes = "decompiled plugin source: no embedded config (c2/hwid arrive as Plugin.Run args from the loader); static knobs + assembly Guid recovered"
	}
	fmt.Printf("[RageStealer] source form: %d fields\n", len(fields))
}

// looksHwid reports whether s is plausible as the loader-supplied hwid.
func looksHwid(s string) bool {
	if len(s) < 4 || len(s) > 64 {
		return false
	}
	if strings.Contains(s, " ") || strings.Contains(s, "\\") || strings.Contains(s, "/") {
		return false
	}
	return grabberkit.IsMostlyPrintable([]byte(s))
}

func containsAny(ss []string, sub string) bool {
	for _, s := range ss {
		if strings.Contains(s, sub) {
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
