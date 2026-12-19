// CyberStealerExtractor — KillStealers family extractor for the
// CyberStealer kit (SentinelLinks-sold .NET stealer built on the public
// chrome_v20_decryption_CSharp project; assembly masquerades "ChromeSetup").
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [CyberStealer] progress lines;
//	CyberStealer_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/cyberstealer):
// the builder patches the stub's #US string literals IN PLACE at a fixed
// width of 64 chars (null-padded so offsets do not shift). Template const
// declarations carry the markers AAALICENSE_DATE_PLACEHOLDER_64_CHARS…,
// AAABUILD_TAG_PLACEHOLDER_64_CHARS…, AAAPANEL_URL_PLACEHOLDER_64_CHARS…
// (const defaults live in #Blob and survive compilation), while method-body
// literals carry the patched values. Fields: TELEGRAM_BOT_TOKEN,
// TELEGRAM_CHAT_IDS (comma list), LICENSE_EXPIRES_DATE (ISO 8601),
// WEBHOOK_URL, BUILD_ID, USER_ID, BUILD_TAG, PANEL_SERVER_URL (POST
// multipart <machine>_<user>_<ts>.zip with the X-Computer-Name/X-…/X-Build-Tag
// header tuple), USE_PANEL_SERVER. No config crypto (plaintext null-padded
// literals). The corpus ships the decompiled stub source of a built dev
// sample (license 2099-12-31T23:59:59, panel http://127.0.0.1:5555/upload,
// empty TG/webhook), so the extractor handles both .NET PE and source text.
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
	familyLabel = "CyberStealer"
)

// Family-specific identification markers (analysis anchors.json).
const (
	mPanelPh   = "AAAPANEL_URL_PLACEHOLDER_64_CHARS"
	mBuildPh   = "AAABUILD_TAG_PLACEHOLDER_64_CHARS"
	mLicensePh = "AAALICENSE_DATE_PLACEHOLDER_64_CHARS"
	mSentinel  = "https://t.me/SentinelLinks"
	mMarkerFil = ".~msvc_cache.dat"
)

const (
	xBuildTag    = "X-Build-Tag"
	xHasWallets  = "X-Has-Wallets"
	xSeenBefore  = "X-Seen-Before"
	exfilHeaders = "X-Computer-Name, X-Username, X-Country, X-Country-Code, X-OS, X-HWID, X-Seen-Before, X-Password-Count, X-Cookie-Count, X-CC-Count, X-History-Count, X-Has-Discord, X-Has-Telegram, X-Has-Steam, X-Has-Wallets, X-Build-Tag"
)

var (
	isoDateRe = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}`)
	// source-form declarations (C# escaped literals tolerated)
	declRe    = regexp.MustCompile(`(TELEGRAM_BOT_TOKEN|TELEGRAM_CHAT_IDS|LICENSE_EXPIRES_DATE|WEBHOOK_URL|BUILD_ID|USER_ID|BUILD_TAG_RAW|PANEL_SERVER_URL_RAW|USE_PANEL_SERVER)\s*=\s*(true|false|"((?:[^"\\]|\\.)*)")`)
	patchedRe = regexp.MustCompile(`(?:BUILD_TAG|PANEL_SERVER_URL)\s*=\s*"((?:[^"\\]|\\.)*)"\.TrimEnd`)
	ipAPIRe   = regexp.MustCompile(`https?://[^\s"']+`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[CyberStealer] usage: cyberstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[CyberStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[CyberStealer] analyzing %s (%d bytes)\n", path, len(data))

	fields := map[string]string{}
	var placeholders []string

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		runPE(rep, data, fields, &placeholders)
	} else {
		runSource(rep, data, fields, &placeholders)
	}

	if len(fields) > 0 {
		rep.Config["fields"] = fields
	}
	if len(placeholders) > 0 {
		rep.Config["placeholder_fields"] = placeholders
	}
	fmt.Printf("[CyberStealer] identified=%v variant=%s fields=%d iocs=%d\n",
		rep.Identified, rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// runPE handles a compiled CyberStealer stub: identification via the
// placeholder tokens (const defaults survive in #Blob), the X-header
// tuple, or the SentinelLinks watermark; config = 64-char null-padded #US
// literals classified per the analysis pseudocode.
func runPE(rep *grabberkit.Report, data []byte, fields map[string]string, placeholders *[]string) {
	asc := func(s string) bool { return bytes.Contains(data, []byte(s)) }
	wide := func(s string) bool { return len(grabberkit.FindWide(data, s)) > 0 }

	hasPh := asc(mPanelPh) || asc(mBuildPh) || asc(mLicensePh)
	hasHeaders := asc(xBuildTag) || wide(xBuildTag)
	if hasHeaders {
		hasHeaders = asc(xHasWallets) || wide(xHasWallets) || asc(xSeenBefore) || wide(xSeenBefore)
	}
	hasWatermark := asc(mSentinel) || wide(mSentinel)
	if !hasPh && !hasHeaders && !hasWatermark {
		fmt.Println("[CyberStealer] no CyberStealer markers (AAA*PLACEHOLDER_64_CHARS tokens / X-Build-Tag header tuple / t.me/SentinelLinks); not this family")
		return
	}
	rep.Identified = true
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "stub",
		Detail: "CyberStealer .NET stub (ChromeSetup masquerade): Chrome v10/v20 app-bound + Firefox + wallets via chrome_v20_decryption_CSharp; Fody/Costura embedded BouncyCastle",
	})
	if hasWatermark {
		rep.AddIoc(mSentinel)
	}
	if asc(mMarkerFil) || wide(mMarkerFil) {
		rep.AddIoc("marker:%TEMP%\\.~msvc_cache.dat")
	}

	var usTexts []string
	if pe, err := grabberkit.NewPEFile(data); err == nil && pe.IsDotNet() {
		if meta, err := grabberkit.CLIMetadata(pe); err == nil {
			if us, ok := meta.Stream("#US"); ok {
				for _, s := range grabberkit.DualWalkUS(us) {
					usTexts = append(usTexts, s.Text)
				}
			}
		}
	}

	unpatched := false
	for _, s := range usTexts {
		switch {
		case strings.HasPrefix(s, "AAAPANEL_URL_PLACEHOLDER"), strings.HasPrefix(s, "AAABUILD_TAG_PLACEHOLDER"), strings.HasPrefix(s, "AAALICENSE_DATE_PLACEHOLDER"):
			unpatched = true
			*placeholders = append(*placeholders, trim64(s))
			continue
		case s == "":
			continue
		}
		classifyPEValue(rep, fields, s)
	}
	for _, ph := range []string{mPanelPh, mBuildPh, mLicensePh} {
		if asc(ph) {
			*placeholders = append(*placeholders, ph)
		}
	}

	if unpatched {
		rep.Variant = "unbuilt_stub_template"
		rep.ConfigNotes = "unpatched template: AAA*PLACEHOLDER_64_CHARS markers present; builder patches the 64-char null-padded #US literals in place"
	} else {
		rep.Variant = "built_sample"
		rep.ConfigNotes = "built stub: patched 64-char null-padded #US literals classified (license date / panel URL / TG token / chat ids / webhook)"
	}
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "none for config (plaintext null-padded literals)",
		Notes:  "victim crypto = Chrome v10 AES-GCM (BouncyCastle), v20 DPAPI app-bound NCrypt, Firefox PBKDF2 (public project code)",
	})
	fmt.Printf("[CyberStealer] PE form: %d #US strings classified\n", len(usTexts))
}

// classifyPEValue routes one #US literal to the documented field set.
func classifyPEValue(rep *grabberkit.Report, fields map[string]string, s string) {
	s = strings.TrimRight(s, "\x00 ")
	if _, dup := fields["panelserverurl"]; !dup && (strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")) {
		fields["panelserverurl"] = s
		rep.AddIoc(s)
		return
	}
	if m := isoDateRe.FindString(s); m != "" {
		if _, dup := fields["licenseexpiresdate"]; !dup {
			fields["licenseexpiresdate"] = m
			rep.AddIoc("license:" + m)
		}
		return
	}
	switch {
	case grabberkit.IsTelegramToken(s):
		fields["telegrambottoken"] = s
		rep.AddIoc(s)
	case grabberkit.IsTelegramChatID(s) || telegramChatList(s):
		fields["telegramchatids"] = s
		rep.AddIoc(s)
	case grabberkit.IsDiscordWebhook(s):
		fields["webhookurl"] = s
		rep.AddIoc(s)
	case isDigitsField(s):
		if _, ok := fields["buildid"]; !ok {
			fields["buildid"] = s
		} else if _, ok := fields["userid"]; !ok {
			fields["userid"] = s
		}
	case len(s) > 0 && len(s) <= 64 && !strings.Contains(s, " ") && !strings.Contains(s, "\\"):
		if _, ok := fields["buildtag"]; !ok && len(s) >= 3 {
			fields["buildtag"] = s // leftover short tag-like value
		}
	}
}

func telegramChatList(s string) bool {
	parts := strings.Split(s, ",")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if !grabberkit.IsTelegramChatID(strings.TrimSpace(p)) {
			return false
		}
	}
	return true
}

func isDigitsField(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func trim64(s string) string { return s }

// runSource handles the decompiled stub source form (the corpus form):
// declarations carry the template placeholders while method bodies carry
// the builder-patched values.
func runSource(rep *grabberkit.Report, data []byte, fields map[string]string, placeholders *[]string) {
	text := string(data)
	hasPh := strings.Contains(text, mPanelPh) || strings.Contains(text, mBuildPh) || strings.Contains(text, mLicensePh)
	hasWatermark := strings.Contains(text, mSentinel)
	hasHeaders := strings.Contains(text, xBuildTag) && strings.Contains(text, xHasWallets)
	if !hasPh && !hasWatermark && !hasHeaders {
		fmt.Println("[CyberStealer] no CyberStealer markers in text sample; not this family")
		return
	}
	rep.Identified = true
	rep.Variant = "built_sample_source"
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "stub-source",
		Detail: "decompiled CyberStealer stub source (chrome_v20_decryption_CSharp lineage, ChromeSetup/Fody-Costura)",
	})

	// template declarations (const defaults)
	declFields := map[string]string{
		"TELEGRAM_BOT_TOKEN": "telegrambottoken", "TELEGRAM_CHAT_IDS": "telegramchatids",
		"LICENSE_EXPIRES_DATE": "licenseexpiresdate", "WEBHOOK_URL": "webhookurl",
		"BUILD_ID": "buildid", "USER_ID": "userid",
		"BUILD_TAG_RAW": "buildtag_raw", "PANEL_SERVER_URL_RAW": "panelserverurl_raw",
	}
	for _, m := range declRe.FindAllStringSubmatch(text, -1) {
		name, rawVal := m[1], m[3]
		if key, ok := declFields[name]; ok {
			val := csUnescape(rawVal)
			if strings.Contains(val, "PLACEHOLDER_64_CHARS") {
				*placeholders = append(*placeholders, name+"="+val)
				continue
			}
			if _, dup := fields[key]; !dup {
				fields[key] = val
			}
		}
		if m[1] == "USE_PANEL_SERVER" {
			fields["usepanelserver"] = m[2]
		}
	}

	// builder-patched static values (null-padded literals + TrimEnd)
	for _, m := range patchedRe.FindAllStringSubmatch(text, -1) {
		val := strings.TrimRight(csUnescape(m[1]), "\x00 ")
		if strings.HasPrefix(val, "http://") || strings.HasPrefix(val, "https://") {
			if _, dup := fields["panelserverurl"]; !dup {
				fields["panelserverurl"] = val
				rep.AddIoc(val)
			}
		} else if val != "" && len(val) <= 64 {
			if _, dup := fields["buildtag"]; !dup {
				fields["buildtag"] = val
			}
		}
	}
	// patched license date (inlined ISO literals in method bodies)
	if m := isoDateRe.FindString(text); m != "" {
		if _, dup := fields["licenseexpiresdate"]; !dup {
			fields["licenseexpiresdate"] = m
			rep.AddIoc("license:" + m)
		}
	}

	if hasWatermark {
		rep.AddIoc(mSentinel)
	}
	seenAPI := map[string]bool{}
	for _, u := range ipAPIRe.FindAllString(text, -1) {
		if strings.Contains(u, "api.ipify.org") || strings.Contains(u, "ip-api.com/json") {
			if !seenAPI[u] {
				seenAPI[u] = true
				rep.AddIoc(u)
			}
		}
	}
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "none for config (plaintext null-padded literals)",
		Notes:  "fixed-width 64-char in-place patch mechanism (declaration/usage duality); victim crypto = public chrome_v20_decryption code",
	})
	if len(*placeholders) > 0 && fields["panelserverurl"] == "" {
		rep.Variant = "unbuilt_stub_template_source"
	}
	rep.ConfigNotes = "decompiled source form: const declarations carry AAA*PLACEHOLDER templates; method-body literals carry the builder-patched 64-char null-padded values"
	fmt.Printf("[CyberStealer] source form: %d fields, %d placeholders\n", len(fields), len(*placeholders))
}

// csUnescape decodes the common C# string escapes found in the literals.
func csUnescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case '0':
			b.WriteByte(0)
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case '"':
			b.WriteByte('"')
		case '\\':
			b.WriteByte('\\')
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
