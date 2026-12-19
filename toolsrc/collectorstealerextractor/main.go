// CollectorStealerExtractor — KillStealers family extractor for the
// Collector Stealer v2.0.0 kit (Russian-market C# builder + PHP gate/panel;
// this corpus copy is the "Cracked by NCP" build, namespace CollectorCrack).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [CollectorStealer] progress
//	lines; CollectorStealer_extractor_output.json written to the CWD and
//	announced with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion
//	(even when the sample is not this family); non-zero only for
//	operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/collector-stealer):
// the builder UI takes Gate (<=28 chars domain) + Tag (<=11 chars) and a
// desktop-files-grabber toggle; the stub stores its strings as
// space-separated ASCII-hex Ldstrs in the #US heap (verified constants in
// the builder: "71 77 65 ... 2E 72 75" = qwertyuioapeyrhdnfq2ordjf.ru
// default gate, "48 61 63 6B" = Hack, "68 75 69 6F 70 71 6A" = huiopqj,
// "44 65 73 6B 74 6F 70" = Desktop). Builder is .NET-Reactor packed
// (sections .sosatb0/.sosatb1). Panel side: config.php defines DB_CONNECT
// {dsn,user,pass}, $TGsend, $chat_id, $token (Telegram bot token), $Dir,
// $repeats; collect.php receives multipart fileToUpload ZIPs holding
// information.txt ("Build name: <tag>" / "System hash: <hwid>") and
// forwards logs to api.telegram.org/bot<token>/sendDocument.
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
	familyLabel = "CollectorStealer"
)

// Family-specific markers (analysis anchors.json).
const (
	mCollectorCrack = "CollectorCrack"
	mCrackedByNCP   = "Cracked by NCP"
	mDefaultGate    = "qwertyuioapeyrhdnfq2ordjf.ru"
	mLolzGuru       = "lolz.guru/ncpdevelopment"
	mGetMineTeam    = "t.me/getmineteam"
	mCollectorTitle = "Collector Stealer"
	mSosatb0        = "sosatb0"
	mSosatb1        = "sosatb1"
)

var (
	hexLdstrRe = regexp.MustCompile(`^([0-9A-Fa-f]{2} )+[0-9A-Fa-f]{2}$`)
	// panel config.php template fields
	dsnRe   = regexp.MustCompile(`"dsn"\s*=>\s*"([^"]*)"`)
	userRe  = regexp.MustCompile(`"user"\s*=>\s*"([^"]*)"`)
	passRe  = regexp.MustCompile(`"pass"\s*=>\s*"([^"]*)"`)
	chatRe  = regexp.MustCompile(`\$chat_id\s*=\s*["']([^"']*)["']`)
	tokenRe = regexp.MustCompile(`\$token\s*=\s*["']([^"']*)["']`)
	dirRe   = regexp.MustCompile(`\$Dir\s*=\s*["']([^"']*)["']`)
	tgSend  = regexp.MustCompile(`\$TGsend`)
	repeat  = regexp.MustCompile(`\$repeats`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[CollectorStealer] usage: collectorstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[CollectorStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[CollectorStealer] analyzing %s (%d bytes)\n", path, len(data))

	fields := map[string]string{}

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		runPE(rep, data, fields)
	} else {
		runPanel(rep, data, fields)
	}

	rep.Config["fields"] = fields
	fmt.Printf("[CollectorStealer] identified=%v variant=%s fields=%d iocs=%d\n",
		rep.Identified, rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// runPE handles the .NET builder (and, for real-world catches, a shipped
// stub): identification via CollectorCrack / Cracked by NCP / the default
// gate constant, extraction of the #US hex-Ldstr constants.
func runPE(rep *grabberkit.Report, data []byte, fields map[string]string) {
	asc := func(s string) bool { return bytes.Contains(data, []byte(s)) }
	wide := func(s string) bool { return len(grabberkit.FindWide(data, s)) > 0 }

	w3 := asc(mCollectorCrack) || wide(mCollectorCrack) || wide(mCrackedByNCP) || asc(mDefaultGate)
	w2 := 0
	for _, m := range []string{mLolzGuru, mGetMineTeam} {
		if wide(m) || asc(m) {
			w2++
		}
	}
	if wide(mCollectorTitle) {
		w2++
	}
	if w3 || w2 >= 2 {
		rep.Identified = true
	}

	// hex-Ldstr constants (the stub-side config encoding).
	var decoded []string
	if pe, err := grabberkit.NewPEFile(data); err == nil && pe.IsDotNet() {
		if meta, err := grabberkit.CLIMetadata(pe); err == nil {
			if us, ok := meta.Stream("#US"); ok {
				for _, s := range grabberkit.DualWalkUS(us) {
					if hexLdstrRe.MatchString(s.Text) {
						if dec, ok := decodeHexLdstr(s.Text); ok {
							decoded = append(decoded, dec)
						}
					}
				}
			}
		}
		// .NET Reactor sections (supporting marker, weight 1)
		for _, s := range pe.Sections {
			if strings.TrimPrefix(s.Name, ".") == mSosatb0 || strings.TrimPrefix(s.Name, ".") == mSosatb1 {
				rep.Components = append(rep.Components, grabberkit.Comp{
					Type:   "packer",
					Detail: ".NET Reactor (sections .sosatb0/.sosatb1); original assembly packed inside",
				})
				break
			}
		}
	}

	// stub-side identification fallback: hex constants decode to the
	// documented kit set (gate + Hack/huiopqj/Desktop markers).
	if !rep.Identified && hasKitConstants(decoded) {
		rep.Identified = true
	}
	if !rep.Identified {
		fmt.Println("[CollectorStealer] no Collector Stealer markers (CollectorCrack / Cracked by NCP / default gate / kit hex constants); not this family")
		return
	}

	gate := ""
	var consts []string
	for _, s := range decoded {
		s = strings.TrimRight(s, "\x00")
		if strings.Contains(s, ".") && len(s) <= 28 && strings.Contains(s, "ru") || strings.HasPrefix(s, "http") {
			if gate == "" {
				gate = s
			}
		} else {
			consts = append(consts, s)
		}
	}

	switch {
	case asc(mCollectorCrack) || wide(mCrackedByNCP):
		rep.Variant = "builder"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:    "builder",
			Version: "v2.0.0 (cracked by NCP)",
			Detail:  "Collector Stealer builder: Gate (<=28 chars) + Tag (<=11 chars) + desktop-file grabber toggle; output build.exe",
		})
		fields["gate_field"] = "Gate"
		fields["tag_field"] = "Tag"
		if gate != "" {
			fields["default_gate"] = gate
		}
		if len(consts) > 0 {
			rep.Config["stub_constants"] = consts
		}
		rep.ConfigNotes = "builder artifact: operator Gate/Tag values entered at build time and written into the stub as space-separated hex Ldstrs; default/example gate from template constants"
	default:
		rep.Variant = "stub"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "stub",
			Detail: "Collector Stealer stub: hex-Ldstr config strings; posts ZIP{information.txt} multipart fileToUpload to the gate",
		})
		if gate != "" {
			fields["gate"] = gate
			rep.AddIoc(gate)
		}
		for _, c := range consts {
			if len(c) <= 11 && c != "" {
				fields["tag"] = c
			}
		}
		rep.ConfigNotes = "stub artifact: gate domain decoded from the #US hex Ldstr; tag <= 11 chars; log format 'Build name: <tag>'/'System hash: <hwid>'"
	}
	if gate != "" && rep.Variant == "builder" {
		rep.AddIoc(gate)
	}

	// cracker infra IOCs
	if wide(mLolzGuru) {
		rep.AddIoc("https://" + mLolzGuru)
	}
	if wide(mGetMineTeam) || asc(mGetMineTeam) {
		rep.AddIoc("https://" + mGetMineTeam)
	}
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "none",
		Notes:  "no crypto: hex-ASCII Ldstr obfuscation only; plaintext ZIP log upload",
	})
	fmt.Printf("[CollectorStealer] PE form: %d hex-Ldstr constants decoded; gate=%q\n", len(decoded), gate)
}

// runPanel handles PHP gate/panel artifacts (config.php / collect.php /
// twig templates): config field parse + IOCs.
func runPanel(rep *grabberkit.Report, data []byte, fields map[string]string) {
	text := string(data)
	isCollectPHP := strings.Contains(text, "fileToUpload") && strings.Contains(text, "information.txt") &&
		strings.Contains(text, "System hash:")
	isPanelConfig := tgSend.MatchString(text) && repeat.MatchString(text) && strings.Contains(text, "$Dir") && strings.Contains(text, "$chat_id")
	isTemplate := strings.Contains(text, mCollectorCrack)
	if !isCollectPHP && !isPanelConfig && !isTemplate {
		fmt.Println("[CollectorStealer] no Collector Stealer panel markers (collect.php log-protocol / config.php field set / CollectorCrack branding); not this family")
		return
	}
	rep.Identified = true

	switch {
	case isCollectPHP:
		rep.Variant = "gate"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "gate",
			Detail: "collect.php: receives multipart fileToUpload ZIP{information.txt}, parses 'System hash:', geo via ip-api.com, forwards to Telegram sendDocument",
		})
		rep.ConfigNotes = "gate artifact: log protocol ZIP{information.txt} with 'Build name: <tag>'/'System hash: <hwid>' and Passwords/Cookies/Cards/Authy/Files/FileZilla/NordVPN/Telegram/Discord/PSI/Wallet/Pidgin/Steam sections"
		rep.AddIoc("http://ip-api.com/json/")
		rep.AddIoc("https://api.telegram.org/bot<TOKEN>/sendDocument")
	case isPanelConfig:
		rep.Variant = "panel-config"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "panel-config",
			Detail: "config.php: DB_CONNECT dsn/user/pass + Telegram forwarding ($TGsend, $chat_id, $token) + $Dir/$repeats",
		})
		for _, rx := range []struct {
			key string
			re  *regexp.Regexp
		}{
			{"db_dsn", dsnRe}, {"db_user", userRe}, {"db_pass", passRe},
			{"tg_chat_id", chatRe}, {"tg_token", tokenRe}, {"dir", dirRe},
		} {
			if m := rx.re.FindStringSubmatch(text); m != nil {
				fields[rx.key] = m[1]
			}
		}
		if tok := fields["tg_token"]; tok != "" && grabberkit.IsTelegramToken(tok) {
			rep.AddIoc(tok)
		}
		if cid := fields["tg_chat_id"]; cid != "" && grabberkit.IsTelegramChatID(cid) {
			rep.AddIoc(cid)
		}
		rep.ConfigNotes = "panel config template: DB + Telegram forwarding fields (template placeholders in this corpus copy)"
	default:
		rep.Variant = "panel-template"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "panel",
			Detail: "PHP panel (Twig/Bootstrap) branded CollectorCrack / GetMineTeam",
		})
	}
	if strings.Contains(text, mGetMineTeam) {
		rep.AddIoc("https://" + mGetMineTeam)
	}
	if strings.Contains(text, mLolzGuru) {
		rep.AddIoc("https://" + mLolzGuru)
	}
}

func hasKitConstants(decoded []string) bool {
	var hasGate, hasMarker bool
	for _, s := range decoded {
		s = strings.TrimRight(s, "\x00")
		if s == mDefaultGate {
			hasGate = true
		}
		if s == "Hack" || s == "huiopqj" || s == "Desktop" {
			hasMarker = true
		}
	}
	return hasGate && hasMarker
}

// decodeHexLdstr decodes a space-separated hex string ("71 77 65 ...")
// into ASCII.
func decodeHexLdstr(s string) (string, bool) {
	parts := strings.Split(s, " ")
	out := make([]byte, 0, len(parts))
	for _, p := range parts {
		var v byte
		if _, err := fmt.Sscanf(p, "%02x", &v); err != nil {
			return "", false
		}
		out = append(out, v)
	}
	return string(out), true
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
