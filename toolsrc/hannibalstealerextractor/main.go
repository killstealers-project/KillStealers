// HannibalStealerExtractor — KillStealers family extractor for the
// hannibal-Stealer paid-source kit (.NET 4.8 WinExe, CefSharp masquerade,
// Telegram/private-server exfil; Config.cs statics -> #US archetype).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = sample
// path, [HannibalStealer] progress lines, HannibalStealer_extractor_output.json
// + KSEXTRACT:JSONFILE marker, exit 0 unless operationally broken.
//
// Config storage (from the v0.3 analysis, work/analysis/hannibal-stealer):
// the paid source is a decompilation-to-project export of the shipped stub;
// in a compiled hannibal1.exe every Config.cs static (language, token, id,
// ApiUrl, myPrivateServer, the ten clipper addresses in Patterns.cs shapes)
// is a plain ldstr in the #US heap. No family crypto over the config; the
// only crypto is victim-data decryption (Chromium AES-GCM v10/v20, NSS,
// DPAPI). Extraction walks the #US heap for the documented shapes:
//   tg token  = \d{8,10}:[A-Za-z0-9_-]{35}
//   chat id   = all-digit string within +/-0x100 heap bytes of the token
//   wallets   = Patterns.cs regexes (btc/eth/usdt/xmr/xlm/xrp/ltc/nec/bch/dash)
//   private   = http(s)://.../uploads
//   consts    = https://api.telegram.org/bot, language en/ru
//
// Identification only via family-specific markers (apiKey license constant,
// SCef.WindowsAdapter staging dir, t.me/CoderSharp, PathsCV20/commandT v20
// launcher, 127.0.0.1/uploads default server); the CefSharp.BrowsersSubprocess
// masquerade is weight-1 (shared with the Mars/Gremlin lineage) and never
// identifies alone.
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
	familyLabel = "HannibalStealer"
)

// Kit constants (from the analysis + source; detection markers, not secrets).
const (
	kitAPIKey          = "gggf980fd98f98fd980fd890f98f09f08fd980fd909uitu94U098089U4TJ908ERGJ098R089GAR09G90ADRG098AR089GR908GAD90RG"
	kitStaging         = "SCef.WindowsAdapter"
	kitCoderSharp      = "t.me/CoderSharp"
	kitPrivateServer   = "http://127.0.0.1/uploads"
	kitTelegramBotURL  = "https://api.telegram.org/bot"
	kitMasquerade       = "CefSharp.BrowsersSubprocess"
)

var (
	tgTokenRe   = regexp.MustCompile(`^\d{8,10}:[A-Za-z0-9_\-]{35}$`)
	privateRe   = regexp.MustCompile(`^https?://.*/uploads$`)
	walletRes   = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"btc", regexp.MustCompile(`^(bc1|[13])[a-zA-HJ-NP-Z0-9]{26,35}$`)},
		{"btc_bech32", regexp.MustCompile(`^(bc1|tb1)p?[a-z0-9]{26,62}$`)},
		{"usdtTRC20", regexp.MustCompile(`^T[A-Za-z0-9]{33}$`)},
		{"eth", regexp.MustCompile(`^0x[a-fA-F0-9]{40}$`)},
		{"xmr", regexp.MustCompile(`^4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}$`)},
		{"xlm", regexp.MustCompile(`^G[0-9a-zA-Z]{55}$`)},
		{"xrp", regexp.MustCompile(`^r[0-9a-zA-Z]{24,34}$`)},
		{"ltc", regexp.MustCompile(`^[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}$`)},
		{"nec", regexp.MustCompile(`^A[0-9a-zA-Z]{33}$`)},
		{"bch", regexp.MustCompile(`^((bitcoincash:)?(q|p)[a-z0-9]{41})`)},
		{"dash", regexp.MustCompile(`^X[1-9A-HJ-NP-Za-km-z]{33}$`)},
	}
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[HannibalStealer] usage: hannibalstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[HannibalStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[HannibalStealer] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[HannibalStealer] not a PE file; not this family")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[HannibalStealer] %v\n", err)
		return rep.EmitChecked()
	}
	if !pe.IsDotNet() {
		fmt.Println("[HannibalStealer] not a .NET assembly; not this family")
		return rep.EmitChecked()
	}
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		fmt.Printf("[HannibalStealer] %v\n", err)
		return rep.EmitChecked()
	}

	// ---- identification (family markers per anchors.json weighting) ----
	us, hasUS := meta.Stream("#US")
	usStrings := grabberkit.DualWalkUS(us)
	hasUSVal := func(sub string) bool {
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
	if hasUSVal(kitAPIKey) || bytesContains(data, kitAPIKey) {
		add(3, "apiKey-license-constant")
	}
	if hasUSVal(kitStaging) {
		add(3, kitStaging)
	} else if hasUS {
		// wide-ascii fallback for whole image
		if len(grabberkit.FindWide(data, kitStaging)) > 0 {
			add(3, kitStaging)
		}
	}
	if hasUSVal(kitCoderSharp) || bytesContains(data, kitCoderSharp) {
		add(3, kitCoderSharp)
	}
	if hasUSVal(kitPrivateServer) {
		add(2, kitPrivateServer)
	}
	if meta.StringsHeapSubstring("PathsCV20") {
		add(2, "PathsCV20")
	}
	if meta.StringsHeapSubstring("commandT") {
		add(2, "commandT")
	}
	if meta.StringsHeapSubstring(kitMasquerade) || bytesContains(data, kitMasquerade) {
		add(1, kitMasquerade)
	}
	if score < 3 {
		fmt.Printf("[HannibalStealer] marker score %d < 3; not this family\n", score)
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[HannibalStealer] identified via markers: %v (score=%d)\n", found, score)

	if !hasUS {
		rep.ConfigNotes = "identified .NET assembly without #US heap (obfuscated build): config literals relocated by the obfuscator"
		rep.Variant = "obfuscated_build"
		return rep.EmitChecked()
	}

	// ---- extraction: Config.cs statics from the #US heap ----
	fields := map[string]string{}
	addresses := map[string]string{}

	tokenIdx := -1
	for i, s := range usStrings {
		t := strings.TrimSpace(s.Text)
		if t == "" {
			continue
		}
		switch {
		case tgTokenRe.MatchString(t):
			if fields["tg_token"] == "" {
				fields["tg_token"] = t
				tokenIdx = i
				fmt.Printf("[HannibalStealer] tg token = %q\n", trunc(t, 60))
			}
		case privateRe.MatchString(t):
			if fields["myprivate_server"] == "" {
				fields["myprivate_server"] = t
				fmt.Printf("[HannibalStealer] private server = %q\n", t)
			}
		case t == kitTelegramBotURL:
			fields["api_url"] = t
		case t == "en" || t == "ru":
			if fields["language"] == "" {
				fields["language"] = t
			}
		default:
			for _, w := range walletRes {
				if w.re.MatchString(t) && addresses[w.name] == "" {
					addresses[w.name] = t
					fmt.Printf("[HannibalStealer] clipper wallet %s = %q\n", w.name, trunc(t, 50))
					break
				}
			}
		}
	}
	// chat id: all-digit (optionally negative) US string within +/-0x100
	// heap bytes of the token entry (analysis §5).
	if tokenIdx >= 0 {
		tokOff := usStrings[tokenIdx].Off
		for _, s := range usStrings {
			t := strings.TrimSpace(s.Text)
			if len(t) >= 6 && len(t) <= 15 && isNumeric(t) && abs(s.Off-tokOff) <= 0x100 {
				if fields["tg_chatid"] == "" {
					fields["tg_chatid"] = t
					fmt.Printf("[HannibalStealer] tg chat id = %q\n", t)
				}
			}
		}
	}

	// ---- IOCs + components ----
	if v := fields["tg_token"]; v != "" {
		rep.AddIoc(v)
	}
	if v := fields["tg_chatid"]; v != "" {
		rep.AddIoc(v)
	}
	if v := fields["myprivate_server"]; v != "" && v != kitPrivateServer {
		rep.AddIoc(v)
	}
	for name, w := range addresses {
		switch {
		case strings.HasPrefix(name, "btc"):
			rep.AddIoc(w)
		case name == "eth":
			rep.AddIoc(w)
		default:
			rep.AddIoc(w)
		}
	}
	rep.Components = append(rep.Components,
		grabberkit.Comp{Type: "stub", Detail: "hannibal-Stealer paid stub (SHARP namespace, CefSharp.BrowsersSubprocess masquerade, ~20 wallet targets, Chromium v20 CDP bypass via PathsCV20/commandT port 9222, crypto clipper)"})
	if len(addresses) > 0 {
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "clipper", Detail: fmt.Sprintf("%d clipper replacement wallets loaded (Patterns.cs regexes)", len(addresses))})
	}
	if v, ok := fields["tg_token"]; ok && v != "" {
		rep.Variant = "built_sample"
		rep.ConfigNotes = "operator Telegram config recovered from #US ldstr constants (token + chat id + private server + clipper wallets)"
	} else {
		rep.Variant = "unbuilt_stub"
		rep.ConfigNotes = "stub ships with empty token/id (paid-source default); ApiUrl + myPrivateServer + language constants present"
	}
	rep.Config["fields"] = fields
	if len(addresses) > 0 {
		rep.Config["clipper_addresses"] = addresses
	}
	fmt.Printf("[HannibalStealer] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
	return rep.EmitChecked()
}

func bytesContains(data []byte, s string) bool {
	if len(data) == 0 {
		return false
	}
	return strings.Contains(string(data), s)
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '-' {
		s = s[1:]
	}
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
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
