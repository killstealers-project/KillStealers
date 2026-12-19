// RedMetaSuiteExtractor — KillStealers real extractor for the RedLine /
// Meta stealer lineage (replaces the v0.2.0 stand-in stub, v0.4.2).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = working
// sample path, [RedMeta] progress lines, RedMetaSuite_extractor_output.json
// written to the CWD and announced with KSEXTRACT:JSONFILE:<path>, exit 0
// unless operationally broken.
//
// Material (rules/redmeta_suite.yar, byte-verified anchors):
//
//	RedLine  — .NET WCF stealer, B64+XOR config, marker-interleave strings
//	           (type names / 'as21' inserted into real strings, stripped at
//	           runtime by StringDecrypt), hardcoded WCF auth key
//	           c74790bd166600f1f665c8ce201776eb, module classes AllWallets /
//	           RosComNadzor / PartsSender / FullInfoSender / ConfigReader /
//	           ConnectionProvider / EntityResolver / BrEx, net.tcp C2,
//	           --proxy-server shortcut hijack IOC.
//	Meta     — RedLine successor: WCF auth 2a5583aca2535aad03d3989b4fac929b,
//	           renamed FieldRoot* / GClass* classes, SmartAssembly-style
//	           AES-256-CBC string vault keyed 'Announcers', AMETA* unbuilt
//	           template placeholders, Cyrillic-homoglyph infection-marker dir.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"encoding/base64"
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.1"
	familyLabel = "RedMetaSuite"

	redlineAuth = "c74790bd166600f1f665c8ce201776eb"
	metaAuth    = "2a5583aca2535aad03d3989b4fac929b"
)

// marker-interleave tokens stripped by the runtime StringDecrypt
// (suite: REDLINE_MARKER_INTERLEAVE_STRINGS + the 'as21' campaign variant).
var interleaveMarkers = []string{"Environment", "Generic", "FileInfo", "Cryptography", "Linq", "FileStream", "as21"}

// suite rule REDLINE_MARKER_INTERLEAVE_STRINGS: exact obfuscated
// literals (identification-grade); the generic marker sweep below is
// extraction-only and never identifies on its own (framework strings
// like 'System.Collections.Generic' legitimately carry marker tokens).
var suiteInterleaves = []string{
	"LEnvironmentogiEnvironmentn DatEnvironmenta",
	"CoCryptographyokieCryptographys",
	"OFileInfopeFileInfora GFileInfoX StabFileInfole",
	"ExtGenericension CooGenerickies",
	"cFileStreamredFileStreamit_cFileStreamardFileStreams",
	"ApGenericpDaGenericta\\RGenericoamiGenericng\\",
	"OpLinqera GLinqX",
}

var redlineClasses = []string{"AllWallets", "RosComNadzor", "PartsSender", "FullInfoSender",
	"ConfigReader", "ConnectionProvider", "EntityResolver", "BrEx"}

var metaClasses = []string{"FieldRoot13", "GClass1", "FieldRootReaderSql", "Extembus",
	"DeviceMonitor", "WinApiFile", "BerkeleyDB"}

// documented Meta SmartAssembly-style AES vault key material (suite:
// META_AES_VAULT_KEYS; Keys = B64(XOR(B64(x),'Announcers'))).
var metaVaultKeys = []string{
	"FV40ACQFNSomHjU6PAMFBjQ9Hh0MAA1dEDglFTwmcBcNOEFdBj0wAxQoBioWAw8RPBkTXSJfLyAuIUJO",
	"JRQsKS8AISskJhhcIwEnBjIMSxgPODw+LzstPCcncVc=",
}

var (
	tgBotRe  = regexp.MustCompile(`\b5999607860:[A-Za-z0-9_-]{30,40}`)
	proxyRe  = regexp.MustCompile(`--proxy-server="?([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]+"?`)
	netTCPRe = regexp.MustCompile(`net\.tcp://[0-9A-Za-z\.\-:]+`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[RedMeta] usage: redmetaextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[RedMeta] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[RedMeta] analyzing %s (%d bytes)\n", path, len(data))

	fields := map[string]any{}
	iocs := &grabberkit.Iocs{}
	var comps []grabberkit.Comp
	identified := false
	variant := ""
	notes := []string{}

	// ---- anchor inventory -------------------------------------------------
	has := func(s string) bool {
		return grabberkit.FindASCII(data, s) != nil || grabberkit.FindWide(data, s) != nil
	}
	hits := func(list []string) []string {
		var out []string
		for _, s := range list {
			if has(s) {
				out = append(out, s)
			}
		}
		return out
	}

	rlAuth := has(redlineAuth)
	mAuth := has(metaAuth)
	rlCls := hits(redlineClasses)
	mCls := hits(metaClasses)
	tplIP := has("AMETASTEALERSTUBIP:AMETASTEALERSTUBPORT")
	tplID := has("AMETAIDFORREPLACE")
	announcers := has("Announcers")
	builderMod := has("RedlineBuilder")
	dnlib := has("dnlib.DotNet")
	arguments := has("Arguments")
	panelSvc := has("RedLineService")
	proxyIOC := proxyRe.Match(data)
	tgBot := tgBotRe.Match(data)

	// ---- candidate strings (#US when .NET, else raw ASCII+UTF-16) --------
	var strs []string
	isPE := len(data) > 2 && data[0] == 'M' && data[1] == 'Z'
	dotnet := false
	if isPE {
		if pe, err := grabberkit.NewPEFile(data); err == nil {
			if m, err := grabberkit.CLIMetadata(pe); err == nil {
				if us, ok := m.Streams["#US"]; ok && us[1] > 0 {
					dotnet = true
					for _, u := range grabberkit.DualWalkUS(m.MD[us[0] : us[0]+us[1]]) {
						strs = append(strs, u.Text)
					}
				}
			}
		}
	}
	// The interleave battery also sits OUTSIDE the #US heap in some
	// builds (the v20.2 Kurome template keeps it in embedded data) - the
	// raw ASCII/UTF-16 sweeps run regardless of the managed-walk result.
	strs = append(strs, grabberkit.ASCIIStrings(data, 6)...)
	strs = append(strs, grabberkit.WideStrings(data, 6)...)
	uniq := map[string]bool{}
	var cand []string
	for _, s := range strs {
		if !uniq[s] {
			uniq[s] = true
			cand = append(cand, s)
		}
	}

	// ---- marker-interleave battery ----------------------------------------
	// identification-grade signals: exact suite literals, and 'as21'
	// campaign interleave (no framework string legitimately contains it).
	suiteInterleaveHits := hits(suiteInterleaves)
	var battery []string
	interleaveSeen := 0
	as21Hits := 0
	for _, s := range cand {
		marked := strings.Contains(s, "Environment") || strings.Contains(s, "Generic") ||
			strings.Contains(s, "FileInfo") || strings.Contains(s, "as21")
		if !marked {
			continue
		}
		// wide runs bleed into adjacent heap data; keep the ASCII prefix
		s = asciiPrefix(s)
		if len(s) < 6 {
			continue
		}
		t := s
		for _, m := range interleaveMarkers {
			t = strings.ReplaceAll(t, m, "")
		}
		if t != s && len(t) >= 4 {
			battery = append(battery, t)
			interleaveSeen++
			if strings.Contains(s, "as21") {
				as21Hits++
			}
		}
	}
	battery = dedup(battery)

	// ---- identification gates (suite-parity) -------------------------------
	switch {
	case rlAuth && len(rlCls) >= 1:
		identified, variant = true, "redline stub (WCF auth + module classes)"
	case len(suiteInterleaveHits) >= 2:
		identified, variant = true, "redline string battery (marker-interleave literals)"
	case as21Hits >= 2:
		identified, variant = true, "redline string battery ('as21' campaign interleave)"
	case len(rlCls) >= 4 && has("net.tcp://"):
		identified, variant = true, "redline module-class cluster"
	case mAuth && len(mCls) >= 1:
		identified, variant = true, "meta stub (WCF auth + renamed classes)"
	case mAuth && announcers:
		identified, variant = true, "meta stub (WCF auth + Announcers vault)"
	case tplIP || tplID:
		identified, variant = true, "meta unbuilt stub template (AMETA placeholders)"
	case builderMod && dnlib && arguments && len(hits([]string{"build.exe", "IP Not specified", "ID Not specified", "-ip", "-key"})) >= 2:
		identified, variant = true, "builder (dnlib config patcher)"
	case panelSvc && len(hits([]string{"GuestLinksDb", "GuestFilesDb", "UserLogsDb", "CookieHelper", "IpDb", "X-Forwarded-For"})) >= 3:
		identified, variant = true, "c2 panel binary"
	}

	// panel-data JSON / wallet-parser config files. v1.0.1: non-PE ONLY -
	// the wallet-name battery (Armory/Atomic/Coinomi/Electrum/Exodus/
	// Guarda/Jaxx/wallet.dat) is carried by every wallet-grabbing stealer
	// binary (Crip og.exe, Astral.dll, ZeroStub.exe all tripped 6-of-8);
	// the suite rule targets the panel's *data files*.
	if !identified && !isPE && len(data) < 1<<20 {
		g := hits([]string{"GrabBrowsers", "GrabWallets", "GrabDiscord", "GrabTelegram",
			"AntiDuplicate", "BlacklistedCountry", "GrabPaths", "TelegramBotToken", "DDPatterns"})
		if len(g) >= 5 {
			identified, variant = true, "c2 panel settings file"
			fields["panel_settings_markers"] = g
		}
	}
	if !identified && !isPE && len(data) < 1<<20 {
		w := hits([]string{"Armory", "\"Atomic\"", "Coinomi", "Electrum", "Exodus", "Guarda", "\"Jaxx\"", "wallet.dat"})
		if len(w) >= 6 {
			identified, variant = true, "wallet parser config"
			fields["wallet_targets"] = w
		}
	}

	if !identified {
		fmt.Println("[RedMeta] no RedLine/Meta anchors; not this family")
		return rep.EmitChecked()
	}

	rep.Identified = true
	rep.Variant = variant
	fmt.Printf("[RedMeta] identified: %s\n", variant)

	// ---- extraction --------------------------------------------------------
	if rlAuth {
		fields["wcf_auth"] = redlineAuth
		comps = append(comps, grabberkit.Comp{Type: "stub", Detail: "RedLine WCF auth key " + redlineAuth})
	}
	if mAuth {
		fields["wcf_auth"] = metaAuth
		comps = append(comps, grabberkit.Comp{Type: "stub", Detail: "Meta WCF auth key " + metaAuth})
	}
	if len(rlCls) > 0 {
		fields["module_classes"] = rlCls
	}
	if len(mCls) > 0 {
		fields["renamed_classes"] = mCls
	}
	if len(battery) > 0 {
		fields["string_battery_count"] = len(battery)
		if len(battery) > 48 {
			battery = battery[:48]
		}
		fields["deobfuscated_strings"] = battery
		notes = append(notes, fmt.Sprintf("%d marker-interleave strings deobfuscated (type-name/'as21' markers stripped)", interleaveSeen))
	}
	for _, u := range netTCPRe.FindAllString(string(data), 8) {
		iocs.C2 = appendUnique(iocs.C2, u)
	}
	if proxyIOC {
		m := proxyRe.FindString(string(data))
		iocs.Other = appendUnique(iocs.Other, "browser-lnk proxy hijack: "+m)
		fields["proxy_ioc"] = m
	}
	if tgBot {
		iocs.TelegramTokens = appendUnique(iocs.TelegramTokens, tgBotRe.FindString(string(data)))
	}
	if announcers {
		var vk []string
		for _, k := range metaVaultKeys {
			if has(k) {
				vk = append(vk, k)
			}
		}
		fields["aes_vault_master"] = "Announcers"
		if len(vk) > 0 {
			fields["aes_vault_keys"] = vk
			notes = append(notes, "SmartAssembly-style AES-256-CBC vault: master 'Announcers', documented key literals present")
		}
	}
	if tplIP || tplID {
		fields["template_placeholders"] = []string{"AMETASTEALERSTUBIP:AMETASTEALERSTUBPORT", "AMETAIDFORREPLACE"}
		notes = append(notes, "unbuilt template: AMETA config placeholders still present (builder template or operator's unbuilt stub)")
	}

	// Cyrillic homoglyph infection marker (Meta): Microsoft\Wind?ws with U+043E
	if strings.Contains(string(data), "Wind\u043Ews") {
		fields["infection_marker_dir"] = "Microsoft\\Wind\u043Ews (Cyrillic homoglyph o)"
	}

	// built-config chain: B64-XOR-B64 with a sibling key string
	if arguments && dotnet {
		if cfg, key, ok := recoverBuiltConfig(cand); ok {
			fields["built_config"] = cfg
			fields["config_key"] = key
			notes = append(notes, "built config recovered via the B64-XOR-B64 Arguments chain")
		} else {
			notes = append(notes, "built config chain not recoverable on this layer (packed or template stub)")
		}
	}

	// packed delivery note (confuserex2-class fixture path)
	if isPE && !dotnet && rlAuth {
		notes = append(notes, "packed delivery layer: WCF/class anchors visible in the packed image; unpack for full extraction")
	}

	if len(notes) > 0 {
		rep.Notes = strings.Join(notes, "; ")
	}
	rep.Config = fields
	if len(iocs.C2) > 0 || len(iocs.TelegramTokens) > 0 || len(iocs.Other) > 0 {
		rep.Iocs = iocs
	}
	rep.Components = comps
	return rep.EmitChecked()
}

// recoverBuiltConfig tries the documented B64-XOR-B64 chain over the #US
// corpus: Arguments-shaped base64 strings XORed with sibling key strings.
func recoverBuiltConfig(cands []string) (string, string, bool) {
	var b64s, keys []string
	for _, s := range cands {
		if len(s) >= 16 && len(s) <= 4096 && grabberkit.LooksBase64(s) {
			b64s = append(b64s, s)
			if len(b64s) >= 64 {
				break
			}
		}
	}
	for _, s := range cands {
		if len(s) >= 4 && len(s) <= 128 && !grabberkit.LooksBase64(s) {
			keys = append(keys, s)
			if len(keys) >= 32 {
				break
			}
		}
	}
	for _, ct := range b64s {
		inner, err := base64.StdEncoding.DecodeString(strings.TrimRight(ct, "="))
		if err != nil || len(inner) < 8 {
			continue
		}
		for _, k := range keys {
			out := make([]byte, len(inner))
			for i := 0; i < len(inner); i++ {
				out[i] = inner[i] ^ k[i%len(k)]
			}
			if pt, err := base64.StdEncoding.DecodeString(strings.TrimRight(string(out), "=")); err == nil &&
				len(pt) >= 6 && grabberkit.IsMostlyPrintable(pt) {
				if strings.Contains(string(pt), ":") || strings.Contains(string(pt), "|") {
					return string(pt), k, true
				}
			}
		}
	}
	return "", "", false
}

// asciiPrefix returns the leading printable-ASCII prefix of a decoded
// string, stopping at the first control or non-ASCII rune (the UTF-16
// sweeps bleed into adjacent heap data).
func asciiPrefix(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7F {
			return s[:i]
		}
	}
	return s
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func appendUnique(in []string, v string) []string {
	for _, x := range in {
		if x == v {
			return in
		}
	}
	return append(in, v)
}
