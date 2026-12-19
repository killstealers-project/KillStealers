// stormkittyextractor - static config/IOC extractor for the StormKitty
// lineage rounds (v0.4.5): the classic Neko-era and 2025 upstream
// stubs and the AppHelper successor generation.
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3). Static
// analysis only - the sample is never executed, interpreted or
// emulated.
//
// Config storage (both generations):
//
//	"CRYPTED:<base64>" / "ENCRYPTED:<base64>" = AES-256-CBC(PKCS7)
//	key/IV = one PBKDF2-HMAC-SHA1 (1000 iters) stream over
//	         password = the ASCII URL "https://github.com/LimerBoy/StormKitty"
//	          (classic + 2025 generation; the password bytes are compiled
//	          into StringsCrypt.cs)
//	         salt     = ff 40 bf 6f 17 03 71 77 e7 79 fc 70 4f 20 72 9c
//	(unbuilt stubs instead carry the "--- <Field> ---" placeholders)
//
// The AppHelper generation rekeys StringsCrypt; its salt and password
// are <PrivateImplementationDetails> static arrays. The extractor
// walks the metadata FieldRVA table (0x1D), collects the 16-byte salt
// candidates and the printable password candidates, and brute-forces
// the PBKDF2 combos against the first CRYPTED: literal until one
// decrypts with valid PKCS7 - the same static technique proven on the
// corpus pair 167088d8/7eef7f97 (recovered password
// "AppHelper/3f91261f7b4b4f6a948e", salt 8e452674fc6c3d5afb3a...).
//
// Lineage policy (mirrors the MeltStealer/PryntStealer extractors):
// the classic URL/salt/prefix constants are StormKitty-LINEAGE values
// shared with the covered fork families - they decrypt config and
// feed components, but identification requires the generation's own
// identity (Neko wide / StormKitty namespaces for the classic, the
// AppHelper battery for the successor). Rebrand branding strings
// (MeltStealer / PryntStealer) are detected and reported as the
// covered-fork boundary.
package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const version = "1.0.0"
const familyLabel = "StormKitty"

var (
	tgTokenRe   = regexp.MustCompile(`\b\d{8,10}:AA[A-Za-z0-9_-]{30,40}\b`)
	b64Re       = regexp.MustCompile(`^[A-Za-z0-9+/=]+$`)
	placeholder = regexp.MustCompile(`^--- .* ---$`)
	xlmRe       = regexp.MustCompile(`^G[A-Z2-7]{55}$`)
	moneroRe    = regexp.MustCompile(`^4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}$`)
	ltcRe       = regexp.MustCompile(`^[LM][a-km-zA-HJ-NP-Z1-9]{26,33}$`)
	anonKeyRe   = regexp.MustCompile(`^[A-Za-z0-9]{25,45}$`)
)

func a(name string) []byte { return anchor(name) }

// decodeB64 decodes a base64 body tolerantly: strips trailing padding
// and decodes raw (the corpus literals are stored unpadded).
func decodeB64(s string) ([]byte, bool) {
	t := strings.TrimRight(s, "=")
	if t == "" || len(t)%4 == 1 {
		return nil, false
	}
	out, err := base64.RawStdEncoding.DecodeString(t)
	if err != nil || len(out) == 0 || len(out)%16 != 0 {
		return nil, false
	}
	return out, true
}

func findAny(data []byte, names ...string) int {
	for _, n := range names {
		if off := grabberkit.FindASCII(data, string(a(n))); len(off) > 0 {
			return off[0]
		}
	}
	return -1
}

func findAnyWide(data []byte, names ...string) int {
	for _, n := range names {
		if off := grabberkit.FindWide(data, string(a(n))); len(off) > 0 {
			return off[0]
		}
	}
	return -1
}

// ------------------------------------------------------------ key material --

func fieldRVAKeyCandidates(pe *grabberkit.PEFile, meta *grabberkit.CLIMeta) (salts [][]byte, pws [][]byte) {
	t, err := meta.T()
	if err != nil {
		return nil, nil
	}
	rows := t.Rows(0x1D)
	for rid := 1; rid <= rows && rid <= 512; rid++ {
		row := t.RowData(0x1D, rid)
		if len(row) < 4 {
			continue
		}
		rva := uint32(row[0]) | uint32(row[1])<<8 | uint32(row[2])<<16 | uint32(row[3])<<24
		off, ok := pe.RVAToOff(rva)
		if !ok || off+16 > len(pe.Data) {
			continue
		}
		salts = append(salts, pe.Data[off:off+16])
		for _, n := range []int{20, 24, 30, 32, 34, 36, 37, 40, 48, 64} {
			if off+n > len(pe.Data) {
				continue
			}
			seg := pe.Data[off : off+n]
			if grabberkit.IsMostlyPrintable(seg) && seg[0] >= 0x20 {
				pws = append(pws, seg)
			}
		}
	}
	return salts, pws
}

func decryptCombo(pw, salt, ct []byte) (string, bool) {
	dk := grabberkit.PBKDF2SHA1(pw, salt, 1000, 48)
	pt, ok := grabberkit.AESCBCDecrypt(dk[:32], dk[32:48], ct)
	if !ok {
		return "", false
	}
	s := strings.TrimRight(string(pt), "\x00")
	if s == "" {
		return "", false
	}
	return s, true
}

func isPlausibleConfig(s string) bool {
	if len(s) < 3 || len(s) > 512 {
		return false
	}
	printable := 0
	for _, r := range s {
		if r >= 0x20 && r < 0x7f {
			printable++
		}
	}
	return printable*4 > len(s)*3
}

// recoverAppHelperKey brute-forces the FieldRVA salt/password
// candidates against the first CRYPTED literal.
func recoverAppHelperKey(pe *grabberkit.PEFile, meta *grabberkit.CLIMeta, cts [][]byte) ([]byte, []byte, string, bool) {
	if len(cts) == 0 {
		return nil, nil, "", false
	}
	salts, pws := fieldRVAKeyCandidates(pe, meta)
	seenSalt := map[string]bool{}
	for _, salt := range salts {
		if seenSalt[string(salt)] {
			continue
		}
		seenSalt[string(salt)] = true
		seenPw := map[string]bool{}
		for _, pw := range pws {
			if seenPw[string(pw)] {
				continue
			}
			seenPw[string(pw)] = true
			if s, ok := decryptCombo(pw, salt, cts[0]); ok && isPlausibleConfig(s) {
				return pw, salt, s, true
			}
		}
	}
	return nil, nil, "", false
}

// --------------------------------------------------------------- classify --

func nameFromValue(s string) (kind, label string) {
	switch {
	case grabberkit.IsTelegramToken(s):
		return "telegram_token", "TelegramAPI"
	case grabberkit.IsTelegramChatID(s):
		return "telegram_chat", "TelegramID"
	case grabberkit.IsDiscordWebhook(s):
		return "discord_webhook", "Webhook"
	case strings.HasPrefix(s, "bc1"):
		return "clipper_btc", "ClipperAddresses[btc]"
	case strings.HasPrefix(s, "0x") && len(s) == 42:
		return "clipper_eth", "ClipperAddresses[eth]"
	case moneroRe.MatchString(s):
		return "clipper_xmr", "ClipperAddresses[xmr]"
	case xlmRe.MatchString(s):
		return "clipper_xlm", "ClipperAddresses[xlm]"
	case ltcRe.MatchString(s):
		return "clipper_ltc", "ClipperAddresses[ltc]"
	case strings.HasPrefix(s, "r") && anonKeyRe.MatchString(s) && len(s) >= 24:
		return "clipper_xrp", "ClipperAddresses[xrp]"
	case strings.HasPrefix(s, "q") && len(s) == 42:
		return "clipper_bch", "ClipperAddresses[bch]"
	case anonKeyRe.MatchString(s):
		return "api_key", "AnonFileApiKey"
	case grabberkit.IsHTTPURL(s):
		return "url", "value"
	default:
		return "value", "value"
	}
}

func addValueIoc(rep *grabberkit.Report, s string) {
	kind, _ := nameFromValue(s)
	switch kind {
	case "clipper_btc":
		rep.Iocs.BtcWallets = append(rep.Iocs.BtcWallets, s)
	case "clipper_eth":
		rep.Iocs.EthWallets = append(rep.Iocs.EthWallets, s)
	default:
		rep.AddIoc(s)
	}
}

// ------------------------------------------------------------------ main --

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[StormKitty] usage: stormkittyextractor <sample-path>")
		os.Exit(2)
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "[StormKitty] %v\n", err)
		os.Exit(1)
	}
	rep := grabberkit.NewReport(familyLabel, version, os.Args[1], data)
	fmt.Printf("[StormKitty] analyzing %s (%d bytes)\n", os.Args[1], len(data))

	if len(data) > 192<<20 {
		rep.Notes = "input exceeds the 192 MB anchor-scan ceiling; identified:false"
		_ = rep.EmitChecked()
		os.Exit(0)
	}

	if data[0] == 'M' && data[1] == 'Z' {
		runPE(data, rep)
	} else {
		runSource(data, rep)
	}
	if err := rep.EmitChecked(); err != nil {
		fmt.Fprintf(os.Stderr, "[StormKitty] %v\n", err)
		os.Exit(1)
	}
}

func runPE(data []byte, rep *grabberkit.Report) {
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		rep.Notes = "PE parse failure: " + err.Error()
		return
	}
	if !pe.IsDotNet() {
		rep.Notes = "native PE without a CLR directory; not a StormKitty form"
		return
	}
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		rep.Notes = "CLI metadata parse failure: " + err.Error()
		return
	}

	// ---- identification ----
	hasSalt := findAny(data, "sk_salt") >= 0
	hasURL := findAny(data, "sk_url") >= 0
	nekoOff := findAnyWide(data, "neko")
	brandMelt := findAnyWide(data, "melt_brand") >= 0
	brandPrynt := findAny(data, "prynt_brand") >= 0

	ahScore := 0
	for _, n := range []string{"ah_apphelper", "ah_core", "ah_tg", "ah_collector",
		"ah_swapper", "ah_keylog", "ah_httpdbg", "ah_stage2", "ah_mppref",
		"ah_keepass", "ah_remote", "ah_secondstage", "ah_stayawake", "ah_anonnew"} {
		if findAnyWide(data, n) >= 0 || findAny(data, n) >= 0 {
			ahScore++
		}
	}
	isAppHelper := ahScore >= 6 && findAnyWide(data, "ah_apphelper") >= 0

	nsScore := 0
	for _, n := range []string{"tg_ns", "implant_ns", "stealer_ns"} {
		if findAny(data, n) >= 0 {
			nsScore++
		}
	}
	classicScore := 0
	for _, n := range []string{"neko", "nsfw", "cliprepl", "msgid", "history", "startdelay"} {
		if findAnyWide(data, n) >= 0 {
			classicScore++
		}
	}
	isClassic := hasSalt && hasURL && nekoOff >= 0 && classicScore >= 1
	is2025 := hasSalt && hasURL && nsScore >= 1 && findAnyWide(data, "msgid") >= 0 && !brandMelt && !brandPrynt && !isClassic

	switch {
	case brandMelt || brandPrynt:
		rep.Notes = "covered fork-family branding detected (MeltStealer/PryntStealer rebrand of the StormKitty lineage); not identified as upstream StormKitty - see those families"
		return
	case !isClassic && !is2025 && !isAppHelper:
		if hasSalt && hasURL {
			rep.Notes = "lineage key material present but no generation identity; not identified (fork family boundary)"
		} else {
			rep.Notes = "no StormKitty generation identity; not this family"
		}
		return
	}
	rep.Identified = true

	// ---- #US walk ----
	us, ok := meta.Stream("#US")
	var usStrings []grabberkit.USString
	if ok {
		usStrings = grabberkit.DualWalkUS(us)
		fmt.Printf("[StormKitty] #US heap: %d user strings\n", len(usStrings))
	}

	var cts [][]byte          // raw ciphertexts (CRYPTED:/ENCRYPTED:)
	var placeholders []string // unbuilt config
	var plainStrings []string
	for _, s := range usStrings {
		t := s.Text
		switch {
		case placeholder.MatchString(t):
			placeholders = append(placeholders, t)
		case strings.HasPrefix(t, string(a("sk_crypted"))) || strings.HasPrefix(t, string(a("sk_encrypted"))):
			b64 := t[len(a("sk_crypted")):]
			if b64Re.MatchString(b64) && len(b64) >= 8 {
				if ct, ok := decodeB64(b64); ok {
					cts = append(cts, ct)
				}
			}
		default:
			if len(t) >= 6 {
				plainStrings = append(plainStrings, t)
			}
		}
	}

	if isAppHelper {
		rep.Variant = "apphelper-generation"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "identity", Detail: "AppHelper successor generation (Collector/Swapper/KeyLog/AppHelper namespaces; AppCore.exe delivery)"},
			grabberkit.Comp{Type: "battery", Detail: fmt.Sprintf("%d of 14 AppHelper generation anchors", ahScore)},
		)
		for _, n := range []string{"ah_httpdbg", "ah_stage2", "ah_mppref", "ah_mpproc",
			"ah_keepass", "ah_remote", "ah_secondstage", "ah_stayawake"} {
			if findAnyWide(data, n) >= 0 {
				rep.Components = append(rep.Components, grabberkit.Comp{Type: "anchor", Detail: n})
			}
		}
		if findAny(data, "ah_anonnew") >= 0 {
			rep.AddIoc(string(a("ah_anonnew")))
		}
		if findAny(data, "ah_dlurl") >= 0 {
			rep.AddIoc(string(a("ah_dlurl")))
		}
		if findAnyWide(data, "ah_discord_api") >= 0 {
			rep.AddIoc(string(a("ah_discord_api")))
		}
	} else if isClassic {
		rep.Variant = "stub-neko-generation"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "identity", Detail: "classic Neko-era StormKitty stub (Neko wide + PBKDF2 chain + namespace set)"},
		)
	} else {
		rep.Variant = "stub-2025-generation"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "identity", Detail: "StormKitty-2025 upstream stub (both namespaces + editable-message keylog archives; no fork branding)"},
		)
	}

	// raw wide-string fallback: scan for the UTF-16LE prefix needles
	// directly (alignment-independent) and expand the base64 body from
	// each hit - robust against #US heap layout ambiguity; the classic
	// corpus stores its literals in the ENCRYPTED: form
	for _, pfxName := range []string{"sk_crypted", "sk_encrypted"} {
		pfx := string(a(pfxName))
		for _, off := range grabberkit.FindWide(data, pfx) {
			body := []byte{}
			for k := off + len(pfx)*2; k+1 < len(data); k += 2 {
				r := rune(int16(data[k]) | int16(data[k+1])<<8)
				if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') ||
					(r >= '0' && r <= '9') || r == '+' || r == '/' || r == '=' {
					body = append(body, byte(r))
				} else {
					break
				}
			}
			if len(body) >= 8 {
				if ct, ok := decodeB64(string(body)); ok {
					cts = append(cts, ct)
				}
			}
		}
	}

	// ---- decryption ----
	scheme := "AES-256-CBC/PKCS7 over CRYPTED:/ENCRYPTED: #US literals"
	kdf := "PBKDF2-HMAC-SHA1 1000 iters"
	seenCt := map[string]bool{}
	uniq := cts[:0]
	for _, ct := range cts {
		if !seenCt[string(ct)] {
			seenCt[string(ct)] = true
			uniq = append(uniq, ct)
		}
	}
	cts = uniq
	if len(cts) > 0 {
		if isAppHelper {
			pw, salt, first, ok2 := recoverAppHelperKey(pe, meta, cts)
			if ok2 {
				fmt.Printf("[StormKitty] AppHelper key material recovered statically\n")
				rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
					Scheme: scheme, KDF: kdf,
					Notes: "salt+password recovered from the sample's FieldRVA static arrays (AppHelper rekeyed chain)",
				})
				_ = first
				decryptAll(rep, cts, pw, salt, plainStrings, placeholders)
			} else {
				rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
					Scheme: scheme, KDF: kdf,
					Notes: "CRYPTED: literals present but the rekeyed salt/password pair was not recoverable statically",
				})
				rep.ConfigNotes = "encrypted config present; key material not recoverable (documented limitation)"
			}
		} else {
			rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
				Scheme: scheme, KDF: kdf,
				Notes: "classic StringsCrypt chain (password = the LimerBoy/StormKitty ASCII URL itself)",
			})
			decryptAll(rep, cts, a("sk_url"), a("sk_salt"), plainStrings, placeholders)
		}
	} else if len(placeholders) > 0 {
		rep.Config["unbuilt_config"] = placeholders
		rep.ConfigNotes = "unbuilt stub: the --- Field --- placeholders are intact; no operator values compiled in"
		scanPlain(rep, plainStrings)
	} else {
		scanPlain(rep, plainStrings)
		rep.ConfigNotes = "no CRYPTED:/ENCRYPTED: literals in the #US heap"
	}
}

func decryptAll(rep *grabberkit.Report, cts [][]byte, pw, salt []byte, plainStrings, placeholders []string) {
	cfg := map[string]any{}
	used := map[string]bool{}
	for _, ct := range cts {
		s, ok := decryptCombo(pw, salt, ct)
		if !ok || !isPlausibleConfig(s) {
			continue
		}
		kind, label := nameFromValue(s)
		if used[s] {
			continue
		}
		used[s] = true
		addValueIoc(rep, s)
		if kind == "value" {
			prev, _ := cfg["values"].([]string)
			cfg["values"] = append(prev, s)
		} else {
			cfg[label] = s
		}
	}
	if len(placeholders) > 0 {
		cfg["unbuilt_config"] = placeholders
	}
	if len(cfg) > 0 {
		rep.Config = cfg
	}
	rep.ConfigNotes = "built sample: CRYPTED:/ENCRYPTED: values decrypted with the generation's PBKDF2/AES chain"
	scanPlain(rep, plainStrings)
}

var _ = fmt.Sprintf

func scanPlain(rep *grabberkit.Report, plainStrings []string) {
	for _, t := range plainStrings {
		if grabberkit.IsTelegramToken(t) || grabberkit.IsTelegramChatID(t) || grabberkit.IsDiscordWebhook(t) {
			rep.AddIoc(t)
		}
		if strings.HasPrefix(t, string(a("tgbase"))) {
			rep.Components = append(rep.Components, grabberkit.Comp{Type: "exfil_base", Detail: "https://api.telegram.org/bot (Telegram Bot API)"})
			break
		}
	}
}

func runSource(data []byte, rep *grabberkit.Report) {
	// source forms are text; compiled binaries (ELF, other non-MZ
	// formats) are not source material - reject before scoring so a
	// compiled extractor/kit binary can never identify as source.
	if !grabberkit.IsMostlyPrintable(data) {
		rep.Notes = "non-PE binary input is not a source form; not this family"
		return
	}
	score := 0
	for _, n := range []string{"author_hdr", "tg_ns", "implant_ns", "limerboy", "sk_url",
		"nsfw", "cliprepl", "neko", "msgid", "history", "startdelay", "sk_crypted",
		"ah_apphelper", "ah_core", "ah_collector"} {
		if bytes.Contains(data, a(n)) {
			score++
		}
	}
	if score < 4 {
		rep.Notes = "no StormKitty source identity; not this family"
		return
	}
	rep.Identified = true
	rep.Variant = "source"
	rep.Components = append(rep.Components,
		grabberkit.Comp{Type: "source", Detail: fmt.Sprintf("StormKitty source text (%d anchors)", score)})
	// unbuilt config placeholder scan
	ph := []string{}
	for _, line := range strings.Split(string(data), "\n") {
		t := strings.TrimSpace(line)
		if placeholder.MatchString(t) {
			ph = append(ph, t)
		}
	}
	if len(ph) > 0 {
		rep.Config["unbuilt_config"] = ph
	}
	// telegram token in source?
	for _, m := range tgTokenRe.FindAllString(string(data), 8) {
		rep.AddIoc(m)
	}
	if bytes.Contains(data, a("sk_salt")) {
		rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
			Scheme: "AES-256-CBC/PKCS7 over CRYPTED: literals",
			KDF:    "PBKDF2-HMAC-SHA1 1000 iters",
			Notes:  "classic StringsCrypt constants present in source",
		})
	}
}
