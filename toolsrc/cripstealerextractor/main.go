// CripStealerExtractor — KillStealers family extractor for the CripStealer
// kit (CloudStealer v1 open-source Tier 1 + the "Cracked By TROONIUM88"
// commercial edition).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [CripStealer] progress lines;
//	CripStealer_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/crip-stealer):
// v1 ships {{MACRO}} templates — the builder substitutes {{CLASS_PREFIX}},
// {{BUILD_ID}}, {{C2_IP}}, {{C2_PORTS}}, {{TIER}}, {{FLAGS}},
// {{AES_KEY_B64}}, {{RSA_PUB/PRIV_BLOB_B64}} and Roslyn-compiles a fresh
// polymorphic stub whose string literals are AES-256-CBC/PKCS7-encrypted as
// <PREFIX>Strings.Dec("<b64>") with base64 _k/_i constants in the generated
// Strings class. The cracked edition patches the prebuilt og.exe template
// with dnlib: %TGBOTTOKEN% %TGCHATIDLOL% %DISCORDWEBHOOKLOL% and the
// %..._PLACEHOLDER...% family (Discord bot/channel, Gofile enabled/token,
// Catbox enabled/userhash, CustomHttpUrl, StealthMode) become operator
// values ('%' literal = disabled). Logs: AES-256-GCM container magic
// 0xC5A73EF1 (LE F1 3E A7 C5); v1 wire: C5 A7 3E F1 | 01 | buildId16 |
// 01000000 | u64le len | payload on 3 random high ports.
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
	familyLabel = "CripStealer"
)

// Family-specific identification markers (analysis anchors.json).
const (
	mTGBotToken   = "%TGBOTTOKEN%"
	mTGChatID     = "%TGCHATIDLOL%"
	mDiscordHook  = "%DISCORDWEBHOOKLOL%"
	mTroonium     = "TROONIUM88"
	mBuilderTitle = "CripStealer Builder"
)

var (
	v1MagicBE = []byte{0xC5, 0xA7, 0x3E, 0xF1}
	v1MagicLE = []byte{0xF1, 0x3E, 0xA7, 0xC5}

	placeholderNameRe = regexp.MustCompile(`^%([A-Za-z]+?)(?:_PLACEHOLDER.*)?%$`)
	b64ishRe          = regexp.MustCompile(`^[A-Za-z0-9+/]{24,}={0,2}$`)

	// exfil endpoints present in the cracked stub template (analysis IOC set)
	exfilEndpoints = []string{
		"https://api.telegram.org/bot",
		"https://catbox.moe/user/api.php",
		"https://store.gofile.io/contents",
		"https://discord.com/api/v10/channels/",
		"https://ip-api.com/json/",
	}
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[CripStealer] usage: cripstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[CripStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[CripStealer] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		runPE(rep, data)
	} else {
		runSource(rep, data)
	}

	fmt.Printf("[CripStealer] identified=%v variant=%s iocs=%d\n",
		rep.Identified, rep.Variant, countIocs(rep.Iocs))
	return rep.EmitChecked()
}

func runPE(rep *grabberkit.Report, data []byte) {
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[CripStealer] %v\n", err)
		return
	}
	wide := func(s string) bool { return len(grabberkit.FindWide(data, s)) > 0 }

	// ---- identification gate (family-specific markers only) ----
	crackedStub := wide(mTGBotToken) || wide(mTGChatID) || wide(mDiscordHook) || wide(mTroonium)
	builderTool := wide(mBuilderTitle) || (wide("Cracked By TROONIUM88"))
	var v1Magic bool
	if pe.IsDotNet() {
		// scan .text-ish raw bytes for the protocol/log-container magic
		v1Magic = bytes.Contains(data, v1MagicBE) || bytes.Contains(data, v1MagicLE)
	}
	stringsDec := false // supporting marker only (never an ID gate)
	if pe.IsDotNet() {
		if meta, err := grabberkit.CLIMetadata(pe); err == nil {
			// generated v1 stubs carry a polymorphic *Strings type with a
			// Dec method; noted as a component (dnlib itself contains the
			// bare substrings, so this never identifies on its own).
			for range typeNamesEndingStrings(pe, meta) {
				stringsDec = true
				break
			}
		}
	}
	if stringsDec {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "strings-decryptor",
			Detail: "polymorphic *Strings.Dec(b64) AES-256-CBC string obfuscation class",
		})
	}
	if !crackedStub && !builderTool && !v1Magic {
		fmt.Println("[CripStealer] no CripStealer markers (TG token/TG chat/Discord-hook placeholders, TROONIUM88, protocol magic); not this family")
		return
	}
	rep.Identified = true

	switch {
	case builderTool:
		extractBuilderTool(rep, data)
	case crackedStub:
		extractCrackedStub(rep, data)
	default:
		extractV1Stub(rep, data)
	}
}

// extractCrackedStub handles og.exe (unpatched template) and built.exe
// (dnlib-patched): the %PLACEHOLDER% set in the #US heap.
func extractCrackedStub(rep *grabberkit.Report, data []byte) {
	pe, err := grabberkit.NewPEFile(data)
	if err != nil || !pe.IsDotNet() {
		return
	}
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		return
	}
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "stub",
		Detail: "CripStealer cracked-edition victim build (og.exe lineage): browser/wallet grab + TG bot / Discord webhook+bot / gofile / catbox / custom HTTP exfil",
	})

	fields := map[string]string{}
	var placeholders []string
	var usTexts []string
	if us, ok := meta.Stream("#US"); ok {
		for _, s := range grabberkit.DualWalkUS(us) {
			usTexts = append(usTexts, s.Text)
		}
	}

	built := true
	for _, s := range usTexts {
		if strings.HasPrefix(s, "%") && strings.HasSuffix(s, "%") && len(s) > 2 {
			name := placeholderField(s)
			placeholders = append(placeholders, s)
			if name != "" {
				fields[name] = "" // placeholder intact -> no operator value
			}
			built = false
			continue
		}
	}
	if built {
		// operator values only exist on a patched build.exe — classify
		// them against the documented field set
		for _, s := range usTexts {
			classifyValue(rep, fields, s)
		}
	}

	// exfil endpoints + actor signature IOCs from the stub constants
	for _, s := range usTexts {
		for _, e := range exfilEndpoints {
			if s == e || strings.HasPrefix(s, e) && len(s) > len(e) {
				rep.AddIoc(e)
			}
		}
		if strings.Contains(s, "TROONIUM88") {
			rep.AddIoc(s)
		}
	}

	if len(placeholders) > 0 {
		rep.Variant = "unbuilt_cracked_template"
		rep.ConfigNotes = "cracked-edition template: %PLACEHOLDER% config literals intact (PatcherGUI/dnlib patches them into built.exe; '%' value = feature disabled)"
	} else {
		rep.Variant = "built_sample"
		rep.ConfigNotes = "patched victim build: operator values recovered from #US (heuristic field classification per analysis field set)"
	}
	if len(fields) > 0 {
		rep.Config["fields"] = fields
	}
	if len(placeholders) > 0 {
		rep.Config["placeholder_fields"] = placeholders
	}
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "AES-256-GCM (logs) / per-build AES-256-CBC (strings, v1)",
		Notes:  "cracked edition ships AesGcm; v1 stubs use Strings.Dec AES-CBC with base64 _k/_i; log container magic 0xC5A73EF1",
	})
	fmt.Printf("[CripStealer] cracked stub: %d #US strings, %d placeholders\n", len(usTexts), len(placeholders))
}

// extractBuilderTool handles PatcherGUI (the cracked builder front-end).
func extractBuilderTool(rep *grabberkit.Report, data []byte) {
	wide := func(s string) bool { return len(grabberkit.FindWide(data, s)) > 0 }
	rep.Variant = "builder"
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "builder",
		Detail: "CripStealer Builder (PatcherGUI, 'Cracked By TROONIUM88'): TG Token / TG USERID / Discord hook fields -> dnlib IL patch of og.exe -> built.exe",
	})
	fields := map[string]string{}
	for _, f := range []string{"tgbottoken", "tgchatid", "discordwebhook"} {
		fields[f+"_field"] = "%"
	}
	rep.Config["fields"] = fields
	rep.ConfigNotes = "builder-side patcher: operator values entered in the GUI and dnlib-patched into the stub placeholders; no victim build present"
	if wide("Cracked By TROONIUM88") {
		rep.AddIoc("Cracked By TROONIUM88")
	}
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "none on builder side (plaintext dnlib patch)",
	})
	fmt.Println("[CripStealer] builder tool (PatcherGUI) identified")
}

// extractV1Stub handles Roslyn-compiled v1 stubs (magic + Strings.Dec
// vector; no v1 stub binary exists in corpus — algorithm-level support).
func extractV1Stub(rep *grabberkit.Report, data []byte) {
	pe, err := grabberkit.NewPEFile(data)
	if err != nil || !pe.IsDotNet() {
		return
	}
	rep.Variant = "stub-v1"
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "stub",
		Detail: "CripStealer v1 (CloudStealer Tier 1) Roslyn stub: raw-TCP C2 on 3 high ports, AES-256-GCM log containers, polymorphic class prefixes",
	})
	fields := map[string]string{}
	meta, err := grabberkit.CLIMetadata(pe)
	if err == nil {
		if us, ok := meta.Stream("#US"); ok {
			var b64s []string
			for _, s := range grabberkit.DualWalkUS(us) {
				if b64ishRe.MatchString(s.Text) && len(s.Text)%4 == 0 {
					b64s = append(b64s, s.Text)
				}
			}
			// key/iv candidates: 44-char (32B key) / 24-char (16B iv) b64
			var keys, ivs []string
			for _, s := range b64s {
				switch len(s) {
				case 44:
					keys = append(keys, s)
				case 24:
					ivs = append(ivs, s)
				}
			}
			decryptedStrings := tryStringsDecrypt(b64s, keys, ivs)
			for _, s := range decryptedStrings {
				classifyValue(rep, fields, s)
			}
			if len(decryptedStrings) > 0 {
				rep.Config["decrypted_strings"] = firstN(decryptedStrings, 40)
				fmt.Printf("[CripStealer] v1 stub: %d b64 literals, %d AES-CBC-decrypted\n", len(b64s), len(decryptedStrings))
			} else {
				fmt.Printf("[CripStealer] v1 stub: %d b64 literals, no key/iv pair decrypts (per-build key not recoverable statically here)\n", len(b64s))
			}
		}
	}
	if len(fields) > 0 {
		rep.Config["fields"] = fields
		rep.ConfigNotes = "v1 stub: string literals AES-256-CBC-decrypted via base64 _k/_i constants (Strings.Dec vector); C2 = ServerIp on 3 random high ports; wire magic C5A73EF1"
	} else {
		rep.ConfigNotes = "v1 stub identified by protocol magic/Strings.Dec marker; per-build AES key constants not recoverable in this sample"
	}
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "AES-256-CBC/PKCS7 (Strings.Dec literals) + AES-256-GCM (log container 0xC5A73EF1)",
		Notes:  "per-build key = base64 _k (44 chars -> 32B), IV = _i (24 chars -> 16B) in generated Strings class",
	})
}

// tryStringsDecrypt attempts AES-256-CBC decryption of b64 literals using
// every 44-char key / 24-char iv pair found in the same heap.
func tryStringsDecrypt(b64s, keys, ivs []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, ks := range keys {
		key, err := grabberkit.B64Std(ks)
		if err != nil || len(key) != 32 {
			continue
		}
		for _, is := range ivs {
			iv, err := grabberkit.B64Std(is)
			if err != nil || len(iv) != 16 {
				continue
			}
			for _, cs := range b64s {
				if cs == ks || cs == is {
					continue
				}
				ct, err := grabberkit.B64Std(cs)
				if err != nil || len(ct) == 0 || len(ct)%16 != 0 {
					continue
				}
				if pt, ok := grabberkit.AESCBCDecrypt(key, iv, ct); ok && len(pt) > 0 && grabberkit.IsMostlyPrintable(pt) {
					s := string(pt)
					if !seen[s] && len(s) >= 4 {
						seen[s] = true
						out = append(out, s)
					}
				}
			}
		}
	}
	return out
}

// runSource handles v1 source/template inputs (.tmpl, README, .cs).
func runSource(rep *grabberkit.Report, data []byte) {
	text := string(data)
	hasMacro := strings.Contains(text, "{{C2_IP}}") || strings.Contains(text, "{{AES_KEY_B64}}") ||
		strings.Contains(text, "{{BUILD_ID}}") || strings.Contains(text, "{{CLASS_PREFIX}}")
	hasDec := strings.Contains(text, "Strings.Dec(")
	hasVendor := strings.Contains(text, "crypter.cloud") || strings.Contains(text, "crypter.shop")
	hasCracked := strings.Contains(text, mTroonium) || strings.Contains(text, mTGBotToken)
	if !hasMacro && !hasDec && !hasVendor && !hasCracked {
		fmt.Println("[CripStealer] no CripStealer markers in text sample; not this family")
		return
	}
	rep.Identified = true
	rep.Variant = "source"
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "source",
		Detail: "CripStealer v1 source/templates ({{MACRO}} substitution + Roslyn polymorphic compile)",
	})
	macros := []string{}
	for _, m := range []string{"{{CLASS_PREFIX}}", "{{BUILD_ID}}", "{{C2_IP}}", "{{C2_PORTS}}", "{{TIER}}", "{{FLAGS}}", "{{AES_KEY_B64}}", "{{RSA_PUB_BLOB_B64}}", "{{RSA_PRIV_XML_B64}}"} {
		if strings.Contains(text, m) {
			macros = append(macros, m)
		}
	}
	if len(macros) > 0 {
		rep.Config["macros"] = macros
	}
	if strings.Contains(text, "{{C2_IP}}") {
		rep.ConfigNotes = "v1 template set: config macros (BuildId/ServerIp/Ports/Tier/FLAGS/AES key/RSA pair) substituted by the builder, then StringEncryptor AES-CBC encrypts literals as Strings.Dec(b64)"
	} else {
		rep.ConfigNotes = "CripStealer source artifact (vendor/README or StringEncryptor)"
	}
	if hasVendor {
		rep.AddIoc("https://crypter.cloud")
		rep.AddIoc("https://crypter.shop")
	}
	if strings.Contains(text, "C5 A7 3E F1") || strings.Contains(text, "0xC5A73EF1") {
		rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
			Scheme: "AES-256-GCM log container + raw-TCP C5A73EF1 framing",
		})
	}
}

// placeholderField maps a %...% literal to the config field name.
func placeholderField(s string) string {
	m := placeholderNameRe.FindStringSubmatch(s)
	if m == nil {
		return ""
	}
	return strings.ToLower(m[1])
}

// classifyValue heuristically routes a #US value to the documented cracked
// field set (analysis §3) or to an IOC bucket.
func classifyValue(rep *grabberkit.Report, fields map[string]string, s string) {
	switch {
	case s == "" || s == "%" || len(s) > 160:
		return
	case grabberkit.IsDiscordWebhook(s):
		fields["discordwebhooklol"] = s
		rep.AddIoc(s)
	case grabberkit.IsTelegramToken(s):
		fields["tgbottoken"] = s
		rep.AddIoc(s)
	case grabberkit.IsTelegramChatID(s):
		fields["tgchatidlol"] = s
		rep.AddIoc(s)
	case grabberkit.IsHTTPURL(s):
		for _, e := range exfilEndpoints {
			if strings.HasPrefix(s, e) {
				return // template endpoint constant, not operator value
			}
		}
		fields["customhttpurl"] = s
		rep.AddIoc(s)
	case isDiscordChannelID(s):
		fields["discordchannelid"] = s
	case isDiscordBotToken(s):
		fields["discordbottoken"] = s
		rep.AddIoc(s)
	case isBoolish(s):
		if _, ok := fields["enabled_flags"]; !ok {
			fields["enabled_flags"] = s
		}
	case len(s) >= 32 && b64ishRe.MatchString(s):
		fields["upload_token"] = s // gofile token / catbox userhash
	}
}

func isDiscordChannelID(s string) bool {
	if len(s) < 17 || len(s) > 20 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func isDiscordBotToken(s string) bool {
	// Discord bot tokens: <base64 user_id>.<timestamp>.<hmac> (~50-70 chars)
	if len(s) < 50 || len(s) > 72 || strings.Count(s, ".") != 2 {
		return false
	}
	return true
}

func isBoolish(s string) bool {
	switch strings.ToLower(s) {
	case "true", "false":
		return true
	}
	return false
}

func firstN(ss []string, n int) []string {
	if len(ss) > n {
		return ss[:n]
	}
	return ss
}

func typeNamesEndingStrings(pe *grabberkit.PEFile, meta *grabberkit.CLIMeta) []string {
	var out []string
	t, err := meta.T()
	if err != nil {
		return nil
	}
	for _, tn := range t.TypeDefs() {
		name := tn
		if i := strings.LastIndex(tn, "."); i >= 0 {
			name = tn[i+1:]
		}
		if strings.HasSuffix(name, "Strings") && len(name) > len("Strings") {
			out = append(out, tn)
		}
	}
	return out
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
