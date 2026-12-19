// DedsecStealerExtractor — KillStealers family extractor for the Dedsec
// Stealer 2025 kit (Doenerium-derived Node.js/JavaScript payload, French
// "DedSec" actor rebrand; pkg node14-win-x64 + JSConfuser + AES envelope).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [DedsecStealer] progress lines;
//	DedsecStealer_extractor_output.json written to the CWD and announced
//	with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//	the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/dedsec-stealer):
// the stub is stub.js whose top constants carry the operator config
// (const url='BINDER-LINK-HERE'; const botToken='YOURBOTTOKEN'; const
// chatId='YOURCHATID'; const discordWebhookUrl='REMPLACE_ME'). The
// crypter (stub/crypter.js) replaces the webhook, then AES-256-CBC
// encrypts the WHOLE stub source:
//
//	secret   = random(32)
//	masterkey = base64(sha256(String(secret))).substr(0,32)  (32-char ASCII)
//	salt/iv  = random(16) (base64 in runner)
//	key      = PBKDF2-HMAC-SHA512(masterkey, salt, 100000, 32)
//	ct       = AES-256-CBC(key, iv, stub source) PKCS7 -> base64
//
// and embeds all four values in the runner:
// `const decrypted = decrypt("<encryptedData>", "<encryptionKey>",
// "<salt>", "<iv>"); new Function('require', decrypted)(require);`
// The runner is JsConfuser-obfuscated and compiled with
// `pkg --targets node14-win-x64 --compress=GZip` — the runner lives in
// the pkg virtual-filesystem payload appended at the end of the PE.
// Key material ships next to the ciphertext (self-defeating envelope).
//
// Extractor legs:
//  1. shipped binary: text candidates = raw bytes + every inflateable
//     gzip/zlib stream (pkg VFS best-effort); merge JsConfuser string
//     concatenations; parse the decrypt() call (or a bounded shape-based
//     base64 cluster); PBKDF2-SHA512/100000 + AES-256-CBC; the plaintext
//     must carry family anchors (t.me/dedsecstealer or the stub const
//     set + doenerium lineage) to identify; regex the four consts.
//  2. kit text sources: stub.js template / crypters / GUI / installer.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.1.0"
	familyLabel = "DedsecStealer"
	pbkdf2Iters = 100000
)

// anchors from work/analysis/dedsec-stealer/anchors.json (whole-corpus
// 0 FP; ProgramData/Steam/Launcher + doenerium6969 are lineage markers,
// weight 1, never sufficient for identification).
type anchor struct {
	val    string
	weight int
}

var anchors = []anchor{
	{"REMPLACE_ME", 3},      // French-misspelled webhook placeholder
	{"BINDER-LINK-HERE", 3}, // bind url placeholder
	{"t.me/dedsecstealer", 3},
	{"dedsec1313", 3},     // actor GitHub org
	{"imYD7uep15", 2},     // 2nd-stage dropper exe name
	{"Dedsec Builder", 2}, // Electron builder identity
	{"pbkdf2Sync(masterkey, salt, 100000, 32, 'sha512')", 2}, // code-level crypter signature
	{"ProgramData/Steam/Launcher", 1},                        // Doenerium lineage
	{"doenerium6969/wallet-injection", 1},                    // Doenerium lineage
}

var (
	decryptCallRe = regexp.MustCompile(`decrypt\s*\(\s*["']([A-Za-z0-9+/=]{64,})["']\s*,\s*["']([A-Za-z0-9+/]{32})["']\s*,\s*["']([A-Za-z0-9+/=]{20,28})["']\s*,\s*["']([A-Za-z0-9+/=]{20,28})["']\s*\)`)
	b64RunRe      = regexp.MustCompile(`[A-Za-z0-9+/]{22,}={0,2}`)
	concatRe      = regexp.MustCompile(`["']\s*\+\s*["']`)
	webhookRe     = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}`)
	tokenRe       = regexp.MustCompile(`[0-9]{8,10}:[A-Za-z0-9_-]{33,40}`)
	constRe       = regexp.MustCompile(`const (url|botToken|chatId|discordWebhookUrl)\s*=\s*['"]([^'"]*)['"]`)
	dropperRe     = regexp.MustCompile(`https://raw\.githubusercontent\.com/dedsec1313/[^\s"'<>]+`)
	walletInjRe   = regexp.MustCompile(`https://github\.com/doenerium6969/wallet-injection/raw/main/\w+\.asar`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[DedsecStealer] usage: dedsecstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[DedsecStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[DedsecStealer] analyzing %s (%d bytes)\n", path, len(data))

	if grabberkit.IsMostlyPrintable(data) {
		if score, _ := scoreText(string(data)); identified(score) {
			return handleText(data, rep)
		}
		// Printable without family anchors can still be the runner
		// JS carrying the AES envelope — fall through to the binary leg.
	}
	return handleBinary(data, rep)
}

// ------------------------------------------------------- identification --

func scoreText(text string) (int, []string) {
	score := 0
	seen := map[string]bool{}
	var hits []string
	for _, a := range anchors {
		if strings.Contains(text, a.val) && !seen[a.val] {
			seen[a.val] = true
			hits = append(hits, a.val)
			score += a.weight
		}
	}
	return score, hits
}

func identified(score int) bool { return score >= 3 }

// plaintextIsDedsec gates identification on decrypted stub bytes: family
// anchors in the exfil embeds, or the stub const set plus Doenerium
// lineage markers.
func plaintextIsDedsec(pt string) bool {
	if strings.Contains(pt, "t.me/dedsecstealer") {
		return true
	}
	if strings.Contains(pt, "discordWebhookUrl") &&
		(strings.Contains(pt, "doenerium6969/wallet-injection") ||
			strings.Contains(pt, "ProgramData/Steam/Launcher")) {
		return true
	}
	return false
}

// -------------------------------------------------------------- binary leg --

// handleBinary runs the AES-envelope recovery over every text candidate:
// the raw bytes plus every inflateable gzip/zlib stream found in the file
// (pkg --compress=GZip appends its VFS payload at EOF; the runner index.js
// is one of those entries).
func handleBinary(data []byte, rep *grabberkit.Report) error {
	// v1.1.0: the raw candidate is bounded to the last 16MB for oversized
	// inputs. The envelope carriers are the pkg VFS entries (found and
	// inflated independently of position) or an uncompressed runner JS
	// near EOF; a whole-100MB raw battery cost 3-4 full regex passes
	// (~13s of CPU on off-family builds) and always concluded negative.
	rawData := data
	if len(data) > 16<<20 {
		rawData = data[len(data)-16<<20:]
	}
	candidates := []string{string(rawData)}
	candidates = append(candidates, inflateStreams(data)...)
	for _, text := range candidates {
		if pt, keyHex, ok := tryEnvelope(text, rawData); ok {
			if plaintextIsDedsec(pt) {
				return reportRecoveredStub(pt, keyHex, rep)
			}
			fmt.Println("[DedsecStealer] AES envelope decrypted but plaintext lacks Dedsec markers; not this family")
			return rep.EmitChecked()
		}
	}
	fmt.Println("[DedsecStealer] no recoverable Dedsec AES envelope; not this family")
	return rep.EmitChecked()
}

// inflateStreams best-effort inflates every gzip (1f 8b) and zlib (78 xx)
// stream in the file, returning printable-ish results.
func inflateStreams(data []byte) []string {
	var out []string
	// v1.1.0 bounds: the Dedsec envelope carrier is the pkg VFS index.js
	// (tens of KB); 1MB per stream, 12 streams and an 8MB total budget are
	// >=10x headroom. The shipped 8MB/64-stream caps let unrelated .NET
	// binaries (Mono.Cecil-class, dozens of valid embedded zlib streams)
	// push 200MB+ of inflated text through the regex battery, burning 10s+
	// of CPU per off-family file.
	const maxDecompressed = 1 << 20
	const maxStreams = 12
	const maxTotalInflated = 8 << 20
	total := 0
	for i := 0; i+3 < len(data); i++ {
		var rd io.Reader
		if data[i] == 0x1f && data[i+1] == 0x8b {
			zr, err := gzip.NewReader(bytes.NewReader(data[i:]))
			if err != nil {
				continue
			}
			rd = io.LimitReader(zr, maxDecompressed)
		} else if data[i] == 0x78 && (data[i+1] == 0x01 || data[i+1] == 0x9c || data[i+1] == 0xda) {
			zr, err := zlib.NewReader(bytes.NewReader(data[i:]))
			if err != nil {
				continue
			}
			rd = io.LimitReader(zr, maxDecompressed)
		} else {
			continue
		}
		blob, err := io.ReadAll(rd)
		if err != nil || len(blob) < 256 || !grabberkit.IsMostlyPrintable(blob) {
			continue
		}
		out = append(out, string(blob))
		total += len(blob)
		if len(out) >= maxStreams || total >= maxTotalInflated {
			break
		}
	}
	return out
}

// b64Run22 reports whether text contains a run of >=22 consecutive
// base64-alphabet characters (the shortest literal the shape-based
// fallback will consider). Plain byte loop: ~20x cheaper than the
// regex battery it gates.
func b64Run22(text string) bool {
	run := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' {
			run++
			if run >= 22 {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}

// tryEnvelope recovers the four base64 literals out of one text candidate
// (JsConfuser concatenations merged first) and decrypts the AES-256-CBC
// envelope. Returns the plaintext + derived-key hex.
func tryEnvelope(text string, raw []byte) (string, string, bool) {
	// v1.1.0 exact prefilter: every path below needs either the literal
	// "decrypt" call, a >=22-char base64 run, or concat-separator material
	// (the merge step only changes the text where concatRe matches; with
	// no match, merged == text and the checks are exact). None present ->
	// the regex battery cannot produce anything - skip it. Fast short-
	// circuit scans first, so off-family binaries cost milliseconds.
	if !strings.Contains(text, "decrypt") && !b64Run22(text) && !concatRe.MatchString(text) {
		return "", "", false
	}
	merged := concatRe.ReplaceAllString(text, "")
	if m := decryptCallRe.FindStringSubmatch(merged); m != nil {
		if pt, keyHex, ok := decryptEnvelope(m[1], m[2], m[3], m[4]); ok {
			return pt, keyHex, true
		}
	}
	// Shape-based fallback: longest runs = ciphertext, 32-char runs =
	// masterkey, 24-char runs = salt/iv (bounded combinatorics).
	runs := b64RunRe.FindAllString(merged, -1)
	var cts, keys, salts, ivs []string
	for _, r := range runs {
		switch {
		case len(r) >= 256:
			cts = append(cts, r)
		case len(r) == 32:
			keys = append(keys, r)
		case len(r) >= 22 && len(r) <= 24:
			if s, err := grabberkit.B64Std(r); err == nil && len(s) == 16 {
				salts = append(salts, r)
				ivs = append(ivs, r)
			}
		}
		if len(cts) > 4 {
			cts = cts[len(cts)-4:]
		}
		if len(keys) > 4 {
			keys = keys[len(keys)-4:]
		}
		if len(salts) > 4 {
			salts = salts[len(salts)-4:]
		}
		if len(ivs) > 4 {
			ivs = ivs[len(ivs)-4:]
		}
	}
	for _, ct := range cts {
		for _, key := range keys {
			for _, salt := range salts {
				for _, iv := range ivs {
					if pt, keyHex, ok := decryptEnvelope(ct, key, salt, iv); ok {
						return pt, keyHex, true
					}
				}
			}
		}
	}
	// Last resort: the raw bytes may hold the literals without any text
	// framing (pkg VFS chunks cut mid-call).
	if len(cts) == 0 {
		for _, m := range b64RunRe.FindAllString(string(raw), -1) {
			if len(m) >= 1024 {
				cts = append(cts, m)
				if len(cts) > 2 {
					break
				}
			}
		}
		for _, ct := range cts {
			for _, key := range keys {
				for _, salt := range salts {
					for _, iv := range ivs {
						if pt, keyHex, ok := decryptEnvelope(ct, key, salt, iv); ok {
							return pt, keyHex, true
						}
					}
				}
			}
		}
	}
	return "", "", false
}

// kdfCache caches PBKDF2-HMAC-SHA512(100k) derivations by
// (masterkey, salt) - the derived key depends only on that pair, but the
// shape-fallback loops iterate ct x key x salt x iv, so a base64-rich
// off-family binary forced up to 256+128 uncached 100k-iteration KDF runs
// (14s of CPU on Mono.Cecil-class DLLs; v1.1.0). kdfBudget caps total
// derivations per process: real stubs satisfy decryptCallRe with ONE
// (key, salt) pair, the fallback needs a handful; 8 keeps the worst
// negative under ~4s of KDF while leaving every real case covered.
var (
	kdfCache  = map[string][]byte{}
	kdfBudget = 8
)

func deriveKey(masterkey, salt []byte) ([]byte, bool) {
	k := string(masterkey) + "|" + string(salt)
	if dk, ok := kdfCache[k]; ok {
		return dk, true
	}
	if kdfBudget <= 0 {
		return nil, false
	}
	kdfBudget--
	dk := grabberkit.PBKDF2SHA512(masterkey, salt, pbkdf2Iters, 32)
	kdfCache[k] = dk
	return dk, true
}

// decryptEnvelope implements the kit crypto chain (crypter.js decrypt()):
// key = PBKDF2-HMAC-SHA512(masterkey, salt, 100000, 32);
// pt = AES-256-CBC(key, iv, ct). Validity gate: printable JS-looking
// plaintext.
func decryptEnvelope(ctB64, masterkey, saltB64, ivB64 string) (string, string, bool) {
	ct, err := grabberkit.B64Std(ctB64)
	if err != nil || len(ct) < 64 || len(ct)%16 != 0 {
		return "", "", false
	}
	salt, err := grabberkit.B64Std(saltB64)
	if err != nil || len(salt) == 0 {
		return "", "", false
	}
	iv, err := grabberkit.B64Std(ivB64)
	if err != nil || len(iv) != 16 {
		return "", "", false
	}
	if len(masterkey) < 16 || len(masterkey) > 64 {
		return "", "", false
	}
	key, ok := deriveKey([]byte(masterkey), salt)
	if !ok {
		return "", "", false
	}
	pt, ok2 := grabberkit.AESCBCDecrypt(key, iv, ct)
	if !ok2 {
		return "", "", false
	}
	if len(pt) < 128 || !grabberkit.IsMostlyPrintable(pt) {
		return "", "", false
	}
	s := string(pt)
	if !strings.Contains(s, "const") && !strings.Contains(s, "function") && !strings.Contains(s, "require") {
		return "", "", false
	}
	return s, fmt.Sprintf("%x", key), true
}

// reportRecoveredStub emits the report for a decrypted Dedsec stub.
func reportRecoveredStub(pt, keyHex string, rep *grabberkit.Report) error {
	rep.Identified = true
	rep.Variant = "built_sample"
	fmt.Println("[DedsecStealer] identified: AES-256-CBC envelope decrypted to a Dedsec stub payload")
	rep.Components = append(rep.Components,
		grabberkit.Comp{Type: "pkg-runner", Detail: "pkg node14-win-x64 runner carrying the AES envelope (decrypt(...) + new Function('require', ...) execution)"},
		grabberkit.Comp{Type: "stub-payload", Detail: fmt.Sprintf("decrypted stub.js source (%d bytes, Doenerium-derived)", len(pt))})
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "AES-256-CBC envelope over the whole stub source",
		KDF:    "PBKDF2-HMAC-SHA512(masterkey, salt, 100000, 32)",
		KeyHex: keyHex,
		Notes:  "masterkey/salt/iv ship as literals next to the ciphertext in the runner (self-defeating envelope; crypter.js:22-42)"})

	fields := map[string]string{}
	for _, m := range constRe.FindAllStringSubmatch(pt, 64) {
		name, val := m[1], m[2]
		// First occurrence per name (the top-level config consts).
		var field string
		switch name {
		case "url":
			field = "bind_url"
		case "botToken":
			field = "telegram_bot_token"
		case "chatId":
			field = "telegram_chat_id"
		case "discordWebhookUrl":
			field = "discord_webhook"
		default:
			continue
		}
		if _, seen := fields[field]; seen {
			continue
		}
		fields[field] = val
		// webhook/token IOCs are added by the pt harvest sweep (regex
		// over the decrypted source); chat ids are not in the sweep.
		if field == "telegram_chat_id" && grabberkit.IsTelegramChatID(val) {
			rep.AddIoc(val)
		}
	}
	if len(fields) > 0 {
		rep.Config["fields"] = fields
	}
	rep.ConfigNotes = "config recovered by decrypting the runner AES-256-CBC envelope (PBKDF2-SHA512/100000); stub consts regexed from the decrypted source"
	harvestIOCs([]string{pt}, rep)
	fmt.Printf("[DedsecStealer] identified=true variant=%s fields=%d iocs=%d\n",
		rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// ------------------------------------------------------------------ text --

func handleText(data []byte, rep *grabberkit.Report) error {
	text := string(data)
	score, hits := scoreText(text)
	if !identified(score) {
		fmt.Println("[DedsecStealer] no Dedsec anchors in text artifact; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[DedsecStealer] identified via %s (score %d)\n", strings.Join(hits, ","), score)

	switch {
	case strings.Contains(text, "const discordWebhookUrl") && strings.Contains(text, "doenerium"):
		return reportStubSource(text, rep)
	case strings.Contains(text, "function encrypt(text, masterkey)") || strings.Contains(text, "pbkdf2Sync(masterkey"):
		return reportCrypter(text, rep)
	case strings.Contains(text, "Dedsec Builder") || strings.Contains(text, "script_build"):
		return reportBuilderGUI(text, rep)
	case strings.Contains(text, "imYD7uep15") || strings.Contains(text, "install"):
		return reportInstaller(text, rep)
	}
	return reportKitText(text, rep)
}

func reportStubSource(text string, rep *grabberkit.Report) error {
	fields := map[string]string{}
	placeholders := []string{}
	for _, m := range constRe.FindAllStringSubmatch(text, 64) {
		name, val := m[1], m[2]
		// Only the FIRST occurrence per name: the top-level config
		// consts (stub.js lines 27-30) precede any same-named locals.
		var field string
		switch name {
		case "url":
			field = "bind_url"
			if val == "BINDER-LINK-HERE" {
				placeholders = append(placeholders, val)
			}
		case "botToken":
			field = "telegram_bot_token"
			if val == "YOURBOTTOKEN" {
				placeholders = append(placeholders, val)
			}
		case "chatId":
			field = "telegram_chat_id"
			if val == "YOURCHATID" {
				placeholders = append(placeholders, val)
			}
		case "discordWebhookUrl":
			field = "discord_webhook"
			if val == "REMPLACE_ME" {
				placeholders = append(placeholders, val)
			}
		default:
			continue
		}
		if _, seen := fields[field]; !seen {
			fields[field] = val
		}
	}
	if len(placeholders) > 0 {
		rep.Variant = "unbuilt_stub"
		rep.ConfigNotes = "unbuilt stub.js template: BINDER-LINK-HERE/YOURBOTTOKEN/YOURCHATID/REMPLACE_ME placeholders intact; crypter.js replaces the webhook then AES-256-CBC encrypts this whole source into the runner envelope"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type: "stub-source", Detail: fmt.Sprintf("Dedsec stub.js template (Doenerium-derived payload), %d placeholders intact", len(placeholders))})
	} else {
		rep.Variant = "built_sample"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type: "stub-source", Detail: "Dedsec stub.js with operator values (leaked built source)"})
	}
	if len(fields) > 0 {
		rep.Config["fields"] = fields
	}
	if len(placeholders) > 0 {
		rep.Config["placeholders"] = placeholders
	}
	for field, v := range fields {
		switch field {
		case "discord_webhook":
			if webhookRe.MatchString(v) {
				rep.AddIoc(v)
			}
		case "telegram_bot_token":
			if grabberkit.IsTelegramToken(v) {
				rep.AddIoc(v)
			}
		case "telegram_chat_id":
			if grabberkit.IsTelegramChatID(v) {
				rep.AddIoc(v)
			}
		}
	}
	harvestIOCs([]string{text}, rep)
	fmt.Printf("[DedsecStealer] identified=true variant=%s fields=%d iocs=%d\n",
		rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

func reportCrypter(text string, rep *grabberkit.Report) error {
	rep.Variant = "crypter_tool"
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type: "crypter", Detail: "stub crypter (crypter.js/cryptertele.js): PBKDF2-SHA512/100000 + AES-256-CBC envelope; runner embeds ct/masterkey/salt/iv next to each other"})
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "AES-256-CBC envelope (whole stub source)",
		KDF:    "PBKDF2-HMAC-SHA512(masterkey, salt, 100000, 32)",
		Notes:  "masterkey = base64(sha256(random32)).substr(0,32); verified round-trip on real stub.js bytes in the analysis"})
	rep.ConfigNotes = "crypter tool artifact; operator config arrives as arguments (webhook replaced into stub source before encryption)"
	harvestIOCs([]string{text}, rep)
	fmt.Printf("[DedsecStealer] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
	return rep.EmitChecked()
}

func reportBuilderGUI(text string, rep *grabberkit.Report) error {
	rep.Variant = "builder_gui_source"
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type: "builder", Detail: "Electron 'Dedsec Builder' GUI (gui/main.js + src/*): collects webhook/token/chat + feature toggles (checkbox.json) and drives the crypter"})
	rep.ConfigNotes = "builder artifact: operator values are GUI state; info.json sample ships empty"
	if strings.Contains(text, "dedsec1313") {
		rep.AddIoc("kit-update/stub-reset URL https://raw.githubusercontent.com/dedsec1313/dedsecstealer/refs/heads/main/stub/stub.js")
	}
	harvestIOCs([]string{text}, rep)
	fmt.Printf("[DedsecStealer] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
	return rep.EmitChecked()
}

func reportInstaller(text string, rep *grabberkit.Report) error {
	rep.Variant = "installer_script"
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type: "installer", Detail: "install.bat/start.bat: drops the 2nd-stage imYD7uep15.exe from the dedsec1313 homeddep31 repo"})
	rep.ConfigNotes = "delivery artifact; no stub config"
	harvestIOCs([]string{text}, rep)
	fmt.Printf("[DedsecStealer] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
	return rep.EmitChecked()
}

func reportKitText(text string, rep *grabberkit.Report) error {
	rep.Variant = "kit_docs"
	rep.ConfigNotes = "identified kit text artifact; no config structure"
	harvestIOCs([]string{text}, rep)
	fmt.Printf("[DedsecStealer] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// -------------------------------------------------------------- IOC sweep --

func harvestIOCs(strs []string, rep *grabberkit.Report) {
	seen := map[string]bool{}
	add := func(v string) {
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		rep.AddIoc(v)
	}
	for _, s := range strs {
		for _, m := range webhookRe.FindAllString(s, 4) {
			add(m)
		}
		for _, m := range tokenRe.FindAllString(s, 4) {
			add(m)
		}
		for _, m := range dropperRe.FindAllString(s, 4) {
			add(m)
		}
		for _, m := range walletInjRe.FindAllString(s, 4) {
			add(m)
		}
		if strings.Contains(s, "t.me/dedsecstealer") {
			add("actor telegram https://t.me/dedsecstealer (@m13majestic @Yusufls18 exfil-embed credits)")
		}
	}
}

// ------------------------------------------------------------------ misc --

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
