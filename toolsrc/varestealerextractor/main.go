// VareStealerExtractor — KillStealers family extractor for the Vare Stealer
// kit (NodeJS/Electron Discord stealer by "saintdaddy",
// javascript-obfuscator v4 string-array protection).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = working
// sample path; stdout = [Vare] progress lines; VareStealer_extractor_output
// .json written to the CWD and announced with KSEXTRACT:JSONFILE:<path>;
// exit 0 = ran to completion (even when the sample is not this family);
// non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/vare-stealer): the
// operator webhook is a plaintext constant in vare.js line 19
// ('REPLACE_YOUR_WEBHOOK' in the unconfigured kit). The builder renames the
// %...% placeholder identifiers, obfuscates vare.js with
// javascript-obfuscator (string-array + rotation) and packages it as the
// Electron app resources/app.asar member varesource/vareobf.js. The runtime
// stager injection/index.js (also obfuscated) carries config{'webhook'} as
// the %WEBHOOK% array entry; vare.js %INJECTT%() fetches the stager and
// writes it over each Discord desktop_core/index.js after
// data.replace("%WEBHOOK%", webhookstring) — so an infected Discord index.js
// exposes the operator webhook where the placeholder sat. There is NO config
// crypto: the only protection is the string-array rotation, which the
// extractor re-solves per sample (checksum of the rotation IIFE — the
// analysis-verified rotation for the shipped stager is 163, but it is NEVER
// hardcoded here). The author's backup exfil endpoint
// https://adventurous-gold-leopard.cyclic.app receives every build's logs
// and is assembled at runtime from split array parts.
//
// Identification anchors (analysis anchors.json, FP-checked across 7 other
// family corpora): "Vare$tealer", "vareontop", the saintdaddy stager URL,
// "REPLACE_YOUR_WEBHOOK", "[VARE] " staging prefixes, "vareapi",
// "~|~|~ Vare$tealer ~|~|~", "saintdaddy", the cyclic.app parts; "%WEBHOOK%"
// only counts combined with another Vare marker (shared placeholder style).
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"fmt"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion   = "1.0.0"
	familyLabel   = "VareStealer"
	stagerURL     = "https://raw.githubusercontent.com/saintdaddy/Vare-Stealer/main/injection/index.js"
	backupExfil   = "https://adventurous-gold-leopard.cyclic.app"
	maxJSAnalyze  = 64 << 20 // bound string-array analysis inputs
	rotBoundScale = 1        // rotations to try: len(arr) (+1) is a full cycle
)

var (
	liveWebhookRe = regexp.MustCompile(`https?://(?:canary\.|ptb\.)?(?:discord|discordapp)\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+`)
	cfgKeyRes     = map[string]*regexp.Regexp{
		"webhook":       regexp.MustCompile(`['"]webhook['"]\s*[:=]\s*['"]([^'"]*)['"]`),
		"vare":          regexp.MustCompile(`['"]vare['"]\s*[:=]\s*['"]([^'"]*)['"]`),
		"injection_url": regexp.MustCompile(`['"]injection_url['"]\s*[:=]\s*['"]([^'"]*)['"]`),
		"embed_name":    regexp.MustCompile(`['"]embed_name['"]\s*[:=]\s*['"]([^'"]*)['"]`),
		"embed_icon":    regexp.MustCompile(`['"]embed_icon['"]\s*[:=]\s*['"]([^'"]*)['"]`),
		"ping_val":      regexp.MustCompile(`['"]ping_val['"]\s*[:=]\s*['"]([^'"]*)['"]`),
	}
	killdcopRe  = regexp.MustCompile(`killdcop\s*=\s*(true|false)`)
	keywordRe   = regexp.MustCompile(`\[\s*'github\.com'(?:\s*,\s*'[^']*')*\s*\]`)
	arrayFnRe   = regexp.MustCompile(`function (_0x[0-9a-f]{3,8})\(\)\{const _0x[0-9a-f]{3,8}=\[`)
	decoderRe   = regexp.MustCompile(`function (_0x[0-9a-f]{3,8})\([^)]*\)\{const _0x[0-9a-f]{3,8}=(_0x[0-9a-f]{3,8})\(\);`)
	offsetRe    = regexp.MustCompile(`-\s*(0x[0-9a-f]+)\s*;`)
	iifeRe      = regexp.MustCompile(`(?s)while\(!!\[\]\)\{try\{const _0x[0-9a-f]+=(.*?);if\(`)
	iifeCloseRe = regexp.MustCompile(`\}\((_0x[0-9a-f]+),(0x[0-9a-f]+)\)\);`)
	slotCallRe  = regexp.MustCompile(`(?:[A-Za-z_$][A-Za-z0-9_$]*)\((0x[0-9a-f]+)\)`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Vare] usage: varestealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Vare] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[Vare] analyzing %s (%d bytes)\n", path, len(data))

	text := string(data)

	// ---- identification gate (family-specific anchors only) ----
	hasBrand := strings.Contains(text, "Vare$tealer")
	hasVareontop := strings.Contains(text, "vareontop")
	hasStager := strings.Contains(text, stagerURL)
	hasReplaceWH := strings.Contains(text, "REPLACE_YOUR_WEBHOOK")
	hasVAREDirs := strings.Contains(text, "[VARE] ")
	hasVareAPI := strings.Contains(text, "vareapi")
	hasBanner := strings.Contains(text, "~|~|~ Vare$tealer ~|~|~")
	hasSaint := strings.Contains(text, "saintdaddy")
	hasCyclicParts := strings.Contains(text, "old-leo") && strings.Contains(text, "clic.ap")
	hasWebhookPh := strings.Contains(text, "%WEBHOOK%")
	saintGated := hasSaint && (strings.Contains(text, "Vare-Stealer") ||
		strings.Contains(text, "varestealer") || hasBrand)
	webhookPhGated := hasWebhookPh && (hasCyclicParts || hasSaint || hasBrand)

	identified := hasBrand || hasVareontop || hasStager || hasReplaceWH ||
		hasVAREDirs || hasVareAPI || hasBanner || saintGated || webhookPhGated
	if !identified {
		fmt.Println("[Vare] no Vare Stealer anchors (Vare$tealer / vareontop / stager URL / REPLACE_YOUR_WEBHOOK / [VARE] dirs / vareapi); not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[Vare] anchors: brand=%v vareontop=%v stager=%v replace_webhook=%v vare_dirs=%v vareapi=%v saintdaddy=%v webhook_ph=%v cyclic_parts=%v\n",
		hasBrand, hasVareontop, hasStager, hasReplaceWH, hasVAREDirs, hasVareAPI, saintGated, webhookPhGated, hasCyclicParts)

	fields := map[string]string{}

	// ---- javascript-obfuscator string-array decode ----
	decoded := ""
	if len(data) <= maxJSAnalyze {
		if sol, ok := solveStringArray(text); ok {
			rot := ""
			if sol.rotation >= 0 {
				rot = strconv.Itoa(sol.rotation)
			} else {
				rot = "scoring fallback"
			}
			rep.Config["obfuscation"] = map[string]any{
				"scheme":       "javascript-obfuscator v4 string-array rotation (no config crypto)",
				"entries":      len(sol.array),
				"rotation":     rot,
				"index_offset": fmt.Sprintf("0x%x", sol.offset),
			}
			decoded = substituteCalls(text, sol)
			fmt.Printf("[Vare] string-array decoded: %d entries, rotation %s, offset 0x%x\n",
				len(sol.array), rot, sol.offset)
			rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
				Scheme: "javascript-obfuscator v4: config is plaintext inside a rotating string array; rotation re-solved per sample via the IIFE checksum (analysis-verified rotation for the shipped stager: 163)",
			})
		}
	}

	finalText := text
	if decoded != "" {
		finalText = decoded
	}

	// ---- config extraction (decoded text preferred, raw as fallback) ----
	for _, key := range []string{"webhook", "vare", "injection_url", "embed_name", "embed_icon", "ping_val"} {
		if v := firstMatch(cfgKeyRes[key], finalText, text); v != "" {
			fields[key] = v
		}
	}
	if strings.Contains(text, "REPLACE_YOUR_WEBHOOK") || strings.Contains(finalText, "REPLACE_YOUR_WEBHOOK") {
		fields["webhook"] = "REPLACE_YOUR_WEBHOOK" // unconfigured source kit
	}
	var liveWebhooks []string
	seen := map[string]bool{}
	for _, src := range []string{finalText, text} {
		for _, m := range liveWebhookRe.FindAllString(src, -1) {
			if !seen[m] {
				seen[m] = true
				liveWebhooks = append(liveWebhooks, m)
			}
		}
	}
	for _, w := range liveWebhooks {
		fields["webhook"] = w
		rep.AddIoc(w)
		fmt.Printf("[Vare] live operator webhook: %s\n", w)
	}
	if m := killdcopRe.FindStringSubmatch(text); m != nil {
		fields["killdcop"] = m[1]
	}
	if m := keywordRe.FindString(text); m != "" {
		inner := strings.TrimSuffix(strings.TrimPrefix(m, "["), "]")
		parts := regexp.MustCompile(`'([^']*)'`).FindAllStringSubmatch(inner, -1)
		var kw []string
		for _, p := range parts {
			kw = append(kw, p[1])
		}
		if len(kw) > 0 {
			fields["keyword_filter"] = strings.Join(kw, ",")
		}
	}
	if strings.Contains(text, stagerURL) || strings.Contains(finalText, stagerURL) {
		fields["stager_url"] = stagerURL
		rep.AddIoc(stagerURL)
	}
	if v := fields["injection_url"]; v != "" && grabberkit.IsHTTPURL(v) {
		rep.AddIoc(v)
	}

	// author backup exfil: runtime-assembled from split array parts
	cyclic := hasCyclicParts
	if !cyclic && solHasParts(decoded) {
		cyclic = true
	}
	if cyclic {
		fields["backup_exfil"] = backupExfil
		rep.AddIoc(backupExfil)
		fmt.Printf("[Vare] author backup exfil endpoint (receives every build's logs): %s\n", backupExfil)
	}

	// ---- variant classification ----
	switch {
	case fields["webhook"] == "REPLACE_YOUR_WEBHOOK":
		rep.Variant = "unconfigured_source"
		rep.ConfigNotes = "vare.js source kit with the webhook placeholder intact (README: 'Replace your webhook in vare.js'); builder obfuscates it into vareobf.js inside resources/app.asar"
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "stub_source",
			Detail: "vare.js — NodeJS stealer source (axios exfil to %webhookstring%, %INJURLL% stager, keyword filter, killdcop)"})
	case fields["webhook"] == "%WEBHOOK%":
		rep.Variant = "injection_payload_template"
		rep.ConfigNotes = "obfuscated injection stager with the %WEBHOOK% placeholder intact in the string array; vare.js %INJECTT%() substitutes the operator webhook when writing over Discord desktop_core/index.js"
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "injection_payload",
			Detail: "injection/index.js — Discord client injection stager (string-array obfuscated)"})
	case fields["webhook"] != "" && strings.HasPrefix(fields["webhook"], "https"):
		rep.Variant = "built_sample"
		rep.ConfigNotes = "live operator webhook recovered — shipped build or infected Discord desktop_core/index.js (placeholder %WEBHOOK% replaced by vare.js at inject time)"
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "victim_build",
			Detail: "configured Vare build — webhook value present"})
	default:
		rep.Variant = "kit_artifact"
		rep.ConfigNotes = "Vare kit artifact identified by anchors; no webhook-bearing config on this file"
	}
	if strings.Contains(text, "vareobf.js") || strings.Contains(text, `"files"`) && strings.Contains(text, "Vare") {
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "packaging",
			Detail: "electron-builder app.asar file table detected (varesource/vareobf.js member; asar stores members verbatim so the array decoder operates on raw bytes)"})
	}

	rep.Config["fields"] = fields
	fmt.Printf("[Vare] identified=true variant=%s fields=%d iocs=%d\n",
		rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// ------------------------------------------------ string-array solving ----

type arraySolution struct {
	array    []string // correctly rotated
	offset   int
	decoder  string
	aliases  []string
	rotation int // -1 when solved by scoring fallback
}

// solveStringArray finds the javascript-obfuscator string array, solves the
// rotation via the IIFE checksum (exact runtime semantics) and falls back to
// marker scoring when the checksum cannot be evaluated.
func solveStringArray(text string) (*arraySolution, bool) {
	am := arrayFnRe.FindStringSubmatchIndex(text)
	if am == nil {
		return nil, false
	}
	arrFn := text[am[2]:am[3]]
	open := am[1] - 1 // position of '['
	arr, _ := parseArrayLiteral(text, open)
	if len(arr) < 8 {
		return nil, false
	}
	dm := decoderRe.FindStringSubmatchIndex(text)
	if dm == nil {
		return nil, false
	}
	decoder := text[dm[2]:dm[3]]
	decoderArrayFn := text[dm[4]:dm[5]]
	if decoderArrayFn != arrFn {
		return nil, false // decoder not bound to this array
	}
	// index offset: first -0xNNN; inside the decoder function body
	body := text[dm[1]:min(dm[1]+400, len(text))]
	om := offsetRe.FindStringSubmatch(body)
	if om == nil {
		return nil, false
	}
	offset, err := parseHex0x(om[1])
	if err != nil {
		return nil, false
	}
	sol := &arraySolution{array: arr, offset: int(offset), decoder: decoder, aliases: []string{decoder}}

	// rotation IIFE: expr + target
	ie := iifeRe.FindStringSubmatchIndex(text)
	target := int64(-1)
	expr := ""
	if ie != nil {
		expr = text[ie[2]:ie[3]]
		tail := text[ie[1]:min(ie[1]+240, len(text))]
		if cm := iifeCloseRe.FindStringSubmatch(tail); cm != nil {
			t, err := parseHex0x(cm[2])
			if err == nil {
				target = t
			}
		}
	}
	if ie != nil && target >= 0 {
		if root, err := parseChecksumExpr(expr); err == nil {
			for r := 0; r <= len(arr); r++ {
				if evalChecksum(root, sol.array, sol.offset) == float64(target) {
					sol.rotation = r
					collectAliases(text, sol)
					return sol, true
				}
				sol.array = append(sol.array[1:], sol.array[0]) // push(shift())
			}
			fmt.Printf("[Vare] checksum did not converge; falling back to scoring\n")
		} else {
			fmt.Printf("[Vare] checksum expression not parseable (%v); scoring fallback\n", err)
		}
	}

	// scoring fallback: pick the rotation maximizing family-marker hits.
	// Conservative: substitution only when several strong markers align
	// (a wrong rotation would only accidentally contain 2-3 of them).
	best, bestScore, bestStrong := -1, 0, 0
	cur := append([]string(nil), arr...)
	for r := 0; r <= len(cur); r++ {
		sc, strong := scoreMarkers(cur)
		if sc > bestScore {
			best, bestScore, bestStrong = r, sc, strong
		}
		cur = append(cur[1:], cur[0])
	}
	if best < 0 || bestScore < 12 || bestStrong < 3 {
		return nil, false // no confident rotation: use raw text only
	}
	cur = append([]string(nil), arr...)
	for r := 0; r < best; r++ {
		cur = append(cur[1:], cur[0])
	}
	sol.array = cur
	sol.rotation = -1
	collectAliases(text, sol)
	return sol, true
}

// scoreMarkers scores a rotated array by family-marker coverage;
// returns (weighted score, count of distinct strong markers).
func scoreMarkers(arr []string) (int, int) {
	score, strong := 0, 0
	joined := strings.Join(arr, "\n")
	type wm struct {
		m  string
		wt int
		s  bool
	}
	for _, x := range []wm{
		{"%WEBHOOK%", 8, true},
		{"Vare$tealer", 8, true},
		{"saintdaddy", 5, true},
		{"webhook", 4, true},
		{"old-leo", 4, true},
		{"clic.ap", 4, true},
		{"application/json", 2, false},
		{"https://", 2, false},
		{"config", 1, false},
		{"POST", 1, false},
		{"discord", 1, false},
		{"Content-Type", 1, false},
	} {
		if strings.Contains(joined, x.m) {
			score += x.wt
			if x.s {
				strong++
			}
		}
	}
	return score, strong
}

func collectAliases(text string, sol *arraySolution) {
	re := regexp.MustCompile(`const (_0x[0-9a-f]{3,8})=` + regexp.QuoteMeta(sol.decoder) + `\b`)
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		sol.aliases = append(sol.aliases, m[1])
	}
}

// substituteCalls rewrites every decoder-alias call _0x??(0xIDX) to the
// decoded string literal, producing the deobfuscated source text.
func substituteCalls(text string, sol *arraySolution) string {
	if len(sol.aliases) == 0 {
		return ""
	}
	names := make([]string, 0, len(sol.aliases))
	for _, a := range sol.aliases {
		names = append(names, regexp.QuoteMeta(a))
	}
	callRe := regexp.MustCompile(`(?:` + strings.Join(names, "|") + `)\((0x[0-9a-f]+)\)`)
	var b strings.Builder
	last := 0
	for _, m := range callRe.FindAllStringSubmatchIndex(text, -1) {
		b.WriteString(text[last:m[0]])
		idx, err := parseHex0x(text[m[2]:m[3]])
		if err == nil {
			j := int(idx) - sol.offset
			n := len(sol.array)
			if n > 0 {
				j %= n
				if j < 0 {
					j += n
				}
				b.WriteString(jsQuote(sol.array[j]))
			}
		}
		last = m[1]
	}
	if last == 0 {
		return ""
	}
	b.WriteString(text[last:])
	return b.String()
}

func solHasParts(decoded string) bool {
	if decoded == "" {
		return false
	}
	for _, p := range []string{"/advent", "urous-g", "old-leo", "pard.cy", "clic.ap"} {
		if !strings.Contains(decoded, p) {
			return false
		}
	}
	return true
}

func firstMatch(re *regexp.Regexp, sources ...string) string {
	for _, s := range sources {
		if m := re.FindStringSubmatch(s); m != nil {
			return m[1]
		}
	}
	return ""
}

// parseArrayLiteral reads the flat string-literal array at s[open]=='['.
func parseArrayLiteral(s string, open int) ([]string, int) {
	i := open + 1
	var out []string
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == ',' || c == '\n' || c == '\t' || c == '\r':
			i++
		case c == ']':
			return out, i
		case c == '\'' || c == '"':
			str, ni := parseJSLiteral(s, i)
			out = append(out, str)
			i = ni
		default:
			i++ // unexpected token: skip
		}
	}
	return out, -1
}

func parseJSLiteral(s string, i int) (string, int) {
	q := s[i]
	i++
	var b strings.Builder
	for i < len(s) {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			i++
			e := s[i]
			switch e {
			case 'n':
				b.WriteByte('\n')
				i++
			case 't':
				b.WriteByte('\t')
				i++
			case 'r':
				b.WriteByte('\r')
				i++
			case 'b':
				b.WriteByte(8)
				i++
			case 'f':
				b.WriteByte(12)
				i++
			case 'v':
				b.WriteByte(11)
				i++
			case '0':
				b.WriteByte(0)
				i++
			case 'x':
				if i+2 < len(s) {
					if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
						b.WriteByte(byte(v))
					}
					i += 3
				} else {
					i++
				}
			case 'u':
				if i+4 < len(s) {
					if v, err := strconv.ParseUint(s[i+1:i+5], 16, 32); err == nil {
						b.WriteRune(rune(v))
					}
					i += 5
				} else {
					i++
				}
			default:
				b.WriteByte(e)
				i++
			}
			continue
		}
		if c == q {
			return b.String(), i + 1
		}
		b.WriteByte(c)
		i++
	}
	return b.String(), i
}

// ---------------------------------------------- checksum expr evaluation ----

type tokKind int

const (
	tkNum tokKind = iota
	tkSlot
	tkLP
	tkRP
	tkPlus
	tkMinus
	tkMul
	tkDiv
)

type ctoken struct {
	kind tokKind
	num  float64
	idx  int
}

// parseChecksumExpr tokenizes the rotation-checksum expression (after
// replacing ident(0xIDX) call sites with S<idx> slot tokens) and parses it
// with JS precedence into an evaluatable closure tree.
func parseChecksumExpr(expr string) (func(func(int) float64) float64, error) {
	slotExpr := slotCallRe.ReplaceAllStringFunc(expr, func(m string) string {
		// m = "ident(0xNNN)" -> "(SNNN)"
		inner := m[strings.IndexByte(m, '(')+1 : len(m)-1]
		v, err := parseHex0x(inner)
		if err != nil {
			return m
		}
		return fmt.Sprintf("(S%d)", v)
	})
	toks, err := tokenize(slotExpr)
	if err != nil {
		return nil, err
	}
	pos := 0
	n, err := parseAdd(toks, &pos)
	if err != nil || pos != len(toks) {
		return nil, fmt.Errorf("trailing tokens")
	}
	return n, nil
}

func tokenize(s string) ([]ctoken, error) {
	var toks []ctoken
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(':
			toks = append(toks, ctoken{kind: tkLP})
			i++
		case c == ')':
			toks = append(toks, ctoken{kind: tkRP})
			i++
		case c == '+':
			toks = append(toks, ctoken{kind: tkPlus})
			i++
		case c == '-':
			toks = append(toks, ctoken{kind: tkMinus})
			i++
		case c == '*':
			toks = append(toks, ctoken{kind: tkMul})
			i++
		case c == '/':
			toks = append(toks, ctoken{kind: tkDiv})
			i++
		case c == 'S':
			j := i + 1
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			v, err := strconv.Atoi(s[i+1 : j])
			if err != nil {
				return nil, fmt.Errorf("bad slot token")
			}
			toks = append(toks, ctoken{kind: tkSlot, idx: v})
			i = j
		case c == '0' && i+1 < len(s) && (s[i+1] == 'x' || s[i+1] == 'X'):
			j := i + 2
			for j < len(s) && isHexDigit(s[j]) {
				j++
			}
			v, err := strconv.ParseUint(s[i+2:j], 16, 64)
			if err != nil {
				return nil, fmt.Errorf("bad hex")
			}
			toks = append(toks, ctoken{kind: tkNum, num: float64(v)})
			i = j
		case c >= '0' && c <= '9':
			j := i
			for j < len(s) && (s[j] >= '0' && s[j] <= '9' || s[j] == '.') {
				j++
			}
			v, err := strconv.ParseFloat(s[i:j], 64)
			if err != nil {
				return nil, fmt.Errorf("bad number")
			}
			toks = append(toks, ctoken{kind: tkNum, num: v})
			i = j
		case isIdentStart(c):
			j := i
			for j < len(s) && isIdentChar(s[j]) {
				j++
			}
			id := s[i:j]
			if id != "parseInt" {
				return nil, fmt.Errorf("unexpected identifier %q", id)
			}
			i = j // parseInt acts as identity around the slot
		default:
			return nil, fmt.Errorf("unexpected char %q", string(c))
		}
	}
	return toks, nil
}

type exprNode func(get func(int) float64) float64

func parseAdd(toks []ctoken, pos *int) (exprNode, error) {
	left, err := parseMul(toks, pos)
	if err != nil {
		return nil, err
	}
	for *pos < len(toks) {
		t := toks[*pos]
		if t.kind != tkPlus && t.kind != tkMinus {
			break
		}
		*pos++
		right, err := parseMul(toks, pos)
		if err != nil {
			return nil, err
		}
		op := t.kind == tkPlus
		l, r := left, right
		if op {
			left = func(g func(int) float64) float64 { return l(g) + r(g) }
		} else {
			left = func(g func(int) float64) float64 { return l(g) - r(g) }
		}
	}
	return left, nil
}

func parseMul(toks []ctoken, pos *int) (exprNode, error) {
	left, err := parseUnary(toks, pos)
	if err != nil {
		return nil, err
	}
	for *pos < len(toks) {
		t := toks[*pos]
		if t.kind != tkMul && t.kind != tkDiv {
			break
		}
		*pos++
		right, err := parseUnary(toks, pos)
		if err != nil {
			return nil, err
		}
		mul := t.kind == tkMul
		l, r := left, right
		if mul {
			left = func(g func(int) float64) float64 { return l(g) * r(g) }
		} else {
			left = func(g func(int) float64) float64 { return l(g) / r(g) }
		}
	}
	return left, nil
}

func parseUnary(toks []ctoken, pos *int) (exprNode, error) {
	if *pos < len(toks) && (toks[*pos].kind == tkMinus || toks[*pos].kind == tkPlus) {
		neg := toks[*pos].kind == tkMinus
		*pos++
		inner, err := parseUnary(toks, pos)
		if err != nil {
			return nil, err
		}
		if neg {
			return func(g func(int) float64) float64 { return -inner(g) }, nil
		}
		return inner, nil
	}
	return parsePrimary(toks, pos)
}

func parsePrimary(toks []ctoken, pos *int) (exprNode, error) {
	if *pos >= len(toks) {
		return nil, fmt.Errorf("unexpected end")
	}
	t := toks[*pos]
	switch t.kind {
	case tkNum:
		v := t.num
		*pos++
		return func(func(int) float64) float64 { return v }, nil
	case tkSlot:
		idx := t.idx
		*pos++
		return func(g func(int) float64) float64 { return g(idx) }, nil
	case tkLP:
		*pos++
		inner, err := parseAdd(toks, pos)
		if err != nil {
			return nil, err
		}
		if *pos >= len(toks) || toks[*pos].kind != tkRP {
			return nil, fmt.Errorf("missing )")
		}
		*pos++
		return inner, nil
	}
	return nil, fmt.Errorf("unexpected token")
}

func evalChecksum(root exprNode, arr []string, offset int) float64 {
	get := func(idx int) float64 {
		n := len(arr)
		if n == 0 {
			return math.NaN()
		}
		j := idx - offset
		j %= n
		if j < 0 {
			j += n
		}
		return jsParseInt32(arr[j])
	}
	return root(get)
}

// jsParseInt32 emulates the runtime's parseInt over the array entries with
// the Int32 wrap the analysis decode script established for convergence.
func jsParseInt32(s string) float64 {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r' || s[i] == '\v' || s[i] == '\f') {
		i++
	}
	neg := false
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		if s[i] == '-' {
			neg = true
		}
		i++
	}
	rest := s[i:]
	if len(rest) > 1 && rest[0] == '0' && (rest[1] == 'x' || rest[1] == 'X') {
		j := 2
		for j < len(rest) && isHexDigit(rest[j]) {
			j++
		}
		if j > 2 {
			if v, err := strconv.ParseInt(rest[2:j], 16, 64); err == nil {
				return wrapInt32(v, neg)
			}
		}
		return math.NaN()
	}
	j := 0
	for i+j < len(s) && s[i+j] >= '0' && s[i+j] <= '9' {
		j++
	}
	if j == 0 {
		return math.NaN()
	}
	v, err := strconv.ParseInt(s[i:i+j], 10, 64)
	if err != nil {
		f, ferr := strconv.ParseFloat(s[i:i+j], 64)
		if ferr != nil {
			return math.NaN()
		}
		return wrapFloat32(f, neg)
	}
	return wrapInt32(v, neg)
}

func wrapInt32(v int64, neg bool) float64 {
	if neg {
		v = -v
	}
	v &= 0xFFFFFFFF
	if v >= 0x80000000 {
		v -= 0x100000000
	}
	return float64(v)
}

func wrapFloat32(f float64, neg bool) float64 {
	if neg {
		f = -f
	}
	f = math.Mod(f, 0x100000000)
	if f >= 0x80000000 {
		f -= 0x100000000
	}
	return f
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isIdentChar(c byte) bool {
	return isIdentStart(c) || c >= '0' && c <= '9'
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func jsQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString("\\\"")
		case '\\':
			b.WriteString("\\\\")
		case '\n':
			b.WriteString("\\n")
		case '\t':
			b.WriteString("\\t")
		case '\r':
			b.WriteString("\\r")
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, "\\u%04x", r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func parseHex0x(s string) (int64, error) {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	return strconv.ParseInt(s, 16, 64)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
