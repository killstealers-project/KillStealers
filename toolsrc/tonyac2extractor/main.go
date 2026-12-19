// TonyaC2Extractor — KillStealers family extractor for the Tonya collector
// C2 kit (Go agent + obf.D string obfuscation + cfgDecode config encoding).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [TonyaC2] progress lines;
//	TonyaC2_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/tonyac2):
// the agent's config lives in source constants —
//
//	native/svc/netio/panel.go:      cfgKey = 0x5B; PanelEndpoint / PanelAuth
//	                               = cfgDecode("<base64(xor(byte,blob)>)")
//	native/cmd/service/main.go:     cfgKey2 = 0x5B; defaultBotToken /
//	                               defaultChatID = cfgDecode2("...")
//
// cfgDecode = base64 -> single-byte XOR (key rotated 1..254 per build by the
// web builder). The obfstr build step then rewrites ALL non-const string
// literals as obf.D("<base64(key[4] || pt[i]^key[i&3])>") — 4-byte random
// key embedded at the blob head. Const-declared literals (e.g. the E2EE
// salt/info "relay-e2ee-salt"/"relay-e2ee-v1") are skipped by obfstr and
// survive plaintext, and final exes are stripped (-s -w -trimpath) with
// pe_hide-renamed .xxxxxxx sections. The extractor therefore:
//
//  1. collects base64 blobs from the raw bytes (any file type);
//  2. obf.D-decodes each (raw[:4] = key; pt[i] = raw[4+i] ^ key[i&3]);
//  3. feeds every base64-looking string (raw, plaintext-literal or decoded)
//     through a cfgDecode brute (XOR 1..255) validated against URL / TG
//     token / chat-id shapes;
//  4. identifies the family via the E2EE salt/info pair (w3, found
//     plaintext or decoded), the author URL t.me/electronic_sex (w3,
//     source/panel leaks) or the source trio cfgDecode+YOUR_* placeholders.
//
// Identification uses ONLY family-specific markers per anchors.json; no
// generic Go-runtime strings or Confuser-style markers.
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
	familyLabel = "TonyaC2"
)

var (
	b64RunRe = regexp.MustCompile(`[A-Za-z0-9+/]{8,}={0,2}`)
	urlRe    = regexp.MustCompile(`^https?://[!-~]+$`)
	tgTokRe  = regexp.MustCompile(`^\d{5,12}:[A-Za-z0-9_-]{30,60}$`)
	chatRe   = regexp.MustCompile(`^-?\d{5,15}$`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[TonyaC2] usage: tonyac2extractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[TonyaC2] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[TonyaC2] analyzing %s (%d bytes)\n", path, len(data))

	isPE := len(data) > 2 && data[0] == 'M' && data[1] == 'Z'
	if isPE {
		if pe, err := grabberkit.NewPEFile(data); err == nil {
			var names []string
			for _, s := range pe.Sections {
				names = append(names, s.Name)
			}
			rep.Components = append(rep.Components, grabberkit.Comp{
				Type:   "pe_layout",
				Detail: fmt.Sprintf("sections: %s", strings.Join(names, " ")),
			})
		}
	}

	// ---- collect strings: raw text, wide text, obf.D decodes ---------------
	rawText := string(data)
	wideText := strings.Join(grabberkit.WideStrings(data, 6), "\n")
	allText := rawText + "\n" + wideText

	decoded := obfDDecodeAll(rawText)
	fmt.Printf("[TonyaC2] %d obf.D-decodable blobs, %d printable decodes\n",
		decoded.total, len(decoded.printable))

	// ---- identification gate (family-specific anchors) ----------------------
	salt := strings.Contains(allText, "relay-e2ee-salt") || decoded.contains("relay-e2ee-salt")
	info := strings.Contains(allText, "relay-e2ee-v1") || decoded.contains("relay-e2ee-v1")
	author := strings.Contains(allText, "t.me/electronic_sex") || decoded.contains("t.me/electronic_sex")
	srcTrio := strings.Contains(allText, "cfgDecode") &&
		(strings.Contains(allText, "YOUR_BOT_TOKEN_HERE") || strings.Contains(allText, "YOUR_CHAT_ID_HERE"))
	panelArtifacts := strings.Contains(allText, "PANEL_INGEST_KEY") ||
		strings.Contains(allText, "tonya_e2ee.key") || strings.Contains(allText, "compat-layer.bin")

	if !salt && !info && !author && !srcTrio && !panelArtifacts {
		// last chance: a cfgDecode literal that brute-decodes to the
		// /api/ingest gate URL (built agent with obf.D everywhere)
		cfg := bruteCfgAll(rawText, decoded.printable)
		if cfg.endpoint == "" {
			fmt.Println("[TonyaC2] no Tonya C2 markers (E2EE salt/info, author URL, cfgDecode trio); not this family")
			return rep.EmitChecked()
		}
		rep.Identified = true
		rep.ConfigNotes = "identified via cfgDecode-decoded /api/ingest endpoint (E2EE markers obfuscated away)"
	} else {
		rep.Identified = true
	}
	switch {
	case author || srcTrio || panelArtifacts:
		if !isPE {
			rep.Variant = "source_leak"
		}
	}

	// ---- config extraction ---------------------------------------------------
	cfg := bruteCfgAll(rawText, decoded.printable)
	fields := map[string]string{}
	if cfg.endpoint != "" {
		fields["panelendpoint"] = cfg.endpoint
		rep.AddIoc(cfg.endpoint)
	}
	if cfg.auth != "" {
		fields["panelauth"] = cfg.auth
	}
	if cfg.botToken != "" {
		fields["bottoken"] = cfg.botToken
		rep.AddIoc(cfg.botToken)
	}
	if cfg.chatID != "" {
		fields["chatid"] = cfg.chatID
		rep.AddIoc(cfg.chatID)
	}
	rep.Config["fields"] = fields
	rep.Config["obf_d_decoded"] = len(decoded.printable)
	if len(decoded.printable) > 0 {
		var sample []string
		for i, s := range decoded.printable {
			if i >= 8 {
				break
			}
			sample = append(sample, clip(s, 40))
		}
		rep.Config["obf_d_sample"] = sample
	}

	// placeholder/default detection -> unbuilt agent defaults
	if fields["panelauth"] == "CHANGE-ME" || fields["bottoken"] == "YOUR_BOT_TOKEN_HERE" ||
		fields["chatid"] == "YOUR_CHAT_ID_HERE" || fields["panelendpoint"] == "http://127.0.0.1:5000/api/ingest" {
		if rep.Variant == "" {
			rep.Variant = "source_defaults"
		}
		rep.ConfigNotes = "placeholder/default config values (CHANGE-ME / YOUR_BOT_TOKEN_HERE / YOUR_CHAT_ID_HERE or dev endpoint 127.0.0.1:5000) — unbuilt agent defaults"
	} else if rep.Variant == "" && len(fields) > 0 {
		rep.Variant = "built_agent"
	}

	// ---- crypto / components --------------------------------------------------
	rep.Crypto = append(rep.Crypto,
		grabberkit.CryptoInfo{
			Scheme: "cfgDecode = base64 + single-byte XOR (key rotated per build 1..254)",
			Notes:  "panel endpoint / ingest auth / Telegram defaults encoded with this layer",
		},
		grabberkit.CryptoInfo{
			Scheme: "obf.D = base64(key[4] || pt[i]^key[i&3])",
			Notes:  "per-literal string obfuscation applied by tools/obfstr (const literals skipped)",
		},
		grabberkit.CryptoInfo{
			Scheme: "X25519 ECDH -> HKDF-SHA256 -> ChaCha20-Poly1305",
			KDF:    "HKDF-SHA256 (salt=relay-e2ee-salt, info=relay-e2ee-v1)",
			Notes:  "E2EE ingest; panel private key in tonya_e2ee.key (not present in agent artifacts)",
		},
	)
	if salt || info {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "e2ee_ingest",
			Detail: "relay-e2ee salt/info markers present (X25519+HKDF+ChaCha20-Poly1305 ingest path)",
		})
	}
	if author {
		rep.AddIoc("https://t.me/electronic_sex")
	}
	if panelArtifacts {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "panel_artifacts",
			Detail: "panel/builder-side strings present (PANEL_INGEST_KEY / tonya_e2ee.key / compat-layer.bin)",
		})
	}

	fmt.Printf("[TonyaC2] identified=%v variant=%s endpoint=%q auth=%q token=%q chat=%q\n",
		rep.Identified, rep.Variant, clip(cfg.endpoint, 48), clip(cfg.auth, 16), clip(cfg.botToken, 20), clip(cfg.chatID, 16))
	return rep.EmitChecked()
}

// ---------------------------------------------------------------- obf.D -----

type obfResult struct {
	total     int
	printable []string
}

func (o *obfResult) contains(s string) bool {
	for _, p := range o.printable {
		if strings.Contains(p, s) {
			return true
		}
	}
	return false
}

// obfDDecodeAll scans text for base64 blobs and decodes the obf.D scheme:
// raw = b64decode(blob); key = raw[:4]; pt[i] = raw[4+i] ^ key[i&3].
func obfDDecodeAll(text string) obfResult {
	res := obfResult{}
	seen := map[string]bool{}
	for _, m := range b64RunRe.FindAllString(text, 200000) {
		if seen[m] {
			continue
		}
		seen[m] = true
		res.total++
		raw, err := grabberkit.B64Std(m)
		if err != nil || len(raw) < 5 {
			continue
		}
		k := raw[:4]
		pt := make([]byte, len(raw)-4)
		for i := 4; i < len(raw); i++ {
			pt[i-4] = raw[i] ^ k[(i-4)&3]
		}
		if grabberkit.IsMostlyPrintable(pt) && len(pt) >= 3 {
			res.printable = append(res.printable, string(pt))
		}
	}
	return res
}

// ------------------------------------------------------------ cfgDecode -----

type cfgValues struct {
	endpoint, auth, botToken, chatID string
	endpointKey                      int
}

// bruteCfgAll feeds every base64-looking string (raw file text and
// obf.D-decoded strings) through a cfgDecode brute force: b64-decode, XOR
// with 1..255, classify by shape. PanelEndpoint and PanelAuth share one
// cfgKey (panel.go), so the auth is recovered by re-bruting the other
// literals with the endpoint's key.
func bruteCfgAll(rawText string, decoded []string) cfgValues {
	var out cfgValues
	var literals []string
	seen := map[string]bool{}
	addLit := func(s string) {
		if !seen[s] {
			seen[s] = true
			literals = append(literals, s)
		}
	}
	for _, m := range b64RunRe.FindAllString(rawText, 200000) {
		addLit(m)
	}
	for _, d := range decoded {
		if looksB64Literal(d) {
			addLit(d)
		}
		for _, m := range b64RunRe.FindAllString(d, 64) {
			addLit(m)
		}
	}

	var authCands []string
	for _, s := range literals {
		raw, err := grabberkit.B64Std(s)
		if err != nil || len(raw) < 4 || len(raw) > 4096 {
			continue
		}
		for k := 1; k < 256; k++ {
			str := string(grabberkit.XORByte(raw, byte(k)))
			switch {
			case urlRe.MatchString(str):
				if strings.Contains(str, "/api/ingest") && out.endpoint == "" {
					out.endpoint = str
					out.endpointKey = k
				}
			case tgTokRe.MatchString(str):
				if out.botToken == "" {
					out.botToken = str
				}
			case chatRe.MatchString(str):
				if out.chatID == "" && len(str) >= 8 {
					out.chatID = str
				}
			case isPlaceholder(str):
				// corpus default key 0x5B yields the documented placeholders
				switch str {
				case "CHANGE-ME":
					if out.auth == "" {
						out.auth = str
					}
				case "YOUR_BOT_TOKEN_HERE":
					if out.botToken == "" {
						out.botToken = str
					}
				case "YOUR_CHAT_ID_HERE":
					if out.chatID == "" {
						out.chatID = str
					}
				}
			case k >= 1 && isCompactToken(str):
				// potential ingest auth: remember, confirmed later when the
				// endpoint's cfgKey matches
				if len(authCands) < 64 {
					authCands = append(authCands, str+"|"+fmt.Sprint(k))
				}
			}
		}
	}
	// PanelAuth shares the endpoint's cfgKey: pick the compact candidate
	// that decodes under that key (fall back to the first candidate).
	if out.auth == "" && out.endpointKey != 0 {
		for _, c := range authCands {
			parts := strings.SplitN(c, "|", 2)
			if parts[1] == fmt.Sprint(out.endpointKey) {
				out.auth = parts[0]
				break
			}
		}
	}
	return out
}

func looksB64Literal(s string) bool {
	return len(s) >= 12 && len(s)%4 == 0 && grabberkit.LooksBase64(s)
}

func isPlaceholder(s string) bool {
	switch s {
	case "CHANGE-ME", "YOUR_BOT_TOKEN_HERE", "YOUR_CHAT_ID_HERE":
		return true
	}
	return false
}

// isCompactToken reports a fully-printable, space-free, alphanumeric-ish
// value of 6..48 chars — the shape of the panel ingest auth key.
func isCompactToken(s string) bool {
	if len(s) < 6 || len(s) > 48 {
		return false
	}
	alnum := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
		if c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' {
			alnum++
		}
	}
	return alnum*2 >= len(s)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
