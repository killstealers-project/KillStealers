// PhantomStealerExtractor — KillStealers family extractor for the
// PhantomStealer ("Phantom" .NET stealer/RAT kit, branded "Phantom
// Softwares", Stealerium-derived stub).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1]           = working sample path (the only argument used)
//	stdout            = free-form [PhantomStealer]-prefixed progress lines
//	PhantomStealer_extractor_output.json written to the current working
//	                   directory, announced by the marker line
//	                   KSEXTRACT:JSONFILE:<path>
//	exit 0            = ran to completion (also when the sample is not this
//	                   family / nothing extracted); non-zero = operational
//	                   failure only (unreadable sample, unwritable JSON).
//	The sample is parsed statically, never executed; no network; no
//	writes outside the CWD JSON artifact. Runs well under the 120 s
//	budget (7.4 MB corpus stub parses in well under a second).
//
// What it detects / parses (all logic ported from the kit's ResponseKit
// source/main.go — "Phantom Response Kit v1.0", authored by an earlier
// GLM model in the ZAI extractor kit, 2026-11-01; restructured here to
// the KillStealers contract):
//   - Phantom .NET stub (managed PE): walks the CLI metadata to the #US
//     user-string heap (minimal stdlib BSJB parser), collects
//     "ENCRYPTED:<base64>" values and "--- FieldName ---" template
//     placeholders.
//   - Built stubs: decrypts every ENCRYPTED: value exactly as the kit's
//     StringsCrypt.DecryptConfig does — AES-256-CBC, key+IV from one
//     PBKDF2-HMAC-SHA1 stream (1000 iterations) over kit-fixed constants:
//     salt  "f3o3K-11=G-N7VJtozOWRr=(tNZBfK+bS7Fy"  (36 bytes)
//     key   ";&KF!M!h8^iT:<)a?~mXeN*~o?gN[v@rQ=B"   (35 bytes)
//     (public Stealerium-lineage constants, identical in Builder.dll and
//     stub template), PKCS7 padding; labels each plaintext by format
//     (telegram token / chat id / discord webhook / email / port / bool /
//     guid / host) and assembles the Phantom.Stub.Config field set
//     position-free, classifying the exfil channel.
//   - Unbuilt stub templates: reports the 19 placeholder markers and their
//     coverage of Phantom.Stub.Config.
//   - Phantom builder assembly: Phantom.Builder namespace + Cecil config
//     patcher identifiers (ReplaceConfigParams/EncryptConfig).
//   - Sibling discrimination: the UnixStealerV2 kit shares the Stealerium
//     crypto constants; values that decrypt WITHOUT any Phantom-specific
//     evidence (Phantom.Stub/StringsCrypt bytes or Phantom-unique markers
//     like "--- TelegramAPI ---" / "--- RbSmtp ---" / "--- CbEnableSsl ---")
//     are reported as Stealerium-lineage-only and identified:false.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"
)

const (
	version   = "1.0.0"
	family    = "PhantomStealer"
	encPrefix = "ENCRYPTED:"
)

// recovered crypto constants (identical in Builder.dll and stub.exe —
// public Stealerium lineage constants, see header)
var (
	saltBytes = []byte("f3o3K-11=G-N7VJtozOWRr=(tNZBfK+bS7Fy") // 36 B
	cryptKey  = []byte(";&KF!M!h8^iT:<)a?~mXeN*~o?gN[v@rQ=B")  // 35 B
	pbkdfIter = 1000
)

// markerFields are the Phantom.Stub.Config template placeholders in .cctor
// order (Version is the plaintext "v2.0").
var markerFields = []string{
	"RbTelegram", "RbDiscord", "RbSmtp",
	"TelegramAPI", "TelegramID", "DiscordWebhook",
	"SmtpServer", "SmtpSender", "SmtpPassword", "SmtpPort", "SmtpReceiver", "CbEnableSsl",
	"Debug", "Mutex", "AntiAnalysis", "Startup", "StartDelay", "WebcamScreenshot", "Keylogger",
}

// phantomUniqueFields never occur in the sibling UnixStealerV2 template
// (which shares Debug/Mutex/AntiAnalysis/Startup/StartDelay/WebcamScreenshot/
// Keylogger names); they are the family discriminator.
var phantomUniqueFields = map[string]bool{
	"RbTelegram": true, "RbDiscord": true, "RbSmtp": true,
	"TelegramAPI": true, "TelegramID": true, "DiscordWebhook": true,
	"SmtpServer": true, "SmtpSender": true, "SmtpPassword": true,
	"SmtpPort": true, "SmtpReceiver": true, "CbEnableSsl": true,
}

// brand markers hard-coded in the stub/builder #US heaps (campaign IOCs)
var brandMarkers = []struct {
	pat string
	ioc string
}{
	{"phantomsoftwares", "phantomsoftwares.site (kit brand website/logo URLs)"},
	{"Oldphantomoftheopera", "https://t.me/Oldphantomoftheopera (operator contact)"},
	{"Phantomsoftwares_bot", "https://t.me/Phantomsoftwares_bot (marketplace bot)"},
	{"gofile.io", "https://{server}.gofile.io/ (fallback upload service)"},
}

var (
	reBotToken = regexp.MustCompile(`^[0-9]{6,12}:[A-Za-z0-9_-]{30,}$`)
	reChatID   = regexp.MustCompile(`^-?[0-9]{4,20}$`)
	reWebhook  = regexp.MustCompile(`^https://(discord\.com|discordapp\.com|ptb\.discord\.com|canary\.discord\.com|discord\.gg)/api/webhooks/[0-9]{5,25}/[A-Za-z0-9_-]{30,}$`)
	reEmail    = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)
	reBool     = regexp.MustCompile(`^(?i)(true|false)$`)
	rePort     = regexp.MustCompile(`^[0-9]{1,5}$`)
	reGUID     = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$|^S-1-[0-9-]+$`)
)

// ─── minimal .NET metadata reader (ported verbatim from the kit) ───

func readUserStrings(b []byte) ([]string, error) {
	if len(b) < 0x40 || b[0] != 'M' || b[1] != 'Z' {
		return nil, fmt.Errorf("not an MZ/PE file")
	}
	peOff := int(binary.LittleEndian.Uint32(b[0x3c:]))
	if peOff+4 > len(b) || string(b[peOff:peOff+4]) != "PE\x00\x00" {
		return nil, fmt.Errorf("no PE signature")
	}
	coff := peOff + 4
	optSize := int(binary.LittleEndian.Uint16(b[coff+16 : coff+18]))
	opt := coff + 20
	if opt+optSize > len(b) {
		return nil, fmt.Errorf("truncated optional header")
	}
	magic := binary.LittleEndian.Uint16(b[opt : opt+2])
	var clrRVA uint32
	if magic == 0x20b {
		if optSize < 112+16*8 {
			return nil, fmt.Errorf("PE32+ too small for CLR directory")
		}
		clrRVA = binary.LittleEndian.Uint32(b[opt+112+14*8 : opt+112+14*8+4])
	} else if magic == 0x10b {
		if optSize < 96+16*8 {
			return nil, fmt.Errorf("PE32 too small for CLR directory")
		}
		clrRVA = binary.LittleEndian.Uint32(b[opt+96+14*8 : opt+96+14*8+4])
	} else {
		return nil, fmt.Errorf("bad optional header magic")
	}
	if clrRVA == 0 {
		return nil, fmt.Errorf("not a managed image (no CLR directory)")
	}
	nSec := int(binary.LittleEndian.Uint16(b[coff+2 : coff+4]))
	secOff := opt + optSize
	if secOff+nSec*40 > len(b) {
		return nil, fmt.Errorf("bad section table")
	}
	rvaToOff := func(rva uint32) (int, error) {
		for i := 0; i < nSec; i++ {
			e := b[secOff+i*40 : secOff+(i+1)*40]
			va := binary.LittleEndian.Uint32(e[12:16])
			rawsz := binary.LittleEndian.Uint32(e[16:20])
			vsz := binary.LittleEndian.Uint32(e[8:12])
			raw := binary.LittleEndian.Uint32(e[20:24])
			if rva >= va && rva < va+max32u(rawsz, vsz) {
				d := rva - va
				if d >= rawsz || int(raw+d) > len(b) {
					return 0, fmt.Errorf("rva out of raw range")
				}
				return int(raw + d), nil
			}
		}
		return 0, fmt.Errorf("rva not mapped")
	}
	cliOff, err := rvaToOff(clrRVA)
	if err != nil {
		return nil, fmt.Errorf("cli header: %v", err)
	}
	if cliOff+72 > len(b) {
		return nil, fmt.Errorf("cli header truncated")
	}
	mdRVA := binary.LittleEndian.Uint32(b[cliOff+8 : cliOff+12])
	mdOff, err := rvaToOff(mdRVA)
	if err != nil {
		return nil, fmt.Errorf("metadata: %v", err)
	}
	if mdOff+16 > len(b) || binary.LittleEndian.Uint32(b[mdOff:mdOff+4]) != 0x424A5342 {
		return nil, fmt.Errorf("no BSJB metadata root")
	}
	verLen := int(binary.LittleEndian.Uint32(b[mdOff+12 : mdOff+16]))
	flagsOff := mdOff + 16 + verLen // version string included in verLen (padded)
	if flagsOff+4 > len(b) {
		return nil, fmt.Errorf("metadata root truncated")
	}
	// skip Flags (2B), then Streams count (2B)
	nStreams := int(binary.LittleEndian.Uint16(b[flagsOff+2 : flagsOff+4]))
	if nStreams > 16 {
		return nil, fmt.Errorf("stream count insane")
	}
	pos := flagsOff + 4
	var usData []byte
	for i := 0; i < nStreams; i++ {
		if pos+8 > len(b) {
			return nil, fmt.Errorf("stream header truncated")
		}
		soff := binary.LittleEndian.Uint32(b[pos : pos+4])
		ssize := binary.LittleEndian.Uint32(b[pos+4 : pos+8])
		pos += 8
		nameStart := pos
		for pos < len(b) && b[pos] != 0 {
			pos++
		}
		name := string(b[nameStart:pos])
		pos++ // NUL
		for (pos-mdOff)%4 != 0 && pos < len(b) {
			pos++
		}
		if name == "#US" {
			start := mdOff + int(soff)
			if start < 0 || start+int(ssize) > len(b) {
				return nil, fmt.Errorf("#US out of bounds")
			}
			usData = b[start : start+int(ssize)]
		}
	}
	if usData == nil {
		return nil, fmt.Errorf("no #US stream (not a metadata-complete managed image)")
	}
	var out []string
	p := 1
	for p < len(usData) {
		c := usData[p]
		var ln, adv int
		switch {
		case c&0x80 == 0:
			ln, adv = int(c), 1
		case c&0xC0 == 0x80:
			if p+2 > len(usData) {
				return out, nil
			}
			ln, adv = int(c&0x3F)<<8|int(usData[p+1]), 2
		default:
			if p+4 > len(usData) {
				return out, nil
			}
			ln, adv = int(c&0x1F)<<24|int(usData[p+1])<<16|int(usData[p+2])<<8|int(usData[p+3]), 4
		}
		if ln == 0 {
			p += adv
			continue
		}
		if p+adv+ln > len(usData) {
			return out, nil
		}
		raw := usData[p+adv : p+adv+ln-1] // drop terminal NUL
		if len(raw)%2 == 0 && len(raw) > 0 {
			runes := make([]uint16, len(raw)/2)
			for i := range runes {
				runes[i] = binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
			}
			out = append(out, string(utf16.Decode(runes)))
		}
		p += adv + ln
	}
	return out, nil
}

// hasStringEnc reports whether pat appears in data as ASCII/UTF-8 or as a
// UTF-16LE literal (.NET #US user strings are UTF-16; #Strings identifiers
// are ASCII).
func hasStringEnc(data []byte, pat string) bool {
	if bytes.Contains(data, []byte(pat)) {
		return true
	}
	u := utf16.Encode([]rune(pat))
	w := make([]byte, len(u)*2)
	for i, r := range u {
		binary.LittleEndian.PutUint16(w[i*2:], r)
	}
	return bytes.Contains(data, w)
}

func max32u(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}

// ─── crypto (mirrors StringsCrypt.DecryptConfig / Builder.Crypt.EncryptConfig) ───

// pbkdf2SHA1 implements PBKDF2 (RFC 2898) with HMAC-SHA1 (stdlib only).
func pbkdf2SHA1(password, salt []byte, iter, keyLen int) []byte {
	hLen := sha1.Size
	blocks := (keyLen + hLen - 1) / hLen
	out := make([]byte, 0, blocks*hLen)
	for block := 1; block <= blocks; block++ {
		msg := make([]byte, 0, len(salt)+4)
		msg = append(msg, salt...)
		msg = append(msg, byte(block>>24), byte(block>>16), byte(block>>8), byte(block))
		mac := hmac.New(sha1.New, password)
		mac.Write(msg)
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

// decryptConfigValue: "ENCRYPTED:<b64>" -> b64 decode -> AES-256-CBC decrypt
// (key/IV = 32+16 bytes of one PBKDF2 stream) -> PKCS7 unpad -> UTF-8 string.
func decryptConfigValue(s string) (string, error) {
	val := strings.TrimSpace(s)
	if !strings.HasPrefix(val, encPrefix) {
		return s, nil // passthrough
	}
	val = strings.TrimSpace(val[len(encPrefix):])
	cipherBytes, err := base64.StdEncoding.DecodeString(val)
	if err != nil {
		return "", fmt.Errorf("base64: %v", err)
	}
	if len(cipherBytes) < 16 || len(cipherBytes)%16 != 0 {
		return "", fmt.Errorf("cipher length %d not AES-block aligned", len(cipherBytes))
	}
	dk := pbkdf2SHA1(cryptKey, saltBytes, pbkdfIter, 32+16)
	block, err := aes.NewCipher(dk[:32])
	if err != nil {
		return "", err
	}
	pt := make([]byte, len(cipherBytes))
	cipher.NewCBCDecrypter(block, dk[32:48]).CryptBlocks(pt, cipherBytes)
	if n := len(pt); n > 0 {
		pad := int(pt[n-1])
		if pad > 0 && pad <= 16 && pad <= n {
			ok := true
			for _, b := range pt[n-pad:] {
				if int(b) != pad {
					ok = false
					break
				}
			}
			if ok {
				pt = pt[:n-pad]
			}
		}
	}
	return strings.TrimRight(string(pt), "\x00"), nil
}

// ─── classification (ported from the kit) ───

type valueLabel struct {
	Value string
	Label string
}

func labelValue(v string) string {
	switch {
	case reBool.MatchString(v):
		return "bool"
	case strings.HasPrefix(v, "https://") || strings.HasPrefix(v, "http://"):
		if reWebhook.MatchString(v) {
			return "discord_webhook"
		}
		return "url"
	case reBotToken.MatchString(v):
		return "telegram_bot_token"
	case reChatID.MatchString(v):
		return "chat_id"
	case reWebhook.MatchString(v):
		return "discord_webhook"
	case reEmail.MatchString(v):
		return "email"
	case rePort.MatchString(v) && portInRange(v):
		return "port"
	case reGUID.MatchString(v):
		return "mutex_or_id"
	case looksHost(v):
		return "host"
	default:
		return "text"
	}
}

func looksHost(v string) bool {
	if strings.ContainsAny(v, " \t/\\@") {
		return false
	}
	return len(v) > 2 && strings.Contains(v, ".")
}

func portInRange(v string) bool {
	n := 0
	for _, r := range v {
		n = n*10 + int(r-'0')
		if n > 65535 {
			return false
		}
	}
	return n > 0
}

// assembleConfig assigns decrypted values to Phantom.Stub.Config field names
// using format evidence (position-free; the builder may rewrite heap layout).
// SMTP fields are only assigned when the SMTP schema is present (>=1 email
// pair + host); lone numbers/GUIDs stay out so StartDelay/Mutex don't leak.
func assembleConfig(vals []valueLabel) map[string]string {
	cfg := map[string]string{}
	var tokens, chatids, webhooks, emails, hosts, ports, texts []string
	nTrue, nFalse := 0, 0
	for _, l := range vals {
		switch l.Label {
		case "telegram_bot_token":
			tokens = append(tokens, l.Value)
		case "chat_id":
			chatids = append(chatids, l.Value)
		case "discord_webhook":
			webhooks = append(webhooks, l.Value)
		case "email":
			emails = append(emails, l.Value)
		case "port":
			ports = append(ports, l.Value)
		case "bool":
			if strings.EqualFold(l.Value, "true") {
				nTrue++
			} else {
				nFalse++
			}
		case "host":
			hosts = append(hosts, l.Value)
		default:
			if l.Value != "" && l.Label != "url" {
				texts = append(texts, l.Value)
			}
		}
	}
	if len(tokens) > 0 {
		cfg["TelegramAPI"] = tokens[0]
	}
	if len(chatids) > 0 {
		cfg["TelegramID"] = chatids[0]
	}
	if len(webhooks) > 0 {
		cfg["DiscordWebhook"] = webhooks[0]
	}
	if len(emails) >= 2 && len(hosts) >= 1 {
		cfg["SmtpServer"] = hosts[0]
		cfg["SmtpSender"] = emails[0]
		cfg["SmtpReceiver"] = emails[1]
		if len(ports) > 0 {
			best := ports[0]
			for _, p := range ports {
				switch p {
				case "25", "465", "587", "2525":
					best = p
				}
			}
			cfg["SmtpPort"] = best
		}
		for _, t := range texts {
			cfg["SmtpPassword"] = t
			break
		}
	}
	cfg["_flags_true"] = fmt.Sprintf("%d", nTrue)
	cfg["_flags_false"] = fmt.Sprintf("%d", nFalse)
	return cfg
}

func channelOf(cfg map[string]string) string {
	switch {
	case cfg["DiscordWebhook"] != "":
		return "discord"
	case cfg["TelegramAPI"] != "":
		return "telegram"
	case cfg["SmtpServer"] != "":
		return "smtp"
	default:
		return "unknown"
	}
}

func markerCoverage(markers []string) (got int, total int) {
	gotSet := map[string]bool{}
	for _, m := range markers {
		name := strings.TrimSuffix(strings.TrimPrefix(m, "--- "), " ---")
		gotSet[name] = true
	}
	for _, f := range markerFields {
		if gotSet[f] {
			got++
		}
	}
	return got, len(markerFields)
}

// ─── main ───

type inputInfo struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

type iocs struct {
	C2       []string `json:"c2"`
	Campaign []string `json:"campaign"`
	Other    []string `json:"other"`
}

func main() {
	fmt.Printf("[PhantomStealer] extractor v%s — static analysis only, sample never executed\n", version)
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[PhantomStealer] usage: PhantomStealerExtractor <sample-path>")
		os.Exit(3)
	}
	sample := os.Args[1]
	if len(os.Args) > 2 {
		fmt.Printf("[PhantomStealer] note: extra arguments ignored (contract: argv[1] only)\n")
	}

	data, err := os.ReadFile(sample)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[PhantomStealer] cannot read %s: %v\n", sample, err)
		os.Exit(3)
	}
	sum := sha256.Sum256(data)
	in := inputInfo{Path: sample, SHA256: fmt.Sprintf("%x", sum[:]), Size: len(data)}
	fmt.Printf("[PhantomStealer] sample: %s (%d bytes, sha256 %s)\n", sample, len(data), in.SHA256)

	out := map[string]any{
		"tool":       "PhantomStealerExtractor",
		"version":    version,
		"input":      in,
		"family":     family,
		"identified": false,
		"components": []string{},
		"config":     map[string]any{},
		"iocs":       iocs{C2: []string{}, Campaign: []string{}, Other: []string{}},
		"artifacts":  []string{},
		"notes":      "",
	}

	// raw-byte family evidence (works for managed and native files)
	hasStubNS := strings.Contains(string(data), "Phantom.Stub") && strings.Contains(string(data), "StringsCrypt")
	isBuilderBytes := strings.Contains(string(data), "Phantom.Builder") &&
		(strings.Contains(string(data), "ReplaceConfigParams") || strings.Contains(string(data), "EncryptConfig"))

	// brand / campaign markers observed in the raw bytes (ASCII or UTF-16LE)
	var campaign []string
	for _, bm := range brandMarkers {
		if hasStringEnc(data, bm.pat) {
			campaign = append(campaign, bm.ioc)
			fmt.Printf("[PhantomStealer] campaign marker observed: %s\n", bm.ioc)
		}
	}

	components := []string{}
	config := map[string]any{}
	var notes []string
	identified := false

	strs, herr := readUserStrings(data)
	managed := herr == nil
	if !managed {
		fmt.Printf("[PhantomStealer] not a .NET managed image (%v)\n", herr)
		notes = append(notes, "not a .NET managed image: "+herr.Error())
	}

	var markers, phantomMarkers []string
	var encVals []string
	seenMarker := map[string]bool{}
	if managed {
		for _, s := range strs {
			t := strings.TrimSpace(s)
			if t == "" {
				continue
			}
			if strings.HasPrefix(t, "--- ") && strings.HasSuffix(t, " ---") && !seenMarker[t] {
				seenMarker[t] = true
				markers = append(markers, t)
				name := strings.TrimSuffix(strings.TrimPrefix(t, "--- "), " ---")
				if phantomUniqueFields[name] {
					phantomMarkers = append(phantomMarkers, name)
				}
			}
			// identical ENCRYPTED values repeat (same plaintext+IV); keep
			// multiplicity — boolean counts depend on it
			if strings.HasPrefix(t, encPrefix) && len(t) > len(encPrefix)+4 {
				encVals = append(encVals, t)
			}
		}
		fmt.Printf("[PhantomStealer] #US heap: %d strings, %d template markers (%d Phantom-unique), %d ENCRYPTED: values\n",
			len(strs), len(markers), len(phantomMarkers), len(encVals))
	}

	// decrypt every ENCRYPTED: value with the kit constants
	var vals []valueLabel
	var failures []string
	decryptedList := []map[string]string{}
	for i, v := range encVals {
		pt, err := decryptConfigValue(v)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		lab := labelValue(pt)
		vals = append(vals, valueLabel{Value: pt, Label: lab})
		decryptedList = append(decryptedList, map[string]string{
			"index": fmt.Sprintf("%d", i), "value": pt, "label": lab,
		})
	}
	if len(failures) > 0 {
		fmt.Printf("[PhantomStealer] decrypt failures: %d\n", len(failures))
	}

	gotMk, totalMk := markerCoverage(markers)

	// template = unbuilt stub: the kit template carries all 19 placeholder
	// markers and only ONE ENCRYPTED: value (a code constant). Built samples
	// replace the markers with operator values (>=3 ENCRYPTED: values) and
	// keep at most a handful of markers. Threshold mirrors the kit's logic
	// (markers >= 10 with >=1 Phantom-unique marker).
	isTemplateState := managed && hasStubNS && len(markers) >= 10 && len(phantomMarkers) > 0

	switch {
	case isBuilderBytes:
		identified = true
		components = append(components, "builder")
		config["state"] = "builder"
		config["description"] = "Phantom builder assembly (Phantom.Builder, Cecil-based #US config patching); operator config is entered in the builder UI and is not stored in this binary"
		fmt.Println("[PhantomStealer] verdict: Phantom builder assembly")
		if len(vals) > 0 {
			config["decrypted_values"] = decryptedList
		}
	case isTemplateState:
		identified = true
		components = append(components, "stub")
		config["state"] = "template"
		config["config_class"] = "Phantom.Stub.Config (20 static fields, AES-256-CBC / PBKDF2-SHA1-1000 kit constants)"
		config["template_markers"] = markers
		config["marker_coverage"] = fmt.Sprintf("%d/%d", gotMk, totalMk)
		if len(vals) > 0 {
			// the template carries one kit code constant (api.telegram.org/bot base)
			config["kit_constants_decrypted"] = decryptedList
		}
		notes = append(notes, "unbuilt stub template: all config fields are placeholder markers; the only ENCRYPTED: values are kit code constants")
		fmt.Printf("[PhantomStealer] verdict: TEMPLATE stub — %d/%d marker coverage\n", gotMk, totalMk)
	case managed && len(vals) > 0 && (hasStubNS || len(phantomMarkers) > 0):
		identified = true
		components = append(components, "stub")
		cfg := assembleConfig(vals)
		ch := channelOf(cfg)
		config["state"] = "built"
		config["channel"] = ch
		config["config_class"] = "Phantom.Stub.Config (20 static fields, AES-256-CBC / PBKDF2-SHA1-1000 kit constants)"
		values := map[string]string{}
		for _, k := range []string{"TelegramAPI", "TelegramID", "DiscordWebhook",
			"SmtpServer", "SmtpPort", "SmtpSender", "SmtpPassword", "SmtpReceiver"} {
			if v, ok := cfg[k]; ok {
				values[k] = v
			}
		}
		config["values"] = values
		config["booleans_true"] = cfg["_flags_true"]
		config["booleans_false"] = cfg["_flags_false"]
		config["decrypted_values"] = decryptedList
		if len(markers) > 0 {
			// kit test artifacts append to the heap, retaining template markers
			config["template_markers_retained"] = markers
			notes = append(notes, "template placeholders still present alongside ENCRYPTED values — heap-append artifact of the kit's synthetic test builds (or partially built sample)")
		}
		fmt.Printf("[PhantomStealer] verdict: BUILT stub — channel %s, %d config values recovered\n", ch, len(vals))
	case managed && len(phantomMarkers) > 0 && hasStubNS:
		identified = true
		components = append(components, "stub")
		config["state"] = "template"
		config["config_class"] = "Phantom.Stub.Config (20 static fields, AES-256-CBC / PBKDF2-SHA1-1000 kit constants)"
		config["template_markers"] = markers
		config["marker_coverage"] = fmt.Sprintf("%d/%d", gotMk, totalMk)
		notes = append(notes, "Phantom template markers present but below the full-template threshold and no ENCRYPTED: values — partially patched template")
		fmt.Printf("[PhantomStealer] verdict: PARTIAL TEMPLATE stub — %d/%d marker coverage\n", gotMk, totalMk)
	case managed && len(vals) > 0:
		// values decrypt with the shared Stealerium constants but no
		// Phantom-specific evidence → sibling lineage (e.g. UnixStealerV2)
		config["state"] = "stealerium_lineage"
		config["decrypted_values"] = decryptedList
		notes = append(notes, "config values decrypt with the public Stealerium-lineage constants, but no Phantom-specific evidence (Phantom.Stub/StringsCrypt bytes or Phantom-unique markers) was found — likely a sibling Stealerium kit (e.g. UnixStealer), not PhantomStealer")
		fmt.Println("[PhantomStealer] verdict: Stealerium-lineage values but no Phantom evidence — identified:false")
	case managed && hasStubNS:
		config["state"] = "stub_no_config"
		notes = append(notes, "Phantom.Stub/StringsCrypt present but neither template markers nor ENCRYPTED: values found (obfuscated or stripped heap)")
		fmt.Println("[PhantomStealer] verdict: stub namespace present, no config state recovered")
	default:
		if !managed {
			notes = append(notes, "sample is neither a Phantom stub (no managed #US heap) nor the Phantom builder")
		} else {
			notes = append(notes, "no PhantomStealer evidence in the #US heap or raw bytes")
		}
		fmt.Println("[PhantomStealer] verdict: not PhantomStealer")
	}

	// ─── IOCs ───
	io := iocs{C2: []string{}, Campaign: campaign, Other: []string{}}
	if cfgVals, ok := config["values"].(map[string]string); ok {
		if tok := cfgVals["TelegramAPI"]; tok != "" {
			io.C2 = append(io.C2, "api.telegram.org/bot"+tok+" (Telegram bot API exfil)")
		}
		if id := cfgVals["TelegramID"]; id != "" {
			io.Other = append(io.Other, "telegram_chat_id="+id)
		}
		if wh := cfgVals["DiscordWebhook"]; wh != "" {
			io.C2 = append(io.C2, wh+" (Discord webhook exfil)")
		}
		if h := cfgVals["SmtpServer"]; h != "" {
			io.C2 = append(io.C2, h+" (SMTP exfil, port "+cfgVals["SmtpPort"]+")")
		}
		if s := cfgVals["SmtpSender"]; s != "" {
			io.Other = append(io.Other, "smtp_sender="+s)
		}
		if r := cfgVals["SmtpReceiver"]; r != "" {
			io.Other = append(io.Other, "smtp_receiver="+r)
		}
		if p := cfgVals["SmtpPassword"]; p != "" {
			io.Other = append(io.Other, "smtp_password="+p)
		}
	}
	if config["state"] == "template" {
		io.Other = append(io.Other, "kit_constant=https://api.telegram.org/bot (code constant, not operator config)")
	}
	io.Other = append(io.Other,
		"exfil: password-protected zip (runtime-generated password) via configured channel with gofile.io fallback upload",
		"persistence: HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run (hidden install dir, forged creation time)",
		"anti_analysis: username/hostname/GPU/process/service/IP/machineGuid/emulator/hosting/sandbox checks with self-destruct (Melt)",
	)

	out["identified"] = identified
	out["components"] = components
	out["config"] = config
	out["iocs"] = io
	out["notes"] = strings.Join(notes, "; ")

	blob, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "[PhantomStealer] json marshal failed: %v\n", err)
		os.Exit(3)
	}
	outName := family + "_extractor_output.json"
	if err := os.WriteFile(outName, blob, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "[PhantomStealer] cannot write %s: %v\n", outName, err)
		os.Exit(3)
	}
	abs, _ := filepath.Abs(outName)
	fmt.Printf("[PhantomStealer] wrote %s (%d bytes)\n", outName, len(blob))
	fmt.Printf("KSEXTRACT:JSONFILE:%s\n", abs)
	// contract: exit 0 = ran to completion (even when identified:false)
}
