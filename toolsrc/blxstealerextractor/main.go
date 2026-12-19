// BLXStealerExtractor — KillStealers family extractor for the BLX Stealer
// kit ("BLXStealer CRACK" by LLCPPC/@LLCPPC_REVERSE).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [BLXStealer] progress lines;
//	BLXStealer_extractor_output.json written to the CWD and announced
//	with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//	the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/blx-stealer):
// the stub is a Nuitka-compiled Python 3.12 application wrapped in a custom
// native packer producing a single PE section named `LLCPPC`. There is NO
// config crypto — two plaintext config spots verified on the real Stub.exe:
//
//	layer 1: fixed file offset 0x1B772E9, 4 bytes network order = gate IP
//	          (patched by server.py:158-161 auto-build; verified template
//	          value c0a8b834 = 192.168.184.52).
//	layer 2: Nuitka plaintext constants blob (~0x1a00000-0x2b00000):
//	          tracking server http://94.154.34.249:80, tgproxy base
//	          http://94.154.34.249/tgproxy/, TELEGRAM_CHAT_ID=1186869425.
//
// Exfil protocol: TCP to gate:80, handshake LLC7P7PC -> CP7P7CLL, framing
// u64le log_size + 1024-byte log_path + log bytes; the TG bot token lives
// only gate-side (server.py fields TELEGRAM_BOT_TOKEN / OWNER_TELEGRAM_ID).
//
// Identification anchors (anchors.json): weight-3 `<b>BLX Stealer | New
// Victim</b>`, the `LLCPPC` single-section PE structure, the tgproxy URL,
// `yeah it was ME ALL ALONG NYE NYE`; weight-2 taunts/handshake strings.
// Generic Nuitka markers (NUITKA_PACKAGE_certifi) are never used for ID.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.1.0"
	familyLabel = "BLXStealer"

	gateIPOff = 0x1B772E9 // fixed file offset of the 4-byte network-order gate IP
)

type anchor struct {
	val    string
	weight int
	uniq   bool
}

var anchors = []anchor{
	{"<b>BLX Stealer | New Victim</b>", 3, true},  // TG report template
	{"http://94.154.34.249/tgproxy/", 3, true},    // tgproxy base (IOC)
	{"yeah it was ME ALL ALONG NYE NYE", 3, true}, // taunt in AES/DPAPI module
	{"yorsan program bitti toz ol", 2, true},      // Turkish taunt
	{"/tgproxy/1186869425/track", 2, true},        // execution-tracking URL
	{"LLC7P7PC", 2, true},                         // TCP handshake (gate-side)
	{"BLX STEALER by LLCPPC", 2, true},            // gate captions
	{"BLXStealer GATE by LLCPPC", 2, true},        // server.py header
	{"13355861278849698", 1, true},                // unresolved numeric constant
}

var (
	trackRe   = regexp.MustCompile(`/tgproxy/(\d{6,15})/track`)
	chatRe    = regexp.MustCompile(`1186869425`)
	gofifeRe  = regexp.MustCompile(`https://api\.gofile\.io/servers`)
	discordRe = regexp.MustCompile(`https://discord\.com/api/v\d+/users/@me`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[BLXStealer] usage: blxstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[BLXStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[BLXStealer] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		return handlePE(data, rep)
	}
	return handleSource(data, rep)
}

// scoreAnchors scans candidate strings for the anchor set.
func scoreAnchors(cands []string) (int, []string) {
	score := 0
	var hits []string
	seen := map[string]bool{}
	for _, a := range anchors {
		for _, c := range cands {
			if strings.Contains(c, a.val) && !seen[a.val] {
				seen[a.val] = true
				hits = append(hits, a.val)
				score += a.weight
				break
			}
		}
	}
	return score, hits
}

// ------------------------------------------------------------------- PE --

func handlePE(data []byte, rep *grabberkit.Report) error {
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[BLXStealer] %v\n", err)
		return rep.EmitChecked()
	}

	// Structural anchor: the custom packer's single LLCPPC section.
	llcppcSection := false
	for _, s := range pe.Sections {
		if strings.HasPrefix(s.Name, "LLCPPC") {
			llcppcSection = true
		}
	}

	strs := grabberkit.ASCIIStrings(data, 6)
	score, hits := scoreAnchors(strs)
	// v1.1.0 (v0.4.2 double-check): the LLCPPC packer section alone is
	// NOT family-unique - the Mars v3/v6/v8 cracked builds, the
	// Gremlin (Mars-lineage) builder and the SVC builder all ship
	// LLCPPC-section layers and all mis-identified (10 corpus FPs).
	// The real BLX packed stub is a SINGLE-section image whose only
	// section is named LLCPPC; multi-section LLCPPC binaries are now
	// an advisory note only (verified: the kit Stub.exe is exactly
	// ['LLCPPC']; every FP carries additional sections).
	llcppcSolo := llcppcSection && len(pe.Sections) == 1
	identified := (score >= 3 && hitUnique(hits)) || llcppcSolo
	if llcppcSection && !llcppcSolo && score > 0 {
		fmt.Printf("[BLXStealer] multi-section LLCPPC packer layer with weak markers (%s); the shared LLCPPC crypter also ships Mars/Gremlin/SVC builds - not claiming\n", strings.Join(hits, ","))
	}
	if !identified {
		if llcppcSection && !llcppcSolo && score == 0 {
			fmt.Println("[BLXStealer] multi-section LLCPPC packer layer without BLX markers; the shared LLCPPC crypter also ships Mars/Gremlin/SVC builds; not this family")
		} else if score > 0 {
			fmt.Printf("[BLXStealer] only weak markers (%s); not identified\n", strings.Join(hits, ","))
		} else {
			fmt.Println("[BLXStealer] no BLX Stealer anchors; not this family")
		}
		return rep.EmitChecked()
	}
	if llcppcSection {
		hits = append(hits, "LLCPPC section")
	}
	rep.Identified = true
	fmt.Printf("[BLXStealer] identified stub via %s (score %d, LLCPPC section=%v)\n",
		strings.Join(uniqueOf(hits), ","), score, llcppcSection)
	rep.Variant = "packed_stub"
	rep.Components = append(rep.Components,
		grabberkit.Comp{Type: "stub", Detail: "BLX Stealer packed stub (Nuitka-compiled Python 3.12, custom LLCPPC single-section packer)"},
		grabberkit.Comp{Type: "packer", Detail: "native packer section 'LLCPPC' (self-extracting loader: CreateFileA/ReadFile/VirtualProtect)"})

	fields := map[string]string{}

	// Layer 1: fixed-offset gate IP (network byte order).
	if len(data) >= gateIPOff+4 {
		ip := net.IP(data[gateIPOff : gateIPOff+4]).String()
		fields["gate_ip"] = ip + " (file offset 0x1B772E9)"
		if isPrivateIP(ip) {
			rep.ConfigNotes = "gate IP at the fixed offset is a private placeholder (template build); the operator's gate IP is patched here by server.py auto-build"
		} else {
			rep.AddIoc(ip)
			rep.AddIoc(ip + ":80")
		}
		fmt.Printf("[BLXStealer] gate IP @0x1B772E9 = %s\n", ip)
	}

	// Layer 2: Nuitka plaintext constants blob.
	for _, s := range strs {
		switch {
		case strings.HasPrefix(s, "uhttp://94.154.34.249:80"):
			fields["tracking_server"] = strings.TrimPrefix(s, "u") + " (tracking URL)"
			rep.AddIoc("http://94.154.34.249:80")
		case strings.HasPrefix(s, "uhttp://") && strings.Contains(s, "tgproxy/"):
			fields["tgproxy_base"] = strings.TrimPrefix(s, "u")
			rep.AddIoc(strings.TrimPrefix(s, "u"))
		case strings.HasPrefix(s, "http://") && strings.Contains(s, "tgproxy/"):
			fields["tgproxy_base"] = s
			rep.AddIoc(s)
		}
		if m := trackRe.FindStringSubmatch(s); m != nil {
			fields["telegram_chat_id"] = m[1]
			fields["tracking_url"] = strings.TrimPrefix(s, "u")
			rep.AddIoc(m[1])
		}
		if strings.Contains(s, "13355861278849698") {
			fields["unknown_account_id"] = "13355861278849698 (unresolved constant)"
			rep.AddIoc("13355861278849698")
		}
		if gofifeRe.MatchString(s) {
			fields["gofile_fallback"] = "api.gofile.io upload fallback"
		}
		if discordRe.MatchString(s) {
			rep.AddIoc("https://discord.com/api/v9/users/@me (token check)")
		}
	}

	// Exfil protocol + IOCs from the analysis.
	rep.Notes = "exfil protocol: TCP gate:80, handshake 'LLC7P7PC' -> 'CP7P7CLL', framing u64le log_size + 1024B log_path + log bytes; gate forwards as Telegram document. TG bot token lives only gate-side (server.py)."
	rep.Config["fields"] = fields
	fmt.Printf("[BLXStealer] identified=true variant=%s fields=%d iocs=%d\n",
		rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

func hitUnique(hits []string) bool {
	for _, h := range hits {
		for _, a := range anchors {
			if a.val == h && a.uniq && a.weight >= 3 {
				return true
			}
		}
	}
	return false
}

func isPrivateIP(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	return p.IsPrivate() || p.IsLoopback() || p.IsUnspecified()
}

// --------------------------------------------------------------- source --

// handleSource covers gate-side artifacts (server.py, instructions).
func handleSource(data []byte, rep *grabberkit.Report) error {
	text := string(data)
	score, hits := scoreAnchors([]string{text})
	if score < 4 || !hitUnique2(hits) {
		fmt.Println("[BLXStealer] no BLX Stealer gate markers; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[BLXStealer] identified gate source via %s (score %d)\n", strings.Join(hits, ","), score)

	if strings.Contains(text, "TELEGRAM_BOT_TOKEN") || strings.Contains(text, "OWNER_TELEGRAM_ID") {
		rep.Variant = "gate"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "gate",
			Detail: "BLX Stealer gate (aiogram Telegram bot + TCP log receiver + auto-build IP patcher, server.py)"})
		fields := map[string]string{
			"telegram_bot_token": "operator-filled placeholder (gate-side only)",
			"owner_telegram_id":  "operator-filled placeholder",
			"listen":             "0.0.0.0:80 (TCP log receiver)",
			"stub_patch_offset":  "0x1B772E9 (gate IP patched into the stub)",
		}
		rep.Config["fields"] = fields
		rep.ConfigNotes = "gate-side artifact: the stub connects TCP:80, handshake LLC7P7PC->CP7P7CLL; logs forwarded to Telegram"
	} else {
		rep.Variant = "kit_documentation"
		rep.ConfigNotes = "kit documentation (RU instructions); stub config = fixed-offset gate IP + Nuitka plaintext constants"
	}
	fmt.Printf("[BLXStealer] identified=true variant=%s\n", rep.Variant)
	return rep.EmitChecked()
}

func hitUnique2(hits []string) bool {
	for _, h := range hits {
		for _, a := range anchors {
			if a.val == h && a.uniq {
				return true
			}
		}
	}
	return false
}

func uniqueOf(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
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
