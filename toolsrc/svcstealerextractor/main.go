// SVCStealerExtractor — KillStealers family extractor for the SVC Stealer
// kit (server-side-gate design: native x64 MSVC stub + Win32 dialog builder
// + PHP exfil gate).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = working
// sample path; stdout = [SVC] progress lines; SVCStealer_extractor_output.json
// written to the CWD and announced with KSEXTRACT:JSONFILE:<path>; exit 0 =
// ran to completion (even when the sample is not this family); non-zero
// only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/svc-stealer): the
// victim stub keeps everything as PLAINTEXT .rdata strings — the fixed gate
// URI path "/svcstealer/get.php" plus two gate IP slots (template defaults
// 185.81.68.156 / 176.113.115.149; the builder patches the operator's panel
// IP from the RT_DIALOG 37 edit box). The secrets (Telegram bot token /
// chat id) NEVER live in the victim binary: they are $botToken/$chatId PHP
// vars in the operator-hosted gate svcstealer/get.php (placeholders
// 'XXXX'/'XXX' in the corpus leak). The builder SVCBuilder.exe (x86, both
// sections named LLCPPC, dialog title "SVC STEALER | BUILDER
// (@LLCPPC_REVERSE)") embeds the full x64 stub PE at file offset 0x33C and
// writes SVC_build.exe.llcppc.
//
// Identification anchors (analysis anchors.json, FP-checked unique across
// the W4-b corpus): weight-3 "/svcstealer/get.php" (fixed kit path),
// multipart boundary "----7d82751e2bc0858", wide builder dialog strings;
// weight-2 "uid=%s&ver=%s"+"tsk=%s" POST-format pair, "SVC_build.exe.llcppc"
// output name. The default gate IPs are IOC-watch values only, never
// identification (operators patch them).
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion     = "1.0.0"
	familyLabel     = "SVC"
	gatePath        = "/svcstealer/get.php"
	uploadBoundary  = "----7d82751e2bc0858"
	postFmtUID      = "uid=%s&ver=%s"
	postFmtTSK      = "tsk=%s"
	builderOutName  = "SVC_build.exe.llcppc"
	wideDialogTitle = "SVC STEALER | BUILDER (@LLCPPC_REVERSE)"
	wideButton      = "GENERATE BUILD SVC STEALER"
	defaultIP1      = "185.81.68.156"   // template gate IP slot #1 (builder-abs 0xF39DC)
	defaultIP2      = "176.113.115.149" // template gate IP slot #2 (builder-abs 0xF39EC)
	gateCaption     = "SVC STEALER: NEW LOG!"
)

var (
	ipRe      = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)
	phpBotTok = regexp.MustCompile(`\$botToken\s*=\s*'([^']*)'`)
	phpChatID = regexp.MustCompile(`\$chatId\s*=\s*'([^']*)'`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[SVC] usage: svcstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[SVC] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[SVC] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		return runPE(data, rep)
	}
	return runGateSource(data, rep)
}

// runPE handles the builder PE and the victim stub PE (built or template).
func runPE(data []byte, rep *grabberkit.Report) error {
	hasGatePath := len(grabberkit.FindASCII(data, gatePath)) > 0
	hasBoundary := len(grabberkit.FindASCII(data, uploadBoundary)) > 0
	hasPostPair := len(grabberkit.FindASCII(data, postFmtUID)) > 0 &&
		len(grabberkit.FindASCII(data, postFmtTSK)) > 0
	hasOutName := len(grabberkit.FindASCII(data, builderOutName)) > 0
	hasWideTitle := len(grabberkit.FindWide(data, wideDialogTitle)) > 0
	hasWideButton := len(grabberkit.FindWide(data, wideButton)) > 0

	if !(hasGatePath || hasBoundary || hasPostPair || hasOutName || hasWideTitle || hasWideButton) {
		fmt.Println("[SVC] no SVC Stealer anchors (gate path / boundary / post formats / builder strings); not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[SVC] anchors: gate_path=%v boundary=%v post_pair=%v out_name=%v wide_title=%v wide_button=%v\n",
		hasGatePath, hasBoundary, hasPostPair, hasOutName, hasWideTitle, hasWideButton)

	isBuilder := hasOutName || hasWideTitle || hasWideButton
	if isBuilder {
		rep.Variant = "builder"
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "builder",
			Detail: "SVCBuilder.exe — Win32 dialog builder (RT_DIALOG 37, output SVC_build.exe.llcppc)"})
		if hasWideTitle {
			rep.AddIoc("@LLCPPC_REVERSE")
		}
		if off := embeddedStubOff(data); off > 0 {
			rep.Components = append(rep.Components, grabberkit.Comp{Type: "stub",
				Detail: fmt.Sprintf("embedded x64 victim stub PE at file offset 0x%x (machine 0x8664)", off)})
			fmt.Printf("[SVC] embedded victim stub PE at file offset 0x%x\n", off)
		}
		if len(grabberkit.FindASCII(data, "LLCPPC")) > 0 {
			rep.Components = append(rep.Components, grabberkit.Comp{Type: "packer",
				Detail: "builder sections named LLCPPC ('.llcppc' toolchain branding)"})
		}
	} else {
		rep.Variant = "stub"
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "stub",
			Detail: "SVC victim stub — native x64 MSVC-1700 (sqlite3/zlib statically linked, wininet transport)"})
	}
	if hasBoundary {
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "exfil",
			Detail: "multipart log upload to the PHP gate with fixed boundary " + uploadBoundary})
	}

	// Gate config: IP-shaped strings within a window of each gate-path hit.
	// The two template slots sit 0x18/0x28 past the path (byte-verified);
	// the window tolerates builder-side re-alignment on patched builds.
	fields := map[string]string{}
	var ips []string
	for _, off := range grabberkit.FindASCII(data, gatePath) {
		ips = appendUnique(ips, ipStringsNear(data, off, 512)...)
	}
	if len(ips) > 0 {
		fields["panel_ip_1"] = ips[0]
		if len(ips) > 1 {
			fields["panel_ip_2"] = ips[1]
		}
		if len(ips) >= 2 && ips[0] == defaultIP1 && ips[1] == defaultIP2 {
			rep.ConfigNotes = "gate IPs are the kit-default template slots (185.81.68.156 / 176.113.115.149) — unpatched template; a built sample carries the operator's panel IP here; Telegram bot token/chat id live only in the operator-hosted svcstealer/get.php"
		} else {
			rep.ConfigNotes = "operator-patched gate IP(s) — the stub POSTs its ZIP to http://<ip>/svcstealer/get.php; Telegram secrets stay server-side in get.php"
		}
		fields["gate_url"] = "http://" + ips[0] + gatePath
		rep.AddIoc(fields["gate_url"])
		rep.AddIoc(ips[0])
		if len(ips) > 1 {
			fields["gate_url_secondary"] = "http://" + ips[1] + gatePath
			rep.AddIoc(fields["gate_url_secondary"])
			rep.AddIoc(ips[1])
		}
	} else if hasGatePath {
		fields["gate_path"] = gatePath
		rep.ConfigNotes = "gate path present but no IP-shaped string near it (IP slots cleared or non-dotted host)"
	}
	if hasBoundary {
		fields["upload_boundary"] = uploadBoundary
	}
	if hasPostPair {
		fields["stub_post_formats"] = postFmtUID + " / " + postFmtTSK
	}
	if !hasGatePath && hasBoundary && !hasPostPair {
		// boundary alone: keep the gate URL unknown but note the path
		fields["gate_path"] = gatePath
	}
	rep.Config["fields"] = fields
	fmt.Printf("[SVC] identified=true variant=%s gate_ips=%v fields=%d\n",
		rep.Variant, ips, len(fields))
	return rep.EmitChecked()
}

// runGateSource handles the PHP exfil gate artifact (get.php) where the
// operator's Telegram secrets actually live.
func runGateSource(data []byte, rep *grabberkit.Report) error {
	s := string(data)
	if !strings.Contains(s, gateCaption) {
		fmt.Println("[SVC] no SVC Stealer gate markers; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	rep.Variant = "php_gate"
	rep.Components = append(rep.Components, grabberkit.Comp{Type: "panel",
		Detail: "svcstealer/get.php — PHP exfil gate (field 'log', >=102400 B, PK zip check) forwarding to Telegram sendDocument with caption 'SVC STEALER: NEW LOG!'"})
	fields := map[string]string{}
	if m := phpBotTok.FindStringSubmatch(s); m != nil {
		fields["botToken"] = m[1]
		if m[1] != "" && m[1] != "XXXX" {
			rep.AddIoc(m[1]) // a configured gate carries the live operator token
		}
	}
	if m := phpChatID.FindStringSubmatch(s); m != nil {
		fields["chatId"] = m[1]
		if m[1] != "" && m[1] != "XXX" {
			rep.AddIoc(m[1])
		}
	}
	if fields["botToken"] == "XXXX" || fields["chatId"] == "XXX" {
		rep.ConfigNotes = "gate ships with placeholder $botToken='XXXX'/$chatId='XXX' — operator fills them before upload; this is where the live Telegram creds live (never in the victim binary)"
	} else {
		rep.ConfigNotes = "configured PHP gate — live operator Telegram credentials extracted"
	}
	rep.Config["fields"] = fields
	fmt.Printf("[SVC] identified=true variant=php_gate fields=%d\n", len(fields))
	return rep.EmitChecked()
}

// ------------------------------------------------------------- helpers ----

// ipStringsNear returns IP-shaped ASCII strings (octets validated) inside a
// window around off, ordered by file offset.
func ipStringsNear(data []byte, off, win int) []string {
	lo := off - win
	if lo < 0 {
		lo = 0
	}
	hi := off + win
	if hi > len(data) {
		hi = len(data)
	}
	var out []string
	for _, s := range grabberkit.ASCIIStrings(data[lo:hi], 7) {
		if ipRe.MatchString(s) && validOctets(s) {
			out = appendUnique(out, s)
		}
	}
	return out
}

func validOctets(ip string) bool {
	for _, part := range strings.Split(ip, ".") {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

func appendUnique(dst []string, vals ...string) []string {
	for _, v := range vals {
		dup := false
		for _, d := range dst {
			if d == v {
				dup = true
				break
			}
		}
		if !dup {
			dst = append(dst, v)
		}
	}
	return dst
}

// embeddedStubOff locates an inner PE (the builder carries the whole x64
// stub at file offset 0x33C): an MZ at offset > 0 whose e_lfanew points at a
// valid PE\0\0 signature.
func embeddedStubOff(data []byte) int {
	for i := 1; i+0x40 < len(data); i++ {
		if data[i] != 'M' || data[i+1] != 'Z' {
			continue
		}
		lfanew := int(data[i+0x3C]) | int(data[i+0x3D])<<8 | int(data[i+0x3E])<<16 | int(data[i+0x3F])<<24
		if lfanew <= 0 || lfanew > 0x400 || i+lfanew+4 >= len(data) {
			continue
		}
		if data[i+lfanew] == 'P' && data[i+lfanew+1] == 'E' &&
			data[i+lfanew+2] == 0 && data[i+lfanew+3] == 0 {
			return i
		}
	}
	return 0
}
