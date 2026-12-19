// PredatorExtractor — KillStealers family extractor for Predator The
// Stealer ("Predator The Thief v3.3.4", actor Alexuiop1337, t.me/sett9;
// native C++ EXE+DLL targets with an embedded mini-Tor client).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [Predator] progress lines;
//	Predator_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/predator):
// a two-layer kit with no builder — operators edit source and recompile:
//
//	compile-time (Shared.h): #define PANEL "panellink" (gate domain;
//	  kit placeholder), #define PORT 80 (443 => SECURE). Compiled in as
//	  UpLoadLink = XorString(PANEL) plus two integrity constants
//	  computed at compile time: advance_hash = simpleHash(PANEL) and
//	  panel_hash = crc32(PANEL) with the kit's custom 256-dword
//	  double-pass CRC32 table (0x41047A6A, 0x8208F4D4, ...); the stub
//	  exits if crc32(UpLoadLink) != panel_hash at runtime.
//	remote (per run): GET <PANEL>/api/check.get -> base64 -> RC4(key =
//	  the panel URL itself) -> '[flags;...;iSumFileSize;b64psScript;
//	  bHistory]#<grabber-rules>#<geo>#<loader-rules>#<modules>'.
//
// All strings in shipped builds are ADVobfuscator-style compile-time
// obfuscated: XorString<0> = single-byte XOR (key 1..127), XorString<1> =
// ADD key%16, plus XorInt for integers. The extractor brute-forces the 127
// XOR keys and 15 ADD offsets over the whole image; the custom CRC32 table
// itself is a constexpr array compiled verbatim (not string-obfuscated) and
// is the strongest PE anchor.
//
// Identification anchors (anchors.json): w3 the CRC table dwords
// (6a 7a 04 41 d4 f4 08 82 be 8e 0c c3 df ef 60 df), w3 "Predator The
// Thief" / "Alexuiop1337" / "t.me/sett9" (plain or brute-decoded), w2
// "api/check.get" / "api/gate.get" / multipart boundary ...-228 /
// "panellink". Generic constants (Foxmail salts, XorCompileTime namespace)
// are corroborators only.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.1.0"
	familyLabel = "PredatorTheStealer"

	// First 16 bytes of the custom CRC32 constexpr table (table[0]=0 then
	// 0x41047A6A, 0x8208F4D4, 0xC30C8EBE, 0xDF60EFDF as LE dwords).
	crcTablePrefixHex = "6a7a0441d4f40882be8e0cc3dfef60df"
	// Kit-default RC4 key for standalone settings blobs (PANEL placeholder).
	panelPlaceholder = "panellink"
)

type anchor struct {
	val    string
	isHex  bool
	weight int
	desc   string
}

var anchors = []anchor{
	{crcTablePrefixHex, true, 3, "custom CRC32 constexpr table dwords (Hash.h)"},
	{"Predator The Thief", false, 3, "VERSION watermark"},
	{"Alexuiop1337", false, 3, "developer handle (WATERMARK)"},
	{"t.me/sett9", false, 3, "sales channel (WATERMARK)"},
	{"api/check.get", false, 2, "remote settings endpoint"},
	{"api/gate.get", false, 2, "stats/upload endpoint"},
	{"-----------------------------228", false, 2, "multipart upload boundary"},
	{"panellink", false, 2, "PANEL placeholder (source distribution)"},
	{"~draGon~", false, 1, "Foxmail decode salt (shared/generic)"},
	{"XorCompileTime", false, 1, "ADVobfuscator-derived namespace (generic)"},
}

var (
	domainRe  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*\.)+[A-Za-z]{2,}$`)
	urlRe     = regexp.MustCompile(`https?://[^\s"'#]+`)
	panelDef  = regexp.MustCompile(`#define\s+PANEL\s+"([^"]*)"`)
	portDef   = regexp.MustCompile(`#define\s+PORT\s+(\w+)`)
	reserveRe = regexp.MustCompile(`#define\s+RESERVE_DOMAIN\s+"([^"]*)"`)
	onionRe   = regexp.MustCompile(`(?m)^\s*#define\s+ONION_ROUTING`)
	tableRe   = regexp.MustCompile(`(?s)table\[256\][^{]*\{(.*?)\};`)
	hexNumRe  = regexp.MustCompile(`0x[0-9A-Fa-f]+`)
	markerRes = []struct {
		re    *regexp.Regexp
		field string
	}{
		{regexp.MustCompile(`Predator The Thief[^\r\n\x00]*`), "version_watermark"},
		{regexp.MustCompile(`Alexuiop1337`), "developer"},
		{regexp.MustCompile(`t\.me/sett9`), "sales_channel"},
		{regexp.MustCompile(`api/check\.get`), "settings_endpoint"},
		{regexp.MustCompile(`api/gate\.get\?p1=`), "upload_endpoint"},
		{regexp.MustCompile(`-{20,}228`), "multipart_boundary"},
		{regexp.MustCompile(`ip-api\.com`), "geo_api"},
	}
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Predator] usage: predatorextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Predator] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[Predator] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		return handlePE(data, rep)
	}
	if settings, ok := trySettingsBlob(data); ok {
		return emitSettings(settings, rep)
	}
	if txt, ok := decodeSource(data); ok {
		return handleSource(txt, rep)
	}
	fmt.Println("[Predator] no Predator markers; not this family")
	return rep.EmitChecked()
}

// decodeSource accepts ASCII sources and the kit's UTF-16LE-encoded
// sources (Main.cpp etc.).
func decodeSource(data []byte) (string, bool) {
	if len(data) > 2 && data[0] == 0xFF && data[1] == 0xFE {
		return decodeUTF16(data), true
	}
	zeros := 0
	n := 0
	for i := 1; i < len(data); i += 2 {
		n++
		if data[i] == 0 {
			zeros++
		}
	}
	if n > 200 && zeros*10 > n*8 { // >80% high-byte zeros => UTF-16LE text
		return decodeUTF16(data), true
	}
	if isMostlyText(data) {
		return string(data), true
	}
	return "", false
}

func decodeUTF16(data []byte) string {
	var out []rune
	for i := 0; i+1 < len(data); i += 2 {
		r := rune(uint16(data[i]) | uint16(data[i+1])<<8)
		if r != 0 {
			out = append(out, r)
		}
	}
	return string(out)
}

func isMostlyText(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	ok := 0
	for _, b := range data {
		if b == 0x09 || b == 0x0A || b == 0x0D || b >= 0x20 && b < 0x7F {
			ok++
		}
	}
	return ok*10 >= len(data)*9
}

// ------------------------------------------------------------------ PE ----

func handlePE(data []byte, rep *grabberkit.Report) error {
	tableOff, table := findCRCTable(data)
	plainScore, plainHits := scorePlain(data)
	// Fast negative path: decAnchorFast finds every anchor that occurs
	// under ANY single-byte XOR 1..127 / ADD 1..15 encoding via one
	// delta-signature scan per anchor (exact: a decoded run contains the
	// anchor iff the encoded anchor bytes sit contiguously in data under
	// a valid key). The 142-pass whole-file bruteXorStrings decode now
	// runs only on identified builds, so off-family PEs cost milliseconds
	// instead of seconds (v1.1.0 fix; identification semantics unchanged).
	decAnchorNames, decScore := decAnchorFast(data)
	var decoded []string

	// Identification: the verbatim constexpr CRC table alone is decisive
	// (not a string — immune to XorString); otherwise real anchor matches in
	// plain or brute-decoded strings. URL/domain-shaped decodes are panel
	// candidates only and never identify by themselves.
	anchorScoreTotal := plainScore + decScore
	if tableOff < 0 && anchorScoreTotal < 3 {
		if len(plainHits)+len(decAnchorNames) > 0 {
			fmt.Printf("[Predator] only weak/shared markers (%s %v); below the anchor gate; not identified\n", strings.Join(plainHits, ", "), decAnchorNames)
		} else {
			fmt.Println("[Predator] no Predator markers in PE; not this family")
		}
		return rep.EmitChecked()
	}
	rep.Identified = true
	// Identified build (rare): run the full 142-key decode for complete
	// marker/panel-candidate recovery - unchanged from the original flow.
	decoded, _, _ = bruteXorStrings(data)
	fmt.Printf("[Predator] identified (crc_table=%v plain_score=%d decoded=%d)\n", tableOff >= 0, plainScore, len(decoded))
	rep.Variant = "built_sample"
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "stub",
		Detail: "Predator The Thief v3.3.4 native C++ build (XorString compile-time obfuscation; custom-table CRC32 panel tamper check; optional mini-Tor onion routing; loader subsystem)"})

	fields := map[string]string{}
	// Marker fields (plain or XorStr-decoded); prefer the shortest
	// containing string (bleeding merged runs lose against clean cuts).
	allStrs := append(plainStrings(data), decoded...)
	for _, m := range markerRes {
		best := ""
		for _, s := range allStrs {
			if v := m.re.FindString(s); v != "" {
				if best == "" || len(v) < len(best) {
					best = v
				}
			}
		}
		if best != "" {
			fields[m.field] = best
		}
	}

	// PANEL candidates: URL-shaped decodes (+ plain URLs); verify via the
	// compile-time integrity dwords advance_hash/panel_hash.
	var panel, form string
	verified := false
	cands := panelCandidates(allStrs)
	for _, c := range cands {
		if v, adv, crc := verifyPanel(data, table, c); v {
			panel, form, verified = c, "XorString-recovered; verified via advance_hash/panel_hash dwords in the image", true
			fields["advance_hash"] = fmt.Sprintf("%d (0x%x)", adv, adv)
			fields["panel_hash"] = fmt.Sprintf("%d (0x%x)", crc, crc)
			break
		}
	}
	if panel == "" && len(cands) > 0 {
		panel, form = cands[0], "XorString-recovered (integrity dwords not found in image)"
	}

	fields["port"] = "80 (INTERNET_DEFAULT_HTTP_PORT; 443 sets SECURE)"
	if tableOff >= 0 {
		fields["crc32_table"] = fmt.Sprintf("custom 256-dword table at file offset 0x%x (double-pass, verbatim constexpr)", tableOff)
	}
	if panel != "" {
		fields["panel"] = panel
		fields["panel_form"] = form
		gate := panel
		if !strings.HasPrefix(gate, "http") {
			gate = "http://" + gate
		}
		gate = strings.TrimSuffix(gate, "/") + "/api/check.get"
		fields["settings_url"] = gate
		rep.AddIoc(gate)
		if verified {
			rep.ConfigNotes = "built sample: panel URL recovered from the XorString blob and verified against the compile-time advance_hash/panel_hash integrity dwords with the kit's custom-table CRC32"
		} else {
			rep.ConfigNotes = "build identified via the custom CRC32 table; panel candidate recovered but integrity dwords not located (packed/modified layout)"
		}
	} else {
		rep.ConfigNotes = "identified Predator build without a recoverable panel URL (XorStr blob not decodable or stripped)"
	}
	rep.Config["fields"] = fields
	rep.Crypto = append(rep.Crypto,
		grabberkit.CryptoInfo{
			Scheme: "compile-time XorString obfuscation (xor.h): single-byte XOR (key 1..127) and ADD key%16 variants; XorInt for integers; brute-forced here",
		},
		grabberkit.CryptoInfo{
			Scheme: "RC4 (Stealing::RC4) remote-settings cipher keyed with the panel URL; settings = base64 -> RC4(panel) -> '#'-separated sections",
			Notes:  "custom 256-dword CRC32 (double pass) + simpleHash(37;54059^c*76963;%86969) integrity constants pin the panel value",
		})
	fmt.Printf("[Predator] identified=true variant=%s panel=%q verified=%v fields=%d\n",
		rep.Variant, panel, verified, len(fields))
	return rep.EmitChecked()
}

func plainStrings(data []byte) []string {
	return grabberkit.ASCIIStrings(data, 6)
}

func scorePlain(data []byte) (int, []string) {
	score := 0
	var hits []string
	for _, a := range anchors {
		var found bool
		if a.isHex {
			pat, _ := hex.DecodeString(a.val)
			found = grabberkit.FindASCII(data, string(pat)) != nil
		} else {
			found = grabberkit.FindASCII(data, a.val) != nil
		}
		if found {
			hits = append(hits, a.val)
			score += a.weight
		}
	}
	return score, hits
}

// decAnchorFast reports the anchors that occur in data under SOME
// single-byte XOR key 1..127 or ADD key 1..15 (XorString<0>/<1>), with
// their weights. Delta-signature search: decoded[t] = data[i+t]^-k (or
// data[i+t]-k) implies the byte deltas of data equal the byte deltas of
// the anchor for that op, so ONE bytes.Index scan per anchor per op
// covers all keys at once; k is then recovered from the first byte and
// validated against the original 1..127 / 1..15 key ranges. Exact
// equivalence with bruteXorStrings' scoring: a decoded candidate run
// contains the anchor iff the encoded anchor bytes appear contiguously
// in data under a printable-preserving key (the anchor is itself
// printable ASCII, so its bytes always sit inside a >=6-char decoded
// run). k==0 XOR hits are plain occurrences that scorePlain already
// counted (case-sensitive FindASCII) and are skipped.
func decAnchorFast(data []byte) ([]string, int) {
	var names []string
	score := 0
	if len(data) < 4 {
		return names, score
	}
	xd := make([]byte, len(data)-1)
	sd := make([]byte, len(data)-1)
	for i := 0; i+1 < len(data); i++ {
		xd[i] = data[i] ^ data[i+1]
		sd[i] = data[i+1] - data[i]
	}
	for _, a := range anchors {
		if a.isHex {
			continue
		}
		av := []byte(a.val)
		if len(av) < 2 {
			continue
		}
		xa := make([]byte, len(av)-1)
		sa := make([]byte, len(av)-1)
		for i := 0; i+1 < len(av); i++ {
			xa[i] = av[i] ^ av[i+1]
			sa[i] = av[i+1] - av[i]
		}
		found := false
		// XOR encodings (keys 1..127)
		for off := 0; off+len(av) <= len(data) && !found; {
			j := bytes.Index(xd[off:], xa)
			if j < 0 {
				break
			}
			j += off
			if k := data[j] ^ av[0]; k >= 1 && k <= 127 {
				found = true
			}
			off = j + 1
		}
		// ADD encodings (keys 1..15; decoded = data - k)
		for off := 0; off+len(av) <= len(data) && !found; {
			j := bytes.Index(sd[off:], sa)
			if j < 0 {
				break
			}
			j += off
			if k := data[j] - av[0]; k >= 1 && k <= 15 {
				found = true
			}
			off = j + 1
		}
		if found {
			names = append(names, a.val)
			score += a.weight
		}
	}
	return names, score
}

// bruteXorStrings decodes XorString<0> (XOR k) and XorString<1> (ADD
// k%16) blobs over the whole image. It returns all marker-shaped decoded
// strings (URL/domain shapes included as panel candidates) plus the names
// of the REAL anchors found in decoded form and their score. For the XOR
// variant the struct's NUL terminator decodes to the key byte itself, so
// runs bleed past the true string end; every prefix ending at a key-char
// position is also offered (that is the true NUL site).
func bruteXorStrings(data []byte) ([]string, []string, int) {
	var out []string
	seen := map[string]bool{}
	anchorSeen := map[string]bool{}
	var anchorNames []string
	score := 0
	consider := func(s string) {
		if len(s) < 6 {
			return
		}
		if !markerScored(s) || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
		for _, a := range anchors {
			if a.isHex {
				continue
			}
			if strings.Contains(s, a.val) && !anchorSeen[a.val] {
				anchorSeen[a.val] = true
				anchorNames = append(anchorNames, a.val)
				score += a.weight
			}
		}
	}
	decode := func(key byte, fn func(byte) byte) {
		for i := 0; i < len(data); {
			if !(fn(data[i]) >= 0x20 && fn(data[i]) < 0x7F) {
				i++
				continue
			}
			var run []byte
			j := i
			for ; j < len(data); j++ {
				d := fn(data[j])
				if d >= 0x20 && d < 0x7F {
					run = append(run, d)
				} else {
					break
				}
			}
			consider(string(run))
			for p := 0; p < len(run); p++ {
				if run[p] == key {
					consider(string(run[:p]))
				}
			}
			i = j
		}
	}
	for k := 1; k <= 127; k++ {
		key := byte(k)
		decode(key, func(b byte) byte { return b ^ key })
	}
	for k := 1; k <= 15; k++ {
		key := byte(k)
		decode(key, func(b byte) byte { return b - key })
	}
	return out, anchorNames, score
}

func markerScored(s string) bool {
	for _, a := range anchors {
		if a.isHex {
			continue
		}
		if strings.Contains(s, a.val) {
			return true
		}
	}
	if urlRe.MatchString(s) {
		return true
	}
	return domainRe.MatchString(s) && len(s) >= 8
}

// panelCandidates returns URL/domain-shaped strings, scheme-URLs first
// (fallback preference when the integrity dwords can't pin the value).
func panelCandidates(strs []string) []string {
	var urls, domains []string
	seen := map[string]bool{}
	for _, s := range strs {
		for _, u := range urlRe.FindAllString(s, -1) {
			if !seen[u] && len(u) > 8 {
				seen[u] = true
				urls = append(urls, u)
			}
		}
		if domainRe.MatchString(s) && !seen[s] && len(s) >= 8 {
			seen[s] = true
			domains = append(domains, s)
		}
	}
	return append(urls, domains...)
}

// verifyPanel checks that the custom-crc32 and simpleHash of the candidate
// appear as u32 dwords in the image (the compile-time integrity constants).
func verifyPanel(data []byte, table []uint32, cand string) (bool, uint32, uint32) {
	if len(table) == 0 {
		return false, 0, 0
	}
	adv := simpleHashStr(cand)
	crc := customCRC32Str(table, cand)
	var foundAdv, foundCRC bool
	for i := 0; i+4 <= len(data); i++ {
		v := binary.LittleEndian.Uint32(data[i:])
		if v == adv {
			foundAdv = true
		}
		if v == crc {
			foundCRC = true
		}
	}
	return foundAdv && foundCRC, adv, crc
}

// findCRCTable locates the constexpr table by its prefix (table[0]=0
// precedes the anchor dwords).
func findCRCTable(data []byte) (int, []uint32) {
	pat, _ := hex.DecodeString(crcTablePrefixHex)
	offs := grabberkit.FindASCII(data, string(pat))
	if len(offs) == 0 {
		return -1, nil
	}
	start := offs[0] - 4
	if start < 0 || start+4*256 > len(data) {
		return -1, nil
	}
	t := make([]uint32, 256)
	for i := 0; i < 256; i++ {
		t[i] = binary.LittleEndian.Uint32(data[start+i*4:])
	}
	return start, t
}

// customCRC32: the kit's double-pass table CRC over the string bytes.
func customCRC32Str(table []uint32, s string) uint32 {
	c := uint32(0xFFFFFFFF)
	for pass := 0; pass < 2; pass++ {
		for i := 0; i < len(s); i++ {
			c = table[(c^uint32(s[i]))&0xFF] ^ (c >> 8)
		}
	}
	return c
}

func simpleHashStr(s string) uint32 {
	const A, B, C = 54059, 76963, 86969
	h := uint32(37)
	for i := 0; i < len(s); i++ {
		h = (h*A ^ uint32(s[i])*B)
	}
	return h % C
}

// --------------------------------------------------------------- source ----

func handleSource(text string, rep *grabberkit.Report) error {
	score := 0
	var hits []string
	for _, a := range anchors {
		if !a.isHex && strings.Contains(text, a.val) {
			hits = append(hits, a.val)
			score += a.weight
		}
	}
	// source form of the custom CRC32 table anchor (Hash.h hex dwords)
	if strings.Contains(text, "table[256]") && strings.Contains(text, "0x41047A6A") {
		hits = append(hits, "custom CRC32 table dwords (source form)")
		score += 3
	}
	// the kit's config signature: #define PANEL + #define PORT pair
	hasConfig := panelDef.MatchString(text) && portDef.MatchString(text)
	if score < 3 && !hasConfig {
		if strings.Contains(text, "XorCompileTime") && strings.Contains(text, "table[256]") {
			hits = append(hits, "xor.h+Hash.h pair")
		} else {
			if len(hits) > 0 {
				fmt.Printf("[Predator] only weak markers (%s); below the anchor gate; not identified\n", strings.Join(hits, ", "))
			} else {
				fmt.Println("[Predator] no Predator anchors in source; not this family")
			}
			return rep.EmitChecked()
		}
	}
	rep.Identified = true
	fmt.Printf("[Predator] identified source via %s (score %d)\n", strings.Join(hits, ", "), score)

	fields := map[string]string{}
	if m := panelDef.FindStringSubmatch(text); m != nil {
		fields["panel"] = m[1]
		fields["panel_form"] = "Shared.h #define PANEL placeholder (operator edit site)"
	}
	if m := portDef.FindStringSubmatch(text); m != nil {
		fields["port"] = m[1]
	}
	if m := reserveRe.FindStringSubmatch(text); m != nil {
		fields["reserve_domain"] = m[1]
	}
	if onionRe.MatchString(text) {
		fields["onion_routing"] = "enabled"
	}
	for _, m := range markerRes {
		if v := m.re.FindString(text); v != "" {
			fields[m.field] = v
		}
	}

	// Hash.h: parse the custom table and compute the kit test vectors for
	// the PANEL placeholder (crc32('panellink')/simpleHash('panellink')).
	if tm := tableRe.FindStringSubmatch(text); tm != nil {
		var table []uint32
		for _, h := range hexNumRe.FindAllString(tm[1], -1) {
			b, err := parseHex32(h)
			if err == nil {
				table = append(table, b)
			}
		}
		if len(table) == 256 {
			fields["crc32_table"] = "custom 256-dword constexpr table parsed from source"
			if p := fields["panel"]; p != "" {
				fields["panel_hash"] = fmt.Sprintf("%d (0x%x)", customCRC32Str(table, p), customCRC32Str(table, p))
				fields["advance_hash"] = fmt.Sprintf("%d (0x%x)", simpleHashStr(p), simpleHashStr(p))
			}
		}
	}

	switch {
	case panelDef.MatchString(text):
		rep.Variant = "stub_config"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "config",
			Detail: "Predator Shared.h compile-time config (PANEL/PORT macros the operator edits)"})
	default:
		rep.Variant = "stub_source"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "stub",
			Detail: "Predator The Thief v3.3.4 C++ source artifact (Stealing.h/Main.cpp/Hash.h/xor.h; UTF-16LE sources accepted)"})
	}
	if p := fields["panel"]; p != "" && p != panelPlaceholder {
		rep.AddIoc("http://" + strings.TrimPrefix(p, "http://") + "/api/check.get")
	}
	rep.Config["fields"] = fields
	rep.ConfigNotes = "source-form kit (no shipped binary in corpus): config = Shared.h PANEL/PORT macros; remote settings fetched from <PANEL>/api/check.get each run and RC4-decrypted with the panel URL as key"
	fmt.Printf("[Predator] identified=true variant=%s panel=%q fields=%d\n", rep.Variant, fields["panel"], len(fields))
	return rep.EmitChecked()
}

func parseHex32(s string) (uint32, error) {
	var v uint32
	_, err := fmt.Sscanf(s, "%x", &v)
	return v, err
}

// ------------------------------------------------------------ settings ----

// trySettingsBlob decodes a captured api/check.get response: base64 ->
// RC4(key = panel URL). The key is the operator's URL, unavailable from the
// blob itself, so the kit placeholder key is tried for standalone blobs.
type settingsParsed struct {
	sections []string
	fields   map[string]string
}

func trySettingsBlob(data []byte) (settingsParsed, bool) {
	s := strings.TrimSpace(string(data))
	if len(s) < 24 || !grabberkit.LooksBase64(s) {
		return settingsParsed{}, false
	}
	ct, err := grabberkit.B64Std(s)
	if err != nil || len(ct) == 0 {
		return settingsParsed{}, false
	}
	for _, key := range []string{panelPlaceholder} {
		pt := grabberkit.RC4Crypt([]byte(key), ct)
		if len(pt) == 0 || !grabberkit.IsMostlyPrintable(pt) {
			continue
		}
		// Stealing::GetSettings: settings[0] == '[', split by '#' into
		// sections, config[0] stripped of brackets split by ';' into >= 11
		// positional fields (8 bool flags, numeric size, b64 script, flag).
		sections := strings.Split(string(pt), "#")
		if len(sections) < 2 || !strings.HasPrefix(sections[0], "[") {
			continue
		}
		flagList := strings.Trim(sections[0], "[]")
		parts := strings.Split(flagList, ";")
		if len(parts) >= 11 && isSettingsFlagList(parts) {
			sp := settingsParsed{sections: sections, fields: map[string]string{
				"rc4_key":  key + " (kit PANEL placeholder)",
				"sections": fmt.Sprintf("%d", len(sections)),
				"flags":    flagList,
			}}
			sp.fields["bWebCam"] = parts[0]
			sp.fields["bAntiVm"] = parts[1]
			sp.fields["bSkype"] = parts[2]
			sp.fields["bSteam"] = parts[3]
			sp.fields["bScreenshot"] = parts[4]
			sp.fields["bSelfDelete"] = parts[5]
			sp.fields["bTelegram"] = parts[6]
			sp.fields["bWindowsCookie"] = parts[7]
			sp.fields["iSumFileSize"] = parts[8]
			sp.fields["powershellScript_b64"] = parts[9]
			sp.fields["bHistory"] = parts[10]
			if len(sections) > 1 {
				sp.fields["grabber_rules"] = sections[1]
			}
			if len(sections) > 2 {
				sp.fields["geo"] = sections[2]
			}
			if len(sections) > 3 {
				sp.fields["loader_rules"] = sections[3]
			}
			if len(sections) > 4 {
				sp.fields["modules"] = sections[4]
			}
			return sp, true
		}
	}
	return settingsParsed{}, false
}

// isSettingsFlagList validates the positional GetSettings flag vector
// (8 bool fields 0/1, numeric size field, b64 script field).
func isSettingsFlagList(parts []string) bool {
	for i := 0; i < 8 && i < len(parts); i++ {
		if parts[i] != "0" && parts[i] != "1" {
			return false
		}
	}
	if len(parts) <= 8 {
		return false
	}
	size := parts[8]
	if size != "" {
		for _, c := range size {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

func emitSettings(sp settingsParsed, rep *grabberkit.Report) error {
	rep.Identified = true
	rep.Variant = "settings_payload"
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "settings",
		Detail: "Predator remote settings payload (api/check.get response: base64 -> RC4(panel URL) -> '#'-sections)"})
	rep.Config["fields"] = sp.fields
	rep.Config["sections"] = sp.sections
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "RC4 keyed with the panel URL; settings = base64 -> RC4 -> '#'-separated [flags]#<grabber>#<geo>#<loader>#<modules>",
		Notes:  "standalone blob decrypted with the kit placeholder key 'panellink'; operator-keyed blobs need the panel URL from the stub",
	})
	rep.ConfigNotes = "captured settings payload decoded with the documented chain"
	fmt.Printf("[Predator] identified settings payload; sections=%d\n", len(sp.sections))
	return rep.EmitChecked()
}
