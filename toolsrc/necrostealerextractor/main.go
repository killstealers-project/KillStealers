// NecroStealerExtractor — KillStealers family extractor for the Necro
// Stealer kit (RU-market native C++ stub + PHP admin panel, 2018-2019 leak).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [NecroStealer] progress lines;
//	NecroStealer_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/necro-stealer):
// there is NO runtime config and NO builder — operators edit Source.cpp and
// recompile, so every config constant is a compile-time literal inside the
// single merged writable+executable .text (linker /MERGE:.data=.text,
// /MERGE:.rdata=.text, /SECTION:.text,EWR, ~36 KB stub):
//
//	C2 host   = xorstr("xmr.news")  — compile-time 1-byte XOR
//	            (obfuscator.hpp, __TIME__-seeded key) -> brute 255 keys
//	port      = 80 (literal)
//	POST path = "admin/api.php"     — plaintext
//	POST body = "logs=%s"           — plaintext
//	user agent, coForm report JSON template — plaintext
//	transport = custom base64, alphabet
//	            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
//	            (62='-', 63='_', padding '.')
//
// The kit ships source only (no built stub in the corpus), so the extractor
// parses both PE binaries (string + xorstr recovery) and source-form
// artifacts (Source.cpp / DevApi.cpp / the builder's edit sites).
//
// Identification needs the family-specific anchors (anchors.json): the
// custom b64 alphabet and the coForm template are weight-3 exclusive; the
// wide zip-entry naming scheme (PHOTO.WebCam.bmp / PHOTO.Screen.bmp /
// S.IExplore.txt / PIDGIN.Jabber) is weight-2 exclusive; "admin/api.php"
// corroborates. The '-_' alphabet alone is shared style with some RU kits,
// so the gate requires a weight-3 anchor PLUS a second anchor (per analysis
// §8), or three weight-2 exclusives.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "NecroStealer"

	cb64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	coFormPrefix = `{ "log":"%s", "screenshot":"%s"`
)

type anchor struct {
	val    string
	wide   bool
	weight int
	uniq   bool
	desc   string
}

// Identification anchors from work/analysis/necro-stealer/anchors.json.
var anchors = []anchor{
	{cb64Alphabet, false, 3, true, "custom base64 alphabet literal (DevApi.cpp custom_base64Encode)"},
	{coFormPrefix, false, 3, true, "coForm report JSON template (Source.cpp:73)"},
	{"PHOTO.WebCam.bmp", true, 2, true, "webcam capture zip entry name"},
	{"PHOTO.Screen.bmp", true, 2, true, "screenshot zip entry name"},
	{"S.IExplore.txt", true, 2, true, "IE Credential-vault dump entry (vaultcli)"},
	{`PIDGIN.Jabber\pidgin.txt`, true, 2, true, "jabber grab zip entry name"},
	{`GAME.Steam\loginusers.vdf`, true, 1, false, "steam grab zip entry name"},
	{"admin/api.php", false, 2, true, "panel POST path"},
	{"logs=%s", false, 1, false, "exfil POST parameter"},
	{"Chrome/65.0.3325.181", false, 1, false, "kit user-agent version"},
	{"xmr.news", false, 2, true, "demo C2 host (plaintext in source form)"},
}

var (
	domainRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*\.)+[a-z0-9-][a-z0-9-]+$`)
	tldGoodRe = regexp.MustCompile(`\.([a-z]{2,})$`)
	phpPathRe = regexp.MustCompile(`^[A-Za-z0-9_./-]+\.php$`)
	uaRe      = regexp.MustCompile(`^Mozilla/5\.0 \(Windows NT[^"]{20,}$`)
	coFormRe  = regexp.MustCompile(`\{ "log":"%s"[^}]*\}`)

	// Source-form sites (the operator's edit points).
	srcXorstrRe  = regexp.MustCompile(`xorstr\(\s*"([^"]+)"\s*\)`)
	srcSendRe    = regexp.MustCompile(`(?:necroSend|HttpOpenRequestA?\w*)\(\s*(?:[^,]*,\s*)?"([^"]+\.php)"`)
	srcParamRe   = regexp.MustCompile(`"([a-zA-Z0-9_]+)=%s"`)
	srcUARe      = regexp.MustCompile(`"(Mozilla/5\.0 \([^"]+\))"`)
	srcMergeRe   = regexp.MustCompile(`/MERGE:\.data=\.text|/MERGE:\.rdata=\.text|/SECTION:\.text,EWR`)
	srcMergeHint = "merged .text (linker /MERGE:.data=.text /MERGE:.rdata=.text /SECTION:.text,EWR)"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[NecroStealer] usage: necrostealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[NecroStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[NecroStealer] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		return handleBinary(data, rep)
	}
	if len(data) > 2 && data[0] == '#' && data[1] == '!' {
		fmt.Println("[NecroStealer] script file; not this family")
		return rep.EmitChecked()
	}
	return handleSource(data, rep)
}

// ----------------------------------------------------------- anchor scan ----

type anchorHit struct {
	val    string
	weight int
	uniq   bool
	offs   []int
}

// scanAnchorsBinary matches every anchor in both encodings of a PE file.
func scanAnchorsBinary(data []byte) (int, []anchorHit) {
	var hits []anchorHit
	score := 0
	for _, a := range anchors {
		var offs []int
		if a.wide {
			offs = grabberkit.FindWide(data, a.val)
		} else {
			offs = grabberkit.FindASCII(data, a.val)
			if len(offs) == 0 {
				offs = grabberkit.FindWide(data, a.val)
			}
		}
		if len(offs) > 0 {
			hits = append(hits, anchorHit{a.val, a.weight, a.uniq, offs})
			score += a.weight
		}
	}
	return score, hits
}

func scanAnchorsText(text string) (int, []anchorHit) {
	var hits []anchorHit
	score := 0
	for _, a := range anchors {
		if strings.Contains(text, a.val) {
			hits = append(hits, anchorHit{a.val, a.weight, a.uniq, nil})
			score += a.weight
		}
	}
	return score, hits
}

// identified implements the analysis §8 gate: a weight-3 exclusive anchor
// (alphabet or coForm) plus any second anchor; or three weight-2 exclusives
// when both weight-3 literals were stripped.
func identified(hits []anchorHit) bool {
	var strong, uniq2, total int
	for _, h := range hits {
		total++
		if h.uniq && h.weight >= 3 {
			strong++
		}
		if h.uniq && h.weight == 2 {
			uniq2++
		}
	}
	return (strong >= 1 && total >= 2) || uniq2 >= 3
}

func hitNames(hits []anchorHit) string {
	var ns []string
	for _, h := range hits {
		ns = append(ns, h.val)
	}
	return strings.Join(ns, ", ")
}

// ---------------------------------------------------------------- binary ----

func handleBinary(data []byte, rep *grabberkit.Report) error {
	score, hits := scanAnchorsBinary(data)
	if !identified(hits) {
		if len(hits) > 0 {
			fmt.Printf("[NecroStealer] only weak/shared markers (%s); below the anchor gate; not identified\n", hitNames(hits))
		} else {
			fmt.Println("[NecroStealer] no Necro Stealer anchors in PE; not this family")
		}
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[NecroStealer] identified binary via %s (score %d)\n", hitNames(hits), score)
	rep.Variant = "built_sample"
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "stub",
		Detail: "Necro Stealer native C++ stub (single merged W+X .text; custom msvcrt/wcrt libs; compile-time config constants)"})

	strs := grabberkit.ASCIIStrings(data, 4)
	fields := map[string]string{}
	anchorOffs := collectOffsets(hits)

	for _, s := range strs {
		switch {
		case s == "admin/api.php":
			fields["post_path"] = s
		case phpPathRe.MatchString(s) && fields["post_path"] == "":
			fields["post_path"] = s
		case s == "logs=%s" && fields["post_param"] == "":
			fields["post_param"] = "logs"
		case uaRe.MatchString(s) && fields["user_agent"] == "":
			fields["user_agent"] = s
		case strings.Contains(s, `"log":"%s"`) && fields["report_json_template"] == "":
			if m := coFormRe.FindString(s); m != "" {
				fields["report_json_template"] = m
			} else {
				fields["report_json_template"] = s
			}
		case domainRe.MatchString(s) && s != "xmr.news":
			// plaintext host fallback (operator-edited unobfuscated build)
			if fields["c2_host"] == "" {
				fields["c2_host"] = s
				fields["c2_host_form"] = "plaintext"
			}
		}
	}

	// xorstr C2 host: brute 255 single-byte keys over the whole file and
	// rank domain-shaped decodes by proximity to the anchor strings.
	cands := xorstrDomains(data, anchorOffs)
	if len(cands) > 0 {
		best := cands[0]
		fields["c2_host"] = best.host
		fields["c2_host_form"] = "xorstr(1-byte XOR key 0x" + fmt.Sprintf("%02x", best.key) + ")"
		if best.keyPref {
			fields["c2_host_form"] += ", key byte precedes blob (xorstr struct layout)"
		}
		var alt []string
		for _, c := range cands[1:6] {
			alt = append(alt, fmt.Sprintf("%s@0x%x", c.host, c.off))
		}
		if len(alt) > 0 {
			rep.Config["xorstr_candidates"] = alt
		}
	}
	if fields["c2_port"] == "" {
		fields["c2_port"] = "80" // literal in Source.cpp:31 (documented)
	}
	fields["transport"] = "custom base64 (62='-', 63='_', pad '.')"

	if host := fields["c2_host"]; host != "" {
		gate := "http://" + host + "/" + strings.TrimPrefix(fields["post_path"], "/")
		if fields["post_path"] == "" {
			gate = "http://" + host
		}
		fields["c2_gate"] = gate
		rep.AddIoc(gate)
	}

	// Embedded custom-b64 runs (transport-encoded payloads / markers)
	// decoded with the kit alphabet.
	blobs := customB64Blobs(data)
	if len(blobs) > 0 {
		rep.Config["custom_b64_blobs"] = blobs
	}

	if fields["c2_host"] == "" {
		rep.ConfigNotes = "identified Necro build; C2 host blob not recoverable (operator-edited xorstr or stripped); POST path/param/UA/coForm recovered as plaintext literals"
	} else {
		rep.ConfigNotes = "built sample: C2 host recovered from the xorstr blob (1-byte XOR brute), POST path/param/UA/report template from plaintext literals"
	}
	rep.Config["fields"] = fields
	rep.Crypto = append(rep.Crypto,
		grabberkit.CryptoInfo{
			Scheme: "xorstr compile-time string XOR (obfuscator.hpp): every char ^ one key byte; C2 host brute-forced over keys 0x01-0xff",
			Notes:  "key derived from an LCG seeded by build __TIME__ -> not precomputable",
		},
		grabberkit.CryptoInfo{
			Scheme: "custom base64 transport encoding (stub custom_base64Encode <-> panel base64decrypt)",
			Notes:  "alphabet " + cb64Alphabet + " (62='-', 63='_', padding '.'); verified round-trip on real corpus bytes in analysis §4",
		})
	fmt.Printf("[NecroStealer] identified=true variant=%s host=%q post_path=%q iocs=%d\n",
		rep.Variant, fields["c2_host"], fields["post_path"], countIocs(rep.Iocs))
	return rep.EmitChecked()
}

type xdomain struct {
	host     string
	key      byte
	off      int
	dist     int
	keyPref  bool // key byte immediately precedes the blob (struct layout)
	tldAlpha bool
}

// xorstrDomains brute-forces single-byte XOR keys over data and returns
// domain-shaped decodes ranked by (tld shape, key-layout corroboration,
// distance to the nearest anchor offset).
func xorstrDomains(data []byte, anchorOffs []int) []xdomain {
	var out []xdomain
	seen := map[string]bool{}
	for k := 1; k < 256; k++ {
		i := 0
		for i < len(data) {
			if !hostChar(data[i] ^ byte(k)) {
				i++
				continue
			}
			j := i
			for j < len(data) && hostChar(data[j]^byte(k)) {
				j++
			}
			emitPrefixes(data, byte(k), i, j, anchorOffs, &out, seen)
			i = j
		}
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].tldAlpha != out[b].tldAlpha {
			return out[a].tldAlpha
		}
		if out[a].keyPref != out[b].keyPref {
			return out[a].keyPref
		}
		return out[a].dist < out[b].dist
	})
	return out
}

// emitPrefixes turns one maximal charset run into candidate hosts at every
// dot boundary (the blob may run 1-2 bytes past the terminator when the key
// itself decodes into the charset).
func emitPrefixes(data []byte, k byte, i, j int, anchorOffs []int, out *[]xdomain, seen map[string]bool) {
	run := make([]byte, j-i)
	for x := i; x < j; x++ {
		run[x-i] = data[x] ^ k
	}
	s := string(run)
	if !strings.Contains(s, ".") {
		return
	}
	labels := strings.Split(s, ".")
	acc := ""
	for idx, lab := range labels {
		if idx > 0 {
			acc += "."
		}
		acc += lab
		cand := acc
		if len(cand) < 4 || len(cand) > 64 || idx == 0 || seen[cand] {
			continue
		}
		if !domainRe.MatchString(cand) {
			continue
		}
		seen[cand] = true
		off := i + len(cand) // end of candidate == terminator position
		d := minDist(off, anchorOffs)
		keyPref := i > 0 && data[i-1] == k // struct string{key_; encrypted_[]}
		*out = append(*out, xdomain{
			host:     cand,
			key:      k,
			off:      i,
			dist:     d,
			keyPref:  keyPref,
			tldAlpha: tldGoodRe.MatchString(cand),
		})
	}
}

func hostChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-'
}

func minDist(off int, offs []int) int {
	best := 1 << 30
	for _, o := range offs {
		d := off - o
		if d < 0 {
			d = -d
		}
		if d < best {
			best = d
		}
	}
	return best
}

func collectOffsets(hits []anchorHit) []int {
	var offs []int
	for _, h := range hits {
		offs = append(offs, h.offs...)
	}
	sort.Ints(offs)
	return offs
}

// customB64Blobs finds runs in the kit alphabet (+ '.' pad) of >= 24 chars
// that decode via grabberkit.B64Custom to mostly-printable bytes.
func customB64Blobs(data []byte) []map[string]string {
	var out []map[string]string
	i := 0
	for i < len(data) && len(out) < 8 {
		if !cb64Char(data[i]) {
			i++
			continue
		}
		j := i
		for j < len(data) && cb64Char(data[j]) {
			j++
		}
		if j-i >= 24 {
			s := string(data[i:j])
			if dec, err := grabberkit.B64Custom(cb64Alphabet, s); err == nil && len(dec) >= 8 &&
				grabberkit.IsMostlyPrintable(dec) {
				out = append(out, map[string]string{
					"b64":     s,
					"decoded": preview(dec, 64),
					"offset":  fmt.Sprintf("0x%x", i),
				})
			}
		}
		i = j
	}
	return out
}

func cb64Char(c byte) bool {
	for i := 0; i < len(cb64Alphabet); i++ {
		if cb64Alphabet[i] == c {
			return true
		}
	}
	return c == '.'
}

func preview(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	return strings.TrimRight(string(b), "\x00")
}

// ---------------------------------------------------------------- source ----

func handleSource(data []byte, rep *grabberkit.Report) error {
	text := string(data)
	score, hits := scanAnchorsText(text)
	if !identified(hits) {
		if len(hits) > 0 {
			fmt.Printf("[NecroStealer] only weak/shared markers (%s); below the anchor gate; not identified\n", hitNames(hits))
		} else {
			fmt.Println("[NecroStealer] no Necro Stealer anchors; not this family")
		}
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[NecroStealer] identified source via %s (score %d)\n", hitNames(hits), score)

	fields := map[string]string{}
	if m := srcXorstrRe.FindStringSubmatch(text); m != nil {
		fields["c2_host"] = m[1]
		fields["c2_host_form"] = `xorstr("...") compile-time obfuscated`
	} else if strings.Contains(text, "xmr.news") {
		fields["c2_host"] = "xmr.news"
		fields["c2_host_form"] = "plaintext demo host"
	}
	if m := srcSendRe.FindStringSubmatch(text); m != nil {
		fields["post_path"] = m[1]
	} else if strings.Contains(text, `"admin/api.php"`) {
		fields["post_path"] = "admin/api.php"
	}
	if m := srcParamRe.FindStringSubmatch(text); m != nil {
		fields["post_param"] = m[1]
	}
	if m := srcUARe.FindStringSubmatch(text); m != nil {
		fields["user_agent"] = m[1]
	}
	if m := coFormRe.FindString(text); m != "" {
		fields["report_json_template"] = m
	}
	if host := fields["c2_host"]; host != "" {
		gate := "http://" + host + "/" + strings.TrimPrefix(fields["post_path"], "/")
		if fields["post_path"] == "" {
			gate = "http://" + host
		}
		fields["c2_gate"] = gate
		rep.AddIoc(gate)
	}
	fields["c2_port"] = "80"
	fields["transport"] = "custom base64 (62='-', 63='_', pad '.')"

	rep.Variant = "stub_source"
	note := "kit source artifact: config constants are compile-time operator edit sites in Source.cpp (no builder, no runtime config)"
	if srcMergeRe.MatchString(text) {
		fields["linker_layout"] = srcMergeHint
		note += "; merged W+X .text linker pragmas present"
	}
	rep.ConfigNotes = note
	rep.Config["fields"] = fields
	rep.Crypto = append(rep.Crypto,
		grabberkit.CryptoInfo{
			Scheme: "xorstr compile-time string XOR (obfuscator.hpp) on the C2 host",
			Notes:  "source form keeps the plaintext; a compiled build carries the blob and needs the 255-key brute",
		},
		grabberkit.CryptoInfo{
			Scheme: "custom base64 transport encoding",
			Notes:  "alphabet " + cb64Alphabet + " (62='-', 63='_', padding '.')",
		})
	fmt.Printf("[NecroStealer] identified=true variant=%s host=%q post_path=%q\n",
		rep.Variant, fields["c2_host"], fields["post_path"])
	return rep.EmitChecked()
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
