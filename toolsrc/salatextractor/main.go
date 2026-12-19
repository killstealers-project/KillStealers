// SalatStealerExtractor — KillStealers real extractor for the SalatStealer
// lineages (replaces the v0.2.0 stand-in stub, v0.4.2).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = working
// sample path, [Salat] progress lines, SalatStealer_Extractor_extractor_output.json
// written to the CWD and announced with KSEXTRACT:JSONFILE:<path>, exit 0
// unless operationally broken.
//
// Material (rules/SalatStealer_Suite.yar + SalatStealer_Stage_Rules.yar,
// byte-verified; reference: github.com/eva420/salat-stealer-analysis):
//
//	original lineage  — Go loader with a documented ChaCha20-Poly1305 master
//	  key + CBOR payload container (map(2) "c" ...), PE32 i386 stealer payload
//	  (Chromium login SQL, DoH resolvers, TON endpoints, /sa1at/ infra,
//	  browser extension IDs), MOLAX rebuild with Go buildinfo.
//	infrastructure     — hardcoded C2 domains/URLs (websalat.top, wruser.org,
//	  62.109.0.189, ...), builder panel paths, nyashsupbot.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.1"
	familyLabel = "SalatStealer"
)

// documented ChaCha20-Poly1305 master key (suite: SalatStealer_Loader;
// verify rotation per campaign).
var masterKey = []byte{
	0xf2, 0x22, 0x22, 0x79, 0x25, 0x25, 0x3d, 0x5b, 0x82, 0x7a, 0x36, 0x34, 0x44, 0x72, 0x8c, 0x66,
	0x7e, 0x3f, 0xde, 0xff, 0x5a, 0x12, 0x25, 0x56, 0xcd, 0x89, 0x35, 0x89, 0x31, 0x54, 0xc1, 0xba,
}

var loaderMarkers = []string{"LOG SENT!", "/sa1at/", "Staem.exe", "agent_", "service.exe", "uac.RunDefaultUAC"}
var payloadMarkers = []string{
	"SELECT origin_url, username_value, password_value FROM logins",
	"1.1.1.1/dns-query", "cloudflare-dns.com/dns-query", "dns.google/resolve",
	"toncenter.com", "salatstealer.ton",
	"nkbihfbeogaeaoehlefnkodbefgpgknn", "ibnejdfjmmkpcnlpebklmnkao",
}
var molaxMarkers = []string{"salatstealer.ton", "EQC3dNlesgVD8YbAazcauaZz-7hWFRSgV1S3lHmKirjJwt9v",
	"kl.dat", ".tmp_salat", "dQw4w9WgXcQ:", "-loglevel", "letgob"}
var infraIOCs = []string{
	"websalat.top", "salator.es", "webrat.top", "wruser.org", "webr.at", "webrat.org",
	"pidorasina.ru", "salat.cn", "wrat.in", "posholnahuy.ru", "webrat.in", "webrat.su",
	"nyash.team", "sa1atik.cn", "salatstealer.ton",
	"https://wruser.org:992/sa1at/", "http://62.109.0.189/login/", "62.109.0.189",
}
var infraExtras = []string{"sniff_domain_list.txt", "/alive.php", "transferCookie.php", "nyashsupbot"}

// CBOR container signatures: map(2) "c" array(...) bytes(...) with the
// 0x5a bytes marker at the documented follow position (5 for the 0x98
// one-byte-length form, 6 for the 0x99 two-byte-length form).
var cborForms = []struct {
	head  []byte
	fiveA int
}{
	{[]byte{0xa2, 0x61, 0x63, 0x98}, 5},
	{[]byte{0xa2, 0x61, 0x63, 0x99}, 6},
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Salat] usage: salatextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Salat] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[Salat] analyzing %s (%d bytes)\n", path, len(data))

	fields := map[string]any{}
	iocs := &grabberkit.Iocs{}
	var comps []grabberkit.Comp
	notes := []string{}
	isPE := len(data) > 2 && data[0] == 'M' && data[1] == 'Z'

	// ---- anchor inventory -------------------------------------------------
	hasKey := bytes.Contains(data, masterKey)
	var cborHits int
	for _, f := range cborForms {
		cborHits += countCBOR(data, f.head, f.fiveA)
	}
	ml := hits(data, loaderMarkers)
	mp := hits(data, payloadMarkers)
	mm := hits(data, molaxMarkers)
	mi := hits(data, infraIOCs)
	mx := hits(data, infraExtras)
	isGo := bytes.Contains(data, []byte("go1.")) || bytes.Contains(data, []byte("Go build ID"))
	upx := bytes.Contains(data, []byte("UPX0")) && bytes.Contains(data, []byte("UPX1"))

	// stage-A PyInstaller dropper / stage-B JOIN joiner (suite stage rules)
	stageA := isPE && len(data) > 1<<20 && len(data) < 64<<20 &&
		bytes.Contains(data, []byte("Could not load PyInstaller's embedded PKG archive")) &&
		bytes.Contains(data, []byte("MEI\x0c\x0b\x0a\x0b\x0e")) &&
		bytes.Contains(data, []byte("python313.dll")) &&
		// v1.0.1: bare "loader" is too generic a substring (any PyInstaller
		// onefile can carry it); the bundled pycryptodome ChaCha20 module
		// is the family tell per the suite rule.
		bytes.Contains(data, []byte("Crypto\\Cipher\\_chacha20.pyd"))
	stageB := false
	if isPE && len(data) > 0x10000 && len(data) >= 8 {
		seed := le32(data[len(data)-8:])
		chk := le32(data[len(data)-4:])
		stageB = seed != 0 && chk == (seed^0x3F8A7D2B)
	}

	// ---- identification (suite parity) --------------------------------------
	// v1.0.1: the payload gate restores the suite's exact conjunction -
	// (2 of the /sa1at//LOG SENT!/Staem/SQL set OR master key) AND
	// (2 of the DoH/TON set). The wallet extension IDs alone are carried
	// by every crypto stealer (BLX's 56MB stub tripped 2-of them).
	sa1atSignals := hits(data, []string{"LOG SENT!", "/sa1at/", "Staem.exe",
		"SELECT origin_url, username_value, password_value FROM logins"})
	dohSignals := hits(data, []string{"1.1.1.1/dns-query", "cloudflare-dns.com/dns-query", "dns.google/resolve", "toncenter.com", "salatstealer.ton"})
	payloadGate := (hasKey || len(sa1atSignals) >= 2) && len(dohSignals) >= 2
	// MOLAX: the TON anchors are the lineage-specific ones.
	tonAnchors := hits(data, []string{"salatstealer.ton", "EQC3dNlesgVD8YbAazcauaZz-7hWFRSgV1S3lHmKirjJwt9v"})
	molaxGate := len(tonAnchors) >= 1 && len(mm) >= 2 && isGo

	variant := ""
	switch {
	case stageA:
		variant = "stage-A PyInstaller dropper (python313 + bundled ChaCha20 module)"
	case stageB:
		variant = "stage-B JOIN v4 joiner (EOF splitmix64 trailer verified)"
	case hasKey:
		variant = "Go loader with documented ChaCha20-Poly1305 master key"
	case cborHits > 0:
		variant = "Go loader with CBOR payload container (map(2) \"c\" framing)"
	case len(ml) >= 2 && isPE:
		variant = "Go loader markers"
	case payloadGate:
		variant = "stealer payload markers (sa1at battery + DoH/TON)"
	case molaxGate:
		variant = "MOLAX rebuild lineage"
	case len(mi)+len(mx) >= 2:
		variant = "C2 infrastructure artifact"
	}
	if variant == "" {
		fmt.Println("[Salat] below the identification gate; not this family")
		return rep.EmitChecked()
	}

	// packed delivery forms: UPX loader carries the loader markers only
	// post-unpack (suite: SalatStealer_UPX_Loader_Candidate).
	if upx && (len(ml) >= 2 || hasKey) {
		variant = "UPX delivery form of the Go loader (re-run post-unpack for the core battery)"
		notes = append(notes, "UPX sections present: stage-4 unpack then re-run this extractor")
	}

	rep.Identified = true
	rep.Variant = variant
	fmt.Printf("[Salat] identified: %s\n", variant)

	// ---- extraction --------------------------------------------------------
	if hasKey {
		fields["master_key_hex"] = fmt.Sprintf("%x", masterKey)
		fields["master_key_note"] = "documented ChaCha20-Poly1305 key (verify rotation per campaign)"
	}
	if cborHits > 0 {
		fields["cbor_container_hits"] = cborHits
		notes = append(notes, fmt.Sprintf("%d CBOR container frames (a2 61 63 98/99 ... 5a ...) - payload container(s) present", cborHits))
	}
	if len(ml) > 0 {
		fields["loader_markers"] = ml
	}
	if len(mp) > 0 {
		fields["payload_markers"] = mp
		comps = append(comps, grabberkit.Comp{Type: "payload",
			Detail: "PE32 i386 stealer core signals: credential SQL / DoH exfil / TON endpoints / extension IDs"})
	}
	if len(mm) > 0 {
		fields["molax_markers"] = mm
		notes = append(notes, "MOLAX rebuild markers (Go buildinfo module salat-stealer, Webrat.py builder)")
	}
	for _, v := range mi {
		rep.AddIoc(v)
	}
	for _, v := range mx {
		iocs.Other = appendUnique(iocs.Other, v)
	}
	if isGo {
		fields["go_build"] = true
	}
	if stageA {
		notes = append(notes, "stage-A: stage-2 constants are zlib-compressed inside the CArchive; the bundled pycryptodome ChaCha20 module + loader TOC entry are the tell")
	}
	if stageB {
		fields["join_trailer"] = fmt.Sprintf("payload_offset=0x%x key_seed=0x%x", le32(data[len(data)-16:]), le32(data[len(data)-8:]))
		notes = append(notes, "stage-B: JOIN v4 trailer [payload offset][keySeed][keySeed^0x3F8A7D2B] verified at EOF; payload AES-256-CBC + LZNT1")
	}
	if len(notes) > 0 {
		rep.Notes = strings.Join(notes, "; ")
	}
	rep.Config = fields
	if len(iocs.C2) > 0 || len(iocs.Other) > 0 || len(iocs.Gates) > 0 {
		rep.Iocs = iocs
	}
	rep.Components = comps
	return rep.EmitChecked()
}

func le32(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func hits(data []byte, list []string) []string {
	var out []string
	for _, s := range list {
		if strings.Contains(string(data), s) {
			out = append(out, s)
		}
	}
	return out
}

// countCBOR counts frames matching the container signature with the 0x5a
// byte at the documented position.
func countCBOR(data, head []byte, fiveA int) int {
	n := 0
	off := 0
	for {
		i := bytes.Index(data[off:], head)
		if i < 0 {
			break
		}
		p := off + i
		if p+fiveA < len(data) && data[p+fiveA] == 0x5a {
			n++
		}
		off = p + 4
	}
	return n
}

func appendUnique(in []string, v string) []string {
	for _, x := range in {
		if x == v {
			return in
		}
	}
	return append(in, v)
}
