// DoofiStealerExtractor — KillStealers family extractor for the Doofi
// Stealer v3.0 kit (Python 3.12 PyInstaller builder with a PyArmor-
// encrypted main module + native Rust AES-256-GCM crypter).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [DoofiStealer] progress lines;
//	DoofiStealer_extractor_output.json written to the CWD and announced
//	with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//	the sample is not this family); non-zero only for operational
//	failures.
//
// Config storage (from the v0.3 analysis, work/analysis/doofi-stealer):
// the shipped artifact in the corpus is the BUILDER ("DoofiStealer
// v3.0.exe", PyInstaller onefile, Python 3.12, _internal tree) whose
// main module is PyArmor-obfuscated (__pyarmor__/PY000000), so builder
// logic/config is NOT statically recoverable (documented limitation).
// The generated victim stub (not in corpus) is expected to be a plain
// PyInstaller exe whose main-script pyc constants carry the webhook in
// plaintext. The bundled crypter _internal/obf.exe (Rust, PDB
// file_encrypter.pdb) produces output.exe droppers that embed a base64
// triple — key(32B)/nonce(12B)/ciphertext — as r#"…"# raw strings in
// generated Rust source; AES-256-GCM (tag appended) protects a
// PyInstaller stub payload.
//
// Extractor legs (per analysis §5):
//  1. builder: robust CArchive parse (classic 24-byte cookie AND the
//     newer 88-byte pylibname cookie); TOC entry name "DoofiStealer v*"
//     is the weight-3 anchor; report the PyArmor boundary + best-effort
//     webhook scan of inflated entries/PYZ modules.
//  2. stub (victim): PyInstaller archive whose inflated pyc constants
//     contain doofi markers + webhook regex hits.
//  3. crypter tool (obf.exe): anchors "[+] Self-extracting EXE created
//     as output.exe", file_encrypter.pdb, DohanyZoe (each weight 3).
//  4. crypter dropper (output.exe): base64 run triple -> AES-256-GCM
//     decrypt -> inner PyInstaller stub -> leg 2.
//
// Identification uses only family-specific anchors (anchors.json);
// generic PyArmor/PyInstaller markers carry weight 1 and never identify
// alone. The sample is parsed statically, never executed. No network.
// No writes outside the CWD JSON artifact.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.1.0"
	familyLabel = "DoofiStealer"
)

type anchor struct {
	val    string
	weight int
}

// anchors from work/analysis/doofi-stealer/anchors.json. Only the
// family-exclusive strings (0 FP across the whole 17k-file corpus) can
// identify; generic markers (PyArmor, PyInstaller) are weight 1.
var anchors = []anchor{
	{"DoofiStealer v3.0", 3}, // PyInstaller TOC entry name of the builder main script
	{"[+] Self-extracting EXE created as output.exe", 3},
	{"file_encrypter.pdb", 3},
	{"DohanyZoe", 3}, // crypter build-machine user (C:\Users\DohanyZoe\.cargo)
	{"elusiiive", 2},        // kit GitHub author
	{"UnknownExploit", 2},    // team credited in README
	{"doofi_sidebar.png", 2}, // builder GUI asset
	{"__pyarmor__", 1},       // generic PyArmor marker
	{"PY000000", 1},          // generic PyArmor marker
}

var (
	webhookRe = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}`)
	tgC2Re    = regexp.MustCompile(`\d{8,10}:[A-Za-z0-9_-]{33,40}\$\d{6,15}`)
	b64RunRe  = regexp.MustCompile(`[A-Za-z0-9+/]{16,}={0,2}`)
	doofiRe   = regexp.MustCompile(`[Dd]oofi`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[DoofiStealer] usage: doofistealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[DoofiStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[DoofiStealer] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		if start, entries, pyver := findCArchive(data); len(entries) > 0 {
			return handlePyInstaller(data, start, entries, pyver, rep)
		}
		return handleNative(data, rep)
	}
	return handleText(data, rep)
}

// ------------------------------------------------------- identification --

func scoreAnchors(blob []byte) (int, []string) {
	hay := string(blob)
	score := 0
	var hits []string
	seen := map[string]bool{}
	for _, a := range anchors {
		if strings.Contains(hay, a.val) && !seen[a.val] {
			seen[a.val] = true
			hits = append(hits, a.val)
			score += a.weight
		}
	}
	return score, hits
}

func identified(score int) bool { return score >= 3 }

// --------------------------------------------------------- PyInstaller --

// findCArchive locates the PyInstaller CArchive robustly for both the
// classic 24-byte cookie and the newer 88-byte cookie (magic + pkglen +
// toc + toclen + pyvers + 64-byte pylibname). The TOC always sits
// immediately before the cookie; appended data (Authenticode cert
// chains) may trail the cookie, so a whole-file magic search plus the
// TOC-before-cookie method is primary, with cookie-derived archive
// starts as fallback.
func findCArchive(data []byte) (int, []grabberkit.PyEntry, int) {
	magic := []byte{'M', 'E', 'I', 0o14, 0o13, 0o12, 0o13, 0o16}
	cookiePos := bytes.LastIndex(data, magic)
	if cookiePos < 0 || cookiePos+24 > len(data) {
		return grabberkit.CArchive(data)
	}
	pkgLen := int(binary.BigEndian.Uint32(data[cookiePos+8:]))
	toc := int(binary.BigEndian.Uint32(data[cookiePos+12:]))
	tocLen := int(binary.BigEndian.Uint32(data[cookiePos+16:]))
	pyver := int(binary.BigEndian.Uint32(data[cookiePos+20:]))
	if pkgLen <= 0 || pkgLen > len(data) || tocLen < 18 {
		return grabberkit.CArchive(data)
	}
	cookieLens := []int{24, 88}
	if bytes.HasPrefix(data[cookiePos+24:], []byte("python")) {
		cookieLens = []int{88, 24}
	}
	// Primary: TOC directly precedes the cookie.
	if cookiePos-tocLen >= 0 {
		if entries := parseTOCAt(data, cookiePos-tocLen, tocLen); len(entries) > 0 {
			if start := cookiePos - tocLen - toc; start >= 0 {
				return start, entries, pyver
			}
		}
	}
	for _, cookieLen := range cookieLens {
		start := cookiePos + cookieLen - pkgLen
		if start < 0 || toc < 0 {
			continue
		}
		if entries := parseTOCAt(data, start+toc, tocLen); len(entries) > 0 {
			return start, entries, pyver
		}
	}
	return grabberkit.CArchive(data)
}

// parseTOCAt walks a CArchive TOC (big-endian fixed entries) at tocAbs
// and requires it to be consumed exactly with sane fields.
func parseTOCAt(data []byte, tocAbs, tocLen int) []grabberkit.PyEntry {
	if tocAbs < 0 || tocAbs+tocLen > len(data) || tocLen < 18 {
		return nil
	}
	end := tocAbs + tocLen
	p := tocAbs
	var entries []grabberkit.PyEntry
	for p+18 <= end {
		entryLen := int(binary.BigEndian.Uint32(data[p:]))
		if entryLen < 18 || p+entryLen > end {
			return nil
		}
		e := grabberkit.PyEntry{
			Pos:       int(binary.BigEndian.Uint32(data[p+4:])),
			CmprLen:   int(binary.BigEndian.Uint32(data[p+8:])),
			UncmprLen: int(binary.BigEndian.Uint32(data[p+12:])),
			Flag:      data[p+16],
			Type:      data[p+17],
			Name:      string(bytes.TrimRight(data[p+18:p+entryLen], "\x00")),
		}
		if e.CmprLen > len(data) || e.CmprLen < 0 || e.Pos < 0 || e.Pos > len(data) {
			return nil
		}
		entries = append(entries, e)
		p += entryLen
	}
	if p != end || len(entries) < 2 {
		return nil
	}
	return entries
}

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
	fmt.Printf("[DoofiStealer] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)

	// Builder identification: main-script TOC entry named DoofiStealer v*.
	var builderMain *grabberkit.PyEntry
	for i := range entries {
		if entries[i].Type == 's' && strings.HasPrefix(entries[i].Name, "DoofiStealer v") {
			builderMain = &entries[i]
		}
	}
	// Stub identification: inflated entries carrying doofi markers.
	stubMarker := false
	if builderMain == nil {
		for i := range entries {
			if entries[i].Type != 's' && entries[i].Type != 'm' && entries[i].Type != 'z' {
				continue
			}
			if entries[i].CmprLen > 8<<20 {
				continue
			}
			buf, ok := grabberkit.EntryData(data, start, entries[i])
			if !ok || len(buf) == 0 {
				continue
			}
			if doofiRe.MatchString(string(buf)) {
				stubMarker = true
				break
			}
		}
	}

	switch {
	case builderMain != nil:
		rep.Identified = true
		fmt.Printf("[DoofiStealer] identified builder via TOC entry %q\n", builderMain.Name)
		return reportBuilder(data, start, entries, pyver, builderMain, rep)
	case stubMarker:
		rep.Identified = true
		fmt.Println("[DoofiStealer] identified stub via doofi markers in inflated entries")
		return reportStub(data, start, entries, pyver, rep)
	default:
		// Not a doofi builder/stub; crypter droppers are native PEs
		// without a CArchive, so nothing more to do here.
		fmt.Println("[DoofiStealer] PyInstaller archive without Doofi markers; not this family")
		return rep.EmitChecked()
	}
}

func reportBuilder(data []byte, start int, entries []grabberkit.PyEntry, pyver int, main *grabberkit.PyEntry, rep *grabberkit.Report) error {
	rep.Variant = "builder"
	rep.Components = append(rep.Components,
		grabberkit.Comp{Type: "pyinstaller-builder", Version: fmt.Sprintf("python %d", pyver),
			Detail: fmt.Sprintf("PyInstaller onefile builder, main script %q, %d CArchive entries", main.Name, len(entries))})
	rep.Components = append(rep.Components, grabberkit.Comp{Type: "contents-directory",
		Detail: "pyi-contents-directory _internal layout (Tkinter GUI builder, numpy/PIL/pycryptodome deps)"})

	// PyArmor boundary check on the inflated main script.
	if buf, ok := grabberkit.EntryData(data, start, *main); ok && len(buf) > 0 {
		pyarmor := bytes.Contains(buf, []byte("__pyarmor__")) || bytes.Contains(buf, []byte("PY000000"))
		if pyarmor {
			rep.Components = append(rep.Components, grabberkit.Comp{Type: "pyarmor",
				Detail: "main module PyArmor-obfuscated (__pyarmor__/PY000000 bootstrap); builder logic and UI config not statically recoverable"})
			rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
				Scheme: "PyArmor 8 per-function AES obfuscation",
				Notes:  "runtime keys inside pyarmor_runtime_000000/pyarmor_runtime.pyd; static decryption impossible (documented analysis boundary)"})
		}
	}
	rep.ConfigNotes = "builder artifact: operator config (webhook/options) lives inside the PyArmor-encrypted builder UI and is not statically recoverable; the generated dist/ stub (plain PyInstaller) and crypter output.exe are produced at build time and are not embedded here"
	fmt.Printf("[DoofiStealer] identified=true variant=%s (config unrecoverable: PyArmor)\n", rep.Variant)
	return rep.EmitChecked()
}

func reportStub(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
	rep.Variant = "built_sample"
	rep.Components = append(rep.Components, grabberkit.Comp{Type: "stub",
		Version: fmt.Sprintf("python %d", pyver), Detail: "Doofi Stealer victim stub (PyInstaller onefile)"})
	fields := map[string]string{}
	scanEntriesForConfig(data, start, entries, fields, rep)
	if len(fields) > 0 {
		rep.Config["fields"] = fields
	} else {
		rep.ConfigNotes = "stub identified by doofi markers; no webhook/telegram constants recovered in inflated entries"
	}
	fmt.Printf("[DoofiStealer] identified=true variant=%s fields=%d iocs=%d\n", rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// scanEntriesForConfig best-effort scans inflated archive entries
// (scripts, modules, PYZ members) for webhook/telegram C2 constants.
func scanEntriesForConfig(data []byte, start int, entries []grabberkit.PyEntry, fields map[string]string, rep *grabberkit.Report) {
	seen := map[string]bool{}
	record := func(v string) {
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		rep.AddIoc(v)
		if webhookRe.MatchString(v) && fields != nil {
			if fields["webhook"] == "" {
				fields["webhook"] = v
			}
		}
		if i := strings.Index(v, "$"); i > 0 && grabberkit.IsTelegramToken(v[:i]) {
			if fields != nil {
				fields["c2_telegram"] = v
			}
			rep.AddIoc(v[:i])
			rep.AddIoc(v[i+1:])
		}
	}
	for i := range entries {
		if entries[i].Type == 'z' {
			// PYZ archive: walk its marshalled module table.
			buf, ok := grabberkit.EntryData(data, start, entries[i])
			if !ok {
				continue
			}
			for _, me := range grabberkit.PYZEntries(buf) {
				mod := grabberkit.PYZModuleData(buf, me)
				if len(mod) == 0 {
					continue
				}
				for _, s := range grabberkit.MarshalStringsFast(mod) {
					if grabberkit.IsHTTPURL(s) || grabberkit.IsTelegramToken(s) {
						record(s)
					}
				}
			}
			continue
		}
		if entries[i].Type != 's' && entries[i].Type != 'm' {
			continue
		}
		if entries[i].CmprLen > 8<<20 {
			continue
		}
		buf, ok := grabberkit.EntryData(data, start, entries[i])
		if !ok || len(buf) == 0 {
			continue
		}
		for _, s := range grabberkit.MarshalStringsFast(buf) {
			if grabberkit.IsHTTPURL(s) || grabberkit.IsTelegramToken(s) {
				record(s)
			}
		}
		for _, m := range webhookRe.FindAllString(string(buf), 8) {
			record(m)
		}
		for _, m := range tgC2Re.FindAllString(string(buf), 8) {
			record(m)
		}
	}
}

// ---------------------------------------------------------------- native --

func handleNative(data []byte, rep *grabberkit.Report) error {
	// Crypter tool (obf.exe) leg: raw anchor scan over PE bytes.
	score, hits := scoreAnchors(data)
	if identified(score) {
		rep.Identified = true
		fmt.Printf("[DoofiStealer] identified crypter tool via %s (score %d)\n", strings.Join(hits, ","), score)
		rep.Variant = "crypter_tool"
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "crypter",
			Detail: "native Rust x64 crypter (PDB file_encrypter.pdb, aes-gcm 0.10 + base64 0.21 crates); generates self-decrypting output.exe droppers"})
		rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
			Scheme: "AES-256-GCM (Rust aes-gcm crate)",
			Notes:  "encrypts the input file with a random 32B key + 12B nonce; the generated dropper main.rs carries the base64 key/nonce/ciphertext triple"})
		rep.AddIoc("Rust dev path C:\\Users\\DohanyZoe\\.cargo (Doofi crypter author opsec leak)")
		rep.ConfigNotes = "crypter tool artifact; no operator config embedded (the tool's output.exe droppers carry the AES-256-GCM payload triple)"
		fmt.Printf("[DoofiStealer] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
		return rep.EmitChecked()
	}
	// Dropper leg: base64 triple -> AES-256-GCM -> inner payload.
	if inner, ok := tryCrypterDropper(data, rep); ok {
		fmt.Printf("[DoofiStealer] crypter dropper decrypted: %d-byte inner payload\n", len(inner))
		if start, entries, pyver := findCArchive(inner); len(entries) > 0 {
			fmt.Printf("[DoofiStealer] inner PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)
			if hasDoofiMarker(inner, start, entries) {
				rep.Identified = true
				rep.Variant = "crypter_dropper"
				rep.Components = append(rep.Components, grabberkit.Comp{Type: "dropper",
					Detail: fmt.Sprintf("self-decrypting Rust dropper; AES-256-GCM payload recovered (%d bytes)", len(inner))})
				rep.Components = append(rep.Components, grabberkit.Comp{Type: "stub",
					Version: fmt.Sprintf("python %d", pyver), Detail: "inner Doofi stub (PyInstaller) recovered from dropper"})
				fields := map[string]string{}
				scanEntriesForConfig(inner, start, entries, fields, rep)
				if len(fields) > 0 {
					rep.Config["fields"] = fields
				}
				rep.ConfigNotes = "config recovered through the obf.exe crypter chain (b64 key/nonce triple -> AES-256-GCM -> PyInstaller stub)"
				fmt.Printf("[DoofiStealer] identified=true variant=%s fields=%d iocs=%d\n", rep.Variant, len(fields), countIocs(rep.Iocs))
				return rep.EmitChecked()
			}
			rep.ConfigNotes = "dropper decoded and inner PyInstaller payload recovered, but no Doofi markers inside; attribution to DoofiStealer not established (obf.exe is a general crypter, reusable by other kits)"
			fmt.Println("[DoofiStealer] dropper decoded but inner payload lacks doofi markers; not identifying")
			return rep.EmitChecked()
		}
		if bytes.HasPrefix(inner, []byte("MZ")) {
			rep.ConfigNotes = "dropper decoded; inner payload is a PE without a PyInstaller archive; no doofi markers; attribution not established"
		} else {
			rep.ConfigNotes = "dropper decoded; inner payload unrecognized; attribution not established"
		}
		fmt.Println("[DoofiStealer] dropper decoded but inner payload is not a doofi stub; not identifying")
		return rep.EmitChecked()
	}
	fmt.Println("[DoofiStealer] native PE without Doofi anchors or crypter dropper structure; not this family")
	return rep.EmitChecked()
}

// hasDoofiMarker checks inflated entries of a PyInstaller archive for
// doofi-family strings.
func hasDoofiMarker(data []byte, start int, entries []grabberkit.PyEntry) bool {
	for i := range entries {
		if entries[i].CmprLen > 8<<20 {
			continue
		}
		buf, ok := grabberkit.EntryData(data, start, entries[i])
		if !ok || len(buf) == 0 {
			continue
		}
		if doofiRe.MatchString(string(buf)) {
			return true
		}
	}
	return false
}

// tryCrypterDropper recovers the AES-256-GCM payload out of a Rust
// dropper: base64-looking ASCII runs decode to key (32B), nonce (12B)
// and ciphertext (longest runs); combinations are tried until a
// plaintext starts with MZ (the crypter only ever wraps the PyInstaller
// stub, per the analysis).
func tryCrypterDropper(data []byte, rep *grabberkit.Report) ([]byte, bool) {
	var keys, nonces, cts [][]byte
	for _, run := range b64RunRe.FindAllString(string(data), 512) {
		if len(run)%4 != 0 {
			continue
		}
		raw, err := grabberkit.B64Std(run)
		if err != nil || len(raw) == 0 {
			continue
		}
		switch {
		case len(raw) == 32:
			keys = append(keys, raw)
		case len(raw) == 12:
			nonces = append(nonces, raw)
		case len(raw) >= 64:
			cts = append(cts, raw)
		}
	}
	if len(keys) == 0 || len(nonces) == 0 || len(cts) == 0 {
		return nil, false
	}
	// Try the longest ciphertext candidates first.
	for _, ct := range cts {
		if len(ct) < 80 {
			continue
		}
		for _, key := range keys {
			for _, nonce := range nonces {
				pt, err := grabberkit.AESGCMDecrypt(key, nonce, ct)
				if err != nil || len(pt) < 64 {
					continue
				}
				if bytes.HasPrefix(pt, []byte("MZ")) {
					rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
						Scheme: "AES-256-GCM (Rust aes-gcm crate, tag appended)",
						KeyHex: fmt.Sprintf("%x", key),
						IVHex:  fmt.Sprintf("%x", nonce),
						Notes:  fmt.Sprintf("dropper payload: %d-byte ciphertext -> %d-byte plaintext", len(ct), len(pt))})
					return pt, true
				}
			}
		}
	}
	return nil, false
}

// ------------------------------------------------------------------ text --

func handleText(data []byte, rep *grabberkit.Report) error {
	if !grabberkit.IsMostlyPrintable(data) {
		fmt.Println("[DoofiStealer] binary without known structure; not this family")
		return rep.EmitChecked()
	}
	score, hits := scoreAnchors(data)
	if !identified(score) {
		fmt.Println("[DoofiStealer] no DoofiStealer anchors in text artifact; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[DoofiStealer] identified kit doc via %s (score %d)\n", strings.Join(hits, ","), score)
	rep.Variant = "kit_docs"
	rep.Components = append(rep.Components, grabberkit.Comp{Type: "docs",
		Detail: "Doofi Stealer kit README/setup text"})
	fields := map[string]string{}
	if strings.Contains(string(data), "elusiiive") {
		fields["kit_repo"] = "https://github.com/elusiiive/DoofiStealer"
		rep.AddIoc("https://github.com/elusiiive/DoofiStealer")
	}
	if strings.Contains(string(data), "UnknownExploit") {
		fields["credits"] = "team of UnknownExploit"
		rep.AddIoc("DoofiStealer kit credits: team of UnknownExploit")
	}
	rep.Config["fields"] = fields
	rep.ConfigNotes = "documentation artifact; no operator config"
	fmt.Printf("[DoofiStealer] identified=true variant=%s fields=%d\n", rep.Variant, len(fields))
	return rep.EmitChecked()
}

// ------------------------------------------------------------------ misc --

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
