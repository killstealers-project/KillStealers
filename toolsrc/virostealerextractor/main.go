// ViroStealerExtractor — KillStealers family extractor for the VIRO
// Grabber kit (BenzoXdev; Blank-Grabber lineage).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [ViroStealer] progress lines;
//      ViroStealer_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even
//      when the sample is not this family); non-zero only for operational
//      failures.
//
// Config storage (from the v0.3 analysis, work/analysis/viro-stealer):
// a shipped build is a PyInstaller onefile whose data member `viro.aes`
// holds the whole config-bearing stub:
//
//      viro.aes = reverse(zlib.compress(AES-256-GCM(key,iv).encrypt(
//                             zip(viro-o.pyc))))            (builder.py L657-670)
//
// pyaes' AESModeOfOperationGCM here produces ciphertext||16-byte tag with
// no AAD (verified end-to-end by the wave-5a analysis round-trip), so
// decryption is a standard AES-GCM Open. The key (32 B) and IV (12 B) are
// embedded base64 (44/16 chars) in the compiled loader entry (loader.py
// %key%/%iv% slots patched by the builder). viro-o.pyc prepends the
// operator config dict:
//
//      __CONFIG__ = {webhook, ping, pingtype, fakeerror, startup,
//      bound_startup, defender, systeminfo, common_files, browser, roblox,
//      obfuscation, injection, wifi, antidebug_vm, discord, anti_spam,
//      self_destruct, clipboard, webcam, wallets, games, screenshot, mutex}
//
// then Viro(__CONFIG__["webhook"]). Builder sources ship the same anchors
// (viro.aes, viro-o, Viro-Logged-, bound.viro, Viro Grabber Builder - ...).
//
// Identification anchors (anchors.json): viro.aes, Viro-Logged-,
// bound.viro (all w3, 0 FP across 8 other family corpora), viro-o /
// NUKTEM_ONEFILE_PARENT / Viro Grabber Builder - Running on v /
// https://i.ibb.co/yc89txQQ/Viro.png (w2); bye-runtime-tmpdir /
// PyInstallem: are lineage-shared with Blank Grabber (supporting only).
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.1.0"
	familyLabel = "ViroStealer"
)

type anchor struct {
	val    string
	weight int
}

var anchors = []anchor{
	{"viro.aes", 3},                                 // payload carrier name (CArchive TOC + loader constants)
	{"Viro-Logged-", 3},                             // exfil zip name
	{"bound.viro", 3},                               // bound-file carrier
	{"viro-o", 2},                                   // zipimport module name
	{"NUKTEM_ONEFILE_PARENT", 2},                    // Nuitka tamper
	{"Viro Grabber Builder - Running on v", 2},      // builder GUI title
	{"https://i.ibb.co/yc89txQQ/Viro.png", 2},       // webhook avatar CDN
	{"https://raw.githubusercontent.com/BenzoXdev/discord-injection", 2}, // injection stager
	{"BenzoXdev", 2},                                // author credit (shared with Berserk, same author)
	{"PyInstallem:", 2},                             // lineage-shared (Blank)
	{"bye-runtime-tmpdir", 2},                       // lineage-shared (Blank)
}

// __CONFIG__ dict field contract (builder.py L47-66).
var configFields = []string{
	"webhook", "ping", "pingtype", "fakeerror", "startup", "bound_startup",
	"defender", "systeminfo", "common_files", "browser", "roblox",
	"obfuscation", "injection", "wifi", "antidebug_vm", "discord",
	"anti_spam", "self_destruct", "clipboard", "webcam", "wallets", "games",
	"screenshot", "mutex",
}

var (
	webhookRe = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+`)
	b64Re     = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,3}$`)
	mutexRe   = regexp.MustCompile(`^[A-Za-z0-9]{16}$`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[ViroStealer] usage: virostealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[ViroStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[ViroStealer] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		if start, entries, pyver := findCArchive(data); start != 0 && len(entries) > 0 {
			return handlePyInstaller(data, start, entries, pyver, rep)
		}
		fmt.Println("[ViroStealer] PE file without a PyInstaller CArchive; not this family")
		return rep.EmitChecked()
	}
	return handleSource(data, rep)
}

// -------------------------------------------------------- CArchive walk ----

// findCArchive locates the PyInstaller CArchive robustly (TOC directly
// precedes the cookie; stolen certs may be appended after it; supports the
// 24/64/88-byte cookie layouts).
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
	if tocLen >= 18 && cookiePos-tocLen >= 0 {
		if entries := parseTOCAt(data, cookiePos-tocLen, tocLen); len(entries) > 0 {
			if start := cookiePos - tocLen - toc; start >= 0 {
				return start, entries, pyver
			}
		}
	}
	if pkgLen > 0 && pkgLen <= len(data) {
		for _, cookieLen := range []int{64, 88, 24} {
			start := cookiePos + cookieLen - pkgLen
			if start < 0 || toc < 0 {
				continue
			}
			if entries := parseTOCAt(data, start+toc, tocLen); len(entries) > 0 {
				return start, entries, pyver
			}
		}
	}
	return grabberkit.CArchive(data)
}

// parseTOCAt walks the big-endian CArchive TOC at tocAbs.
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
			break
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
	if len(entries) < 1 {
		return nil
	}
	return entries
}

// ------------------------------------------------------------- identify ----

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

// identified: any viro-specific w3 OR two viro-specific w2 hits
// (lineage-shared anchors alone never identify).
func identified(hits []string) bool {
	w3, w2 := 0, 0
	for _, a := range anchors {
		if !a.viroSpecific() {
			continue
		}
		for _, h := range hits {
			if h == a.val {
				if a.weight >= 3 {
					w3++
				} else {
					w2++
				}
			}
		}
	}
	return w3 >= 1 || w2 >= 2
}

// viroSpecific reports whether the anchor is family-unique (lineage-shared
// Blank strings excluded per anchors.json weights).
func (a anchor) viroSpecific() bool {
	switch a.val {
	case "PyInstallem:", "bye-runtime-tmpdir":
		return false // shared with Blank Grabber lineage
	case "BenzoXdev":
		return false // author-shared with Berserk Grabber
	default:
		return true
	}
}

// ---------------------------------------------------------- PyInstaller --

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
	fmt.Printf("[ViroStealer] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)

	var aesEntry *grabberkit.PyEntry
	rawText := string(data)
	hits := []string{}
	for i := range entries {
		if entries[i].Name == "viro.aes" {
			aesEntry = &entries[i]
			hits = append(hits, "viro.aes")
		}
		if entries[i].Name == "bound.viro" {
			rep.Components = append(rep.Components, grabberkit.Comp{
				Type:   "bound-file",
				Detail: "bound.viro carrier (zlib+reversed appended file, dropped as bound.exe)"})
		}
	}
	for _, a := range anchors {
		if strings.Contains(rawText, a.val) {
			hits = append(hits, a.val)
		}
	}
	if !identified(uniqueOf(hits)) {
		fmt.Println("[ViroStealer] PyInstaller archive without viro.aes / Viro anchors; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[ViroStealer] identified via %s\n", strings.Join(uniqueOf(hits), ","))
	rep.Variant = "built_sample"
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "stub-loader",
		Detail: "VIRO PyInstaller loader (decrypts viro.aes -> zip(viro-o.pyc), zipimports viro-o)"})

	// Locate the loader pyc by its constants (viro.aes / viro-o).
	var loaderBuf []byte
	var loaderEntry *grabberkit.PyEntry
	for i := range entries {
		if entries[i].CmprLen > 8<<20 || entries[i].Type == 'b' || entries[i].Name == "viro.aes" {
			continue
		}
		buf, ok := grabberkit.EntryData(data, start, entries[i])
		if !ok || len(buf) == 0 {
			continue
		}
		for _, s := range grabberkit.MarshalStringsFast(buf) {
			if s == "viro.aes" || s == "viro-o" {
				loaderBuf = buf
				loaderEntry = &entries[i]
			}
		}
	}
	if loaderEntry != nil {
		fmt.Printf("[ViroStealer] loader entry: %q (%d bytes inflated)\n", loaderEntry.Name, len(loaderBuf))
	}

	// Recover key/iv from the loader's base64 constants.
	var keys, ivs [][]byte
	if loaderBuf != nil {
		keys, ivs = recoverKeyIVCands(loaderBuf)
	}

	// Decrypt viro.aes: reverse -> zlib -> AES-256-GCM (ct||tag) -> zip.
	var stubPyc []byte
	if aesEntry != nil {
		stubPyc = tryDecryptViroAES(data, start, *aesEntry, keys, ivs, rep)
	}
	if stubPyc != nil {
		scanConfig(stubPyc, rep)
	} else {
		note := "identified by TOC/loader anchors"
		switch {
		case aesEntry == nil:
			note += "; no viro.aes data member in this TOC"
		case len(keys) == 0 || len(ivs) == 0:
			note += "; loader key/iv constants not recovered (BlankOBFv2-obfuscated loader)"
		default:
			note += "; AES-GCM decrypt failed (no key/iv pair opened the blob)"
		}
		note += "; config lives inside the encrypted viro.aes"
		rep.ConfigNotes = note
	}

	fmt.Printf("[ViroStealer] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// viroMarshalStrings is a marshal-constants scanner that also accepts the
// FLAG_REF (0x80) record variants of the string types (interned keys of the
// __CONFIG__ dict are serialized as 'Z'|REF records in pyc3.11+).
func viroMarshalStrings(m []byte) []string {
	var out []string
	for i := 0; i+2 < len(m); {
		c := m[i]
		switch c & 0x7f {
		case 'z', 'Z':
			l := int(m[i+1])
			if l >= 1 && i+2+l <= len(m) && printableASCII(m[i+2:i+2+l]) {
				out = append(out, string(m[i+2:i+2+l]))
				i += 2 + l
				continue
			}
		case 'a', 'A', 's', 't', 'u':
			if i+5 <= len(m) {
				l := int(binary.LittleEndian.Uint32(m[i+1:]))
				if l >= 1 && l < 1<<22 && i+5+l <= len(m) && printableASCII(m[i+5:i+5+l]) {
					out = append(out, string(m[i+5:i+5+l]))
					i += 5 + l
					continue
				}
			}
		}
		i++
	}
	return out
}

func printableASCII(b []byte) bool {
	n := 0
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			n++
		}
	}
	return len(b) > 0 && n*10 >= len(b)*9
}

// recoverKeyIVCands extracts the base64 AES key (44-char -> 32 B) and IV
// (16-char -> 12 B) candidates from the loader pyc constants
// (loader.py: key = base64.b64decode("<b64>"), iv = base64.b64decode(...)).
func recoverKeyIVCands(loader []byte) ([][]byte, [][]byte) {
	var keys, ivs [][]byte
	for _, s := range grabberkit.MarshalStringsFast(loader) {
		if len(s) == 44 && b64Re.MatchString(s) {
			if raw, err := grabberkit.B64Std(s); err == nil && len(raw) == 32 {
				keys = append(keys, raw)
			}
		}
		if len(s) == 16 && b64Re.MatchString(s) {
			if raw, err := grabberkit.B64Std(s); err == nil && len(raw) == 12 {
				ivs = append(ivs, raw)
			}
		}
	}
	if len(keys) == 0 || len(ivs) == 0 {
		for _, m := range regexp.MustCompile(`[A-Za-z0-9+/]{44}=`).FindAllString(string(loader), -1) {
			if raw, err := grabberkit.B64Std(m); err == nil && len(raw) == 32 {
				keys = append(keys, raw)
			}
		}
		for _, m := range regexp.MustCompile(`[A-Za-z0-9+/]{16}`).FindAllString(string(loader), -1) {
			if raw, err := grabberkit.B64Std(m); err == nil && len(raw) == 12 {
				ivs = append(ivs, raw)
			}
		}
	}
	return keys, ivs
}

// tryDecryptViroAES reverses reverse -> zlib -> AES-256-GCM(ct||tag) ->
// zip(viro-o.pyc), trying every loader key/iv pair; the plaintext must
// start with the zip magic and open under GCM (tag check).
func tryDecryptViroAES(data []byte, start int, e grabberkit.PyEntry, keys, ivs [][]byte, rep *grabberkit.Report) []byte {
	buf, ok := grabberkit.EntryData(data, start, e)
	if !ok || len(buf) == 0 {
		return nil
	}
	rev := make([]byte, len(buf))
	for i := range buf {
		rev[i] = buf[len(buf)-1-i]
	}
	zr, err := zlib.NewReader(bytes.NewReader(rev))
	if err != nil {
		return nil
	}
	ct, err := io.ReadAll(io.LimitReader(zr, 64<<20))
	zr.Close()
	if err != nil && len(ct) == 0 {
		return nil
	}
	for _, key := range keys {
		for _, iv := range ivs {
			if len(iv) != 12 {
				continue
			}
			pt, err := grabberkit.AESGCMDecrypt(key, iv, ct)
			if err != nil || len(pt) < 4 || !bytes.Equal(pt[0:4], []byte("PK\x03\x04")) {
				continue
			}
			rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
				Scheme: "AES-256-GCM (ct||16B tag, no AAD) + reversed-zlib container",
				KeyHex: fmt.Sprintf("%x", key),
				IVHex:  fmt.Sprintf("%x", iv),
				Notes:  fmt.Sprintf("viro.aes %d bytes -> reversed -> zlib(%d) -> AES-GCM open -> zip (%d bytes)", len(buf), len(ct), len(pt)),
			})
			fmt.Printf("[ViroStealer] viro.aes decrypted: zip %d bytes\n", len(pt))
			pyc := zipFindPyc(pt)
			if pyc == nil {
				rep.ConfigNotes = "zip decrypted but no .pyc member found"
				return nil
			}
			rep.Components = append(rep.Components, grabberkit.Comp{
				Type:    "stub-payload",
				Version: fmt.Sprintf("%d bytes", len(pyc)),
				Detail:  fmt.Sprintf("viro-o.pyc recovered from encrypted viro.aes (sha256 %s…)", grabberkit.SHA256HexOf(pyc)[:16]),
			})
			return pyc
		}
	}
	return nil
}

// zipFindPyc carves the .pyc member out of the decrypted zip.
func zipFindPyc(zip []byte) []byte {
	for i := 0; i+30 < len(zip); i++ {
		if !bytes.Equal(zip[i:i+4], []byte("PK\x03\x04")) {
			continue
		}
		nlen := int(zip[i+26]) | int(zip[i+27])<<8
		elen := int(zip[i+28]) | int(zip[i+29])<<8
		method := int(zip[i+8]) | int(zip[i+9])<<8
		csize := int(zip[i+18]) | int(zip[i+19])<<8 | int(zip[i+20])<<16 | int(zip[i+21])<<24
		name := string(zip[i+30 : i+30+nlen])
		dataOff := i + 30 + nlen + elen
		if dataOff+csize > len(zip) {
			continue
		}
		if !strings.HasSuffix(name, ".pyc") {
			continue
		}
		raw := zip[dataOff : dataOff+csize]
		if method == 8 {
			zr, err := zlib.NewReader(bytes.NewReader(raw))
			if err != nil {
				continue
			}
			out, _ := io.ReadAll(io.LimitReader(zr, 64<<20))
			zr.Close()
			if len(out) > 0 {
				return out
			}
			continue
		}
		if len(raw) > 16 {
			return raw
		}
	}
	return nil
}

// scanConfig reads the __CONFIG__ dict out of the recovered viro-o.pyc:
// field names, the webhook value, mutex candidates, and static IOCs.
func scanConfig(pyc []byte, rep *grabberkit.Report) {
	fields := map[string]string{}
	strs := viroMarshalStrings(pyc)
	present := []string{}
	for _, f := range configFields {
		for _, s := range strs {
			if s == f {
				present = append(present, f)
				break
			}
		}
	}
	// webhook value
	for _, s := range strs {
		if grabberkit.IsDiscordWebhook(s) || webhookRe.MatchString(s) {
			fields["webhook"] = s
			rep.AddIoc(s)
			break
		}
	}
	// mutex: 16-char alnum value that is not a field name / URL
	var mutexes []string
	for _, s := range strs {
		if mutexRe.MatchString(s) && !containsField(configFields, s) && !strings.Contains(s, "://") {
			mutexes = append(mutexes, s)
		}
	}
	if len(mutexes) > 0 {
		fields["mutex"] = strings.Join(mutexes[:min(3, len(mutexes))], " | ")
	}
	rep.Config["config_fields_present"] = present
	rep.Config["fields"] = fields
	rep.ConfigNotes = fmt.Sprintf("__CONFIG__ dict recovered from viro-o.pyc: %d/%d config keys present", len(present), len(configFields))
	if len(present) > 12 {
		// pingtype / other string values
		for _, s := range strs {
			if strings.HasPrefix(s, "t.me/") || strings.HasPrefix(s, "@") && len(s) > 6 {
				fields["pingtype"] = s
				break
			}
		}
	}
	fmt.Printf("[ViroStealer] __CONFIG__: %d keys present, webhook=%v mutex=%v\n",
		len(present), fields["webhook"] != "", fields["mutex"] != "")
}

func containsField(fs []string, f string) bool {
	for _, x := range fs {
		if x == f {
			return true
		}
	}
	return false
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ---------------------------------------------------------------- source --

func handleSource(data []byte, rep *grabberkit.Report) error {
	text := string(data)
	score, hits := scoreAnchors([]string{text})
	_ = score
	if !identified(hits) {
		fmt.Println("[ViroStealer] no VIRO anchors; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[ViroStealer] identified source via %s (score %d)\n", strings.Join(hits, ","), score)

	fields := map[string]string{}
	switch {
	case strings.Contains(text, "viro.aes") && strings.Contains(text, "%key%"):
		rep.Variant = "builder"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "loader-template",
			Detail: "loader.py entry script (decrypts viro.aes with AES-256-GCM key/iv, zipimports viro-o)"})
		fields["key"] = "%key%"
		fields["iv"] = "%iv%"
		rep.ConfigNotes = "loader template: %key%/%iv% base64 slots patched at build (builder.py L674-675)"
	case strings.Contains(text, "Viro Grabber Builder - Running on v"):
		rep.Variant = "builder"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "builder",
			Detail: "VIRO builder GUI (customtkinter; assembles __CONFIG__ + viro.py -> viro-o.pyc -> viro.aes)"})
		present := []string{}
		for _, f := range configFields {
			if fmt.Sprintf("%q", f) != "" && strings.Contains(text, "\""+f+"\"") {
				present = append(present, f)
			}
		}
		fields["config_fields"] = strings.Join(present, ", ")
		rep.Config["config_fields"] = present
		rep.ConfigNotes = "builder source (operator webhook supplied via GUI; AES-256-GCM key/iv random per build)"
	case strings.Contains(text, "Viro-Logged-") || strings.Contains(text, "bound.viro"):
		rep.Variant = "stub"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "stub",
			Detail: "VIRO payload source (viro.py: Viro(__CONFIG__[\"webhook\"]); options/* feature modules)"})
		fields["exfil_zip"] = "Viro-Logged-{user}.zip"
		if strings.Contains(text, "bound.viro") {
			fields["bound_file"] = "bound.viro (zlib+reversed, dropped as bound.exe)"
		}
		rep.ConfigNotes = "payload source without operator config (webhook comes from the builder __CONFIG__ prepend)"
	case strings.Contains(text, "discord-injection/refs/heads/main/injection.js") || strings.Contains(text, "%WEBHOOK%"):
		rep.Variant = "builder"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "injection",
			Detail: "Discord injection payload (stager https://raw.githubusercontent.com/BenzoXdev/discord-injection/...)"})
		rep.ConfigNotes = "injection.js payload artifact"
	default:
		rep.Variant = "builder"
		rep.ConfigNotes = "builder-side artifact"
	}

	// Static IOCs documented in the kit.
	for _, u := range []string{
		"https://raw.githubusercontent.com/BenzoXdev/discord-injection/refs/heads/main/injection.js",
		"https://i.ibb.co/yc89txQQ/Viro.png",
		"https://t.me/benzoXdev",
	} {
		if strings.Contains(text, u) {
			rep.AddIoc(u)
		}
	}
	rep.Config["fields"] = fields
	fmt.Printf("[ViroStealer] identified=true variant=%s fields=%d iocs=%d\n", rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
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
