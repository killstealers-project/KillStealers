// TornadoStealerExtractor — KillStealers family extractor for the Tornado
// Stealer kit (Tornado-Grabber + its "Soul Stealer"/Blank rebrands;
// Blank-Grabber lineage).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [TornadoStealer] progress
//      lines; TornadoStealer_extractor_output.json written to the CWD and
//      announced with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion
//      (even when the sample is not this family); non-zero only for
//      operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/tornado-stealer):
// a shipped build is a PyInstaller onefile whose data member
// `blank.aes` (Soul/Blank variant) or `Tornado.aes` (Tornado variant)
// holds the config-bearing stub:
//
//      blob = reverse(zlib.compress(AES-256-GCM(key,iv).encrypt(
//                                  zip(stub-o.pyc))))          (process.py)
//
// pyaes' AESModeOfOperationGCM is CTR-only (no tag), so decryption is the
// GCM keystream XOR: pt = ct ^ Seal(iv, 0^len). The AES key (32 B) and IV
// (12 B) are embedded base64 (44/16 chars) in the loader pyc constants
// (loader.py %key%/%iv%). Builder-side sources ship the Settings
// placeholder contract in stub.py and the builder config.json; the
// pre-obfuscation intermediate (index1.pyw) carries the live values as
// base64.b64decode literals.
//
// Identification anchors (anchors.json): Tornado.aes / blank.aes TOC
// entry names (w3, variant discriminators), bye-runtime-tmpdir and
// PyInstallem: postprocess byte patches (w3, in FINAL exes),
// BLACKLISTED_COMPUTERNAMES (w2), Blank-c/Discord-Injection-BG (w2),
// stub-o (w1, pair with blob name).
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.1.0"
	familyLabel = "TornadoStealer"
)

type anchor struct {
	val    string
	weight int
}

var anchors = []anchor{
	{"Tornado.aes", 3},                   // Tornado-Grabber variant blob name
	{"blank.aes", 3},                        // Soul/Blank variant blob name
	{"PyInstallem:", 3},                         // postprocess patch of "PyInstaller:"
	{"bye-runtime-tmpdir", 3},                   // postprocess patch of "pyi-runtime-tmpdir"
	{"BLACKLISTED_COMPUTERNAMES", 2},            // stub analyst-host blacklist
	{"Blank-c/Discord-Injection-BG", 2},         // build-time injection fetch
	{"Grabbed by Blank Grabber", 2},
	{"Grabbed by Tornado Grabber", 2}, // Tornado-variant footer (rebrand of the Blank footer)             // stub webhook footer (lineage)
	{"BlankOBF", 2},
	{"github.com/Blank-c/BlankOBF", 2},                             // obfuscator (Soul variant)
	{"TornadoOBF", 2},                           // obfuscator (Tornado variant)
	{"stub-o", 1},                               // zip module name
}

// Settings placeholder contract (stub.py Settings class + process.py
// WriteSettings).
var settingFields = []string{
	"c2", "mutex", "pingme", "vmprotect", "startup", "melt", "uacBypass",
	"archivepassword", "hideconsole", "debug", "boundfilerunonstartup",
	"capturewebcam", "capturepasswords", "capturecookies", "captureautofills",
	"capturehistory", "capturediscordtokens", "capturegames",
	"capturewifipasswords", "capturesysteminfo", "capturescreenshot",
	"capturetelegram", "capturecommonfiles", "capturewallets",
	"fakeerror", "title", "message", "icon", "blockavsites", "discordinjection",
}

var (
	webhookRe = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+`)
	b64Re     = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,3}$`)
	phRe      = regexp.MustCompile(`%[A-Za-z_]+%`)
	// intermediate index1.pyw built Settings lines
	c2B64Re    = regexp.MustCompile(`C2\s*=\s*\((\d+),\s*base64\.b64decode\('([^']+)'\)`)
	b64LineRe  = regexp.MustCompile(`(Mutex|ArchivePassword)\s*=\s*base64\.b64decode\('([^']+)'?\)`)
	boolLineRe = regexp.MustCompile(`(\w+)\s*=\s*bool\('([^']*)'\)`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[TornadoStealer] usage: tornadostealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[TornadoStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[TornadoStealer] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		if start, entries, pyver := findCArchive(data); start != 0 && len(entries) > 0 {
			return handlePyInstaller(data, start, entries, pyver, rep)
		}
		fmt.Println("[TornadoStealer] PE file without a PyInstaller CArchive; not this family")
		return rep.EmitChecked()
	}
	return handleSource(data, rep)
}

// -------------------------------------------------------- CArchive walk ----

// findCArchive locates the PyInstaller CArchive robustly: the TOC always
// sits immediately before the cookie, and post-processed builds append a
// stolen Authenticode cert AFTER the cookie (the last-128-byte search
// misses that) while pkgLen can be unreliable after byte patches — so
// TOCpos = cookiePos - tocLen and start = TOCpos - toc. Supports the
// classic 24-byte cookie, the newer 64-byte and 88-byte (pylib name)
// cookies.
func findCArchive(data []byte) (int, []grabberkit.PyEntry, int) {
	magic := []byte{'M', 'E', 'I', 0o14, 0o13, 0o12, 0o13, 0o16}
	cookiePos := bytes.LastIndex(data, magic)
	if cookiePos < 0 || cookiePos+24 > len(data) {
		return grabberkit.CArchive(data) // classic fallback
	}
	pkgLen := int(binary.BigEndian.Uint32(data[cookiePos+8:]))
	toc := int(binary.BigEndian.Uint32(data[cookiePos+12:]))
	tocLen := int(binary.BigEndian.Uint32(data[cookiePos+16:]))
	pyver := int(binary.BigEndian.Uint32(data[cookiePos+20:]))
	// Primary: TOC directly precedes the cookie.
	if tocLen >= 18 && cookiePos-tocLen >= 0 {
		if entries := parseTOCAt(data, cookiePos-tocLen, tocLen); len(entries) > 0 {
			if start := cookiePos - tocLen - toc; start >= 0 {
				return start, entries, pyver
			}
		}
	}
	// Fallbacks: cookie-derived archive start for all cookie layouts.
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

// parseTOCAt walks the big-endian CArchive TOC at tocAbs (tocLen bytes).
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
			return nil // sanity: not a TOC
		}
		entries = append(entries, e)
		p += entryLen
	}
	if len(entries) < 2 {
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

func identified(score int, hits []string) bool {
	// analysis §8 condition: 1xw3 OR (2xw2)
	w3, w2 := 0, 0
	for _, a := range anchors {
		for _, h := range hits {
			if h == a.val {
				if a.weight >= 3 {
					w3++
				} else if a.weight == 2 {
					w2++
				}
			}
		}
	}
	return w3 >= 1 || w2 >= 2
}

// ---------------------------------------------------------------- source --

func handleSource(data []byte, rep *grabberkit.Report) error {
	text := string(data)
	score, hits := scoreAnchors([]string{text})
	if !identified(score, hits) {
		fmt.Println("[TornadoStealer] no Tornado/Blank-lineage anchors; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[TornadoStealer] identified source via %s (score %d)\n", strings.Join(hits, ","), score)

	fields := map[string]string{}
	var phs []string
	switch {
	case strings.Contains(text, "class Settings") && strings.Contains(text, "%c2%"):
		// stub.py template: placeholders intact.
		rep.Variant = "unbuilt_stub"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "stub",
			Detail: "Tornado/Soul stub.py template (Settings placeholders; AES-GCM chain applied at build)"})
		for _, f := range settingFields {
			ph := "%" + f + "%"
			if strings.Contains(text, ph) {
				phs = append(phs, ph)
				fields[f] = ph
			}
		}
		if strings.Contains(text, "%injectionbase64encoded%") {
			phs = append(phs, "%injectionbase64encoded%")
			fields["injection_js"] = "%injectionbase64encoded%"
		}
		rep.ConfigNotes = "unbuilt template: Settings %placeholders% intact (builder process.py WriteSettings replaces them; webhook only base64-encoded)"
	case strings.Contains(text, "C2 = (0, base64.b64decode(") || strings.Contains(text, "C2 = (1, base64.b64decode("):
		// pre-obfuscation intermediate (index1.pyw): built values.
		rep.Variant = "built_sample"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "intermediate",
			Detail: "pre-obfuscation intermediate (Settings values substituted, pre-BlankOBF)"})
		extractBuiltSettings(text, fields, rep)
	case strings.Contains(text, "blank.aes") && strings.Contains(text, "%key%"):
		rep.Variant = "builder"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "loader-template",
			Detail: "loader.py entry script (decrypts blank.aes with AES-256-GCM key/iv, zipimports stub-o)"})
		fields["key"] = "%key%"
		fields["iv"] = "%iv%"
		rep.ConfigNotes = "builder loader template: %key%/%iv% base64 slots patched at build"
	case strings.Contains(text, "Tornado.aes"):
		rep.Variant = "builder"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "loader-template",
			Detail: "Tornado-Grabber loader.py (Tornado.aes carrier)"})
		fields["blob"] = "Tornado.aes"
		rep.ConfigNotes = "builder-side Tornado-Grabber artifact"
	case strings.Contains(text, "PyInstallem:") || strings.Contains(text, "bye-runtime-tmpdir"):
		rep.Variant = "builder"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "postprocess",
			Detail: "postprocess.py anti-forensic byte patches (PyInstaller:->PyInstallem:, pyi-runtime-tmpdir->bye-...)"})
		rep.ConfigNotes = "builder post-processor artifact (no operator config)"
	case strings.Contains(text, "BlankOBF") || strings.Contains(text, "TornadoOBF"):
		rep.Variant = "builder"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "obfuscator",
			Detail: "BlankOBF/TornadoOBF source obfuscator (marshal + base64 4-way + exec chains)"})
		rep.ConfigNotes = "obfuscator tool source (no operator config)"
	case jsonLooksLike(text):
		rep.Variant = "builder"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "builder-config",
			Detail: "Components/config.json (settings + modules toggles)"})
		parseBuilderConfig(text, fields, rep)
	default:
		rep.Variant = "builder"
		rep.ConfigNotes = "builder-side artifact (no operator config)"
	}
	rep.Config["fields"] = fields
	if len(phs) > 0 {
		rep.Config["placeholder_fields"] = phs
	}
	fmt.Printf("[TornadoStealer] identified=true variant=%s fields=%d iocs=%d\n", rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// extractBuiltSettings reads the built Settings values of the
// intermediate (index1.pyw): C2 tuple + base64 literals + bool flags.
func extractBuiltSettings(text string, fields map[string]string, rep *grabberkit.Report) {
	if m := c2B64Re.FindStringSubmatch(text); m != nil {
		mode := m[1]
		if raw, err := grabberkit.B64Std(m[2]); err == nil {
			dec := string(raw)
			if grabberkit.IsDiscordWebhook(dec) {
				fields["c2_webhook"] = dec + fmt.Sprintf(" (mode %s, b64 %s)", mode, m[2])
				rep.AddIoc(dec)
			} else if strings.Contains(dec, "$") {
				i := strings.Index(dec, "$")
				fields["c2_telegram"] = dec
				rep.AddIoc(dec[:i])
				if i+1 < len(dec) {
					rep.AddIoc(dec[i+1:])
				}
			}
		}
	}
	for _, m := range b64LineRe.FindAllStringSubmatch(text, -1) {
		if raw, err := grabberkit.B64Std(m[2]); err == nil {
			dec := string(raw)
			switch strings.ToLower(m[1]) {
			case "mutex":
				fields["mutex"] = dec + fmt.Sprintf(" (b64 %s)", m[2])
			case "archivepassword":
				fields["archivepassword"] = dec + fmt.Sprintf(" (b64 %s)", m[2])
			}
		}
	}
	for _, m := range boolLineRe.FindAllStringSubmatch(text, -1) {
		name := strings.ToLower(m[1])
		if containsField(settingFields, name) {
			fields[name] = m[2]
		}
	}
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "base64 (config string hiding)",
		Notes:  "webhook/mutex/archivePassword = plain base64.b64decode literals in Settings (EncryptString)",
	})
}

func containsField(fs []string, f string) bool {
	for _, x := range fs {
		if x == f {
			return true
		}
	}
	return false
}

func jsonLooksLike(text string) bool {
	t := strings.TrimSpace(text)
	return strings.HasPrefix(t, "{") && strings.Contains(t, "\"settings\"") && strings.Contains(t, "\"c2\"")
}

func parseBuilderConfig(text string, fields map[string]string, rep *grabberkit.Report) {
	var cfg struct {
		Settings struct {
			C2               []any    `json:"c2"`
			Mutex            string   `json:"mutex"`
			PingMe           bool     `json:"pingme"`
			Vmprotect        bool     `json:"vmprotect"`
			Startup          bool     `json:"startup"`
			Melt             bool     `json:"melt"`
			UacBypass        bool     `json:"uacBypass"`
			ArchivePassword  string   `json:"archivePassword"`
			ConsoleMode      int      `json:"consoleMode"`
			Debug            bool     `json:"debug"`
			PumpedStubSize   int      `json:"pumpedStubSize"`
			BoundFile        bool     `json:"boundFileRunOnStartup"`
		} `json:"settings"`
		Modules map[string]any `json:"modules"`
	}
	if err := json.Unmarshal([]byte(text), &cfg); err != nil {
		rep.ConfigNotes = "builder config.json present but not parseable"
		return
	}
	if len(cfg.Settings.C2) >= 2 {
		fields["c2_mode"] = fmt.Sprint(cfg.Settings.C2[0])
		if s, ok := cfg.Settings.C2[1].(string); ok && s != "" {
			fields["c2_webhook"] = s
			rep.AddIoc(s)
		}
	}
	fields["mutex"] = cfg.Settings.Mutex
	fields["archivepassword"] = cfg.Settings.ArchivePassword
	fields["pingme"] = fmt.Sprint(cfg.Settings.PingMe)
	fields["vmprotect"] = fmt.Sprint(cfg.Settings.Vmprotect)
	fields["startup"] = fmt.Sprint(cfg.Settings.Startup)
	fields["melt"] = fmt.Sprint(cfg.Settings.Melt)
	fields["uacbypass"] = fmt.Sprint(cfg.Settings.UacBypass)
	var mods []string
	for k, v := range cfg.Modules {
		mods = append(mods, fmt.Sprintf("%s=%v", k, v))
	}
	sortStrings(mods)
	rep.Config["modules"] = mods
	rep.ConfigNotes = "builder config.json (GUI field surface; c2 webhook slot empty in template)"
}

func sortStrings(xs []string) {
	for i := 1; i < len(xs); i++ {
		for j := i; j > 0 && xs[j] < xs[j-1]; j-- {
			xs[j], xs[j-1] = xs[j-1], xs[j]
		}
	}
}

// ---------------------------------------------------------- PyInstaller --

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
	fmt.Printf("[TornadoStealer] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)

	// Identification: TOC entry named blank.aes/Tornado.aes (w3) or raw
	// postprocess byte-patches in the PE (w3).
	var aesEntry *grabberkit.PyEntry
	blobName := ""
	hits := []string{}
	for i := range entries {
		switch entries[i].Name {
		case "blank.aes":
			aesEntry = &entries[i]
			blobName = "blank.aes"
			hits = append(hits, "blank.aes")
		case "Tornado.aes":
			aesEntry = &entries[i]
			blobName = "Tornado.aes"
			hits = append(hits, "Tornado.aes")
		}
	}
	rawText := string(data)
	for _, a := range anchors {
		if a.weight >= 3 && strings.Contains(rawText, a.val) {
			hits = append(hits, a.val)
		}
	}
	if len(hits) == 0 {
		fmt.Println("[TornadoStealer] PyInstaller archive without blank.aes/Tornado.aes or patch anchors; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[TornadoStealer] identified via %s\n", strings.Join(uniqueOf(hits), ","))
	if blobName != "" {
		rep.Variant = "built_sample (" + blobName + " variant)"
	} else {
		rep.Variant = "built_sample"
	}

	// Locate the loader pyc by its constants (blob name / stub-o).
	var loaderBuf []byte
	var loaderEntry *grabberkit.PyEntry
	for i := range entries {
		if entries[i].CmprLen > 8<<20 || entries[i].Type == 'b' {
			continue
		}
		buf, ok := grabberkit.EntryData(data, start, entries[i])
		if !ok || len(buf) == 0 {
			continue
		}
		strs := grabberkit.MarshalStringsFast(buf)
		for _, s := range strs {
			if s == blobName || s == "blank.aes" || s == "Tornado.aes" || s == "stub-o" {
				loaderBuf = buf
				loaderEntry = &entries[i]
			}
		}
	}
	if loaderEntry != nil {
		fmt.Printf("[TornadoStealer] loader entry: %q (%d bytes inflated)\n", loaderEntry.Name, len(loaderBuf))
	}
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "stub-loader",
		Detail: "Tornado/Soul PyInstaller loader (decrypts " + blobName + " -> zip(stub-o.pyc))"})

	var keys, ivs [][]byte
	if loaderBuf != nil {
		keys, ivs = recoverKeyIVCands(loaderBuf)
	}
	var stubPyc []byte
	if aesEntry != nil {
		stubPyc = tryDecryptAES(data, start, *aesEntry, keys, ivs, rep)
	}
	if stubPyc != nil {
		scanStubPyc(stubPyc, rep)
	} else {
		note := "identified by TOC/patch anchors"
		if aesEntry == nil {
			note += "; no aes blob in this TOC"
		} else if len(keys) == 0 || len(ivs) == 0 {
			note += "; loader key/iv constants not recovered (scrubbed/obfuscated loader)"
		} else {
			note += "; AES-GCM decrypt failed (no key/iv pair yielded a zip)"
		}
		note += "; config lives inside the encrypted " + blobName + " (AES-256-GCM)"
		rep.ConfigNotes = note
	}

	// Bundled components: rarreg.key, rar.exe, upx.exe, stolen cert.
	for i := range entries {
		switch entries[i].Name {
		case "rarreg.key":
			if buf, ok := grabberkit.EntryData(data, start, entries[i]); ok {
				rep.Components = append(rep.Components, grabberkit.Comp{
					Type:   "rarreg",
					Detail: fmt.Sprintf("cracked WinRAR license, %d bytes (bundled for RAR-archived exfil)", len(buf))})
			}
		case "rar.exe", "upx.exe", "python311.dll", "python312.dll":
			rep.Components = append(rep.Components, grabberkit.Comp{
				Type:   "bundled_tool",
				Detail: entries[i].Name})
		}
	}
	fmt.Printf("[TornadoStealer] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// recoverKeyIVCands extracts every base64 AES-key (44-char b64 -> 32 B)
// and IV (16-char b64 -> 12 B) candidate from the loader pyc constants.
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

// tryDecryptAES reverses the container chain reverse -> zlib ->
// AES-256-GCM-CTR (pyaes, no tag) -> zip(stub-o.pyc), trying every loader
// key/iv pair until the plaintext starts with the zip magic.
func tryDecryptAES(data []byte, start int, e grabberkit.PyEntry, keys, ivs [][]byte, rep *grabberkit.Report) []byte {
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
			pt, ok2 := gcmCTR(key, iv, ct)
			if !ok2 || len(pt) < 4 || !bytes.Equal(pt[0:4], []byte("PK\x03\x04")) {
				continue
			}
			rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
				Scheme: "AES-256-GCM (pyaes GCM-CTR, no tag) + reversed-zlib container",
				KeyHex: fmt.Sprintf("%x", key),
				IVHex:  fmt.Sprintf("%x", iv),
				Notes:  fmt.Sprintf("%s %d bytes -> reversed -> zlib(%d) -> GCM keystream XOR -> zip (%d bytes)", e.Name, len(buf), len(ct), len(pt)),
			})
			fmt.Printf("[TornadoStealer] %s decrypted: zip %d bytes\n", e.Name, len(pt))
			pyc := zipFindPyc(pt)
			if pyc == nil {
				rep.ConfigNotes = "zip decrypted but no .pyc member found"
				return nil
			}
			rep.Components = append(rep.Components, grabberkit.Comp{
				Type:    "stub-payload",
				Version: fmt.Sprintf("%d bytes", len(pyc)),
				Detail:  fmt.Sprintf("stub-o.pyc recovered from encrypted %s (sha256 %s…)", e.Name, grabberkit.SHA256HexOf(pyc)[:16]),
			})
			return pyc
		}
	}
	return nil
}

// gcmCTR implements the pyaes AESModeOfOperationGCM transform: GCM with
// the 12-byte IV, ciphertext = plaintext XOR GCM keystream (no tag).
func gcmCTR(key, iv, ct []byte) ([]byte, bool) {
	blk, err := aes.NewCipher(key)
	if err != nil || len(iv) != 12 {
		return nil, false
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, false
	}
	zeros := make([]byte, len(ct))
	stream := g.Seal(nil, iv, zeros, nil) // keystream || tag
	if len(stream) < len(ct) {
		return nil, false
	}
	pt := make([]byte, len(ct))
	for i := range ct {
		pt[i] = ct[i] ^ stream[i]
	}
	return pt, true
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

// scanStubPyc best-effort scans the recovered stub-o.pyc (BlankOBF-layered)
// for config values: marshal constants, base64 endpoints, mutex, archive
// password, telegram mode-1 pair.
func scanStubPyc(pyc []byte, rep *grabberkit.Report) {
	fields := map[string]string{}
	strs := grabberkit.MarshalStringsFast(pyc)
	strs = append(strs, grabberkit.ASCIIStrings(pyc, 6)...)

	for _, s := range strs {
		if len(s) < 8 || len(s) > 512 || !b64Re.MatchString(s) {
			continue
		}
		raw, err := grabberkit.B64Std(s)
		if err != nil || len(raw) < 4 {
			continue
		}
		dec := string(raw)
		switch {
		case grabberkit.IsDiscordWebhook(dec):
			if fields["c2_webhook"] == "" {
				fields["c2_webhook"] = dec
				rep.AddIoc(dec)
			}
		case strings.Contains(dec, "://") && len(dec) < 200:
			rep.AddIoc(dec)
		case len(dec) == 16 && grabberkit.IsMostlyPrintable(raw):
			if _, exists := fields["mutex"]; !exists {
				fields["mutex"] = fmt.Sprintf("%s (b64 %s)", dec, s)
			}
		case dec == "blank123":
			fields["archivepassword"] = dec + " (default)"
		}
	}
	for _, s := range strs {
		if i := strings.Index(s, "$"); i > 0 && grabberkit.IsTelegramToken(s[:i]) {
			fields["c2_telegram"] = s
			rep.AddIoc(s[:i])
			if i+1 < len(s) {
				rep.AddIoc(s[i+1:])
			}
			break
		}
	}
	for _, s := range strs {
		if m := webhookRe.FindString(s); m != "" {
			if fields["c2_webhook"] == "" {
				fields["c2_webhook"] = m
			}
			rep.AddIoc(m)
		}
	}
	if len(fields) > 0 {
		rep.Config["fields"] = fields
	} else {
		rep.ConfigNotes = strings.TrimPrefix(rep.ConfigNotes+"; stub-o.pyc recovered but BlankOBF layers hide the config literals", "; ")
	}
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
