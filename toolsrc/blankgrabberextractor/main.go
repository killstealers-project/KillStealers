// BlankGrabberExtractor — KillStealers family extractor for the Blank
// Grabber kit (Blank-c; BlankOBF obfuscator, cracked WinRAR bundled).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [BlankGrabber] progress lines;
//      BlankGrabber_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/blankgrabber):
// a shipped build is a PyInstaller onefile whose data member `blank.aes`
// holds the whole config-bearing stub:
//
//      blank.aes = reverse(zlib.compress(AES-256-GCM(key,iv).encrypt(
//                                  zip(stub-o.pyc))))          (process.py:183-192)
//
// The AES key (32 B) and IV (12 B) are embedded base64 (44/16 chars) in the
// loader pyc constants (loader.py:8-9, entry name postprocess-scrubbed, so
// the loader is located by its constants: "blank.aes" + "stub-o"). pyaes'
// AESModeOfOperationGCM is CTR-only (no tag), so decryption is the GCM
// keystream XOR: pt = ct ^ Seal(iv, 0^len) (verified end-to-end on real
// bytes by the tornado-stealer analysis of the shipped Soul Stealer.exe
// build of this lineage). The inner zip holds stub-o.pyc whose Settings
// class carries the operator config: C2 = (mode, base64.b64decode(
// "<endpoint>").decode()) — mode 0 Discord webhook, mode 1 telegram
// "token$chat_id" — plus base64 Mutex / ArchivePassword (default
// blank123 = YmxhbmtMTI=... 'YmxhbmsxMjM='), ~30 bool toggles and the
// Discord injection JS. Builder-side source artifacts ship the Settings
// placeholders (%c2% %mutex% ... %injectionbase64encoded%) in stub.py.
//
// Identification anchors (anchors.json): the PyInstaller TOC entry named
// `blank.aes` (w3), the postprocess byte-patches `PyInstallem:` /
// `bye-runtime-tmpdir` (w3, raw PE bytes), the bundled cracked-WinRAR
// UID=e7ae0ee11c8703113d95 (w3), `Grabbed by Blank Grabber` / `BlankOBF`
// (w2), `blank123`/`stub-o` (w1). Generic dQw4w9WgXcQ is excluded.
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
        "fmt"
        "io"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.1.0"
        familyLabel = "BlankGrabber"
)

type anchor struct {
        val    string
        weight int
        uniq   bool
}

var anchors = []anchor{
        {"blank.aes", 3, true},                       // data-member + loader constant, ships in every build
        {"PyInstallem:", 3, true},                    // postprocess patch of "PyInstaller:"
        {"bye-runtime-tmpdir", 3, true},              // postprocess patch of "pyi-runtime-tmpdir"
        {"UID=e7ae0ee11c8703113d95", 3, true},       // cracked WinRAR "Stealer License" bundled
        {"Grabbed by Blank Grabber", 2, true},        // webhook embed footer in stub constants
        {"BlankOBF", 2, true},                         // obfuscator credit
        {"github.com/Blank-c/BlankOBF", 2, true},     // obfuscator repo credit (BlankOBF.py header)
        {"bye-windows-manifest-filename", 2, true},   // postprocess companion patch
        {"stub-o", 1, false},                          // zip module name / loader constant
        {"blank123", 1, false},                        // default archive password
}

// Settings placeholder contract (stub.py:27-57 + process.py WriteSettings).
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
        phRe      = regexp.MustCompile(`%[A-Za-z_]+%`)
        b64Re     = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,3}$`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[BlankGrabber] usage: blankgrabberextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[BlankGrabber] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[BlankGrabber] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                if start, entries, pyver := findCArchive(data); start != 0 && len(entries) > 0 {
                        return handlePyInstaller(data, start, entries, pyver, rep)
                }
                fmt.Println("[BlankGrabber] PE file without a PyInstaller CArchive; not this family")
                return rep.EmitChecked()
        }
        return handleSource(data, rep)
}

// findCArchive locates the PyInstaller CArchive robustly: the TOC always
// sits immediately before the cookie, and post-processed builds append a
// stolen Authenticode cert AFTER the cookie (grabberkit's last-128-byte
// search misses that) while pkgLen can be unreliable after byte patches —
// so TOCpos = cookiePos - tocLen and start = TOCpos - toc. Supports both
// the classic 24-byte cookie and the newer 64-byte one (pythonXY.dll name).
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
        // Fallbacks: cookie-derived archive start for both cookie layouts.
        if pkgLen > 0 && pkgLen <= len(data) {
                for _, cookieLen := range []int{64, 24} {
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

// parseTOCAt walks the CArchive TOC at tocAbs (tocLen bytes, ending before
// the cookie). Entries are big-endian: len, pos, clen, ulen, flag, type,
// name (padded so entry sizes round up to 16 in newer bootloaders).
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
        if p != end || len(entries) < 2 {
                return nil // must consume the TOC exactly
        }
        return entries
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

func identified(score int, hits []string) bool {
        if score < 3 {
                return false
        }
        for _, a := range anchors {
                if !a.uniq {
                        continue
                }
                for _, h := range hits {
                        if h == a.val {
                                return true
                        }
                }
        }
        return false
}

// ---------------------------------------------------------------- source --

func handleSource(data []byte, rep *grabberkit.Report) error {
        text := string(data)
        score, hits := scoreAnchors([]string{text})
        if !identified(score, hits) {
                fmt.Println("[BlankGrabber] no Blank Grabber anchors; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[BlankGrabber] identified source via %s (score %d)\n", strings.Join(hits, ","), score)

        fields := map[string]string{}
        var phs []string
        if strings.Contains(text, "class Settings") || strings.Contains(text, "%c2%") {
                // stub.py template: placeholders intact.
                rep.Variant = "unbuilt_stub"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "stub",
                        Detail: "Blank Grabber stub.py template (Settings placeholders; BlankOBF + AES-GCM chain applied at build)"})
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
                rep.ConfigNotes = "unbuilt template: Settings %placeholders% intact (builder process.py WriteSettings replaces them; webhook only base64-encoded via EncryptString)"
        } else {
                switch {
                case strings.Contains(text, "blank.aes") && strings.Contains(text, "%key%"):
                        rep.Variant = "builder"
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:   "loader-template",
                                Detail: "loader.py entry script (decrypts blank.aes with AES-256-GCM key/iv, zipimports stub-o)"})
                        fields["key"] = "%key%"
                        fields["iv"] = "%iv%"
                        rep.ConfigNotes = "builder loader template: %key%/%iv% base64 slots patched at build (process.py:198-201)"
                case strings.Contains(text, "PyInstallem:") || strings.Contains(text, "bye-runtime-tmpdir"):
                        rep.Variant = "builder"
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:   "postprocess",
                                Detail: "postprocess.py anti-forensic byte patches (PyInstaller:->PyInstallem:, pyi-runtime-tmpdir->bye-...)"})
                        rep.ConfigNotes = "builder post-processor artifact (no operator config)"
                case strings.Contains(text, "BlankOBF"):
                        rep.Variant = "builder"
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:   "obfuscator",
                                Detail: "BlankOBF source obfuscator (marshal + base64 4-way rot13/reversed + exec chains)"})
                        rep.ConfigNotes = "obfuscator tool source (no operator config)"
                case strings.Contains(text, "UID=e7ae0ee11c8703113d95"):
                        rep.Variant = "bundled_tool"
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:   "rarreg",
                                Detail: "cracked WinRAR license 'Blank-c / Stealer License' shipped inside every build"})
                        rep.ConfigNotes = "cracked WinRAR license key artifact"
                default:
                        rep.Variant = "builder"
                        rep.ConfigNotes = "builder-side artifact (no operator config)"
                }
        }
        rep.Config["fields"] = fields
        if len(phs) > 0 {
                rep.Config["placeholder_fields"] = phs
        }
        fmt.Printf("[BlankGrabber] identified=true variant=%s fields=%d\n", rep.Variant, len(fields))
        return rep.EmitChecked()
}

// ---------------------------------------------------------- PyInstaller --

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
        fmt.Printf("[BlankGrabber] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)

        // Identification: TOC entry named blank.aes (w3) or raw postprocess
        // byte-patches in the PE (w3).
        var aesEntry, loaderEntry *grabberkit.PyEntry
        hits := []string{}
        tocNames := []string{}
        for i := range entries {
                tocNames = append(tocNames, entries[i].Name)
                if entries[i].Name == "blank.aes" {
                        aesEntry = &entries[i]
                        hits = append(hits, "blank.aes")
                }
        }
        rawText := string(data)
        for _, a := range anchors {
                if a.weight >= 3 && strings.Contains(rawText, a.val) {
                        hits = append(hits, a.val)
                }
        }
        if len(hits) == 0 {
                fmt.Printf("[BlankGrabber] PyInstaller archive without blank.aes / postprocess patches; not this family\n")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[BlankGrabber] identified via %s\n", strings.Join(uniqueOf(hits), ","))

        // Locate the loader pyc by its constants (blank.aes / stub-o / MEIPASS).
        var loaderBuf []byte
        for i := range entries {
                if entries[i].CmprLen > 8<<20 || entries[i].Type == 'b' {
                        continue
                }
                buf, ok := grabberkit.EntryData(data, start, entries[i])
                if !ok || len(buf) == 0 {
                        continue
                }
                strs := grabberkit.MarshalStringsFast(buf)
                hasMarker := false
                for _, s := range strs {
                        if strings.Contains(s, "blank.aes") || s == "stub-o" {
                                hasMarker = true
                        }
                }
                if hasMarker {
                        loaderBuf = buf
                        loaderEntry = &entries[i]
                }
        }
        if loaderEntry != nil {
                fmt.Printf("[BlankGrabber] loader entry: %q (%d bytes inflated)\n", loaderEntry.Name, len(loaderBuf))
        }
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub-loader",
                Detail: "Blank Grabber PyInstaller loader (decrypts blank.aes -> zip(stub-o.pyc))"})

        var keys, ivs [][]byte
        if loaderBuf != nil {
                keys, ivs = recoverKeyIVCands(loaderBuf)
        }
        var stubPyc []byte
        if aesEntry != nil {
                stubPyc = tryDecryptBlankAES(data, start, *aesEntry, keys, ivs, rep)
        }
        if stubPyc != nil {
                rep.Variant = "built_sample"
                scanStubPyc(stubPyc, rep)
        } else {
                rep.Variant = "built_sample"
                note := "identified by TOC/patch anchors"
                if aesEntry == nil {
                        note += "; no blank.aes data member in this TOC"
                } else if len(keys) == 0 || len(ivs) == 0 {
                        note += "; loader key/iv constants not recovered (scrubbed/obfuscated loader)"
                } else {
                        note += "; AES-GCM decrypt failed (no key/iv pair yielded a zip)"
                }
                note += "; config lives inside the encrypted blank.aes (AES-256-GCM)"
                rep.ConfigNotes = note
        }

        // Bundled components: rarreg.key, rar.exe, upx.exe.
        for i := range entries {
                switch entries[i].Name {
                case "rarreg.key":
                        if buf, ok := grabberkit.EntryData(data, start, entries[i]); ok {
                                rep.Components = append(rep.Components, grabberkit.Comp{
                                        Type:   "rarreg",
                                        Detail: "cracked WinRAR license (UID=e7ae0ee11c8703113d95 'Stealer License'), " + fmt.Sprintf("%d bytes", len(buf))})
                                rep.AddIoc("RAR registration key UID e7ae0ee11c8703113d95 (Blank-c / Stealer License)")
                        }
                case "rar.exe", "upx.exe":
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:   "bundled_tool",
                                Detail: entries[i].Name})
                }
        }
        fmt.Printf("[BlankGrabber] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// recoverKeyIVCands extracts every base64 AES-key (44-char b64 -> 32 B)
// and IV (16-char b64 -> 12 B) candidate from the loader pyc constants
// (loader.py: key = b64decode("%key%"), iv = b64decode("%iv%")). All
// candidates are returned; the pair is confirmed by the zip magic after
// decryption.
func recoverKeyIVCands(loader []byte) ([][]byte, [][]byte) {
        strs := grabberkit.MarshalStringsFast(loader)
        var keys, ivs [][]byte
        for _, s := range strs {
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
        // Fallback: regex the raw loader bytes for the two shapes.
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

// tryDecryptBlankAES reverses the container chain reverse -> zlib ->
// AES-256-GCM-CTR (pyaes, no tag) -> zip(stub-o.pyc), trying every
// loader key/iv pair until the plaintext starts with the zip magic.
func tryDecryptBlankAES(data []byte, start int, e grabberkit.PyEntry, keys, ivs [][]byte, rep *grabberkit.Report) []byte {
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
                                Notes:  fmt.Sprintf("blank.aes %d bytes -> reversed -> zlib(%d) -> GCM keystream XOR -> zip (%d bytes)", len(buf), len(ct), len(pt)),
                        })
                        fmt.Printf("[BlankGrabber] blank.aes decrypted: zip %d bytes\n", len(pt))
                        pyc := zipFindPyc(pt)
                        if pyc == nil {
                                rep.ConfigNotes = "zip decrypted but no .pyc member found"
                                return nil
                        }
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:    "stub-payload",
                                Version: fmt.Sprintf("%d bytes", len(pyc)),
                                Detail:  "stub-o.pyc recovered from encrypted blank.aes (sha256 " + grabberkit.SHA256HexOf(pyc)[:16] + ")",
                        })
                        return pyc
                }
        }
        return nil
}

// gcmCTR implements the pyaes AESModeOfOperationGCM transform: GCM with the
// 12-byte IV, ciphertext = plaintext XOR GCM keystream (no tag).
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

// zipFindPyc carves the .pyc member out of the decrypted zip (stored or
// deflated entries; single member in practice).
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
// for config values: marshal constants, base64-encoded endpoints, mutex,
// archive password, and the family footer string.
func scanStubPyc(pyc []byte, rep *grabberkit.Report) {
        fields := map[string]string{}
        strs := grabberkit.MarshalStringsFast(pyc)
        strs = append(strs, grabberkit.ASCIIStrings(pyc, 6)...)

        // B64-decode candidates: C2 endpoint, mutex, archive password.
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
                        fields["c2_webhook"] = dec
                        rep.AddIoc(dec)
                case strings.Contains(dec, "://") && len(dec) < 200:
                        fields["c2_" + fmt.Sprint(len(fields))] = dec
                        rep.AddIoc(dec)
                case len(dec) == 16 && grabberkit.IsMostlyPrintable(raw):
                        if _, exists := fields["mutex"]; !exists {
                                fields["mutex"] = fmt.Sprintf("%s (b64 %s)", dec, s)
                        }
                case dec == "blank123":
                        fields["archivepassword"] = dec + " (default)"
                }
        }
        // The footer survives obfuscation layers in unpacked dumps.
        for _, s := range strs {
                if strings.Contains(s, "Grabbed by Blank Grabber") {
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:   "stub-constant",
                                Detail: "webhook embed footer 'Grabbed by Blank Grabber' recovered from stub-o.pyc"})
                        break
                }
        }
        // Telegram C2 mode 1: "token$chat_id".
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
        // Shape sweep for direct webhook constants (unobfuscated builds).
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
                rep.ConfigNotes = strings.TrimPrefix(rep.ConfigNotes+"; stub-o.pyc recovered but BlankOBF layers hide the config literals (peel: lzma -> 4-way b64 rot13/reversed -> marshal)", "; ")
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
