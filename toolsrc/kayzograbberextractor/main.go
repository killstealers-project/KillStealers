// KayzoGrabberExtractor — KillStealers family extractor for the Kayzo
// Grabber kit (kayzo-c lineage; Blank-c/BlankOBF fork with kayzoOBF).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [KayzoGrabber] progress
//      lines; KayzoGrabber_extractor_output.json written to the CWD and
//      announced with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to
//      completion (even when the sample is not this family); non-zero only
//      for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/kayzo-grabber) —
// three nested layers inside a shipped EXE:
//
//  1. loader pyc (PyInstaller main 's' entry, name scrubbed by
//     postprocess.py RenameEntryPoint) holds the AES key (44-char b64
//     -> 32 B) and iv (16-char b64 -> 12 B).
//  2. blank.aes (TOC 'b' entry) = reverse(zlib.compress(
//     AESModeOfOperationGCM(key, iv).encrypt(zip(stub-o.pyc)))) — the
//     pyaes GCM transform is keystream XOR (16-B tag stays in-stream;
//     zip parsing tolerates the tail).
//  3. stub-o.pyc = kayzoOBF output: an XZ blob (lzma.compress) holding
//     layer1.py with four equal-length b64 assignments (one rot13'd,
//     one reversed; reassembly b64decode(rot13(p1)+p2+p3[::-1]+p4))
//     -> marshal blob of the stub code object. The Settings class
//     carries C2 = (mode, b64 value) — mode 0 Discord webhook, mode 1
//     telegram "token$chat_id" — plus base64 Mutex/ArchivePassword
//     (default kayzo123 = a2F5em8xMjM=) and ~20 toggles.
//
// Verification ground truth (analysis W3-a, real bytes of the shipped
// Components/BuilderK.exe): key 3cz8oB1UDjOwUGJYZGgI057q8MYVSk6pIO1xl2Edniw=,
// iv Y3gqR0BpizqgkoQo, blank.aes 98392 B -> zip -> stub-o.pyc 98233 B ->
// XZ -> layer1.py 214727 B -> marshal 160216 B -> telegram C2
// 8321809232:AAHylYljtVeTz3PpkC_I1elbKHNXcQKXdGs$7713939872, mutex
// Ii82DBt0e7ku6jcD, archivePassword kayzo123. The bundled rarreg.key is
// licensed to "Kayzo-c" (Blank-c lineage ships "Blank-c").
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
        familyLabel = "KayzoGrabber"
)

type anchor struct {
        val    string
        weight int
        uniq   bool
}

// Family anchors (work/analysis/kayzo-grabber/anchors.json). "blank.aes"
// is shared with the parent Blank Grabber lineage — it never identifies
// kayzo on its own; identification requires a weight-3 kayzo-specific
// anchor, or the Kayzo-c rarreg licensee + blank.aes structure.
var anchors = []anchor{
        {"kayzoGrabber", 3, true},             // module prefix, survives obfuscation into the marshal
        {"Grabbed by kayzo Grabber", 3, true}, // loot footer + repo credit
        {"got a new victim: <b>", 3, true},    // exfil embed caption
        {"https://raw.githubusercontent.com/kayzo-c/Discord-Injection-BG/main/injection-obfuscated.js", 3, true},
        {"%WEBHOOKHEREBASE64ENCODED%", 2, true},
        {"a2F5em8xMjM=", 2, true}, // b64 default archivePassword kayzo123
        {"https://kayzo-", 2, true},
        {"Kayzo-c", 2, true},   // rarreg.key licensee (family-specific)
        {"blank.aes", 2, true}, // shared Blank-lineage data member
        {"kayzo123", 1, true},
}

// Settings attribute names documented in the analysis (process.py
// WriteSettings / stub.py Settings class).
var settingNames = []string{
        "C2", "Mutex", "PingMe", "Vmprotect", "Startup", "Melt", "UacBypass",
        "ArchivePassword", "HideConsole", "Debug", "RunBoundOnStartup",
        "CaptureWebcam", "CapturePasswords", "CaptureCookies", "CaptureHistory",
        "CaptureAutofills", "CaptureDiscordTokens", "CaptureGames",
        "CaptureWifiPasswords", "CaptureSystemInfo", "CaptureScreenshot",
        "CaptureTelegramSession", "CaptureCommonFiles", "CaptureWallets",
        "FakeError", "BlockAvSites", "DiscordInjection",
}

var (
        webhookRe = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+`)
        b64Re     = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,3}$`)
        tgC2Re    = regexp.MustCompile(`^(\d{8,12}:AA[A-Za-z0-9_-]{30,40})\$(\d{6,15})$`)
        // layer1 assignment + reassembly shapes (kayzoOBF encrypt1)
        assignRe = regexp.MustCompile(`([_A-Za-z][_A-Za-z0-9]*)="([A-Za-z0-9+/=]{100,})"`)
        rotvarRe = regexp.MustCompile(`decode\(([_A-Za-z][_A-Za-z0-9]*),`)
        concatRe = regexp.MustCompile(`\+\s*([_A-Za-z][_A-Za-z0-9]*)\s*\+\s*([_A-Za-z][_A-Za-z0-9]*)\[::-\d+\]\s*\+\s*([_A-Za-z][_A-Za-z0-9]*)`)
        xzMagic  = []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}
        // kit IOC URL families
        iocRe = regexp.MustCompile(`https?://[A-Za-z0-9_.-]*(?:kayzo-c|kayzo|gofile\.io|anonfiles\.com|githubusercontent\.com/kayzo)[!-~]*[A-Za-z0-9%/=_-]`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[KayzoGrabber] usage: kayzograbberextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[KayzoGrabber] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[KayzoGrabber] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                start, entries, pyver := findCArchive(data)
                if start != 0 && len(entries) > 0 {
                        return handlePyInstaller(data, start, entries, pyver, rep)
                }
                score, hits := scoreAnchors([]string{string(data)})
                if !identified(score, hits) {
                        fmt.Println("[KayzoGrabber] PE file without a PyInstaller CArchive and no kayzo anchors; not this family")
                        return rep.EmitChecked()
                }
                rep.Identified = true
                fmt.Printf("[KayzoGrabber] identified via raw-byte anchors %s (score %d)\n", strings.Join(hits, ","), score)
                return rep.EmitChecked()
        }
        return handleSource(data, rep)
}

// ------------------------------------------------------------ anchors ----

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
        has := func(v string) bool {
                for _, h := range hits {
                        if h == v {
                                return true
                        }
                }
                return false
        }
        // Any weight-3 kayzo-specific anchor is decisive.
        for _, a := range anchors {
                if a.weight == 3 && has(a.val) {
                        return true
                }
        }
        // The Blank-lineage carrier + the Kayzo-c rarreg licensee.
        return has("Kayzo-c") && has("blank.aes")
}

// ------------------------------------------------------------------ source --

func handleSource(data []byte, rep *grabberkit.Report) error {
        text := string(data)
        score, hits := scoreAnchors([]string{text})
        if !identified(score, hits) {
                fmt.Println("[KayzoGrabber] no Kayzo Grabber anchors; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[KayzoGrabber] identified source artifact via %s (score %d)\n", strings.Join(hits, ","), score)

        fields := map[string]string{}
        var phs []string
        switch {
        case strings.Contains(text, "class Settings") && strings.Contains(text, "%c2%"):
                rep.Variant = "unbuilt_stub"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "stub",
                        Detail: "kayzo stub.py template (Settings %placeholders%; kayzoOBF + AES-GCM chain applied at build)",
                })
                for _, m := range regexp.MustCompile(`%([A-Za-z]+)%`).FindAllStringSubmatch(text, -1) {
                        if !containsStr(phs, m[0]) {
                                phs = append(phs, m[0])
                                fields[strings.ToLower(m[1])] = m[0]
                        }
                }
                rep.ConfigNotes = "unbuilt template: Settings placeholders intact (process.py WriteSettings replaces them with 'true'/'' and b64 values)"
        case strings.Contains(text, "blank.aes") && strings.Contains(text, "%key%"):
                rep.Variant = "builder"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "loader-template",
                        Detail: "loader.py entry (AES-256-GCM key/iv decrypt blank.aes, zipimports stub-o)",
                })
                fields["key"] = "%key%"
                fields["iv"] = "%iv%"
                rep.ConfigNotes = "loader template: %key%/%iv% base64 slots patched at build (process.py)"
        case strings.Contains(text, "kayzoOBF") || strings.Contains(text, "class KayzoOBF"):
                rep.Variant = "obfuscator"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "obfuscator",
                        Detail: "kayzoOBF source obfuscator (marshal + 4-way b64 rot13/reversed + lzma + eval chains)",
                })
                rep.ConfigNotes = "obfuscator tool source (no operator config)"
        case strings.Contains(text, "InjectionURL") || strings.Contains(text, "WriteSettings"):
                rep.Variant = "builder"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "builder",
                        Detail: "process.py build orchestrator (fetches Injection-BG payload, patches Settings, runs kayzoOBF + pyinstaller)",
                })
                rep.ConfigNotes = "builder-side artifact (no operator config)"
        case strings.Contains(text, "kayzo123") && strings.Contains(text, "\"c2\""):
                rep.Variant = "builder-config"
                fields["builder_login_password"] = "kayzo123"
                if m := regexp.MustCompile(`"mode"\s*:\s*(\d)`).FindStringSubmatch(text); m != nil {
                        fields["c2_mode"] = m[1]
                }
                if m := regexp.MustCompile(`"url"\s*:\s*"([^"]*)"`).FindStringSubmatch(text); m != nil {
                        fields["c2_url"] = m[1]
                        rep.AddIoc(m[1])
                }
                if m := regexp.MustCompile(`"mutex"\s*:\s*"([^"]*)"`).FindStringSubmatch(text); m != nil {
                        fields["mutex"] = m[1]
                }
                rep.ConfigNotes = "builder config.json (login password kayzo123; operator c2/mutex values)"
        default:
                rep.Variant = "kit-artifact"
                rep.ConfigNotes = "family artifact without config (identification-only)"
        }
        for _, u := range iocRe.FindAllString(text, -1) {
                rep.AddIoc(u)
        }
        rep.Config["fields"] = fields
        if len(phs) > 0 {
                rep.Config["placeholder_fields"] = phs
        }
        fmt.Printf("[KayzoGrabber] identified=true variant=%s fields=%d iocs=%d\n", rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// ------------------------------------------------------------- PyInstaller --

// findCArchive locates the PyInstaller CArchive robustly (TOC directly
// precedes the cookie; sigthief appends a cert after it — copied from the
// blankgrabber house pattern, same lineage).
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
        if p != end || len(entries) < 2 {
                return nil
        }
        return entries
}

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
        fmt.Printf("[KayzoGrabber] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)

        var aesEntry, loaderEntry *grabberkit.PyEntry
        var loaderBuf []byte
        hits := []string{}
        for i := range entries {
                switch entries[i].Name {
                case "blank.aes":
                        aesEntry = &entries[i]
                        hits = append(hits, "blank.aes")
                case "rarreg.key", "rar.exe":
                        hits = append(hits, "bundle:"+entries[i].Name)
                }
        }
        // Inflate every member (incl. 'b' data entries: rarreg.key, blank.aes)
        // and scan for anchors; the loader pyc is located by its
        // "blank.aes"/"stub-o" constants (entry name scrubbed).
        for i := range entries {
                if entries[i].CmprLen > 8<<20 {
                        continue
                }
                buf, ok := grabberkit.EntryData(data, start, entries[i])
                if !ok || len(buf) == 0 {
                        continue
                }
                strs := grabberkit.MarshalStringsFast(buf)
                strs = append(strs, grabberkit.ASCIIStrings(buf, 6)...)
                _, hs := scoreAnchors(strs)
                hits = append(hits, hs...)
                if entries[i].Name == "rarreg.key" && bytes.Contains(buf, []byte("Kayzo-c")) {
                        hits = append(hits, "Kayzo-c")
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:   "rarreg",
                                Detail: "cracked WinRAR license 'Kayzo-c / Stealer License' bundled",
                        })
                        rep.AddIoc("RAR registration key UID e7ae0ee11c8703113d95 (Kayzo-c / Stealer License)")
                }
                hasMarker := false
                for _, s := range strs {
                        if strings.Contains(s, "blank.aes") || strings.Contains(s, "stub-o") {
                                hasMarker = true
                        }
                }
                if hasMarker && entries[i].Type == 's' {
                        loaderBuf = buf
                        loaderEntry = &entries[i]
                }
        }
        score, uniq := scoreAnchors(uniqueOf(hits))
        if !identified(score, uniq) {
                fmt.Println("[KayzoGrabber] PyInstaller archive without kayzo anchors; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[KayzoGrabber] identified via %s\n", strings.Join(uniqueOf(hits), ","))
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: fmt.Sprintf("Kayzo Grabber PyInstaller onefile (python %d)", pyver)})
        if loaderEntry != nil {
                fmt.Printf("[KayzoGrabber] loader entry: %q (%d bytes inflated)\n", loaderEntry.Name, len(loaderBuf))
        }

        // Chain: loader key/iv -> blank.aes reverse+zlib -> GCM keystream ->
        // zip -> stub-o.pyc -> XZ -> layer1 -> 4-way b64 -> marshal blob.
        fields := map[string]string{}
        var keys, ivs [][]byte
        if loaderBuf != nil {
                keys, ivs = recoverKeyIVCands(loaderBuf)
        }
        var marshalBlob []byte
        if aesEntry != nil {
                if pyc := tryDecryptBlankAES(data, start, *aesEntry, keys, ivs, rep); pyc != nil {
                        marshalBlob = unwrapStubPyc(pyc, rep)
                }
        }
        if marshalBlob != nil {
                scanMarshalBlob(marshalBlob, rep, fields)
                rep.Variant = "built_sample"
        } else {
                rep.Variant = "built_sample"
                note := "config inside encrypted blank.aes"
                if aesEntry == nil {
                        note = "no blank.aes data member in this TOC"
                } else if len(keys) == 0 || len(ivs) == 0 {
                        note = "loader key/iv constants not recovered (scrubbed loader)"
                } else {
                        note = "AES-GCM decrypt failed (no key/iv pair yielded a zip)"
                }
                rep.ConfigNotes = note
        }

        // Bundled components.
        for i := range entries {
                switch entries[i].Name {
                case "rar.exe", "upx.exe":
                        rep.Components = append(rep.Components, grabberkit.Comp{Type: "bundled_tool", Detail: entries[i].Name})
                case "rarreg.key":
                        if buf, ok := grabberkit.EntryData(data, start, entries[i]); ok {
                                rep.Components = append(rep.Components, grabberkit.Comp{
                                        Type:   "rarreg",
                                        Detail: fmt.Sprintf("cracked WinRAR license (%d bytes)", len(buf))})
                        }
                }
        }
        if len(fields) > 0 {
                rep.Config["fields"] = fields
        }
        fmt.Printf("[KayzoGrabber] identified=true variant=%s fields=%d iocs=%d\n", rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// recoverKeyIVCands extracts 44-char b64 (32-B AES key) and 16-char b64
// (12-B iv) candidates from the loader pyc constants (loader.py:
// key = b64decode("%key%"), iv = b64decode("%iv%"))).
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

// tryDecryptBlankAES reverses the carrier chain reverse -> zlib ->
// AES-256-GCM keystream (pyaes, tag in-stream) -> zip(stub-o.pyc).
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
                                Scheme: "AES-256-GCM (pyaes GCM keystream, tag in-stream) + reversed-zlib blank.aes carrier",
                                KeyHex: fmt.Sprintf("%x", key),
                                IVHex:  fmt.Sprintf("%x", iv),
                                Notes:  fmt.Sprintf("blank.aes %d bytes -> reversed -> zlib(%d) -> GCM keystream XOR -> zip (%d bytes)", len(buf), len(ct), len(pt)),
                        })
                        fmt.Printf("[KayzoGrabber] blank.aes decrypted: zip %d bytes\n", len(pt))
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

// gcmCTR implements the pyaes AESModeOfOperationGCM transform.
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
        stream := g.Seal(nil, iv, zeros, nil)
        if len(stream) < len(ct) {
                return nil, false
        }
        pt := make([]byte, len(ct))
        for i := range ct {
                pt[i] = ct[i] ^ stream[i]
        }
        return pt, true
}

// zipFindPyc carves the stub-o.pyc member out of the decrypted zip.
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
                        if len(out) > 16 {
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

// unwrapStubPyc peels the kayzoOBF layers off the stub-o.pyc: XZ blob ->
// layer1.py (4 b64 assignments) -> reassembled marshal blob.
func unwrapStubPyc(pyc []byte, rep *grabberkit.Report) []byte {
        off := bytes.Index(pyc, xzMagic)
        if off < 0 {
                rep.ConfigNotes = "stub-o.pyc recovered but no XZ blob (unexpected kayzoOBF layout)"
                return nil
        }
        layer1, ok := XZDecompress(pyc[off:])
        if !ok || len(layer1) == 0 {
                rep.ConfigNotes = "stub-o.pyc XZ blob present but decode failed"
                return nil
        }
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "obfuscator-layer",
                Detail: fmt.Sprintf("kayzoOBF layer1.py recovered from XZ blob (%d bytes)", len(layer1)),
        })
        src := string(layer1)
        parts := map[string]string{}
        for _, m := range assignRe.FindAllStringSubmatch(src, -1) {
                if _, exists := parts[m[1]]; !exists {
                        parts[m[1]] = m[2]
                }
        }
        if len(parts) < 4 {
                rep.ConfigNotes = "layer1 recovered but the 4 b64 assignments were not parsed"
                return nil
        }
        // Reassembly: b64decode(rot13(v_rot) + v_straight1 + v_rev[::-1] + v_straight2).
        rotVar := ""
        if m := rotvarRe.FindStringSubmatch(src); m != nil {
                rotVar = m[1]
        }
        var s1, revVar, s2 string
        if m := concatRe.FindStringSubmatch(src); m != nil {
                s1, revVar, s2 = m[1], m[2], m[3]
        }
        if rotVar == "" || s1 == "" || revVar == "" || s2 == "" {
                rep.ConfigNotes = "layer1 recovered but the reassembly expression was not parsed"
                return nil
        }
        reasm := rot13(parts[rotVar]) + parts[s1] + reverseStr(parts[revVar]) + parts[s2]
        blob, err := grabberkit.B64Std(reasm)
        if err != nil || len(blob) == 0 {
                rep.ConfigNotes = "layer1 4-way b64 reassembly failed to decode"
                return nil
        }
        fmt.Printf("[KayzoGrabber] kayzoOBF unwrapped: marshal blob %d bytes\n", len(blob))
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub-constants",
                Detail: fmt.Sprintf("marshal blob recovered through kayzoOBF layers (sha256 %s)", grabberkit.SHA256HexOf(blob)[:16]),
        })
        return blob
}

// scanMarshalBlob extracts the Settings config from the unwrapped marshal
// blob: base64 literals decoding to the C2 (webhook / telegram
// token$chat), mutex, archive password, and kit IOC URLs.
func scanMarshalBlob(blob []byte, rep *grabberkit.Report, fields map[string]string) {
        strs := marshalStrings(blob)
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
                case tgC2Re.MatchString(dec):
                        m := tgC2Re.FindStringSubmatch(dec)
                        fields["c2"] = dec
                        fields["c2_mode"] = "1 (telegram)"
                        fields["telegram_bot_token"] = m[1]
                        fields["telegram_chat_id"] = m[2]
                        rep.AddIoc(m[1])
                        rep.AddIoc(m[2])
                case grabberkit.IsDiscordWebhook(dec):
                        if _, ok := fields["c2"]; !ok {
                                fields["c2"] = dec
                                fields["c2_mode"] = "0 (webhook)"
                        }
                        rep.AddIoc(dec)
                case dec == "kayzo123":
                        fields["archivepassword"] = dec + " (default)"
                case len(dec) == 16 && isAlnum(dec):
                        if _, ok := fields["mutex"]; !ok {
                                fields["mutex"] = fmt.Sprintf("%s (b64 %s)", dec, s)
                                rep.AddIoc("mutex: " + dec)
                        }
                case grabberkit.IsHTTPURL(dec) && len(dec) < 300:
                        rep.AddIoc(dec)
                }
        }
        // Enabled feature toggles: the builder substitutes %flag% with 'true'
        // or ''; report the Settings attribute names present + 'true' count.
        var present []string
        for _, n := range settingNames {
                if containsStr(strs, n) {
                        present = append(present, n)
                }
        }
        if len(present) > 0 {
                fields["settings_fields"] = fmt.Sprintf("%d Settings attributes (%s)", len(present), strings.Join(present, ","))
        }
        trueCount := 0
        for _, s := range strs {
                if s == "true" {
                        trueCount++
                }
        }
        if trueCount > 0 {
                fields["enabled_toggles"] = fmt.Sprintf("%d 'true' markers", trueCount)
        }
        // Direct webhook constants (unobfuscated builds).
        for _, s := range strs {
                if m := webhookRe.FindString(s); m != "" {
                        rep.AddIoc(m)
                        if _, ok := fields["c2"]; !ok {
                                fields["c2"] = m
                                fields["c2_mode"] = "0 (webhook)"
                        }
                }
        }
        // Kit IOC URLs (injection fetch, gofile/anonfiles, kayzo domains).
        seen := map[string]bool{}
        for _, s := range strs {
                for _, u := range iocRe.FindAllString(s, -1) {
                        if !seen[u] {
                                seen[u] = true
                                rep.AddIoc(u)
                        }
                }
        }
}

// marshalStrings scans a marshal blob for string constants, clearing the
// ref flag bit 0x80 (interned names: kayzoGrabber.* compile to 'Z'|0x80).
func marshalStrings(m []byte) []string {
        var out []string
        for i := 0; i+1 < len(m); {
                c := m[i] & 0x7f
                switch c {
                case 'z', 'Z':
                        l := int(m[i+1])
                        if l >= 1 && i+2+l <= len(m) && grabberkit.IsMostlyPrintable(m[i+2:i+2+l]) {
                                out = append(out, string(m[i+2:i+2+l]))
                                i += 2 + l
                                continue
                        }
                case 'a', 'A', 's', 't', 'u':
                        if i+5 <= len(m) {
                                l := int(m[i+1]) | int(m[i+2])<<8 | int(m[i+3])<<16 | int(m[i+4])<<24
                                if l >= 1 && l < 1<<22 && i+5+l <= len(m) && grabberkit.IsMostlyPrintable(m[i+5:i+5+l]) {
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

func rot13(s string) string {
        b := []byte(s)
        for i, c := range b {
                switch {
                case c >= 'A' && c <= 'Z':
                        b[i] = 'A' + (c-'A'+13)%26
                case c >= 'a' && c <= 'z':
                        b[i] = 'a' + (c-'a'+13)%26
                }
        }
        return string(b)
}

func reverseStr(s string) string {
        b := []byte(s)
        for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
                b[i], b[j] = b[j], b[i]
        }
        return string(b)
}

func isAlnum(s string) bool {
        for i := 0; i < len(s); i++ {
                c := s[i]
                if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
                        return false
                }
        }
        return len(s) > 0
}

func containsStr(xs []string, v string) bool {
        for _, x := range xs {
                if x == v {
                        return true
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
