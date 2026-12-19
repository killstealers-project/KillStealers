// PonyExtractor — KillStealers family extractor for the classic Pony
// (a.k.a. FareIT) password-stealer kit: v1.9 (MASM32 source + Delphi
// builder + PHP panel) and v2.2 (VB6 builder + DJGPP packer + prebuilt
// stub template + PHP panel), TrojanForge leak.
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [Pony] progress lines;
//      Pony_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/pony):
//
//      v1.9: compile-time baked via PonySrc/Config.inc (written by
//            PonyBuilder.exe): ~99 COMPILE_MODULE_* EQU flags, options
//            SELF_DELETE/GRAB_HTTP/GRAB_EMAIL/USE_UPX/UPLOAD_RETRIES,
//            szDomainList db "http://.../gate.php",0 db 0 — NUL-separated gate
//            URL list; optional CReportPassword stored +2 per byte (runtime
//            DecodeReportPassword DEC's each byte twice).
//      v2.2: packer.exe patches the shipped 92,672-byte stub template's four
//            .data zero pools at file offsets 0x12593(550)/0x1546c(388)/
//            0x15fa3(421)/0x168d4(300) with {gate url, bin/loader url, report
//            password}; builder settings (Pony.ini) store domain_list/
//            loader_list as hex-encoded ASCII + PasswordEdit plaintext.
//      exfil chain: [4B RC4 key][RC4][optional "CRYPTED0"+RC4(pw)+obfCRC]
//      ["PWDFILE0"| "PKDFILE0" aPLib] modules + obfuscated CRC32
//      (hidden poly 0xEDB88320^0x11111111, stored via obf_crc32 shuffle).
//
// Identification anchors (anchors.json): w3 "YUIPWDFILE0" / "PWDFILE0"
// report magic, "STATUS-IMPORT-OK" gate ack, the 8-byte MODU module
// header, the hidden CRC poly bytes 31 92 a9 fc; w2 "Client Hash" and the
// 2.2 builder strings; generic WinRAR decoy / aPLib strings are only
// corroborators. The extractor also decodes a captured report blob (the
// documented panel-side chain) when pointed at one.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "encoding/binary"
        "encoding/hex"
        "fmt"
        "hash/crc32"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "Pony"

        reportHeader    = "PWDFILE0"
        packedHeader    = "PKDFILE0"
        cryptedHeader   = "CRYPTED0"
        statusImportOK  = "STATUS-IMPORT-OK"
        moduleHeaderHex = "02004d4f44550101"
        crcPolyHex      = "3192a9fc"
        // Panel REPORT_DEFAULT_PASSWORD (leaked lite version default).
        panelDefaultPassword = "1234"
)

// The shipped v2.2 stub template's config pools (analysis §3).
var stubPools = []struct {
        off  int
        size int
        name string
}{
        {0x12593, 550, "pool_1_gate"},
        {0x1546c, 388, "pool_2_bin"},
        {0x15fa3, 421, "pool_3_password"},
        {0x168d4, 300, "pool_4"},
}

const stubTemplateSize = 92672

type anchor struct {
        val    string // ASCII value or hex pattern
        isHex  bool
        weight int
        desc   string
}

var binaryAnchors = []anchor{
        {"YUIPWDFILE0", false, 3, "YUI AV-fix padded report header block (Utils.asm)"},
        {"PWDFILE0", false, 3, "report magic"},
        {"STATUS-IMPORT-OK", false, 3, "gate ack string (Pony.asm)"},
        {moduleHeaderHex, true, 3, "MODU module stream header (02 00 'MODU' 01 01)"},
        {crcPolyHex, true, 3, "hidden CRC32 poly 0xFCA99231 immediate"},
        {"Client Hash", false, 2, "report hash registry value name"},
        {"Pony_2_2_Builder", false, 2, "2.2 VB6 builder project name"},
        {"P0NY 2.2", false, 2, "2.2 builder form title"},
        {"Software\\WinRAR", false, 1, "decoy registry path (generic)"},
        {"ibsensoftware.com", false, 1, "aPLib vendor marker (generic)"},
}

var (
        urlRe        = regexp.MustCompile(`https?://[A-Za-z0-9._%-]+(?:/[A-Za-z0-9._%?=&-]*)+`)
        dotHostRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}$`)
        domainListRe = regexp.MustCompile(`szDomainList\s+db\s+"([^"]+)"`)
        modFlagRe    = regexp.MustCompile(`(?m)^COMPILE_MODULE_([A-Z0-9_]+)\s+EQU\s+(\d+)`)
        iniFlagRe    = regexp.MustCompile(`(?m)^MODULE_([A-Z0-9_]+)=(\d+)`)
        hexValueRe   = regexp.MustCompile(`(?m)^(domain_list|loader_list)=([0-9A-Fa-f]+)\s*$`)
        pwEditRe     = regexp.MustCompile(`(?m)^PasswordEdit=(.*)$`)
        optRe        = regexp.MustCompile(`(?m)^(SELF_DELETE|GRAB_HTTP|GRAB_EMAIL|USE_UPX|UPLOAD_RETRIES)\s+equ\s+(\d+)`)
        defineRe     = regexp.MustCompile(`define\(\s*"([A-Z_]+)"\s*,\s*"([^"]+)"`)
        yuiRe        = regexp.MustCompile(`YUI(PWD|PKD|CRYPTED)FILE`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[Pony] usage: ponyextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[Pony] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[Pony] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                return handlePE(data, rep)
        }
        if looksLikeReport(data) {
                return handleReportBlob(data, rep)
        }
        return handleText(data, rep)
}

// ------------------------------------------------------- identification ----

func scoreBinary(data []byte) (int, []string, []string) {
        score := 0
        var names, descs []string
        for _, a := range binaryAnchors {
                var found bool
                if a.isHex {
                        pat, _ := hex.DecodeString(a.val)
                        found = grabberkit.FindASCII(data, string(pat)) != nil
                } else {
                        found = grabberkit.FindASCII(data, a.val) != nil
                }
                if found {
                        names = append(names, a.val)
                        descs = append(descs, a.desc)
                        score += a.weight
                }
        }
        return score, names, descs
}

func identifiedBinary(score int, names []string) bool {
        hasW3 := false
        for _, a := range binaryAnchors {
                if a.weight >= 3 {
                        for _, n := range names {
                                if n == a.val {
                                        hasW3 = true
                                }
                        }
                }
        }
        if hasW3 {
                return true
        }
        // 2.2 builder carries only its two unique project-name markers.
        n := 0
        for _, a := range binaryAnchors {
                if a.weight == 2 {
                        for _, x := range names {
                                if x == a.val {
                                        n++
                                }
                        }
                }
        }
        return n >= 2
}

// ----------------------------------------------------------------- PE ----

func handlePE(data []byte, rep *grabberkit.Report) error {
        score, names, descs := scoreBinary(data)
        if !identifiedBinary(score, names) {
                if len(names) > 0 {
                        fmt.Printf("[Pony] only weak/shared markers (%s); below the anchor gate; not identified\n", strings.Join(names, ", "))
                } else {
                        fmt.Println("[Pony] no Pony anchors in PE; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[Pony] identified via %s (score %d)\n", strings.Join(descs, ", "), score)

        strs := grabberkit.ASCIIStrings(data, 5)
        fields := map[string]string{}
        gates, loaders := collectURLs(strs)

        if hasAny(names, "Pony_2_2_Builder", "P0NY 2.2") {
                rep.Variant = "builder_v2_2"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "builder",
                        Detail: "Pony 2.2 VB6 builder (P0NY 2.2 / Pony_2_2_Builder; MSVBVM60; shells packer.exe to patch the shipped stub template)"})
                for _, s := range strs {
                        if strings.HasPrefix(s, "http://") && strings.Contains(s, "gate.php") && fields["default_gate_url"] == "" {
                                fields["default_gate_url"] = s
                                rep.AddIoc(s)
                        }
                        if strings.HasPrefix(s, "http://") && strings.HasSuffix(s, ".exe") && fields["default_bin_url"] == "" {
                                fields["default_bin_url"] = s
                                rep.AddIoc(s)
                        }
                        if s == "P4$$" {
                                fields["default_report_password"] = s
                        }
                }
                fields["report_password_limit"] = "4 characters (leaked lite version)"
                rep.ConfigNotes = "builder artifact: {gate url, bin url, report password (4-char limit), output filename} are patched into the stub template by packer.exe at build time; defaults above are the UI seed values"
                rep.Config["fields"] = fields
                fmt.Printf("[Pony] identified=true variant=%s fields=%d iocs=%d\n", rep.Variant, len(fields), countIocs(rep.Iocs))
                return rep.EmitChecked()
        }

        // ---- stub ----
        rep.Variant = "built_sample"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "Pony MASM32 Win32 stub (password module stream + CRC32 + RC4 exfil; per-user impersonation; wordlist brute force)"})

        // The shipped 2.2 template generation: documented config pools.
        if len(data) == stubTemplateSize {
                poolInfo := map[string]any{}
                for _, p := range stubPools {
                        vals := poolStrings(data, p.off, p.size)
                        poolInfo[p.name] = map[string]any{"offset": fmt.Sprintf("0x%x", p.off), "size": p.size, "values": vals}
                        for _, v := range vals {
                                classifyPooled(v, fields, rep)
                        }
                }
                rep.Config["config_pools"] = poolInfo
                if allPoolsEmpty(poolInfo) {
                        rep.Variant = "unbuilt_stub"
                        rep.ConfigNotes = "unbuilt v2.2 stub template: all four .data config pools (0x12593/0x1546c/0x15fa3/0x168d4) are zero — packer.exe writes {gate url, bin url, report password} into them at build time"
                }
        }

        // v1.9-style baked config: full URLs in the string table.
        if len(gates) > 0 {
                fields["gate_urls"] = strings.Join(gates, "; ")
                for _, g := range gates {
                        rep.AddIoc(g)
                }
        }
        if len(loaders) > 0 {
                fields["loader_urls"] = strings.Join(loaders, "; ")
                for _, l := range loaders {
                        rep.AddIoc(l)
                }
        }

        // Report password: stored +2 per byte (DecodeReportPassword DEC's twice).
        if pw := shiftedPassword(strs); pw != "" {
                fields["report_password"] = pw
                fields["report_password_form"] = "+2 per byte in .data (runtime DecodeReportPassword)"
        }

        if rep.Variant != "unbuilt_stub" && rep.ConfigNotes == "" {
                if fields["gate_urls"] != "" || fields["report_password"] != "" {
                        rep.ConfigNotes = "built sample: gate URLs / report password recovered from the baked .data config (szDomainList / CReportPassword +2 per byte)"
                } else {
                        rep.ConfigNotes = "identified Pony stub without recovered URLs/password (packed or stripped config)"
                }
        }
        if rep.Variant == "unbuilt_stub" && len(gates) > 0 {
                rep.Variant = "built_sample" // pool URL recovered on top of the template layout
                rep.ConfigNotes = "v2.2 template layout with configured pools + recovered gate URLs"
        }
        rep.Config["fields"] = fields
        rep.Crypto = append(rep.Crypto,
                grabberkit.CryptoInfo{
                        Scheme: "exfil chain: [4-byte RC4 key prepended][RC4] outer layer; optional 'CRYPTED0' + RC4(report password) + obfuscated CRC32; optional aPLib pack ('PKDFILE0'); module stream after 'PWDFILE0'",
                        Notes:  "hidden CRC poly 0xEDB88320^0x11111111 = 0xFCA99231; stored CRC byte-shuffled (obf_crc32)",
                })
        fmt.Printf("[Pony] identified=true variant=%s gates=%d loaders=%d pw=%q iocs=%d\n",
                rep.Variant, len(gates), len(loaders), fields["report_password"], countIocs(rep.Iocs))
        return rep.EmitChecked()
}

func classifyPooled(v string, fields map[string]string, rep *grabberkit.Report) {
        if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
                if strings.Contains(v, "gate") || fields["gate_url"] == "" {
                        if fields["gate_url"] == "" && !strings.Contains(v, ".exe") {
                                fields["gate_url"] = v
                                rep.AddIoc(v)
                                return
                        }
                }
                if strings.HasSuffix(v, ".exe") || strings.Contains(v, "loader") {
                        if fields["loader_url"] == "" {
                                fields["loader_url"] = v
                                rep.AddIoc(v)
                        }
                        return
                }
                if fields["extra_url"] == "" {
                        fields["extra_url"] = v
                        rep.AddIoc(v)
                }
                return
        }
        // non-URL pool content: try the +2 report password
        if dec, ok := minus2(v); ok && len(dec) >= 1 {
                if fields["report_password"] == "" {
                        fields["report_password"] = dec
                        fields["report_password_form"] = "+2 per byte in pool_3 (runtime DecodeReportPassword DEC's twice)"
                }
        }
}

func poolStrings(data []byte, off, size int) []string {
        if off+size > len(data) {
                return nil
        }
        seg := data[off : off+size]
        var out []string
        for _, run := range strings.Split(string(seg), "\x00") {
                run = strings.TrimSpace(run)
                if run != "" && grabberkit.IsMostlyPrintable([]byte(run)) {
                        out = append(out, run)
                }
        }
        return out
}

func allPoolsEmpty(info map[string]any) bool {
        for _, v := range info {
                m, ok := v.(map[string]any)
                if !ok {
                        continue
                }
                vals, _ := m["values"].([]string)
                if len(vals) > 0 {
                        return false
                }
        }
        return true
}

func collectURLs(strs []string) (gates, loaders []string) {
        seen := map[string]bool{}
        generic := map[string]bool{"www.ibsensoftware.com": true, "www.w3.org": true, "schemas.openxmlformats.org": true}
        for _, s := range strs {
                for _, u := range urlRe.FindAllString(s, -1) {
                        if seen[u] || len(u) < 12 {
                                continue
                        }
                        host := u
                        if i := strings.Index(host, "://"); i >= 0 {
                                host = host[i+3:]
                        }
                        if j := strings.IndexAny(host, "/"); j >= 0 {
                                host = host[:j]
                        }
                        if generic[host] {
                                continue
                        }
                        seen[u] = true
                        if strings.Contains(u, "gate.php") || strings.HasSuffix(u, "/gate") {
                                gates = append(gates, u)
                        } else {
                                loaders = append(loaders, u)
                        }
                }
        }
        return
}

// shiftedPassword scans printable strings for the +2-per-byte CReportPassword
// storage (DecodeReportPassword DEC's each byte twice); the decoded form of
// typical passwords (domain-shaped like TrojanForge.com) carries a '.'.
func shiftedPassword(strs []string) string {
        for _, s := range strs {
                if len(s) < 6 || len(s) > 64 || !grabberkit.IsMostlyPrintable([]byte(s)) {
                        continue
                }
                if strings.ContainsAny(s, " \t") || strings.Contains(s, "http") ||
                        strings.Contains(s, "FILE0") || strings.Contains(s, "YUI") {
                        continue
                }
                dec := make([]byte, len(s))
                for i := 0; i < len(s); i++ {
                        dec[i] = s[i] - 2
                }
                if !grabberkit.IsMostlyPrintable(dec) {
                        continue
                }
                if dotHostRe.MatchString(string(dec)) {
                        return string(dec)
                }
        }
        return ""
}

func minus2(s string) (string, bool) {
        dec := make([]byte, len(s))
        for i := 0; i < len(s); i++ {
                dec[i] = s[i] - 2
        }
        if grabberkit.IsMostlyPrintable(dec) {
                return string(dec), true
        }
        return "", false
}

func hasAny(names []string, want ...string) bool {
        for _, n := range names {
                for _, w := range want {
                        if n == w {
                                return true
                        }
                }
        }
        return false
}

// ------------------------------------------------------------ report blob --

// looksLikeReport: a captured exfil POST body — either raw
// [4B key][RC4(...)] whose decrypt starts with a report header, or a body
// already starting with one.
func looksLikeReport(data []byte) bool {
        if len(data) < 16 {
                return false
        }
        if isHeader(data[:8]) {
                return true
        }
        if len(data) > 12 {
                dec := grabberkit.RC4Crypt(data[:4], data[4:])
                if len(dec) >= 8 && isHeader(dec[:8]) {
                        return true
                }
        }
        return false
}

func isHeader(b []byte) bool {
        h := string(b)
        return h == reportHeader || h == packedHeader || h == cryptedHeader
}

func handleReportBlob(data []byte, rep *grabberkit.Report) error {
        body := data
        layers := []string{}
        if !isHeader(body[:8]) {
                key := body[:4]
                body = grabberkit.RC4Crypt(key, body[4:])
                layers = append(layers, "outer random layer: RC4 with the prepended 4-byte key "+fmt.Sprintf("%x", key))
        }
        rep.Identified = true
        rep.Variant = "report_payload"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "report",
                Detail: "Pony exfil report blob (gate.php POST body)"})
        rep.Config["layer_chain"] = layers

        fields := map[string]string{}
        if string(body[:8]) == cryptedHeader {
                enc := body[:len(body)-4]
                if pt := grabberkit.RC4Crypt([]byte(panelDefaultPassword), enc[8:]); len(pt) >= 8 && isHeader(pt[:8]) {
                        body = pt
                        fields["report_password"] = panelDefaultPassword
                        fields["report_password_form"] = "panel REPORT_DEFAULT_PASSWORD (leaked lite default)"
                        layers = append(layers, "CRYPTED0 layer: RC4 with the default report password '"+panelDefaultPassword+"'")
                } else {
                        rep.ConfigNotes = "CRYPTED0 layer with an unknown report password (RC4); outer layer decoded, inner payload not decryptable"
                        rep.Config["layer_chain"] = layers
                        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                                Scheme: "RC4(report password) inside CRYPTED0; RC4(4-byte prepended key) outer layer",
                        })
                        fmt.Println("[Pony] identified report blob; CRYPTED0 with unknown password")
                        return rep.EmitChecked()
                }
        }
        if string(body[:8]) == packedHeader {
                rep.ConfigNotes = "aPLib-packed report (PKDFILE0); depacking not implemented in this extractor"
                layers = append(layers, "PKDFILE0: aPLib packed payload")
                rep.Config["layer_chain"] = layers
                fmt.Println("[Pony] identified packed report blob (PKDFILE0)")
                return rep.EmitChecked()
        }

        // PWDFILE0 module stream + obfuscated CRC32 check.
        inner := body[:len(body)-4]
        stored := binary.LittleEndian.Uint32(body[len(body)-4:])
        if crcOK(inner, stored) {
                fields["crc32_check"] = "ok (hidden poly 0xFCA99231, obf_crc32-shuffled stored value)"
        } else {
                fields["crc32_check"] = "mismatch"
        }
        mods := walkModules(inner)
        rep.Config["modules"] = mods
        fields["module_count"] = fmt.Sprintf("%d", len(mods))
        if len(mods) > 0 {
                var names []string
                for _, m := range mods {
                        if len(m.Strings) > 0 {
                                names = append(names, m.Strings[0])
                        }
                }
                fields["report_preview"] = strings.Join(names[:minInt(6, len(names))], " | ")
        }
        rep.Config["fields"] = fields
        rep.Config["layer_chain"] = layers
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "RC4(4-byte prepended key) outer layer; module stream 'PWDFILE0' + MODU records; obfuscated CRC32 trailer",
                Notes:  "panel-side chain per password_modules.php pre_decrypt_report (round-trip verified in the analysis)",
        })
        rep.ConfigNotes = "captured report payload: outer random layer removed, module stream parsed (module header 02 00 MODU 01 01, u32 length, u16 id, NUL-separated strings)"
        fmt.Printf("[Pony] identified report payload; modules=%d crc=%s\n", len(mods), fields["crc32_check"])
        return rep.EmitChecked()
}

type pmod struct {
        ID      int      `json:"id"`
        Len     int      `json:"len"`
        Strings []string `json:"strings,omitempty"`
}

func walkModules(body []byte) []pmod {
        hdr, _ := hex.DecodeString(moduleHeaderHex)
        var out []pmod
        off := 0
        for off+16 <= len(body) {
                i := strings.Index(string(body[off:]), string(hdr))
                if i < 0 {
                        break
                }
                mo := off + i
                if mo+16 > len(body) {
                        break
                }
                mlen := int(binary.LittleEndian.Uint32(body[mo+8:]))
                id := int(binary.LittleEndian.Uint16(body[mo+12:]))
                if mlen < 16 || mlen > len(body)-mo {
                        off = mo + 8
                        continue
                }
                data := body[mo+16 : mo+mlen]
                var ss []string
                for _, run := range strings.Split(string(data), "\x00") {
                        if len(run) >= 2 && grabberkit.IsMostlyPrintable([]byte(run)) {
                                ss = append(ss, run)
                        }
                }
                out = append(out, pmod{ID: id, Len: mlen, Strings: ss})
                off = mo + mlen
        }
        return out
}

// crcOK: crc32(inner) == obf_crc32(stored) — the panel obf_crc32 restore.
func crcOK(inner []byte, stored uint32) bool {
        return crc32.ChecksumIEEE(inner) == obfCRC(stored)
}

// obfCRC is the panel obf_crc32 restore: NOT(reverse-byte-order(v)), an
// involution (obf(obf(v)) == v), matching the analysis verification script.
func obfCRC(v uint32) uint32 {
        sh := (v&0xff)<<24 | (v&0xff00)<<8 | ((v & 0xff0000) >> 8) | (v >> 24)
        return ^sh
}

func minInt(a, b int) int {
        if a < b {
                return a
        }
        return b
}

// ------------------------------------------------------------------ text --

func handleText(data []byte, rep *grabberkit.Report) error {
        text := string(data)
        t := strings.TrimSpace(text)

        switch {
        case strings.Contains(text, "szDomainList") && strings.Contains(text, "COMPILE_MODULE_"):
                return handleConfigInc(text, rep)
        case strings.Contains(text, "domain_list=") && (strings.Contains(text, "PasswordEdit=") || strings.Contains(text, "MODULE_")):
                return handlePonyIni(text, rep)
        case strings.Contains(text, "pre_decrypt_report") || strings.Contains(text, "REPORT_HEADER") ||
                yuiRe.MatchString(text) || strings.Contains(text, "lpBaseHdr"):
                return handleASMOrPanel(text, t, rep)
        }
        if strings.Contains(text, "MODULE_SYSTEMINFO") && strings.Contains(text, "equ") {
                return handleASMOrPanel(text, t, rep)
        }
        fmt.Println("[Pony] no Pony anchors in text artifact; not this family")
        return rep.EmitChecked()
}

// Config.inc (v1.9 builder-written compile-time config).
func handleConfigInc(text string, rep *grabberkit.Report) error {
        rep.Identified = true
        rep.Variant = "stub_config"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "config",
                Detail: "Pony v1.9 Config.inc (compile-time config consumed by Pony.asm; written by PonyBuilder.exe)"})

        fields := map[string]string{}
        var gates []string
        for _, m := range domainListRe.FindAllStringSubmatch(text, -1) {
                gates = append(gates, m[1])
                rep.AddIoc(m[1])
        }
        if len(gates) > 0 {
                fields["szDomainList"] = strings.Join(gates, "; ")
        }
        var mods []string
        for _, m := range modFlagRe.FindAllStringSubmatch(text, -1) {
                if m[2] == "1" {
                        mods = append(mods, m[1])
                }
        }
        if len(mods) > 0 {
                rep.Config["modules_enabled"] = mods
                fields["modules_enabled"] = fmt.Sprintf("%d", len(mods))
        }
        for _, m := range optRe.FindAllStringSubmatch(text, -1) {
                fields[strings.ToLower(m[1])] = m[2]
        }
        if strings.Contains(text, "ENCRYPT_REPORT") {
                fields["encrypt_report"] = "flag present (CReportPassword RC4 layer)"
        }
        rep.Config["fields"] = fields
        rep.ConfigNotes = "v1.9 compile-time config: gate URLs (szDomainList), module inclusion flags and build options; the RC4 report password (CReportPassword, stored +2/byte) is only present when ENCRYPT_REPORT is set"
        fmt.Printf("[Pony] identified Config.inc; gates=%d modules=%d\n", len(gates), len(mods))
        return rep.EmitChecked()
}

// Pony.ini (v1.9 builder settings; hex-encoded URL lists).
func handlePonyIni(text string, rep *grabberkit.Report) error {
        rep.Identified = true
        rep.Variant = "builder_settings"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "builder_config",
                Detail: "Pony v1.9 Pony.ini builder settings (hex-encoded domain_list/loader_list, PasswordEdit)"})

        fields := map[string]string{}
        for _, m := range hexValueRe.FindAllStringSubmatch(text, -1) {
                raw, err := hex.DecodeString(m[2])
                if err != nil {
                        continue
                }
                vals := strings.Split(string(raw), "\r\n")
                clean := make([]string, 0, len(vals))
                for _, v := range vals {
                        v = strings.TrimSpace(v)
                        if v != "" {
                                clean = append(clean, v)
                        }
                }
                if m[1] == "domain_list" {
                        fields["domain_list"] = strings.Join(clean, "; ")
                        for _, v := range clean {
                                rep.AddIoc(v)
                        }
                } else {
                        fields["loader_list"] = strings.Join(clean, "; ")
                        for _, v := range clean {
                                rep.AddIoc(v)
                        }
                }
        }
        if m := pwEditRe.FindStringSubmatch(text); m != nil {
                fields["report_password"] = strings.TrimSpace(m[1])
                fields["report_password_form"] = "builder PasswordEdit (stored +2/byte in the built stub)"
        }
        var mods []string
        for _, m := range iniFlagRe.FindAllStringSubmatch(text, -1) {
                if m[2] == "1" {
                        mods = append(mods, m[1])
                }
        }
        if len(mods) > 0 {
                rep.Config["modules_enabled"] = mods
                fields["modules_enabled"] = fmt.Sprintf("%d", len(mods))
        }
        rep.Config["fields"] = fields
        rep.ConfigNotes = "builder settings: domain_list/loader_list are hex-encoded ASCII (decoded), PasswordEdit is the report RC4 password"
        fmt.Printf("[Pony] identified Pony.ini; fields=%d iocs=%d\n", len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// Utils.asm/Pony.asm source or the PHP panel.
func handleASMOrPanel(text, trimmed string, rep *grabberkit.Report) error {
        rep.Identified = true
        fields := map[string]string{}

        if strings.Contains(text, "<?php") {
                rep.Variant = "panel"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "panel",
                        Detail: "Pony PHP panel (gate.php / password_modules.php report parser)"})
                for _, m := range defineRe.FindAllStringSubmatch(text, -1) {
                        switch m[1] {
                        case "REPORT_HEADER", "REPORT_PACKED_HEADER", "REPORT_CRYPTED_HEADER":
                                fields[strings.ToLower(m[1])] = m[2]
                        case "REPORT_DEFAULT_PASSWORD":
                                fields["report_default_password"] = m[2]
                        }
                }
                rep.ConfigNotes = "panel artifact: report headers/defaults; gate.php receives the RC4-wrapped module stream"
                fmt.Printf("[Pony] identified panel source; fields=%d\n", len(fields))
        } else {
                rep.Variant = "stub_source"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "stub",
                        Detail: "Pony v1.9 MASM32 stub source (Pony.asm/Utils.asm/PasswordModules.asm)"})
                if m := domainListRe.FindStringSubmatch(text); m != nil {
                        fields["szDomainList"] = m[1]
                        rep.AddIoc(m[1])
                }
                var mods []string
                for _, m := range regexp.MustCompile(`(?m)^MODULE_([A-Z0-9_]+)\s+equ`).FindAllStringSubmatch(text, -1) {
                        mods = append(mods, m[1])
                }
                if len(mods) > 0 {
                        rep.Config["module_ids"] = mods
                        fields["modules"] = fmt.Sprintf("%d", len(mods))
                }
                if yuiRe.MatchString(text) {
                        fields["report_headers"] = "YUI PWDFILE0 / PKDFILE0 / CRYPTED0 (AV-fix padded)"
                }
                rep.ConfigNotes = "stub source: report header constants, module id table, szDomainList if present"
                fmt.Printf("[Pony] identified stub source; fields=%d\n", len(fields))
        }
        rep.Config["fields"] = fields
        return rep.EmitChecked()
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
