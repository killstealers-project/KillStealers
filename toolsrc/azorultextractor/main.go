// AzorultExtractor — KillStealers family extractor for the Azorult 3.3
// kit generation shipped by the cracked skales007/XakFor.Net copy (native
// stub + obfuscated .NET builder + PHP gate/panel).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [Azorult] progress lines;
//      Azorult_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/azorult):
//  - Builder (obfuscated .NET, no #US heap): carries the cracked-copy
//    identity strings only ("Azorult 3.3 Cracked skales007 [XakFor.Net]",
//    "Azorult_3._3_Cracked_skales007__XakFor.Net_.Properties"); no static
//    config is recoverable without deobfuscation (out of scope).
//  - Stub: NOT present in the corpus. Publicly the native stub stores the
//    panel URL + XOR key at fixed .data offsets — an ASSUMPTION per the
//    analysis (not verifiable here); stub-side extraction is therefore not
//    implemented, only documented.
//  - Panel (AU331 PHP): gate index.php implements CB_XORm (rolling XOR,
//    key = chr(03).chr(85).chr(174) = 03 55 ae, max 512 KB) and the GetWork
//    protocol: work response = "<c>" + base64(config_text) + "</c>" + the
//    bin.bin module blob, CB_XORm-encrypted; work request POST body
//    decrypts to key(3B) + urlencoded machine id. config_text = 10 +/- flag
//    chars (PHP GetWork order: isDouble, isSavedPasswords, isBrowserData,
//    isWallets, isSkype, isTelegram, isSteam, isScreenshot, isDelete,
//    isBrowserHistory) + CRLF, then F(name,path,mask,maxsize,subfolders,
//    shortcuts,exceptions) / L(link,hide,tags) / I(ip:country) TAB lines.
//    Panel module flags live in panel/config.json.
//
// Inputs handled: the builder PE (identification), the panel PHP sources and
// config.json (identification + extraction), and captured stub<->panel wire
// bodies (CB_XORm-decoded machine id / work config).
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "encoding/base64"
        "fmt"
        "os"
        "regexp"
        "strconv"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "Azorult"
)

// cbKey is the documented CB_XORm transport key chr(03).chr(85).chr(174)
// (verified in AU331/index.php:355; a protocol constant, not a secret).
var cbKey = []byte{0x03, 0x55, 0xAE}

// Builder-side cracked-copy anchors (w3, corpus-unique).
var builderAnchors = []string{
        "Azorult 3.3 Cracked skales007 [XakFor.Net]",
        "Azorult_3._3_Cracked_skales007__XakFor.Net_.Properties",
}

// flagOrder is the config_text flag order emitted by GetWork (index.php).
var flagOrder = []string{
        "isDouble", "isSavedPasswords", "isBrowserData", "isWallets", "isSkype",
        "isTelegram", "isSteam", "isScreenshot", "isDelete", "isBrowserHistory",
}

var (
        chrRe     = regexp.MustCompile(`chr\((\d+)\)\.chr\((\d+)\)\.chr\((\d+)\)`)
        defineRe  = regexp.MustCompile(`define\('([A-Z_]+)',\s*['"]([^'"]*)['"]\)`)
        pctRe     = regexp.MustCompile(`%([0-9A-Fa-f]{2})`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[Azorult] usage: azorultextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[Azorult] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[Azorult] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                return handleBuilderPE(data, rep)
        }
        if handlePanelText(data, rep) {
                return rep.EmitChecked()
        }
        if handleWireData(data, rep) {
                return rep.EmitChecked()
        }
        fmt.Println("[Azorult] not an Azorult builder/panel/wire artifact; nothing to do")
        return rep.EmitChecked()
}

// ------------------------------------------------------- builder PE path --

func handleBuilderPE(data []byte, rep *grabberkit.Report) error {
        var hits []string
        for _, a := range builderAnchors {
                if len(grabberkit.FindASCII(data, a)) > 0 || len(grabberkit.FindWide(data, a)) > 0 {
                        hits = append(hits, a)
                }
        }
        if len(hits) == 0 {
                if pe, err := grabberkit.NewPEFile(data); err == nil && pe.IsDotNet() {
                        if meta, err := grabberkit.CLIMetadata(pe); err == nil &&
                                meta.StringsHeapSubstring("Azorult") {
                                fmt.Println("[Azorult] .NET assembly with generic 'Azorult' strings but no cracked-copy anchor; not identified (generic name alone is not family-unique)")
                                return rep.EmitChecked()
                        }
                }
                fmt.Println("[Azorult] PE file without Azorult anchors; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[Azorult] identified cracked builder via %s\n", strings.Join(hits, " + "))
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type: "builder", Version: "3.3 cracked",
                Detail: "Azorult 3.3 Cracked (skales007 / XakFor.Net) builder — ConfuserEx-class obfuscated .NET, no #US heap"})
        rep.ConfigNotes = "builder input: strings-only identification; the obfuscated builder body yields no static config. The native stub is absent from the corpus; the publicly documented stub-side vector (panel URL + XOR key at fixed .data offsets) is an unverified assumption per the analysis and is not implemented."
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "CB_XORm rolling XOR transport (stub<->panel)",
                KeyHex: fmt.Sprintf("%x", cbKey),
                Notes:  "key chr(03).chr(85).chr(174) from the panel gate; report upload POST body = CB_XORm(report); work request body decrypts to key(3B)+urlencoded machine id",
        })
        fmt.Printf("[Azorult] identified=true variant=builder_cracked (no static config)\n")
        return rep.EmitChecked()
}

// ------------------------------------------------------ panel text path --

func handlePanelText(data []byte, rep *grabberkit.Report) bool {
        // Text gate: panel sources/configs have no NUL bytes in their head
        // (binary artifacts fall through to the wire-data path).
        head := data
        if len(head) > 4096 {
                head = head[:4096]
        }
        if len(data) < 8 || nulAt(head) {
                return false
        }
        txt := string(data)
        if !strings.Contains(txt, "<?php") && !strings.HasPrefix(strings.TrimSpace(txt), "{") &&
                !strings.Contains(txt, "CB_XORm") && !strings.Contains(txt, "PANELVERSION") {
                return false
        }
        cbx := strings.Contains(txt, "CB_XORm")
        ver := strings.Contains(txt, "PANELVERSION")
        db := strings.Contains(txt, "azorult")
        getwork := strings.Contains(txt, "GetWork") || strings.Contains(txt, "bin.bin")
        mail := strings.Contains(txt, "%mail%")
        score := 0
        for _, hit := range []bool{cbx, ver, db} {
                if hit {
                        score += 2
                }
        }
        for _, hit := range []bool{getwork, mail} {
                if hit {
                        score++
                }
        }
        // config.json panel module flags
        flagHits := 0
        for _, f := range flagOrder {
                if strings.Contains(txt, `"`+f+`"`) {
                        flagHits++
                }
        }
        if flagHits >= 6 {
                score += 3
        }
        if score < 3 {
                if score > 0 {
                        fmt.Printf("[Azorult] weak Azorult panel signals (score %d < 3); not identified\n", score)
                }
                return false
        }
        rep.Identified = true
        fmt.Printf("[Azorult] identified panel artifact (CB_XORm=%v PANELVERSION=%v db=%v GetWork=%v flags=%d/10)\n",
                cbx, ver, db, getwork, flagHits)

        fields := map[string]string{}
        if m := chrRe.FindStringSubmatch(txt); m != nil {
                b := make([]byte, 3)
                for i := 0; i < 3; i++ {
                        v, _ := strconv.Atoi(m[i+1])
                        b[i] = byte(v)
                }
                fields["xor_key"] = fmt.Sprintf("%x", b)
                if b[0] == cbKey[0] && b[1] == cbKey[1] && b[2] == cbKey[2] {
                        fields["xor_key_ok"] = "matches the documented 03 55 ae transport key"
                }
        }
        for _, m := range defineRe.FindAllStringSubmatch(txt, -1) {
                name, val := m[1], m[2]
                switch name {
                case "DB_HOST":
                        fields["db_host"] = val
                case "DB_USER":
                        fields["db_user"] = val
                case "DB_NAME":
                        fields["db_name"] = val
                case "ADMIN_PWD":
                        fields["admin_pwd"] = val
                case "PANELVERSION":
                        fields["panel_version"] = val
                }
        }
        // config.json module flags
        flags := map[string]string{}
        for _, f := range flagOrder {
                if v := jsonBool(txt, f); v != "" {
                        flags[f] = v
                }
        }
        rep.Config["fields"] = fields
        if len(flags) > 0 {
                rep.Config["module_flags"] = flags
        }
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type: "panel", Version: "3.3.1",
                Detail: "Azorult 3.3 PHP gate/panel (AU331): index.php gate + admin UI"})
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "CB_XORm rolling XOR (max 512KB) — stub<->panel transport",
                KeyHex: fmt.Sprintf("%x", cbKey),
                Notes:  "work response = '<c>'+base64(config_text)+'</c>'+bin.bin module, CB_XORm-encrypted; report POST = CB_XORm(report)",
        })
        if _, ok := fields["panel_version"]; ok {
                rep.Variant = "panel_" + fields["panel_version"]
        } else {
                rep.Variant = "panel_config"
        }
        fmt.Printf("[Azorult] identified=true variant=%s fields=%d flags=%d\n", rep.Variant, len(fields), len(flags))
        return true
}

// ------------------------------------------------------ wire data path --

// handleWireData decodes captured stub<->panel bodies: a CB_XORm work
// request (decrypts to key + urlencoded machine id) or a work response
// containing "<c>base64(config_text)</c>" (+ bin.bin module).
func handleWireData(data []byte, rep *grabberkit.Report) bool {
        if len(data) < 8 {
                return false
        }
        dec := grabberkit.XORKey(data, cbKey)
        // work request: decrypted body starts with the key bytes
        if len(dec) >= 3 && dec[0] == cbKey[0] && dec[1] == cbKey[1] && dec[2] == cbKey[2] {
                mid := urldecode(string(dec[3:]))
                if grabberkit.IsMostlyPrintable([]byte(mid)) {
                        rep.Identified = true
                        rep.Variant = "captured_work_request"
                        rep.Config["fields"] = map[string]string{"machine_id": mid}
                        rep.ConfigNotes = "CB_XORm-decoded work request body: key(3B) + urlencoded machine id (index.php protocol)"
                        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                                Scheme: "CB_XORm rolling XOR", KeyHex: fmt.Sprintf("%x", cbKey)})
                        fmt.Printf("[Azorult] decoded work request: machine_id=%q\n", mid)
                        fmt.Println("[Azorult] identified=true variant=captured_work_request")
                        return true
                }
        }
        // work response: "<c>base64(config_text)</c>" possibly followed by bin.bin
        cand := [][]byte{dec, data}
        for _, buf := range cand {
                i, j := strings.Index(string(buf), "<c>"), strings.Index(string(buf), "</c>")
                if i < 0 || j <= i+3 {
                        continue
                }
                b64 := strings.TrimSpace(string(buf[i+3 : j]))
                cfgText, err := base64.StdEncoding.DecodeString(b64)
                if err != nil || len(cfgText) == 0 {
                        continue
                }
                rep.Identified = true
                rep.Variant = "captured_work_response"
                parseWorkConfig(string(cfgText), rep, len(buf)-j-4)
                return true
        }
        return false
}

// parseWorkConfig parses the GetWork config_text: 10 +/- flag chars + CRLF,
// then F/L/I TAB-separated lines (analysis §3 / index.php GetWork).
func parseWorkConfig(cfg string, rep *grabberkit.Report, moduleLen int) {
        fields := map[string]string{}
        lines := strings.Split(cfg, "\r\n")
        var flags map[string]string
        var files, loader []map[string]string
        ipCountry := ""
        if len(lines) > 0 && len(lines[0]) == 10 && isFlagLine(lines[0]) {
                flags = map[string]string{}
                for i, c := range lines[0] {
                        if i < len(flagOrder) {
                                if c == '+' {
                                        flags[flagOrder[i]] = "true"
                                } else {
                                        flags[flagOrder[i]] = "false"
                                }
                        }
                }
        }
        for _, ln := range lines[1:] {
                parts := strings.Split(ln, "\t")
                switch {
                case strings.HasPrefix(ln, "F\t") && len(parts) >= 7:
                        files = append(files, map[string]string{
                                "name": parts[1], "path": parts[2], "mask": parts[3],
                                "maxsize": parts[4], "subfolders": parts[5], "shortcuts": parts[6],
                        })
                case strings.HasPrefix(ln, "L\t") && len(parts) >= 3:
                        loader = append(loader, map[string]string{
                                "link": parts[1], "hide": parts[2],
                        })
                case strings.HasPrefix(ln, "I\t") && len(parts) >= 2:
                        ipCountry = parts[1]
                        fields["ip_country"] = ipCountry
                }
        }
        if len(files) > 0 {
                rep.Config["file_grabber"] = files
        }
        if len(loader) > 0 {
                rep.Config["loader"] = loader
                for _, l := range loader {
                        if grabberkit.IsHTTPURL(l["link"]) {
                                rep.AddIoc(l["link"])
                        }
                }
        }
        if flags != nil {
                rep.Config["module_flags"] = flags
        }
        if moduleLen > 0 {
                fields["bin_module_bytes"] = strconv.Itoa(moduleLen)
        }
        rep.Config["fields"] = fields
        rep.ConfigNotes = "CB_XORm-decoded GetWork response: '<c>'+base64(config_text)+'</c>'+bin.bin module; 10 +/- flags (PHP GetWork order) + F/L/I TAB lines"
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "CB_XORm rolling XOR", KeyHex: fmt.Sprintf("%x", cbKey)})
        if ipCountry != "" {
                rep.AddIoc("victim-ip:" + ipCountry)
        }
        fmt.Printf("[Azorult] decoded work response: flags=%d files=%d loader=%d\n",
                len(flags), len(files), len(loader))
        fmt.Println("[Azorult] identified=true variant=captured_work_response")
}

// ------------------------------------------------------------- helpers --

func isFlagLine(s string) bool {
        for _, c := range s {
                if c != '+' && c != '-' {
                        return false
                }
        }
        return true
}

func urldecode(s string) string {
        return pctRe.ReplaceAllStringFunc(s, func(m string) string {
                v, err := strconv.ParseUint(m[1:], 16, 8)
                if err != nil {
                        return m
                }
                return string(rune(v))
        })
}

func jsonBool(txt, key string) string {
        for _, m := range regexp.MustCompile(`"` + key + `"\s*:\s*(true|false)`).FindAllStringSubmatch(txt, -1) {
                return m[1]
        }
        return ""
}

func nulAt(b []byte) bool {
        for _, c := range b {
                if c == 0 {
                        return true
                }
        }
        return false
}

