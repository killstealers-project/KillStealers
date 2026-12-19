// BlackStealerExtractor — KillStealers family extractor for the Black
// Stealer v2.3 "Dark Edition" kit (VB.NET, Black.Hacker / Dev-Point scene).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [BlackStealer] progress lines;
//      BlackStealer_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/black-stealer):
// the stub's config is 18 bracketed placeholder ldstr literals in the #US
// heap, in canonical order (verified on the shipped template):
//
//      [Host] [User] [Password] [Encryption Password] [ToolName] [USB] [P2P]
//      [Folders] [Shared] [Cmd] [FireWall] [Startup] [UAC] [BSOD] [HideAfterRun]
//      [Sleep] [ErrorMsg] [Kill No-IP]
//
// The builder loads stub.exe, patches every placeholder ldstr with the
// operator value via Mono.Cecil (order preserved) and writes Stealer.exe.
// In a built sample the first 18 #US entries are therefore the config values
// in the same canonical order (fields: host, ftp_user, ftp_password,
// encryption_password, tool_name, usb, p2p, folders, shared, cmd, firewall,
// startup, uac, bsod, hiderun, sleep, errormsg, kill_noip); entries still
// equal to "[Xxx]" mark unpatched template slots. Exfiltration is FTP to
// ftp://<host>/BlackStealer/Black Stealer - <toolname>.txt.
//
// Identification anchors: the wide banner
// "Black Stealer v2.3 [ Dark Edition ]" (w3, in every built stub as the log
// header) or the w2 group ("BlackStealer/Black Stealer - " FTP path,
// "[Kill No-IP]", DUC30/DUC20); the builder-only mixed-script Gen alphabet
// (συγχαρητήρια…专家称恢复…) marks the builder input.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "fmt"
        "os"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "BlackStealer"
)

// canTokens / canFields are the canonical 18-slot config (analysis §3).
var canTokens = []string{
        "[Host]", "[User]", "[Password]", "[Encryption Password]", "[ToolName]",
        "[USB]", "[P2P]", "[Folders]", "[Shared]", "[Cmd]", "[FireWall]",
        "[Startup]", "[UAC]", "[BSOD]", "[HideAfterRun]", "[Sleep]",
        "[ErrorMsg]", "[Kill No-IP]",
}
var canFields = []string{
        "host", "ftp_user", "ftp_password", "encryption_password", "tool_name",
        "usb", "p2p", "folders", "shared", "cmd", "firewall", "startup", "uac",
        "bsod", "hiderun", "sleep", "errormsg", "kill_noip",
}

const (
        banner    = "Black Stealer v2.3 [ Dark Edition ]"
        ftpPath   = "BlackStealer/Black Stealer - "
        genGreek  = "συγχαρητήρια"   // builder Gen-alphabet anchor (w3, builder-only)
        genCJK    = "专家称恢复繁体字代价太大" // builder Gen-alphabet anchor (w3, builder-only)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[BlackStealer] usage: blackstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[BlackStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[BlackStealer] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
                fmt.Println("[BlackStealer] not a PE file; nothing to do")
                return rep.EmitChecked()
        }
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[BlackStealer] %v\n", err)
                return rep.EmitChecked()
        }
        if !pe.IsDotNet() {
                fmt.Println("[BlackStealer] not a .NET assembly; not this family")
                return rep.EmitChecked()
        }
        meta, err := grabberkit.CLIMetadata(pe)
        if err != nil {
                fmt.Printf("[BlackStealer] %v\n", err)
                return rep.EmitChecked()
        }

        var usStrs []grabberkit.USString
        if us, ok := meta.Stream("#US"); ok {
                usStrs = grabberkit.DualWalkUS(us)
        }

        // ------------------------------------------------------ identification --
        hasBanner := usContains(usStrs, banner) || len(grabberkit.FindWide(data, banner)) > 0
        hasFTP := usContains(usStrs, ftpPath) || len(grabberkit.FindWide(data, ftpPath)) > 0
        hasNoIP := usContains(usStrs, "[Kill No-IP]") || len(grabberkit.FindWide(data, "[Kill No-IP]")) > 0
        hasDUC := (usContains(usStrs, "DUC30") || len(grabberkit.FindWide(data, "DUC30")) > 0) &&
                (usContains(usStrs, "DUC20") || len(grabberkit.FindWide(data, "DUC20")) > 0)
        isBuilder := strings.Contains(string(data), genGreek) ||
                len(grabberkit.FindWide(data, genGreek)) > 0 || len(grabberkit.FindWide(data, genCJK)) > 0

        strong := hasBanner
        group := 0
        for _, b := range []bool{hasFTP, hasNoIP, hasDUC} {
                if b {
                        group++
                }
        }
        if !strong && group < 2 {
                fmt.Println("[BlackStealer] no Black Stealer anchors; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[BlackStealer] identified (banner=%v ftp=%v killnoip=%v DUC=%v builder=%v)\n",
                hasBanner, hasFTP, hasNoIP, hasDUC, isBuilder)

        // --------------------------------------------------------- extraction --
        fields := map[string]string{}
        tokensIntact := 0
        base := findTokenRun(usStrs)
        if base >= 0 {
                for k := 0; k < 18 && base+k < len(usStrs); k++ {
                        v := usStrs[base+k].Text
                        fields[canFields[k]] = v
                        if v == canTokens[k] {
                                tokensIntact++
                        }
                }
        } else if !isBuilder && len(usStrs) >= 18 {
                // built sample: the 18 config slots lead the #US heap in canonical
                // order (the builder preserves the ldstr slot order)
                for k := 0; k < 18; k++ {
                        fields[canFields[k]] = usStrs[k].Text
                }
        }
        switch {
        case tokensIntact == 18:
                rep.Variant = "unbuilt_template"
                rep.ConfigNotes = "unpatched template: all 18 bracketed placeholders intact in the #US heap (builder patches them via Mono.Cecil and writes Stealer.exe)"
        case tokensIntact > 0:
                rep.Variant = "partially_built"
                rep.ConfigNotes = fmt.Sprintf("partially patched: %d of 18 placeholder slots still carry '[Xxx]' literals", tokensIntact)
        case isBuilder:
                rep.Variant = "builder"
                rep.ConfigNotes = "builder input: operator values live only in built stubs; the bracketed literals present in this #US heap are the builder's Cecil comparison constants"
        default:
                if len(fields) > 0 {
                        rep.Variant = "built_sample"
                        rep.ConfigNotes = "built sample: first 18 #US slots mapped positionally onto the canonical Black Stealer field order (analysis §5)"
                }
        }
        // FTP exfil target + fixed literals.
        if tool, ok := fields["tool_name"]; ok && tool != "" && tool != "[ToolName]" {
                if h, ok2 := fields["host"]; ok2 && h != "" && h != "[Host]" {
                        fields["exfil_path"] = "ftp://" + h + "/" + "BlackStealer/Black Stealer - " + tool + ".txt"
                }
        }
        if usContains(usStrs, "http://checkip.dyndns.org/") {
                fields["ip_check"] = "http://checkip.dyndns.org/"
        }
        if len(fields) > 0 {
                rep.Config["fields"] = fields
        }
        if tokensIntact == 18 {
                rep.Config["placeholder_fields"] = canTokens
        }
        comp := "stub"
        detail := "Black Stealer v2.3 Dark Edition VB.NET stub (Black.Hacker, Dev-Point)"
        if isBuilder {
                comp = "builder"
                detail = "Black Stealer [ Dark Edition ] builder (Mono.Cecil placeholder patcher, Gen alphabet) — the 18 bracketed literals are its Cecil comparison constants"
        }
        rep.Components = append(rep.Components, grabberkit.Comp{Type: comp, Detail: detail})
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "3DES (TripleDESCryptoServiceProvider) with MD5(EncryptionPassword) key — INFERRED from the standard VB.NET idiom",
                KDF:    "key = MD5(ASCII(encryption_password)) -> 16-byte 3DES key; input base64",
                Notes:  "crypto identifiers verified in stub metadata; no ciphertext exists in the corpus template so mode/IV/padding stay unverified (analysis §4)",
        }, grabberkit.CryptoInfo{
                Scheme: "FTP exfiltration",
                Notes:  "LIST/MKD/STOR to ftp://<host>/BlackStealer/Black Stealer - <name>.txt; ip-check via checkip.dyndns.org; fake-error constant 0x0000022",
        })
        // IOCs: operator FTP host in built samples.
        if h, ok := fields["host"]; ok && h != "" && h != "[Host]" {
                rep.AddIoc("ftp://" + h)
        }
        fmt.Printf("[BlackStealer] identified=true variant=%s fields=%d intact_placeholders=%d\n",
                rep.Variant, len(fields), tokensIntact)
        return rep.EmitChecked()
}

// findTokenRun locates the canonical 18-token placeholder run in the #US
// heap (tolerates a couple of leading literals); -1 when absent.
func findTokenRun(us []grabberkit.USString) int {
        for i, s := range us {
                if s.Text != canTokens[0] {
                        continue
                }
                ok := true
                for k := 1; k < 18; k++ {
                        if i+k >= len(us) || us[i+k].Text != canTokens[k] {
                                ok = false
                                break
                        }
                }
                if ok {
                        return i
                }
        }
        return -1
}

func usContains(us []grabberkit.USString, sub string) bool {
        for _, s := range us {
                if strings.Contains(s.Text, sub) {
                        return true
                }
        }
        return false
}
