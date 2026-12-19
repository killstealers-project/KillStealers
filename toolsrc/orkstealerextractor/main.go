// OrkStealerExtractor — KillStealers family extractor for the ORK
// "OffensiveWare Remote Keylogger" password-stealer/keylogger kit
// (Delphi/Lazarus FPC builder + Synapse SMTP reporting).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [OrkStealer] progress lines;
//      OrkStealer_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/ork-stealer):
// the kit has NO compiled-in stub config — the Lazarus GUI builder takes the
// operator's SMTP account/delivery e-mail/intervals in its UI and injects
// them into a stub that is DOWNLOADED REMOTELY at build time as stub1.dat
// from http://offensivereports.xyz/ork/stub.php (stub not in corpus; its
// on-disk config storage is unknown). What a real sample carries statically:
//
//      builder:  vendor C2 URLs (initAuth.php / install.zip / stub.php /
//                xls.php / doc.php / left.php?key=), refud.me AV-check,
//                report@offensiveware.com, "stub1.dat" install name, Synapse
//                X-mailer, multipart upload boundary, "Stub must be an
//                executable" validation string.
//      remover:  "ORK Routines successfully removed" / "ORK Remover".
//      templates: xlsx/docx/SpreadsheetML report templates shipped as fake
//                DLLs, marked with the %%HAXX%% placeholder.
//      license:  userinfo.dat = ASCII license key + CRLF (34 chars).
//
// Identification anchors (anchors.json): w3 "ORK - OffensiveWare Remote
// Keylogger" and "offensivereports.xyz/ork/" (either alone identifies per
// analysis §8); w2 "stub1.dat" / "Ancalog cant connect to server" /
// "%%HAXX%%" / "report@offensiveware.com"; ORK-branded remover strings.
// Generic Lazarus/Synapse runtime strings are never used for family
// identification.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "fmt"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "OrkStealer"
)

type anchor struct {
        val    string
        weight int
        desc   string
}

// Identification anchors from work/analysis/ork-stealer/anchors.json.
var anchors = []anchor{
        {"ORK - OffensiveWare Remote Keylogger", 3, "vendor brand title string"},
        {"offensivereports.xyz/ork/", 3, "vendor C2 infra prefix"},
        {"stub1.dat", 2, "installed stub filename"},
        {"Ancalog cant connect to server", 2, "typo'd unique auth error"},
        {"%%HAXX%%", 2, "report template placeholder marker"},
        {"report@offensiveware.com", 2, "vendor default report account"},
        {"ORK Routines successfully removed", 1, "remover success string"},
        {"ORK Remover", 1, "remover component title"},
}

var (
        urlRe     = regexp.MustCompile(`https?://[A-Za-z0-9_./?=&%:-]+`)
        emailRe   = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
        licKeyRe  = regexp.MustCompile(`^L78FO3FECR98EF2404E6K237A7X10B33A\r?\n?$`)
        licShape  = regexp.MustCompile(`^[A-Z0-9]{32,40}\r?\n?$`)
        vendorDom = []string{"offensivereports.xyz", "offensiveware.com", "refud.me"}
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[OrkStealer] usage: orkstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[OrkStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[OrkStealer] analyzing %s (%d bytes)\n", path, len(data))

        isPE := len(data) > 2 && data[0] == 'M' && data[1] == 'Z'
        if isPE {
                return handlePE(data, rep)
        }
        return handleArtifact(data, rep)
}

// ------------------------------------------------------------- scoring ----

func scoreAnchors(data []byte) (int, []string) {
        score := 0
        var hits []string
        for _, a := range anchors {
                if grabberkit.FindASCII(data, a.val) != nil {
                        hits = append(hits, a.val)
                        score += a.weight
                }
        }
        return score, hits
}

func hasW3(hits []string) bool {
        for _, a := range anchors {
                if a.weight == 3 {
                        for _, h := range hits {
                                if h == a.val {
                                        return true
                                }
                        }
                }
        }
        return false
}

// ------------------------------------------------------------------ PE ----

func handlePE(data []byte, rep *grabberkit.Report) error {
        score, hits := scoreAnchors(data)
        if !hasW3(hits) && len(hits) < 2 {
                if len(hits) > 0 {
                        fmt.Printf("[OrkStealer] only weak markers (%s); below the anchor gate; not identified\n", strings.Join(hits, ","))
                } else {
                        fmt.Println("[OrkStealer] no ORK anchors in PE; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[OrkStealer] identified via %s (score %d)\n", strings.Join(hits, ", "), score)

        strs := grabberkit.ASCIIStrings(data, 5)
        fields := map[string]string{}
        isRemover := contains(hits, "ORK Routines successfully removed") || contains(hits, "ORK Remover")
        if !isRemover {
                fields["report_channel"] = "SMTP e-mail (Synapse TSMTPSend; SSL/TLS via OpenSSL)"
        }

        switch {
        case isRemover:
                rep.Variant = "remover"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "remover",
                        Detail: "ORK Remover / UninstallORK.exe ('ORK Routines successfully removed')"})
                rep.ConfigNotes = "ORK remover component: uninstalls the ORK stub; no operator config in this artifact"
        case contains(hits, "ORK - OffensiveWare Remote Keylogger") ||
                strings.Contains(string(data), "Stub must be an executable"):
                rep.Variant = "builder"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "builder",
                        Detail: "ORK Lazarus GUI builder (auths to vendor, downloads stub1.dat from offensivereports.xyz/ork/stub.php, injects SMTP config, icon-changer, ships OOXML report templates as fake DLLs)"})
                rep.ConfigNotes = "builder artifact: operator config (SMTP account, delivery e-mail, intervals) is UI-entered and injected into the remotely downloaded stub — not stored in this binary; stub-side storage unknown (stub absent from corpus)"
        default:
                rep.Variant = "stub_or_builder"
                rep.ConfigNotes = "identified ORK PE without builder strings — treated as possible shipped stub; config storage in stubs is unknown per analysis"
        }

        // Vendor URLs + IOCs.
        urls := uniqueMatches(urlRe, strs)
        vendor := filterVendor(urls)
        for _, u := range vendor {
                rep.AddIoc(u)
                switch {
                case strings.Contains(u, "initAuth.php"):
                        fields["auth_url"] = u
                case strings.Contains(u, "stub.php"):
                        fields["stub_download_url"] = u
                case strings.Contains(u, "install.zip"):
                        fields["install_url"] = u
                case strings.Contains(u, "xls.php"):
                        fields["report_template_url"] = u
                case strings.Contains(u, "doc.php"):
                        fields["report_template_url_2"] = u
                case strings.Contains(u, "left.php"):
                        fields["log_upload_url"] = u
                case strings.Contains(u, "refud.me"):
                        fields["av_check_url"] = u
                case strings.Contains(u, "offensiveware.com"):
                        fields["vendor_site"] = u
                }
        }
        if contains(hits, "stub1.dat") {
                fields["stub_install_name"] = "stub1.dat"
        }

        // E-mails (default report account + any operator values in strings).
        for _, e := range uniqueMatches(emailRe, strs) {
                if e == "report@offensiveware.com" {
                        fields["default_report_account"] = e
                        rep.AddIoc(e)
                        continue
                }
                if strings.Contains(e, "offensiveware") || strings.Contains(e, "offensivereports") {
                        rep.AddIoc(e)
                }
        }

        // Transport / toolkit constants.
        for _, s := range strs {
                if strings.Contains(s, "X-mailer: Synapse") {
                        fields["mailer_header"] = s
                }
                if strings.HasPrefix(s, "----WebKitFormBoundary") {
                        fields["multipart_boundary"] = s
                }
        }
        if len(fields) > 0 {
                rep.Config["fields"] = fields
        }
        fmt.Printf("[OrkStealer] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// ------------------------------------------------------- non-PE artifacts --

func handleArtifact(data []byte, rep *grabberkit.Report) error {
        text := strings.TrimSpace(string(data))

        // license key artifact: userinfo.dat = 34-char ASCII key + CRLF.
        if licKeyRe.MatchString(string(data)) {
                rep.Identified = true
                rep.Variant = "license_key_artifact"
                fields := map[string]string{"license_key": strings.TrimSpace(text)}
                rep.Config["fields"] = fields
                rep.AddIoc(strings.TrimSpace(text))
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "license",
                        Detail: "ORK userinfo.dat license key (the shipped kit key L78FO3FECR98EF2404E6K237A7X10B33A)"})
                rep.ConfigNotes = "license artifact matches the shipped kit key documented in the analysis (byte-verified)"
                fmt.Println("[OrkStealer] identified license key artifact (shipped kit key)")
                return rep.EmitChecked()
        }

        score, hits := scoreAnchors(data)
        if contains(hits, "%%HAXX%%") {
                // report-template artifact (fg.dll marker file, ss.dll/exp.dll XML templates)
                rep.Identified = true
                rep.Variant = "report_template"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "template",
                        Detail: "ORK report template (fake DLL; %%HAXX%% placeholder marker)"})
                rep.ConfigNotes = "report template artifact: %%HAXX%% placeholder marker; the builder substitutes captured data into the xlsx/docx/SpreadsheetML templates"
                fmt.Printf("[OrkStealer] identified report template via %%HAXX%% marker (score %d)\n", score)
                return rep.EmitChecked()
        }
        if licShape.MatchString(string(data)) {
                fmt.Println("[OrkStealer] license-key-shaped ASCII file, but not the shipped ORK key; not identified (no family marker)")
                return rep.EmitChecked()
        }
        if len(hits) > 0 {
                fmt.Printf("[OrkStealer] only weak markers (%s); below the anchor gate; not identified\n", strings.Join(hits, ","))
        } else {
                fmt.Println("[OrkStealer] no ORK anchors; not this family")
        }
        return rep.EmitChecked()
}

// -------------------------------------------------------------- helpers ----

func uniqueMatches(re *regexp.Regexp, strs []string) []string {
        seen := map[string]bool{}
        var out []string
        for _, s := range strs {
                for _, m := range re.FindAllString(s, -1) {
                        if !seen[m] {
                                seen[m] = true
                                out = append(out, m)
                        }
                }
        }
        return out
}

func filterVendor(urls []string) []string {
        var out []string
        for _, u := range urls {
                for _, d := range vendorDom {
                        if strings.Contains(u, d) {
                                out = append(out, u)
                                break
                        }
                }
        }
        return out
}

func contains(ss []string, v string) bool {
        for _, s := range ss {
                if s == v {
                        return true
                }
        }
        return false
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
