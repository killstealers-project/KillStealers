// KudetaExtractor — KillStealers family extractor for the Kudeta Token
// Grabber ("K.T.G | Kudeta Token Grabber" by The Kudeta), a
// NightfallGT-lineage CodeDom builder that compiles fresh stubs from an
// embedded C# source template.
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [Kudeta] progress lines;
//      Kudeta_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from work/analysis/kudeta + work/analysis/
// kudeta-token-grabber — ONE extractor covers both reports):
//
//      builder: no stored config; the stub C# source template lives in the
//      managed resource "stringSource" (entry name in #Strings) and its
//      %INSERT_WEBHOOK% / %CODE_BLOCK_1% / %CODE_BLOCK_2% placeholders are
//      visible as UTF-16 #US literals of the builder plus raw ASCII inside
//      the embedded source (namespace GrabberBuilderCODE, footer "made by
//      NightfallGT | github.com/NightfallGT").
//
//      built stub: CodeDom-compiled console exe; the webhook becomes a
//      plaintext ldstr in the stub #US heap; persistence (if enabled) shows
//      as the HKCU Run value literal "Discord Token Grabber"; the
//      GrabberBuilderCODE namespace token survives into the stub #Strings.
//
// No crypto anywhere in the family (verified absence in both reports).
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
        familyLabel = "Kudeta"
)

// Family-specific markers (anchors: GrabberBuilderCODE = weight-3 family
// token; %INSERT_WEBHOOK% alone is shared NightfallGT-lineage, never used
// as the sole identifier).
const (
        nsToken    = "GrabberBuilderCODE" // stub namespace, in #Strings of builds
        phWebhook  = "%INSERT_WEBHOOK%"
        phBlock1   = "%CODE_BLOCK_1%"
        phBlock2   = "%CODE_BLOCK_2%"
        titleWide  = "K.T.G | Kudeta Token Grabber"
        compilingW = "Compiling Tokengrabber.."
        resName    = "stringSource" // managed resource holding the stub source
        footerASCII = "made by NightfallGT | github.com/NightfallGT"
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[Kudeta] usage: kudetaextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[Kudeta] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[Kudeta] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
                fmt.Println("[Kudeta] not a PE file; nothing to do")
                return rep.EmitChecked()
        }
        pe, err := grabberkit.NewPEFile(data)
        if err != nil || !pe.IsDotNet() {
                fmt.Println("[Kudeta] not a .NET assembly; not this family")
                return rep.EmitChecked()
        }
        meta, err := grabberkit.CLIMetadata(pe)
        if err != nil {
                fmt.Printf("[Kudeta] %v\n", err)
                return rep.EmitChecked()
        }
        us, ok := meta.Stream("#US")
        if !ok {
                fmt.Println("[Kudeta] no #US heap; not this family")
                return rep.EmitChecked()
        }
        strs := grabberkit.DualWalkUS(us)
        hasUS := func(sub string) bool {
                for _, s := range strs {
                        if strings.Contains(s.Text, sub) {
                                return true
                        }
                }
                return false
        }
        hasASCII := func(sub string) bool { return strings.Contains(string(data), sub) }

        // Identification gate. Builder: K.T.G title / Compiling label /
        // placeholder pair. Built stub: GrabberBuilderCODE namespace token.
        builder := hasUS(titleWide) || hasUS(compilingW) ||
                (hasUS(phWebhook) && (hasUS(phBlock1) || hasUS(phBlock2)))
        stubBuild := meta.StringsHeapSubstring(nsToken) ||
                (!builder && hasASCII(nsToken) && hasUS(phWebhook))
        if !builder && !stubBuild {
                fmt.Println("[Kudeta] no Kudeta markers (K.T.G / GrabberBuilderCODE / template placeholders); not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[Kudeta] #US heap: %d user strings\n", len(strs))

        fields := map[string]string{}
        switch {
        case builder:
                rep.Variant = "builder"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "builder", Detail: "K.T.G | Kudeta Token Grabber (MetroFramework GUI, The Kudeta)"},
                        grabberkit.Comp{Type: "stub_template", Detail: "CodeDom source template in managed resource 'stringSource'"})
                if hasUS(phWebhook) {
                        fields["webhook"] = phWebhook
                }
                if hasUS(phBlock1) {
                        fields["startup_block"] = phBlock1 // -> "StartUp();" when enabled
                }
                if hasUS(phBlock2) {
                        fields["fakeerror_block"] = phBlock2 // -> MessageBox thread when enabled
                }
                if meta.StringsHeapSubstring(resName) {
                        rep.Components = append(rep.Components, grabberkit.Comp{Type: "resource",
                                Detail: "managed resource 'stringSource' = embedded stub C# source"})
                }
                if hasASCII(footerASCII) {
                        rep.Components = append(rep.Components, grabberkit.Comp{Type: "attribution",
                                Detail: footerASCII + " (public NightfallGT lineage)"})
                }
                rep.ConfigNotes = "builder: webhook/fake-error/startup are runtime UI inputs; stub template ships with %INSERT_WEBHOOK%/%CODE_BLOCK% placeholders (no live webhook in the shipped builder)"
        default:
                rep.Variant = "built_sample"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "stub", Detail: "CodeDom-compiled Kudeta token grabber (namespace GrabberBuilderCODE)"})
        }

        // Stub leg (and harmless for the builder): harvest the webhook literal
        // and persistence marker from the #US heap.
        for _, s := range strs {
                if grabberkit.IsDiscordWebhook(s.Text) {
                        if fields["webhook"] == "" || rep.Variant == "built_sample" {
                                fields["webhook"] = s.Text
                        }
                        rep.AddIoc(s.Text)
                }
                if s.Text == "Discord Token Grabber" ||
                        strings.Contains(s.Text, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`) {
                        fields["startup_enabled"] = "true"
                        rep.Components = append(rep.Components, grabberkit.Comp{Type: "persistence",
                                Detail: "HKCU\\...\\Run value 'Discord Token Grabber'"})
                }
        }
        if hasASCII("https://ip4.seeip.org") {
                rep.Components = append(rep.Components, grabberkit.Comp{Type: "behavior",
                        Detail: "IP service https://ip4.seeip.org"})
        }
        if rep.Variant == "built_sample" {
                if _, ok := fields["webhook"]; !ok {
                        rep.ConfigNotes = "built stub: no webhook literal matched the discord webhook pattern in #US"
                } else {
                        rep.ConfigNotes = "built stub: webhook plaintext ldstr recovered from the #US heap (new Webhook(\"...\"))"
                }
        }
        rep.Config["fields"] = fields
        fmt.Printf("[Kudeta] identified=true variant=%s webhook=%t\n", rep.Variant, fields["webhook"] != "")
        return rep.EmitChecked()
}
