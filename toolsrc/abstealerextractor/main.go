// AbStealerExtractor — KillStealers family extractor for the Ab-Stealer kit
// ("AbBuild v.1.0", VB.NET, KingDomSc).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [AbStealer] progress lines;
//      AbStealer_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/abstealer):
// the whole stub config is ONE string literal — the gate base URL — stored
// as an ldstr in the stub's #US heap and assigned to the static field Host
// (stsfld 0x0400000C, field name in #Strings). The shipped template carries
// the placeholder "HHHH" at #US offset 1; the AbBuild builder loads the
// embedded stub template (managed resource WindowsApplication710, a
// serialized byte[] inside AbBuilder.Resources.resources), replaces the
// "HHHH" ldstr operand with the operator gate URL via Mono.Cecil
// (ConditionalCompareObjectEqual(operand, "HHHH", False) -> set_Operand(url),
// verified from the builder IL) and writes the built stub. The stub then
// concatenates Host + "POST.php?online" (beacon) and
// Host + "POST.php?passwordenter" (password exfil).
//
// Inputs handled:
//  1. a victim stub PE (.NET): identified by the family-unique #US anchors
//     ("POST.php?online", "POST.php?passwordenter") and the
//     WindowsApplication710 namespace; the gate URL is extracted from the
//     #US heap (placeholder "HHHH" => unbuilt template).
//  2. the AbBuild builder PE (.NET): identified via the builder anchors
//     ("KingDomSc", "Ab Builder v.1.0", "AbBuilder.Resources.resources");
//     the embedded stub template is carved from the file (MZ scan +
//     section-table bound), parsed, and its gate slot reported.
//
// No crypto in the kit (DPAPI/NSS/base64 are standard); no keyed config.
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "bytes"
        "encoding/binary"
        "fmt"
        "os"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "AbStealer"
        gatePH      = "HHHH" // stub gate-URL placeholder (w1 marker, never identifies alone)
)

// Stub-side anchors (#US literals of every built stub).
var stubAnchors = []string{
        "POST.php?online",         // w3, unique corpus-wide
        "POST.php?passwordenter",  // w2
}

// Builder-side anchors (#US / .resources of AbBuild v.1.0).
var builderAnchors = []string{
        "KingDomSc",                          // w3 author signature
        "Ab Builder v.1.0",                    // w2 builder form title
        "AbBuilder.Resources.resources",      // w2 managed resource name
}

// Known fixed stub literals (never the gate).
var fixedLiterals = map[string]bool{
        "POST.php?online":           true,
        "POST.php?passwordenter":    true,
        "http://ip-api.com/json":    true,
}

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[AbStealer] usage: abstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[AbStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[AbStealer] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
                fmt.Println("[AbStealer] not a PE file; nothing to do")
                return rep.EmitChecked()
        }
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[AbStealer] %v\n", err)
                return rep.EmitChecked()
        }
        if !pe.IsDotNet() {
                fmt.Println("[AbStealer] not a .NET assembly; not this family")
                return rep.EmitChecked()
        }
        meta, err := grabberkit.CLIMetadata(pe)
        if err != nil {
                fmt.Printf("[AbStealer] %v\n", err)
                return rep.EmitChecked()
        }

        var usStrs []grabberkit.USString
        if us, ok := meta.Stream("#US"); ok {
                usStrs = grabberkit.DualWalkUS(us)
        }

        // ------------------------------------------------------ identification --
        // Branch selection uses the sample's OWN metadata (#US literals);
        // raw byte finds only corroborate (a builder embeds the stub bytes,
        // so raw-wide stub anchors inside a builder must not flip it into
        // the stub branch). Builder anchors win the tie.
        var stubHits, builderHits []string
        for _, a := range stubAnchors {
                if usContains(usStrs, a) {
                        stubHits = append(stubHits, a)
                }
        }
        for _, a := range builderAnchors {
                if usContains(usStrs, a) || len(grabberkit.FindASCII(data, a)) > 0 {
                        builderHits = append(builderHits, a)
                }
        }
        if len(stubHits) == 0 && len(builderHits) == 0 {
                // Degraded metadata (packed/tampered heaps): raw anchors still
                // identify; the embedded stub bytes of a builder show up here
                // too, but then the builder anchors above would have matched.
                for _, a := range stubAnchors {
                        if len(grabberkit.FindWide(data, a)) > 0 {
                                stubHits = append(stubHits, a)
                        }
                }
                for _, a := range builderAnchors {
                        if len(grabberkit.FindWide(data, a)) > 0 {
                                builderHits = append(builderHits, a)
                        }
                }
        }
        if len(stubHits) == 0 && len(builderHits) == 0 {
                // WindowsApplication710 alone (namespace + resource name) is a w2
                // corroborator present in both stub and builder.
                if meta.StringsHeapSubstring("WindowsApplication710") {
                        fmt.Println("[AbStealer] only the WindowsApplication710 namespace marker present (weak, w2 corroboration without a gate endpoint); not identified")
                } else {
                        fmt.Println("[AbStealer] no Ab-Stealer markers; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true

        switch {
        case len(builderHits) > 0:
                fmt.Printf("[AbStealer] identified builder via %s\n", strings.Join(builderHits, ","))
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type: "builder", Version: "1.0.0", Detail: "AbBuild v.1.0 (KingDomSc) — Mono.Cecil ldstr patcher"})
                rep.ConfigNotes = "builder input: the stub template is embedded as the WindowsApplication710 byte[] resource; gate slot carved from the embedded stub below"
                carveStubTemplate(data, rep)
        default:
                fmt.Printf("[AbStealer] identified stub via %s\n", strings.Join(stubHits, ","))
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type: "stub", Detail: "Ab-Stealer victim stub (WindowsApplication710, VB.NET VS2013)"})
                extractGate(usStrs, rep)
        }
        return rep.EmitChecked()
}

// extractGate picks the gate URL out of the stub #US heap: the ldstr that
// feeds stsfld Host — practically the string that is the placeholder "HHHH"
// (unbuilt template) or an http(s)://.../ URL with trailing slash.
func extractGate(us []grabberkit.USString, rep *grabberkit.Report) {
        fields := map[string]string{}
        gate := ""
        for _, s := range us {
                t := s.Text
                if fixedLiterals[t] {
                        continue
                }
                if t == gatePH {
                        gate = t
                        break
                }
                if strings.HasSuffix(t, "/") && (grabberkit.IsHTTPURL(t) || strings.Contains(t, "://")) &&
                        !strings.Contains(t, "ip-api.com") && !strings.Contains(t, "fontawesome") {
                        gate = t
                        break
                }
        }
        if gate == "" {
                // fall back: any http URL not in the fixed set
                for _, s := range us {
                        if !fixedLiterals[s.Text] && grabberkit.IsHTTPURL(s.Text) && !strings.Contains(s.Text, "ip-api.com") {
                                gate = s.Text
                                break
                        }
                }
        }
        if gate != "" {
                fields["gate_url"] = gate
                if gate == gatePH {
                        rep.Variant = "unbuilt_stub"
                        rep.ConfigNotes = "unbuilt template: gate placeholder 'HHHH' intact in the #US heap (builder replaces the ldstr operand with the operator gate URL)"
                } else {
                        rep.Variant = "built_sample"
                        rep.ConfigNotes = "gate URL recovered from the #US Host slot; stub concatenates POST.php?online / POST.php?passwordenter"
                        rep.AddIoc(gate)
                }
        } else {
                rep.Variant = "unknown"
                rep.ConfigNotes = "gate slot not found in the #US heap"
        }
        if v := usExact(us, "http://ip-api.com/json"); v != "" {
                fields["geoip_api"] = v
        }
        rep.Config["fields"] = fields
        fmt.Printf("[AbStealer] gate_url=%q\n", gate)
}

// carveStubTemplate finds the embedded stub PE(s) in the builder file, keeps
// the one that carries the Ab-Stealer markers, and reports its gate slot.
func carveStubTemplate(data []byte, rep *grabberkit.Report) {
        for _, cand := range findEmbeddedPEs(data) {
                cpe, err := grabberkit.NewPEFile(cand)
                if err != nil || !cpe.IsDotNet() {
                        continue
                }
                cmeta, err := grabberkit.CLIMetadata(cpe)
                if err != nil {
                        continue
                }
                var cus []grabberkit.USString
                if us, ok := cmeta.Stream("#US"); ok {
                        cus = grabberkit.DualWalkUS(us)
                }
                if !usContains(cus, "POST.php?online") {
                        continue
                }
                fmt.Printf("[AbStealer] carved embedded stub template: %d bytes (sha256 %s)\n",
                        len(cand), grabberkit.SHA256HexOf(cand))
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type: "stub", Detail: "embedded WindowsApplication710 stub template carved from the builder resources"})
                rep.Artifacts = append(rep.Artifacts, grabberkit.Artifact{
                        Kind: "stub_template", Detail: fmt.Sprintf("%d bytes, sha256 %s", len(cand), grabberkit.SHA256HexOf(cand))})
                sub := grabberkit.NewReport(familyLabel, "template", "", cand)
                extractGate(cus, sub)
                if f, ok := sub.Config["fields"].(map[string]string); ok {
                        rep.Config["stub_template_fields"] = f
                }
                if sub.Variant != "" {
                        rep.Variant = sub.Variant
                }
                return
        }
        fmt.Println("[AbStealer] no embedded Ab-Stealer stub template found in the builder resources")
        rep.ConfigNotes = "builder identified; embedded stub template not found"
}

// findEmbeddedPEs scans for MZ/PE images at non-zero offsets and bounds each
// by its own section table (raw end of the last section).
func findEmbeddedPEs(data []byte) [][]byte {
        var out [][]byte
        off := 1
        for off+0x40 < len(data) {
                j := bytes.Index(data[off:], []byte("MZ"))
                if j < 0 {
                        break
                }
                p := off + j
                blob := boundPE(data, p)
                if blob != nil {
                        out = append(out, blob)
                        off = p + len(blob)
                } else {
                        off = p + 2
                }
        }
        return out
}

// boundPE returns the PE image at absolute offset p bounded by its section
// table, or nil when the headers do not parse.
func boundPE(data []byte, p int) []byte {
        if p+0x40 > len(data) {
                return nil
        }
        lfanew := int(binary.LittleEndian.Uint32(data[p+0x3c:]))
        if lfanew < 0x40 || p+lfanew+24 > len(data) ||
                string(data[p+lfanew:p+lfanew+4]) != "PE\x00\x00" {
                return nil
        }
        numSec := int(binary.LittleEndian.Uint16(data[p+lfanew+6:]))
        optSize := int(binary.LittleEndian.Uint16(data[p+lfanew+20:]))
        secOff := p + lfanew + 24 + optSize
        endRel := lfanew + 24 + optSize // file-relative bound within the embedded image
        for i := 0; i < numSec; i++ {
                so := secOff + i*40
                if so+40 > len(data) {
                        return nil
                }
                rawPtr := int(binary.LittleEndian.Uint32(data[so+20:]))
                rawSize := int(binary.LittleEndian.Uint32(data[so+16:]))
                if rawPtr > 0 && rawPtr+rawSize > endRel {
                        endRel = rawPtr + rawSize
                }
        }
        if endRel < 0x400 || p+endRel > len(data) {
                return nil
        }
        return data[p : p+endRel]
}

// ------------------------------------------------------------- helpers --

func usContains(us []grabberkit.USString, sub string) bool {
        for _, s := range us {
                if strings.Contains(s.Text, sub) {
                        return true
                }
        }
        return false
}

func usExact(us []grabberkit.USString, v string) string {
        for _, s := range us {
                if s.Text == v {
                        return v
                }
        }
        return ""
}
