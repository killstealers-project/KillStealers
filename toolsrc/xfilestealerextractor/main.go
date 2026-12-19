// XfilestealerExtractor — KillStealers family extractor for the XFile
// Stealer kit (SmartAssembly HouseOfCards builder, embedded 'stub'
// resource archetype).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [XFileStealer] progress lines;
//      XFileStealer_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/xfile-stealer):
// the corpus is builder-only. XFILES_builder.exe (SmartAssembly-protected
// with HouseOfCards anti-tamper — .text virtualized into crafted
// .PPSPSPP sections with zero raw-size decoy headers) embeds the victim
// stub as a managed resource named 'stub' (GetManifestResourceStream +
// AssemblyResolve), decrypts it via the SmartAssembly-encrypted code path
// (AesCryptoServiceProvider refs) and patches it with the buyer config
// (dnlib bundled). The stub itself is NOT shipped in the corpus, and the
// builder's metadata root is HouseOfCards-corrupted (the stream directory
// does not parse statically), so config fields are not statically
// recoverable — the extractor documents the vector and recovers the stub
// blob only when it is stored in the clear.
//
// Identification anchors (per anchors.json): 'XFILES_builder' strings
// (w3, unique), .PPSPSPP section pair (w2, HouseOfCards marker),
// SmartAssembly.* namespaces (w1 generic packer), BadHwid/SerialUnknown +
// serial-number message (w1 — shared with the lunar-stealer licensor
// lineage, never sufficient alone).
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "bytes"
        "fmt"
        "os"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "XFileStealer"
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[XFileStealer] usage: xfilestealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[XFileStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {   // NOTE: T() safety — verify the #~ stream is long enough for its row
        // count block before parsing, so a HouseOfCards-corrupted table stream
        // degrades gracefully instead of panicking inside the kit.
        checkTSafe := func(meta *grabberkit.CLIMeta) bool {
                raw, ok := meta.Stream("#~")
                if !ok || len(raw) < 24 {
                        return false
                }
                valid := uint64(raw[8]) | uint64(raw[9])<<8 | uint64(raw[10])<<16 | uint64(raw[11])<<24 |
                        uint64(raw[12])<<32 | uint64(raw[13])<<40 | uint64(raw[14])<<48 | uint64(raw[15])<<56
                n := 0
                for i := 0; i < 45; i++ {
                        if valid&(1<<uint(i)) != 0 {
                                n++
                        }
                }
                return len(raw) >= 24+4*n
        }
        _ = checkTSafe
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[XFileStealer] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
                fmt.Println("[XFileStealer] not a PE file; nothing to do")
                return rep.EmitChecked()
        }
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[XFileStealer] %v\n", err)
                return rep.EmitChecked()
        }

        // --- identification markers ---
        xfb := bytes.Contains(data, []byte("XFILES_builder"))
        ppsp := 0
        var secNames []string
        for _, s := range pe.Sections {
                secNames = append(secNames, s.Name)
                if s.Name == ".PPSPSPP" {
                        ppsp++
                }
        }
        sa := bytes.Contains(data, []byte("SmartAssembly.HouseOfCards")) ||
                bytes.Contains(data, []byte("SmartAssembly.Delegates")) ||
                bytes.Contains(data, []byte("SmartAssembly.Attributes"))
        lic := bytes.Contains(data, []byte("BadHwid")) && bytes.Contains(data, []byte("SerialUnknown"))
        serialMsg := strings.Contains(string(data), "This code requires valid serial number to run")
        fmt.Printf("[XFileStealer] xfiles_builder=%v ppspspp_sections=%d smartassembly=%v licensing_template=%v\n",
                xfb, ppsp, sa, lic)

        // Identification gate: the unique builder identity, or the
        // HouseOfCards section pair combined with SmartAssembly/licensing
        // markers. Shared-lineage licensing markers alone never identify.
        if !xfb && !(ppsp >= 2 && (sa || lic)) && !(ppsp >= 1 && sa && lic) {
                fmt.Println("[XFileStealer] no XFile markers; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        rep.Variant = "builder"

        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "builder",
                Detail: "XFile Stealer builder (HWID/licensed forum software; Guna.UI2 + dnlib bundled)",
        })
        if ppsp > 0 {
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "packer",
                        Detail: fmt.Sprintf("SmartAssembly HouseOfCards anti-tamper (%d .PPSPSPP sections: %s)",
                                ppsp, strings.Join(secNames, ",")),
                })
        }
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "AES (AesCryptoServiceProvider) — SmartAssembly-encrypted stub decryptor",
                Notes:  "no key material statically recoverable; stub resource payload encrypted by the protected code path",
        })
        if lic || serialMsg {
                rep.ConfigNotes = "licensing template (BadHwid/SerialUnknown/serial message) shared with the lunar-stealer licensor lineage"
        }

        // --- attempt the managed-resource vector ---
        if pe.IsDotNet() {
                meta, merr := grabberkit.CLIMetadata(pe)
                if merr != nil {
                        fmt.Printf("[XFileStealer] .NET metadata unusable (%v) — HouseOfCards-corrupted root; stub recovery needs deprotection\n", merr)
                        rep.ConfigNotes = "builder-only corpus vector: stub embedded as managed resource 'stub' (GetManifestResourceStream), decrypted via SmartAssembly-encrypted code path; metadata root HouseOfCards-corrupted so the resource table is not statically readable (de4dot-class deprotection needed)"
                        return rep.EmitChecked()
                }
                fmt.Printf("[XFileStealer] metadata streams: %d\n", len(meta.Streams))
                if !tStreamSafe(meta) {
                        fmt.Println("[XFileStealer] #~ stream truncated below its row-count block (HouseOfCards corruption); skipping resource table walk")
                        rep.ConfigNotes = "metadata root parses but the #~ table stream is truncated (HouseOfCards corruption); stub resource table not statically reachable"
                } else if t, terr := meta.T(); terr == nil {
                        foundStub := false
                        for _, r := range t.ManifestResources() {
                                fmt.Printf("[XFileStealer] manifest resource: name=%q off=%d impl=%#x\n", r.Name, r.Offset, r.Impl)
                                if r.Impl&0x3 != 0 {
                                        continue // assembly-scoped
                                }
                                if r.Name == "stub" || strings.Contains(strings.ToLower(r.Name), "stub") {
                                        foundStub = true
                                        blob := t.ManagedResourceBlob(pe, r.Name)
                                        if blob == nil {
                                                rep.ConfigNotes = "stub resource named present in the manifest table but bytes not recoverable (HouseOfCards section decoys)"
                                                continue
                                        }
                                        fmt.Printf("[XFileStealer] stub resource blob: %d bytes\n", len(blob))
                                        rep.Config["stub_resource"] = map[string]any{
                                                "name": r.Name, "size": len(blob),
                                                "encrypted": !isMZBlob(blob),
                                        }
                                        if isMZBlob(blob) {
                                                // stub stored in the clear: analyze its .NET config
                                                rep.Components = append(rep.Components, grabberkit.Comp{
                                                        Type:   "stub",
                                                        Detail: "embedded stub resource (unencrypted PE) recovered from the builder",
                                                })
                                                analyzeEmbeddedStub(rep, blob)
                                        } else {
                                                rep.ConfigNotes = "stub resource payload encrypted (AES/SmartAssembly path); static recovery requires deprotection"
                                        }
                                }
                        }
                        if !foundStub {
                                // HouseOfCards-mangled builders keep the 'stub' resource name
                                // in #Strings while the manifest table row is stripped.
                                stubName := false
                                for _, s := range meta.StringsHeapAll() {
                                        if s == "stub" {
                                                stubName = true
                                                break
                                        }
                                }
                                if stubName {
                                        fmt.Println("[XFileStealer] resource name 'stub' present in #Strings but no standalone manifest row (HouseOfCards-stripped)")
                                        rep.Config["stub_resource"] = map[string]any{
                                                "name": "stub", "encrypted": true,
                                                "note": "resource name in #Strings; manifest resource table stripped by HouseOfCards — payload not statically reachable",
                                        }
                                        if rep.ConfigNotes == "" {
                                                rep.ConfigNotes = "stub resource name present in #Strings; HouseOfCards strips the manifest table row so the payload is not statically reachable (de4dot-class deprotection needed)"
                                        }
                                }
                        }
                } else {
                        fmt.Printf("[XFileStealer] table stream parse failed (%v)\n", terr)
                        rep.ConfigNotes = "metadata root parses but the #~ table stream does not (HouseOfCards corruption); stub recovery needs deprotection"
                }
        } else {
                rep.ConfigNotes = "native (or HouseOfCards-mangled) PE; builder identification only — stub resource vector not statically reachable"
        }

        // No plaintext operator IOCs exist in a SmartAssembly-protected builder:
        // the analysis (§7) documents zero live IOCs for this family's corpus.
        fmt.Printf("[XFileStealer] identified=true variant=%s\n", rep.Variant)
        return rep.EmitChecked()
}

// analyzeEmbeddedStub handles a stub resource recovered in the clear:
// scan its #US heap for webhook/token-shaped operator values.
func analyzeEmbeddedStub(rep *grabberkit.Report, blob []byte) {
        pe2, err := grabberkit.NewPEFile(blob)
        if err != nil {
                rep.ConfigNotes = "embedded stub blob is not a parseable PE"
                return
        }
        if !pe2.IsDotNet() {
                return
        }
        meta, err := grabberkit.CLIMetadata(pe2)
        if err != nil {
                return
        }
        us, ok := meta.Stream("#US")
        if !ok {
                return
        }
        fields := map[string]string{}
        for _, s := range grabberkit.DualWalkUS(us) {
                v := s.Text
                switch {
                case grabberkit.IsTelegramToken(v):
                        fields["telegram_bot_token"] = v
                        rep.AddIoc(v)
                case grabberkit.IsTelegramChatID(v):
                        fields["telegram_chat_id"] = v
                        rep.AddIoc(v)
                case grabberkit.IsDiscordWebhook(v):
                        fields["discord_webhook"] = v
                        rep.AddIoc(v)
                case grabberkit.IsHTTPURL(v):
                        fields["c2_or_webhook"] = v
                        rep.AddIoc(v)
                case strings.HasPrefix(v, "%") && len(v) <= 24 && !strings.ContainsAny(v, " \t"):
                        name := strings.ToLower(strings.Trim(v, "%"))
                        fields[name] = v
                case strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") && len(v) <= 24 && !strings.ContainsAny(v, " \t"):
                        name := strings.ToLower(strings.Trim(v, "[]"))
                        fields[name] = v
                }
        }
        if len(fields) > 0 {
                rep.Config["fields"] = fields
                if rep.Variant == "builder" {
                        rep.Variant = "builder_with_stub"
                }
        }
}

func isMZBlob(b []byte) bool {
        return len(b) > 0x40 && b[0] == 'M' && b[1] == 'Z'
}

// tStreamSafe reports whether the #~ stream is long enough for its row-count
// block, guarding the table parse against HouseOfCards-corrupted streams.
func tStreamSafe(meta *grabberkit.CLIMeta) bool {
        raw, ok := meta.Stream("#~")
        if !ok || len(raw) < 24 {
                return false
        }
        var valid uint64
        for i := 0; i < 8; i++ {
                valid |= uint64(raw[8+i]) << (8 * uint(i))
        }
        n := 0
        for i := 0; i < 45; i++ {
                if valid&(1<<uint(i)) != 0 {
                        n++
                }
        }
        return len(raw) >= 24+4*n
}
