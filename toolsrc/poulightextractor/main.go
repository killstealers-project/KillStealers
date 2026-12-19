// PoulightStealerExtractor — KillStealers family extractor for the
// Poulight Stealer kit (Russian .NET stealer; .resources String0 gate-URL
// slot archetype).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = working
// sample path; stdout = [Poulight] progress lines; Poulight_extractor_
// output.json written to the CWD and announced with KSEXTRACT:JSONFILE:
// <path>; exit 0 = ran to completion (even when the sample is not this
// family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/poulight):
// the operator gate URL is the .NET resource string 'String0' of class
// Poullight.Properties.Resources (double-L namespace — persistent kit
// misspelling), inside the 'Poullight.Properties.Resources.resources'
// blob the builder injects into the stub via Mono.Cecil at build time.
// Additional resource-config entries: 'cpp' (Chrome module) and 'SteamCfg'
// (Steam module). The kit's stub.bin ships WITHOUT the .resources blob
// (CLR Resources RVA=0) — the slot is present but unfilled (IL chain
// verified: get_ResourceManager -> GetString("String0") -> WebClient.
// UploadValues; POST param 'zipx'=<base64 zip>; response checked == literal
// 'good'). Gate writes logs/<ip>_<d-m-Y>_<h-i>.zip. No crypto on config.
//
// Identification uses family-specific anchors per anchors.json only:
// weight-3 'Poullight.Properties.Resources' (wide), 'EntryLoader'
// namespace token (#Strings) and 'ishi_pidor' (Russian authorship method
// name); weight-2 'Program has been crashed' (wide) and 'pll_test' (wide).
// 'zipx' alone (rar.exe/amnesia noise) and 'D877F783D5D3EF8C' (generic
// tdata magic) are supporting only. The LZMA-packed builder (WindowsFormsApp6/
// DataField markers) carries no family-unique anchor and is reported as
// not-this-family with an explanatory note.
//
// Static byte-level parsing only; the sample is never executed.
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
        familyLabel = "Poulight"
)

// family-specific anchors (anchors.json).
var (
        anchorResources = "Poullight.Properties.Resources" // w3 wide (double-L namespace)
        anchorLoader    = "EntryLoader"                    // w3 #Strings namespace token
        anchorIshiPidor = "ishi_pidor"                     // w3 Russian authorship marker
        anchorCrashed   = "Program has been crashed"       // w2 wide FailFast msg
        anchorPLLTest   = "pll_test"                       // w2 wide leftover
        // supporting-only: shared/noisy
        anchorZipx  = "zipx"              // rar.exe noise alone
        anchorTdata = "D877F783D5D3EF8C" // generic tdata magic
        // gate.php server-side signature (w2 unique)
        gateSig = []string{`$_POST["zipx"]`, "base64_decode", "logs/"}
        // LZMA-packed builder hints (NOT family-unique — never identify)
        builderHints = []string{"WindowsFormsApp6", "DataField"}
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[Poulight] usage: poulightextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[Poulight] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[Poulight] analyzing %s (%d bytes)\n", path, len(data))

        // ---- gate.php branch: server-side signature ----
        if isGatePHP(data) {
                rep.Identified = true
                fmt.Println("[Poulight] identified via gate.php server-side signature (POST zipx + base64_decode + logs/)")
                return gateBranch(rep, data)
        }

        // ---- identification gate: family-specific anchors ----
        var found []string
        if hitAny(data, anchorResources) {
                found = append(found, anchorResources)
        }
        if bytes.Contains(data, []byte(anchorLoader)) {
                found = append(found, anchorLoader)
        }
        if bytes.Contains(data, []byte(anchorIshiPidor)) {
                found = append(found, anchorIshiPidor)
        }
        if hitAny(data, anchorCrashed) {
                found = append(found, anchorCrashed)
        }
        if hitAny(data, anchorPLLTest) {
                found = append(found, anchorPLLTest)
        }
        var support []string
        if hitAny(data, anchorZipx) {
                support = append(support, anchorZipx+" (noisy alone)")
        }
        if hitAny(data, anchorTdata) {
                support = append(support, anchorTdata+" (generic tdata)")
        }
        if len(found) == 0 {
                var hints []string
                for _, h := range builderHints {
                        if bytes.Contains(data, []byte(h)) {
                                hints = append(hints, h)
                        }
                }
                msg := fmt.Sprintf("no family anchors (support=%v); not this family", support)
                if len(hints) == len(builderHints) {
                        msg += " — possibly the LZMA-packed Poulight builder (WindowsFormsApp6/DataField) but no family-unique anchor is statically present"
                }
                fmt.Printf("[Poulight] %s\n", msg)
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[Poulight] identified via anchors: %v (support: %v)\n", found, support)
        return stubBranch(rep, data, found, support)
}

// stubBranch extracts the String0/cpp/SteamCfg resource config from a
// .NET PE (shipped build) or reports the unfilled slot (kit stub).
func stubBranch(rep *grabberkit.Report, data []byte, found, support []string) error {
        fields := map[string]string{}
        gateURL := ""

        if len(data) > 1 && data[0] == 'M' && data[1] == 'Z' {
                if pe, perr := grabberkit.NewPEFile(data); perr == nil && pe.IsDotNet() {
                        if meta, merr := grabberkit.CLIMetadata(pe); merr == nil {
                                if pe.DataDirs[14].RVA != 0 && meta.ResSize > 0 {
                                        if off, ok := pe.RVAToOff(meta.ResRVA); ok {
                                                end := off + int(meta.ResSize)
                                                if end > len(data) {
                                                        end = len(data)
                                                }
                                                walkHeap := func() {
                                                        p := off
                                                        for p+4 <= end {
                                                                ln := int(binary.LittleEndian.Uint32(data[p:]))
                                                                if ln < 0 || p+4+ln > end {
                                                                        break
                                                                }
                                                                blob := data[p+4 : p+4+ln]
                                                                if len(blob) >= 4 && binary.LittleEndian.Uint32(blob[0:]) == 0xBEEFCACE {
                                                                        if entries, ok := parseResourcesV2(blob); ok {
                                                                                fmt.Printf("[Poulight] .resources blob: %d entries\n", len(entries))
                                                                                for _, e := range entries {
                                                                                        fields[e.Name] = e.Value
                                                                                }
                                                                        }
                                                                }
                                                                p += 4 + ln
                                                        }
                                                }
                                                walkHeap()
                                        }
                                }
                        }
                }
        }
        gateURL = fields["String0"]

        // kit stub (no .resources) — the documented unfilled slot + IL chain
        if len(fields) == 0 {
                if hitAny(data, "String0") && hitAny(data, anchorZipx) {
                        fields["String0"] = "" // slot present, unfilled in the kit stub
                }
        }

        switch {
        case gateURL != "":
                rep.Variant = "built_sample"
                fields["gate_url"] = gateURL
                rep.AddIoc(gateURL)
                rep.ConfigNotes = "built sample: gate URL recovered from the injected Poullight.Properties.Resources .resources entry String0"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "stub", Detail: "shipped Poulight build (Mono.Cecil resource-injected); POST zipx=<base64 zip> to gate, response checked == 'good'"})
        default:
                rep.Variant = "kit_stub"
                rep.ConfigNotes = "kit stub ships WITHOUT the .resources blob (CLR Resources RVA=0): the String0 gate-URL slot is present but unfilled — the builder injects Poullight.Properties.Resources.resources (String0/cpp/SteamCfg) at build time"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "stub", Detail: "Poulight kit stub — modules EGChromeC/BTC*/Pidgin/clipper/NordVPN/DFiles/DesktopImg/DS/FZ/TG/WebCam + embedded BouncyCastle AES-GCM (EntryLoader.EntryPoint Main)"},
                        grabberkit.Comp{Type: "gate-protocol", Detail: "POST <gate> zipx=<urlencoded base64 zip>; gate writes logs/<ip>_<d-m-Y>_<h-i>.zip and echoes 'good'"})
        }
        rep.Config["fields"] = fields
        rep.Config["anchor_hits"] = found
        if len(support) > 0 {
                rep.Notes = "supporting markers: " + strings.Join(support, "; ")
        }
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "none on config (plaintext resource string)",
                Notes:  "victim-data side: BouncyCastle AES-GCM + DPAPI (Chromium v80+), DES/3DES NordVPN config decrypt; no kit key material",
        })

        fmt.Printf("[Poulight] identified=true variant=%s fields=%d gateURL=%v\n", rep.Variant, len(fields), gateURL != "")
        return rep.EmitChecked()
}

func gateBranch(rep *grabberkit.Report, data []byte) error {
        rep.Variant = "gate"
        rep.Components = append(rep.Components,
                grabberkit.Comp{Type: "gate", Detail: "gate.php — writes logs/<ip>_<d-m-Y>_<h-i>.zip from POST 'zipx' (base64 zip), echoes 'good' on success"})
        rep.ConfigNotes = "server-side gate artifact: receives the stub's zipx upload; no stub config present"
        rep.Config["fields"] = map[string]string{"protocol": "POST zipx=<urlencoded base64 zip>", "response": "good", "log_path": "logs/<ip>_<d-m-Y>_<h-i>.zip"}
        fmt.Printf("[Poulight] identified=true variant=gate\n")
        return rep.EmitChecked()
}

func isGatePHP(data []byte) bool {
        for _, s := range gateSig {
                if !bytes.Contains(data, []byte(s)) {
                        return false
                }
        }
        return true
}

type resEntry struct {
        Name  string
        Value string
}

// parseResourcesV2 decodes the v2 .NET .resources layout (same format as
// the NullPoint template blob):
//
//      [magic BEEFCACE][u32][u32][7bit+ASCII readerType][7bit+ASCII setType]
//      [u32 version][u32 numResources][u32 numTypes]
//      "PADPADP" padding, [hashes: numRes*u32][name offsets: numRes*u32]
//      [u32 dataSectionOffset] names: [7bit byteLen][UTF-16 name][u32 dataOffset]
//      data section entries: [7bit typeCode][7bit byteLen][bytes] (typeCode 1 = string)
func parseResourcesV2(blob []byte) ([]resEntry, bool) {
        if len(blob) < 16 || binary.LittleEndian.Uint32(blob[0:]) != 0xBEEFCACE {
                return nil, false
        }
        padIdx := bytes.Index(blob, []byte("PADPADP"))
        if padIdx < 20 {
                return nil, false
        }
        numRes := int(binary.LittleEndian.Uint32(blob[padIdx-8:]))
        if numRes < 1 || numRes > 4096 {
                return nil, false
        }
        p := padIdx + 7 // hash table (skipped)
        p += numRes * 4 // hashes
        p += numRes * 4 // name offsets
        if p+4 > len(blob) {
                return nil, false
        }
        dataOff := int(binary.LittleEndian.Uint32(blob[p:]))
        p += 4
        if dataOff <= 0 || dataOff >= len(blob) {
                return nil, false
        }
        var out []resEntry
        for i := 0; i < numRes && p < len(blob); i++ {
                ln, hdr := read7bit(blob[p:])
                if ln <= 0 || p+hdr+ln > len(blob) {
                        return out, len(out) > 0
                }
                name := decodeUTF16(blob[p+hdr : p+hdr+ln])
                q := p + hdr + ln
                if q+4 > len(blob) {
                        return out, len(out) > 0
                }
                doff := int(binary.LittleEndian.Uint32(blob[q:]))
                p = q + 4
                v := ""
                if vOff := dataOff + doff; vOff < len(blob) {
                        tc, h1 := read7bit(blob[vOff:])
                        if tc == 1 && vOff+h1 < len(blob) {
                                vln, h2 := read7bit(blob[vOff+h1:])
                                if vln >= 0 && vOff+h1+h2+vln <= len(blob) {
                                        v = string(blob[vOff+h1+h2 : vOff+h1+h2+vln])
                                }
                        }
                }
                out = append(out, resEntry{Name: name, Value: v})
        }
        return out, true
}

func read7bit(b []byte) (int, int) {
        v, n := 0, 0
        for n < len(b) && n < 5 {
                c := b[n]
                n++
                v |= int(c&0x7F) << uint(7*(n-1))
                if c&0x80 == 0 {
                        break
                }
        }
        return v, n
}

func decodeUTF16(b []byte) string {
        var sb strings.Builder
        for i := 0; i+1 < len(b); i += 2 {
                r := rune(binary.LittleEndian.Uint16(b[i:]))
                if r != 0 {
                        sb.WriteRune(r)
                }
        }
        return sb.String()
}

func hitAny(data []byte, s string) bool {
        return bytes.Contains(data, []byte(s)) || len(grabberkit.FindWide(data, s)) > 0
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
