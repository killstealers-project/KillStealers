// purelogsextractor - static config/IOC extractor for the PureLogs Stealer
// kit (multi-format dropper family; C#/.NET payload in an AES-resource stub,
// distributed as js / bat / ps1 / msi / exe carriers).
//
// It reverses the kit's storage layers 100% statically:
//   - EXE  : the .NET AES-resource stub - CLR triage, corrupted-metadata-
//     tolerant #US scan (per-build key candidates + split-string injection
//     markers), managed-resource carve+hash, standard-derivation AES probe;
//   - BAT  : the cmd hex-chunk carrier - stage-2 discovery, env-var XOR
//     chain, SHA256 self-integrity gate, the verified 4-pass payload
//     cascade (rolling-XOR / RC4 variant / ROR+subtract / .NET Random
//     substitution), gzip stage-4 and the ::CodeNotion:: stage-5 module;
//   - PS1  : "PS Secure Loader v2" AES-CBC chain -> Base64+XOR stage-2 ->
//     in-memory loader DLL (MACHINEE.WHORE.LAUNCHER) + payload PE + hollowing
//     host;
//   - MSI  : OLE compound with CJK-mangled table names + corrupted MSCF
//     cabinet carrying AppModule (expand.exe-tolerant);
//   - JS   : decoy-comment obfuscator + giant JSON line + ActiveXObject +
//     expand.exe extraction idiom.
//
// Nothing is ever executed, interpreted or emulated. Stdlib-only Go,
// standalone module per the repo's EXTRACTOR_SPEC contract
// (KSEXTRACT:JSONFILE: + PureLogsStealer_extractor_output.json).
package main

import (
        "bytes"
        "compress/gzip"
        "encoding/json"
        "flag"
        "fmt"
        "io"
        "os"
        "regexp"
        "strings"
)

const version = "1.0.0"

// ---------------------------------------------------------------- types ---

type IOC struct {
        Kind  string `json:"kind"`
        Value string `json:"value"`
        At    string `json:"at"`
        Note  string `json:"note,omitempty"`
}

type Finding struct {
        Component string `json:"component"`
        Evidence  []string `json:"evidence,omitempty"`
        Detail    string `json:"detail,omitempty"`
        Note      string `json:"note,omitempty"`
        IOCs      []IOC  `json:"iocs,omitempty"`
}

type Report struct {
        Family      string    `json:"family"`
        Identified  bool      `json:"identified"`
        ToolVersion string    `json:"tool_version"`
        Sample      string    `json:"sample"`
        SHA256      string    `json:"sha256"`
        Size        int64     `json:"size"`
        Format      string    `json:"format"`
        PE          *peInfo   `json:"pe,omitempty"`
        BAT         *batChain `json:"bat_chain,omitempty"`
        PS1         *ps1Chain `json:"ps1_chain,omitempty"`
        MSI         *msiInventory `json:"msi_inventory,omitempty"`
        JS          *jsInventory `json:"js_inventory,omitempty"`
        Components  []Finding `json:"components,omitempty"`
        Limitations []string  `json:"limitations,omitempty"`
}

// ---------------------------------------------------------------- init ----

var A = map[string][]byte{}

func init() {
        for name, hx := range anchorHex {
                raw := make([]byte, len(hx)/2)
                for i := 0; i+1 < len(hx); i += 2 {
                        var v byte
                        fmt.Sscanf(hx[i:i+2], "%02x", &v)
                        raw[i/2] = v ^ 0xA7
                }
                A[name] = raw
        }
}

// ---------------------------------------------------------------- main ----

func main() {
        flag.Parse()
        if flag.NArg() < 1 {
                fmt.Fprintln(os.Stderr, "usage: purelogsextractor <sample>")
                os.Exit(2)
        }
        path := flag.Arg(0)
        data, err := os.ReadFile(path)
        if err != nil {
                fmt.Fprintln(os.Stderr, "read:", err)
                os.Exit(2)
        }
        fmt.Printf("[purelogs] PureLogsStealer extractor %s - static analysis (nothing is executed)\n", version)
        fmt.Printf("[purelogs] sample: %s (%d bytes)\n", path, len(data))

        rep := analyze(path, data)
        b, _ := json.MarshalIndent(rep, "", "  ")
        out := "PureLogsStealer_extractor_output.json"
        if err := os.WriteFile(out, b, 0644); err != nil {
                fmt.Fprintln(os.Stderr, "write:", err)
                os.Exit(1)
        }
        fmt.Printf("KSEXTRACT:JSONFILE:%s\n", out)
        if rep.Identified {
                os.Exit(0)
        }
        os.Exit(0)
}

// -------------------------------------------------------------- analyze ---

func analyze(path string, data []byte) *Report {
        rep := &Report{
                Family:      "PureLogsStealer",
                ToolVersion: version,
                Sample:      path,
                Size:        int64(len(data)),
        }
        rep.SHA256 = shaHex(data)
        score := 0

        head := strings.ToLower(string(data[:min(4096, len(data))]))
        switch {
        case len(data) > 2 && data[0] == 'M' && data[1] == 'Z':
                rep.Format = "pe"
                score = analyzePE(data, rep)
        case len(data) > 8 && string(data[:8]) == "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1":
                rep.Format = "msi"
                score = analyzeMSI(data, rep)
        case strings.Contains(head, "@echo off") || strings.Contains(head, "setlocal") || bytes.Contains(data[:min(2048, len(data))], []byte("goto :")):
                rep.Format = "bat"
                score = analyzeBAT(data, rep)
        case strings.Contains(head, "ps secure loader") || strings.Contains(head, "$encryptedpayload") || strings.HasPrefix(string(data[:1]), "#"):
                rep.Format = "ps1"
                score = analyzePS1(data, rep)
        case hasA(data, "js_scriptname") || hasA(data, "js_activex_new") || bytes.Contains(data[:min(2048, len(data))], []byte("// @author")):
                rep.Format = "js"
                score = analyzeJS(data, rep)
        default:
                // deeper sniffing for the script formats
                switch {
                case strings.Contains(head, "ps secure loader") || strings.Contains(head, "$encryptedpayload"):
                        rep.Format = "ps1"
                        score = analyzePS1(data, rep)
                case hasA(data, "js_scriptname") || hasA(data, "js_activex_new"):
                        rep.Format = "js"
                        score = analyzeJS(data, rep)
                default:
                        rep.Format = "unknown"
                        rep.Limitations = append(rep.Limitations, "format not recognized")
                }
        }
        rep.Identified = score >= 3
        if !rep.Identified {
                rep.Limitations = append(rep.Limitations, "identification score below threshold")
        }
        return rep
}

// ------------------------------------------------------------------ PE ----

func analyzePE(data []byte, rep *Report) int {
        pi, _, err := parsePE(data)
        if err != nil {
                rep.Limitations = append(rep.Limitations, "PE parse: "+err.Error())
                return 0
        }
        rep.PE = pi
        score := 0
        // stub markers
        markerHits := 0
        for _, m := range pi.USMarkers {
                switch m {
                case "ResourceA", "Find ", "Virtual ", "Alloc", "Write ", "Process ",
                        "Memory", "Protect", "Open ", "Close ", "Handle", "kernel ",
                        "32.dll", "file:///", "Location", "System.Security.Cryptography.AesCryptoServiceProvider",
                        "GetDelegateForFunctionPointer":
                        markerHits++
                }
        }
        isStub := pi.DotNet && len(pi.ImportDlls) == 1 && pi.ImportDlls[0] == "mscoree.dll" &&
                pi.SingleImport == "_CorExeMain" && markerHits >= 8 && len(pi.USCandidates) >= 2 &&
                len(pi.ManagedRes) >= 2
        if isStub {
                score += 3
                f := Finding{
                        Component: "AES-resource .NET stub",
                        Detail:    "x86 .NET executable, single mscoree!_CorExeMain import, hash-renamed metadata, split-string injection API set and per-build key strings in the #US heap; encrypted managed resources",
                        Evidence:  pi.USMarkers,
                }
                for _, r := range pi.ManagedRes {
                        kind := "encrypted_resource"
                        if r.Size < 1200 {
                                kind = "config_sized_resource"
                        }
                        f.IOCs = append(f.IOCs, IOC{Kind: kind, Value: r.SHA256, At: fmt.Sprintf("managed res[%d] %dB e%.2f", r.Index, r.Size, r.Entropy), Note: "head " + r.Head16})
                }
                for _, c := range pi.USCandidates {
                        f.IOCs = append(f.IOCs, IOC{Kind: "key_candidate", Value: c, At: "#US", Note: "per-build AES key material candidate"})
                }
                // AES probe on the biggest encrypted resource
                var biggest int
                for i, r := range pi.ManagedRes {
                        if r.Entropy > 7.5 && r.Size > pi.ManagedRes[biggest].Size {
                                biggest = i
                        }
                }
                if len(pi.ManagedRes) > biggest && pi.ManagedRes[biggest].Size >= 48 {
                        head, _ := hexDecode(pi.ManagedRes[biggest].Head16)
                        if probe := aesMatrixProbe(head, pi.USCandidates); probe != "" {
                                f.IOCs = append(f.IOCs, IOC{Kind: "aes_derivation", Value: probe, At: "managed res[" + fmt.Sprint(biggest) + "]", Note: "standard KDF matched"})
                        } else {
                                rep.Limitations = append(rep.Limitations,
                                        "the managed-resource AES key derivation uses the obfuscated stub IL (overlapping-instruction anti-disassembly); the standard single-string KDF set did not match - resources are carved and hashed, not decrypted")
                        }
                }
                if pi.ResNamespace != "" {
                        f.IOCs = append(f.IOCs, IOC{Kind: "resources_namespace", Value: pi.ResNamespace, At: "#Strings"})
                }
                rep.Components = append(rep.Components, f)
        }
        // binder shape: a legitimate decoy .NET app whose .text tail carries a
        // high-entropy encrypted payload (entropy cliff inside .text)
        if pi.DotNet && !isStub {
                for _, s := range pi.Sections {
                        if s.Name != ".text" || int(s.RawSize) < 1<<19 {
                                continue
                        }
                        off, size := cliffFind(data, s.RawPtr, s.RawSize)
                        if size > 1<<19 {
                                score += 3
                                enc := data[off : off+size]
                                rep.Components = append(rep.Components, Finding{
                                        Component: ".text entropy-cliff binder",
                                        Detail:    fmt.Sprintf("the .text section holds a plausible managed app followed by a %d-byte high-entropy encrypted region at file offset %#x (decoy-binder shape)", size, off),
                                        IOCs: []IOC{
                                                {Kind: "encrypted_region_sha256", Value: shaHex(enc), At: fmt.Sprintf("%#x+%#x", off, size)},
                                                {Kind: "decoy_identity", Value: decoyIdentity(pi), At: "#Strings/#US"},
                                        },
                                })
                                rep.Limitations = append(rep.Limitations,
                                        "the binder's embedded payload is carved and hashed; its outer decryption layer is not reversed this round")
                                break
                        }
                }
        }
        // plaintext embedded PEs in managed resources (joiner carrier)
        for _, r := range pi.ManagedRes {
                head, _ := hexDecode(r.Head16)
                if len(head) >= 2 && head[0] == 'M' && head[1] == 'Z' {
                        score += 2
                        rep.Components = append(rep.Components, Finding{
                                Component: "embedded plaintext PE resource",
                                Detail:    "a plaintext MZ payload is stored as a managed resource",
                                IOCs:      []IOC{{Kind: "embedded_pe", Value: r.SHA256, At: fmt.Sprintf("managed res[%d] %dB", r.Index, r.Size)}},
                        })
                        break
                }
        }
        // overlay inventory (the 14MB carrier form)
        if pi.OverlaySize > 1<<20 {
                score += 1
                rep.Components = append(rep.Components, Finding{
                        Component: "large overlay carrier",
                        Detail:    fmt.Sprintf("%.1f MB high-entropy overlay appended after the section image", float64(pi.OverlaySize)/(1<<20)),
                })
        }
        // AMSI / hollowing / loader anchors in the whole file
        for _, name := range []string{"hh_msbuild", "hh_aspnet", "ld_machinee", "ld_whore", "ld_launcher", "ld_pdb", "am_init", "am_utils", "bsr_getbytes_pool", "bsr_vault", "bsr_dialbox", "st_kerneldata", "st_userruntime", "st_servicehost"} {
                if bytes.Contains(data, A[name]) {
                        score += 1
                        rep.Components = append(rep.Components, Finding{
                                Component: "lineage anchor",
                                Detail:    string(A[name]),
                        })
                }
        }
        return score
}

// ----------------------------------------------------------------- BAT ----

func analyzeBAT(data []byte, rep *Report) int {
        c := decodeBATChain(data)
        rep.BAT = c
        score := 0
        if c.HexChunks >= 100 {
                score += 1
                f := Finding{
                        Component: "cmd hex-chunk carrier",
                        Detail:    fmt.Sprintf("%d `set \"_%sNNN=<hex>\"` chunks (%d hex chars) holding the encrypted payload chain", c.HexChunks, c.ChunkPrefix, c.TotalHex),
                        IOCs:      []IOC{{Kind: "chunk_prefix", Value: c.ChunkPrefix, At: "carrier"}},
                }
                rep.Components = append(rep.Components, f)
        }
        if c.Stage2OK {
                score += 1
        }
        if c.Stage3OK {
                score += 1
                rep.Components = append(rep.Components, Finding{
                        Component: "stage-3 cascade module",
                        Detail:    "decoded stage-3 PowerShell: SHA256 self-integrity gate over the carrier's first 256 bytes, per-build key material from env parts " + c.Stage3Vars,
                        IOCs: []IOC{
                                {Kind: "gate_var", Value: c.GateVar, At: "carrier env", Note: "expected " + c.GateExpected},
                                {Kind: "key_part_vars", Value: c.Stage3Vars, At: "carrier env"},
                        },
                })
                if c.GatePass {
                        rep.Components = append(rep.Components, Finding{
                                Component: "integrity gate verified",
                                Detail:    "SHA256 of the carrier's first 256 bytes matches the embedded expectation",
                        })
                }
        }
        if c.CascadeOK {
                score += 3
                f := Finding{
                        Component: "4-pass payload cascade",
                        Detail:    "payload decrypted through the custom rolling-XOR, RC4-variant, ROR+subtract and .NET-Random substitution cascade; gzip stage recovered",
                        IOCs: []IOC{
                                {Kind: "decrypted_gzip_sha256", Value: c.PayloadSHA256, At: "cascade output"},
                        },
                }
                rep.Components = append(rep.Components, f)
        }
        if c.Stage4Size > 0 {
                score += 2
                f := Finding{
                        Component: "stage-4 batch module",
                        Detail:    fmt.Sprintf("gzip-decompressed %d-byte stage-4 .bat; tail-carve marker at %d", c.Stage4Size, c.CodeNotionAt),
                        IOCs:      []IOC{{Kind: "stage4_sha256", Value: c.Stage4SHA256, At: "gunzip"}},
                }
                rep.Components = append(rep.Components, f)
        }
        if c.Stage5Size > 0 {
                score += 2
                f := Finding{
                        Component: "stage-5 module (tail-carved)",
                        Detail:    fmt.Sprintf("%d-byte PowerShell module behind the tail-carve marker; %d rad-93 blobs", c.Stage5Size, c.Stage5Radix93),
                        IOCs:      []IOC{{Kind: "stage5_sha256", Value: c.Stage5SHA256, At: "tail carve"}},
                }
                if c.Stage5Alphabet != "" {
                        f.IOCs = append(f.IOCs, IOC{Kind: "radix93_alphabet", Value: c.Stage5Alphabet, At: "stage-5"})
                }
                if c.Stage5Host != "" {
                        f.IOCs = append(f.IOCs, IOC{Kind: "hollow_host", Value: c.Stage5Host, At: "stage-5"})
                }
                if c.EntryType != "" || c.EntryPoint != "" {
                        f.IOCs = append(f.IOCs, IOC{Kind: "entry_token", Value: c.EntryType + "." + c.EntryPoint, At: "stage-5"})
                }
                rep.Components = append(rep.Components, f)
                rep.Limitations = append(rep.Limitations,
                        "the stage-5 vault cascade (route-pin derivation + vault-frame undo family) is inventory-only this round: the rad-93 blobs and the 8-function keyed cascade are hashed, not decoded")
        }
        // raw file anchor check (covers undecoded carriers)
        for _, name := range []string{"bat_codenotion", "bsr_getbytes_pool", "bsr_vault"} {
                if bytes.Contains(data, A[name]) {
                        score += 1
                }
        }
        return score
}

// ----------------------------------------------------------------- PS1 ----

func analyzePS1(data []byte, rep *Report) int {
        c := decodePS1Chain(data)
        rep.PS1 = c
        score := 0
        if c.BannerFound {
                score += 1
        }
        if c.Stage2OK {
                score += 3
                f := Finding{
                        Component: "PS loader chain v2 (AES-CBC stage-2)",
                        Detail:    fmt.Sprintf("AES-%d-CBC (inline base64 key/iv) stage-2 decrypted (%d bytes)", c.KeySize*8, c.Stage2Size),
                        IOCs: []IOC{
                                {Kind: "aes_key_size", Value: fmt.Sprintf("%d bytes", c.KeySize), At: "inline"},
                                {Kind: "aes_iv_size", Value: fmt.Sprintf("%d bytes", c.IVSize), At: "inline"},
                        },
                }
                rep.Components = append(rep.Components, f)
        }
        if c.LoaderSize > 0 {
                score += 2
                f := Finding{
                        Component: "in-memory loader DLL",
                        Detail:    fmt.Sprintf("the masked-blob transform (base64 + repeating-XOR) decoded a %d-byte .NET loader assembly", c.LoaderSize),
                        IOCs: []IOC{
                                {Kind: "loader_sha256", Value: c.LoaderSHA256, At: "masked blob"},
                                {Kind: "xor_key", Value: c.XORKey, At: "stage-2"},
                        },
                }
                if c.EntryType != "" {
                        f.IOCs = append(f.IOCs, IOC{Kind: "entry_type", Value: c.EntryType, At: "stage-2 invoker"})
                }
                if c.EntryPoint != "" {
                        f.IOCs = append(f.IOCs, IOC{Kind: "entry_method", Value: c.EntryPoint, At: "stage-2 invoker"})
                }
                rep.Components = append(rep.Components, f)
        }
        if c.PayloadSize2 > 0 {
                score += 2
                rep.Components = append(rep.Components, Finding{
                        Component: "payload PE (byte-array carrier)",
                        Detail:    fmt.Sprintf("%d-byte plaintext MZ payload embedded as a PowerShell byte array", c.PayloadSize2),
                        IOCs:      []IOC{{Kind: "payload_sha256", Value: c.PayloadSHA256, At: "$extraData"}},
                })
        }
        if c.HollowHost != "" {
                score += 1
                rep.Components = append(rep.Components, Finding{
                        Component: "process hollowing host",
                        Detail:    "the loader launches the payload into a signed .NET Framework host binary",
                        IOCs:      []IOC{{Kind: "hollow_host", Value: c.HollowHost, At: "stage-2"}},
                })
        }
        return score
}

// ----------------------------------------------------------------- MSI ----

func analyzeMSI(data []byte, rep *Report) int {
        m := inventoryMSI(data)
        rep.MSI = m
        score := 0
        if m.IsOLE {
                score += 1
        }
        if len(m.MangledNames) > 0 {
                score += 1
                rep.Components = append(rep.Components, Finding{
                        Component: "CJK-mangled MSI table names",
                        Detail:    fmt.Sprintf("OLE compound document with %d obfuscated table-name streams (anti-parsing)", len(m.MangledNames)),
                        IOCs:      []IOC{{Kind: "mangled_name", Value: m.MangledNames[0], At: "stream name"}},
                })
        }
        if m.Cabinet {
                score += 1
                rep.Components = append(rep.Components, Finding{
                        Component: "embedded cabinet stream",
                        Detail:    "corrupted-CAB cabinet stream (tolerated by the Windows built-in cabinet extraction idiom), the classic PureLogs MSI carrier shape",
                        IOCs:      []IOC{{Kind: "cabinet_sha256", Value: m.CabinetSHA, At: fmt.Sprintf("%d bytes", m.CabinetSize)}},
                })
        }
        if m.AppModule {
                score += 2
                rep.Components = append(rep.Components, Finding{
                        Component: "carrier payload in cabinet",
                        Detail:    "cabinet declares the carrier payload file entry",
                        IOCs:      []IOC{{Kind: "cab_file", Value: string(A["ms_appmodule"]), At: "cabinet"}},
                })
        }
        return score
}

// ------------------------------------------------------------------ JS ----

func analyzeJS(data []byte, rep *Report) int {
        j := inventoryJS(data)
        rep.JS = j
        score := 0
        if j.DecoyLines > 30 {
                score += 1
        }
        if j.GiantLine && j.GiantLen > 500000 {
                score += 1
        }
        if j.ActiveX {
                score += 1
        }
        if j.ScriptNameAPI {
                score += 1
        }
        if j.ExpandIDiom {
                score += 1
        }
        if j.HexBlob {
                score += 2
        }
        if score >= 3 {
                f := Finding{
                        Component: "PureLogs JScript dropper shape",
                        Detail:    fmt.Sprintf("decoy-comment obfuscator (%d lines), %d-byte giant JSON line, script-engine ActiveX + cabinet-extraction idiom, hex-blob carrier: %v", j.DecoyLines, j.GiantLen, j.HexBlob),
                }
                if j.HexLabel != "" {
                        f.IOCs = append(f.IOCs, IOC{Kind: "hex_blob_label", Value: j.HexLabel, At: "/*label:...*/", Note: "per-build labeled hex carrier"})
                }
                if j.HexChars > 0 {
                        f.IOCs = append(f.IOCs, IOC{Kind: "hex_blob_size", Value: fmt.Sprintf("%d hex chars", j.HexChars), At: "comment block"})
                }
                if j.RandomToken != "" {
                        f.IOCs = append(f.IOCs, IOC{Kind: "build_token", Value: j.RandomToken, At: "decoy padding", Note: "per-build random token repeated across comments/JSON"})
                }
                if j.CmdLine != "" {
                        f.IOCs = append(f.IOCs, IOC{Kind: "decoded_cmd", Value: j.CmdLine, At: "fromCharCode array", Note: "decoded command line"})
                }
                rep.Components = append(rep.Components, f)
                rep.Limitations = append(rep.Limitations,
                        "the JScript JSON payload assembly is inventory-only this round (per-build tokenized object graph); the extraction idiom and carrier shape are recorded")
        }
        return score
}

// ------------------------------------------------------------- helpers ----

// cliffFind locates a sustained high-entropy tail inside a section:
// walks 64KB windows and returns the first window whose entropy exceeds 7.4
// with at least 512KB of high-entropy data following it.
func cliffFind(data []byte, rawPtr, rawSize uint32) (int, int) {
        const win = 1 << 16
        low := 0.0
        found := -1
        for off := 0; off+win <= int(rawSize); off += win {
                e := entropy(data[int(rawPtr)+off : int(rawPtr)+off+win])
                if found < 0 {
                        if low > 0 && low < 7.0 && e > 7.4 {
                                found = off
                        }
                        low = e
                } else if e < 7.2 {
                        found = -1
                        low = e
                }
        }
        if found < 0 {
                return 0, 0
        }
        size := int(rawSize) - found
        if size < 1<<19 {
                return 0, 0
        }
        return int(rawPtr) + found, size
}

// decoyIdentity pulls a plausible app identity out of the metadata.
func decoyIdentity(pi *peInfo) string {
        if pi.VersionInfo != nil {
                for _, k := range []string{"ProductName", "FileDescription"} {
                        if v, ok := pi.VersionInfo[k]; ok && v != "" {
                                return v
                        }
                }
        }
        if pi.ResNamespace != "" {
                return pi.ResNamespace
        }
        return "unknown"
}

func gunzip(p []byte) ([]byte, error) {
        zr, err := gzip.NewReader(bytes.NewReader(p))
        if err != nil {
                return nil, err
        }
        defer zr.Close()
        return io.ReadAll(zr)
}

func hexDecode(s string) ([]byte, error) {
        if len(s)%2 != 0 {
                return nil, fmt.Errorf("odd hex length")
        }
        out := make([]byte, len(s)/2)
        for i := 0; i+1 < len(s); i += 2 {
                var v byte
                if _, err := fmt.Sscanf(s[i:i+2], "%02x", &v); err != nil {
                        return nil, err
                }
                out[i/2] = v
        }
        return out, nil
}

// decodeCharJoin decodes a -join [char[]](N,N,...) token in stage-5 text.
func decodeCharJoin(s string, at int) string {
        re := regexp.MustCompile(`\[char\[\]\]\((\d+(?:,\s*\d+)*)\)`)
        m := re.FindStringSubmatch(s[at : at+400])
        if m == nil {
                return ""
        }
        var sb strings.Builder
        for _, p := range strings.Split(m[1], ",") {
                var v int
                if _, err := fmt.Sscanf(strings.TrimSpace(p), "%d", &v); err == nil {
                        sb.WriteRune(rune(v))
                }
        }
        return sb.String()
}

func decodeEntryTokens(s string) (string, string) {
        re := regexp.MustCompile(`\[char\[\]\]\((\d+(?:,\s*\d+){2,})\)`)
        found := []string{}
        for _, m := range re.FindAllStringSubmatch(s, -1) {
                var sb strings.Builder
                for _, p := range strings.Split(m[1], ",") {
                        var v int
                        if _, err := fmt.Sscanf(strings.TrimSpace(p), "%d", &v); err == nil {
                                sb.WriteRune(rune(v))
                        }
                }
                tok := sb.String()
                if tok != "" && !containsStr(found, tok) {
                        found = append(found, tok)
                }
                if len(found) == 6 {
                        break
                }
        }
        // entry type = the longest plausible token; method = the runner-up
        // (corpus: JyAv.IgVhW + molI; the tokens are per-build random)
        best, second := "", ""
        for _, t := range found {
                if !isAlnum(t) || len(t) < 3 || len(t) > 16 {
                        continue
                }
                if len(t) > len(best) {
                        second = best
                        best = t
                } else if len(t) > len(second) {
                        second = t
                }
        }
        return best, second
}

func containsStr(list []string, s string) bool {
        for _, x := range list {
                if x == s {
                        return true
                }
        }
        return false
}

func isAlnum(s string) bool {
        for _, c := range s {
                if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.') {
                        return false
                }
        }
        return true
}
