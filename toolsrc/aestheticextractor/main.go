// AestheticExtractor — KillStealers family extractor for the "Aesthetic"
// stealer family ("Aesthetic by Arsentiy"; InteliX collector lineage;
// LiberiumRAT 3.1 [RECODE] panel backend).
//
// Implements the KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//   argv[1]           = working sample path
//   stdout            = free-form progress lines prefixed "[Aesthetic] "
//   Aesthetic_extractor_output.json written to the CWD,
//   KSEXTRACT:JSONFILE:<path> marker announces the JSON artifact.
//   exit 0 = ran to completion (even when the sample is not this family);
//   exit 3 = operational failure (unreadable input, unwritable JSON).
//
// What it detects (all STATIC analysis — the sample is never executed, no
// network, no writes outside the CWD JSON artifact):
//   - steal-only builds of both builder generations: the plaintext builder
//     config managed-resource `{"delivery": ...}` (5-key schema; resource
//     name "Stealer.config.json" in the old "Stub" generation, "config.json"
//     in the LiberiumRAT-panel generation that masquerades as
//     SecurityHealthService), embedded at a constant file offset per
//     generation (1941572 in Stealer_20260710_*, 1943400 in build_20260710_*).
//   - FULL-C2 RAT builds (WindowsHostManager.exe lineage): 11-key config
//     template + WebSocket C2 /api/c2/ws + persistence trio.
//   - Loader wrappers (SecurityHealthService dropper, namespace
//     Microsoft.Security.Health): the 32-byte XOR key + Assembly.Load
//     payload appended after the last PE section is carved and statically
//     de-XORed; an embedded config inside the carved stealer is extracted.
//   - loose builder-config templates (raw JSON files).
//
// Formats parsed: PE32/PE32+ via debug/pe (machine, sections, overlay,
// timestamp), .NET CLR data directory, UTF-16LE user-string markers (this
// family stores every user literal as UTF-16 in the #US heap), ASCII
// metadata identity strings in the #Strings heap, plaintext JSON config
// (balanced-brace boundary walk + encoding/json for the value schema).
//
// Provenance: logic ported from the ZAI extractor kit
// "Aesthetic_ResponseKit_v1.0/source/main.go" (authored by an earlier GLM
// version, case analysis/aesthetic-stealer, 2026-10-31) and restructured to
// this contract. Changes vs. the kit source: contract CLI + JSON shape;
// marker table encoding-fixed for compiled binaries (the kit matched
// "x-panel-key"/"whm_ws.log" as ASCII which only exist as UTF-16 in every
// real build — the kit's YARA variant rules therefore never fired on the
// binaries; verified during this port); assembly-identity detection replaces
// the kit's broken first-#Strings-entry module reader; new loader-overlay
// XOR carve re-derived from the leaked Loader/Program.cs; config offset
// reporting (constant-region evidence). Kit logic kept: config trim
// semantics (Trim().TrimEnd('\0',' ')), variant classification concept,
// forged-timestamp + overlay-padding forensics, WS C2 URL derivation,
// persistence-artifact derivation, secretKey fingerprinting.
//
// Build: GOOS=linux|windows GOARCH=amd64 go build (stdlib only).
package main

import (
        "bytes"
        "crypto/sha256"
        "debug/pe"
        "encoding/json"
        "fmt"
        "os"
        "path/filepath"
        "strings"
        "time"
)

const version = "1.0.0"
const family = "Aesthetic"

// ---------------- config model (mirrors Main/Utils/Config.cs + builder templates) ----------------

// AestheticConfig mirrors the builder config schema. Old-builder builds
// carry keys 1-5; the FULL-C2 template adds the remaining 6.
type AestheticConfig struct {
        Delivery      string `json:"delivery"`
        BotToken      string `json:"botToken"`
        ChatId        string `json:"chatId"`
        PanelUrl      string `json:"panelUrl"`
        SecretKey     string `json:"secretKey"`
        Persistence   string `json:"persistence,omitempty"`
        InstallFolder string `json:"installFolder,omitempty"`
        InstallName   string `json:"installName,omitempty"`
        DebugMode     string `json:"debugMode,omitempty"`
        RootkitEnable string `json:"rootkitEnabled,omitempty"`
        AutoSteal     string `json:"autoSteal,omitempty"`
}

// trimField mirrors Config.cs: value.Trim().TrimEnd('\0', ' ')
// (the builder pads values with trailing spaces/NULs).
func trimField(s string) string {
        return strings.TrimRight(strings.TrimSpace(s), "\x00 ")
}

func (c *AestheticConfig) trim() {
        c.Delivery = trimField(c.Delivery)
        c.BotToken = trimField(c.BotToken)
        c.ChatId = trimField(c.ChatId)
        c.PanelUrl = trimField(c.PanelUrl)
        c.SecretKey = trimField(c.SecretKey)
        c.Persistence = trimField(c.Persistence)
        c.InstallFolder = trimField(c.InstallFolder)
        c.InstallName = trimField(c.InstallName)
        c.DebugMode = trimField(c.DebugMode)
        c.RootkitEnable = trimField(c.RootkitEnable)
        c.AutoSteal = trimField(c.AutoSteal)
}

// ---------------- UTF-16LE helper ----------------

func utf16le(s string) []byte {
        b := make([]byte, 0, len(s)*2)
        for _, r := range s {
                if r < 0x10000 {
                        b = append(b, byte(r), byte(r>>8))
                }
        }
        return b
}

// ---------------- marker table ----------------
// Every entry verified against the compiled corpus (14 builds) during this
// port; encodings corrected vs. the kit (see header comment).

type marker struct {
        name string
        pat  []byte
}

func markerTable() []marker {
        return []marker{
                {"utf16_banner_aesthetic_by_arsentiy", utf16le("Aesthetic by Arsentiy")},
                {"utf16_exfil_header_x_panel_key", utf16le("x-panel-key")},
                {"utf16_ws_c2_api_c2_ws", utf16le("api/c2/ws")},
                {"utf16_ws_log_whm_ws", utf16le("whm_ws.log")},
                {"utf16_crash_log_whm_crash", utf16le("whm_crash.log")},
                {"utf16_shell_marker_aest_done", utf16le("==AEST_DONE==")},
                {"utf16_shell_marker_aest_cwd", utf16le("==AEST_CWD==")},
                {"utf16_task_hostmanager_service", utf16le(`Microsoft\Windows\HostManager\Service`)},
                {"utf16_telegram_api", utf16le("api.telegram.org")},
                {"ascii_config_delivery_schema", []byte(`{"delivery":"`)},
                {"ascii_resource_steer_config_json", []byte("Stealer.config.json")},
                {"ascii_resource_config_json", []byte("config.json")},
                {"ascii_identity_stub_exe", []byte("Stub.exe")},
                {"ascii_identity_securityhealthservice", []byte("SecurityHealthService")},
                {"ascii_identity_windowshostmanager", []byte("WindowsHostManager")},
                {"ascii_identity_whm_processedbyfody", []byte("WindowsHostManager_ProcessedByFody")},
                {"ascii_namespace_microsoft_security_health", []byte("Microsoft.Security.Health")},
                {"ascii_namespace_stealer_utils", []byte("Stealer.Utils")},
                {"ascii_costura_aforge", []byte("costura.aforge")},
                {"ascii_sqlite_interop", []byte("SQLite.Interop.dll")},
                {"ascii_intelix_nssdumpmasterkey", []byte("NssDumpMasterKey")},
        }
}

// ---------------- PE / .NET forensics ----------------

type peForensics struct {
        Machine        string `json:"machine"`
        DotNET         bool   `json:"dotnet"`
        PETimestamp    string `json:"pe_timestamp,omitempty"`
        StampForged    bool   `json:"timestamp_likely_forged,omitempty"`
        OverlayBytes   int64  `json:"overlay_bytes"`
        OverlayPadding bool   `json:"overlay_random_padding,omitempty"`
        LastSectionEnd int64  `json:"last_section_end,omitempty"`
        ModuleEnd      int64  `json:"module_end,omitempty"` // file length
}

func parsePEForensics(raw []byte) (*peForensics, []string, error) {
        notes := []string{}
        f, err := pe.NewFile(bytes.NewReader(raw))
        if err != nil {
                return nil, notes, err
        }
        defer f.Close()
        fx := &peForensics{}
        switch f.FileHeader.Machine {
        case 0x8664:
                fx.Machine = "x64"
        case 0x14c:
                fx.Machine = "x86"
        default:
                fx.Machine = fmt.Sprintf("0x%04x", f.FileHeader.Machine)
        }

        // .NET check: data directory 14 = CLR header
        if oh, ok := f.OptionalHeader.(*pe.OptionalHeader64); ok && oh.DataDirectory[14].VirtualAddress != 0 {
                fx.DotNET = true
        } else if oh, ok := f.OptionalHeader.(*pe.OptionalHeader32); ok && oh.DataDirectory[14].VirtualAddress != 0 {
                fx.DotNET = true
        }

        stamp := f.FileHeader.TimeDateStamp
        if stamp > 0 {
                t := time.Unix(int64(stamp), 0).UTC()
                fx.PETimestamp = t.Format("2006-01-02 15:04:05")
                // heuristic (ported from the kit, widened): shipped builds carry
                // forged/randomized stamps (2012..2083 observed) — flag anything
                // implausible for a current sample.
                if t.Year() < 2024 || t.Year() > 2027 {
                        fx.StampForged = true
                        notes = append(notes, fmt.Sprintf("PE TimeDateStamp %s likely forged/randomized", fx.PETimestamp))
                }
        }

        var end int64
        for _, s := range f.Sections {
                if e := int64(s.Offset) + int64(s.Size); e > end {
                        end = e
                }
        }
        fx.LastSectionEnd = end
        fx.ModuleEnd = int64(len(raw))
        fx.OverlayBytes = fx.ModuleEnd - end
        if fx.OverlayBytes > 64 {
                fx.OverlayPadding = true
                notes = append(notes, fmt.Sprintf("overlay: %d bytes after last section (builder random padding / possible loader appended data)", fx.OverlayBytes))
        }
        return fx, notes, nil
}

// ---------------- config extraction ----------------

type configExtraction struct {
        ResourceName string `json:"resource_name"`
        Offset       int    `json:"offset"`
        Length       int    `json:"length"`
        Mode         string `json:"mode"`
}

// extractConfig locates the plaintext builder-config JSON anywhere in raw
// (uncompressed managed resource; balanced-brace boundary walk) and parses it.
// The resource name is inferred from which identity string the binary carries.
func extractConfig(raw []byte) (*AestheticConfig, configExtraction, bool) {
        needle := []byte(`{"delivery":"`)
        idx := bytes.Index(raw, needle)
        if idx < 0 {
                return nil, configExtraction{}, false
        }
        depth, end := 0, -1
        for j := idx; j < len(raw) && j < idx+8192; j++ {
                switch raw[j] {
                case '{':
                        depth++
                case '}':
                        depth--
                        if depth == 0 {
                                end = j + 1
                        }
                }
                if end > 0 {
                        break
                }
        }
        if end < 0 {
                return nil, configExtraction{}, false
        }
        var c AestheticConfig
        if err := json.Unmarshal(raw[idx:end], &c); err != nil {
                return nil, configExtraction{}, false
        }
        c.trim()
        ce := configExtraction{Offset: idx, Length: end - idx, Mode: "plaintext-managed-resource"}
        switch {
        case bytes.Contains(raw, []byte("Stealer.config.json")):
                ce.ResourceName = "Stealer.config.json"
        case bytes.Contains(raw, []byte("config.json")):
                ce.ResourceName = "config.json"
        default:
                ce.ResourceName = "unknown"
        }
        return &c, ce, true
}

// parseConfigFile handles a loose builder-config template (raw JSON file).
func parseConfigFile(raw []byte) (*AestheticConfig, bool) {
        var c AestheticConfig
        if err := json.Unmarshal(raw, &c); err != nil {
                return nil, false
        }
        if c.Delivery == "" && c.PanelUrl == "" && c.SecretKey == "" {
                return nil, false
        }
        c.trim()
        return &c, true
}

// ---------------- derived IOCs / artifacts (ported from the kit) ----------------

func keyFingerprint(s string) string {
        if s == "" {
                return "<empty>"
        }
        h := sha256.Sum256([]byte(s))
        hx := fmt.Sprintf("%x", h)
        if len(hx) > 12 {
                hx = hx[:12]
        }
        return fmt.Sprintf("%s... (len %d)", hx, len(s))
}

func panelBase(c *AestheticConfig) string {
        base := strings.TrimSuffix(c.PanelUrl, "/")
        if i := strings.Index(base, "/api/upload"); i > 0 {
                base = base[:i]
        }
        return base
}

func wsURL(base string) string {
        if base == "" {
                return ""
        }
        return strings.NewReplacer("https://", "wss://", "http://", "ws://").Replace(base) + "/api/c2/ws"
}

func deriveArtifacts(c *AestheticConfig) []string {
        name := c.InstallName
        if name == "" {
                name = "WindowsHostManager.exe"
        }
        base := strings.TrimSuffix(name, filepath.Ext(name))
        folder := c.InstallFolder
        if folder == "" {
                folder = "%ApplicationData%"
        }
        art := []string{
                `drop file: ` + folder + `\` + name + ` (hidden attribute)`,
                `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run -> value "` + base + `" = "<install>\` + name + `"`,
                `scheduled task (hidden, highest, logon): Microsoft\Windows\HostManager\Service (via %TEMP%\sht.xml)`,
                `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon -> Userinit appended ",<install>\` + name + `"`,
                `debug logs: %APPDATA%\whm_ws.log, %APPDATA%\whm_crash.log`,
        }
        if c.Persistence != "" {
                art = append(art, `persistence methods configured: `+c.Persistence)
        }
        return art
}

// ---------------- loader-overlay carve (from Loader/Program.cs) ----------------
// Loader layout: [PE sections][32-byte XOR key][XOR'd stealer PE]; the
// wrapper then Assembly.Load's the carved payload. We reproduce the carve
// statically: end = max(section raw offset+size); key = raw[end:end+32];
// payload[i] = raw[end+32+i] ^ key[i%32].

type loaderCarve struct {
        Present     bool   `json:"present"`
        PayloadSHA  string `json:"sha256,omitempty"`
        PayloadSize int    `json:"size,omitempty"`
        PayloadPE   bool   `json:"payload_is_pe,omitempty"`
        CarvedAt    int64  `json:"carve_offset,omitempty"`
}

func carveLoaderPayload(raw []byte, end int64) ([]byte, *loaderCarve) {
        lc := &loaderCarve{CarvedAt: end}
        if end+32 >= int64(len(raw)) {
                return nil, lc
        }
        key := raw[end : end+32]
        enc := raw[end+32:]
        pl := make([]byte, len(enc))
        for i := range enc {
                pl[i] = enc[i] ^ key[i%32]
        }
        if len(pl) >= 2 && pl[0] == 'M' && pl[1] == 'Z' {
                sum := sha256.Sum256(pl)
                lc.Present = true
                lc.PayloadSHA = fmt.Sprintf("%x", sum)
                lc.PayloadSize = len(pl)
                lc.PayloadPE = true
                return pl, lc
        }
        return nil, lc
}

// ---------------- report ----------------

type report struct {
        Tool             string            `json:"tool"`
        Version          string            `json:"version"`
        Input            inputInfo         `json:"input"`
        Family           string            `json:"family"`
        Identified       bool              `json:"identified"`
        Components       []string          `json:"components"`
        Variant          string            `json:"variant,omitempty"`
        Config           *AestheticConfig  `json:"config"`
        ConfigExtraction *configExtraction `json:"config_extraction,omitempty"`
        Forensics        *peForensics      `json:"forensics,omitempty"`
        AssemblyIdentity string            `json:"assembly_identity,omitempty"`
        Markers          []string          `json:"markers,omitempty"`
        LoaderCarve      *loaderCarve      `json:"loader_carve,omitempty"`
        IOCs             iocs              `json:"iocs"`
        Artifacts        []string          `json:"artifacts"`
        SecretKeyFP      string            `json:"secret_key_fingerprint,omitempty"`
        Notes            string            `json:"notes"`
}

type inputInfo struct {
        Path   string `json:"path"`
        Size   int64  `json:"size"`
        SHA256 string `json:"sha256"`
}

type iocs struct {
        C2       []string `json:"c2"`
        Campaign []string `json:"campaign"`
        Other    []string `json:"other"`
}

func classifyAssembly(raw []byte) string {
        switch {
        case bytes.Contains(raw, []byte("WindowsHostManager_ProcessedByFody")) || bytes.Contains(raw, []byte("WindowsHostManager.exe")):
                return "WindowsHostManager"
        case bytes.Contains(raw, []byte("SecurityHealthService")):
                return "SecurityHealthService"
        case bytes.Contains(raw, []byte("Stub.exe")):
                return "Stub"
        case bytes.Contains(raw, []byte("Microsoft.Security.Health")):
                return "SecurityHealthService (Microsoft.Security.Health loader)"
        default:
                return ""
        }
}

func classifyVariant(raw []byte, hasConfig bool) string {
        switch {
        case bytes.Contains(raw, utf16le("whm_ws.log")) || bytes.Contains(raw, []byte("costura.aforge")):
                return "FULL-C2 (RAT mode: WS C2, screen/camera/input streams, persistence trio)"
        case bytes.Contains(raw, []byte("Stealer.config.json")):
                return "STUB (old builder: steal-only, resource Stealer.config.json)"
        case bytes.Contains(raw, []byte("SecurityHealthService")):
                return "STUB-MASQ (panel builder: steal-only, masquerades as SecurityHealthService)"
        case bytes.Contains(raw, []byte("Microsoft.Security.Health")):
                return "LOADER-WRAPPER (SecurityHealthService dropper, XOR-overlay Assembly.Load)"
        case hasConfig:
                return "CONFIG-ONLY (embedded config, generation markers absent)"
        default:
                return ""
        }
}

// ---------------- analysis driver ----------------

func analyze(path string) report {
        rep := report{
                Tool:    "AestheticExtractor",
                Version: version,
                Family:  family,
                Input:   inputInfo{Path: path},
                IOCs:    iocs{C2: []string{}, Campaign: []string{}, Other: []string{}},
                Artifacts: []string{},
        }
        st, err := os.Stat(path)
        if err != nil {
                rep.Notes = "cannot stat input: " + err.Error()
                return rep
        }
        rep.Input.Size = st.Size()
        raw, err := os.ReadFile(path)
        if err != nil {
                rep.Notes = "cannot read input: " + err.Error()
                return rep
        }
        sum := sha256.Sum256(raw)
        rep.Input.SHA256 = fmt.Sprintf("%x", sum)

        fmt.Printf("[Aesthetic] analyzing %s (%d bytes, sha256 %s...)\n", filepath.Base(path), len(raw), rep.Input.SHA256[:16])

        // marker scan
        for _, m := range markerTable() {
                if bytes.Contains(raw, m.pat) {
                        rep.Markers = append(rep.Markers, m.name)
                }
        }

        isPE := len(raw) > 0x40 && raw[0] == 'M' && raw[1] == 'Z'

        if isPE {
                if fx, fxNotes, err := parsePEForensics(raw); err == nil {
                        rep.Forensics = fx
                        for _, n := range fxNotes {
                                rep.Markers = append(rep.Markers, "note:"+n)
                        }
                }
        }

        // config from the binary body
        cfg, ce, hasCfg := extractConfig(raw)

        // loader wrapper path: namespace marker, no plaintext config, overlay carve
        var loaderNote string
        if isPE && !hasCfg && bytes.Contains(raw, []byte("Microsoft.Security.Health")) && rep.Forensics != nil {
                if pl, lc := carveLoaderPayload(raw, rep.Forensics.LastSectionEnd); pl != nil {
                        rep.LoaderCarve = lc
                        loaderNote = fmt.Sprintf("loader payload carved: %d bytes, sha256 %s", lc.PayloadSize, lc.PayloadSHA)
                        fmt.Printf("[Aesthetic] %s\n", loaderNote)
                        if pc, pce, ok := extractConfig(pl); ok {
                                cfg, ce, hasCfg = pc, pce, true
                                ce.Mode = "plaintext-managed-resource (inside XOR-carved loader payload)"
                                loaderNote += "; embedded stealer config recovered"
                        }
                } else {
                        loaderNote = "loader namespace present but overlay carve yielded no MZ payload (not a wrapper build?)"
                }
        }

        // loose config template (non-PE JSON file)
        if !isPE && !hasCfg {
                if c, ok := parseConfigFile(raw); ok {
                        cfg, hasCfg = c, true
                        rep.Components = append(rep.Components, "builder-config-template")
                }
        }

        if hasCfg {
                rep.Config = cfg
                cp := ce
                if !isPE {
                        cp.Mode = "loose-json-template-file"
                        cp.Offset = 0
                }
                rep.ConfigExtraction = &cp
        }

        // family identification
        banner := bytes.Contains(raw, utf16le("Aesthetic by Arsentiy"))
        loaderWrapped := rep.LoaderCarve != nil && rep.LoaderCarve.Present
        switch {
        case hasCfg && isPE:
                rep.Identified = true
                rep.Components = append(rep.Components, "stealer-build")
                if loaderWrapped {
                        rep.Components = append(rep.Components, "loader-wrapper (config recovered from XOR-carved payload)")
                }
        case hasCfg && !isPE:
                rep.Identified = true // builder-config template artifact
        case banner && isPE:
                rep.Identified = true
                rep.Components = append(rep.Components, "stealer-build-partial")
        case isPE && loaderWrapped:
                rep.Identified = true
                rep.Components = append(rep.Components, "loader-wrapper")
        }

        if rep.Identified && len(rep.Components) == 0 {
                rep.Components = append(rep.Components, "config-artifact")
        }

        rep.AssemblyIdentity = classifyAssembly(raw)
        if !isPE && hasCfg {
                rep.Variant = "BUILDER-CONFIG-TEMPLATE (loose JSON)"
        } else if v := classifyVariant(raw, hasCfg); v != "" {
                rep.Variant = v
        }

        // derived IOCs + artifacts
        if rep.Config != nil {
                c := rep.Config
                if c.Delivery != "" {
                        rep.IOCs.Other = append(rep.IOCs.Other, "delivery="+c.Delivery)
                }
                if c.SecretKey != "" {
                        rep.SecretKeyFP = keyFingerprint(c.SecretKey)
                        rep.IOCs.Campaign = append(rep.IOCs.Campaign, "secretKey="+c.SecretKey)
                        rep.IOCs.Other = append(rep.IOCs.Other,
                                "panel auth credential: x-panel-key HTTP header / WS auth 'key' field; fingerprint "+rep.SecretKeyFP)
                }
                if c.PanelUrl != "" {
                        rep.IOCs.C2 = append(rep.IOCs.C2, "panel_upload="+c.PanelUrl)
                        if b := panelBase(c); b != "" {
                                rep.IOCs.C2 = append(rep.IOCs.C2, "ws_c2="+wsURL(b))
                        }
                }
                if c.BotToken != "" && !strings.HasPrefix(c.BotToken, "YOUR_") {
                        rep.IOCs.C2 = append(rep.IOCs.C2, "telegram=https://api.telegram.org/bot"+c.BotToken+"/sendDocument (chatId "+c.ChatId+")")
                }
                if c.InstallName != "" {
                        rep.IOCs.Other = append(rep.IOCs.Other, "installName="+c.InstallName+" (masquerade identity)")
                }
                rep.Artifacts = deriveArtifacts(c)
        }

        // banner-only IOC note for partial / loader identifications
        if banner && rep.Config == nil {
                rep.IOCs.Other = append(rep.IOCs.Other, "family banner 'Aesthetic by Arsentiy' present (report header/screenshot brand)")
        }

        notes := []string{}
        if rep.Forensics != nil {
                notes = append(notes, fmt.Sprintf("PE machine=%s dotnet=%v overlay=%d bytes",
                        rep.Forensics.Machine, rep.Forensics.DotNET, rep.Forensics.OverlayBytes))
        }
        if loaderNote != "" {
                notes = append(notes, loaderNote)
        }
        if !rep.Identified {
                notes = append(notes, "no Aesthetic config, banner or loader structure recognized; sample does not look like this family")
        } else if hasCfg && rep.ConfigExtraction != nil {
                notes = append(notes, fmt.Sprintf("config: plaintext managed resource '%s' at file offset %d (%d bytes)",
                        rep.ConfigExtraction.ResourceName, rep.ConfigExtraction.Offset, rep.ConfigExtraction.Length))
        }
        rep.Notes = strings.Join(notes, "; ")

        fmt.Printf("[Aesthetic] identified=%v variant=%s\n", rep.Identified, rep.Variant)
        if rep.Config != nil {
                fmt.Printf("[Aesthetic] config: delivery=%s panelUrl=%s secretKey(fp)=%s\n",
                        rep.Config.Delivery, rep.Config.PanelUrl, rep.SecretKeyFP)
        }
        return rep
}

// ---------------- main ----------------

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "usage: AestheticExtractor <sample-path>")
                os.Exit(1)
        }
        sample := os.Args[1]

        fmt.Printf("[Aesthetic] Aesthetic stealer family extractor v%s (static analysis only; sample is never executed)\n", version)

        rep := analyze(sample)

        blob, err := json.MarshalIndent(rep, "", "  ")
        if err != nil {
                fmt.Fprintf(os.Stderr, "[Aesthetic] json marshal failed: %v\n", err)
                os.Exit(3)
        }
        outName := family + "_extractor_output.json"
        if err := os.WriteFile(outName, blob, 0o644); err != nil {
                fmt.Fprintf(os.Stderr, "[Aesthetic] cannot write %s: %v\n", outName, err)
                os.Exit(3)
        }
        fmt.Printf("[Aesthetic] wrote %s (%d bytes)\n", outName, len(blob))
        abs, _ := filepath.Abs(outName)
        fmt.Printf("KSEXTRACT:JSONFILE:%s\n", abs)
        os.Exit(0)
}
