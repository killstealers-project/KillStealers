// AstralStealerExtractor — KillStealers family extractor for the Astral
// Stealer kit (Hazard-Grabber lineage; .NET 8 builder producing Python /
// PyInstaller victim payloads).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [AstralStealer] progress lines;
//      AstralStealer_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/astral-stealer):
// the builder embeds a Python payload template as C# string literals in its
// #US heap (method GenerateCustomPythonScript / pythonCodeTemplate). The
// victim payload carries its config as a Python dict literal
// `json_confg = { ... }` with ~35 obfuscated keys (created_by, apilink,
// hooking_hawk = base64(webhook), toggles *_found/*_config, clip-replace
// wallet keys A8666ACLLLL(BTC), LOA444KVDSO(ETH), ...). In a shipped
// PyInstaller build the dict lives inside the marshalled constants of the
// main script; obfuscated builds wrap it in
// exec(marshal.loads(<mod>.decompress(<blob>))) layers (lzma/gzip/bz2/zlib/
// base64). The webhook is base64(utf8) in hooking_hawk; the payload decodes
// it via base64.b64decode(find_in_config("hooking_hawk")) -> eco_baby.
//
// Inputs handled:
//  1. the builder PE (.NET): identification via the family-unique anchor
//     keys (>=2 of hooking_hawk / A8666ACLLLL / SAEZRTYRES1 / Astral_Stealer
//     .Form1 / GenerateCustomPythonScript ...); the embedded json_confg
//     template is parsed out of the #US heap (placeholders %TOKEN%).
//  2. a victim PyInstaller build: CArchive entries are inflated and the
//     marshalled constants scanned (MarshalStringsFast) for the config keys
//     and values; obfuscation layers (gzip/zlib/bz2/base64; lzma not in the
//     Go stdlib, reported when seen) are unwrapped best-effort; webhook
//     recovered by base64-decoding hooking_hawk.
//  3. a plain .py payload source: the json_confg dict parsed directly.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "bytes"
        "compress/bzip2"
        "compress/gzip"
        "compress/zlib"
        "fmt"
        "io"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.1.0"
        familyLabel = "AstralStealer"
)

// anchorKeys are the family-unique config keys / identifiers (>=2 needed;
// dQw4w9WgXcQ deliberately excluded — generic Discord-token regex shared
// across the Hazard lineage, weight 1).
var anchorKeys = []string{
        "hooking_hawk",              // w3 webhook config key
        "A8666ACLLLL",               // w3 BTC clip-replace key
        "SAEZRTYRES1",               // w2 anti-debug key
        "eco_baby",                  // w2 decoded-webhook variable
        "w1f1_found",                // w2 wifi toggle key
        "thiefcat_TelegramSessions", // w2 internal method name
}

// builderAnchors are builder-side markers (ascii #Strings / raw bytes).
var builderAnchors = []string{
        "Astral_Stealer.Form1",          // w3 builder form name
        "GenerateCustomPythonScript",   // w2 builder method name
        "AstralStealer",                // w3 compile(src,'AstralStealer','exec')
        "B64_WBH_STR",                  // w2 builder template token
}

// keyFields maps json_confg keys to semantic config field names.
var keyFields = map[string]string{
        "created_by":           "created_by",
        "apilink":              "api_link",
        "hooking_hawk":         "webhook_b64",
        "browsers_found":       "browsers_grab",
        "found_av":             "av_detect",
        "files_mc":             "file_grab",
        "sys_found":            "sys_info",
        "roblox_found":         "roblox_grab",
        "screen_found":         "screenshot",
        "ping_config":          "ping",
        "clipboard_found":      "clipboard",
        "w1f1_found":           "wifi_grab",
        "hide_config":          "hide",
        "pingtype_config":      "ping_type",
        "killdiscord_config":   "kill_discord",
        "fake_error_config":    "fake_error",
        "startup_config":       "startup",
        "little_voice":         "voice",
        "chromenject_config":   "browser_inject",
        "telegram_found":       "telegram_grab",
        "filezilla_found":      "filezilla_grab",
        "SAEZRTYRES1":          "anti_debug",
        "AEAZAKG55":            "disable_defender",
        "AEZRETRYY5":           "inject_discord",
        "AEZAZRETG55":          "ada_address",
        "MPALFLLLL":            "crypto_replacer",
        "A8666ACLLLL":          "btc_address",
        "AEZ56TRYY5":           "dash_address",
        "LOA444KVDSO":          "eth_address",
        "MPALAGZBLL":           "xchain_address",
        "MPLAO55599BL":         "pachain_address",
        "LOGZKNNNN":            "cchain_address",
        "AKEOZDSON9N":          "xmr_address",
        "bindoption":           "bind",
        "launcher_found":       "launcher_grab",
        "crypto_found":         "crypto_wallets",
}

var (
        kvRe     = regexp.MustCompile(`"([^"]+)"\s*:\s*(?:"([^"]*)"|'([^']*)')`)
        blockRe  = regexp.MustCompile(`(?s)json_confg\s*=\s*\{(.*?)\n\}`)
        webhookR = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[AstralStealer] usage: astralstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[AstralStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[AstralStealer] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                pe, err := grabberkit.NewPEFile(data)
                if err == nil && pe.IsDotNet() {
                        return handleBuilder(pe, data, rep)
                }
                if start, entries, pyver := grabberkit.CArchive(data); start != 0 && len(entries) > 0 {
                        return handlePyInstaller(data, start, entries, pyver, rep)
                }
                fmt.Println("[AstralStealer] PE file without CLR metadata or a PyInstaller archive; not this family")
                return rep.EmitChecked()
        }
        // Non-PE: a plain .py payload source.
        if handlePySource(data, rep) {
                return rep.EmitChecked()
        }
        fmt.Println("[AstralStealer] not a PE file and not an Astral payload source; nothing to do")
        return rep.EmitChecked()
}

// ---------------------------------------------------------- builder path --

func handleBuilder(pe *grabberkit.PEFile, data []byte, rep *grabberkit.Report) error {
        meta, err := grabberkit.CLIMetadata(pe)
        if err != nil {
                fmt.Printf("[AstralStealer] %v\n", err)
                return rep.EmitChecked()
        }
        var usStrs []grabberkit.USString
        if us, ok := meta.Stream("#US"); ok {
                usStrs = grabberkit.DualWalkUS(us)
        }

        var hits []string
        for _, a := range anchorKeys {
                if usContains(usStrs, a) {
                        hits = append(hits, a)
                }
        }
        for _, a := range builderAnchors {
                if len(grabberkit.FindASCII(data, a)) > 0 || len(grabberkit.FindWide(data, a)) > 0 ||
                        meta.StringsHeapSubstring(a) {
                        hits = append(hits, a)
                }
        }
        if len(uniqueOf(hits)) < 2 {
                if len(hits) == 1 {
                        fmt.Printf("[AstralStealer] only one Astral anchor (%s) — below the two-anchor gate; not identified\n", hits[0])
                } else {
                        fmt.Println("[AstralStealer] .NET assembly without Astral markers; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[AstralStealer] identified builder via %s\n", strings.Join(uniqueOf(hits), ","))
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type: "builder", Version: "1.8.1",
                Detail: "Astral Stealer .NET 8 WinForms builder (Guna.UI2) embedding the Python payload template"})

        fields := map[string]string{}
        // The builder stores the whole Python payload template as one giant #US
        // ldstr (verified on the corpus builder DLL: ~280KB string starting with
        // the 'import asyncio, ...' header and containing the json_confg dict).
        // Some layouts may split it per line — parse whichever carries the dict.
        for _, s := range usStrs {
                if !strings.Contains(s.Text, "json_confg") {
                        continue
                }
                if f, ok := parseConfigSource(s.Text); ok {
                        fields = f
                        break
                }
        }
        if len(fields) == 0 {
                // Line-by-line fallback: json_confg marker then per-line kv pairs.
                collecting := false
                for _, s := range usStrs {
                        t := strings.TrimSpace(s.Text)
                        if !collecting {
                                if strings.Contains(t, "json_confg") {
                                        collecting = true
                                }
                                continue
                        }
                        if t == "}" || strings.HasPrefix(t, "}") {
                                break
                        }
                        for _, m := range kvRe.FindAllStringSubmatch(t, -1) {
                                key, val := m[1], m[2]
                                if val == "" {
                                        val = m[3]
                                }
                                if name, ok := keyFields[key]; ok {
                                        fields[name] = normalize(val)
                                } else {
                                        fields[key] = normalize(val)
                                }
                        }
                }
        }
        placeholders := 0
        for _, v := range fields {
                if strings.HasPrefix(v, "%") && strings.HasSuffix(v, "%") {
                        placeholders++
                }
        }
        if len(fields) > 0 {
                rep.Config["fields"] = fields
                rep.Variant = "builder_template"
                rep.ConfigNotes = "builder input: the embedded Python payload template carries %TOKEN% placeholders (builder substitutes operator values at build time)"
                if placeholders == 0 {
                        rep.Variant = "built_template_values"
                }
                if v, ok := fields["webhook_b64"]; ok && !strings.HasPrefix(v, "%") {
                        if wh, ok2 := decodeWebhook(v); ok2 {
                                fields["webhook"] = wh
                                rep.AddIoc(wh)
                        }
                }
        } else {
                rep.ConfigNotes = "builder identified; json_confg template not found in the #US heap"
        }
        fmt.Printf("[AstralStealer] identified=true variant=%s fields=%d\n", rep.Variant, len(fields))
        return rep.EmitChecked()
}

// ------------------------------------------------------ PyInstaller path --

type strset struct {
        strs []string
}

func (s *strset) add(xs []string) {
        for _, x := range xs {
                if x != "" && len(x) < 512 {
                        s.strs = append(s.strs, x)
                }
        }
}

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
        fmt.Printf("[AstralStealer] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)
        var set strset
        lzmaSeen := false
        for _, e := range entries {
                if e.CmprLen > 32<<20 {
                        continue
                }
                buf, ok := grabberkit.EntryData(data, start, e)
                if !ok || len(buf) == 0 {
                        continue
                }
                set.add(grabberkit.MarshalStringsFast(buf))
                set.add(grabberkit.ASCIIStrings(buf, 6))
                // PYZ archives: inflate member modules too.
                if bytes.HasPrefix(buf, []byte("PYZ\x00")) {
                        for _, m := range grabberkit.PYZEntries(buf) {
                                if mod := grabberkit.PYZModuleData(buf, m); len(mod) > 0 && len(mod) < 32<<20 {
                                        set.add(grabberkit.MarshalStringsFast(mod))
                                        set.add(grabberkit.ASCIIStrings(mod, 6))
                                }
                        }
                }
                // Obfuscation layers: unwrap gzip/zlib/bz2 over base64-looking blobs.
                unwrapBlobs(buf, 3, &set)
                if bytes.Contains(buf, []byte("lzma")) {
                        lzmaSeen = true
                }
        }

        var hits []string
        for _, a := range anchorKeys {
                if setHas(set.strs, a) {
                        hits = append(hits, a)
                }
        }
        if len(hits) < 2 {
                fmt.Printf("[AstralStealer] PyInstaller archive without Astral config keys (%d anchor hits); not this family\n", len(hits))
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[AstralStealer] identified victim build via %s\n", strings.Join(hits, ","))
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type: "stub", Detail: "Astral Stealer victim payload (PyInstaller, Hazard-Grabber lineage Python payload)"})

        fields := map[string]string{}
        for i, s := range set.strs {
                if _, ok := keyFields[s]; !ok {
                        continue
                }
                if i+1 < len(set.strs) {
                        v := set.strs[i+1]
                        if _, isKey := keyFields[v]; isKey {
                                continue
                        }
                        name := keyFields[s]
                        if _, exists := fields[name]; !exists {
                                fields[name] = normalize(v)
                        }
                }
        }
        placeholders := 0
        for _, v := range fields {
                if strings.HasPrefix(v, "%") && strings.HasSuffix(v, "%") {
                        placeholders++
                }
        }
        rep.Variant = "victim_build"
        if placeholders == len(fields) && len(fields) > 0 {
                rep.Variant = "victim_template"
        }
        if len(fields) > 0 {
                rep.Config["fields"] = fields
        }
        if v, ok := fields["webhook_b64"]; ok && !strings.HasPrefix(v, "%") {
                if wh, ok2 := decodeWebhook(v); ok2 {
                        fields["webhook"] = wh
                        rep.AddIoc(wh)
                }
        }
        // IOC sweep over every recovered string.
        for _, s := range set.strs {
                if webhookR.MatchString(s) {
                        rep.AddIoc(webhookR.FindString(s))
                }
                if strings.Contains(s, "paste-pgpj.onrender.com") {
                        rep.AddIoc(s)
                }
                if strings.HasPrefix(s, "bc1") && len(s) >= 26 && len(s) <= 62 {
                        rep.AddIoc(s)
                }
                if strings.HasPrefix(s, "0x") && len(s) == 42 {
                        rep.AddIoc(s)
                }
        }
        rep.ConfigNotes = "victim build: config keys paired from marshalled constants (MarshalStringsFast adjacency)"
        if lzmaSeen {
                rep.ConfigNotes += "; lzma-layer obfuscation seen (Go stdlib has no lzma — that layer stays wrapped)"
        }
        fmt.Printf("[AstralStealer] identified=true variant=%s fields=%d\n", rep.Variant, len(fields))
        return rep.EmitChecked()
}

// unwrapBlobs decodes base64-looking strings and decompresses them with the
// stdlib codecs (gzip/zlib/bz2) to recover obfuscated layers.
func unwrapBlobs(buf []byte, depth int, set *strset) {
        if depth <= 0 {
                return
        }
        for _, s := range grabberkit.ASCIIStrings(buf, 64) {
                if len(s) > 4096 || !grabberkit.LooksBase64(s) {
                        continue
                }
                raw, err := grabberkit.B64Std(s)
                if err != nil || len(raw) < 64 {
                        continue
                }
                if dec, ok := tryDecompress(raw); ok && len(dec) > 0 {
                        set.add(grabberkit.MarshalStringsFast(dec))
                        set.add(grabberkit.ASCIIStrings(dec, 6))
                        unwrapBlobs(dec, depth-1, set)
                }
        }
}

func tryDecompress(raw []byte) ([]byte, bool) {
        if zr, err := zlib.NewReader(bytes.NewReader(raw)); err == nil {
                out, _ := io.ReadAll(io.LimitReader(zr, 16<<20))
                zr.Close()
                if len(out) > 0 {
                        return out, true
                }
        }
        if gr, err := gzip.NewReader(bytes.NewReader(raw)); err == nil {
                out, _ := io.ReadAll(io.LimitReader(gr, 16<<20))
                gr.Close()
                if len(out) > 0 {
                        return out, true
                }
        }
        if out, err := io.ReadAll(io.LimitReader(bzip2.NewReader(bytes.NewReader(raw)), 16<<20)); err == nil && len(out) > 0 {
                return out, true
        }
        return nil, false
}

// ------------------------------------------------------- .py source path --

func handlePySource(data []byte, rep *grabberkit.Report) bool {
        txt := string(data)
        if len(txt) < 32 || !strings.Contains(txt, "json_confg") {
                return false
        }
        var hits []string
        for _, a := range anchorKeys {
                if strings.Contains(txt, a) {
                        hits = append(hits, a)
                }
        }
        if len(hits) < 2 {
                fmt.Println("[AstralStealer] payload source with json_confg but without Astral keys; not this family")
                return true // handled: decided, not identified
        }
        rep.Identified = true
        fmt.Printf("[AstralStealer] identified payload source via %s\n", strings.Join(hits, ","))
        fields, _ := parseConfigSource(txt)
        if len(fields) > 0 {
                rep.Config["fields"] = fields
                if v, ok := fields["webhook_b64"]; ok && !strings.HasPrefix(v, "%") {
                        if wh, ok2 := decodeWebhook(v); ok2 {
                                fields["webhook"] = wh
                                rep.AddIoc(wh)
                        }
                }
        }
        rep.Variant = "payload_source"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type: "stub", Detail: "Astral Stealer Python payload source (pre-PyInstaller)"})
        rep.ConfigNotes = "payload source: json_confg parsed from plain text"
        fmt.Printf("[AstralStealer] identified=true variant=payload_source fields=%d\n", len(fields))
        return true
}

// ------------------------------------------------------------- helpers --

func decodeWebhook(v string) (string, bool) {
        v = strings.TrimSpace(v)
        if !grabberkit.LooksBase64(v) {
                return "", false
        }
        raw, err := grabberkit.B64Std(v)
        if err != nil {
                return "", false
        }
        s := string(raw)
        if grabberkit.IsDiscordWebhook(s) {
                return s, true
        }
        return "", false
}

// parseConfigSource extracts the json_confg dict out of a Python payload
// source (builder template string or plain .py file).
func parseConfigSource(src string) (map[string]string, bool) {
        m := blockRe.FindStringSubmatch(src)
        if m == nil {
                return nil, false
        }
        fields := map[string]string{}
        for _, kv := range kvRe.FindAllStringSubmatch(m[1], -1) {
                key, val := kv[1], kv[2]
                if val == "" {
                        val = kv[3]
                }
                if name, ok := keyFields[key]; ok {
                        fields[name] = normalize(val)
                } else {
                        fields[key] = normalize(val)
                }
        }
        return fields, len(fields) > 0
}

// normalize strips the zero-width space the builder sometimes writes
// (analysis §9: '%\u200BAPI_LINK%').
func normalize(v string) string {
        return strings.ReplaceAll(v, "​", "")
}

func usContains(us []grabberkit.USString, sub string) bool {
        for _, s := range us {
                if strings.Contains(s.Text, sub) {
                        return true
                }
        }
        return false
}

func setHas(strs []string, v string) bool {
        for _, s := range strs {
                if s == v || strings.Contains(s, v) {
                        return true
                }
        }
        return false
}

func uniqueOf(xs []string) []string {
        seen := map[string]bool{}
        var out []string
        for _, x := range xs {
                if !seen[x] {
                        seen[x] = true
                        out = append(out, x)
                }
        }
        return out
}
