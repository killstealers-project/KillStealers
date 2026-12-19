// StealCExtractor — KillStealers family extractor for StealC
// (native MSVC x86/x64 MaaS stealer, v3.x generation; C++ builder-template
// stubs, RC4+base64 encrypted embedded config, JSON C2 over base64(RC4)
// envelopes; ecosystem disrupted in the May 2025 Operation Endgame wave).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [StealC] progress lines;
//      StealC_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3.3 static analysis of the StealC v3.6.0 kit,
// work/analysis/stealc):
//
//      The v3.x stub keeps NO config string in plaintext. Everything except
//      the build name and the per-template config token is stored as
//      base64(RC4(token, value)) NUL-padded slots in .rdata:
//
//        * build name: 1..27 printable chars, space-padded to exactly 27
//          bytes, NUL at +27 (the anchor the kit's own patcher greps for);
//        * config token: 8..32 alnum chars at +28..+64 — the RC4 key for
//          every config slot (e.g. 'Tk0alMrJECJQRvhMor' in the v3.6.0
//          templates, byte-verified x32+x64);
//        * slot 1: the bot<->panel traffic RC4 key (the panel's RC4_KEY
//          const — base64(RC4(token, 'xOd4wMqTVDQ4EvHfTWUkEI')) here);
//        * expiry quad: four 8-byte slots, each 4-char base64 ending '=',
//          decrypting to the 2-digit day/month/year parts of dd/mm/yyyy;
//        * the gate URL (the C2): base64(RC4(token, "http(s)://...")), a
//          NUL-padded slot sized for the URL — when an operator URL does
//          not fit, the kit patcher relocates it to a .rdata cave and
//          re-targets the .text xref (lea/mov/push), which this extractor
//          also handles via a whole-file slot scan;
//        * 400 more slots: the entire dynamic-resolution API table
//          (kernel32/advapi32/winhttp/bcrypt/NSS/gdiplus/... incl.
//          CryptUnprotectData, BCrypt AES-GCM loader, WriteProcessMemory/
//          QueueUserAPC hollowing), the C2 protocol vocabulary (opcode,
//          upload_file, part_index, access_token, self_delete,
//          take_screenshot, steal_steam/discord/outlook/foxmail/winscp),
//          the browser-grabber schema (Local State, Login Data, Web Data,
//          os_crypt, v10/v20, PK11SDR_Decrypt, cookies.sqlite), the Discord
//          token marker 'dQw4w9WgXcQ', the PowerShell download-string +
//          msiexec loader chains, the Steam ssfn*/config.vdf set.
//
//      Honest boundary: the per-operator target config (browsers, plugins,
//      file rules, self_delete/screenshot/loader flags) is NOT in the binary
//      — the stub requests it from the gate at runtime (opcode 'create') and
//      the panel answers with the flags in the RC4 envelope. Only the
//      stub-side static config is recovered here; the recovered gate URL and
//      traffic key are exactly the values the runtime exchange uses.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "bytes"
        "fmt"
        "os"
        "sort"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "StealC"

        nameLen   = 27 // kit constant: space-padded build-name field (patcher1.py NAME_MAX)
        tokenMax  = 32 // read_token(): alnum token 8..32 chars
        cfgWindow = 0x2400
)

// slot is one decrypted config entry: file offset of the base64 blob and
// its plaintext.
type slot struct {
        off   int
        plain []byte
}

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[StealC] usage: stealcextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[StealC] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[StealC] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
                fmt.Println("[StealC] not a PE file; nothing to do")
                return rep.EmitChecked()
        }
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[StealC] %v\n", err)
                return rep.EmitChecked()
        }

        // ---- candidate config blocks: 27-byte padded name + nearby token ------
        var cands []int
        for p := 0; p+nameLen+1 <= len(data); p++ {
                if data[p+nameLen] != 0 {
                        continue
                }
                w := data[p : p+nameLen]
                seenNonspace := false
                ok := true
                for _, c := range w {
                        if c < 0x20 || c >= 0x7f {
                                ok = false
                                break
                        }
                        if c != ' ' {
                                seenNonspace = true
                        }
                }
                if ok && seenNonspace {
                        cands = append(cands, p)
                }
        }
        fmt.Printf("[StealC] name-anchor candidates: %d\n", len(cands))

        var (
                name   string
                token  string
                slots  []slot
                cfgOff int
        )
        for _, p := range cands {
                tok, tokEnd, ok := readToken(data, p)
                if !ok {
                        continue
                }
                ss := decodeSlots(data, tokEnd, tok, cfgWindow)
                if len(ss) == 0 {
                        continue
                }
                // cryptographic validation: the expiry quad + an http(s) URL
                // must decrypt under this token for this to be a StealC block.
                quad := findExpiryQuad(ss)
                if len(quad) != 4 {
                        continue
                }
                url := findURLSlot(ss)
                if url == "" {
                        url = scanWholeFileURL(data, tok)
                }
                if url == "" {
                        continue
                }
                name = strings.TrimRight(string(data[p:p+nameLen]), " ")
                token = tok
                slots = ss
                cfgOff = p
                break
        }

        if token == "" {
                fmt.Println("[StealC] no StealC config block (padded-name anchor + token + decryptable expiry/URL quad); not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true

        arch := "x64"
        if !pe.IsPE32Plus {
                arch = "x86"
        }
        _, hasFP := pe.Section(".fptable")

        fields := map[string]any{
                "build_name":  name,
                "rc4_token":   token,
                "config_off":  fmt.Sprintf("0x%X", cfgOff),
                "arch":        arch,
                "sections":    sectionCensus(pe),
                "has_fptable": hasFP,
        }

        // expiry quad -> dd/mm/yyyy
        quad := findExpiryQuad(slots)
        expiry := string(quad[0].plain) + "/" + string(quad[1].plain) + "/" + string(quad[2].plain) + string(quad[3].plain)
        fields["expiry"] = expiry
        rep.Iocs.Other = append(rep.Iocs.Other, "build_name="+name, "expiry="+expiry)

        // gate URL (the static C2)
        url := findURLSlot(slots)
        if url == "" {
                url = scanWholeFileURL(data, token)
                fields["gate_url_source"] = "relocated slot (whole-file RC4 slot scan; the kit patcher moves long URLs into .rdata caves)"
        }
        if url != "" {
                fields["gate_url"] = url
                rep.AddIoc(url)
        }

        // slot 1 = the bot<->panel traffic RC4 key in this generation
        if len(slots) > 0 && isKeyish(slots[0].plain) {
                k := string(slots[0].plain)
                fields["traffic_rc4_key"] = k
                fields["traffic_key_source"] = "first config slot after the token; panel side: the RC4_KEY envelope const"
                rep.Iocs.Other = append(rep.Iocs.Other, "traffic_rc4_key="+k)
                rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                        Scheme: "RC4 + base64 config slots (per-template token); RC4 envelope for C2 traffic",
                        KeyHex: fmt.Sprintf("%x", []byte(token)),
                        Notes:  "config token plaintext in .rdata; slot 1 carries the bot<->panel traffic RC4 key (envelope: base64(RC4(key, JSON)))",
                })
        }

        // decoded inventory: API table, protocol vocabulary, grabber schema
        fields["decoded_slots"] = len(slots)
        fields["decoded_stats"] = slotStats(slots)
        fields["markers"] = markerHits(slots)

        // bounded sample of the decoded string table
        var sample []string
        for _, s := range slots {
                if len(s.plain) >= 3 && grabberkit.IsMostlyPrintable(s.plain) {
                        sample = append(sample, string(s.plain))
                }
        }
        sort.Strings(sample)
        if len(sample) > 160 {
                sample = sample[:160]
        }
        fields["strings_sample"] = sample

        rep.Components = append(rep.Components,
                grabberkit.Comp{Type: "stub", Detail: fmt.Sprintf("StealC v3.x native stub (MSVC %s, RC4+base64 config table in .rdata at 0x%X)", arch, cfgOff)},
                grabberkit.Comp{Type: "exfil", Detail: "HTTP(S) POST JSON in base64(RC4(traffic_key, ...)) envelopes to the gate; opcodes create/upload_file/done/loader; chunked file upload (part_index/total_parts); gate answers HTTP 403 on any rejection"},
                grabberkit.Comp{Type: "loader", Detail: "process hollowing / APC injection cluster (WriteProcessMemory, QueueUserAPC, VirtualAllocEx, CreateProcessA) + PowerShell download-string and msiexec /passive chains (all RC4-encrypted in the string table)"},
        )
        if hasFP {
                rep.Components = append(rep.Components, grabberkit.Comp{Type: "antianalysis", Detail: ".fptable section (fingerprint table; zero-filled on disk in this corpus)"})
        }

        rep.ConfigNotes = "StealC v3.x keeps every config string RC4-encrypted " +
                "(base64-wrapped slots keyed by the embedded per-template token): the " +
                "gate URL, the bot<->panel traffic RC4 key, the dd/mm/yyyy expiry quad " +
                "and a 400-slot string table (dynamic-resolution API table, C2 protocol " +
                "vocabulary, browser-grabber schema, loader chains) all decrypt statically " +
                "— recovered here in full. The per-operator target config (browsers, " +
                "plugins, file rules and the self_delete/take_screenshot/loader/steal_* " +
                "flags) is served by the panel at runtime in the 'create' opcode " +
                "response and is not part of the binary. Earlier v1/RC4-numeric-key " +
                "generations (e.g. the 2023 Petshop lineage) are not covered by this " +
                "extractor."
        rep.Notes = "Gate URL + traffic RC4 key are the exact static components of " +
                "the runtime exchange; with them an analyst can decrypt captured " +
                "bot<->panel traffic (envelope = base64(RC4(traffic_key, JSON))) and " +
                "attribute the build to its operator campaign (build_name)."

        rep.Config = fields
        fmt.Printf("[StealC] identified=true build=%q token=%q expiry=%s gate=%s slots=%d\n",
                name, token, expiry, strOr(fields, "gate_url", "<relocated/none>"), len(slots))
        return rep.EmitChecked()
}

// readToken finds the alnum config token in cfg+28..cfg+64 (mirrors the
// kit patcher's read_token window; x86 builds put it at cfg+28, x64 builds
// align it to cfg+32) and returns it with the offset of the byte just past
// its terminating NUL — the first real config slot starts there (skipping
// any alignment NUL padding), so the slot walk must not re-swallow the
// token itself (B64Std is padding-tolerant, and an 18-char alnum token
// decodes as base64 well enough to fake a slot).
func readToken(data []byte, cfg int) (string, int, bool) {
        if cfg+64 > len(data) {
                return "", 0, false
        }
        i := cfg + 28
        for i < cfg+64 {
                if data[i] == 0 {
                        i++
                        continue
                }
                j := i
                for j < len(data) && isAlnum(data[j]) {
                        j++
                }
                if j-i >= 8 && j-i <= tokenMax && j < len(data) && data[j] == 0 {
                        return string(data[i:j]), j + 1, true
                }
                if j == i {
                        j++
                }
                i = j
        }
        return "", 0, false
}

// decodeSlots walks NUL-separated base64 tokens in start..start+span and
// returns those that RC4-decrypt (with token) to non-empty plaintext.
// start is the offset just past the config token's NUL — the walk begins
// at the first real slot (the bot<->panel traffic RC4 key in this
// generation), never at the token itself.
func decodeSlots(data []byte, start int, token string, span int) []slot {
        var out []slot
        end := start + span
        if end > len(data) {
                end = len(data)
        }
        i := start
        for i < end {
                if data[i] == 0 {
                        i++
                        continue
                }
                j := bytes.IndexByte(data[i:end], 0)
                if j < 0 {
                        break
                }
                raw := data[i : i+j]
                off := i
                i += j + 1
                if len(raw) < 4 || len(raw) > 1024 || !isB64(raw) {
                        continue
                }
                ct, err := grabberkit.B64Std(string(raw))
                if err != nil {
                        continue
                }
                plain := grabberkit.RC4Crypt([]byte(token), ct)
                if len(plain) == 0 {
                        continue
                }
                out = append(out, slot{off: off, plain: plain})
        }
        return out
}

// findExpiryQuad looks for four positionally-adjacent slots that each
// decrypt to exactly two ASCII digits (the dd/mm/yyyy quad).
func findExpiryQuad(ss []slot) []slot {
        digits := func(b []byte) bool {
                return len(b) == 2 && b[0] >= '0' && b[0] <= '9' && b[1] >= '0' && b[1] <= '9'
        }
        for i := 0; i+3 < len(ss); i++ {
                if digits(ss[i].plain) && digits(ss[i+1].plain) && digits(ss[i+2].plain) && digits(ss[i+3].plain) {
                        return ss[i : i+4]
                }
        }
        return nil
}

func findURLSlot(ss []slot) string {
        for _, s := range ss {
                if grabberkit.IsHTTPURL(string(s.plain)) {
                        return string(s.plain)
                }
        }
        return ""
}

// scanWholeFileURL covers the patcher's URL relocation: any b64-looking
// NUL-terminated run anywhere in the file that decrypts (with the token)
// to an http(s) URL.
func scanWholeFileURL(data []byte, token string) string {
        for _, s := range grabberkit.ASCIIStrings(data, 12) {
                if len(s) > 512 || !isB64([]byte(s)) {
                        continue
                }
                ct, err := grabberkit.B64Std(s)
                if err != nil {
                        continue
                }
                plain := grabberkit.RC4Crypt([]byte(token), ct)
                if grabberkit.IsHTTPURL(string(plain)) {
                        return string(plain)
                }
        }
        return ""
}

// slotStats buckets the decoded table.
func slotStats(ss []slot) map[string]int {
        st := map[string]int{"total": len(ss), "printable": 0, "api_like": 0, "dll_names": 0, "protocol_keys": 0, "registry_paths": 0, "fs_paths": 0}
        for _, s := range ss {
                p := s.plain
                if grabberkit.IsMostlyPrintable(p) {
                        st["printable"]++
                }
                str := string(p)
                switch {
                case strings.HasSuffix(str, ".dll"):
                        st["dll_names"]++
                case isAPIish(str):
                        st["api_like"]++
                }
                switch {
                case strings.HasPrefix(str, "SOFTWARE\\") || strings.HasPrefix(str, "HARDWARE\\"):
                        st["registry_paths"]++
                case strings.Contains(str, ":\\\\") || strings.HasPrefix(str, "C:\\"):
                        st["fs_paths"]++
                }
                switch str {
                case "opcode", "upload_file", "create", "done", "loader", "data", "filename",
                        "part_index", "total_parts", "access_token", "hwid", "build", "success",
                        "blocked", "self_delete", "take_screenshot", "url", "run_as_admin",
                        "steal_steam", "steal_discord", "steal_outlook", "steal_foxmail", "steal_winscp",
                        "set_load", "loader_id":
                        st["protocol_keys"]++
                }
        }
        return st
}

// markerHits reports the semantic fingerprints of the decoded table.
func markerHits(ss []slot) map[string]bool {
        want := []struct{ needle, label string }{
                {"CryptUnprotectData", "dpapi_browser_decrypt"},
                {"PK11SDR_Decrypt", "firefox_nss"},
                {"dQw4w9WgXcQ", "discord_token_marker"},
                {"Local State", "chrome_local_state"},
                {"Login Data", "chrome_logins"},
                {"os_crypt", "chrome_os_crypt"},
                {"v10.txt", "chrome_v10_log"},
                {"ChainingModeGCM", "aes_gcm_loader"},
                {"WriteProcessMemory", "process_injection"},
                {"QueueUserAPC", "apc_injection"},
                {"RmStartSession", "restart_manager"},
                {"ssfn*", "steam_ssfn"},
                {"powershell.exe", "powershell_loader"},
                {"msiexec.exe", "msi_loader"},
                {"iex(New-Object Net.WebClient).DownloadString('", "ps_downloadstring"},
                {"%d/%m/%Y", "expiry_format"},
                {"cookies.sqlite", "firefox_cookies"},
                {"GetUserDefaultLangID", "geo_langid_gate"},
        }
        hits := map[string]bool{}
        for _, s := range ss {
                str := string(s.plain)
                for _, w := range want {
                        if !hits[w.label] && strings.Contains(str, w.needle) {
                                hits[w.label] = true
                        }
                }
        }
        return hits
}

// -------------------------------------------------------------- helpers --

func isAlnum(c byte) bool {
        return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isB64(b []byte) bool {
        for _, c := range b {
                if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
                        c == '+' || c == '/' || c == '=') {
                        return false
                }
        }
        return true
}

func isAPIish(s string) bool {
        if len(s) < 4 || len(s) > 64 {
                return false
        }
        for i := 0; i < len(s); i++ {
                c := s[i]
                if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
                        return false
                }
        }
        return s[0] >= 'A' && s[0] <= 'Z' // Win32 API naming
}

func isKeyish(b []byte) bool {
        if len(b) < 8 || len(b) > 64 {
                return false
        }
        hasUp, hasLow, hasDigit := false, false, false
        for _, c := range b {
                switch {
                case c >= 'A' && c <= 'Z':
                        hasUp = true
                case c >= 'a' && c <= 'z':
                        hasLow = true
                case c >= '0' && c <= '9':
                        hasDigit = true
                default:
                        return false
                }
        }
        return hasUp && hasLow && hasDigit
}

func sectionCensus(pe *grabberkit.PEFile) []string {
        var secs []string
        for _, s := range pe.Sections {
                secs = append(secs, fmt.Sprintf("%s(v %#x/r %#x)", s.Name, s.VirtualSize, s.RawSize))
        }
        return secs
}

func strOr(m map[string]any, k, def string) string {
        if v, ok := m[k]; ok {
                if s, ok := v.(string); ok {
                        return s
                }
        }
        return def
}
