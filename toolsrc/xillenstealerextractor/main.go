// XillenStealerExtractor — KillStealers family extractor for the Xillen
// Stealer V4.0 kit (Xillen Killers team; Telegram t.me/XillenAdapter,
// GitHub BengaminButton).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [XillenStealer] progress lines;
//      XillenStealer_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/xillenstealer):
// class AdvancedConfig (stealer.py L2406-2462) hardcodes the AUTHOR's
// Telegram bot token + chat id as env-var defaults
// ('8474305805:AAHZ...q9I' / '7368280792') — plaintext, no config crypto.
// The Electron builder (builder_backend.py modify_config) text-replaces
// `TG_BOT_TOKEN = "YOUR_BOT_TOKEN"` — a pattern that does NOT occur in
// stealer.py (rg-verified no-op), so every builder-made build keeps the
// author's token (leaked-source backdoor: the author's bot receives all
// logs). The builder DOES replace sleep/chunk/language and prepends a
// MODULES_CONFIG dict before `class AdvancedConfig:`. A shipped exe is a
// PyInstaller onefile (upx=True) whose main-script pyc marshal consts
// carry the token/chat id as plain strings.
//
// Extractor legs:
//  1. text/source: stealer.py -> AdvancedConfig parse (token/chat/lang/
//     toggles) + builder-injected MODULES_CONFIG; AntiDot / builder /
//     README component legs.
//  2. PyInstaller CArchive (robust cookie parse): flag-aware marshal
//     string scan of inflated entries + raw-byte Telegram-token regex;
//     MODULES_CONFIG presence => builder-made sample note (author token
//     retention unless hand-edited).
//  3. native PE without a CArchive (UPX-packed build): anchors + raw
//     token regex best-effort.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "bytes"
        "encoding/binary"
        "fmt"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.1.0"
        familyLabel = "XillenStealer"
)

// authorToken is the hardcoded default TG bot token of the shipped
// stealer.py (analysis w3 anchor): every builder-made build retains it
// because the builder's replace pattern is a no-op on this source.
const authorToken = "8474305805:AAHZ98s7nr9IAFQehnqh0x3iGV1OmVhTq9I"

// anchors from work/analysis/xillenstealer/anchors.json (all verified 0
// FP across the corpus).
type anchor struct {
        val    string
        weight int
}

var anchors = []anchor{
        {"XillenStealer", 3},                          // brand (README/AntiDot/pyc consts)
        {authorToken, 3},                              // author's default TG bot token
        {"Xillen Killers (t.me/XillenAdapter)", 3},     // report caption signature
        {"@xillenadapter", 3},                         // builder password
        {"xillen_crash.log", 2},                       // crash handler artifact
        {"system@xillen.com", 2},                       // fake SMS-from address
        {"XillenKernel", 2},                            // decoy kernel-driver service
        {"MODULES_CONFIG", 2},                         // builder-injected module dict
        {"XillenAntidote", 2},                         // companion cleaner class
        {"BengaminButton", 2},                         // actor GitHub account
        {"t.me/XillenAdapter", 2},                    // actor TG channel
}

var (
        tokenRe   = regexp.MustCompile(`[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}`)
        chatRe    = regexp.MustCompile(`^[0-9]{7,10}$`)
        tgTokSrc  = regexp.MustCompile(`TG_BOT_TOKEN',\s*'([^']+)'\)`)
        tgChatSrc = regexp.MustCompile(`TG_CHAT_ID',\s*'([0-9]{7,10})'\)`)
        langSrc   = regexp.MustCompile(`self\.TELEGRAM_LANGUAGE\s*=\s*"([^"]+)"`)
        sleepSrc  = regexp.MustCompile(`self\.SLEEP_BEFORE_START\s*=\s*([^\n]+)`)
        chunkSrc  = regexp.MustCompile(`self\.CHUNK_SIZE\s*=\s*([0-9 *]+)`)
        destrSrc  = regexp.MustCompile(`self\.SELF_DESTRUCT\s*=\s*(True|False)`)
        slowSrc   = regexp.MustCompile(`self\.SLOW_MODE\s*=\s*(True|False)`)
        antiDbgS  = regexp.MustCompile(`self\.ANTI_DEBUG_ENABLED\s*=\s*(True|False)`)
        antiVmSrc = regexp.MustCompile(`self\.ANTI_VM_ENABLED\s*=\s*(True|False)`)
        hammerS   = regexp.MustCompile(`self\.API_HAMMERING\s*=\s*(True|False)`)
        moduleRe  = regexp.MustCompile(`'([\w]+)'\s*:\s*(True|False)`)
        githubRe  = regexp.MustCompile(`https://github\.com/BengaminButton[^\s"'<>)]*`)
        ipifyRe   = regexp.MustCompile(`https://api\.ipify\.org`)
        ipapiRe   = regexp.MustCompile(`https://ipapi\.co/[^\s"'<>)]*`)
        tmeRe     = regexp.MustCompile(`t\.me/XillenAdapter`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[XillenStealer] usage: xillenstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[XillenStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[XillenStealer] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                if start, entries, pyver := findCArchive(data); len(entries) > 0 {
                        return handlePyInstaller(data, start, entries, pyver, rep)
                }
                return handleNative(data, rep)
        }
        if grabberkit.IsMostlyPrintable(data) || rawAnchorHits(data) {
                return handleText(data, rep)
        }
        fmt.Println("[XillenStealer] binary without known structure; not this family")
        return rep.EmitChecked()
}

// rawAnchorHits reports whether any family anchor string occurs raw in
// the bytes — UTF-8 text artifacts with heavy non-ASCII content (RU
// strings) fail the strict printable check but still carry ASCII
// anchors.
func rawAnchorHits(data []byte) bool {
        for _, a := range anchors {
                if bytes.Contains(data, []byte(a.val)) {
                        return true
                }
        }
        return false
}

// ------------------------------------------------------- identification --

func scoreStrings(strs []string) (int, []string) {
        score := 0
        seen := map[string]bool{}
        var hits []string
        for _, s := range strs {
                for _, a := range anchors {
                        if strings.Contains(s, a.val) && !seen[a.val] {
                                seen[a.val] = true
                                hits = append(hits, a.val)
                                score += a.weight
                        }
                }
        }
        return score, hits
}

func identified(score int) bool { return score >= 3 }

// ------------------------------------------------------------ PyInstaller --

// findCArchive locates the PyInstaller CArchive robustly for both the
// classic 24-byte cookie and the newer 88-byte cookie (magic + pkglen +
// toc + toclen + pyvers + 64-byte pylibname); appended data may trail
// the cookie, so the TOC-before-cookie method is primary.
func findCArchive(data []byte) (int, []grabberkit.PyEntry, int) {
        magic := []byte{'M', 'E', 'I', 0o14, 0o13, 0o12, 0o13, 0o16}
        cookiePos := bytes.LastIndex(data, magic)
        if cookiePos < 0 || cookiePos+24 > len(data) {
                return grabberkit.CArchive(data)
        }
        pkgLen := int(binary.BigEndian.Uint32(data[cookiePos+8:]))
        toc := int(binary.BigEndian.Uint32(data[cookiePos+12:]))
        tocLen := int(binary.BigEndian.Uint32(data[cookiePos+16:]))
        pyver := int(binary.BigEndian.Uint32(data[cookiePos+20:]))
        if pkgLen <= 0 || pkgLen > len(data) || tocLen < 18 {
                return grabberkit.CArchive(data)
        }
        cookieLens := []int{24, 88}
        if bytes.HasPrefix(data[cookiePos+24:], []byte("python")) {
                cookieLens = []int{88, 24}
        }
        if cookiePos-tocLen >= 0 {
                if entries := parseTOCAt(data, cookiePos-tocLen, tocLen); len(entries) > 0 {
                        if start := cookiePos - tocLen - toc; start >= 0 {
                                return start, entries, pyver
                        }
                }
        }
        for _, cookieLen := range cookieLens {
                start := cookiePos + cookieLen - pkgLen
                if start < 0 || toc < 0 {
                        continue
                }
                if entries := parseTOCAt(data, start+toc, tocLen); len(entries) > 0 {
                        return start, entries, pyver
                }
        }
        return grabberkit.CArchive(data)
}

// parseTOCAt walks a CArchive TOC (big-endian fixed entries) at tocAbs
// and requires it to be consumed exactly with sane fields.
func parseTOCAt(data []byte, tocAbs, tocLen int) []grabberkit.PyEntry {
        if tocAbs < 0 || tocAbs+tocLen > len(data) || tocLen < 18 {
                return nil
        }
        end := tocAbs + tocLen
        p := tocAbs
        var entries []grabberkit.PyEntry
        for p+18 <= end {
                entryLen := int(binary.BigEndian.Uint32(data[p:]))
                if entryLen < 18 || p+entryLen > end {
                        return nil
                }
                e := grabberkit.PyEntry{
                        Pos:       int(binary.BigEndian.Uint32(data[p+4:])),
                        CmprLen:   int(binary.BigEndian.Uint32(data[p+8:])),
                        UncmprLen: int(binary.BigEndian.Uint32(data[p+12:])),
                        Flag:      data[p+16],
                        Type:      data[p+17],
                        Name:      string(bytes.TrimRight(data[p+18:p+entryLen], "\x00")),
                }
                if e.CmprLen > len(data) || e.CmprLen < 0 || e.Pos < 0 || e.Pos > len(data) {
                        return nil
                }
                entries = append(entries, e)
                p += entryLen
        }
        if p != end || len(entries) < 2 {
                return nil
        }
        return entries
}

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
        fmt.Printf("[XillenStealer] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)

        strs := grabberkit.ASCIIStrings(data, 6)
        strs = append(strs, grabberkit.WideStrings(data, 5)...)
        for i := range entries {
                strs = append(strs, entries[i].Name)
                if entries[i].CmprLen > 8<<20 {
                        continue
                }
                switch entries[i].Type {
                case 's', 'm':
                        if buf, ok := grabberkit.EntryData(data, start, entries[i]); ok && len(buf) > 0 {
                                strs = append(strs, scanPycStrings(buf)...)
                        }
                case 'z':
                        if buf, ok := grabberkit.EntryData(data, start, entries[i]); ok && len(buf) > 0 {
                                for _, me := range grabberkit.PYZEntries(buf) {
                                        if mod := grabberkit.PYZModuleData(buf, me); len(mod) > 0 {
                                                strs = append(strs, scanPycStrings(mod)...)
                                        }
                                }
                        }
                }
        }

        score, hits := scoreStrings(strs)
        if !identified(score) {
                fmt.Println("[XillenStealer] PyInstaller archive without Xillen markers; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[XillenStealer] identified via %s (score %d)\n", strings.Join(hits, ","), score)
        rep.Variant = "built_sample"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type: "pyinstaller-stub", Version: fmt.Sprintf("python %d", pyver),
                Detail: fmt.Sprintf("Xillen Stealer V4.0 victim stub, %d CArchive entries", len(entries))})

        // Telegram token: string constants first, then the raw-byte fallback
        // (works over uncompressed CArchive bytes per the analysis).
        token := ""
        chat := ""
        for i, s := range strs {
                if m := tokenRe.FindString(s); m != "" {
                        token = m
                        for j := i + 1; j <= i+8 && j < len(strs); j++ {
                                if chatRe.MatchString(strs[j]) {
                                        chat = strs[j]
                                        break
                                }
                        }
                        break
                }
        }
        if token == "" {
                if m := tokenRe.FindString(string(data)); m != "" {
                        token = m
                }
        }
        if chat == "" {
                for _, s := range strs {
                        if chatRe.MatchString(s) {
                                chat = s
                                break
                        }
                }
        }

        fields := map[string]string{}
        builderMade := false
        for _, s := range strs {
                if strings.Contains(s, "MODULES_CONFIG") {
                        builderMade = true
                        break
                }
        }
        if token != "" {
                fields["tg_bot_token"] = token // IOC added by the harvest sweep
        }
        if chat != "" {
                fields["tg_chat_id"] = chat
                rep.AddIoc(chat)
        }
        if builderMade {
                fields["builder_made"] = "yes"
                if token == authorToken {
                        rep.ConfigNotes = "builder-made sample (MODULES_CONFIG injected): the builder's TG_BOT_TOKEN replace pattern does not occur in this source revision, so the AUTHOR's hardcoded bot token is retained — the author's bot receives all logs (leaked-source backdoor effect, verified in the analysis)"
                } else if token != "" {
                        rep.ConfigNotes = "builder-made sample (MODULES_CONFIG injected) with an operator-edited token (hand-edited stealer.py or env vars)"
                }
        } else if rep.ConfigNotes == "" {
                rep.ConfigNotes = "plain stub build (no MODULES_CONFIG): kit-source defaults in the pyc constants"
        }
        if len(fields) > 0 {
                rep.Config["fields"] = fields
        }
        harvestIOCs(strs, rep)
        fmt.Printf("[XillenStealer] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// ---------------------------------------------------- marshal string scan --

// scanPycStrings is a flag-bit-aware linear marshal string scanner (a
// MarshalStringsFast twin that also matches type bytes with the marshal
// FLAG_REF bit set, which real pycs use for first occurrences).
func scanPycStrings(m []byte) []string {
        var out []string
        i := 0
        for i+2 < len(m) {
                c := m[i] & 0x7f
                switch c {
                case 'z', 'Z': // short ascii/interned (1-byte len)
                        l := int(m[i+1])
                        if l >= 1 && i+2+l <= len(m) && printableASCII(m[i+2:i+2+l]) {
                                out = append(out, string(m[i+2:i+2+l]))
                                i += 2 + l
                                continue
                        }
                case 'a', 'A', 's', 't', 'u': // 4-byte len
                        if i+5 <= len(m) {
                                l := int(binary.LittleEndian.Uint32(m[i+1:]))
                                if l >= 1 && l < 1<<22 && i+5+l <= len(m) && printableASCII(m[i+5:i+5+l]) {
                                        out = append(out, string(m[i+5:i+5+l]))
                                        i += 5 + l
                                        continue
                                }
                        }
                }
                i++
        }
        return out
}

func printableASCII(b []byte) bool {
        n := 0
        for _, c := range b {
                if c >= 0x20 && c < 0x7f {
                        n++
                }
        }
        return n*10 >= len(b)*9
}

// ---------------------------------------------------------------- native --

func handleNative(data []byte, rep *grabberkit.Report) error {
        strs := grabberkit.ASCIIStrings(data, 6)
        strs = append(strs, grabberkit.WideStrings(data, 5)...)
        // Raw-byte token regex fallback (works over uncompressed regions).
        if m := tokenRe.FindString(string(data)); m != "" {
                strs = append(strs, m)
        }
        score, hits := scoreStrings(strs)
        if !identified(score) {
                fmt.Println("[XillenStealer] native PE without Xillen markers; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[XillenStealer] identified via %s (score %d)\n", strings.Join(hits, ","), score)
        rep.Variant = "packed_or_native"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "native-pe",
                Detail: "Xillen identity strings present without a visible CArchive (likely UPX-packed build; PyInstaller spec ships upx=True)"})
        fields := map[string]string{}
        for _, s := range strs {
                if m := tokenRe.FindString(s); m != "" {
                        fields["tg_bot_token"] = m
                        rep.AddIoc(m)
                        break
                }
        }
        if len(fields) > 0 {
                rep.Config["fields"] = fields
        }
        rep.ConfigNotes = "no CArchive visible: token regex ran over raw bytes; full pyc-constant config needs an unpacked image (documented boundary)"
        harvestIOCs(strs, rep)
        fmt.Printf("[XillenStealer] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// ------------------------------------------------------------------ text --

func handleText(data []byte, rep *grabberkit.Report) error {
        text := string(data)
        score, hits := scoreStrings([]string{text})
        if !identified(score) {
                fmt.Println("[XillenStealer] no Xillen anchors in text artifact; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[XillenStealer] identified via %s (score %d)\n", strings.Join(hits, ","), score)

        switch {
        case strings.Contains(text, "XillenAntidote"):
                return reportAntidote(text, rep)
        case strings.Contains(text, "MODULES_CONFIG") && strings.Contains(text, "PASSWORD"):
                return reportBuilderBackend(text, rep)
        case strings.Contains(text, "os.environ.get('TG_BOT_TOKEN'"):
                return reportStubSource(text, rep)
        }
        return reportKitDocs(text, rep)
}

func reportStubSource(text string, rep *grabberkit.Report) error {
        fields := map[string]string{}
        var modules []string

        // AdvancedConfig defaults.
        if m := tgTokSrc.FindStringSubmatch(text); m != nil {
                fields["tg_bot_token"] = m[1]
                rep.AddIoc(m[1])
        }
        if m := tgChatSrc.FindStringSubmatch(text); m != nil {
                fields["tg_chat_id"] = m[1]
                rep.AddIoc(m[1])
        }
        if m := langSrc.FindStringSubmatch(text); m != nil {
                fields["telegram_language"] = m[1]
        }
        if m := sleepSrc.FindStringSubmatch(text); m != nil {
                fields["sleep_before_start"] = strings.TrimSpace(m[1])
        }
        if m := chunkSrc.FindStringSubmatch(text); m != nil {
                fields["chunk_size"] = strings.TrimSpace(m[1])
        }
        toggles := []struct {
                name string
                rx   *regexp.Regexp
        }{
                {"self_destruct", destrSrc},
                {"slow_mode", slowSrc},
                {"anti_debug", antiDbgS},
                {"anti_vm", antiVmSrc},
                {"api_hammering", hammerS},
        }
        for _, t := range toggles {
                if m := t.rx.FindStringSubmatch(text); m != nil {
                        fields[t.name] = m[1]
                }
        }

        // Builder-injected MODULES_CONFIG (dist/<name>.py build leak).
        if i := strings.Index(text, "MODULES_CONFIG"); i >= 0 {
                body := text[i:]
                if j := strings.Index(body, "\n}"); j >= 0 {
                        body = body[:j]
                }
                for _, m := range moduleRe.FindAllStringSubmatch(body, 64) {
                        mod := m[1] + "=" + m[2]
                        modules = append(modules, mod)
                }
                if len(modules) > 0 {
                        rep.Config["modules_config"] = modules
                        fields["builder_made"] = "yes"
                }
        }
        if fields["tg_bot_token"] == authorToken && len(modules) == 0 {
                fields["author_default_token"] = "yes (builder replace is a no-op on this revision; every builder-made build exfiltrates to the author's bot)"
        }
        rep.Variant = "stub_source"
        if len(modules) > 0 {
                rep.Variant = "built_source"
        }
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub-source",
                Detail: fmt.Sprintf("Xillen stealer.py (class AdvancedConfig), %d config fields", len(fields))})
        if len(fields) > 0 {
                rep.Config["fields"] = fields
        }
        if rep.ConfigNotes == "" {
                rep.ConfigNotes = "plaintext config (no family crypto); TG token/chat id are env-var defaults hardcoded in source"
        }
        harvestIOCs([]string{text}, rep)
        fmt.Printf("[XillenStealer] identified=true variant=%s fields=%d modules=%d iocs=%d\n",
                rep.Variant, len(fields), len(modules), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

func reportAntidote(text string, rep *grabberkit.Report) error {
        rep.Variant = "antidote_tool"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "antidote",
                Detail: "XillenStealerAntiDot.py self-cleaner (kills stealer processes/services by signature)"})
        rep.ConfigNotes = "companion tool; no operator config"
        harvestIOCs([]string{text}, rep)
        fmt.Printf("[XillenStealer] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
        return rep.EmitChecked()
}

func reportBuilderBackend(text string, rep *grabberkit.Report) error {
        rep.Variant = "builder_backend_source"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "builder",
                Detail: "Electron builder sidecar (stdin JSON): password-gated; injects MODULES_CONFIG + PyInstaller compile"})
        rep.ConfigNotes = "builder artifact: operator values arrive over stdin at build time; the TG_BOT_TOKEN replace pattern ('YOUR_BOT_TOKEN') does not occur in the shipped stealer.py, so token replacement is a no-op and builds keep the author's token"
        if strings.Contains(text, "@xillenadapter") {
                rep.AddIoc("builder password @xillenadapter (sha256 gate)")
        }
        harvestIOCs([]string{text}, rep)
        fmt.Printf("[XillenStealer] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
        return rep.EmitChecked()
}

func reportKitDocs(text string, rep *grabberkit.Report) error {
        rep.Variant = "kit_docs"
        rep.ConfigNotes = "documentation artifact; no config"
        harvestIOCs([]string{text}, rep)
        fmt.Printf("[XillenStealer] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// -------------------------------------------------------------- IOC sweep --

func harvestIOCs(strs []string, rep *grabberkit.Report) {
        seen := map[string]bool{}
        add := func(v string) {
                if v == "" || seen[v] {
                        return
                }
                seen[v] = true
                rep.AddIoc(v)
        }
        for _, s := range strs {
                for _, m := range tokenRe.FindAllString(s, 4) {
                        add(m)
                }
                for _, m := range githubRe.FindAllString(s, 4) {
                        add(m)
                }
                for _, m := range ipifyRe.FindAllString(s, 2) {
                        add(m)
                }
                for _, m := range ipapiRe.FindAllString(s, 2) {
                        add(m)
                }
                if tmeRe.MatchString(s) {
                        add("actor telegram channel https://t.me/XillenAdapter")
                }
                if strings.Contains(s, authorToken) {
                        add("author default bot token retained (author's bot receives logs of un-customized builds)")
                }
        }
}

// ------------------------------------------------------------------ misc --

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
