// RoseStealerExtractor — KillStealers family extractor for the
// Rose-Stealer kit (0xrose / rose-dll, v2.3; Python 3 Discord-token
// stealer + swiss-army malware builder: Rose-RAT + Knight-RAT, Fernet
// ransomware, XMR miner, webcam, anti-VM, site blocker; PyInstaller
// onefile with optional BlankOBF/pycloak + UPX + SigThief + pumper).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [RoseStealer] progress
//      lines; RoseStealer_extractor_output.json written to the CWD and
//      announced with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to
//      completion (even when the sample is not this family); non-zero
//      only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/rose-stealer):
// the whole config lives in the stub's `class Config.__init__`
// (rose.py:63-111) as literal placeholders the builder text-replaces
// (builder.py:170-215):
//
//      self.webhook = "WEBHOOK_URL"
//      self.rose_discord_rat_socket_link = "ROSE_DISCORD_RAT_SOCKET_LINK"
//      self.knight_discord_rat_bot_token = "KNIGHT_DISCORD_RAT_BOT_TOKEN"
//      self.knight_discord_rat_channel_id = "KNIGHT_DISCORD_RAT_CHANNEL_ID"
//      self.knight_discord_rat_prefix = "KNIGHT_DISCORD_RAT_PREFIX"
//      self.ransomware_email_adress = "RANS0MWARE_EMAIL"
//      self.ransomware_monero_wallet_adress = "RANSOMWARE_MONERO_ADRESS_"
//      self.ransomware_discord_webhook_url = "RANSOMWARE_WEBHOOKURL"
//      self.ransomware_amount_of_money = "RANSOMWARE_AMOUNT_0F_MONEY"
//      self.xmr_adress = "wallet_adressss"
//      self.spread_malware_msg = "SPRMALWARE_MSFG"
//      + ~24 "<field> = False" boolean toggles (builder rewrites to True)
//
// In a shipped PyInstaller onefile these are plain strings/booleans of
// the compiled rose pyc (entry script / PYZ member); NO config crypto
// (ransomware uses a per-victim Fernet key posted to the webhook;
// Chrome creds are DPAPI + AES-GCM).
//
// Identification needs the family-specific anchors (anchors.json
// weight-3 set): "Rose-Stealer | t.me/rosegrabber" (webhook name/footer,
// every build), and the placeholder tokens KNIGHT_DISCORD_RAT_BOT_TOKEN
// / RANS0MWARE_EMAIL / SPRMALWARE_MSFG / ROSE_DISCORD_RAT_SOCKET_LINK;
// weight-2: ".rose.encrypted" and "rose-dll/Rose-Stealer" GitHub raw
// URLs. Rdimo injection-lineage markers (%WEBHOOK%,
// discord_desktop_core-1) never identify alone.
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
        familyLabel = "RoseStealer"
)

type anchor struct {
        val    string
        weight int
        uniq   bool
}

// Identification anchors from work/analysis/rose-stealer/anchors.json.
var anchors = []anchor{
        {"Rose-Stealer | t.me/rosegrabber", 3, true}, // webhook name/footer (every build)
        {"KNIGHT_DISCORD_RAT_BOT_TOKEN", 3, true},    // builder placeholder token
        {"RANS0MWARE_EMAIL", 3, true},                // leetspeak ransomware placeholder
        {"SPRMALWARE_MSFG", 3, true},                 // spread-message placeholder
        {"ROSE_DISCORD_RAT_SOCKET_LINK", 3, true},    // rose-rat placeholder
        {".rose.encrypted", 2, true},                // ransomware file extension
        {"rose-dll/Rose-Stealer", 2, true},           // GitHub raw asset URLs
        {"%WEBHOOK%", 1, false},                      // Rdimo injection lineage
        {"discord_desktop_core-1", 1, false},         // Rdimo injection replace trick
}

// stringConfigFields maps the Config class assignments to report keys
// (rose.py:63-111; builder.py:170-215 replacement table).
var stringConfigFields = map[string]string{
        "webhook":                     "webhook",
        "rose_discord_rat_socket_link": "rose_rat_socket_link",
        "knight_discord_rat_bot_token": "knight_rat_bot_token",
        "knight_discord_rat_channel_id": "knight_rat_channel_id",
        "knight_discord_rat_prefix":   "knight_rat_prefix",
        "ransomware_email_adress":     "ransomware_email",
        "ransomware_monero_wallet_adress": "ransomware_monero_wallet",
        "ransomware_discord_webhook_url": "ransomware_webhook_url",
        "ransomware_amount_of_money":  "ransomware_amount",
        "xmr_adress":                  "xmr_wallet",
        "spread_malware_msg":          "spread_message",
}

// toggleFields are the ~24 boolean feature toggles of the Config class.
var toggleFields = []string{
        "debug_mode", "rose_discord_rat", "knight_discord_rat", "ransomware",
        "discord_ping", "injection", "token_stealing", "browser_stealing",
        "deviceinf_stealing", "ipinf_stealing", "roblox_stealing", "screenshot",
        "start_up", "xmr_miner", "fake_error", "nitro_auto_buy", "uac_bypass",
        "antivm", "webcam", "spread_malware", "rose_melt_stub", "games",
        "ts_bsod", "bbcrash", "disable_protectors", "block_sites",
}

// Kit IOC constants (analysis §7).
var kitIocConsts = []string{
        "t.me/rosegrabber",
        "https://raw.githubusercontent.com/rose-dll/Rose-Stealer/main/resources/data/obf-injection.js",
        "https://raw.githubusercontent.com/rose-dll/Rose-Stealer/main/resources/assets/rose.png",
        "https://github.com/xmrig/xmrig/releases/download/v6.21.0/xmrig-6.21.0-gcc-win64.zip",
        "de.monero.herominers.com:1111",
}

var (
        webhookRe = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+`)
        socketRe  = regexp.MustCompile(`wss?://[A-Za-z0-9.\-]+(?::\d+)?(?:/[A-Za-z0-9._\-/]*)?`)
        tokenRe   = regexp.MustCompile(`\d{9,10}:[A-Za-z0-9_-]{30,45}`)
        xmrRe     = regexp.MustCompile(`4[123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz]{94,105}`)
        // self.<field> = "<value>" (Config class assignments).
        selfStrRe   = regexp.MustCompile(`(?m)^\s*self\.([a-z_]+)\s*=\s*"([^"]*)"`)
        selfBoolRe  = regexp.MustCompile(`(?m)^\s*self\.([a-z_]+)\s*=\s*(True|False)\s*$`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[RoseStealer] usage: rosestealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[RoseStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[RoseStealer] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                if start, entries, pyver := findCArchive(data); start != 0 && len(entries) > 0 {
                        return handlePyInstaller(data, start, entries, pyver, rep)
                }
                fmt.Println("[RoseStealer] PE file without a PyInstaller CArchive; not this family")
                return rep.EmitChecked()
        }
        return handleSource(data, rep)
}

// findCArchive is the robust PyInstaller locator (TOC directly before the
// cookie, 24- and 64-byte cookie layouts, tolerates appended certs —
// SigThief-forged certs are appended after the cookie here).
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
        if tocLen >= 18 && cookiePos-tocLen >= 0 {
                if entries := parseTOCAt(data, cookiePos-tocLen, tocLen); len(entries) > 0 {
                        if start := cookiePos - tocLen - toc; start >= 0 {
                                return start, entries, pyver
                        }
                }
        }
        if pkgLen > 0 && pkgLen <= len(data) {
                for _, cookieLen := range []int{64, 24} {
                        start := cookiePos + cookieLen - pkgLen
                        if start < 0 || toc < 0 {
                                continue
                        }
                        if entries := parseTOCAt(data, start+toc, tocLen); len(entries) > 0 {
                                return start, entries, pyver
                        }
                }
        }
        return grabberkit.CArchive(data)
}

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
                        break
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

// scoreAnchors scans candidate strings for the anchor set.
func scoreAnchors(cands []string) (int, []string) {
        score := 0
        var hits []string
        seen := map[string]bool{}
        for _, a := range anchors {
                for _, c := range cands {
                        if strings.Contains(c, a.val) && !seen[a.val] {
                                seen[a.val] = true
                                hits = append(hits, a.val)
                                score += a.weight
                                break
                        }
                }
        }
        return score, hits
}

// identified requires at least one weight-3 family-exclusive anchor.
func identified(score int, hits []string) bool {
        if score < 3 {
                return false
        }
        for _, a := range anchors {
                if a.uniq && a.weight >= 3 {
                        for _, h := range hits {
                                if h == a.val {
                                        return true
                                }
                        }
                }
        }
        return false
}

// ---------------------------------------------------------------- source --

func handleSource(data []byte, rep *grabberkit.Report) error {
        text := string(data)
        score, hits := scoreAnchors([]string{text})
        if !identified(score, hits) {
                if len(hits) > 0 {
                        fmt.Printf("[RoseStealer] only weak/shared markers (%s); below the anchor gate; not identified\n", strings.Join(hits, ","))
                } else {
                        fmt.Println("[RoseStealer] no Rose-Stealer anchors; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[RoseStealer] identified source via %s (score %d)\n", strings.Join(hits, ","), score)

        fields := map[string]string{}
        seenIoc := map[string]bool{}
        var placeholders []string
        toggles := map[string]string{}

        // Builder detection: the builder carries the replace-table literals
        // and drives PyInstaller itself.
        isBuilder := strings.Contains(text, `replace("WEBHOOK_URL"`) && strings.Contains(text, "ROSE_DISCORD_RAT_SOCKET_LINK")

        // String slots: self.<field> = "<value>".
        for _, m := range selfStrRe.FindAllStringSubmatch(text, -1) {
                key, ok := stringConfigFields[m[1]]
                if !ok {
                        continue
                }
                fields[key] = m[2]
                if m[2] == "" {
                        continue
                }
                switch {
                case m[2] == "WEBHOOK_URL", m[2] == "ROSE_DISCORD_RAT_SOCKET_LINK",
                        m[2] == "KNIGHT_DISCORD_RAT_BOT_TOKEN", m[2] == "KNIGHT_DISCORD_RAT_CHANNEL_ID",
                        m[2] == "KNIGHT_DISCORD_RAT_PREFIX", m[2] == "RANS0MWARE_EMAIL",
                        m[2] == "RANSOMWARE_MONERO_ADRESS_", m[2] == "RANSOMWARE_WEBHOOKURL",
                        m[2] == "RANSOMWARE_AMOUNT_0F_MONEY", m[2] == "wallet_adressss",
                        m[2] == "SPRMALWARE_MSFG":
                        placeholders = append(placeholders, m[2])
                case webhookRe.MatchString(m[2]):
                        rep.AddIoc(m[2])
                case tokenRe.MatchString(m[2]) && grabberkit.IsTelegramToken(m[2]):
                        rep.AddIoc(m[2])
                case socketRe.MatchString(m[2]):
                        rep.AddIoc(m[2])
                case xmrRe.MatchString(m[2]):
                        rep.AddIoc(m[2])
                default:
                        if strings.Contains(m[2], "@") || strings.HasPrefix(m[2], "$") {
                                rep.AddIoc(m[2])
                        }
                }
        }
        // Boolean toggles: self.<field> = False/True.
        for _, m := range selfBoolRe.FindAllStringSubmatch(text, -1) {
                if isToggleField(m[1]) {
                        toggles[m[1]] = strings.ToLower(m[2])
                }
        }
        if len(toggles) > 0 {
                rep.Config["toggles"] = toggles
        }
        // Kit IOC constants.
        for _, ioc := range kitIocConsts {
                if strings.Contains(text, ioc) && !seenIoc[ioc] {
                        seenIoc[ioc] = true
                        rep.AddIoc(ioc)
                }
        }

        switch {
        case isBuilder:
                rep.Variant = "builder"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "builder",
                        Detail: "Rose-Stealer builder.py (text-replace placeholder table + '<field> = False' toggles -> PyInstaller onefile; optional BlankOBF/pycloak, UPX 4.1.0, SigThief, pumper)"})
                fields["build_chain"] = "text-replace WEBHOOK_URL/ROSE_RAT/KNIGHT_RAT/RANSOMWARE slots + 24 toggles -> pyinstaller onefile (+optional blankobf/pycloak/upx/sigthief/pumper)"
                fields["webhook_normalization"] = "discordapp.com->discord.com; strip canary./ptb. (builder.py:84-89)"
                rep.ConfigNotes = "builder artifact: the Config placeholders are text-replaced before the PyInstaller compile (no crypto)"
        default:
                rep.Variant = "stub_source"
                if len(placeholders) > 0 {
                        rep.Variant = "unbuilt_stub"
                        rep.Config["placeholder_fields"] = uniqueStrings(placeholders)
                        rep.ConfigNotes = fmt.Sprintf("unbuilt stub: %d Config placeholder(s) intact (builder.py:170-215 text-replaces them at build); toggles reported", len(placeholders))
                } else {
                        rep.ConfigNotes = "built source: Config slots carry operator values (plaintext, no crypto)"
                }
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "stub",
                        Detail: "Rose-Stealer stub source (rose.py archetype; Config class webhook + Rose-RAT socket + Knight-RAT token/channel/prefix + Fernet ransomware slots + XMR miner address)"})
        }
        rep.Config["fields"] = fields
        fmt.Printf("[RoseStealer] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

func isToggleField(name string) bool {
        for _, t := range toggleFields {
                if t == name {
                        return true
                }
        }
        return false
}

// ---------------------------------------------------------- PyInstaller --

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
        fmt.Printf("[RoseStealer] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)

        var strs []string
        entryScript := ""
        for _, e := range entries {
                if e.CmprLen > 32<<20 {
                        continue
                }
                if e.Type == 's' && strings.Contains(strings.ToLower(e.Name), "rose") {
                        entryScript = e.Name
                }
                buf, ok := grabberkit.EntryData(data, start, e)
                if !ok || len(buf) == 0 {
                        continue
                }
                strs = append(strs, grabberkit.MarshalStringsFast(buf)...)
                strs = append(strs, grabberkit.ASCIIStrings(buf, 6)...)
                if bytes.HasPrefix(buf, []byte("PYZ\x00")) {
                        for _, m := range grabberkit.PYZEntries(buf) {
                                if mod := grabberkit.PYZModuleData(buf, m); len(mod) > 0 && len(mod) < 32<<20 {
                                        strs = append(strs, grabberkit.MarshalStringsFast(mod)...)
                                        strs = append(strs, grabberkit.ASCIIStrings(mod, 6)...)
                                }
                        }
                }
        }
        if entryScript != "" {
                fmt.Printf("[RoseStealer] entry script member: %q\n", entryScript)
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "entry-script",
                        Detail: "rose entry member (the config-bearing stub pyc)"})
        }

        score, hits := scoreAnchors(strs)
        if !identified(score, hits) {
                fmt.Printf("[RoseStealer] PyInstaller archive without Rose-Stealer anchors (%d points); not this family\n", score)
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[RoseStealer] identified victim build via %s (score %d)\n", strings.Join(hits, ","), score)
        rep.Variant = "built_sample"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "Rose-Stealer PyInstaller onefile victim (Config slots as compiled pyc constants)"})

        fields := map[string]string{}
        seenIoc := map[string]bool{}
        // Webhook (mode 0 exfil target / ransomware webhook).
        for _, w := range uniqueWebhooks(strs) {
                if fields["webhook"] == "" {
                        fields["webhook"] = w
                }
                if !seenIoc[w] {
                        seenIoc[w] = true
                        rep.AddIoc(w)
                }
        }
        // Rose-RAT socket link (ws:// or wss://).
        for _, s := range strs {
                if m := socketRe.FindString(s); m != "" {
                        if fields["rose_rat_socket_link"] == "" && !seenIoc[m] {
                                fields["rose_rat_socket_link"] = m
                                seenIoc[m] = true
                                rep.AddIoc(m)
                        }
                }
        }
        // Knight-RAT bot token (telegram token shape).
        for _, s := range strs {
                if m := tokenRe.FindString(s); m != "" && grabberkit.IsTelegramToken(m) {
                        if fields["knight_rat_bot_token"] == "" && !seenIoc[m] {
                                fields["knight_rat_bot_token"] = m
                                seenIoc[m] = true
                                rep.AddIoc(m)
                        }
                }
        }
        // XMR miner wallet.
        for _, s := range strs {
                if m := xmrRe.FindString(s); m != "" {
                        if fields["xmr_wallet"] == "" && !seenIoc[m] {
                                fields["xmr_wallet"] = m
                                seenIoc[m] = true
                                rep.AddIoc(m)
                        }
                }
        }
        // Kit IOC constants.
        for _, ioc := range kitIocConsts {
                for _, s := range strs {
                        if strings.Contains(s, ioc) {
                                if !seenIoc[ioc] {
                                        seenIoc[ioc] = true
                                        rep.AddIoc(ioc)
                                }
                                break
                        }
                }
        }
        // Placeholder constants surviving in an unbuilt/scrubbed build.
        var ph []string
        for _, s := range strs {
                if isPlaceholderToken(s) {
                        ph = append(ph, s)
                }
        }
        if len(ph) > 0 {
                rep.Config["placeholder_fields"] = uniqueStrings(ph)
                rep.Variant = "unbuilt_stub"
        }
        rep.Config["fields"] = fields
        switch {
        case fields["webhook"] == "" && len(ph) > 0:
                rep.ConfigNotes = "unbuilt bundle: Config placeholders survive as pyc constants; boolean toggles are compiled constants"
        case fields["webhook"] == "":
                rep.ConfigNotes = "identified victim build but the Config constants not recovered (BlankOBF/pycloak-obfuscated build)"
        default:
                rep.ConfigNotes = "built sample: webhook + RAT/ransomware slots recovered from the marshalled pyc constants (plaintext; the ~24 toggles are compiled True/False constants)"
        }
        fmt.Printf("[RoseStealer] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

func isPlaceholderToken(s string) bool {
        switch s {
        case "WEBHOOK_URL", "ROSE_DISCORD_RAT_SOCKET_LINK", "KNIGHT_DISCORD_RAT_BOT_TOKEN",
                "KNIGHT_DISCORD_RAT_CHANNEL_ID", "KNIGHT_DISCORD_RAT_PREFIX", "RANS0MWARE_EMAIL",
                "RANSOMWARE_MONERO_ADRESS_", "RANSOMWARE_WEBHOOKURL", "RANSOMWARE_AMOUNT_0F_MONEY",
                "wallet_adressss", "SPRMALWARE_MSFG":
                return true
        }
        return false
}

// uniqueWebhooks collects webhook-shaped constants, dropping runs that
// merely extend an exact match (marshal marker byte glued to ASCII runs).
func uniqueWebhooks(strs []string) []string {
        var matches []string
        seen := map[string]bool{}
        for _, s := range strs {
                if m := webhookRe.FindString(s); m != "" && !seen[m] {
                        seen[m] = true
                        matches = append(matches, m)
                }
        }
        var out []string
        for _, m := range matches {
                glued := false
                for _, other := range matches {
                        if len(other) < len(m) && strings.HasPrefix(m, other) && len(m)-len(other) <= 2 {
                                glued = true
                                break
                        }
                }
                if !glued {
                        out = append(out, m)
                }
        }
        return out
}

func uniqueStrings(ss []string) []string {
        seen := map[string]bool{}
        var out []string
        for _, s := range ss {
                if !seen[s] {
                        seen[s] = true
                        out = append(out, s)
                }
        }
        return out
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
