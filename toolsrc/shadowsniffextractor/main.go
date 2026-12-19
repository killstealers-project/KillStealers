// ShadowSniffExtractor — KillStealers family extractor for the ShadowSniff
// kit (open-source Rust info-stealer by sqlerrorthing, repo
// sqlerrorthing/ShadowSniff; the builder crate recompiles the stub from
// source with include!(env!("BUILDER_*")) config splices).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [ShadowSniff] progress lines;
//      ShadowSniff_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/shadowsniff):
// there is NO external config in the shipped stub — the builder regenerates
// the whole binary per build with the operator's values spliced into
// src/release.rs via include!(env!("BUILDER_SENDER_EXPR")) etc. In the
// shipped PE the config therefore lives as:
//
//      1. obfstr-0.4.4-encrypted byte arrays (webhook / TG token / URLs) in
//         .rdata — the crate algorithm is NOT vendored in the corpus, so a
//         static decryptor cannot be implemented from the kit bytes alone
//         (documented analysis §9 boundary; reported, never guessed);
//      2. the Telegram chat_id as a plain i64 immediate in .text
//         (mov rax, imm64 feeding TelegramBotSender::new);
//      3. plaintext literals that are never obfstr-wrapped (ZIP password
//         charset "shadowsniff0123456789", log-name suffix
//         ".shadowsniff.zip", the TG API format literal with the unusual
//         {}/{} double placeholder, the "SnadowSniff" footer typo, the repo
//         credit URL) — these double as the identification anchors.
//
// Identification needs the family-specific anchors (anchors.json): one
// weight-3 exclusive (charset, log suffix, SnadowSniff typo) or two
// weight-2 anchors (TG {}/{} format literal, repo credit URL); the wide
// \output path and generic URLs are supporting only and never identify.
// The ZipCrypto constants are standard and deliberately NOT anchors.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "encoding/binary"
        "encoding/json"
        "fmt"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "ShadowSniff"

        zipCharset  = "shadowsniff0123456789"
        logSuffix   = ".shadowsniff.zip"
        snadowSniff = "SnadowSniff"
        tgFmtLit    = "https://api.telegram.org/bot{}/{}"
        repoURL     = "https://github.com/sqlerrorthing/ShadowSniff"
)

type anchor struct {
        val    string
        wide   bool
        weight int
        uniq   bool
        desc   string
}

// Identification anchors from work/analysis/shadowsniff/anchors.json.
var anchors = []anchor{
        {zipCharset, false, 3, true, "ZIP password charset (plain literal, release.rs:67)"},
        {logSuffix, false, 3, true, "exfil log-name suffix (release.rs:104)"},
        {snadowSniff, false, 3, true, "Telegram footer typo 'SnadowSniff' (sic)"},
        {tgFmtLit, false, 2, false, "TG API format literal with the {}/{} double placeholder"},
        {repoURL, false, 2, true, "repo credit URL (discord embed + TG footer href)"},
        {`\output`, true, 1, false, "virtual FS output dir (weak, supporting only)"},
}

var (
        webhookRe  = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}`)
        tgTokenRe  = regexp.MustCompile(`\b\d{8,10}:[A-Za-z0-9_-]{33,40}\b`)
        uploaderRs = []struct {
                re   *regexp.Regexp
                name string
        }{
                {regexp.MustCompile(`https?://(?:[a-z0-9-]+\.)*gofile\.io/[^\s\x00]*`), "Gofile"},
                {regexp.MustCompile(`https?://(?:[a-z0-9-]+\.)*catbox\.moe/[^\s\x00]*`), "Catbox"},
                {regexp.MustCompile(`https?://(?:[a-z0-9-]+\.)*tmpfiles\.org/[^\s\x00]*`), "TmpFiles"},
        }

        // Source-form markers.
        srcEnvSpliceRe = regexp.MustCompile(`include!\(\s*env!\(\s*"([A-Z_]+)"\s*\)\s*\)`)
        srcVersionRe   = regexp.MustCompile(`(?m)^version\s*=\s*"([^"]+)"`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[ShadowSniff] usage: shadowsniffextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[ShadowSniff] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[ShadowSniff] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                return handleBinary(data, rep)
        }
        return handleSource(data, rep)
}

// ------------------------------------------------------------- anchors ----

type anchorHit struct {
        val    string
        weight int
        uniq   bool
}

func scanAnchors(data []byte) (int, []anchorHit) {
        score := 0
        var hits []anchorHit
        for _, a := range anchors {
                found := false
                if a.wide {
                        found = len(grabberkit.FindWide(data, a.val)) > 0
                } else {
                        found = strings.Contains(string(data), a.val)
                }
                if found {
                        hits = append(hits, anchorHit{a.val, a.weight, a.uniq})
                        score += a.weight
                }
        }
        return score, hits
}

// identified implements the analysis §8 condition: 1x weight-3 exclusive
// OR 2x weight-2 (the w2 TG format literal alone is shared style).
func identified(hits []anchorHit) bool {
        w3, w2 := 0, 0
        for _, h := range hits {
                if h.uniq && h.weight >= 3 {
                        w3++
                }
                if h.weight == 2 {
                        w2++
                }
        }
        return w3 >= 1 || w2 >= 2
}

func hitNames(hits []anchorHit) string {
        var ns []string
        for _, h := range hits {
                ns = append(ns, h.val)
        }
        return strings.Join(ns, ", ")
}

// --------------------------------------------------------------- binary ----

func handleBinary(data []byte, rep *grabberkit.Report) error {
        score, hits := scanAnchors(data)
        if !identified(hits) {
                if len(hits) > 0 {
                        fmt.Printf("[ShadowSniff] only weak/shared markers (%s); below the anchor gate; not identified\n", hitNames(hits))
                } else {
                        fmt.Println("[ShadowSniff] no ShadowSniff anchors in PE; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[ShadowSniff] identified PE via %s (score %d)\n", hitNames(hits), score)

        fields := map[string]string{}
        strs := grabberkit.ASCIIStrings(data, 4)
        tgFlavor := strings.Contains(string(data), tgFmtLit)
        if tgFlavor {
                fields["sender_flavor"] = "telegram_bot"
                fields["tg_api_format"] = tgFmtLit
        } else {
                fields["sender_flavor"] = "discord_webhook (webhook literal is obfstr-encrypted; no plaintext webhook found)"
        }

        // Telegram chat_id: plain i64 immediate in .text (mov rax, imm64
        // feeding TelegramBotSender::new). Chat-id-shaped immediates are
        // collected as best-effort candidates.
        var chatCands []string
        if tgFlavor {
                chatCands = chatIDImmediates(data)
                if len(chatCands) > 0 {
                        fields["chat_id_candidates"] = strings.Join(chatCands, ", ")
                }
        }

        // Plaintext operator values (rebrands/forks that dropped obfstr on the
        // sender constants) — best-effort scan of the whole file.
        for _, w := range mapMatch(webhookRe, strs) {
                if fields["webhook"] == "" {
                        fields["webhook"] = w
                }
                rep.AddIoc(w)
        }
        for _, s := range strs {
                for _, t := range tgTokenRe.FindAllString(s, 4) {
                        if fields["c2_telegram"] == "" {
                                fields["c2_telegram"] = t
                        }
                        rep.AddIoc(t)
                }
        }

        // Uploader flavor (obfstr'd in canonical builds; plaintext only in rebrands).
        for _, u := range uploaderRs {
                for _, m := range mapMatch(u.re, strs) {
                        if fields["uploader_url"] == "" {
                                fields["uploader_service"] = u.name
                                fields["uploader_url"] = m
                        }
                        rep.AddIoc(m)
                }
        }

        // Kit structural constants (documented, not operator config).
        fields["zip_password_charset"] = zipCharset
        fields["zip_password_len"] = "15 (random chars from the charset, ChaCha20Rng from QPC nano-time)"
        fields["log_name_format"] = "[{country}] {computer_name}-{user_name}" + logSuffix

        if hasBuilderStrings(strs) {
                rep.Variant = "builder"
                rep.Components = append(rep.Components, grabberkit.Comp{Type: "builder",
                        Detail: "ShadowSniff builder CLI (clap configurator; recompiles the stub from source with BUILDER_* env splices)"})
                rep.ConfigNotes = "builder artifact: operator config is entered interactively and spliced via include!(env!(\"BUILDER_*\")) into a recompiled stub; a saved BuilderConfig JSON carries it (source leg)"
        } else {
                rep.Variant = "built_sample"
                rep.Components = append(rep.Components, grabberkit.Comp{Type: "stub",
                        Detail: "ShadowSniff Rust no_std native stub (~750 KB, strip=true, opt-level=z, LTO); ZipCrypto-encrypted log zip; obfstr 0.4.4 sender constants"})
                if fields["webhook"] == "" && fields["c2_telegram"] == "" {
                        fields["config_storage"] = "compiled-in; sender constants are obfstr-0.4.4 encrypted in .rdata (webhook/TG token not statically recoverable by this extractor; chat_id is a plain i64 immediate — candidates reported)"
                        rep.ConfigNotes = "identified ShadowSniff stub; sender webhook/token are obfstr-encrypted (crate algorithm not vendored in the corpus — documented boundary, no guess-decrypt attempted); chat_id immediate + all plaintext kit constants recovered"
                } else {
                        rep.ConfigNotes = "identified ShadowSniff stub with PLAINTEXT sender constants (rebrand/fork that dropped obfstr); values recovered directly"
                }
        }

        rep.Config["fields"] = fields
        if chatCands != nil {
                rep.Config["chat_id_candidates"] = chatCands
        }
        rep.Crypto = append(rep.Crypto,
                grabberkit.CryptoInfo{
                        Scheme: "obfstr 0.4.4 compile-time string cipher (webhook / TG token / sender URLs)",
                        Notes:  "per-string random key embedded beside the ciphertext in .rdata; exact keystream algorithm defined by the obfstr crate source which is NOT vendored in the kit corpus — not replicated here (analysis §9 open item); plaintext literals and the chat_id i64 immediate are recovered instead",
                },
                grabberkit.CryptoInfo{
                        Scheme: "PKWARE ZipCrypto (hand-rolled log-zip encryption)",
                        Notes:  "key state init k0=0x12345678 k1=0x23456789 k2=0x34567890; 12-byte header, last byte = (crc>>24); zip password = 15 random chars from '" + zipCharset + "' (standard constants — never used for identification)",
                })
        fmt.Printf("[ShadowSniff] identified=true variant=%s flavor=%s fields=%d iocs=%d\n",
                rep.Variant, fields["sender_flavor"], len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// chatIDImmediates scans the largest executable section for movabs-style
// immediates (48 B8..48 BF imm64; bare B8..BF imm32 preceded by a NUL byte)
// whose value is chat-id-shaped (7-14 decimal digits, optionally negative)
// and returns up to 8 deduped decimal strings, best-shaped first.
func chatIDImmediates(data []byte) []string {
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                return nil
        }
        var code []byte
        for _, s := range pe.Sections {
                if s.Characteris&0x20000000 == 0 || s.RawPtr == 0 {
                        continue
                }
                end := int(s.RawPtr) + int(s.RawSize)
                if end > len(data) {
                        end = len(data)
                }
                seg := data[s.RawPtr:end]
                if len(seg) > len(code) {
                        code = seg
                }
        }
        if len(code) == 0 {
                code = data
        }
        type cand struct {
                s    string
                rank int
        }
        seen := map[string]bool{}
        var out []cand
        add := func(v int64) {
                digits := len(fmt.Sprintf("%d", abs64(v)))
                if digits < 7 || digits > 14 {
                        return
                }
                s := fmt.Sprintf("%d", v)
                if seen[s] {
                        return
                }
                seen[s] = true
                rank := digits // 9-13 digits = most chat-id-like
                if digits >= 9 && digits <= 13 {
                        rank += 100
                }
                out = append(out, cand{s, rank})
        }
        for i := 0; i+10 <= len(code); i++ {
                if code[i] == 0x48 && code[i+1] >= 0xB8 && code[i+1] <= 0xBF { // movabs r64, imm64
                        add(int64(binary.LittleEndian.Uint64(code[i+2:])))
                        i += 9
                        continue
                }
                if code[i] >= 0xB8 && code[i] <= 0xBF && i > 0 && code[i-1] == 0 { // mov e?x, imm32
                        add(int64(int32(binary.LittleEndian.Uint32(code[i+1:]))))
                        i += 4
                }
        }
        for a := 0; a < len(out); a++ { // stable rank sort
                for b := a + 1; b < len(out); b++ {
                        if out[b].rank > out[a].rank {
                                out[a], out[b] = out[b], out[a]
                        }
                }
        }
        var strs []string
        for i, c := range out {
                if i >= 8 {
                        break
                }
                strs = append(strs, c.s)
        }
        return strs
}

func abs64(v int64) int64 {
        if v < 0 {
                return -v
        }
        return v
}

func hasBuilderStrings(strs []string) bool {
        for _, s := range strs {
                if strings.Contains(s, "send_settings") || strings.Contains(s, "BUILDER_SENDER_EXPR") ||
                        strings.Contains(s, "builder_build") {
                        return true
                }
        }
        return false
}

// --------------------------------------------------------------- source ----

// builderConfig mirrors the BuilderConfig JSON the builder CLI saves
// (builder/src/lib.rs:84 serde names; sender/src/sender_service.rs custom
// Serialize for the service enum).
type builderConfig struct {
        SendSettings []struct {
                Service struct {
                        Type    string `json:"type"`
                        ChatID  int64  `json:"chat_id,omitempty"`
                        Token   string `json:"token,omitempty"`
                        Webhook string `json:"webhook,omitempty"`
                } `json:"service"`
                Uploader *struct {
                        Service string `json:"service"`
                        Usecase string `json:"usecase"`
                } `json:"uploader,omitempty"`
        } `json:"send_settings"`
        ConsiderEmpty []string `json:"consider_empty,omitempty"`
        StartDelay    json.RawMessage `json:"start_delay,omitempty"`
        MessageBox   *struct {
                Show    string          `json:"show"`
                Message json.RawMessage `json:"message"`
        } `json:"message_box,omitempty"`
}

func handleSource(data []byte, rep *grabberkit.Report) error {
        text := string(data)
        if !grabberkit.IsMostlyPrintable(data) {
                fmt.Println("[ShadowSniff] binary without known structure; not this family")
                return rep.EmitChecked()
        }
        // BuilderConfig JSON artifacts carry no classic anchor strings — the
        // serde field/enum names are the kit-specific structure (builder/src
        // serde names: send_settings + WhenEmpty* / WhenLogExceedsLimit).
        if strings.Contains(text, `"send_settings"`) && builderConfigShape(text) {
                return handleBuilderConfigJSON(data, rep)
        }
        score, hits := scanAnchors(data)
        if !identified(hits) {
                if len(hits) > 0 {
                        fmt.Printf("[ShadowSniff] only weak/shared markers (%s); below the anchor gate; not identified\n", hitNames(hits))
                } else {
                        fmt.Println("[ShadowSniff] no ShadowSniff anchors in text artifact; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[ShadowSniff] identified source via %s (score %d)\n", hitNames(hits), score)
        fields := map[string]string{}
        fields["zip_password_charset"] = zipCharset
        fields["log_name_format"] = "[{country}] {computer_name}-{user_name}" + logSuffix

        switch {
        case len(srcEnvSpliceRe.FindAllStringSubmatch(text, -1)) > 0:
                // release.rs-style stub source with the builder splice points.
                rep.Variant = "stub_source"
                var splices []string
                for _, m := range srcEnvSpliceRe.FindAllStringSubmatch(text, -1) {
                        splices = append(splices, m[1])
                }
                fields["builder_splice_points"] = strings.Join(splices, ", ")
                rep.Components = append(rep.Components, grabberkit.Comp{Type: "stub-source",
                        Detail: "src/release.rs-style release flow: include!(env!(\"BUILDER_*\")) splice sites " + strings.Join(splices, ", ")})
                rep.ConfigNotes = "stub source artifact: operator values are injected at the include!(env!(BUILDER_*)) splice points at build time; the TG token lands in TelegramBotSender::new(obfstr!(...)) and the chat_id as a bare i64"
                if strings.Contains(text, "TelegramBotSender::new") {
                        fields["sender_flavor"] = "telegram_bot"
                }
                if strings.Contains(text, "DiscordWebhookSender::new") {
                        if fields["sender_flavor"] != "" {
                                fields["sender_flavor"] += "/discord_webhook"
                        } else {
                                fields["sender_flavor"] = "discord_webhook"
                        }
                }
        default:
                // Other kit source / docs.
                if strings.Contains(text, snadowSniff) || strings.Contains(text, tgFmtLit) {
                        rep.Variant = "sender_source"
                        rep.Components = append(rep.Components, grabberkit.Comp{Type: "sender-source",
                                Detail: "sender/src/telegram_bot.rs-style source (SnadowSniff footer typo / TG {}/{} format literal)"})
                } else {
                        rep.Variant = "kit_source"
                }
                if v := srcVersionRe.FindStringSubmatch(text); v != nil {
                        fields["version"] = v[1]
                }
                fields["repo"] = repoURL
                rep.AddIoc(repoURL)
                rep.ConfigNotes = "kit source artifact; config structure documented in the analysis (BuilderConfig -> compiled-in obfstr literals + i64 chat_id immediate)"
        }
        rep.Config["fields"] = fields
        fmt.Printf("[ShadowSniff] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// builderConfigShape reports whether the JSON text carries the kit's
// distinctive serde enum serializations (consider_empty / uploader
// usecase values), which no other kit's config JSON uses.
func builderConfigShape(text string) bool {
        for _, s := range []string{"WhenEmptyBrowsers", "WhenEmptyMessengers", "WhenEmptyVpnAccounts", "WhenLogExceedsLimit"} {
                if strings.Contains(text, s) {
                        return true
                }
        }
        return strings.Contains(text, `"telegram_bot"`) && strings.Contains(text, `"discord_webhook"`) &&
                strings.Contains(text, `"chat_id"`)
}

// handleBuilderConfigJSON parses a builder-saved BuilderConfig JSON and
// reports the full operator config.
func handleBuilderConfigJSON(data []byte, rep *grabberkit.Report) error {
        rep.Identified = true
        fmt.Println("[ShadowSniff] identified builder-saved BuilderConfig JSON (send_settings + kit serde enum names)")
        fields := map[string]string{}
        var bc builderConfig
        if err := json.Unmarshal(data, &bc); err != nil {
                rep.Variant = "builder_config_raw"
                rep.ConfigNotes = "BuilderConfig-shaped artifact with unparseable JSON"
                rep.Config["fields"] = fields
                return rep.EmitChecked()
        }
        rep.Variant = "builder_config"
        rep.Components = append(rep.Components, grabberkit.Comp{Type: "builder-config",
                Detail: "saved BuilderConfig JSON (serde names per builder/src/lib.rs:84; the builder CLI --save artifact)"})
        for i, ss := range bc.SendSettings {
                key := fmt.Sprintf("send_settings[%d]", i)
                switch ss.Service.Type {
                case "telegram_bot":
                        fields[key+".type"] = "telegram_bot"
                        fields[key+".chat_id"] = fmt.Sprintf("%d", ss.Service.ChatID)
                        fields[key+".token"] = ss.Service.Token
                        rep.AddIoc(ss.Service.Token)
                case "discord_webhook":
                        fields[key+".type"] = "discord_webhook"
                        fields[key+".webhook"] = ss.Service.Webhook
                        rep.AddIoc(ss.Service.Webhook)
                }
                if ss.Uploader != nil {
                        fields[key+".uploader"] = ss.Uploader.Service + " (" + ss.Uploader.Usecase + ")"
                }
        }
        if len(bc.ConsiderEmpty) > 0 {
                fields["consider_empty"] = strings.Join(bc.ConsiderEmpty, ", ")
        }
        if len(bc.StartDelay) > 0 {
                fields["start_delay"] = string(bc.StartDelay)
        }
        if bc.MessageBox != nil {
                fields["message_box.show"] = bc.MessageBox.Show
        }
        rep.ConfigNotes = "builder-saved BuilderConfig JSON: full operator config recovered (send_settings, uploader, consider_empty, start_delay, message_box)"
        rep.Config["fields"] = fields
        fmt.Printf("[ShadowSniff] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// -------------------------------------------------------------- helpers ----

func mapMatch(re *regexp.Regexp, strs []string) []string {
        seen := map[string]bool{}
        var out []string
        for _, s := range strs {
                for _, m := range re.FindAllString(s, 4) {
                        if !seen[m] {
                                seen[m] = true
                                out = append(out, m)
                        }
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
