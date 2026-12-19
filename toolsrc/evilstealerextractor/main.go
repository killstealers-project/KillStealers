// EvilStealerExtractor — KillStealers family extractor for the Evil
// Stealer v1.0 kit (Node.js/Electron 23 "evil-stealer v1.0", author
// Evil559, t.me/evil_stealer; javascript-obfuscator + AES-256-GCM envelope).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [EvilStealer] progress lines;
//      EvilStealer_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/evil-stealer):
// the only config field is the webhook — config.js
// `run({ webhook: 'https://REPLACE_ME_WEBHOOK' })`. The build
// (encryption.js) concatenates core.js + javascript-obfuscator-obfuscated
// config.js, then AES-256-GCM-encrypts the concatenation with
//
//      masterkey = base64(sha256(random50)).substr(0,32)   (32-char ASCII)
//      salt      = random(64), iv = random(16)
//      aeskey    = PBKDF2-HMAC-SHA512(masterkey, salt, 2145 iterations, 32)
//      blob      = base64( salt[64] || iv[16] || tag[16] || ciphertext )
//
// and emits the runner coreAES.js:
// `const decrypted = decrypt(`<blob>`, '<masterkey>'); new Function(...)`.
// A shipped exe is an Electron app whose app.asar member coreAES.js
// carries the two literals (asar file data is uncompressed, so a raw-byte
// regex over the exe works). The runner's embedded decrypt.toString()
// carries the kit-unique KDF constants `2145, 32, 'sha512'` and the
// `bData.slice(0, 64)` blob layout — family identification anchors.
//
// Extractor legs:
//  1. binary (exe / asar / coreAES.js): anchor score over raw text
//     (+ inflateable streams), parse the two decrypt() literals, peel the
//     blob (salt/iv/tag/ct), PBKDF2-SHA512/2145, AES-256-GCM with the
//     16-byte IV (Go GCM arbitrary-nonce path), regex the decrypted
//     core+config for the webhook.
//  2. kit text sources: config.js template, encryption.js crypter,
//     main.js electron entry, README docs.
//
// Documented boundary: when the config segment is javascript-obfuscator
// rc4-encoded (as in a faithful build), the webhook needs a JS
// deobfuscator — the envelope decrypt + anchor identification still hold.
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "bytes"
        "compress/gzip"
        "compress/zlib"
        "crypto/aes"
        "crypto/cipher"
        "fmt"
        "io"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "EvilStealer"
        pbkdf2Iters = 2145
)

// anchors from work/analysis/evil-stealer/anchors.json (whole-corpus 0
// FP; the new Function idiom is shared with dedsec-style crypters, w1).
type anchor struct {
        val    string
        weight int
}

var anchors = []anchor{
        {"2145, 32, 'sha512'", 3},   // kit-unique KDF constants (in the runner decrypt body)
        {"coreAES.js", 3},           // runner filename (asar member + encryption.js/main.js)
        {"REPLACE_ME_WEBHOOK", 3},   // config placeholder
        {"evil-stealer v1.0", 3},   // README title
        {"t.me/evil_stealer", 3},    // actor telegram
        {"Evil559", 3},              // actor GitHub account
        {"bData.slice(0, 64)", 2},   // blob slicing fingerprint
        {"new Function('require', decrypted)(require)", 1}, // shared crypter idiom
}

var (
        // The runner embeds the blob in a template literal (backticks) and
        // the masterkey in single quotes; tolerating all quote styles.
        decryptCallRe = regexp.MustCompile("decrypt\\s*\\(\\s*[`'\"]([A-Za-z0-9+/=]{128,})[`'\"]\\s*,\\s*[`'\"]([A-Za-z0-9+/]{16,64})[`'\"]\\s*\\)")
        webhookRe     = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}`)
        webhookField  = regexp.MustCompile(`webhook\s*:\s*['"]([^'"]+)['"]`)
        tmeRe         = regexp.MustCompile(`t\.me/evil_stealer`)
        repoRe        = regexp.MustCompile(`github\.com/Evil559/[^\s"'<>)]*`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[EvilStealer] usage: evilstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[EvilStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[EvilStealer] analyzing %s (%d bytes)\n", path, len(data))

        if grabberkit.IsMostlyPrintable(data) {
                // A printable artifact carrying the runner decrypt() call is
                // the coreAES.js member itself — the envelope leg applies.
                if decryptCallRe.MatchString(string(data)) {
                        return handleBinary(data, rep)
                }
                if score, _ := scoreText(string(data)); identified(score) {
                        return handleText(data, rep)
                }
                // Printable without anchors can still be a runner — fall
                // through to the binary leg.
        }
        return handleBinary(data, rep)
}

// ------------------------------------------------------- identification --

func scoreText(text string) (int, []string) {
        score := 0
        seen := map[string]bool{}
        var hits []string
        for _, a := range anchors {
                if strings.Contains(text, a.val) && !seen[a.val] {
                        seen[a.val] = true
                        hits = append(hits, a.val)
                        score += a.weight
                }
        }
        return score, hits
}

func identified(score int) bool { return score >= 3 }

// -------------------------------------------------------------- binary leg --

// handleBinary: anchor-score the raw text (plus inflateable streams for
// compressed containers), then run the AES-256-GCM envelope recovery.
func handleBinary(data []byte, rep *grabberkit.Report) error {
        candidates := []string{string(data)}
        candidates = append(candidates, inflateStreams(data)...)
        for _, text := range candidates {
                score, hits := scoreText(text)
                if !identified(score) {
                        continue
                }
                // Identification requires the runner/crypto anchors (not just
                // docs strings) in a binary context: demand a decrypt() blob or
                // the KDF constants.
                hasRunner := strings.Contains(text, "2145, 32, 'sha512'") ||
                        strings.Contains(text, "new Function('require', decrypted)(require)") ||
                        decryptCallRe.MatchString(text)
                if !hasRunner {
                        continue
                }
                rep.Identified = true
                fmt.Printf("[EvilStealer] identified via %s (score %d)\n", strings.Join(hits, ","), score)
                if strings.Contains(text, "coreAES.js") {
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:   "app-asar",
                                Detail: "Electron app.asar member coreAES.js (asar file data is stored uncompressed; raw-byte scan reaches the runner)"})
                }
                for _, m := range decryptCallRe.FindAllStringSubmatch(text, 4) {
                        if pt, keyHex, ok := decryptEnvelope(m[1], m[2]); ok {
                                return reportRecovered(pt, keyHex, rep)
                        }
                }
                // Anchor-identified but envelope not recoverable (split/chunked
                // literals or a stripped masterkey).
                rep.Variant = "built_sample"
                rep.ConfigNotes = "identified by runner/KDF anchors; the decrypt() blob/masterkey pair was not recoverable from this artifact (documented boundary)"
                harvestIOCs([]string{string(data)}, rep)
                fmt.Printf("[EvilStealer] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
                return rep.EmitChecked()
        }
        fmt.Println("[EvilStealer] no Evil Stealer runner/envelope; not this family")
        return rep.EmitChecked()
}

// inflateStreams best-effort inflates gzip/zlib streams (compressed
// Electron resources / packed payloads).
func inflateStreams(data []byte) []string {
        var out []string
        const maxDecompressed = 8 << 20
        for i := 0; i+3 < len(data); i++ {
                var rd io.Reader
                if data[i] == 0x1f && data[i+1] == 0x8b {
                        zr, err := gzip.NewReader(bytes.NewReader(data[i:]))
                        if err != nil {
                                continue
                        }
                        rd = io.LimitReader(zr, maxDecompressed)
                } else if data[i] == 0x78 && (data[i+1] == 0x01 || data[i+1] == 0x9c || data[i+1] == 0xda) {
                        zr, err := zlib.NewReader(bytes.NewReader(data[i:]))
                        if err != nil {
                                continue
                        }
                        rd = io.LimitReader(zr, maxDecompressed)
                } else {
                        continue
                }
                blob, err := io.ReadAll(rd)
                if err != nil || len(blob) < 256 || !grabberkit.IsMostlyPrintable(blob) {
                        continue
                }
                out = append(out, string(blob))
                if len(out) >= 32 {
                        break
                }
        }
        return out
}

// decryptEnvelope implements encryption.js decrypt(): blob layout
// salt[64] || iv[16] || tag[16] || ciphertext; aeskey =
// PBKDF2-HMAC-SHA512(masterkey, salt, 2145, 32); AES-256-GCM with the
// 16-byte IV (Go's arbitrary-nonce GCM path matches Node's semantics —
// cross-verified against python modes.GCM on a fixed vector).
func decryptEnvelope(blobB64, masterkey string) (string, string, bool) {
        b, err := grabberkit.B64Std(blobB64)
        if err != nil || len(b) < 96+64 {
                return "", "", false
        }
        salt := b[:64]
        iv := b[64:80]
        tag := b[80:96]
        ct := b[96:]
        if len(masterkey) < 16 || len(masterkey) > 64 {
                return "", "", false
        }
        key := grabberkit.PBKDF2SHA512([]byte(masterkey), salt, pbkdf2Iters, 32)
        pt, ok := aesGCMDecryptAnyIV(key, iv, ct, tag)
        if !ok || len(pt) < 128 || !grabberkit.IsMostlyPrintable(pt) {
                return "", "", false
        }
        s := string(pt)
        if !strings.Contains(s, "function") && !strings.Contains(s, "const") && !strings.Contains(s, "run(") {
                return "", "", false
        }
        return s, fmt.Sprintf("%x", key), true
}

// aesGCMDecryptAnyIV decrypts AES-256-GCM with a non-96-bit IV (Node
// crypto allows arbitrary IV lengths; Go's NewGCMWithNonceSize implements
// the GCM spec's GHASH-based J0 derivation for such IVs).
func aesGCMDecryptAnyIV(key, iv, ct, tag []byte) ([]byte, bool) {
        blk, err := aes.NewCipher(key)
        if err != nil || len(iv) == 0 {
                return nil, false
        }
        g, err := cipher.NewGCMWithNonceSize(blk, len(iv))
        if err != nil {
                return nil, false
        }
        cttag := append(append([]byte{}, ct...), tag...)
        pt, err := g.Open(nil, iv, cttag, nil) // auth failure -> err != nil
        if err != nil {
                return nil, false
        }
        return pt, true
}

// reportRecovered emits the report for a decrypted core+config payload.
func reportRecovered(pt, keyHex string, rep *grabberkit.Report) error {
        rep.Identified = true
        rep.Variant = "built_sample"
        fmt.Println("[EvilStealer] identified: AES-256-GCM envelope decrypted to the core+config payload")
        rep.Components = append(rep.Components,
                grabberkit.Comp{Type: "runner", Detail: "coreAES.js runner (decrypt(blob, masterkey) + new Function('require', ...) execution)"},
                grabberkit.Comp{Type: "core-payload", Detail: fmt.Sprintf("decrypted core.js + config concatenation (%d bytes)", len(pt))})
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "AES-256-GCM envelope (salt[64]||iv[16]||tag[16]||ct)",
                KDF:    "PBKDF2-HMAC-SHA512(masterkey, salt, 2145, 32)",
                KeyHex: keyHex,
                Notes:  "masterkey = base64(sha256(random50)).substr(0,32); masterkey ships next to the blob in the runner (self-defeating; encryption.js:53-87)"})

        fields := map[string]string{}
        if m := webhookField.FindStringSubmatch(pt); m != nil {
                fields["webhook"] = m[1]
                if webhookRe.MatchString(m[1]) {
                        rep.AddIoc(m[1])
                } else if m[1] == "https://REPLACE_ME_WEBHOOK" {
                        fields["placeholder"] = "yes"
                }
        } else {
                for _, w := range webhookRe.FindAllString(pt, 4) {
                        fields["webhook"] = w
                        rep.AddIoc(w)
                        break
                }
        }
        if _, ok := fields["webhook"]; !ok {
                // config segment rc4-obfuscated in a faithful build
                rep.ConfigNotes = "envelope decrypted; the config segment is javascript-obfuscator rc4-encoded (webhook needs a JS deobfuscator — documented boundary); identification held on the runner KDF constants"
        }
        if len(fields) > 0 {
                rep.Config["fields"] = fields
                rep.ConfigNotes = "webhook recovered from the decrypted core+config payload"
        }
        harvestIOCs([]string{pt}, rep)
        fmt.Printf("[EvilStealer] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// ------------------------------------------------------------------ text --

func handleText(data []byte, rep *grabberkit.Report) error {
        text := string(data)
        score, hits := scoreText(text)
        if !identified(score) {
                fmt.Println("[EvilStealer] no Evil Stealer anchors in text artifact; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[EvilStealer] identified via %s (score %d)\n", strings.Join(hits, ","), score)

        switch {
        case strings.Contains(text, "REPLACE_ME_WEBHOOK"):
                return reportConfigSample(text, rep)
        case strings.Contains(text, "pbkdf2Sync(masterkey, salt, 2145"):
                return reportCrypter(text, rep)
        case strings.Contains(text, "coreAES.js") && strings.Contains(text, "electron"):
                return reportElectronMain(text, rep)
        }
        return reportKitDocs(text, rep)
}

func reportConfigSample(text string, rep *grabberkit.Report) error {
        rep.Variant = "unbuilt_config"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type: "config", Detail: "config.js — the single config field run({webhook: 'https://REPLACE_ME_WEBHOOK'}) pre-build"})
        fields := map[string]string{"webhook": "https://REPLACE_ME_WEBHOOK"}
        if m := webhookField.FindStringSubmatch(text); m != nil {
                fields["webhook"] = m[1]
        }
        rep.Config["fields"] = fields
        rep.Config["placeholders"] = []string{"REPLACE_ME_WEBHOOK"}
        rep.ConfigNotes = "unbuilt config sample: webhook placeholder intact; operator hand-edits config.js then node encryption.js builds the AES-256-GCM coreAES.js runner"
        harvestIOCs([]string{text}, rep)
        fmt.Printf("[EvilStealer] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

func reportCrypter(text string, rep *grabberkit.Report) error {
        rep.Variant = "crypter_tool"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type: "crypter", Detail: "encryption.js — javascript-obfuscator (rc4 string array, control-flow flattening, self-defending) on the config, AES-256-GCM envelope, coreAES.js runner generation"})
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "AES-256-GCM envelope (salt[64]||iv[16]||tag[16]||ct)",
                KDF:    "PBKDF2-HMAC-SHA512(masterkey, salt, 2145, 32)",
                Notes:  "masterkey = base64(sha256(random50)).substr(0,32); round-trip verified on real core.js+config.js bytes in the analysis"})
        rep.ConfigNotes = "crypter artifact; operator webhook arrives via config.js at build time"
        harvestIOCs([]string{text}, rep)
        fmt.Printf("[EvilStealer] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
        return rep.EmitChecked()
}

func reportElectronMain(text string, rep *grabberkit.Report) error {
        rep.Variant = "electron_main_source"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type: "electron-main", Detail: "main.js — Electron 23 entry that requires the generated coreAES.js"})
        rep.ConfigNotes = "build entry; no config"
        harvestIOCs([]string{text}, rep)
        fmt.Printf("[EvilStealer] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
        return rep.EmitChecked()
}

func reportKitDocs(text string, rep *grabberkit.Report) error {
        rep.Variant = "kit_docs"
        rep.ConfigNotes = "documentation artifact; no config"
        harvestIOCs([]string{text}, rep)
        fmt.Printf("[EvilStealer] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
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
                for _, m := range webhookRe.FindAllString(s, 4) {
                        add(m)
                }
                if tmeRe.MatchString(s) {
                        add("actor telegram https://t.me/evil_stealer")
                }
                for _, m := range repoRe.FindAllString(s, 4) {
                        add(m)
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
