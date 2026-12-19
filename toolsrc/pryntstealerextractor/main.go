// PryntStealerExtractor — KillStealers family extractor for the PryntStealer
// kit ("PryntStealer Loser", a .NET rebrand/fork of the open-source
// StormKitty stealer; #US + ENCRYPTED:/PBKDF2 archetype).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [PryntStealer] progress lines;
//      PryntStealer_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/pryntstealer):
// the static class StormKitty.Config holds ~25 static fields compiled into
// #US literals of the .NET stub (TelegramAPI, TelegramID, Mutex,
// AntiAnalysis, Autorun, StartDelay, Sleeptime, usbspread,
// WebcamScreenshot, KeyloggerModule, ClipperModule, OppToMissDef,
// wallets*[], ClipperAddresses{btc,eth,xmr,xlm,xrp,ltc,bch}, ...). The
// unbuilt template ships '---'-bearing placeholders ("--- USB ---",
// "--- ClipperXLM ---") that make Program.Main SelfDestruct.Melt(). Built
// values may be stored as
//
//      "ENCRYPTED:<base64>" = AES-256-CBC(PKCS7)
//            key/IV = PBKDF2-HMAC-SHA1 (1000 iters)
//                     password = "https://github.com/LimerBoy/StormKitty" ASCII
//                     salt     = ff 40 bf 6f 17 03 71 77 e7 79 fc 70 4f 20 72 9c
//            key = dk[0:32], iv = dk[32:48]
//
// (upstream StormKitty constants — lineage-wide, used for decryption only,
// NEVER for identification). The corpus ships the decompiled stub source
// (the shipped exefile/1.exe sits in an AES-zip with an unknown password),
// so the extractor handles both .NET PE and source text.
//
// Identification gates (anchors.json, unique:true in corpus): the
// Prynt-exclusive actor strings ("officialpryntsoftware",
// "Prynt Stealer Developed By @FlatLineStealerUpdated", "Coded And
// Developed By @FlatLineStealerOffical"), the template mutex
// "YIVWWG5VTRE6P5VEJHLF", the DotNetZip.dll Discord-CDN remote-lib URL and
// the fixed "?token=0429cbf2316b8e33" constant.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "bytes"
        "encoding/base64"
        "encoding/hex"
        "fmt"
        "os"
        "regexp"
        "strconv"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "PryntStealer"
)

// Kit crypto constants (upstream StormKitty lineage — decryption material
// only; NOT identification markers).
var (
        kitPassword = []byte("https://github.com/LimerBoy/StormKitty")
        kitSalt     = []byte{0xff, 0x40, 0xbf, 0x6f, 0x17, 0x03, 0x71, 0x77, 0xe7, 0x79, 0xfc, 0x70, 0x4f, 0x20, 0x72, 0x9c}
)

const (
        encPrefix   = "ENCRYPTED:"
        pbkdf2Iters = 1000
)

// Family-specific identification markers (anchors.json, unique:true — the
// lineage-shared StormKitty constants are never gates).
var famMarkers = []string{
        "officialpryntsoftware",
        "Prynt Stealer Developed By @FlatLineStealerUpdated",
        "Coded And Developed By @FlatLineStealerOffical",
        "YIVWWG5VTRE6P5VEJHLF",
        "https://cdn.discordapp.com/attachments/976450031387283498/977205432772857926/DotNetZip.dll",
        "?token=0429cbf2316b8e33",
}

// IOC strings reported when present.
var iocStrings = []string{
        "http://t.me/officialpryntsoftware",
        "https://cdn.discordapp.com/attachments/976450031387283498/977205432772857926/DotNetZip.dll",
        "?token=0429cbf2316b8e33",
}

var (
        mutexRe = regexp.MustCompile(`^[A-Z0-9]{12,32}$`)
        b64Re   = regexp.MustCompile(`^[A-Za-z0-9+/]{16,}={0,2}$`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[PryntStealer] usage: pryntstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[PryntStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

type encVal struct {
        Field     string `json:"field"`
        Base64    string `json:"base64"`
        Plaintext string `json:"plaintext,omitempty"`
        Ok        bool   `json:"decrypted"`
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[PryntStealer] analyzing %s (%d bytes)\n", path, len(data))

        fields := map[string]string{}
        var encrypted []encVal
        var placeholders []string

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                runPE(rep, data, fields, &encrypted, &placeholders)
        } else {
                runSource(rep, data, fields, &encrypted, &placeholders)
        }

        if len(encrypted) > 0 {
                rep.Config["encrypted_values"] = encrypted
        }
        if len(fields) > 0 {
                rep.Config["fields"] = fields
        }
        if len(placeholders) > 0 {
                rep.Config["placeholder_fields"] = placeholders
        }
        fmt.Printf("[PryntStealer] identified=%v variant=%s fields=%d placeholders=%d iocs=%d\n",
                rep.Identified, rep.Variant, len(fields), len(placeholders), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// presentASCIIOrWide reports whether s occurs in data as ASCII or UTF-16LE.
func presentASCIIOrWide(data []byte, s string) bool {
        return bytes.Contains(data, []byte(s)) || len(grabberkit.FindWide(data, s)) > 0
}

func identify(data []byte) bool {
        for _, m := range famMarkers {
                if presentASCIIOrWide(data, m) {
                        return true
                }
        }
        return false
}

// ------------------------------------------------------------------ PE form --

// runPE handles a compiled PryntStealer stub (.NET, StormKitty lineage).
func runPE(rep *grabberkit.Report, data []byte, fields map[string]string, encrypted *[]encVal, placeholders *[]string) {
        if !identify(data) {
                fmt.Println("[PryntStealer] no PryntStealer markers (officialpryntsoftware / FlatLineStealer credits / YIVWWG5VTRE6P5VEJHLF mutex / DotNetZip.dll CDN URL); not this family")
                return
        }
        rep.Identified = true
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "PryntStealer .NET stub (StormKitty fork): Telegram exfil, clipper, keylogger, file grabber; fetches DotNetZip.dll from Discord CDN at runtime",
        })

        // Prefer the sample's own key material (byte arrays survive in
        // <PrivateImplementationDetails>/field-RVA data); else kit constants.
        sampleMaterial := bytes.Contains(data, kitSalt) && bytes.Contains(data, kitPassword)
        dk := grabberkit.PBKDF2SHA1(kitPassword, kitSalt, pbkdf2Iters, 48)
        key, iv := dk[:32], dk[32:48]
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "AES-256-CBC/PKCS7 over ENCRYPTED: config literals",
                KDF:    "PBKDF2-HMAC-SHA1 1000 iters",
                KeyHex: hex.EncodeToString(key),
                IVHex:  hex.EncodeToString(iv),
                Notes:  cryptNote(sampleMaterial),
        })

        var usTexts []string
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[PryntStealer] %v\n", err)
        } else if pe.IsDotNet() {
                if meta, err := grabberkit.CLIMetadata(pe); err == nil {
                        if us, ok := meta.Stream("#US"); ok {
                                for _, s := range grabberkit.DualWalkUS(us) {
                                        usTexts = append(usTexts, s.Text)
                                }
                        }
                }
        } else {
                fmt.Println("[PryntStealer] identified by markers but not a .NET assembly; marker-only report")
        }
        fmt.Printf("[PryntStealer] PE form: %d #US strings\n", len(usTexts))

        for _, s := range usTexts {
                classifyPEValue(rep, fields, encrypted, placeholders, s)
        }

        // IOCs from the raw markers (ASCII or wide) + #US telegram API use.
        for _, ioc := range iocStrings {
                if presentASCIIOrWide(data, ioc) {
                        rep.AddIoc(ioc)
                }
        }
        for _, s := range usTexts {
                if strings.Contains(s, "api.telegram.org") {
                        rep.AddIoc(s)
                }
        }

        switch {
        case len(*encrypted) > 0:
                rep.Variant = "built_sample"
                rep.ConfigNotes = "built stub: ENCRYPTED: values decrypted with the StormKitty PBKDF2/AES chain"
        case len(*placeholders) > 0:
                rep.Variant = "unbuilt_stub"
                rep.ConfigNotes = "unbuilt template: '---'-bearing placeholders intact (Program.Main would SelfDestruct.Melt())"
        }
}

// classifyPEValue routes one #US literal to fields/encrypted/placeholders.
func classifyPEValue(rep *grabberkit.Report, fields map[string]string, encrypted *[]encVal, placeholders *[]string, s string) {
        switch {
        case s == "":
                return
        case strings.HasPrefix(s, encPrefix):
                ev := decryptEncrypted("", s)
                if ev.Ok {
                        ev.Field = nameFromPlaintext(ev.Plaintext)
                        if ev.Field != "" {
                                fields[ev.Field] = ev.Plaintext
                                rep.AddIoc(ev.Plaintext)
                        }
                }
                *encrypted = append(*encrypted, ev)
        case strings.Contains(s, "---"):
                *placeholders = append(*placeholders, s)
                if f := placeholderField(s); f != "" {
                        fields[f] = s
                }
        case mutexRe.MatchString(s):
                if _, ok := fields["mutex"]; !ok {
                        fields["mutex"] = s
                }
        case grabberkit.IsTelegramToken(s):
                fields["telegramapi"] = s
                rep.AddIoc(s)
        case grabberkit.IsTelegramChatID(s):
                fields["telegramid"] = s
                rep.AddIoc(s)
        case strings.HasPrefix(s, "bc1") || (len(s) >= 26 && len(s) <= 35 && strings.HasPrefix(s, "1")):
                fields["clipperaddresses.btc"] = s
                rep.AddIoc(s)
        case strings.HasPrefix(s, "0x") && len(s) == 42:
                fields["clipperaddresses.eth"] = s
                rep.AddIoc(s)
        }
}

// nameFromPlaintext names a decrypted ENCRYPTED: value by its content.
func nameFromPlaintext(pt string) string {
        switch {
        case grabberkit.IsTelegramToken(pt):
                return "telegramapi"
        case grabberkit.IsTelegramChatID(pt):
                return "telegramid"
        case strings.HasPrefix(pt, "bc1") || (len(pt) >= 26 && len(pt) <= 35 && strings.HasPrefix(pt, "1")):
                return "clipperaddresses.btc"
        case strings.HasPrefix(pt, "0x") && len(pt) == 42:
                return "clipperaddresses.eth"
        case grabberkit.IsHTTPURL(pt):
                return "exfil_url"
        }
        return ""
}

// placeholderField maps a '---' placeholder literal to its config field.
func placeholderField(s string) string {
        t := strings.ToLower(s)
        switch {
        case strings.Contains(t, "usb"):
                return "usbspread"
        case strings.Contains(t, "clipper"):
                if i := strings.Index(t, "clipper"); i >= 0 {
                        suffix := strings.Trim(t[i+len("clipper"):], " -")
                        return "clipperaddresses." + suffix
                }
        case strings.Contains(t, "telegramapi") || strings.Contains(t, "token"):
                return "telegramapi"
        case strings.Contains(t, "telegramid") || strings.Contains(t, "chat"):
                return "telegramid"
        }
        return ""
}

// decryptEncrypted decrypts one ENCRYPTED:<base64> value.
func decryptEncrypted(field, val string) encVal {
        b64 := strings.TrimPrefix(val, encPrefix)
        ev := encVal{Field: field, Base64: b64}
        if !b64Re.MatchString(b64) {
                return ev
        }
        ct, err := base64.StdEncoding.DecodeString(b64)
        if err != nil {
                return ev
        }
        dk := grabberkit.PBKDF2SHA1(kitPassword, kitSalt, pbkdf2Iters, 48)
        if pt, ok := grabberkit.AESCBCDecrypt(dk[:32], dk[32:48], ct); ok {
                ev.Plaintext = strings.TrimRight(string(pt), "\x00")
                ev.Ok = true
        }
        return ev
}

// -------------------------------------------------------------- source form --

var (
        csStrFieldRe = regexp.MustCompile(`(?m)^\s*public\s+static\s+string\s+(\w+)\s*=\s*"((?:[^"\\]|\\.)*)"\s*;`)
        csIntFieldRe = regexp.MustCompile(`(?m)^\s*public\s+static\s+int\s+(\w+)\s*=\s*(\d+)\s*;`)
        csDictPairRe = regexp.MustCompile(`\{\s*"([a-z]+)",\s*"((?:[^"\\]|\\.)*)"\s*\}`)
        csByteArrRe  = regexp.MustCompile(`(?m)(saltBytes|cryptKey)\s*=\s*new\s+byte\[\]\s*\{([^}]*)\}`)
        csArrFieldRe = regexp.MustCompile(`(?m)^\s*public\s+static\s+string\[\]\s+(\w+)\s*=`)
)

// runSource handles the decompiled stub source form (the corpus form).
func runSource(rep *grabberkit.Report, data []byte, fields map[string]string, encrypted *[]encVal, placeholders *[]string) {
        text := string(data)
        found := false
        for _, m := range famMarkers {
                if strings.Contains(text, m) {
                        found = true
                        break
                }
        }
        if !found {
                fmt.Println("[PryntStealer] no PryntStealer markers in text sample; not this family")
                return
        }
        rep.Identified = true
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub-source",
                Detail: "decompiled PryntStealer stub source (StormKitty namespace intact, dnSpy-style token comments)",
        })

        // 1) Config static string fields.
        for _, m := range csStrFieldRe.FindAllStringSubmatch(text, -1) {
                name, val := m[1], csUnescape(m[2])
                if strings.Contains(val, "---") {
                        *placeholders = append(*placeholders, name+"="+val)
                        continue
                }
                if strings.HasPrefix(val, encPrefix) {
                        ev := decryptEncrypted(strings.ToLower(name), val)
                        *encrypted = append(*encrypted, ev)
                        if ev.Ok {
                                fields[strings.ToLower(name)] = ev.Plaintext
                                rep.AddIoc(ev.Plaintext)
                        }
                        continue
                }
                fields[strings.ToLower(name)] = val
                if grabberkit.IsTelegramToken(val) || grabberkit.IsTelegramChatID(val) {
                        rep.AddIoc(val)
                }
        }
        // 2) static int fields (OppToMissDef, GrabberSizeLimit).
        for _, m := range csIntFieldRe.FindAllStringSubmatch(text, -1) {
                fields[strings.ToLower(m[1])] = m[2]
        }
        // 3) array-field names (walletsbtc/walletseth/...; values are
        // multi-line initializers, recorded as present).
        for _, m := range csArrFieldRe.FindAllStringSubmatch(text, -1) {
                if _, ok := fields[strings.ToLower(m[1])]; !ok {
                        fields[strings.ToLower(m[1])] = "string[]"
                }
        }
        // 4) ClipperAddresses dictionary pairs (restricted to the initializer
        // of the ClipperAddresses field so GrabberFileTypes array pairs are
        // not misread).
        if start := strings.Index(text, "ClipperAddresses"); start >= 0 {
                block := text[start:]
                if end := strings.Index(block, "KeyloggerServices"); end > 0 {
                        block = block[:end]
                }
                for _, m := range csDictPairRe.FindAllStringSubmatch(block, -1) {
                        val := csUnescape(m[2])
                        key := "clipperaddresses." + m[1]
                        if strings.Contains(val, "---") {
                                *placeholders = append(*placeholders, key+"="+val)
                                continue
                        }
                        if strings.HasPrefix(val, encPrefix) {
                                ev := decryptEncrypted(key, val)
                                *encrypted = append(*encrypted, ev)
                                if ev.Ok {
                                        fields[key] = ev.Plaintext
                                        rep.AddIoc(ev.Plaintext)
                                }
                                continue
                        }
                        if val != "" && walletShaped(val) {
                                fields[key] = val
                                rep.AddIoc(val)
                        }
                }
        }

        // 5) crypto key material from the sample's own StringsCrypt byte arrays
        // (decimal C# initializers); derive and report the AES key/IV.
        password, salt := kitPassword, kitSalt
        sampleMaterial := false
        if p, s, ok := parseKitCrypto(text); ok {
                password, salt, sampleMaterial = p, s, true
        }
        dk := grabberkit.PBKDF2SHA1(password, salt, pbkdf2Iters, 48)
        key, iv := dk[:32], dk[32:48]
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "AES-256-CBC/PKCS7 over ENCRYPTED: config values",
                KDF:    "PBKDF2-HMAC-SHA1 1000 iters",
                KeyHex: hex.EncodeToString(key),
                IVHex:  hex.EncodeToString(iv),
                Notes:  cryptNote(sampleMaterial),
        })

        // 6) IOCs present in the text.
        for _, ioc := range iocStrings {
                if strings.Contains(text, ioc) {
                        rep.AddIoc(ioc)
                }
        }
        if strings.Contains(text, "https://api.telegram.org/bot") {
                rep.AddIoc("https://api.telegram.org/bot<token> (exfil API)")
        }

        switch {
        case len(*encrypted) > 0:
                rep.Variant = "built_sample_source"
                rep.ConfigNotes = "decompiled built stub source: ENCRYPTED: values decrypted with the StormKitty PBKDF2/AES chain"
        case len(*placeholders) > 0:
                rep.Variant = "unbuilt_stub_source"
                rep.ConfigNotes = "decompiled unbuilt template source: '---' placeholders intact (TelegramAPI/TelegramID unset -> SelfDestruct.Melt())"
        default:
                rep.Variant = "source_text"
                rep.ConfigNotes = "kit source file without Config field declarations"
        }
        fmt.Printf("[PryntStealer] source form: %d fields, %d placeholders\n", len(fields), len(*placeholders))
}

// parseKitCrypto extracts the saltBytes/cryptKey C# byte arrays from
// StringsCrypt.cs-style source.
func parseKitCrypto(text string) (password, salt []byte, ok bool) {
        var saltB, keyB []byte
        for _, m := range csByteArrRe.FindAllStringSubmatch(text, -1) {
                fieldsFunc := func(r rune) bool {
                        return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' '
                }
                var nums []int
                for _, f := range strings.FieldsFunc(m[2], fieldsFunc) {
                        f = strings.TrimSpace(f)
                        if n, err := strconv.Atoi(f); err == nil {
                                nums = append(nums, n)
                        } else if f == "byte.MaxValue" {
                                nums = append(nums, 255)
                        }
                }
                if len(nums) == 0 {
                        continue
                }
                b := make([]byte, len(nums))
                for i, n := range nums {
                        b[i] = byte(n)
                }
                switch m[1] {
                case "saltBytes":
                        saltB = b
                case "cryptKey":
                        keyB = b
                }
        }
        if len(saltB) == 16 && len(keyB) >= 16 {
                return keyB, saltB, true
        }
        return nil, nil, false
}

func cryptNote(sampleMaterial bool) string {
        if sampleMaterial {
                return "cryptKey/saltBytes recovered from the sample (StormKitty lineage constants); key=dk[0:32] iv=dk[32:48]"
        }
        return "kit-generation StormKitty constants (sample material not present); key=dk[0:32] iv=dk[32:48]"
}

// csUnescape decodes the common C# string escapes found in literals.
func csUnescape(s string) string {
        var b strings.Builder
        for i := 0; i < len(s); i++ {
                if s[i] != '\\' || i+1 >= len(s) {
                        b.WriteByte(s[i])
                        continue
                }
                i++
                switch s[i] {
                case '0':
                        b.WriteByte(0)
                case 'n':
                        b.WriteByte('\n')
                case 'r':
                        b.WriteByte('\r')
                case 't':
                        b.WriteByte('\t')
                case '"':
                        b.WriteByte('"')
                case '\\':
                        b.WriteByte('\\')
                default:
                        b.WriteByte('\\')
                        b.WriteByte(s[i])
                }
        }
        return b.String()
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}

// walletShaped reports whether s looks like a clipper crypto-currency
// address (BTC/ETH-ish) rather than a generic word.
func walletShaped(s string) bool {
        return strings.HasPrefix(s, "bc1") ||
                (len(s) >= 26 && len(s) <= 35 && strings.HasPrefix(s, "1")) ||
                (strings.HasPrefix(s, "0x") && len(s) == 42) ||
                (len(s) >= 40 && strings.ContainsAny(s, "0123456789"))
}
