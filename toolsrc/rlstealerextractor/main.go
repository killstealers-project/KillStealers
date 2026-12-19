// RLStealerExtractor — KillStealers family extractor for the RL Stealer kit
// (Scarletta's Lounge leak; 44CALIBER rebuild with StormKitty's
// ENCRYPTED:/PBKDF2 config chain and Telegram exfil).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [RLStealer] progress lines;
//      RLStealer_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/rlstealer):
// the shipped stub's Config statics hold three encrypted values —
//
//      Token  = Crypt.DecryptConfig("ENCRYPTED:2S3sXywQY8Ej39E4U8irlCn6m1QcQbX5ZYz/N6dZlMojuf+lsPzwXPI4yVhirDD1")
//      ID     = Crypt.DecryptConfig("ENCRYPTED:POh1TyLky4LDaM3Fli+8Bg==")
//      P0ass  = Crypt.DecryptConfig("ENCRYPTED:5KUjzvChqaWoQmc71U50bw==")
//
// which in a compiled .NET stub are #US ldstr literals, plus plaintext
// knobs (VimeWorld, key "Ql9.9e", extensions[], sizefile). Crypto =
// StormKitty's chain (lineage material — decryption only, never a gate):
//
//      "ENCRYPTED:<base64>" = AES-256-CBC(PKCS7)
//            key/IV = PBKDF2-HMAC-SHA1 (1000 iters)
//                     password = "https://github.com/LimerBoy/StormKitty" ASCII
//                     salt     = ff 40 bf 6f 17 03 71 77 e7 79 fc 70 4f 20 72 9c
//             key = dk[0:32], iv = dk[32:48]
//
// Analysis decrypt-run verified: Token -> 7238983591:AAG3RbaYCzJZzPBwsgztumn-L1f_iA11d2k,
// ID -> -4597293692, P0ass -> "12" (loot zip password).
//
// Identification gates (anchors.json, unique:true): the caption banner
// "================== RL STEALER =================", the leak credit
// "Scarletta's Lounge", and the exact Token ciphertext literal
// (build-specific intel match). The 44Caliber lineage tokens
// (youknowcaliber namespace, zxczxczxc, Ql9.9e) and the StormKitty
// PBKDF2/salt/ENCRYPTED: constants are lineage-shared and never gate.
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
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "RLStealer"
)

// StormKitty lineage constants — decryption material only, NOT gates.
var (
        kitPassword = []byte("https://github.com/LimerBoy/StormKitty")
        kitSalt     = []byte{0xff, 0x40, 0xbf, 0x6f, 0x17, 0x03, 0x71, 0x77, 0xe7, 0x79, 0xfc, 0x70, 0x4f, 0x20, 0x72, 0x9c}
)

const (
        encPrefix   = "ENCRYPTED:"
        pbkdf2Iters = 1000
)

// Family-specific identification markers (anchors.json, unique:true).
var famMarkers = []string{
        "================== RL STEALER =================",
        "Scarletta's Lounge",
        "2S3sXywQY8Ej39E4U8irlCn6m1QcQbX5ZYz/N6dZlMojuf+lsPzwXPI4yVhirDD1",
}

var (
        b64Re = regexp.MustCompile(`^[A-Za-z0-9+/]{16,}={0,2}$`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[RLStealer] usage: rlstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[RLStealer] operational failure: %v\n", err)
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
        fmt.Printf("[RLStealer] analyzing %s (%d bytes)\n", path, len(data))

        fields := map[string]string{}
        var encrypted []encVal

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                runPE(rep, data, fields, &encrypted)
        } else {
                runSource(rep, data, fields, &encrypted)
        }
        if len(encrypted) > 0 {
                rep.Config["encrypted_values"] = encrypted
        }
        if len(fields) > 0 {
                rep.Config["fields"] = fields
        }
        fmt.Printf("[RLStealer] identified=%v variant=%s fields=%d iocs=%d\n",
                rep.Identified, rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// presentASCIIOrWide reports whether s occurs in data as ASCII or UTF-16LE.
func presentASCIIOrWide(data []byte, s string) bool {
        return bytes.Contains(data, []byte(s)) || len(grabberkit.FindWide(data, s)) > 0
}

func identify(rep *grabberkit.Report, data []byte) bool {
        for _, m := range famMarkers {
                if presentASCIIOrWide(data, m) {
                        return true
                }
        }
        return false
}

// decryptEncrypted decrypts one ENCRYPTED:<base64> value with the
// StormKitty PBKDF2/AES chain.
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

// ------------------------------------------------------------------ PE form --

// runPE handles a compiled RL Stealer stub (.NET Fx 4.8).
func runPE(rep *grabberkit.Report, data []byte, fields map[string]string, encrypted *[]encVal) {
        if !identify(rep, data) {
                fmt.Println("[RLStealer] no RL Stealer markers (RL STEALER caption banner / Scarletta's Lounge credit / Token ciphertext literal); not this family")
                return
        }
        rep.Identified = true
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "RL Stealer .NET Fx 4.8 stub (44CALIBER 'youknowcaliber' rebuild): browsers/wallets/messengers/Steam/file grabber + VimeWorld, Ionic.Zip loot archive (password-protected, cp866), Telegram sendDocument exfil",
        })

        dk := grabberkit.PBKDF2SHA1(kitPassword, kitSalt, pbkdf2Iters, 48)
        key, iv := dk[:32], dk[32:48]
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "AES-256-CBC/PKCS7 over ENCRYPTED: config literals",
                KDF:    "PBKDF2-HMAC-SHA1 1000 iters",
                KeyHex: hex.EncodeToString(key),
                IVHex:  hex.EncodeToString(iv),
                Notes:  "StormKitty lineage chain; key=dk[0:32] iv=dk[32:48]",
        })

        var usTexts []string
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[RLStealer] %v\n", err)
        } else if pe.IsDotNet() {
                if meta, err := grabberkit.CLIMetadata(pe); err == nil {
                        if us, ok := meta.Stream("#US"); ok {
                                for _, s := range grabberkit.DualWalkUS(us) {
                                        usTexts = append(usTexts, s.Text)
                                }
                        }
                }
        }
        fmt.Printf("[RLStealer] PE form: %d #US strings\n", len(usTexts))

        for _, s := range usTexts {
                if strings.HasPrefix(s, encPrefix) {
                        ev := decryptEncrypted(nameFromPlaintextPre, s)
                        if ev.Ok {
                                ev.Field = nameFromPlaintext(ev.Plaintext)
                                if ev.Field != "" {
                                        fields[ev.Field] = ev.Plaintext
                                        rep.AddIoc(ev.Plaintext)
                                }
                        }
                        *encrypted = append(*encrypted, ev)
                }
        }
        if len(*encrypted) > 0 {
                rep.Variant = "built_sample"
                rep.ConfigNotes = "built stub: ENCRYPTED: values decrypted with the StormKitty PBKDF2/AES chain"
        } else {
                rep.Variant = "identified_no_config"
                rep.ConfigNotes = "family markers present but no ENCRYPTED: literals in the #US heap"
        }
}

// -------------------------------------------------------------- source form --

var (
        csEncFieldRe = regexp.MustCompile(`(?m)^\s*public\s+static\s+\w+\s+(\w+)\s*=\s*Crypt\.DecryptConfig\("(ENCRYPTED:[^"]+)"\)\s*;`)
        csBoolKnobRe = regexp.MustCompile(`(?m)^\s*public\s+static\s+readonly\s+bool\s+(\w+)\s*=\s*(true|false)\s*;`)
        csStrKnobRe  = regexp.MustCompile(`(?m)^\s*public\s+static\s+string\s+(\w+)\s*=\s*"((?:[^"\\]|\\.)*)"\s*;`)
        csIntKnobRe  = regexp.MustCompile(`(?m)^\s*public\s+static\s+int\s+(\w+)\s*=\s*(\d+)\s*;`)
        tmeRe        = regexp.MustCompile(`https://t\.me/\+[A-Za-z0-9_-]+`)
)

// runSource handles the source form (the corpus form: full VS2022 solution).
func runSource(rep *grabberkit.Report, data []byte, fields map[string]string, encrypted *[]encVal) {
        text := string(data)
        hasMarker := false
        for _, m := range famMarkers {
                if strings.Contains(text, m) {
                        hasMarker = true
                        break
                }
        }
        if !hasMarker {
                fmt.Println("[RLStealer] no RL Stealer markers in text sample; not this family")
                return
        }
        rep.Identified = true
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub-source",
                Detail: "RL Stealer source (Scarta's Lounge leak of the youknowcaliber rebuild, VS2022 solution, Ionic.Zip vendored)",
        })

        // encrypted config statics: Token / ID / P0ass
        for _, m := range csEncFieldRe.FindAllStringSubmatch(text, -1) {
                name := strings.ToLower(m[1])
                ev := decryptEncrypted(name, m[2])
                if ev.Ok {
                        fields[name] = ev.Plaintext
                        if grabberkit.IsTelegramToken(ev.Plaintext) || grabberkit.IsTelegramChatID(ev.Plaintext) {
                                rep.AddIoc(ev.Plaintext)
                        }
                }
                *encrypted = append(*encrypted, ev)
        }
        // plaintext knobs
        for _, m := range csBoolKnobRe.FindAllStringSubmatch(text, -1) {
                fields[strings.ToLower(m[1])] = m[2]
        }
        for _, m := range csStrKnobRe.FindAllStringSubmatch(text, -1) {
                if _, dup := fields[strings.ToLower(m[1])]; !dup {
                        fields[strings.ToLower(m[1])] = m[2]
                }
        }
        for _, m := range csIntKnobRe.FindAllStringSubmatch(text, -1) {
                if _, dup := fields[strings.ToLower(m[1])]; !dup {
                        fields[strings.ToLower(m[1])] = m[2]
                }
        }
        // leaker channel IOC
        if u := tmeRe.FindString(text); u != "" {
                rep.AddIoc(u)
        }

        dk := grabberkit.PBKDF2SHA1(kitPassword, kitSalt, pbkdf2Iters, 48)
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "AES-256-CBC/PKCS7 over ENCRYPTED: config values",
                KDF:    "PBKDF2-HMAC-SHA1 1000 iters",
                KeyHex: hex.EncodeToString(dk[:32]),
                IVHex:  hex.EncodeToString(dk[32:48]),
                Notes:  "StormKitty lineage chain; key=dk[0:32] iv=dk[32:48]; secondary AES sharedSecret 'Ql9.9e' for VimeWorld loot, DPAPI+AES-GCM for browser data",
        })

        if len(*encrypted) > 0 {
                rep.Variant = "built_sample_source"
                rep.ConfigNotes = "source form: Crypt.DecryptConfig ENCRYPTED: statics decrypted with the StormKitty PBKDF2/AES chain (Token/ID/P0ass + plaintext knobs)"
        } else {
                rep.Variant = "source_text"
                rep.ConfigNotes = "kit source file without the encrypted Config statics"
        }
        fmt.Printf("[RLStealer] source form: %d fields, %d encrypted values\n", len(fields), len(*encrypted))
}

// nameFromPlaintextPre is the pre-decryption label for PE-form literals.
const nameFromPlaintextPre = "field"

// nameFromPlaintext names a decrypted value by its plaintext shape.
func nameFromPlaintext(pt string) string {
        switch {
        case grabberkit.IsTelegramToken(pt):
                return "token"
        case grabberkit.IsTelegramChatID(pt):
                return "id"
        default:
                return "p0ass" // loot zip password (short free-form value)
        }
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
