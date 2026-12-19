// RabbitStealerExtractor — KillStealers family extractor for the Rabbit
// "Advanced Stealer" kit (github.com/luis22d/Rabbit-Stealer; native x64
// Ghost.NET stub + xaitax Chrome-credential-extraction injection module +
// Next.js panel; Balkan actor hints).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [RabbitStealer] progress lines;
//      RabbitStealer_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/rabbit-stealer):
// three NUL-terminated ANSI strings in the stub PE's RCDATA resources,
// numeric IDs per Ghost.NET.Stub.rc:
//
//      1000 RCDATA = server_ip   (kit default "51.38.196.76")
//      1001 RCDATA = server_port (default "3000")
//      1002 RCDATA = api_path    (default "/api/upload")
//      c2  = "http://" + ip + ":" + port + path  (BuildServerUrl)
//
// The same defaults are compiled into .rdata as fallbacks, so the C2 is
// also recoverable by string scan when resources are stripped.
//
// The browser-credential injection payload ships as an RCDATA resource
// named PAYLOAD_DLL, encrypted with ChaCha20 (key/nonce constants from
// chrome_inject.cpp:44-52, shared xaitax lineage — never used for
// identification). The extractor decrypts it with grabberkit.ChaCha20Crypt
// (counter 0) and verifies the plaintext is the chrome_decrypt.dll x64 PE
// (MZ + ReflectiveLoader export), reporting its sha256.
//
// Identification anchors (anchors.json): w3 "Ghost.NET Client Session
// Started" (client_logs.txt banner), "ghostnet.zip" (loot archive name),
// "51.38.196.76" (default C2 IP, 0 FP corpus-wide); w2 "GhostNet" staging
// dir, PAYLOAD_DLL resource name, chrome_decrypt.dll post-decryption.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "encoding/hex"
        "fmt"
        "os"
        "regexp"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "RabbitStealer"

        // kit defaults (Ghost.NET.Stub.cpp BuildServerUrl fallbacks)
        defIP   = "51.38.196.76"
        defPort = "3000"
        defPath = "/api/upload"

        // PAYLOAD_DLL ChaCha20 constants (chrome_inject.cpp:44-52).
        chachaKeyHex   = "1b275564738b9f4d584a7d678c797746be6b4e0c5457cd9518de7e2147667c94"
        chachaNonceHex = "4a5178628d2d4a5488e53c50"

        // sha256 of the corpus PAYLOAD_DLL decrypted to chrome_decrypt.dll
        // (analysis §2 — a detection marker, not a secret).
        knownPayloadSHA = "862280578630f5fec9d81612e98bee96cd4ec91973935481b43d04296363b40f"
)

type anchor struct {
        val    string
        weight int
        uniq   bool
        desc   string
}

var anchors = []anchor{
        {"Ghost.NET Client Session Started", 3, true, "client_logs.txt banner"},
        {"ghostnet.zip", 3, true, "loot archive name"},
        {"51.38.196.76", 3, true, "default C2 IP"},
        {"GhostNet", 2, true, "staging dir name"},
        {"PAYLOAD_DLL", 2, true, "encrypted payload RCDATA resource name"},
        {"chrome_decrypt.dll", 2, true, "decrypted payload export surface"},
        {"ReflectiveLoader", 2, true, "payload reflective-loading export (chrome_inject.cpp / decrypted payload)"},
        {chachaKeyHex, 1, false, "ChaCha20 key (xaitax lineage; shared with BH-Stealer/Raven)"},
}

var (
        ipRe    = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)
        rcRe    = regexp.MustCompile(`(?m)^\s*(\d+|PAYLOAD_DLL)\s+RCDATA`)
        rcValRe = regexp.MustCompile(`(?s)\{[\s\r\n]*"([^"\\]*?)\\0"[\s\r\n]*\}`)
        urlRe   = regexp.MustCompile(`http://[0-9.]+:\d+/[A-Za-z0-9/_-]+`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[RabbitStealer] usage: rabbitstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[RabbitStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[RabbitStealer] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                return handlePE(data, rep)
        }
        if looksEncryptedPayload(data) {
                return handlePayloadBlob(data, rep)
        }
        return handleSource(data, rep)
}

// ------------------------------------------------------------------ PE ----

func handlePE(data []byte, rep *grabberkit.Report) error {
        score, hits := scoreAnchors(data)
        if !identified(score, hits) {
                if len(hits) > 0 {
                        fmt.Printf("[RabbitStealer] only weak/shared markers (%s); below the anchor gate; not identified\n", strings.Join(hits, ", "))
                } else {
                        fmt.Println("[RabbitStealer] no Rabbit anchors in PE; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[RabbitStealer] identified via %s (score %d)\n", strings.Join(hits, ", "), score)
        rep.Variant = "built_sample"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "Rabbit Advanced Stealer Ghost.NET x64 stub (RCDATA config, xaitax chrome-credential injection payload, obfusheader.h + segment XOR)"})

        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[RabbitStealer] %v\n", err)
                return rep.EmitChecked()
        }

        fields := map[string]string{}
        ip, port, apath := defIP, defPort, defPath
        haveRes := false

        // RCDATA config resources (ids 1000/1001/1002) + PAYLOAD_DLL payload.
        for _, blob := range pe.RCDATA() {
                parts := strings.Split(blob.ID, "/")
                if len(parts) < 3 {
                        continue
                }
                name := parts[len(parts)-2]
                val := strings.TrimRight(string(data[blob.Off:blob.Off+blob.Size]), "\x00")
                switch name {
                case "1000":
                        if ipRe.MatchString(val) {
                                ip = val
                                haveRes = true
                        }
                case "1001":
                        port = val
                        haveRes = true
                case "1002":
                        apath = val
                        haveRes = true
                case "PAYLOAD_DLL":
                        if info, ok := decryptPayload(data[blob.Off : blob.Off+blob.Size]); ok {
                                fields["payload_sha256"] = info.sha
                                fields["payload_form"] = info.form
                                rep.Config["payload"] = map[string]string{
                                        "resource": "PAYLOAD_DLL",
                                        "sha256":   info.sha,
                                        "pe":       info.pe,
                                        "size":     fmt.Sprintf("%d", info.size),
                                }
                        }
                }
        }
        fields["server_ip"], fields["server_port"], fields["api_path"] = ip, port, apath
        fields["config_form"] = map[bool]string{true: "RCDATA resources 1000/1001/1002", false: "compiled .rdata defaults (resources absent)"}[haveRes]
        c2 := "http://" + ip + ":" + port + apath
        fields["c2"] = c2
        rep.AddIoc(c2)

        rep.Config["fields"] = fields
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "RCDATA config is plaintext ANSI; PAYLOAD_DLL resource is ChaCha20-encrypted (key/nonce from chrome_inject.cpp, counter 0) decrypting to the chrome_decrypt.dll x64 PE",
                KeyHex: chachaKeyHex,
                IVHex:  chachaNonceHex,
                Notes:  "the ChaCha20 key is shared xaitax lineage (BH-Stealer, Raven) — never used for family identification",
        })
        rep.ConfigNotes = "built sample: server ip/port/api path from the RCDATA config resources (or the compiled .rdata defaults when absent); c2 = http://ip:port/path"
        fmt.Printf("[RabbitStealer] identified=true variant=%s c2=%q fields=%d\n", rep.Variant, c2, len(fields))
        return rep.EmitChecked()
}

// ---------------------------------------------------- encrypted payload ----

type payloadInfo struct {
        sha  string
        pe   string
        form string
        size int
}

func chachaKeyNonce() (key, nonce []byte) {
        key, _ = hex.DecodeString(chachaKeyHex)
        nonce, _ = hex.DecodeString(chachaNonceHex)
        return
}

func decryptPayload(ct []byte) (payloadInfo, bool) {
        key, nonce := chachaKeyNonce()
        pt := grabberkit.ChaCha20Crypt(key, nonce, 0, ct)
        if len(pt) < 2 || pt[0] != 'M' || pt[1] != 'Z' {
                return payloadInfo{}, false
        }
        pe := "x64 PE"
        if strings.Contains(string(pt), "ReflectiveLoader") {
                pe = "x64 PE with ReflectiveLoader export (chrome_decrypt.dll)"
        }
        sha := grabberkit.Sha256Hex(pt)
        info := payloadInfo{
                sha:  sha,
                pe:   pe,
                size: len(pt),
                form: "ChaCha20-decrypted from the PAYLOAD_DLL resource",
        }
        if sha == knownPayloadSHA {
                info.form += "; sha256 matches the corpus chrome_decrypt.dll (analysis §2)"
        }
        return info, true
}

// looksEncryptedPayload: the sample itself may be the PAYLOAD_DLL resource
// blob (the shipped corpus artifact) — decrypt with the kit constants and
// check for a PE.
func looksEncryptedPayload(data []byte) bool {
        if len(data) < 64 || isMostlyText(data) {
                return false
        }
        key, nonce := chachaKeyNonce()
        pt := grabberkit.ChaCha20Crypt(key, nonce, 0, data)
        return len(pt) > 2 && pt[0] == 'M' && pt[1] == 'Z'
}

func handlePayloadBlob(data []byte, rep *grabberkit.Report) error {
        info, ok := decryptPayload(data)
        if !ok {
                fmt.Println("[RabbitStealer] not a Rabbit payload blob; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        rep.Variant = "payload_resource_blob"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "payload",
                Detail: "Rabbit PAYLOAD_DLL encrypted resource blob (ChaCha20; decrypts to the chrome_decrypt.dll x64 PE with ReflectiveLoader)"})
        fields := map[string]string{
                "payload_sha256": info.sha,
                "payload_pe":     info.pe,
                "payload_size":   fmt.Sprintf("%d", info.size),
                "payload_form":   "the sample IS the PAYLOAD_DLL RCDATA blob (encrypted resource as shipped in the kit)",
        }
        rep.Config["fields"] = fields
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "ChaCha20 (RFC 8439, counter 0) with the kit key/nonce constants; plaintext verified as PE (MZ + ReflectiveLoader)",
                KeyHex: chachaKeyHex,
                IVHex:  chachaNonceHex,
                Notes:  "sha256 of the decrypted payload is reported; kit-default key is shared xaitax lineage",
        })
        rep.ConfigNotes = "encrypted payload resource artifact decrypted statically; identification gated on the decrypted PE shape (no family string anchors needed on the ciphertext)"
        fmt.Printf("[RabbitStealer] identified payload blob; sha256=%s size=%d\n", info.sha[:16]+"…", info.size)
        return rep.EmitChecked()
}

// --------------------------------------------------------------- source ----

func handleSource(data []byte, rep *grabberkit.Report) error {
        text := string(data)
        score, hits := 0, []string{}
        for _, a := range anchors {
                if a.val == chachaKeyHex {
                        continue // hex anchor only applies to binaries
                }
                if strings.Contains(text, a.val) {
                        hits = append(hits, a.val)
                        score += a.weight
                }
        }
        if !identified(score, hits) {
                if len(hits) > 0 {
                        fmt.Printf("[RabbitStealer] only weak/shared markers (%s); below the anchor gate; not identified\n", strings.Join(hits, ", "))
                } else {
                        fmt.Println("[RabbitStealer] no Rabbit anchors in source; not this family")
                }
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[RabbitStealer] identified source via %s (score %d)\n", strings.Join(hits, ", "), score)

        fields := map[string]string{}
        ip, port, apath := defIP, defPort, defPath

        // Ghost.NET.Stub.rc: RCDATA literals { "ip\0" } etc.
        if strings.Contains(text, "RCDATA") {
                if m := rcValRe.FindStringSubmatch(text); m != nil {
                        ip = m[1]
                }
                vals := rcValRe.FindAllStringSubmatch(text, -1)
                if len(vals) > 1 {
                        port = vals[1][1]
                }
                if len(vals) > 2 {
                        apath = vals[2][1]
                }
                if strings.Contains(text, "PAYLOAD_DLL RCDATA") || strings.Contains(text, `PAYLOAD_DLL RCDATA "PAYLOAD_DLL"`) {
                        fields["payload_resource"] = "PAYLOAD_DLL RCDATA (encrypted chrome injection payload)"
                }
                fields["config_form"] = ".rc RCDATA literals 1000/1001/1002"
        }
        // Ghost.NET.Stub.cpp: BuildServerUrl fallbacks + any composed URL.
        if m := urlRe.FindString(text); m != "" {
                fields["c2"] = m
                rep.AddIoc(m)
        } else {
                c2 := "http://" + ip + ":" + port + apath
                fields["c2"] = c2
                rep.AddIoc(c2)
        }
        fields["server_ip"], fields["server_port"], fields["api_path"] = ip, port, apath

        // chrome_inject.cpp: the ChaCha20 constants (documented lineage).
        if strings.Contains(text, "g_decryptionKey") || strings.Contains(text, chachaKeyHex[:16]) {
                fields["payload_cipher"] = "ChaCha20 key/nonce constants (chrome_inject.cpp g_decryptionKey/g_decryptionNonce; xaitax v0.15.0 lineage)"
        }
        if strings.Contains(text, "ReflectiveLoader") {
                fields["payload_export"] = "ReflectiveLoader (reflective loading of chrome_decrypt.dll)"
        }

        switch {
        case strings.Contains(text, "WinMain") || strings.Contains(text, "BuildServerUrl"):
                rep.Variant = "stub_source"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "stub",
                        Detail: "Rabbit Ghost.NET x64 stub source (RCDATA ReadResourceString config + BuildServerUrl composition)"})
                rep.ConfigNotes = "kit source: config = RCDATA 1000/1001/1002 defaults with identical compiled fallbacks; c2 = http://ip:port/path"
        case strings.Contains(text, "RCDATA"):
                rep.Variant = "resource_script"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "config",
                        Detail: "Ghost.NET.Stub.rc resource script (PAYLOAD_DLL + config RCDATA defaults)"})
                rep.ConfigNotes = "resource script artifact: RCDATA literals (config) + PAYLOAD_DLL encrypted payload reference"
        default:
                rep.Variant = "module_source"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "stub",
                        Detail: "Rabbit stub module source (injection/anti-analysis)"})
                rep.ConfigNotes = "kit module source artifact"
        }
        rep.Config["fields"] = fields
        fmt.Printf("[RabbitStealer] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// -------------------------------------------------------------- helpers ----

func scoreAnchors(data []byte) (int, []string) {
        score := 0
        var hits []string
        for _, a := range anchors {
                var found bool
                if a.val == chachaKeyHex {
                        pat := hexBytes(a.val)
                        found = grabberkit.FindASCII(data, string(pat)) != nil
                } else {
                        found = grabberkit.FindASCII(data, a.val) != nil
                }
                if found {
                        hits = append(hits, a.val)
                        score += a.weight
                }
        }
        return score, hits
}

func identified(score int, hits []string) bool {
        var w3, uniq2 int
        for _, h := range hits {
                for _, a := range anchors {
                        if a.val == h {
                                if a.weight >= 3 {
                                        w3++
                                }
                                if a.uniq && a.weight == 2 {
                                        uniq2++
                                }
                        }
                }
        }
        return w3 >= 1 || uniq2 >= 2
}

func hexBytes(s string) []byte {
        b, err := hex.DecodeString(s)
        if err != nil {
                return nil
        }
        return b
}

func isMostlyText(data []byte) bool {
        if len(data) == 0 {
                return false
        }
        ok := 0
        for _, b := range data {
                if b == 0x09 || b == 0x0A || b == 0x0D || b >= 0x20 && b < 0x7F {
                        ok++
                }
        }
        return ok*10 >= len(data)*9
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
