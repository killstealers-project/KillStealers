// UnixStealerExtractor — KillStealers family extractor for the
// UnixStealer ("Unix Stealer") kit, generations V1 and V2.
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1]           = working sample path (the only argument used)
//      stdout            = free-form [UnixStealer]-prefixed progress lines
//      UnixStealer_extractor_output.json written to the current working
//                         directory, announced by the marker line
//                         KSEXTRACT:JSONFILE:<path>
//      exit 0            = ran to completion (also when the sample is not this
//                         family / nothing extracted); non-zero = operational
//                         failure only (unreadable sample, unwritable JSON).
//      The sample is parsed statically, never executed; no network; no
//      writes outside the CWD JSON artifact. Well under the 120 s budget
//      (300 KB .NET samples parse in tens of milliseconds).
//
// Provenance of every piece of logic below (the ZAI kit batch shipped NO
// authored extractor/docs/YARA for UnixStealer — only the sample suite —
// so all of this was re-derived by fresh static analysis of the six kit
// binaries, cross-checked against nothing outside this task's corpus):
//
//   - V1 ("Unix Stealer" v1.6.2, 32-bit .NET): UnixStealerBuilder.exe
//     appends a plaintext "###CONFIG_START###" ... "###CONFIG_END###"
//     block of CRLF-separated key=value pairs after the last PE section
//     (verified: Builds/V1/Build.exe == V1 stub + 452 bytes). The stub's
//     UnixStealer.Config::LoadConfigFromStub reads its own module file,
//     locates the markers and fills the static fields (IL reconstructed:
//     markers + 16 key names + zipPass/Discord/TG senders).
//   - V2 ("UnixStealerV2", 64-bit .NET): the Spectre.Console/Cecil builder
//     (Builder.dll + native .NET 6 apphost Builder.exe) rewrites the stub
//     and patches Config.Config::.cctor, replacing "--- Field ---"
//     placeholder literals. Operator secrets are stored as
//     "ENCRYPTED:<base64>" string literals sealed with AES-256-CBC where
//     key/IV come from one Rfc2898DeriveBytes (PBKDF2-HMAC-SHA1, 1000
//     iterations) stream over two fixed <PrivateImplementationDetails>
//     byte arrays: CryptKey (35 B, ";&KF!M!h8^iT:)<a?~mXeN*~o?gN[v@rQ=B")
//     and SaltBytes (36 B, "f3o3K-11=G-N7VJtozOWRr=(tNZBfK+bS7Fy"),
//     aes.Key = dk.GetBytes(32); aes.IV = dk.GetBytes(16); PKCS7.
//     These are public Stealerium-lineage constants (byte-identical in the
//     Phantom kit present in the same corpus), so the extractor prefers
//     the arrays it finds in the sample and only falls back to the
//     kit-generation constants. The extractor never treats their presence
//     alone as family identification.
//   - V2 field layout (from the stub .cctor + Builder.dll literal set):
//     DeliveryMethod, Webhook, TelegramToken, TelegramChatId,
//     AntiAnalysis, Startup, StartDelay, WebcamScreenshot, Keylogger,
//     Clipper, Grabber, Debug, ClipperBTC, ClipperETH, ClipperLTC,
//     EnableBrowsers, EnableMessengers, EnableGames, EnableWallets,
//     EnableVPN, EnableSystem, Mutex.
package main

import (
        "bytes"
        "crypto/aes"
        "crypto/cipher"
        "crypto/hmac"
        "crypto/sha1"
        "crypto/sha256"
        "encoding/base64"
        "encoding/binary"
        "encoding/hex"
        "encoding/json"
        "fmt"
        "os"
        "path/filepath"
        "strings"
)

// debugOn enables extra stderr diagnostics (UNIXDBG=1); kept for triage use.
var debugOn = os.Getenv("UNIXDBG") != ""

const (
        toolVersion = "1.0.0"
        familyLabel = "UnixStealer"
        outFileName = "UnixStealer_extractor_output.json"

        cfgStartMarker = "###CONFIG_START###"
        cfgEndMarker   = "###CONFIG_END###"
        encPrefix      = "ENCRYPTED:"
        placeholderPat = "--- "

        // Kit-generation V2 constants (fallback only; see header).
        kitCryptKeyHex = "3b264b46214d2168385e69543a3c29613f7e6d58654e2a7e6f3f674e5b764072513d42"
        kitSaltHex     = "66336f334b2d31313d472d4e37564a746f7a4f5752723d28744e5a42664b2b6253374679"
        pbkdf2Iters    = 1000
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[UnixStealer] usage: unixextractor <sample-path>")
                os.Exit(2)
        }
        path := os.Args[1]
        if err := run(path); err != nil {
                fmt.Fprintf(os.Stderr, "[UnixStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

// ---------------------------------------------------------------- result --

type artifact struct {
        Kind        string `json:"kind,omitempty"`
        Description string `json:"description,omitempty"`
        Offset      int64  `json:"offset,omitempty"`
        Size        int    `json:"size,omitempty"`
        Sha256      string `json:"sha256,omitempty"`
        Detail      any    `json:"detail,omitempty"`
}

type encValue struct {
        Field      string `json:"field"`
        Raw        string `json:"raw"`
        Base64     string `json:"base64"`
        Ciphertext string `json:"ciphertext_hex,omitempty"`
        Plaintext  string `json:"plaintext,omitempty"`
}

type cryptoInfo struct {
        Scheme          string `json:"scheme"`
        KDF             string `json:"kdf"`
        Iterations      int    `json:"iterations"`
        PasswordField   string `json:"password_field,omitempty"`
        SaltField       string `json:"salt_field,omitempty"`
        PasswordHex     string `json:"password_hex,omitempty"`
        PasswordASCII   string `json:"password_ascii,omitempty"`
        SaltHex         string `json:"salt_hex,omitempty"`
        SaltASCII       string `json:"salt_ascii,omitempty"`
        KeyHex          string `json:"key_hex,omitempty"`
        IVHex           string `json:"iv_hex,omitempty"`
        FromSample      bool   `json:"derived_from_sample_arrays"`
        Sha256Verified  bool   `json:"array_sha256_verified,omitempty"`
}

type report struct {
        Tool        string     `json:"tool"`
        Version     string     `json:"version"`
        Input       inputInfo  `json:"input"`
        Family      string     `json:"family"`
        Identified  bool       `json:"identified"`
        Components  []comp     `json:"components"`
        Config      cfgOut     `json:"config"`
        Iocs        iocs       `json:"iocs"`
        Artifacts   []artifact `json:"artifacts"`
        Notes       string     `json:"notes"`
}

type inputInfo struct {
        Path   string `json:"path"`
        Size   int64  `json:"size"`
        Sha256 string `json:"sha256"`
}

type comp struct {
        Type    string `json:"type"`
        Version string `json:"version,omitempty"`
        Detail  string `json:"detail"`
}

type cfgOut struct {
        Variant  string            `json:"variant,omitempty"`
        Version  string            `json:"version,omitempty"`
        Storage  string            `json:"storage,omitempty"`
        Fields   map[string]string `json:"fields,omitempty"`
        Encrypted []encValue       `json:"encrypted_values,omitempty"`
        Crypto   *cryptoInfo       `json:"crypto,omitempty"`
        Placeholders []string      `json:"placeholder_fields,omitempty"`
}

type iocs struct {
        C2      []string `json:"c2"`
        Campaign []string `json:"campaign"`
        Other   []string `json:"other"`
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        sum := sha256.Sum256(data)
        rep := report{
                Tool:    "UnixStealerExtractor",
                Version: toolVersion,
                Input:   inputInfo{Path: path, Size: int64(len(data)), Sha256: hex.EncodeToString(sum[:])},
                Family:  familyLabel,
                Components: []comp{},
                Config:  cfgOut{},
                Iocs:    iocs{C2: []string{}, Campaign: []string{}, Other: []string{}},
                Artifacts: []artifact{},
                Notes:   "",
        }
        fmt.Printf("[UnixStealer] analyzing %s (%d bytes, sha256 %s)\n", path, len(data), rep.Input.Sha256)

        isPE := len(data) > 2 && data[0] == 'M' && data[1] == 'Z'
        v1Built := extractV1Appended(data, &rep)
        v1Stub, v1Builder := detectV1NonBuilt(data)
        v2Res := analyzeDotNet(data, isPE, &rep)

        switch {
        case v1Built:
                rep.Config.Version = "V1"
                rep.Config.Variant = "built_sample"
                rep.Config.Storage = "plaintext key=value block appended after the last PE section (###CONFIG_START###/###CONFIG_END###)"
        case v1Stub:
                rep.Config.Version = "V1"
                rep.Config.Variant = "stub"
                rep.Config.Storage = "reads its own file for the appended ###CONFIG_START### block (none present)"
                rep.Components = append(rep.Components, comp{Type: "stub", Version: "V1", Detail: "Unix Stealer v1.6.2 stub, unconfigured (no appended config block)"})
        case v1Builder:
                rep.Config.Version = "V1"
                rep.Config.Variant = "builder"
                rep.Components = append(rep.Components, comp{Type: "builder", Version: "V1", Detail: "Unix Stealer Builder v1.0.1 — appends the plaintext config to Stub/stub.exe"})
        case v2Res != nil:
                rep.Config.Version = "V2"
                rep.Config.Variant = v2Res.variant
                rep.Config.Storage = "Config.Config::.cctor string literals (ENCRYPTED: = AES-256-CBC/PBKDF2-SHA1-1000 over fixed CryptKey/SaltBytes arrays)"
        }

        switch {
        case v1Built || v1Stub || v1Builder:
                rep.Identified = true
                if rep.Config.Variant == "built_sample" {
                        rep.Components = append(rep.Components, comp{Type: "built_sample", Version: "V1", Detail: "Unix Stealer v1.6.2 stub with operator config appended as plaintext"})
                }
        case v2Res != nil:
                rep.Identified = true
                switch v2Res.variant {
                case "built_sample":
                        rep.Components = append(rep.Components, comp{Type: "built_sample", Version: "V2", Detail: "UnixStealerV2 stub with ENCRYPTED: config literals patched into Config.Config::.cctor"})
                case "stub":
                        rep.Components = append(rep.Components, comp{Type: "stub", Version: "V2", Detail: "UnixStealerV2 stub, unconfigured ('--- Field ---' placeholders still present)"})
                case "builder":
                        rep.Components = append(rep.Components, comp{Type: "builder", Version: "V2", Detail: "UnixStealerV2 builder assembly (Spectre.Console UI, Mono.Cecil patcher)"})
                }
        }

        // Global family corroboration strings (only informational once identified).
        if rep.Identified {
                if bytes.Contains(data, []byte("discord.gg/unix")) || bytes.Contains(data, utf16("discord.gg/unix")) {
                        rep.Iocs.Campaign = append(rep.Iocs.Campaign, "kit channel: https://discord.gg/unix")
                }
                if bytes.Contains(data, utf16("t.me/unix_discord")) {
                        rep.Iocs.Campaign = append(rep.Iocs.Campaign, "kit channel: https://t.me/unix_discord")
                }
                if bytes.Contains(data, utf16("@klim0ri")) {
                        rep.Iocs.Campaign = append(rep.Iocs.Campaign, "developer credit: @klim0ri (Telegram)")
                }
                if bytes.Contains(data, utf16("Un1x")) {
                        rep.Iocs.Campaign = append(rep.Iocs.Campaign, "brand string: Un1x")
                }
        }

        if !rep.Identified {
                rep.Notes = "sample is not UnixStealer (no V1 appended-config markers, no UnixStealer V1/V2 stub/builder strings, no UnixStealer V2 Config::.cctor); nothing extracted"
                fmt.Printf("[UnixStealer] not identified as UnixStealer; writing negative result\n")
        } else {
                if rep.Notes == "" {
                        if rep.Config.Version == "V1" {
                                rep.Notes = "static extraction; sample never executed. V1 config format re-derived from the UnixStealerBuilder.exe substitution template plus the stub's UnixStealer.Config::LoadConfigFromStub IL (markers + CRLF key=value pairs read from the file overlay)."
                        } else {
                                rep.Notes = "static extraction; sample never executed. Config decryption provenance: V2 scheme re-derived from Config.Config::DecryptConfig IL (AesManaged + Rfc2898DeriveBytes(CryptKey, SaltBytes), Key=GetBytes(32), IV=GetBytes(16), CBC, PKCS7)."
                        }
                }
        }

        out, err := json.MarshalIndent(rep, "", "  ")
        if err != nil {
                return err
        }
        if err := os.WriteFile(outFileName, out, 0644); err != nil {
                return err
        }
        abs, _ := filepath.Abs(outFileName)
        fmt.Printf("[UnixStealer] result: identified=%v variant=%s version=%s\n", rep.Identified, rep.Config.Variant, rep.Config.Version)
        fmt.Printf("KSEXTRACT:JSONFILE:%s\n", abs)
        return nil
}

func utf16(s string) []byte {
        b := make([]byte, 0, len(s)*2)
        for _, r := range s {
                if r > 0xFFFF {
                        r = 0xFFFD
                }
                b = append(b, byte(r), byte(r>>8))
        }
        return b
}

// ------------------------------------------------------------- V1 logic --

// extractV1Appended finds and parses the plaintext config block the V1
// builder appends after the last PE section. Returns true when a complete
// block was parsed.
func extractV1Appended(data []byte, rep *report) bool {
        start := bytes.Index(data, []byte(cfgStartMarker))
        if start < 0 {
                return false
        }
        end := bytes.Index(data[start:], []byte(cfgEndMarker))
        if end < 0 {
                return false
        }
        end += start
        body := data[start+len(cfgStartMarker) : end]

        fields := map[string]string{}
        for _, line := range strings.Split(string(body), "\n") {
                line = strings.TrimRight(line, "\r")
                if line == "" {
                        continue
                }
                eq := strings.Index(line, "=")
                if eq < 0 {
                        continue
                }
                fields[line[:eq]] = line[eq+1:]
        }
        if len(fields) == 0 {
                return false
        }
        // Family corroboration: a UnixStealer V1 block always carries the
        // Grab* feature switches.
        grabs := 0
        for k := range fields {
                if strings.HasPrefix(k, "Grab") || k == "FakeError" || k == "PutOnStartup" || k == "BlockAVSites" {
                        grabs++
                }
        }
        if grabs < 4 {
                return false
        }
        rep.Config.Fields = fields
        sum := sha256.Sum256(data[start : end+len(cfgEndMarker)])
        rep.Artifacts = append(rep.Artifacts, artifact{
                Kind: "appended_config_block",
                Description: "plaintext V1 config block (builder-appended overlay)",
                Offset: int64(start),
                Size:  end + len(cfgEndMarker) - start,
                Sha256: hex.EncodeToString(sum[:]),
        })

        // IOCs from the parsed config
        if v := fields["telegramBotToken"]; v != "" {
                rep.Iocs.Other = append(rep.Iocs.Other, "telegram_bot_token: "+v)
        }
        if v := fields["telegramChatId"]; v != "" {
                rep.Iocs.Other = append(rep.Iocs.Other, "telegram_chat_id: "+v)
        }
        if v := fields["discordWebhook"]; v != "" {
                rep.Iocs.C2 = append(rep.Iocs.C2, v)
        }
        return true
}

// detectV1NonBuilt recognizes the V1 stub (marker + loader literals in the
// managed string heap) and the V1 builder panel.
func detectV1NonBuilt(data []byte) (stub, builder bool) {
        wideMarker := bytes.Contains(data, utf16(cfgStartMarker))
        hasLoader := bytes.Contains(data, []byte("LoadConfigFromStub"))
        if wideMarker && hasLoader && bytes.Contains(data, utf16("Unix Stealer")) {
                stub = true
        }
        if bytes.Contains(data, utf16("Unix Stealer Builder v1.0.1")) && bytes.Contains(data, utf16("GrabPasswords={0}")) {
                builder = true
        }
        return
}

// ------------------------------------------------------------- V2 logic --

type v2Result struct {
        variant string // built_sample | stub | builder
}

type fieldAssignment struct {
        name  string
        value string
        array string // non-empty: value is actually <ldtoken arrayField> for this Config field
}

// analyzeDotNet parses the CLI metadata (stdlib-only ECMA-335 subset) to
// locate the UnixStealer Config class .cctor, its field assignments and the
// fixed KDF arrays; decrypts ENCRYPTED: values when present.
func analyzeDotNet(data []byte, isPE bool, rep *report) (res *v2Result) {
        // Hostile/truncated inputs must never crash the pipeline: any parse
        // anomaly inside the .NET walker is treated as "not this family".
        defer func() {
                if r := recover(); r != nil {
                        if debugOn {
                                fmt.Fprintf(os.Stderr, "[dbg] metadata walk recovered: %v\n", r)
                        }
                        res = nil
                }
        }()
        if !isPE {
                // Non-PE or native file: V2 builder DLL is managed, so nothing to do.
                return nil
        }
        pe, err := newPEFile(data)
        if err != nil {
                return nil
        }
        meta, err := pe.metadata()
        if err != nil {
                return nil
        }

        hasNS := strings.Contains(meta.stringAt("UnixStealer"), "UnixStealer") // crude but exact: heap substring
        if !hasNS && !bytes.Contains(data, utf16("Unix Stealer")) {
                // The V2 Config class below is additionally gated on Unix field
                // names; skip early for speed on foreign families.
                if !bytes.Contains(data, utf16("Configure Telegram Bot in Delivery tab!")) {
                        return nil
                }
        }

        // V2 builder assembly (managed, Spectre.Console, no Config class)?
        if bytes.Contains(data, utf16("Configure Telegram Bot in Delivery tab!")) &&
                bytes.Contains(data, utf16("Build Stealer")) {
                return &v2Result{variant: "builder"}
        }

        tabs, err := meta.tables()
        if err != nil {
                return nil
        }
        cfg := tabs.findConfigType()
        if cfg == nil {
                return nil
        }
        fields, arrays := tabs.dumpCctor(meta, pe, cfg)
        if len(fields) == 0 {
                return nil
        }

        res = &v2Result{variant: "stub"}
        fieldsOut := map[string]string{}
        placeholders := []string{}
        encVals := []encValue{}
        for _, fa := range fields {
                if strings.HasPrefix(fa.value, placeholderPat) && strings.HasSuffix(fa.value, " ---") {
                        placeholders = append(placeholders, fa.name)
                        continue
                }
                if strings.HasPrefix(fa.value, encPrefix) {
                        encVals = append(encVals, encValue{Field: fa.name, Raw: fa.value})
                        continue
                }
                fieldsOut[fa.name] = fa.value
        }

        // CryptKey / SaltBytes arrays referenced by the .cctor.
        var ck, salt []byte
        var ckName, saltName string
        if v, ok := arrays["CryptKey"]; ok {
                ck, ckName = v.data, v.fieldName
        }
        if v, ok := arrays["SaltBytes"]; ok {
                salt, saltName = v.data, v.fieldName
        }
        fromSample := ck != nil && salt != nil
        verified := false
        if fromSample {
                verified = len(ckName) == 64 && strings.EqualFold(hexSha256(ck), ckName) &&
                        len(saltName) == 64 && strings.EqualFold(hexSha256(salt), saltName)
        } else {
                // fallback to kit-generation constants
                if ck == nil {
                        ck, _ = hex.DecodeString(kitCryptKeyHex)
                        ckName = "<kit-generation CryptKey fallback>"
                }
                if salt == nil {
                        salt, _ = hex.DecodeString(kitSaltHex)
                        saltName = "<kit-generation SaltBytes fallback>"
                }
        }

        // Decrypt ENCRYPTED: values.
        if len(encVals) > 0 {
                res.variant = "built_sample"
                key, iv := deriveKeyIV(ck, salt, pbkdf2Iters)
                for i := range encVals {
                        ev := &encVals[i]
                        b64 := strings.TrimPrefix(ev.Raw, encPrefix)
                        ev.Base64 = b64
                        if ct, err := base64.StdEncoding.DecodeString(b64); err == nil {
                                ev.Ciphertext = hex.EncodeToString(ct)
                                if pt, ok := aesCBCDecrypt(key, iv, ct); ok {
                                        ev.Plaintext = string(pt)
                                        fieldsOut[ev.Field] = string(pt)
                                }
                        }
                }
                rep.Config.Crypto = &cryptoInfo{
                        Scheme:        "AES-256-CBC (PKCS7)",
                        KDF:           "PBKDF2-HMAC-SHA1 (Rfc2898DeriveBytes)",
                        Iterations:    pbkdf2Iters,
                        PasswordField: "CryptKey",
                        SaltField:     "SaltBytes",
                        PasswordHex:   hex.EncodeToString(ck),
                        PasswordASCII: printable(ck),
                        SaltHex:       hex.EncodeToString(salt),
                        SaltASCII:     printable(salt),
                        KeyHex:        hex.EncodeToString(key),
                        IVHex:         hex.EncodeToString(iv),
                        FromSample:    fromSample,
                        Sha256Verified: verified,
                }
                rep.Artifacts = append(rep.Artifacts, artifact{
                        Kind:        "kdf_arrays",
                        Description: fmt.Sprintf("CryptKey (%d B, field %s) / SaltBytes (%d B, field %s) static arrays", len(ck), ckName, len(salt), saltName),
                        Detail:      map[string]string{"crypt_key_hex": hex.EncodeToString(ck), "salt_hex": hex.EncodeToString(salt), "crypt_key_field": ckName, "salt_field": saltName},
                })
        }

        rep.Config.Fields = fieldsOut
        rep.Config.Encrypted = encVals
        rep.Config.Placeholders = placeholders

        // IOC harvesting from decrypted config
        if v := fieldsOut["TelegramToken"]; v != "" {
                rep.Iocs.Other = append(rep.Iocs.Other, "telegram_bot_token: "+v)
        }
        if v := fieldsOut["TelegramChatId"]; v != "" {
                rep.Iocs.Other = append(rep.Iocs.Other, "telegram_chat_id: "+v)
        }
        if v := fieldsOut["Webhook"]; v != "" {
                rep.Iocs.C2 = append(rep.Iocs.C2, v)
        }
        if v := fieldsOut["DeliveryMethod"]; v != "" {
                rep.Iocs.Other = append(rep.Iocs.Other, "delivery_method: "+v)
        }
        for _, k := range []string{"ClipperBTC", "ClipperETH", "ClipperLTC"} {
                if v := fieldsOut[k]; v != "" {
                        rep.Iocs.Other = append(rep.Iocs.Other, strings.ToLower(k)+": "+v)
                }
        }
        if v := fieldsOut["Mutex"]; v != "" {
                rep.Iocs.Other = append(rep.Iocs.Other, "mutex: "+v)
        }
        return res
}

// ------------------------------------------------------- crypto helpers --

// deriveKeyIV reproduces Config.Config::DecryptConfig key derivation:
// one PBKDF2-HMAC-SHA1 stream of 48 bytes; Key = [0:32], IV = [32:48].
func deriveKeyIV(password, salt []byte, iters int) (key, iv []byte) {
        dk := pbkdf2SHA1(password, salt, iters, 48)
        return dk[:32], dk[32:48]
}

// pbkdf2SHA1 implements PBKDF2 (RFC 2898) over HMAC-SHA1.
func pbkdf2SHA1(password, salt []byte, iters, keyLen int) []byte {
        h := func(data []byte) []byte {
                mac := hmac.New(sha1.New, password)
                mac.Write(data)
                return mac.Sum(nil)
        }
        var out []byte
        block := 1
        for len(out) < keyLen {
                u := append(append([]byte{}, salt...), byte(block>>24), byte(block>>16), byte(block>>8), byte(block))
                u = h(u)
                t := append([]byte{}, u...)
                for i := 1; i < iters; i++ {
                        u = h(u)
                        for j := range t {
                                t[j] ^= u[j]
                        }
                }
                out = append(out, t...)
                block++
        }
        return out[:keyLen]
}

func aesCBCDecrypt(key, iv, ct []byte) ([]byte, bool) {
        if len(ct) == 0 || len(ct)%16 != 0 || len(key) != 32 || len(iv) != 16 {
                return nil, false
        }
        block, err := aes.NewCipher(key)
        if err != nil {
                return nil, false
        }
        pt := make([]byte, len(ct))
        cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, ct)
        if len(pt) == 0 {
                return nil, false
        }
        pad := int(pt[len(pt)-1])
        if pad < 1 || pad > 16 || pad > len(pt) {
                return nil, false
        }
        for i := len(pt) - pad; i < len(pt); i++ {
                if int(pt[i]) != pad {
                        return nil, false
                }
        }
        return pt[:len(pt)-pad], true
}

func hexSha256(b []byte) string {
        s := sha256.Sum256(b)
        return hex.EncodeToString(s[:])
}

func printable(b []byte) string {
        out := make([]byte, len(b))
        for i, c := range b {
                if c >= 0x20 && c < 0x7F {
                        out[i] = c
                } else {
                        out[i] = '.'
                }
        }
        return string(out)
}

// ------------------------------------------------- minimal PE + .NET IO --

type peFile struct {
        data     []byte
        sections []peSection
        clrRVA   uint32
        clrSize  uint32
}

type peSection struct {
        name       string
        rva, size  uint32
        rawPtr, rawSize uint32
}

func newPEFile(data []byte) (*peFile, error) {
        if len(data) < 0x100 {
                return nil, fmt.Errorf("too small")
        }
        peOff := int(binary.LittleEndian.Uint32(data[0x3C:]))
        if peOff+24 > len(data) || string(data[peOff:peOff+4]) != "PE\x00\x00" {
                return nil, fmt.Errorf("no PE header")
        }
        f := &peFile{data: data}
        coff := peOff + 4
        nsec := int(binary.LittleEndian.Uint16(data[coff+2:]))
        optSize := int(binary.LittleEndian.Uint16(data[coff+16:]))
        opt := coff + 20
        if opt+optSize > len(data) {
                return nil, fmt.Errorf("truncated optional header")
        }
        magic := binary.LittleEndian.Uint16(data[opt:])
        var ddBase int
        switch magic {
        case 0x10B:
                ddBase = opt + 96
        case 0x20B:
                ddBase = opt + 112
        default:
                return nil, fmt.Errorf("bad optional header magic")
        }
        // data directory 14 = CLR runtime header
        if ddBase+15*8 <= opt+optSize {
                f.clrRVA = binary.LittleEndian.Uint32(data[ddBase+14*8:])
                f.clrSize = binary.LittleEndian.Uint32(data[ddBase+14*8+4:])
        }
        secTab := opt + optSize
        for i := 0; i < nsec; i++ {
                s := secTab + i*40
                if s+40 > len(data) {
                        break
                }
                nm := strings.TrimRight(string(data[s:s+8]), "\x00")
                f.sections = append(f.sections, peSection{
                        name:    nm,
                        rva:     binary.LittleEndian.Uint32(data[s+12:]),
                        size:    binary.LittleEndian.Uint32(data[s+8:]),
                        rawPtr:  binary.LittleEndian.Uint32(data[s+20:]),
                        rawSize: binary.LittleEndian.Uint32(data[s+16:]),
                })
        }
        return f, nil
}

func (f *peFile) rvaToOff(rva uint32) (int, bool) {
        if rva == 0 {
                return 0, false
        }
        for i := range f.sections {
                s := &f.sections[i]
                if rva >= s.rva && rva < s.rva+s.size {
                        off := int(s.rawPtr) + int(rva-s.rva)
                        if off >= 0 && off < len(f.data) {
                                return off, true
                        }
                        return 0, false
                }
        }
        return 0, false
}

// metadata loads the CLI metadata root and stream directory.
func (f *peFile) metadata() (*cliMeta, error) {
        if f.clrRVA == 0 {
                return nil, fmt.Errorf("no CLR directory")
        }
        corOff, ok := f.rvaToOff(f.clrRVA)
        if !ok || corOff+24 > len(f.data) {
                return nil, fmt.Errorf("bad COR20")
        }
        metaRVA := binary.LittleEndian.Uint32(f.data[corOff+8:])
        metaSize := binary.LittleEndian.Uint32(f.data[corOff+12:])
        metaOff, ok := f.rvaToOff(metaRVA)
        if !ok || metaOff+24 > len(f.data) {
                return nil, fmt.Errorf("bad metadata rva")
        }
        m := &cliMeta{data: f.data, base: metaOff, streams: map[string][2]int{}}
        end := metaOff + int(metaSize)
        if end > len(f.data) {
                end = len(f.data)
        }
        if metaOff > end {
                return nil, fmt.Errorf("bad metadata bounds")
        }
        m.md = f.data[metaOff:end]
        if len(m.md) < 24 {
                return nil, fmt.Errorf("metadata root truncated")
        }
        if binary.LittleEndian.Uint32(m.md[0:]) != 0x424A5342 {
                return nil, fmt.Errorf("bad BSJB")
        }
        verLen := int(binary.LittleEndian.Uint32(m.md[12:]))
        p := 16 + ((verLen + 3) &^ 3) // end of the 4-aligned version buffer
        nStreams := int(binary.LittleEndian.Uint16(m.md[p+2:]))
        q := p + 4
        for i := 0; i < nStreams; i++ {
                if q+8 > len(m.md) {
                        break
                }
                off := binary.LittleEndian.Uint32(m.md[q:])
                size := binary.LittleEndian.Uint32(m.md[q+4:])
                q += 8
                ns := q
                for q < len(m.md) && m.md[q] != 0 {
                        q++
                }
                name := string(m.md[ns:q])
                q++ // NUL
                q = (q + 3) &^ 3 // name padded to 4
                m.streams[name] = [2]int{int(off), int(size)}
        }
        return m, nil
}

type cliMeta struct {
        data    []byte
        md      []byte
        base    int
        streams map[string][2]int
}

func (m *cliMeta) stream(name string) ([]byte, bool) {
        s, ok := m.streams[name]
        if !ok {
                return nil, false
        }
        if s[0]+s[1] > len(m.md) {
                if s[0] < len(m.md) {
                        return m.md[s[0]:], true
                }
                return nil, false
        }
        return m.md[s[0] : s[0]+s[1]], true
}

func (m *cliMeta) stringAt(sub string) string {
        heap, ok := m.stream("#Strings")
        if !ok {
                return ""
        }
        i := bytes.Index(heap, []byte(sub))
        if i < 0 {
                return ""
        }
        return sub
}

// tables parses the #~ table stream header and computes table starts using
// the standard ECMA-335 row sizes (identical logic to the analysis-time
// Python parser; validated against Mono.Cecil.dll and all six kit PEs).
func (m *cliMeta) tables() (*tables, error) {
        raw, ok := m.stream("#~")
        if !ok || len(raw) < 24 {
                return nil, fmt.Errorf("no #~")
        }
        t := &tables{meta: m, raw: raw}
        t.heapSizes = raw[6]
        valid := binary.LittleEndian.Uint64(raw[8:])
        t.sidx = 2
        t.gidx = 2
        t.bidx = 2
        if t.heapSizes&1 != 0 {
                t.sidx = 4
        }
        if t.heapSizes&2 != 0 {
                t.gidx = 4
        }
        if t.heapSizes&4 != 0 {
                t.bidx = 4
        }
        p := 24
        for i := 0; i < 0x2E; i++ {
                if valid&(1<<uint(i)) != 0 {
                        t.rows[i] = int(binary.LittleEndian.Uint32(raw[p:]))
                        p += 4
                }
        }
        t.computeSizes()
        q := 24 + 4*countBits(valid, 0x2E)
        for i := 0; i < 0x2E; i++ {
                if t.rows[i] > 0 {
                        t.starts[i] = q
                        q += t.sizes[i] * t.rows[i]
                }
        }
        return t, nil
}

func countBits(v uint64, n int) int {
        c := 0
        for i := 0; i < n; i++ {
                if v&(1<<uint(i)) != 0 {
                        c++
                }
        }
        return c
}

type tables struct {
        meta     *cliMeta
        raw      []byte
        heapSizes byte
        sidx, gidx, bidx int
        rows     [0x2E]int
        sizes    [0x2E]int
        starts   [0x2E]int
}

func (t *tables) rowCnt(ids ...int) int {
        mx := 0
        for _, id := range ids {
                if t.rows[id] > mx {
                        mx = t.rows[id]
                }
        }
        return mx
}

func (t *tables) idxSz(ids ...int) int {
        if t.rowCnt(ids...) >= 0x10000 {
                return 4
        }
        return 2
}

func (t *tables) coded(groups [][]int, bits int) int {
        mx := 0
        for _, g := range groups {
                if t.rowCnt(g...) > mx {
                        mx = t.rowCnt(g...)
                }
        }
        if mx<<uint(bits) >= 0x10000 {
                return 4
        }
        return 2
}

func (t *tables) computeSizes() {
        sidx, gidx, bidx := t.sidx, t.gidx, t.bidx
        I := t.idxSz
        C := t.coded
        tdor := C([][]int{{0x02}, {0x01}, {0x1B}}, 2)
        rscope := C([][]int{{0x00}, {0x1A}, {0x22}, {0x01}}, 2)
        hasconst := C([][]int{{0x04}, {0x08}, {0x16}}, 2)
        hassem := C([][]int{{0x13}, {0x16}}, 1)
        mdor := C([][]int{{0x06}, {0x0A}}, 1)
        memfw := C([][]int{{0x04}, {0x06}}, 1)
        export := C([][]int{{0x25}, {0x22}, {0x26}}, 2)
        tdOrMethod := C([][]int{{0x02}, {0x06}}, 1)
        hasdeclsec := C([][]int{{0x02}, {0x06}}, 1)
        hasCAttr := C([][]int{
                {0x06, 0x04, 0x01, 0x02}, {0x08, 0x09, 0x0A, 0x00},
                {0x0E, 0x11, 0x14, 0x16}, {0x17, 0x18, 0x19, 0x1A},
                {0x1B, 0x1C, 0x1D, 0x1E}, {0x1F, 0x22, 0x23, 0x26},
                {0x27, 0x28, 0x29, 0x2A}, {0x2B},
        }, 5)

        sz := func(id, n int) { t.sizes[id] = n }
        sz(0x00, 2+sidx+3*gidx)
        sz(0x01, rscope+sidx+sidx)
        sz(0x02, 4+sidx+sidx+tdor+I(0x04)+I(0x06))
        sz(0x03, I(0x04))
        sz(0x04, 2+sidx+bidx)
        sz(0x05, I(0x06))
        sz(0x06, 4+2+2+sidx+bidx+I(0x08))
        sz(0x07, I(0x08))
        sz(0x08, 2+2+sidx)
        sz(0x09, I(0x02)+tdor)
        sz(0x0A, tdor+sidx+bidx)
        sz(0x0B, 2+hasconst+bidx)
        sz(0x0C, hasCAttr+2+bidx)
        sz(0x0D, 2+hasdeclsec+bidx)
        sz(0x0E, 2+4+I(0x02))
        sz(0x0F, 4+I(0x04))
        sz(0x10, bidx)
        sz(0x11, I(0x02)+I(0x13))
        sz(0x12, I(0x13))
        sz(0x13, 2+sidx+tdor)
        sz(0x14, I(0x16))
        sz(0x15, I(0x02)+I(0x16))
        sz(0x16, 2+sidx+bidx)
        sz(0x17, 2+I(0x06)+hassem)
        sz(0x18, I(0x02)+mdor+mdor)
        sz(0x19, sidx)
        sz(0x1A, bidx)
        sz(0x1B, 2+memfw+sidx+I(0x19))
        sz(0x1C, 4+I(0x04))
        sz(0x1D, 8)
        sz(0x1E, 4)
        sz(0x1F, 4+2+2+2+2+4+bidx+sidx+sidx)
        sz(0x20, 4)
        sz(0x21, 12)
        sz(0x22, 2+2+2+2+4+bidx+sidx+sidx+bidx)
        sz(0x23, 4+I(0x22))
        sz(0x24, 12+I(0x22))
        sz(0x25, 4+sidx+bidx)
        sz(0x26, 4+4+sidx+sidx+export)
        sz(0x27, 4+4+sidx+export)
        sz(0x28, I(0x02)+I(0x02))
        sz(0x29, 2+2+tdOrMethod+sidx)
        sz(0x2A, mdor+bidx)
        sz(0x2B, I(0x29)+tdor)
}

func (t *tables) rowData(id, rid int) []byte {
        if rid <= 0 || rid > t.rows[id] {
                return nil
        }
        off := t.starts[id] + (rid-1)*t.sizes[id]
        if off+t.sizes[id] > len(t.raw) {
                return nil
        }
        return t.raw[off : off+t.sizes[id]]
}

// heap helpers ------------------------------------------------------------

func (t *tables) str(idx int) string {
        heap, ok := t.meta.stream("#Strings")
        if !ok || idx < 0 || idx >= len(heap) {
                return ""
        }
        end := bytes.IndexByte(heap[idx:], 0)
        if end < 0 {
                return string(heap[idx:])
        }
        return string(heap[idx : idx+end])
}

func (t *tables) blobAt(idx int) []byte {
        heap, ok := t.meta.stream("#Blob")
        if !ok || idx >= len(heap) {
                return nil
        }
        p := idx
        first := heap[p]
        var ln int
        switch {
        case first&0x80 == 0:
                ln = int(first)
                p++
        case first&0xC0 == 0x80:
                if p+1 >= len(heap) {
                        return nil
                }
                ln = int(first&0x3F)<<8 | int(heap[p+1])
                p += 2
        default:
                if p+3 >= len(heap) {
                        return nil
                }
                ln = int(first&0x1F)<<24 | int(heap[p+1])<<16 | int(heap[p+2])<<8 | int(heap[p+3])
                p += 4
        }
        if p+ln > len(heap) {
                return nil
        }
        return heap[p : p+ln]
}

// userString resolves a #US heap offset token to its string value.
func (t *tables) userString(tok uint32) (string, bool) {
        heap, ok := t.meta.stream("#US")
        if !ok {
                return "", false
        }
        p := int(tok & 0x00FFFFFF)
        if p >= len(heap) {
                return "", false
        }
        b0 := heap[p]
        var ln, hdr int
        if b0 < 0x80 {
                ln = int(b0)
                hdr = 1
        } else if b0&0xC0 == 0x80 {
                if p+1 >= len(heap) {
                        return "", false
                }
                ln = int(b0&0x3F)<<8 | int(heap[p+1])
                hdr = 2
        } else {
                if p+3 >= len(heap) {
                        return "", false
                }
                ln = int(b0&0x1F)<<24 | int(heap[p+1])<<16 | int(heap[p+2])<<8 | int(heap[p+3])
                hdr = 4
        }
        if ln == 1 {
                // ECMA-335 empty string: single terminal byte
                return "", true
        }
        if ln <= 1 || p+hdr+ln > len(heap) {
                return "", false
        }
        // drop the trailing terminal byte
        u16 := heap[p+hdr : p+hdr+ln-1]
        sb := &strings.Builder{}
        for i := 0; i+1 < len(u16); i += 2 {
                r := rune(binary.LittleEndian.Uint16(u16[i:]))
                if r == 0 {
                        break
                }
                sb.WriteRune(r)
        }
        return sb.String(), true
}

// fieldTokenName resolves 0x04xxxxxx tokens to Field table names.
func (t *tables) fieldTokenName(tok uint32) string {
        rid := int(tok & 0x00FFFFFF)
        row := t.rowData(0x04, rid)
        if row == nil {
                return ""
        }
        nameIdx := 0
        if t.sidx == 2 {
                nameIdx = int(binary.LittleEndian.Uint16(row[2:]))
        } else {
                nameIdx = int(binary.LittleEndian.Uint32(row[2:]))
        }
        return t.str(nameIdx)
}

// --------------------------------------------------------------- tables --

type typeDefInfo struct {
        rid        int
        nsIdx      int
        nameIdx    int
        methodList int
}

type configType struct {
        ns   string
        name string
        cctorRVA uint32
        methodNames []string
}

// findConfigType locates the UnixStealer config holder type: ns "Config",
// name "Config" (V2 layout). Falls back to any type named Config whose
// method set contains DecryptConfig + a .cctor.
func (t *tables) findConfigType() *configType {
        tdor := t.coded([][]int{{0x02}, {0x01}, {0x1B}}, 2)
        n := t.rows[0x02]
        for rid := 1; rid <= n; rid++ {
                row := t.rowData(0x02, rid)
                if row == nil {
                        return nil
                }
                nameIdx := int(binary.LittleEndian.Uint16(row[4:]))
                nsIdx := int(binary.LittleEndian.Uint16(row[6:]))
                mlist := 0
                off := 4 + 2 + 2 + tdor
                if t.sidx == 2 && t.idxSz(0x04) == 2 && t.idxSz(0x06) == 2 {
                        mlist = int(binary.LittleEndian.Uint16(row[off+2:]))
                } else {
                        // general path: FieldList (sidx) then MethodList
                        p := off
                        if t.sidx == 2 {
                                p += 2
                        } else {
                                p += 4
                        }
                        if t.idxSz(0x06) == 2 {
                                mlist = int(binary.LittleEndian.Uint16(row[p:]))
                        } else {
                                mlist = int(binary.LittleEndian.Uint32(row[p:]))
                        }
                }
                ns := t.str(nsIdx)
                name := t.str(nameIdx)
                if name != "Config" {
                        continue
                }
                // collect this type's methods
                start := mlist - 1
                end := -1
                if rid < n {
                        nrow := t.rowData(0x02, rid+1)
                        if nrow != nil {
                                p := 4 + 2 + 2 + tdor
                                if t.sidx == 2 && t.idxSz(0x04) == 2 && t.idxSz(0x06) == 2 {
                                        end = int(binary.LittleEndian.Uint16(nrow[p+2:])) - 1
                                } else {
                                        if t.sidx == 2 {
                                                p += 2
                                        } else {
                                                p += 4
                                        }
                                        if t.idxSz(0x06) == 2 {
                                                end = int(binary.LittleEndian.Uint16(nrow[p:])) - 1
                                        } else {
                                                end = int(binary.LittleEndian.Uint32(nrow[p:])) - 1
                                        }
                                }
                        }
                }
                if end < 0 {
                        end = t.rows[0x06]
                }
                ct := &configType{ns: ns, name: name}
                for m := start; m < end && m >= 0; m++ {
                        md := t.methodDefAt(m + 1)
                        if md == nil {
                                continue
                        }
                        ct.methodNames = append(ct.methodNames, md.name)
                        if md.name == ".cctor" {
                                ct.cctorRVA = md.rva
                        }
                }
                if ct.cctorRVA != 0 && (ns == "Config" || containsStr(ct.methodNames, "DecryptConfig")) {
                        return ct
                }
        }
        return nil
}

func containsStr(list []string, s string) bool {
        for _, x := range list {
                if x == s {
                        return true
                }
        }
        return false
}

type methodDefRow struct {
        rid  int
        rva  uint32
        name string
}

func (t *tables) methodDefAt(rid int) *methodDefRow {
        row := t.rowData(0x06, rid)
        if row == nil {
                return nil
        }
        rva := binary.LittleEndian.Uint32(row[0:])
        var nameIdx int
        if t.sidx == 2 {
                nameIdx = int(binary.LittleEndian.Uint16(row[8:]))
        } else {
                nameIdx = int(binary.LittleEndian.Uint32(row[8:]))
        }
        return &methodDefRow{rid: rid, rva: rva, name: t.str(nameIdx)}
}

type arrayRef struct {
        fieldName string
        data      []byte
}

// dumpCctor decodes the .cctor IL and returns the ordered static field
// assignments (string literals) plus ldtoken-referenced static arrays.
// The V2 .cctor pattern per array is: ldc.i4.s <len> ; newarr ; dup ;
// ldtoken <PrivateImplementationDetails array field> ; call
// InitializeArray ; stsfld <Config field>, so the newarr element count
// gives the exact array length. The array content is then located by a
// bounded content scan (Cecil names such fields by the SHA-256 of their
// content, which doubles as the verification); the FieldRVA table is not
// consulted because Cecil-rebuilt metadata leaves it misaligned for
// generic ECMA-335 table parsers.
func (t *tables) dumpCctor(meta *cliMeta, pf *peFile, ct *configType) (fields []fieldAssignment, arrays map[string]arrayRef) {
        arrays = map[string]arrayRef{}
        off, ok := pf.rvaToOff(ct.cctorRVA)
        if !ok {
                return
        }
        body, ok := methodBody(pf.data, off)
        if !ok {
                return
        }
        pendingStr := ""
        pendingStrValid := false
        pendingArr := ""
        pendingArrValid := false
        pendingArrLen := 0
        lastI4 := 0
        i := 0
        for i < len(body) {
                op := body[i]
                i++
                switch op {
                case 0x1F: // ldc.i4.s
                        if i >= len(body) {
                                return
                        }
                        lastI4 = int(int8(body[i]))
                        i++
                case 0x20: // ldc.i4
                        if i+4 > len(body) {
                                return
                        }
                        lastI4 = int(int32(binary.LittleEndian.Uint32(body[i:])))
                        i += 4
                case 0x8D: // newarr <etype> — remember the element count
                        if i+4 > len(body) {
                                return
                        }
                        pendingArrLen = lastI4
                        i += 4
                case 0x72: // ldstr
                        if i+4 > len(body) {
                                return
                        }
                        tok := binary.LittleEndian.Uint32(body[i:])
                        i += 4
                        if s, ok := t.userString(tok); ok {
                                pendingStr = s
                                pendingStrValid = true
                        } else {
                                pendingStrValid = false // never let a stale literal bleed into the next stsfld
                        }
                case 0xD0: // ldtoken <field>
                        if i+4 > len(body) {
                                return
                        }
                        tok := binary.LittleEndian.Uint32(body[i:])
                        i += 4
                        pendingArr = t.fieldTokenName(tok)
                        pendingArrValid = pendingArr != ""
                case 0x80: // stsfld <field>
                        if i+4 > len(body) {
                                return
                        }
                        tok := binary.LittleEndian.Uint32(body[i:])
                        i += 4
                        fname := t.fieldTokenName(tok)
                        if fname == "" {
                                continue
                        }
                        switch {
                        case pendingStrValid:
                                fields = append(fields, fieldAssignment{name: fname, value: pendingStr})
                                pendingStrValid = false
                        case pendingArrValid:
                                if ar, ok := t.arrayData(pf, pendingArr, pendingArrLen); ok {
                                        arrays[fname] = ar
                                } else if debugOn {
                                        fmt.Fprintf(os.Stderr, "[dbg] array not found: field=%q len=%d\n", pendingArr, pendingArrLen)
                                }
                                pendingArrValid = false
                                pendingArrLen = 0
                        }
                default:
                        skip := operandLen(op, body, i)
                        i += skip
                }
        }
        return
}

// arrayData resolves a <PrivateImplementationDetails> static-array field to
// its content. Cecil names such fields by the hex SHA-256 of the content, so
// the content is located by a bounded file scan: at every offset, hash
// `size` bytes (the exact size comes from the newarr instruction in the
// .cctor; when absent a candidate-size list is used) and compare against
// the field name. The scan is bounded to the first 64 MB (plus size) of the
// file; real UnixStealer samples are a few hundred KB.
func (t *tables) arrayData(pf *peFile, fieldName string, size int) (arrayRef, bool) {
        if len(fieldName) != 64 {
                return arrayRef{}, false
        }
        sizes := []int{}
        if size > 0 && size <= 8192 {
                sizes = append(sizes, size)
        } else {
                sizes = []int{8, 10, 12, 14, 16, 20, 24, 28, 32, 35, 36, 40, 48, 56, 64, 72, 80, 96, 128, 256, 512, 1024, 2048, 4096}
        }
        scanEnd := len(pf.data)
        if scanEnd > 64<<20 {
                scanEnd = 64 << 20
        }
        maxSize := 0
        for _, n := range sizes {
                if n > maxSize {
                        maxSize = n
                }
        }
        // outer loop over offsets, inner over candidate sizes
        for off := 0; off+1 < scanEnd; off++ {
                for _, n := range sizes {
                        if off+n > len(pf.data) {
                                continue
                        }
                        chunk := pf.data[off : off+n]
                        if strings.EqualFold(hexSha256(chunk), fieldName) {
                                return arrayRef{fieldName: fieldName, data: append([]byte{}, chunk...)}, true
                        }
                }
                if off+maxSize >= len(pf.data) {
                        break
                }
        }
        return arrayRef{}, false
}

// methodBody parses a fat/tiny method header, returning the IL slice.
func methodBody(data []byte, off int) ([]byte, bool) {
        if off+1 > len(data) {
                return nil, false
        }
        b0 := data[off]
        if b0&3 == 2 {
                size := int(b0 >> 2)
                return data[off+1:], size > 0
        }
        if off+12 > len(data) {
                return nil, false
        }
        codeSize := int(binary.LittleEndian.Uint32(data[off+4:]))
        if codeSize <= 0 || off+12+codeSize > len(data) {
                return nil, false
        }
        return data[off+12 : off+12+codeSize], true
}

// operandLen returns how many operand bytes follow opcode `op` at body
// position `after` (i.e. value of i after consuming the opcode byte).
func operandLen(op byte, body []byte, after int) int {
        switch op {
        case 0x00, 0x01:
                return 0
        case 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D:
                return 0
        case 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13:
                return 1
        case 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E:
                return 0
        case 0x1F:
                return 1
        case 0x20:
                return 4
        case 0x21:
                return 8
        case 0x22:
                return 4
        case 0x23:
                return 8
        case 0x25, 0x26:
                return 0
        case 0x27, 0x28, 0x29:
                return 4
        case 0x2A:
                return 0
        case 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37:
                return 1
        case 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40, 0x41, 0x42, 0x43, 0x44:
                return 4
        case 0x45: // switch
                if after+4 <= len(body) {
                        n := int(binary.LittleEndian.Uint32(body[after:]))
                        return 4 + 4*n
                }
                return len(body) - after
        case 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E:
                return 0
        case 0x4F, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,
                0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E:
                return 0
        case 0x6F, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75:
                return 4
        case 0x76, 0x77, 0x78:
                return 0
        case 0x79, 0x7A:
                return 4
        case 0x7B, 0x7C, 0x7D, 0x7E, 0x7F, 0x80, 0x81:
                return 4
        case 0x82, 0x83, 0x84, 0x85, 0x86, 0x87:
                return 0
        case 0x88, 0x89, 0x8A, 0x8B:
                return 0
        case 0x8C, 0x8D:
                return 4
        case 0x8E:
                return 0
        case 0x8F:
                return 4
        case 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99:
                return 0
        case 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F, 0xA0, 0xA1, 0xA2:
                return 0
        case 0xA3, 0xA4, 0xA5:
                return 4
        case 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA:
                return 0
        case 0xC1, 0xC2:
                return 4
        case 0xC3:
                return 0
        case 0xC6:
                return 4
        case 0xC7:
                return 0
        case 0xD0:
                return 4
        case 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC:
                return 0
        case 0xDD:
                return 4
        case 0xDE:
                return 1
        case 0xDF, 0xE0, 0xE1, 0xE2:
                return 0
        case 0xFE:
                // two-byte opcodes: consume the second byte
                if after < len(body) {
                        switch body[after] {
                        case 0x06, 0x07:
                                return 1 + 4 // sub-opcode + operand
                        case 0x09, 0x0A, 0x0B:
                                return 1 + 2
                        case 0x0C, 0x0D, 0x0E:
                                return 1 + 2
                        case 0x12, 0x19:
                                return 1 + 1
                        case 0x15, 0x16, 0x1C:
                                return 1 + 4
                        default:
                                return 1
                        }
                }
                return 1
        default:
                return 0
        }
}
