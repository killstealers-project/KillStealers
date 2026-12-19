// MeltExtractor — KillStealers family extractor for MeltStealer, the
// rebrand of LimerBoy's StormKitty-2025 (stub namespace StormKitty.*,
// builder PDB leak StormKitty-2025-builder\StormKittyBuilder).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [Melt] progress lines;
//      Melt_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from work/analysis/melt-stealer): all config = UTF-16
// string literals in the stub #US heap (Config..cctor):
//
//      '--- <Name> ---'          unconfigured template placeholder
//      'ENCRYPTED:<base64>'      AES-256-CBC(PKCS7) of the value
//      plaintext                 built value (token / chat id / bool ...)
//
// Crypto (byte-recovered from the shipped binaries):
//
//      dk   = PBKDF2-HMAC-SHA1(password='https://github.com/LimerBoy/StormKitty',
//                               salt=ff40bf6f17037177e779fc704f20729c, 1000, 48)
//      key  = dk[0:32], iv = dk[32:48]        (sequential GetBytes)
//
// The password/salt live as <PrivateImplementationDetails> arrays in the
// sample (password @0x269e0, salt @0x26f58 of the shipped stub); the
// extractor prefers them and falls back to the kit-generation constants.
// The github-URL password + salt are StormKitty-LINEAGE markers shared
// with destiny/nullpoint — never used for identification. Melt-only ID:
// 'MeltStealer - Report:' / 'MeltStealer Log' / '--- Telegram API ---' +
// '--- Telegram ID ---' (stub) and '✅ *MeltStealer* builder connected
// successfully!' / the StormKitty-2025-builder PDB path (builder).
// Static analysis only; the sample is never executed.
package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "Melt"
)

const (
	encPrefix = "ENCRYPTED:"
	kitPass   = "https://github.com/LimerBoy/StormKitty"
	kitSaltHex = "ff40bf6f17037177e779fc704f20729c"
	iters     = 1000
)

var (
	// melt-only, weight-3 anchors
	markReport  = "MeltStealer - Report:"
	markLog     = "MeltStealer Log"
	markBuilder = "✅ *MeltStealer* builder connected successfully!"
	markPDB     = `StormKitty-2025-builder\StormKittyBuilder\obj\Debug`
	phAPI       = "--- Telegram API ---"
	phID        = "--- Telegram ID ---"

	placeholderRe = regexp.MustCompile(`^--- [A-Za-z0-9 ]+ ---$`)
	b64Re          = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
)

// slot field names for the placeholder set (analysis anchors.json).
var slotFields = map[string]string{
	"Telegram API": "telegram_api", "Telegram ID": "telegram_chat_id",
	"BuilderID": "builder_id", "Mutex": "mutex",
	"AntiAnalysis": "anti_analysis", "Startup": "startup",
	"StartDelay": "start_delay", "WebcamScreenshot": "webcam_screenshot",
	"Keylogger": "keylogger", "Clipper": "clipper",
	"UACBypass": "uac_bypass", "ClipperBTC": "clipper_btc",
	"ClipperETH": "clipper_eth", "ClipperXMR": "clipper_xmr",
	"ClipperXLM": "clipper_xlm", "ClipperXRP": "clipper_xrp",
	"ClipperLTC": "clipper_ltc", "ClipperBCH": "clipper_bch",
}

type encVal struct {
	Field     string `json:"field"`
	Base64    string `json:"base64"`
	Plaintext string `json:"plaintext,omitempty"`
	Ok        bool   `json:"decrypted"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Melt] usage: meltstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Melt] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[Melt] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[Melt] not a PE file; nothing to do")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil || !pe.IsDotNet() {
		fmt.Println("[Melt] not a .NET assembly; not this family")
		return rep.EmitChecked()
	}
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		fmt.Printf("[Melt] %v\n", err)
		return rep.EmitChecked()
	}
	us, ok := meta.Stream("#US")
	if !ok {
		fmt.Println("[Melt] no #US heap; not this family")
		return rep.EmitChecked()
	}
	strs := grabberkit.DualWalkUS(us)
	hasUS := func(sub string) bool {
		for _, s := range strs {
			if strings.Contains(s.Text, sub) {
				return true
			}
		}
		return false
	}
	hasASCII := func(sub string) bool { return strings.Contains(string(data), sub) }

	// Identification gate — melt-only anchors. The github-URL/salt/
	// '--- ClipperBTC ---' family is shared StormKitty lineage and never
	// identifies on its own.
	stubMelt := hasUS(markReport) || hasUS(markLog) ||
		(hasUS(phAPI) && hasUS(phID))
	builderMelt := hasUS(markBuilder) || hasASCII(markPDB)
	if !stubMelt && !builderMelt {
		fmt.Println("[Melt] no MeltStealer markers (MeltStealer - Report: / --- Telegram API --- pair / builder banner); not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[Melt] #US heap: %d user strings\n", len(strs))

	// Key material: prefer the sample's own arrays, else kit constants.
	password, salt := []byte(kitPass), mustHex(kitSaltHex)
	src := "kit-generation constants"
	if bytes.Contains(data, []byte(kitPass)) {
		password = []byte(kitPass)
		if s, ok := findSalt(data); ok {
			salt = s
			src = "sample <PrivateImplementationDetails> arrays"
		}
	}
	dk := grabberkit.PBKDF2SHA1(password, salt, iters, 48)
	key, iv := dk[:32], dk[32:48]
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "AES-256-CBC/PKCS7 over 'ENCRYPTED:' base64 literals",
		KDF:    "PBKDF2-HMAC-SHA1 1000 iters, dk 48B split key[0:32]/iv[32:48]",
		KeyHex: fmt.Sprintf("%x", key),
		IVHex:  fmt.Sprintf("%x", iv),
		Notes:  "password=https://github.com/LimerBoy/StormKitty, salt=" + kitSaltHex + " (" + src + ")"})

	fields := map[string]string{}
	var placeholders []string
	encrypted := []encVal{}
	// IOCs from plain literals (token / chat id shapes).
	for _, s := range strs {
		t := s.Text
		if grabberkit.IsTelegramToken(t) || grabberkit.IsTelegramChatID(t) {
			rep.AddIoc(t)
		}
	}
	switch {
	case builderMelt && !stubMelt:
		rep.Variant = "builder"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "builder", Detail: "MeltStealerBuilder.exe (StormKitty-2025 rebrand; Mono.Cecil ReplaceConfigParams + ConfuserEx CLI pipeline)"},
			grabberkit.Comp{Type: "config_target", Detail: "reads stub\\stub.exe, replaces '--- Key ---' placeholders, writes stub\\build.exe, obfuscates to build\\build.exe"})
		fields["build_pipeline"] = "replace --- Key --- placeholders -> stub\\build.exe -> ConfuserEx CLI"
		rep.ConfigNotes = "builder: operator config entered at prompts (Telegram API token/ID, flags, clipper wallets); ENCRYPTED: values optional (GetEncryptedString)"
	default:
		rep.Variant = "stub"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "stub", Detail: "MeltStealer stub (StormKitty.Implant / StormKitty.Telegram.Report namespaces)"})
	}

	// Placeholder / value classification of the config slots.
	for _, s := range strs {
		t := s.Text
		switch {
		case placeholderRe.MatchString(t):
			placeholders = append(placeholders, t)
			name := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(t, "---"), "---"))
			if f, ok := slotFields[name]; ok {
				fields[f] = t
			} else {
				fields[strings.ToLower(strings.ReplaceAll(name, " ", "_"))] = t
			}
		case strings.HasPrefix(t, encPrefix):
			b64 := t[len(encPrefix):]
			if !b64Re.MatchString(b64) || len(b64) < 8 {
				continue
			}
			ct, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				continue
			}
			ev := encVal{Field: "value", Base64: b64}
			if pt, ok := grabberkit.AESCBCDecrypt(key, iv, ct); ok {
				ev.Plaintext = strings.TrimRight(string(pt), "\x00")
				ev.Ok = true
				ev.Field = fieldOf(ev.Plaintext)
				if grabberkit.IsDiscordWebhook(ev.Plaintext) || grabberkit.IsTelegramToken(ev.Plaintext) ||
					grabberkit.IsTelegramChatID(ev.Plaintext) || grabberkit.IsHTTPURL(ev.Plaintext) {
					rep.AddIoc(ev.Plaintext)
					if fields[ev.Field] == "" {
						fields[ev.Field] = ev.Plaintext
					}
				}
			}
			encrypted = append(encrypted, ev)
		default:
			// plain built values in the config slots (token/chat id/bools)
			if grabberkit.IsTelegramToken(t) {
				if fields["telegram_api"] == "" {
					fields["telegram_api"] = t
				}
			} else if grabberkit.IsTelegramChatID(t) {
				if fields["telegram_chat_id"] == "" {
					fields["telegram_chat_id"] = t
				}
			} else if t == "True" || t == "False" {
				// boolean slot values keep their slot names via placeholders
				// when present; otherwise too ambiguous to place.
			}
		}
	}
	if len(placeholders) > 0 {
		if rep.Variant == "stub" {
			rep.Variant = "unbuilt_stub"
		}
		rep.ConfigNotes = "unbuilt template: '--- Name ---' placeholders intact in the #US heap (builder ReplaceConfigParams swaps them; optional ENCRYPTED: wrapper)"
		rep.Config["placeholder_fields"] = placeholders
	}
	if len(encrypted) > 0 {
		if rep.Variant == "stub" || rep.Variant == "" {
			rep.Variant = "built_sample"
		}
		rep.Config["encrypted_values"] = encrypted
		if rep.ConfigNotes == "" {
			rep.ConfigNotes = "built sample: ENCRYPTED: values decrypted with the PBKDF2-SHA1/AES-256-CBC chain"
		}
	}
	rep.Config["fields"] = fields
	fmt.Printf("[Melt] identified=true variant=%s placeholders=%d encrypted=%d\n",
		rep.Variant, len(placeholders), len(encrypted))
	return rep.EmitChecked()
}

// fieldOf names a decrypted plaintext by shape.
func fieldOf(pt string) string {
	switch {
	case grabberkit.IsTelegramToken(pt):
		return "telegram_api"
	case grabberkit.IsTelegramChatID(pt):
		return "telegram_chat_id"
	case grabberkit.IsDiscordWebhook(pt):
		return "webhook"
	case strings.HasPrefix(pt, "bc1"), len(pt) >= 26 && len(pt) <= 35 && strings.HasPrefix(pt, "1"):
		return "clipper_btc"
	case strings.HasPrefix(pt, "0x") && len(pt) == 42:
		return "clipper_eth"
	default:
		return "value"
	}
}

// findSalt locates the 16-byte salt constant in the sample.
func findSalt(data []byte) ([]byte, bool) {
	tgt := mustHex(kitSaltHex)
	at := bytes.Index(data, tgt)
	if at < 0 {
		return nil, false
	}
	return tgt, true
}

func mustHex(s string) []byte {
	b, err := grabberkit.HexDecode(s)
	if err != nil {
		panic(err)
	}
	return b
}
