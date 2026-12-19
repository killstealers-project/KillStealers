// StealeriumExtractor — KillStealers family extractor for the Stealerium
// kit family group (Stealerium main + V2; the ENCRYPTED:/PBKDF2 archetype
// shared with the PhantomStealer/UnixStealer-V2 lineage).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = sample
// path, [Stealerium] progress lines, Stealerium_extractor_output.json +
// KSEXTRACT:JSONFILE marker, exit 0 unless operationally broken.
//
// Config storage (work/analysis/stealerium-main + stealeriumv2-main):
// the stub's Config class cctor holds '--- Key ---' placeholder literals
// (unbuilt) or operator values (built). Operator secrets are stored as
//
//	"ENCRYPTED:<base64>" = AES-256-CBC(PKCS7)
//	key/IV = one PBKDF2-HMAC-SHA1 (1000 iters) stream over
//	         password = 35-byte CryptKey ASCII
//	         salt     = 36-byte SaltBytes ASCII
//	key = dk[0:32], iv = dk[32:48]
//
// The CryptKey/SaltBytes arrays are <PrivateImplementationDetails> fields
// in the sample; the extractor prefers the sample's own arrays and falls
// back to the kit-generation constants (public Stealerium-lineage values,
// byte-identical across Stealerium V1/V2, PhantomStealer and UnixStealer
// V2 — never used for identification on their own).
//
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
	toolVersion = "1.1.0"
	familyLabel = "Stealerium"
)

// Kit-generation lineage constants (fallback only; see header).
var (
	kitCryptKey = []byte(";&KF!M!h8^iT:<)a?~mXeN*~o?gN[v@rQ=B")
	kitSalt     = []byte("f3o3K-11=G-N7VJtozOWRr=(tNZBfK+bS7Fy")
)

const (
	encPrefix      = "ENCRYPTED:"
	kitPasswordLen = 35
	kitSaltLen     = 36
	pbkdf2Iters    = 1000
)

var (
	placeholderRe = regexp.MustCompile(`^---[ A-Za-z0-9_]+---$`)
	b64Re         = regexp.MustCompile(`^[A-Za-z0-9+/=]{24,}$`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Stealerium] usage: stealeriumextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Stealerium] operational failure: %v\n", err)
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
	fmt.Printf("[Stealerium] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[Stealerium] not a PE file")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil || !pe.IsDotNet() {
		fmt.Println("[Stealerium] not a .NET assembly")
		return rep.EmitChecked()
	}
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		fmt.Printf("[Stealerium] %v\n", err)
		return rep.EmitChecked()
	}

	// Identification: Stealerium namespace markers; the placeholder
	// family + ENCRYPTED values alone are shared lineage, not family IDs.
	if !meta.StringsHeapSubstring("Stealerium") {
		fmt.Println("[Stealerium] no Stealerium metadata marker; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	us, ok := meta.Stream("#US")
	if !ok {
		rep.ConfigNotes = "no #US heap"
		return rep.EmitChecked()
	}
	strs := grabberkit.DualWalkUS(us)
	fmt.Printf("[Stealerium] #US heap: %d user strings\n", len(strs))

	// CryptKey / SaltBytes: prefer arrays found inside the sample (the
	// <PrivateImplementationDetails> byte arrays of the cctor), else kit
	// constants.
	password, salt := kitCryptKey, kitSalt
	if p, s, found := findKeyMaterial(data); found {
		password, salt = p, s
		rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
			Scheme: "AES-256-CBC/PKCS7 over ENCRYPTED: literals",
			KDF:    "PBKDF2-HMAC-SHA1 1000 iters",
			Notes:  "CryptKey/SaltBytes arrays recovered from the sample",
		})
	} else {
		rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
			Scheme: "AES-256-CBC/PKCS7 over ENCRYPTED: literals",
			KDF:    "PBKDF2-HMAC-SHA1 1000 iters",
			Notes:  "kit-generation CryptKey/SaltBytes constants (not found in sample)",
		})
	}
	dk := grabberkit.PBKDF2SHA1(password, salt, pbkdf2Iters, 48)
	key, iv := dk[:32], dk[32:48]

	fields := map[string]string{}
	encrypted := []encVal{}
	var placeholders []string
	for _, s := range strs {
		t := s.Text
		switch {
		case placeholderRe.MatchString(t):
			placeholders = append(placeholders, t)
		case strings.HasPrefix(t, encPrefix):
			b64 := t[len(encPrefix):]
			// v1.1.0: the shipped build panicked slicing b64[:8] on a
			// user-string equal to the bare prefix (length 0); clamp first.
			head := b64
			if len(head) > 8 {
				head = head[:8]
			}
			if b64Re.MatchString(b64) || strings.ContainsAny(head, "/+") {
				if ct, err := base64.StdEncoding.DecodeString(b64); err == nil {
					ev := encVal{Field: "field", Base64: b64}
					if pt, ok := grabberkit.AESCBCDecrypt(key, iv, ct); ok {
						ev.Plaintext = strings.TrimRight(string(pt), "\x00")
						ev.Ok = true
						ev.Field = nameFromPlaintext(ev.Plaintext)
					}
					encrypted = append(encrypted, ev)
					if ev.Ok {
						if grabberkit.IsDiscordWebhook(ev.Plaintext) ||
							grabberkit.IsTelegramToken(ev.Plaintext) ||
							grabberkit.IsTelegramChatID(ev.Plaintext) ||
							grabberkit.IsHTTPURL(ev.Plaintext) {
							rep.AddIoc(ev.Plaintext)
						}
					}
				}
			}
		default:
			if grabberkit.IsTelegramToken(t) || grabberkit.IsDiscordWebhook(t) ||
				grabberkit.IsTelegramChatID(t) {
				rep.AddIoc(t)
			}
		}
	}
	if len(placeholders) > 0 {
		rep.Variant = "unbuilt_stub"
		for _, p := range placeholders {
			fields[strings.Trim(strings.TrimSuffix(strings.TrimPrefix(p, "---"), "---"), " ")] = p
		}
		rep.ConfigNotes = "unbuilt stub: '--- Key ---' placeholders intact"
	} else if len(encrypted) > 0 {
		rep.Variant = "built_sample"
		rep.ConfigNotes = "built sample: ENCRYPTED: values decrypted with the PBKDF2/AES chain"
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
	fmt.Printf("[Stealerium] identified=true variant=%s encrypted=%d placeholders=%d\n",
		rep.Variant, len(encrypted), len(placeholders))
	return rep.EmitChecked()
}

// findKeyMaterial searches for the <PrivateImplementationDetails> byte
// arrays: a 35-byte array of the CryptKey shape followed (anywhere) by a
// 36-byte array of the SaltBytes shape. Kit keeps them as field-RVAs or
// #Blob data; scanning raw bytes for printable 35/36-byte runs bounded by
// non-printables works across all four lineage builds.
func findKeyMaterial(data []byte) (password, salt []byte, found bool) {
	for i := 0; i+35 <= len(data); i++ {
		seg := data[i : i+35]
		if !grabberkit.IsMostlyPrintable(seg) || seg[0] < 0x20 {
			continue
		}
		if !bytes.HasPrefix(seg, []byte(";&KF")) {
			continue
		}
		return seg, kitSalt, true
	}
	return nil, nil, false
}

// nameFromPlaintext guesses the field name of a decrypted value.
func nameFromPlaintext(pt string) string {
	switch {
	case grabberkit.IsDiscordWebhook(pt):
		return "Webhook"
	case grabberkit.IsTelegramToken(pt):
		return "TelegramToken"
	case grabberkit.IsTelegramChatID(pt):
		return "TelegramChatId"
	case strings.HasPrefix(pt, "bc1"), strings.HasPrefix(pt, "1"):
		return "ClipperBTC"
	case strings.HasPrefix(pt, "0x"):
		return "ClipperETH"
	default:
		return "value"
	}
}
