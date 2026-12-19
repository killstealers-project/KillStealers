// ZTraceWebExtractor — KillStealers family extractor for the ZTrace Web
// Stealer kit ("ZeroTrace Panel", Go 1.24 stub + Gin panel).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = working
// sample path; stdout = [ZTrace] progress lines; ZTraceWeb_extractor_output
// .json written to the CWD and announced with KSEXTRACT:JSONFILE:<path>;
// exit 0 = ran to completion (even when the sample is not this family);
// non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/ztrace-web): all
// config is PLAINTEXT Go string constants with no serialization and no
// builder. The victim stub's C2 endpoint is defaultServerURL :=
// "http://51.38.196.118:8080" in stub/main.go continuewithme() L605
// (operator edits source per README; in a compiled stub it is a plain .rodata
// literal). Panel credentials are hardcoded on BOTH sides of the channel:
// AdminUsername "admin" / AdminPassword "securePa$$word123" (gopanel/
// mypanel.go L34-35; the stub's login calls at main.go L487/L551) — every
// deployed ZTrace panel shares the kit defaults. The victim data lands as
// Results\ -> random 16-char zip -> HTTP POST /upload with those creds.
// No config crypto; victim-data crypto is per-victim (Chromium DPAPI+AES-GCM,
// custom Yandex local-encryptor with PBKDF2/AES-GCM/RSA-OAEP).
//
// Identification anchors (analysis anchors.json; whole-corpus scans show
// securePa$$word123 and the 51.38.196.118 C2 exist ONLY in this family):
// "securePa$$word123" (w3, both sides), "http://51.38.196.118:8080" (w3),
// "ZeroTrace Panel" (w3, panel HTML), "continuewithme" (w2),
// "ZeroTraceDevOfficial" (w2), local_encryptor_data + yandexSignature
// 08 01 12 20 (w2 combo), "Results" (w1, combo only).
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion  = "1.0.0"
	familyLabel  = "ZTraceWeb"
	defaultC2    = "http://51.38.196.118:8080"
	adminUser    = "admin"
	adminPass    = "securePa$$word123"
	tgChannel    = "ZeroTraceDevOfficial"
	yandexSigHex = "local_encryptor_data"
)

// yandexSignature = {0x08,0x01,0x12,0x20} in yandex_decrypt.go L27.
var yandexSig = []byte{0x08, 0x01, 0x12, 0x20}

var c2Re = regexp.MustCompile(`https?://[0-9]{1,3}(?:\.[0-9]{1,3}){3}`)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[ZTrace] usage: ztracewebextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[ZTrace] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[ZTrace] analyzing %s (%d bytes)\n", path, len(data))

	text := string(data)
	hasCreds := strings.Contains(text, adminPass)
	hasDefaultC2 := strings.Contains(text, defaultC2)
	hasPanel := strings.Contains(text, "ZeroTrace Panel")
	hasContinue := strings.Contains(text, "continuewithme")
	hasTG := strings.Contains(text, tgChannel)
	hasYandex := strings.Contains(text, yandexSigHex) &&
		(containsBytes(data, yandexSig) || strings.Contains(text, "yandexSignature"))
	hasResults := strings.Contains(text, "Results")
	hasUpload := strings.Contains(text, "/upload")

	identified := hasCreds || hasDefaultC2 || hasPanel || hasContinue || hasTG || hasYandex
	if !identified {
		fmt.Println("[ZTrace] no ZTrace anchors (securePa$$word123 / default C2 / ZeroTrace Panel / continuewithme / ZeroTraceDevOfficial); not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[ZTrace] anchors: creds=%v default_c2=%v panel=%v continuewithme=%v tg=%v yandex=%v results=%v\n",
		hasCreds, hasDefaultC2, hasPanel, hasContinue, hasTG, hasYandex, hasResults)

	fields := map[string]string{}

	// ---- C2 endpoint (defaultServerURL shape ^http://IP:port) ----
	// Go .rodata has no string terminators, so the port scan is bounded and
	// validated (longest ≤65535 prefix after ':').
	var c2 string
	if hasDefaultC2 {
		c2 = defaultC2
	} else if m := c2Re.FindString(text); m != "" {
		ip := m[strings.Index(m, "//")+2:]
		c2 = appendPort(m, text, ip)
	}
	if c2 != "" {
		fields["server_url"] = c2
		rep.AddIoc(c2)
		if c2 == defaultC2 {
			fields["c2_state"] = "kit_default"
			rep.ConfigNotes = "C2 endpoint is the kit-default http://51.38.196.118:8080 (defaultServerURL constant; README tells operators to edit continuewithme() before rebuilding)"
		} else {
			fields["c2_state"] = "operator_edited"
			rep.ConfigNotes = "operator-edited C2 endpoint (defaultServerURL rebuilt with a custom IP:port)"
		}
		if p := portOf(c2); p != "" {
			fields["panel_port"] = p
		}
		fmt.Printf("[ZTrace] C2 endpoint: %s (%s)\n", c2, fields["c2_state"])
	}

	// ---- panel credentials (hardcoded on both sides) ----
	if hasCreds {
		fields["admin_username"] = adminUser
		fields["admin_password"] = adminPass
		rep.AddIoc("panel default credentials: admin / securePa$$word123 (every deployed ZTrace panel accepts the kit defaults)")
		fmt.Println("[ZTrace] panel credentials: admin / securePa$$word123 (hardcoded on both stub and panel sides)")
	}

	// ---- components ----
	stubEvidence := hasCreds || hasDefaultC2 || strings.Contains(text, "defaultServerURL")
	isStub := stubEvidence && hasResults
	isPanel := !isStub && (hasPanel || (strings.Contains(text, "session_token") && strings.Contains(text, "uploads")))
	switch {
	case isStub:
		rep.Variant = "stub"
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "stub",
			Detail: "ZTrace victim stub — Go windowsgui client: browser passwords/cookies/history, Discord tokens, Telegram tdata, wallets, screenshot, Desktop/Documents/Downloads -> Results\\ -> random 16-char zip -> POST /upload"})
	case isPanel:
		rep.Variant = "panel"
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "panel",
			Detail: "ZeroTrace Panel — Gin C2 (port 8080: /login session_token, /upload stores zips under uploads/, /logs, /checker, /download/:id)"})
	default:
		rep.Variant = "kit_artifact"
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "kit_artifact",
			Detail: "ZTrace kit artifact (README or module source) identified by anchors"})
		rep.ConfigNotes = "kit artifact (documentation or component source); config lives in stub/main.go continuewithme() and gopanel/mypanel.go"
	}
	if hasResults && hasUpload {
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "exfil",
			Detail: "Results\\ staging folder + random 16-char zip uploaded over HTTP with the hardcoded admin/securePa$$word123 login"})
	}
	if hasYandex {
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "yandex_decryptor",
			Detail: "custom Yandex browser local-encryptor (SQLite active_keys.sealed_key -> PBKDF2-SHA256 -> AES-256-GCM -> RSA-OAEP unwrap; yandexSignature 08 01 12 20)"})
		rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
			Scheme: "no config crypto (plaintext constants); victim-data: Chromium DPAPI+AES-GCM and the custom Yandex local-encryptor chain (PBKDF2-HMAC-SHA256 / AES-256-GCM / RSA-OAEP-SHA256)",
		})
	}
	if hasTG {
		rep.AddIoc("https://t.me/" + tgChannel)
	}

	rep.Config["fields"] = fields
	fmt.Printf("[ZTrace] identified=true variant=%s fields=%d iocs=%d\n",
		rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

func portOf(url string) string {
	i := strings.LastIndex(url, ":")
	if i < 0 {
		return ""
	}
	return url[i+1:]
}

// appendPort scans text after the IP match for ":digits" and appends the
// longest digit prefix that is a valid port (<= 65535); returns the URL with
// or without the port.
func appendPort(base, text, ip string) string {
	at := strings.Index(text, ip)
	if at < 0 {
		return base
	}
	j := at + len(ip)
	if j >= len(text) || text[j] != ':' {
		return base
	}
	k := j + 1
	for k < len(text) && k-j <= 5 && text[k] >= '0' && text[k] <= '9' {
		k++
	}
	// longest prefix with value <= 65535
	for n := k; n > j+1; n-- {
		digits := text[j+1 : n]
		if v, err := strconv.Atoi(digits); err == nil && v <= 65535 {
			return base + ":" + digits
		}
	}
	return base
}

func containsBytes(data, needle []byte) bool {
	for i := 0; i+len(needle) <= len(data); i++ {
		match := true
		for j := range needle {
			if data[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
