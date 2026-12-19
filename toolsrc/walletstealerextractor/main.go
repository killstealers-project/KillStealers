// WalletStealerExtractor — KillStealers family extractor for the Fancy
// Wallet Monitor & Recovery kit ("Wallet-Stealer", native C++ MSVC,
// winhttp Discord-webhook/Discord-bot exfil, Polish comments).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = working
// sample path; stdout = [Wallet] progress lines; WalletStealer_extractor_
// output.json written to the CWD and announced with KSEXTRACT:JSONFILE:
// <path>; exit 0 = ran to completion (even when the sample is not this
// family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/wallet-stealer):
// the webhook is a plaintext .rdata string constant getWebhookUrl()
// (main.cpp L183; the leaked source retains the ORIGINAL author webhook — a
// live IOC). The legacy generation exouds.cpp L44 carries a
// "------>>>>>WEBHOOK WEBHOOK ... <<<<<------" placeholder instead. Wallet
// path fragments ("\Exodus\exodus.wallet" and 11 more) pass through
// xor_crypt(fragment, "super_secret_key_123") — repeating-key XOR evasion;
// the key itself ships as a plaintext .rdata constant and is the top
// anchor. There is no config crypto; victim vault decryption (MetaMask/
// Exodus SECO via PBKDF2/scrypt + AES-256-GCM, wuncrypt.cpp) is per-victim
// and out of scope for config extraction. The Discord bot token constant
// lives in the missing dcbot.cpp (extracted opportunistically by token
// shape if present).
//
// Identification anchors (analysis anchors.json, FP-checked across 6 other
// family corpora): "super_secret_key_123" (w3), "main.cpp v3.0 - DCBot
// Integration" boot log (w3), "Aplikacja uruchomiona (v8.0 - Spectre)."
// (legacy), "[Wuncrypt|SECO]", "distraction1_calculateSum", the
// "WEBHOOK WEBHOOK" placeholder, "Fancy Wallet Monitor & Recovery"; the
// XOR'd fragment head 2f 30 08 0a 16 2a 00 39 as a hex signature.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "WalletStealer"
	xorKey      = "super_secret_key_123"
	dcbotBanner = "main.cpp v3.0 - DCBot Integration"
	spectreBann = "Aplikacja uruchomiona (v8.0 - Spectre)."
)

var (
	webhookRe   = regexp.MustCompile(`https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+`)
	botTokenRe  = regexp.MustCompile(`\b[A-Za-z0-9]{24}\.[A-Za-z0-9-]{6}\.[A-Za-z0-9-]{27,38}\b`)
	fragmentSrc = regexp.MustCompile(`xor_crypt\("([^"]+)"`)
	// path-ish plaintext fragments in a compiled build (.rdata literals)
	pathFragRe = regexp.MustCompile(`\\(?:Exodus|atomic|Electrum|Armory|Guarda|Zcash|Bitcoin|Litecoin|Monero|Ledger Live|com\.liberty\.jaxx)(?:[A-Za-z0-9 ._\\]*)`)
	schtasksRe = regexp.MustCompile(`[Ss]ch[Tt]asks`)
)

// xorFragHead is the first 8 bytes of XOR("\Exodus\exodus.wallet", key):
// a hex-signature anchor for pre-obfuscated fragment arrays.
var xorFragHead = []byte{0x2f, 0x30, 0x08, 0x0a, 0x16, 0x2a, 0x00, 0x39}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Wallet] usage: walletstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Wallet] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[Wallet] analyzing %s (%d bytes)\n", path, len(data))

	text := string(data)
	hasKey := strings.Contains(text, xorKey)
	hasDCBot := strings.Contains(text, dcbotBanner)
	hasSpectre := strings.Contains(text, spectreBann)
	hasSECO := strings.Contains(text, "[Wuncrypt|SECO]") || strings.Contains(text, "[Wuncrypt]")
	hasDistraction := strings.Contains(text, "distraction1_calculateSum")
	hasPlaceHolder := strings.Contains(text, "WEBHOOK WEBHOOK")
	hasFancy := strings.Contains(text, "Fancy Wallet Monitor & Recovery")
	hasXorHead := containsBytes(data, xorFragHead)

	identified := hasKey || hasDCBot || hasSpectre || hasSECO || hasDistraction || hasPlaceHolder || hasFancy
	if !identified {
		if hasXorHead {
			identified = true
		} else if strings.Contains(text, "x.log") && (hasKey || hasDCBot) {
			identified = true
		}
	}
	if !identified {
		fmt.Println("[Wallet] no Wallet-Stealer anchors (super_secret_key_123 / DCBot or Spectre banner / [Wuncrypt|SECO] / distraction / webhook placeholder); not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[Wallet] anchors: key=%v dcbot=%v spectre=%v seco=%v distraction=%v placeholder=%v fancy=%v xorhead=%v\n",
		hasKey, hasDCBot, hasSpectre, hasSECO, hasDistraction, hasPlaceHolder, hasFancy, hasXorHead)

	fields := map[string]string{}
	rep.Components = append(rep.Components, grabberkit.Comp{Type: "stub",
		Detail: "Fancy Wallet Monitor & Recovery — native C++ keylogger+wallet stealer (winhttp multipart exfil, miniz zip)"})

	// ---- webhook (plaintext .rdata / source constant) ----
	var webhooks []string
	for _, m := range webhookRe.FindAllString(text, -1) {
		if !seenIn(webhooks, m) {
			webhooks = append(webhooks, m)
		}
	}
	if len(webhooks) > 0 {
		fields["webhook"] = webhooks[0]
		rep.AddIoc(webhooks[0])
		if len(webhooks) > 1 {
			fields["webhook_extra"] = strings.Join(webhooks[1:], ",")
		}
		fmt.Printf("[Wallet] webhook: %s\n", webhooks[0])
	} else if hasPlaceHolder {
		fields["webhook"] = "placeholder (------>>>>>WEBHOOK WEBHOOK ... <<<<<------)"
	}

	// ---- Discord bot token (dcbot module, missing from the leak) ----
	for _, m := range botTokenRe.FindAllString(text, -1) {
		if strings.Contains(m, "discord.com/api/webhooks") {
			continue
		}
		fields["bot_token"] = m
		rep.AddIoc(m)
		fmt.Printf("[Wallet] bot token shape match: %s\n", m)
		break
	}

	// ---- wallet path fragments ----
	var frags []string
	// source form: xor_crypt("\Exodus\exodus.wallet", key)
	for _, m := range fragmentSrc.FindAllStringSubmatch(text, -1) {
		if !seenIn(frags, m[1]) {
			frags = append(frags, m[1])
		}
	}
	// compiled form: plaintext path literals in .rdata
	for _, m := range pathFragRe.FindAllString(text, -1) {
		if !seenIn(frags, m) {
			frags = append(frags, m)
		}
	}
	// XOR-obfuscated form: decrypt byte runs with the repeating key
	for _, m := range scanXORFragments(data) {
		if !seenIn(frags, m) {
			frags = append(frags, m)
			fmt.Printf("[Wallet] de-XORed fragment: %s\n", m)
		}
	}
	if len(frags) > 0 {
		fields["wallet_paths"] = strings.Join(frags, " ")
		fmt.Printf("[Wallet] wallet path fragments: %d\n", len(frags))
	}

	// ---- behavior components from present strings ----
	if schtasksRe.MatchString(text) {
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "persistence",
			Detail: "schtasks autostart"})
	}
	if hasSECO {
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "vault_decryptor",
			Detail: "wuncrypt vault decryptor (MetaMask/Exodus SECO: PBKDF2/scrypt + AES-256-GCM) — [Wuncrypt|SECO] log tags"})
	}
	if hasDistraction {
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "anti-analysis",
			Detail: "dead-code distraction functions (distraction1_calculateSum) + disk-size anti-VM heuristic"})
	}
	if hasKey {
		rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
			Scheme: "wallet-path fragments XOR-obfuscated with repeating 20-byte key 'super_secret_key_123' (evasion only; key ships as plaintext .rdata constant)",
			KeyHex: fmt.Sprintf("%x", xorKey),
			Notes:  "no config crypto — webhook is plaintext; victim vault decryption is per-victim PBKDF2/scrypt + AES-256-GCM",
		})
		fields["xor_key"] = xorKey
	}

	// ---- variant ----
	isPE := len(data) > 2 && data[0] == 'M' && data[1] == 'Z'
	switch {
	case isPE && fields["webhook"] != "" && strings.HasPrefix(fields["webhook"], "http"):
		rep.Variant = "built_sample"
		rep.ConfigNotes = "compiled build with the plaintext .rdata webhook (operator-configured or the retained author webhook)"
	case !isPE && hasPlaceHolder:
		rep.Variant = "unconfigured_source"
		rep.ConfigNotes = "legacy exouds.cpp generation with the ---->>>>>WEBHOOK placeholder intact (operator must replace before compiling)"
	case !isPE && (len(frags) > 0 || hasKey):
		rep.Variant = "source_kit"
		rep.ConfigNotes = "source form; webhook on this file is the ORIGINAL author webhook (live IOC — anyone compiling the leak exfiltrates to it)"
	case fields["webhook"] != "" && strings.HasPrefix(fields["webhook"], "http"):
		rep.Variant = "built_sample"
		rep.ConfigNotes = "live webhook present (the leaked source retains the ORIGINAL author webhook — treat as active malicious infrastructure); operators are expected to edit+recompile"
	default:
		rep.Variant = "kit_artifact"
	}
	rep.Config["fields"] = fields
	if len(frags) > 0 {
		rep.Config["wallet_paths"] = frags
	}
	fmt.Printf("[Wallet] identified=true variant=%s fields=%d frags=%d iocs=%d\n",
		rep.Variant, len(fields), len(frags), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// scanXORFragments decrypts byte runs that yield path-like strings under
// the repeating key. First plaintext char '\' XOR key[0] 's' = 0x2F, so
// candidate starts are cheap to find; each start is then decrypted forward.
func scanXORFragments(data []byte) []string {
	key := []byte(xorKey)
	var out []string
	for o := 0; o < len(data); o++ {
		if data[o]^key[0] != '\\' {
			continue
		}
		var b strings.Builder
		for i := 0; o+i < len(data) && i < 96; i++ {
			c := data[o+i] ^ key[i%len(key)]
			if c == 0 || c == 0xff {
				break
			}
			if c < 0x20 || c > 0x7e {
				break
			}
			b.WriteByte(c)
		}
		s := b.String()
		// trim XOR padding artifacts: zero padding decodes to the key itself
		if idx := strings.Index(s, xorKey); idx > 0 {
			s = s[:idx]
		}
		for l := len(xorKey); l > 0; l-- {
			if strings.HasSuffix(s, xorKey[len(xorKey)-l:]) {
				s = s[:len(s)-l]
				break
			}
		}
		if len(s) >= 8 && strings.Count(s, "\\") >= 1 && (strings.Contains(s, ".") ||
			strings.Contains(s, "wallet") || strings.Contains(s, "leveldb") || strings.Contains(s, "Storage")) {
			out = append(out, s)
		}
	}
	return out
}

func containsBytes(data, needle []byte) bool {
	return len(FindAllBytes(data, needle)) > 0
}

func FindAllBytes(hay, needle []byte) [][]int {
	var out [][]int
	for i := 0; i+len(needle) <= len(hay); i++ {
		match := true
		for j := range needle {
			if hay[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			out = append(out, []int{i})
			i += len(needle) - 1
		}
	}
	return out
}

func seenIn(list []string, v string) bool {
	for _, s := range list {
		if s == v {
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
