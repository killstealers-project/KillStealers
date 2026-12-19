// DestinyStealerExtractor — KillStealers family extractor for the Destiny
// Stealer kit (.NET stubs + Cecil builder; embedded managed-resource config
// archetype).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = sample
// path, [DestinyStealer] progress lines, DestinyStealer_extractor_output.json
// + KSEXTRACT:JSONFILE marker, exit 0 unless operationally broken.
//
// Config storage (from the v0.3 analysis, work/analysis/destiny-stealer):
// the builder (Form1.cs, Destiny.Builder.Build) injects operator values with
// Mono.Cecil as raw UTF-8 managed resources — 'DestinyClient.Resources
// .webhook.txt' (WebHook stub: Discord webhook URL) and
// 'DestinyClient.Resources.token.txt' + 'DestinyClient.Resources.chatid.txt'
// (Telegram stub: bot token / chat id). Shipped template stubs are
// metadata-obfuscated (no #US heap, ManifestResource table masked off in the
// faked Valid mask) and carry empty config slots; a Cecil-written build has
// a proper ManifestResource table. Extraction therefore tries, in order:
//   A. ManifestResource table walk (built samples) -> ManagedResourceBlob
//      per known resource name, UTF-8 decode;
//   B. sequential [u32 len][data] walk of the CLI Resources region (the
//      obfuscated-template layout) with strict value patterns;
//   C. strict whole-file UTF-8 pattern scan (analysis §5 fallback).
//
// Identification only via family-specific markers (DestinyClient.Stub.Target
// namespace tree, DestinyClient.Resources.*.txt resource names, builder
// Destiny.Builder / destinystealer.com strings per anchors.json); never via
// generic Stealerium-lineage constants.
//
// Static byte-level parsing only; the sample is never executed.
package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "DestinyStealer"
)

var (
	discordWebhookRe = regexp.MustCompile(`https://(?:discord|discordapp)\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{20,}`)
	tgTokenRe        = regexp.MustCompile(`\b\d{8,10}:[A-Za-z0-9_\-]{35}\b`)
)

const (
	resWebhook = "DestinyClient.Resources.webhook.txt"
	resToken   = "DestinyClient.Resources.token.txt"
	resChatID  = "DestinyClient.Resources.chatid.txt"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[DestinyStealer] usage: destinystealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[DestinyStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[DestinyStealer] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[DestinyStealer] not a PE file; not this family")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[DestinyStealer] %v\n", err)
		return rep.EmitChecked()
	}
	if !pe.IsDotNet() {
		fmt.Println("[DestinyStealer] not a .NET assembly; not this family")
		return rep.EmitChecked()
	}
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		fmt.Printf("[DestinyStealer] %v\n", err)
		return rep.EmitChecked()
	}

	// ---- identification (family-specific markers only) ----
	stubMarks := map[string]bool{
		"DestinyClient.Stub.Target.": meta.StringsHeapSubstring("DestinyClient.Stub.Target."),
		resWebhook:                   meta.StringsHeapSubstring(resWebhook),
		resToken:                    meta.StringsHeapSubstring(resToken),
		resChatID:                   meta.StringsHeapSubstring(resChatID),
	}
	builderByStrings := meta.StringsHeapSubstring("Destiny.Builder")
	builderByUS := false
	if us, ok := meta.Stream("#US"); ok {
		for _, s := range grabberkit.DualWalkUS(us) {
			if strings.Contains(s.Text, "destinystealer.com") || strings.Contains(s.Text, "t.me/destinystealer") {
				builderByUS = true
				break
			}
		}
	}
	anyStub := false
	for _, v := range stubMarks {
		if v {
			anyStub = true
		}
	}
	if !anyStub && !builderByStrings && !builderByUS {
		fmt.Println("[DestinyStealer] no DestinyClient/Destiny.Builder metadata markers; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true

	fields := map[string]string{}
	slots := []string{}
	flavor := ""
	switch {
	case stubMarks[resWebhook]:
		flavor = "webhook_stub"
		slots = append(slots, "webhook")
	case stubMarks[resToken] || stubMarks[resChatID]:
		flavor = "telegram_stub"
		slots = append(slots, "tg_token", "tg_chatid")
	case anyStub:
		flavor = "stub"
		slots = append(slots, "webhook")
	default:
		flavor = "builder"
	}
	fmt.Printf("[DestinyStealer] identified; artifact flavor=%s\n", flavor)

	if flavor == "builder" {
		rep.Variant = "builder"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "builder", Detail: "Destiny Stealer builder (DevExpress UI, Mono.Cecil resource injection, output Build.exe)"})
		rep.AddIoc("https://destinystealer.com/")
		rep.AddIoc("https://t.me/destinystealer")
		fields["build_output"] = "Build.exe"
		// The builder itself may carry operator values typed into the UI or
		// left from previous builds — sweep its #US for live config values.
		if us, ok := meta.Stream("#US"); ok {
			for _, s := range grabberkit.DualWalkUS(us) {
				if grabberkit.IsDiscordWebhook(s.Text) || grabberkit.IsTelegramToken(s.Text) ||
					grabberkit.IsTelegramChatID(s.Text) {
					assignField(fields, s.Text)
					rep.AddIoc(s.Text)
				}
			}
		}
		rep.Config["fields"] = fields
		rep.ConfigNotes = "builder artifact: operator config is injected into the stub (webhook / token+chatid resources); product markers destinystealer.com/t.me/destinystealer present"
		fmt.Printf("[DestinyStealer] builder artifact; iocs=%d\n", countIocs(rep.Iocs))
		return rep.EmitChecked()
	}

	// ---- stub extraction ----
	rep.Components = append(rep.Components,
		grabberkit.Comp{Type: "stub", Detail: "DestinyClient stub (DestinyClient.Stub.Target.* namespaces, StormKitty-derived credential stealer core)"})

	// A: ManifestResource table walk (Cecil-written builds).
	t, terr := meta.T()
	if terr == nil {
		for _, r := range t.ManifestResources() {
			switch r.Name {
			case resWebhook, resToken, resChatID:
				blob := t.ManagedResourceBlob(pe, r.Name)
				if blob == nil {
					continue
				}
				val := strings.TrimSpace(string(blob))
				fmt.Printf("[DestinyStealer] manifest resource %s = %q\n", r.Name, trunc(val, 80))
				assignField(fields, val)
				rep.AddIoc(val)
			}
		}
	}

	// B: obfuscated-template fallback — sequential walk of the CLI
	// Resources data region ([u32 len][data] entries, the layout the faked
	// Valid mask hides) with strict value patterns.
	if !fieldsFilled(fields) && meta.ResRVA != 0 {
		if off, ok := pe.RVAToOff(meta.ResRVA); ok {
			end := off + int(meta.ResSize)
			if end > len(data) {
				end = len(data)
			}
			p := off
			for p+4 <= end {
				n := int(binary.LittleEndian.Uint32(data[p:]))
				p += 4
				if n <= 0 || p+n > end {
					break
				}
				blob := data[p : p+n]
				p += n
				if !grabberkit.IsMostlyPrintable(blob) {
					continue
				}
				val := strings.TrimSpace(string(blob))
				if grabberkit.IsDiscordWebhook(val) || grabberkit.IsTelegramToken(val) ||
					grabberkit.IsTelegramChatID(val) {
					fmt.Printf("[DestinyStealer] resources-region entry = %q\n", trunc(val, 80))
					assignField(fields, val)
					rep.AddIoc(val)
				}
			}
		}
	}

	// C: strict whole-file UTF-8 pattern scan (analysis §5 fallback for
	// unusual builds: webhook/token live as raw UTF-8 after injection).
	if !fieldsFilled(fields) {
		for _, m := range discordWebhookRe.FindAllString(string(data), 8) {
			fmt.Printf("[DestinyStealer] whole-file scan webhook = %q\n", trunc(m, 80))
			assignField(fields, m)
			rep.AddIoc(m)
		}
		for _, m := range tgTokenRe.FindAllString(string(data), 8) {
			fmt.Printf("[DestinyStealer] whole-file scan token = %q\n", trunc(m, 80))
			assignField(fields, m)
			rep.AddIoc(m)
		}
	}

	switch {
	case fieldsFilled(fields):
		rep.Variant = "built_sample"
		for k := range fields {
			fmt.Printf("[DestinyStealer] config %s extracted\n", k)
		}
		rep.ConfigNotes = fmt.Sprintf("operator config recovered from embedded managed resources (flavor %s); values are raw UTF-8 injected by the Mono.Cecil builder", flavor)
	default:
		rep.Variant = "unbuilt_stub"
		for _, s := range slots {
			fields[s] = ""
		}
		rep.ConfigNotes = "template stub: config resource slots present but empty (kit ships unconfigured; the Destiny builder injects webhook/token/chatid as UTF-8 managed resources)"
	}
	rep.Config["fields"] = fields
	if len(slots) > 0 {
		rep.Config["config_slots"] = slots
	}
	rep.Config["stub_flavor"] = flavor
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "RijndaelManaged/Rfc2898DeriveBytes (victim credential decryption)",
		Notes:  "stub-internal AES+PBKDF2 for browser passwords; injected config resources are plaintext UTF-8 (no builder-side crypto)",
	})
	fmt.Printf("[DestinyStealer] identified=true variant=%s iocs=%d\n", rep.Variant, countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// assignField routes an extracted value into the config field by pattern.
func assignField(fields map[string]string, v string) {
	if v == "" {
		return
	}
	switch {
	case grabberkit.IsDiscordWebhook(v):
		if fields["webhook"] == "" {
			fields["webhook"] = v
		}
	case grabberkit.IsTelegramToken(v):
		if fields["tg_token"] == "" {
			fields["tg_token"] = v
		}
	case grabberkit.IsTelegramChatID(v):
		if fields["tg_chatid"] == "" {
			fields["tg_chatid"] = v
		}
	}
}

func fieldsFilled(fields map[string]string) bool {
	for _, v := range fields {
		if v != "" {
			return true
		}
	}
	return false
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
