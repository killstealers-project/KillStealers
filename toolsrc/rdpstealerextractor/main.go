// RDPStealerExtractor — KillStealers family extractor for the RDP Stealer
// kit ("RL Shop" RDP-hijack tool; VB.NET outer + runtime-compiled C# stub
// held in a managed resource).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [RDPStealer] progress lines;
//	RDPStealer_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/rdp-stealer):
// the outer VB.NET app (SmartAssembly-style renaming) compiles an EMBEDDED
// C# source stub at runtime via CodeDom CompileAssemblyFromSource. The stub
// source lives as the string entry "Stub" of the managed resource set
// "RDP_Stealer.Resources.resources" (COR20 resources rva 0x19108 size
// 0xe11d -> file offset 0x17308) and carries the config as plain C#
// declarations — verified offsets on the real shipped binary:
//
//	public static string Token = "%token%";   // telegram bot token slot
//	public static string ID    = "%ID%";       // telegram chat id slot
//	public static string pass  = "RL-admin2023/add";  // hardcoded victim pw
//
// This shipped copy still holds %token%/%ID% => pre-configuration template.
// No crypto on the config (plaintext source); exfil via
// https://api.telegram.org/bot{Token}/sendMessage?chat_id={ID}; public IP
// via https://www.ifconfig.me/; password change via net user <user> <pass>.
//
// Identification gates (anchors.json, unique:true corpus-wide): the
// hardcoded victim password "RL-admin2023/add", the operator branding
// "@RL_Shop", the exfil header "====[Rezlt information]====", the
// negative-detect message "This Not RDP", and the %token%+%ID% placeholder
// pair. "rdpgrabber" is shared with the salsastealer corpus and the
// SmartAssembly rename storm is a packer pattern — neither gates alone.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "RDPStealer"
)

// Family-specific identification markers (anchors.json, unique:true).
var famMarkers = []string{
	"RL-admin2023/add",
	"@RL_Shop",
	"====[Rezlt information]====",
	"This Not RDP",
}

var (
	tokenDeclRe = regexp.MustCompile(`Token\s*=\s*"((?:[^"\\]|\\.)*)"`)
	idDeclRe    = regexp.MustCompile(`\bID\s*=\s*"((?:[^"\\]|\\.)*)"`)
	passDeclRe  = regexp.MustCompile(`pass\s*=\s*"((?:[^"\\]|\\.)*)"`)
	urlRe       = regexp.MustCompile(`https?://[A-Za-z0-9._/\-{}]+`)
)

// Documented IOC literals.
var iocLiterals = []string{
	"https://www.ifconfig.me/",
	"https://api.telegram.org/bot",
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[RDPStealer] usage: rdpstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[RDPStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[RDPStealer] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		runPE(rep, data)
	} else {
		fmt.Println("[RDPStealer] not a PE file; nothing to do")
	}
	fmt.Printf("[RDPStealer] identified=%v variant=%s fields=%d iocs=%d\n",
		rep.Identified, rep.Variant, lenFieldKeys(rep), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// presentASCIIOrWide reports whether s occurs in data as ASCII or UTF-16LE.
func presentASCIIOrWide(data []byte, s string) bool {
	return bytes.Contains(data, []byte(s)) || len(grabberkit.FindWide(data, s)) > 0
}

func runPE(rep *grabberkit.Report, data []byte) {
	hasMarker := false
	for _, m := range famMarkers {
		if presentASCIIOrWide(data, m) {
			hasMarker = true
			break
		}
	}
	// %token% + %ID% placeholder pair (w2 supporting gate).
	hasPair := bytes.Contains(data, []byte("%token%")) && bytes.Contains(data, []byte("%ID%"))
	if !hasMarker && !hasPair {
		fmt.Println("[RDPStealer] no RDP Stealer markers (RL-admin2023/add, @RL_Shop, ====[Rezlt information]====, This Not RDP, token/ID placeholder pair); not this family")
		return
	}
	rep.Identified = true
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "stub",
		Detail: "RDP Stealer (RL Shop): VB.NET outer layer (SmartAssembly-style renaming, zeroed .rsrc dir) compiling an embedded C# stub via CodeDom at runtime; stub namespace 'localhost' with rdpgrabber()/selfRemove(); detects RDP via 127.0.0.1:3389 connect test, changes victim password via 'net user <user> RL-admin2023/add', exfil via Telegram Bot API",
	})

	fields := map[string]string{}
	var placeholders []string

	// The embedded stub source: the managed resource blob named
	// RDP_Stealer.Resources.resources (COR20 Resources data dir).
	text := ""
	if pe, err := grabberkit.NewPEFile(data); err == nil && pe.IsDotNet() {
		if meta, err := grabberkit.CLIMetadata(pe); err == nil && meta.ResRVA != 0 {
			if off, ok := pe.RVAToOff(meta.ResRVA); ok {
				end := int(off) + int(meta.ResSize)
				if end > len(data) {
					end = len(data)
				}
				blob := data[off:end]
				if bytes.Contains(blob, []byte("ResourceReader")) || bytes.Contains(blob, []byte("Token")) {
					text = string(blob)
					fmt.Printf("[RDPStealer] managed resource blob: %d bytes at rva 0x%x\n", len(blob), meta.ResRVA)
				}
			}
		}
	}
	if text == "" {
		// fallback: whole-file scan for the declaration forms
		text = string(data)
		fmt.Println("[RDPStealer] managed resource path unavailable; scanning whole file")
	}

	// Config declarations inside the stub source.
	if m := tokenDeclRe.FindStringSubmatch(text); m != nil {
		v := csUnescape(m[1])
		if strings.Contains(v, "%token%") || v == "" {
			placeholders = append(placeholders, "Token="+v)
		} else {
			fields["tg_bot_token"] = v
			rep.AddIoc(v)
		}
	}
	if m := idDeclRe.FindStringSubmatch(text); m != nil {
		v := csUnescape(m[1])
		if strings.Contains(v, "%ID%") || v == "" {
			placeholders = append(placeholders, "ID="+v)
		} else {
			fields["tg_chat_id"] = v
			rep.AddIoc(v)
		}
	}
	if m := passDeclRe.FindStringSubmatch(text); m != nil {
		fields["victim_password"] = csUnescape(m[1])
	}

	// IOCs: ifconfig.me echo, telegram exfil endpoint.
	for _, u := range urlRe.FindAllString(text, -1) {
		for _, ioc := range iocLiterals {
			if strings.HasPrefix(u, ioc) {
				rep.AddIoc(u)
				break
			}
		}
	}
	if bytes.Contains(data, []byte("net user")) {
		rep.AddIoc("behavior: victim password change via 'net user <user> RL-admin2023/add'")
	}

	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "none for config (plaintext C# source inside the managed resource)",
		Notes:  "outer layer SmartAssembly-style obfuscated (renaming, uncompressed #- tables stream, zeroed .rsrc dir); inner stub compiled in-memory via CodeDom CompileAssemblyFromSource",
	})
	switch {
	case fields["tg_bot_token"] != "":
		rep.Variant = "built_sample"
		rep.ConfigNotes = "configured build: Telegram bot token + chat id recovered from the embedded stub source"
	case len(placeholders) > 0:
		rep.Variant = "unconfigured_template"
		rep.ConfigNotes = "pre-configuration template: %token%/%ID% placeholders intact inside the embedded C# stub source (managed resource 'Stub')"
	default:
		rep.Variant = "identified_no_config"
		rep.ConfigNotes = "family identified without the stub-source declarations in the scanned region"
	}

	if len(fields) > 0 {
		rep.Config["fields"] = fields
	}
	if len(placeholders) > 0 {
		rep.Config["placeholder_fields"] = placeholders
	}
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

func lenFieldKeys(rep *grabberkit.Report) int {
	if f, ok := rep.Config["fields"].(map[string]string); ok {
		return len(f)
	}
	return 0
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
