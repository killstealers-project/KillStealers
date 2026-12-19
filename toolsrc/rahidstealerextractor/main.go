// RahidStealerExtractor — KillStealers family extractor for the Rahid
// Stealer / Rahid RAT v2.0 kit (Telegram-C2 Umbral Stealer fork shipped as
// a dnlib patcher + .NET payload templates; #US placeholder archetype).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [RahidStealer] progress lines;
//	RahidStealer_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/rahid-stealer):
// the C2 config of the payload template is TWO placeholder Ldstrs in the
// #US heap — BOTTOKENHERENIGGA (file offset 0x54696) -> Telegram bot
// token and CHATIDPLSNIGGA (0x546BA) -> chat id. PatcherGUI (dnlib
// ModuleDefMD ldstr set_Operand walk, "TROONIUM88 KYG"/"Rahid Stealer
// PATCHER") swaps both operands and writes Built.exe; after patching the
// values are PLAINTEXT in #US. The Umbral-inherited AES-256-GCM config
// chain stays in the same binary: base64 Ldstrs
//
//	key = aERWeDd5NGgyNmN1OG1MaE9wa1VFeEFaQVlISG1PMzc=  -> 32 B
//	iv  = aERWeDd5NGgyNmN1                             -> 12 B
//	encrypted values = base64(ciphertext || 16B GCM tag)
//	(decrypt-run on the real og.exe verified: version "v1.3", mutex
//	 "kKF2NkSUBcfDtEavvyw1")
//
// Identification gates (anchors.json, unique:true whole-corpus): the
// placeholder pair, the RAT help banner "Rahid RAT v2.0", the stealer
// banner "Raxid's Stealer", the patcher titles "TROONIUM88 KYG" /
// "Rahid Stealer PATCHER", and the RunOnce persistence name
// "RahidShutdownHook" — never the Umbral lineage markers (UmbralMutex,
// umbral_*.log, Umbral.payload namespaces), which are shared with the
// upstream Umbral family.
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
	familyLabel = "RahidStealer"
)

// Family-specific identification markers (anchors.json, unique:true).
var famMarkers = []string{
	"BOTTOKENHERENIGGA",
	"CHATIDPLSNIGGA",
	"Rahid RAT v2.0",
	"Raxid's Stealer",
	"TROONIUM88 KYG",
	"Rahid Stealer PATCHER",
	"RahidShutdownHook",
}

// Documented IOC literals (infrastructure, miner, exfil endpoints).
var iocLiterals = []string{
	"pool.supportxmr.com:3333",
	"https://github.com/xmrig/xmrig/releases/download/v6.21.0/xmrig-6.21.0-msvc-win64.zip",
	"https://api.telegram.org/bot{0}/getUpdates?offset={1}&timeout={2}",
	"https://api.telegram.org/file/bot",
	"http://ip-api.com/json/?fields=225545",
	"https://gstatic.com/generate_204",
}

var (
	tokenRe = regexp.MustCompile(`^\d{8,10}:[\w-]{35}$`)
	mutexRe = regexp.MustCompile(`^[A-Za-z0-9]{20}$`)
	verRe   = regexp.MustCompile(`^v\d+\.\d+$`)
	b64Re   = regexp.MustCompile(`^[A-Za-z0-9+/]{12,}={0,2}$`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[RahidStealer] usage: rahidstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[RahidStealer] operational failure: %v\n", err)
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
	fmt.Printf("[RahidStealer] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		runPE(rep, data)
	} else {
		fmt.Println("[RahidStealer] not a PE file; nothing to do")
	}
	fmt.Printf("[RahidStealer] identified=%v variant=%s iocs=%d\n",
		rep.Identified, rep.Variant, countIocs(rep.Iocs))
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
	if !hasMarker {
		fmt.Println("[RahidStealer] no Rahid Stealer markers (BOTTOKENHERENIGGA/CHATIDPLSNIGGA placeholders, Rahid RAT v2.0, Raxid's Stealer, TROONIUM88 KYG, Rahid Stealer PATCHER, RahidShutdownHook); not this family")
		return
	}
	rep.Identified = true

	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[RahidStealer] %v\n", err)
		return
	}
	var usTexts []string
	isDotNet := pe.IsDotNet()
	if isDotNet {
		if meta, err := grabberkit.CLIMetadata(pe); err == nil {
			if us, ok := meta.Stream("#US"); ok {
				for _, s := range grabberkit.DualWalkUS(us) {
					usTexts = append(usTexts, s.Text)
				}
			}
		}
	}
	fmt.Printf("[RahidStealer] .NET=%v #US strings=%d\n", isDotNet, len(usTexts))

	// Component classification: patcher vs payload.
	hasBuilder := false
	hasStubBanner := false
	if presentASCIIOrWide(data, "TROONIUM88 KYG") || presentASCIIOrWide(data, "Rahid Stealer PATCHER") {
		hasBuilder = true
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "builder",
			Detail: "PatcherGUI (.NET 9 WinForms + dnlib 4.5.0): walks payload ldstr instructions and swaps BOTTOKENHERENIGGA/CHATIDPLSNIGGA operands; selects og.exe/og2.exe templates per RAT mode; output Built.exe (distributor handle TROONIUM88 KYG)",
		})
	}
	if presentASCIIOrWide(data, "Rahid RAT v2.0") || presentASCIIOrWide(data, "Raxid's Stealer") ||
		presentASCIIOrWide(data, "RahidShutdownHook") {
		hasStubBanner = true
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "stub",
			Detail: "Rahid payload (.NET Fx 4.x x86, Umbral.payload fork): TG-bot RAT (multi-PC /bots /all /target, keylogger, mic/screen/livecam, file manager, power, stealth+watchdog), MBR corruption on deletion/reboot (\\\\.\\PhysicalDrive0), XMRig 6.21.0 miner deployment, USB/LAN/Discord/e-mail spread, Defender disable, hosts-file AV blocklist",
		})
	}

	fields := map[string]string{}
	var placeholders []string
	encrypted := []encVal{}

	// 1) C2 slots: patched token/chat-id or intact placeholders.
	for _, s := range usTexts {
		switch {
		case s == "BOTTOKENHERENIGGA":
			placeholders = append(placeholders, "tg_bot_token=BOTTOKENHERENIGGA")
		case s == "CHATIDPLSNIGGA":
			placeholders = append(placeholders, "tg_chat_id=CHATIDPLSNIGGA")
		case tokenRe.MatchString(s):
			fields["tg_bot_token"] = s
			rep.AddIoc(s)
		}
	}
	if _, ok := fields["tg_bot_token"]; !ok {
		for _, s := range usTexts {
			if grabberkit.IsTelegramChatID(s) {
				fields["tg_chat_id"] = s
				rep.AddIoc(s)
				break
			}
		}
	}

	// 2) Umbral-inherited AES-256-GCM config: base64 Ldstr key (32B) /
	// iv (12B) + base64(ct||tag) values.
	encrypted, fields = gcmConfig(rep, usTexts, encrypted, fields)

	// 3) Documented IOC literals.
	for _, ioc := range iocLiterals {
		if presentASCIIOrWide(data, ioc) {
			rep.AddIoc(ioc)
		}
	}
	if presentASCIIOrWide(data, "PhysicalDrive0") {
		rep.AddIoc("destructive: MBR corruption via 'echo. > \\\\.\\PhysicalDrive0' on RAT deletion/kill/reboot")
	}

	// 4) RAT-mode selector byte (og.exe vs og2.exe differ at 0x76D9).
	if len(data) == 469504 && 0x76D9 < len(data) {
		switch data[0x76D9] {
		case 0x16:
			fields["rat_mode_flag"] = "0x16 (og.exe template)"
		case 0x17:
			fields["rat_mode_flag"] = "0x17 (og2.exe template)"
		}
	}

	// Variant + crypto notes.
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "AES-256-GCM over base64 Ldstr values (Umbral-inherited config chain; ct||16B tag)",
		Notes:  "bot token / chat id are plaintext after patching (no crypto); TG exfil via api.telegram.org/bot<token> getUpdates long-poll + sendMessage/sendDocument",
	})
	switch {
	case fields["tg_bot_token"] != "":
		rep.Variant = "built_sample"
		rep.ConfigNotes = "patched payload: TG bot token + chat id recovered as plaintext Ldstrs (dnlib operand replacement of the placeholder slots)"
	case hasBuilder && !hasStubBanner:
		rep.Variant = "patcher_builder"
		rep.ConfigNotes = "PatcherGUI builder assembly: carries the placeholder names it swaps (BOTTOKENHERENIGGA/CHATIDPLSNIGGA) in its own #US; output Built.exe"
	case len(placeholders) > 0:
		rep.Variant = "unpatched_template"
		rep.ConfigNotes = "unpatched payload template: BOTTOKENHERENIGGA/CHATIDPLSNIGGA placeholders intact in #US (PatcherGUI replaces them at build time)"
	default:
		rep.Variant = "identified_no_config"
		rep.ConfigNotes = "family identified (patcher/banners) without C2 slots in this form"
	}

	if len(fields) > 0 {
		rep.Config["fields"] = fields
	}
	if len(encrypted) > 0 {
		rep.Config["encrypted_values"] = encrypted
	}
	if len(placeholders) > 0 {
		rep.Config["placeholder_fields"] = placeholders
	}
}

// gcmConfig recovers the Umbral AES-256-GCM chain from the #US literals:
// the key/iv are themselves base64 Ldstrs; every other decodable base64
// literal is tried as base64(ct||tag). Successful tag verification yields
// the config values (version/mutex/...).
func gcmConfig(rep *grabberkit.Report, usTexts []string, encrypted []encVal, fields map[string]string) ([]encVal, map[string]string) {
	var keys, ivs [][]byte
	var candidates []string
	for _, s := range usTexts {
		if !b64Re.MatchString(s) {
			continue
		}
		raw, err := grabberkit.B64Std(s)
		if err != nil {
			continue
		}
		switch len(raw) {
		case 32:
			keys = append(keys, raw)
		case 12:
			ivs = append(ivs, raw)
		default:
			if len(raw) > 16 {
				candidates = append(candidates, s)
			}
		}
	}
	if len(keys) == 0 || len(ivs) == 0 {
		return encrypted, fields
	}
	// pick the (key, iv) pair that verifies the most values
	type decoded struct {
		b64 string
		pt  string
		ok  bool
	}
	var best []decoded
	bestOK := -1
	for _, k := range keys {
		for _, iv := range ivs {
			var cur []decoded
			for _, c := range candidates {
				raw, err := grabberkit.B64Std(c)
				if err != nil {
					continue
				}
				d := decoded{b64: c}
				if pt, err := grabberkit.AESGCMDecrypt(k, iv, raw); err == nil {
					d.pt = string(pt)
					d.ok = true
				}
				cur = append(cur, d)
			}
			nOK := 0
			for _, d := range cur {
				if d.ok {
					nOK++
				}
			}
			if nOK > bestOK {
				bestOK, best = nOK, cur
			}
		}
	}
	for _, d := range best {
		ev := encVal{Field: "value", Base64: d.b64, Plaintext: d.pt, Ok: d.ok}
		if d.ok {
			ev.Field = classifyGCMValue(d.pt)
			switch ev.Field {
			case "version", "mutex":
				fields[ev.Field] = d.pt
			}
		} else if raw, err := grabberkit.B64Std(d.b64); err == nil {
			// non-GCM base64 literal: the Defender-disable PowerShell
			// block ships base64-encoded
			if bytes.HasPrefix(raw, []byte("Set-MpPreference")) {
				rep.AddIoc("tool: Defender-disable PowerShell script (Set-MpPreference registry/services/SmartScreen/firewall)")
			}
		}
		encrypted = append(encrypted, ev)
	}
	return encrypted, fields
}

func classifyGCMValue(pt string) string {
	switch {
	case verRe.MatchString(pt):
		return "version"
	case mutexRe.MatchString(pt) && !strings.ContainsAny(pt, " "):
		return "mutex"
	default:
		return "value"
	}
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
