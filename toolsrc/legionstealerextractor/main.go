// LegionExtractor — KillStealers family extractor for the Legion Stealer
// (l3gion / "Hacker Legion") kit: KeyAuth builder + Mono.Cecil-injected
// stubs.
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [Legion] progress lines;
//      Legion_extractor_output.json written to the CWD and announced with
//      KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//      sample is not this family); non-zero only for operational failures.
//
// Config storage (from work/analysis/legion-stealer): the main stub keeps
// its whole config in the .cctor of type legion.stub.Settings as a run of
// ldstr operands + boolean ldc.i4.0/1 operands (Mono.Cecil rewrites them at
// build time; a build-time Renamer randomizes type names afterwards, so the
// cctor is matched structurally, not by name):
//
//      ldstr[0] = base64 AES-GCM key   (32 bytes after decode)
//      ldstr[1] = base64 AES-GCM IV    (12 bytes after decode)
//      ldstr[2] = base64(ciphertext||16-byte tag) of Webhook
//      ldstr[3] = base64 blob of Version
//      ldstr[4] = base64 blob of Mutex
//      ldstr[5..] = plaintext MessageBoxOption/Text/Name/Icon, DropURL,
//                   DropFilename, Shellcodertext
//      then 23+ bools: Ping, Startup, AntiVm, Melt, BlockAvSites,
//      StealDiscordTokens, StealPasswords, StealCookies, StealGames,
//      StealTelegramSessions, StealSystemInfo, StealWallets,
//      TakeWebcamSnapshot, TakeScreenshot, messageboxer, DropURLCHECK,
//      disableanticheck, DisableTskmgr, RestartPcer, ShellCoderExecutCheck,
//      SPAMTHEPCtCheck, fakercmd, antiproceses.
//
// Crypto: AES-256-GCM, AAD=null, blob = b64(ct||tag) — decryption via
// grabberkit.AESGCMDecrypt. The new-builder dropper (setupstub.NewSettngs)
// carries a single plaintext payloadlink ldstr instead. Static analysis
// only; the sample is never executed.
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
	familyLabel = "Legion"
)

// Family-specific markers (analysis anchors; SPAMTHEPCtCheck / NewSettngs /
// legion.stub.Settings are weight-3 legion-only tokens).
const (
	markStubSetting   = "SPAMTHEPCtCheck"      // main stub #Strings
	markStubAntiProc  = "legionantiprocesses"  // main stub #Strings
	markDonload      = "donloadkarewala"       // both stubs #Strings
	markNewSettings   = "NewSettngs"            // dropper stub #Strings (sic)
	markDecoy        = "thisisunabletostartstarthelp" // dropper #US
	markBuilderUS     = "legion.stub.Settings"  // builder #US (Cecil target)
	markBuilderWebhook = "Webhook Is Working. - l3gion"
	markLoginTitle   = "l3gion - New Login - "  // stub #US report title
)

// b64 shape for key/iv candidates and blob values.
var b64Strict = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)

// documented flag order (23; the IL run may carry extra hardcoded bools).
var flagNames = []string{
	"Ping", "Startup", "AntiVm", "Melt", "BlockAvSites",
	"StealDiscordTokens", "StealPasswords", "StealCookies", "StealGames",
	"StealTelegramSessions", "StealSystemInfo", "StealWallets",
	"TakeWebcamSnapshot", "TakeScreenshot", "messageboxer", "DropURLCHECK",
	"disableanticheck", "DisableTskmgr", "RestartPcer",
	"ShellCoderExecutCheck", "SPAMTHEPCtCheck", "fakercmd", "antiproceses",
}

// ldstr slot names of the Settings cctor for unbuilt templates.
var slotNames = []string{"aes_gcm_key", "aes_gcm_iv", "webhook", "version",
	"mutex", "messagebox_option", "messagebox_text", "messagebox_name",
	"messagebox_icon", "drop_url", "drop_filename", "shellcodertext"}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Legion] usage: legionstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Legion] operational failure: %v\n", err)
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
	fmt.Printf("[Legion] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[Legion] not a PE file; nothing to do")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil || !pe.IsDotNet() {
		fmt.Println("[Legion] not a .NET assembly; not this family")
		return rep.EmitChecked()
	}
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		fmt.Printf("[Legion] %v\n", err)
		return rep.EmitChecked()
	}
	us, ok := meta.Stream("#US")
	if !ok {
		fmt.Println("[Legion] no #US heap; not this family")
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

	// Identification gate: legion-only markers per anchors.json.
	builder := hasUS(markBuilderUS) || hasUS(markBuilderWebhook)
	dropper := meta.StringsHeapSubstring(markNewSettings) ||
		hasUS(markDecoy) || (meta.StringsHeapSubstring(markDonload) && !meta.StringsHeapSubstring(markStubSetting))
	stub := meta.StringsHeapSubstring(markStubSetting) ||
		meta.StringsHeapSubstring(markStubAntiProc) ||
		meta.StringsHeapSubstring(markDonload) ||
		hasUS(markLoginTitle)
	if !builder && !dropper && !stub {
		fmt.Println("[Legion] no Legion markers (SPAMTHEPCtCheck / NewSettngs / legion.stub.Settings); not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[Legion] #US heap: %d user strings\n", len(strs))

	switch {
	case builder:
		rep.Variant = "builder"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "builder", Detail: "Legion Stealer builder (KeyAuth-protected WinForms; Costura.Fody bundle)"},
			grabberkit.Comp{Type: "config_target", Detail: "patches legion.stub.Settings .cctor ldstr/bools via Mono.Cecil + Renamer"})
		for _, s := range strs {
			if strings.Contains(s.Text, "legion#9130") || strings.Contains(s.Text, "legion7667") {
				rep.Components = append(rep.Components, grabberkit.Comp{Type: "actor_contact", Detail: s.Text})
			}
		}
		extractStubConfig(pe, us, rep)
		rep.ConfigNotes = "builder: operator config is UI input; injected into the stub Settings .cctor at build time"
	case dropper:
		rep.Variant = "dropper_stub"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "stub", Detail: "setupstub.NewSettngs dropper (WebClient download + Defender exclusion + run)"})
		extractDropper(strs, rep)
	default:
		rep.Variant = "stub"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "stub", Detail: "legion.stub Settings-cctor stealer (post-build Renamer metadata)"})
		extractStubConfig(pe, us, rep)
	}
	fmt.Printf("[Legion] identified=true variant=%s\n", rep.Variant)
	return rep.EmitChecked()
}

// ldstrTok is a decoded ldstr instruction: its file offset in .text and
// the #US heap offset it points at.
type ldstrTok struct{ off, tok int }

// findLdstrClusters scans the executable bytes for ldstr opcodes (0x72 +
// 4-byte 0x70-prefixed token pointing inside #US) and groups them into
// clusters of >=6 within a 600-byte window — the shape of the Legion
// Settings .cctor (survives the kit's build-time Renamer).
func findLdstrClusters(pe *grabberkit.PEFile, us []byte) [][]ldstrTok {
	var sec *grabberkit.PESection
	for i := range pe.Sections {
		if pe.Sections[i].Name == ".text" && pe.Sections[i].RawSize > 0 {
			sec = &pe.Sections[i]
			break
		}
	}
	if sec == nil {
		return nil
	}
	code := pe.Data[sec.RawPtr : sec.RawPtr+sec.RawSize]
	var toks []ldstrTok
	for i := 0; i+5 <= len(code); i++ {
		if code[i] != 0x72 {
			continue
		}
		tok := int(code[i+1]) | int(code[i+2])<<8 | int(code[i+3])<<16 | int(code[i+4])<<24
		if tok&0xFF000000 == 0x70000000 && tok&0xFFFFFF > 0 && tok&0xFFFFFF < len(us) {
			toks = append(toks, ldstrTok{off: int(sec.RawPtr) + i, tok: tok & 0xFFFFFF})
		}
	}
	var clusters [][]ldstrTok
	start := 0
	for k := 1; k <= len(toks); k++ {
		if k == len(toks) || toks[k].off-toks[start].off > 600 {
			if k-start >= 6 {
				clusters = append(clusters, toks[start:k])
			}
			start = k
		}
	}
	return clusters
}

// countBools decodes the ldc.i4.0/1 + stloc.s pairs (16 13 / 17 13) in the
// region [from,to] of the raw file, in order.
func countBools(data []byte, from, to int) []bool {
	var out []bool
	for i := from; i+1 < to; i++ {
		if data[i] == 0x17 && data[i+1] == 0x13 {
			out = append(out, true)
			i++
		} else if data[i] == 0x16 && data[i+1] == 0x13 {
			out = append(out, false)
			i++
		}
	}
	return out
}

// extractStubConfig locates the Settings .cctor via the ldstr cluster,
// then decrypts the AES-GCM config blobs (built stubs) or reports the
// empty placeholder slots (template).
func extractStubConfig(pe *grabberkit.PEFile, us []byte, rep *grabberkit.Report) {
	clusters := findLdstrClusters(pe, us)
	fmt.Printf("[Legion] ldstr clusters: %d\n", len(clusters))
	settings := -1
	for ci, c := range clusters {
		empties := 0
		for _, t := range c {
			if s, ok := grabberkit.USStringAt(us, t.tok); ok && s == "" {
				empties++
			}
		}
		if empties >= 6 {
			settings = ci
			break
		}
	}
	if settings >= 0 {
		c := clusters[settings]
		fmt.Printf("[Legion] Settings .cctor shape found: %d ldstr (all empty -> unpatched template)\n", len(c))
		rep.Variant = "unbuilt_stub"
		fields := map[string]string{}
		for i, t := range c {
			if i < len(slotNames) {
				if s, ok := grabberkit.USStringAt(us, t.tok); ok {
					fields[slotNames[i]] = s
				}
			}
		}
		bools := countBools(pe.Data, c[0].off, c[len(c)-1].off+300)
		flags := map[string]bool{}
		for i, b := range bools {
			if i < len(flagNames) {
				flags[strings.ToLower(flagNames[i])] = b
			} else {
				flags[fmt.Sprintf("extra_bool_%d", i-len(flagNames))] = b
			}
		}
		rep.Config["fields"] = fields
		rep.Config["flags"] = flags
		rep.Config["slot_count"] = len(c)
		rep.Config["bool_count"] = len(bools)
		rep.ConfigNotes = "unbuilt template: Settings .cctor ldstr placeholders are empty literals (key/iv/webhook/version/mutex + plaintext slots) and the bool flags are kit defaults; builder fills them via Mono.Cecil"
		return
	}

	// Built (or post-Renamer) sample: brute-force the AES-GCM pair over the
	// #US strings themselves — key=b64->32B, iv=b64->12B, blobs=b64.
	_ = settings
	if extractGCM(us, rep) {
		if rep.Variant == "" || rep.Variant == "stub" {
			rep.Variant = "built_sample"
		}
	} else {
		rep.ConfigNotes = "Settings .cctor shape not located and no AES-GCM pair resolved; stub config not recoverable"
	}
}

// extractGCM pairs base64 32-byte keys with 12-byte IVs over #US strings
// and decrypts the remaining blobs; true if anything decrypted.
func extractGCM(us []byte, rep *grabberkit.Report) bool {
	type cand struct{ s string; raw []byte }
	var keys, ivs, blobs []cand
	seen := map[string]bool{}
	for _, e := range grabberkit.DualWalkUS(us) {
		t := e.Text
		if len(t) < 8 || len(t) > 4096 || !b64Strict.MatchString(t) || seen[t] {
			continue
		}
		seen[t] = true
		raw, err := base64.StdEncoding.DecodeString(t)
		if err != nil {
			continue
		}
		switch len(raw) {
		case 32:
			keys = append(keys, cand{t, raw})
		case 12:
			ivs = append(ivs, cand{t, raw})
		default:
			if len(raw) >= 16 {
				blobs = append(blobs, cand{t, raw})
			}
		}
	}
	var decrypted []encVal
	fields := map[string]string{}
	for _, k := range keys {
		for _, iv := range ivs {
			for _, b := range blobs {
				pt, err := grabberkit.AESGCMDecrypt(k.raw, iv.raw, b.raw)
				if err != nil {
					continue
				}
				text := strings.TrimRight(string(pt), "\x00")
				decrypted = append(decrypted, encVal{Field: nameOf(text), Base64: b.s, Plaintext: text, Ok: true})
				if grabberkit.IsDiscordWebhook(text) || grabberkit.IsTelegramToken(text) ||
					grabberkit.IsTelegramChatID(text) || grabberkit.IsHTTPURL(text) {
					rep.AddIoc(text)
					fields[nameOf(text)] = text
				}
			}
		}
	}
	if len(decrypted) == 0 {
		return false
	}
	rep.Config["encrypted_values"] = decrypted
	if len(fields) > 0 {
		rep.Config["fields"] = fields
	}
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "AES-256-GCM (b64 key ldstr[0]=32B, iv ldstr[1]=12B; blob=b64(ct||16B tag), AAD=null)",
		Notes:  "per-build random key material from the stub Settings .cctor"})
	rep.ConfigNotes = "built sample: AES-GCM config values decrypted from the #US heap"
	return true
}

// nameOf maps a decrypted plaintext to its config field name.
func nameOf(pt string) string {
	switch {
	case grabberkit.IsDiscordWebhook(pt):
		return "webhook"
	case grabberkit.IsTelegramToken(pt):
		return "telegram_token"
	case grabberkit.IsTelegramChatID(pt):
		return "telegram_chat_id"
	case grabberkit.IsHTTPURL(pt):
		return "url"
	default:
		return "value"
	}
}

// extractDropper handles the setupstub.NewSettngs dropper flavor: the
// payloadlink is a plaintext ldstr; the shipped template also carries four
// mangled decoy copies of the default dropper URL.
func extractDropper(strs []grabberkit.USString, rep *grabberkit.Report) {
	dropRe := regexp.MustCompile(`attachments/(\d+)/(\d+)/dropper\.exe`)
	fields := map[string]string{}
	var fragments []string
	for _, s := range strs {
		if strings.Contains(s.Text, "dropper.exe") {
			fragments = append(fragments, s.Text)
		}
	}
	for _, f := range fragments {
		if m := dropRe.FindStringSubmatch(f); m != nil {
			full := "https://cdn.discordapp.com/attachments/" + m[1] + "/" + m[2] + "/dropper.exe"
			if fields["payloadlink"] == "" {
				fields["payloadlink"] = full
				rep.AddIoc(full)
			}
		}
	}
	if len(fragments) > 0 {
		fields["decoy_variants"] = fmt.Sprintf("%d mangled payloadlink decoy literals", len(fragments))
	}
	for _, s := range strs {
		if strings.Contains(s.Text, "Add-MpPreference -ExclusionPath") {
			fields["defender_exclusion"] = "true"
		}
	}
	rep.Config["fields"] = fields
	if len(fields) == 0 {
		rep.ConfigNotes = "dropper stub: payloadlink ldstr empty (unbuilt template)"
	} else {
		rep.ConfigNotes = "dropper stub: payloadlink reconstructed from the mangled decoy literals (ids common to all copies); template ldstr itself is empty"
	}
}

var _ = bytes.Contains
