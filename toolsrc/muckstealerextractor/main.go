// MuckStealerExtractor — KillStealers family extractor for the Muck
// Stealer kit (frankxrs / MuckPro; single-file French-community Python 3
// stealer with Exodus/Atomic wallet trojanization, NationsGlory scraper,
// PyInstaller / auto_py_to_exe distribution).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [MuckStealer] progress lines;
//	MuckStealer_extractor_output.json written to the CWD and announced
//	with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//	the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/muck-stealer):
// exactly ONE config field, the module-level Python global
//
//	hook = "WEBHOOK_HERE"      (muck-stealer.py:76, single occurrence)
//
// The README's builder is a human editing the line before running
// PyInstaller / auto_py_to_exe; the injector-side derivation
// `khook = f'{hook.split("webhooks/")[1]}:{gofile-link}'` is written into
// the LICENSE/LICENSE.electron.txt of trojanized Exodus/Atomic wallets.
// In a shipped build the webhook is a plaintext UTF-8 constant of the
// compiled muck_stealer pyc (PyInstaller CArchive entry script / PYZ
// member). NO config crypto (victim-data: CryptUnprotectData DPAPI +
// AES-GCM v10/v11 with the 16-byte tag stripped, muck-stealer.py:139-152;
// no hardcoded keys).
//
// Identification needs the family-specific anchors (anchors.json
// weight-3 set): the embed footer "Muck | https://github.com/frankxrs",
// the imgur footer icon, the two Discord-CDN app.asar wallet-trojan
// droplets and the ngstealer NationsGlory scraper. French-lineage markers
// (/HougaBouga/, "2895667": 14406413 typo, geolocation-db.com) and the
// shared WEBHOOK_HERE token never identify alone.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.1.0"
	familyLabel = "MuckStealer"
)

type anchor struct {
	val    string
	weight int
	uniq   bool
}

// Identification anchors from work/analysis/muck-stealer/anchors.json.
var anchors = []anchor{
	{"Muck | https://github.com/frankxrs", 3, true}, // webhook embed footer
	{"https://i.imgur.com/Npe8QuD.png", 3, true},     // embed footer icon
	{"https://cdn.discordapp.com/attachments/1135684724585681039/1143224080603037827/app.asar", 3, true}, // Exodus trojan droplet
	{"https://cdn.discordapp.com/attachments/1086668425797058691/1113770559688413245/app.asar", 3, true}, // Atomic trojan droplet
	{"ngstealer", 3, true},                            // NationsGlory scraper fn
	{"/HougaBouga/", 1, false},                        // French-stealer lineage (cstealer/hawkish-eyes)
	{"\"2895667\": 14406413", 1, false},               // color-key typo lineage
	{"geolocation-db.com", 1, false},                  // shared geo API
	{"api.gofile.io/getServer", 1, false},              // generic gofile infra
	{"WEBHOOK_HERE", 1, false},                        // shared builder placeholder token
}

// Kit IOC constants (analysis §7): live actor infrastructure shipping in
// every build; reported when present.
var kitIocConsts = []string{
	"https://cdn.discordapp.com/attachments/1135684724585681039/1143224080603037827/app.asar",
	"https://cdn.discordapp.com/attachments/1086668425797058691/1113770559688413245/app.asar",
	"https://i.imgur.com/Npe8QuD.png",
	"https://api.gofile.io/getServer",
	"https://geolocation-db.com",
	"https://api.ipify.org",
	"https://nationsglory.fr/profile/",
	"https://skins.nationsglory.fr/face/",
}

var (
	hookRe    = regexp.MustCompile(`(?m)^\s*hook\s*=\s*["']([^"']+)["']`)
	webhookRe = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[MuckStealer] usage: muckstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[MuckStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[MuckStealer] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		if start, entries, pyver := findCArchive(data); start != 0 && len(entries) > 0 {
			return handlePyInstaller(data, start, entries, pyver, rep)
		}
		fmt.Println("[MuckStealer] PE file without a PyInstaller CArchive; not this family")
		return rep.EmitChecked()
	}
	return handleSource(data, rep)
}

// findCArchive is the robust PyInstaller locator (TOC directly before the
// cookie, 24- and 64-byte cookie layouts, tolerates appended certs).
func findCArchive(data []byte) (int, []grabberkit.PyEntry, int) {
	magic := []byte{'M', 'E', 'I', 0o14, 0o13, 0o12, 0o13, 0o16}
	cookiePos := bytes.LastIndex(data, magic)
	if cookiePos < 0 || cookiePos+24 > len(data) {
		return grabberkit.CArchive(data)
	}
	pkgLen := int(binary.BigEndian.Uint32(data[cookiePos+8:]))
	toc := int(binary.BigEndian.Uint32(data[cookiePos+12:]))
	tocLen := int(binary.BigEndian.Uint32(data[cookiePos+16:]))
	pyver := int(binary.BigEndian.Uint32(data[cookiePos+20:]))
	if tocLen >= 18 && cookiePos-tocLen >= 0 {
		if entries := parseTOCAt(data, cookiePos-tocLen, tocLen); len(entries) > 0 {
			if start := cookiePos - tocLen - toc; start >= 0 {
				return start, entries, pyver
			}
		}
	}
	if pkgLen > 0 && pkgLen <= len(data) {
		for _, cookieLen := range []int{64, 24} {
			start := cookiePos + cookieLen - pkgLen
			if start < 0 || toc < 0 {
				continue
			}
			if entries := parseTOCAt(data, start+toc, tocLen); len(entries) > 0 {
				return start, entries, pyver
			}
		}
	}
	return grabberkit.CArchive(data)
}

func parseTOCAt(data []byte, tocAbs, tocLen int) []grabberkit.PyEntry {
	if tocAbs < 0 || tocAbs+tocLen > len(data) || tocLen < 18 {
		return nil
	}
	end := tocAbs + tocLen
	p := tocAbs
	var entries []grabberkit.PyEntry
	for p+18 <= end {
		entryLen := int(binary.BigEndian.Uint32(data[p:]))
		if entryLen < 18 || p+entryLen > end {
			break
		}
		e := grabberkit.PyEntry{
			Pos:       int(binary.BigEndian.Uint32(data[p+4:])),
			CmprLen:   int(binary.BigEndian.Uint32(data[p+8:])),
			UncmprLen: int(binary.BigEndian.Uint32(data[p+12:])),
			Flag:      data[p+16],
			Type:      data[p+17],
			Name:      string(bytes.TrimRight(data[p+18:p+entryLen], "\x00")),
		}
		if e.CmprLen > len(data) || e.CmprLen < 0 || e.Pos < 0 || e.Pos > len(data) {
			return nil
		}
		entries = append(entries, e)
		p += entryLen
	}
	if p != end || len(entries) < 2 {
		return nil
	}
	return entries
}

// scoreAnchors scans candidate strings for the anchor set.
func scoreAnchors(cands []string) (int, []string) {
	score := 0
	var hits []string
	seen := map[string]bool{}
	for _, a := range anchors {
		for _, c := range cands {
			if strings.Contains(c, a.val) && !seen[a.val] {
				seen[a.val] = true
				hits = append(hits, a.val)
				score += a.weight
				break
			}
		}
	}
	return score, hits
}

// identified requires at least one weight-3 family-exclusive anchor.
func identified(score int, hits []string) bool {
	if score < 3 {
		return false
	}
	for _, a := range anchors {
		if a.uniq && a.weight >= 3 {
			for _, h := range hits {
				if h == a.val {
					return true
				}
			}
		}
	}
	return false
}

// ---------------------------------------------------------------- source --

func handleSource(data []byte, rep *grabberkit.Report) error {
	text := string(data)
	score, hits := scoreAnchors([]string{text})
	if !identified(score, hits) {
		if len(hits) > 0 {
			fmt.Printf("[MuckStealer] only weak/shared markers (%s); below the anchor gate; not identified\n", strings.Join(hits, ","))
		} else {
			fmt.Println("[MuckStealer] no Muck Stealer anchors; not this family")
		}
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[MuckStealer] identified source via %s (score %d)\n", strings.Join(hits, ","), score)

	fields := map[string]string{}
	// The one config field: hook (muck-stealer.py:76; README's builder is
	// a human editing exactly this line).
	hook := ""
	if m := hookRe.FindStringSubmatch(text); m != nil {
		hook = m[1]
	}

	// Kit IOC constants (droplets, footer icon, exfil infra, game targets).
	seenIoc := map[string]bool{}
	for _, ioc := range kitIocConsts {
		if strings.Contains(text, ioc) {
			seenIoc[ioc] = true
			rep.AddIoc(ioc)
		}
	}
	// Wallet-trojan injector behavior: hook split + gofile link -> LICENSE.
	if strings.Contains(text, `hook.split("webhooks/")`) {
		fields["injector_derivation"] = `khook = hook.split("webhooks/")[1] + ":" + gofile_link (written to LICENSE of trojanized wallets)`
	}

	rep.Variant = "stub_source"
	switch {
	case hook == "WEBHOOK_HERE" || hook == "":
		if hook == "WEBHOOK_HERE" {
			rep.Variant = "unbuilt_stub"
			fields["hook"] = hook
			fields["hook_placeholder"] = "WEBHOOK_HERE"
			rep.ConfigNotes = "unbuilt stub: hook still carries the WEBHOOK_HERE placeholder (README: edit line 76; README says 'line 45' — off by one)"
		} else {
			fields["hook"] = "not found (line-76 assignment absent)"
		}
	case webhookRe.MatchString(hook):
		fields["hook"] = hook
		rep.AddIoc(hook)
		rep.ConfigNotes = "built source: hook carries the operator webhook"
	default:
		fields["hook"] = hook
		rep.AddIoc(hook)
		rep.ConfigNotes = "hook carries a non-webhook value"
	}
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "stub",
		Detail: "Muck Stealer stub source (muck-stealer.py archetype; hook webhook global, Exodus/Atomic app.asar trojanization, ngstealer NationsGlory scraper)"})
	rep.Config["fields"] = fields
	fmt.Printf("[MuckStealer] identified=true variant=%s fields=%d iocs=%d\n",
		rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// ---------------------------------------------------------- PyInstaller --

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
	fmt.Printf("[MuckStealer] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)

	var strs []string
	entryScript := ""
	for _, e := range entries {
		if e.CmprLen > 32<<20 {
			continue
		}
		if e.Type == 's' && strings.Contains(strings.ToLower(e.Name), "muck") {
			entryScript = e.Name
		}
		buf, ok := grabberkit.EntryData(data, start, e)
		if !ok || len(buf) == 0 {
			continue
		}
		strs = append(strs, grabberkit.MarshalStringsFast(buf)...)
		strs = append(strs, grabberkit.ASCIIStrings(buf, 6)...)
		if bytes.HasPrefix(buf, []byte("PYZ\x00")) {
			for _, m := range grabberkit.PYZEntries(buf) {
				if mod := grabberkit.PYZModuleData(buf, m); len(mod) > 0 && len(mod) < 32<<20 {
					strs = append(strs, grabberkit.MarshalStringsFast(mod)...)
					strs = append(strs, grabberkit.ASCIIStrings(mod, 6)...)
				}
			}
		}
	}
	if entryScript != "" {
		fmt.Printf("[MuckStealer] entry script member: %q\n", entryScript)
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "entry-script",
			Detail: "muck_stealer entry member (the config-bearing stub pyc)"})
	}

	score, hits := scoreAnchors(strs)
	if !identified(score, hits) {
		fmt.Printf("[MuckStealer] PyInstaller archive without Muck Stealer anchors (%d points); not this family\n", score)
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[MuckStealer] identified victim build via %s (score %d)\n", strings.Join(hits, ","), score)
	rep.Variant = "built_sample"
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "stub",
		Detail: "Muck Stealer PyInstaller victim (hook webhook constant inside the compiled pyc)"})

	fields := map[string]string{}
	seenIoc := map[string]bool{}
	// hook value: the operator webhook literal among the constants; exact
	// matches win over ASCII runs extending them by the marshal marker.
	for _, w := range uniqueWebhooks(strs) {
		if fields["hook"] == "" {
			fields["hook"] = w
		}
		if !seenIoc[w] {
			seenIoc[w] = true
			rep.AddIoc(w)
		}
	}
	if fields["hook"] == "" {
		for _, s := range strs {
			if s == "WEBHOOK_HERE" {
				fields["hook"] = "WEBHOOK_HERE"
				fields["hook_placeholder"] = "WEBHOOK_HERE"
				rep.Variant = "unbuilt_stub"
				break
			}
		}
	}
	// Kit IOC constants.
	for _, ioc := range kitIocConsts {
		for _, s := range strs {
			if strings.Contains(s, ioc) {
				if !seenIoc[ioc] {
					seenIoc[ioc] = true
					rep.AddIoc(ioc)
				}
				break
			}
		}
	}
	for _, s := range strs {
		if strings.Contains(s, `hook.split("webhooks/")`) {
			fields["injector_derivation"] = `khook = hook.split("webhooks/")[1] + ":" + gofile_link`
			break
		}
	}
	rep.Config["fields"] = fields
	switch {
	case fields["hook"] == "":
		rep.ConfigNotes = "identified victim build but the hook constant not recovered (obfuscated build)"
	case fields["hook_placeholder"] != "":
		rep.ConfigNotes = "unbuilt stub inside a PyInstaller bundle: hook still WEBHOOK_HERE"
	default:
		rep.ConfigNotes = "built sample: hook webhook recovered from the marshalled pyc constants (plaintext, no crypto)"
	}
	fmt.Printf("[MuckStealer] identified=true variant=%s fields=%d iocs=%d\n",
		rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// uniqueWebhooks collects webhook-shaped constants, dropping runs that
// merely extend an exact match (marshal marker byte glued to ASCII runs).
func uniqueWebhooks(strs []string) []string {
	var matches []string
	seen := map[string]bool{}
	for _, s := range strs {
		if m := webhookRe.FindString(s); m != "" && !seen[m] {
			seen[m] = true
			matches = append(matches, m)
		}
	}
	var out []string
	for _, m := range matches {
		glued := false
		for _, other := range matches {
			if len(other) < len(m) && strings.HasPrefix(m, other) && len(m)-len(other) <= 2 {
				glued = true
				break
			}
		}
		if !glued {
			out = append(out, m)
		}
	}
	return out
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
