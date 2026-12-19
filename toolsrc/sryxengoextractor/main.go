// sryxengoextractor - static config/IOC extractor for SryxenGo, the
// original Go generation of Sryxen (github.com/BenjiTrapp/Sryxen; the
// newer C++ rewrite is covered separately as "Sryxen Stealer
// (Rewrite)"). v0.4.5 round.
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3). Static
// analysis only - the sample is never executed, interpreted or
// emulated.
//
// Input shapes:
//
//   - the sryxen Go harvester build (module path in pclntab function
//     names: sryxen/games, sryxen/banking, sryxen/vpn,
//     GetGeckoPasswords): the DevTools cookie-lift battery
//     (--remote-debugging-port=9222 --remote-allow-origins=*
//     --headless, http://localhost:9222/json), the hardcoded
//     Global\3575659c-... mutex, the Run-key "Microsoft Display
//     Driver Manager" persistence, the "Microsoft Defender Threat
//     Intelligence Handler" ONLOGON scheduled task, the Discord
//     dQw4w9WgXcQ: token regex, the games/wallets/vpn stealer set and
//     pc_specifications.json.
//
//   - the built dropper form (the panel-patched client-stealer
//     template): the /logAgent upload endpoint (recovered as the full
//     operator panel URL), the live
//     github.com/EvilBytecode/Sryxen sryxen_loader.ps1 delivery URL,
//     the Sysmon refusal walk, Compress-Archive staging, the X-API-Key
//     header, and - in unbuilt templates - the four %...% builder
//     placeholders. Telegram credentials fall back to the builder
//     constants when the panel upload fails.
//
//   - the panel source (SryxenStealerC2: /logAgent collector,
//     /generate-payload builder, api_key.json with SRYXEN_ keys) and
//     the harvester source.
package main

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const version = "1.0.0"
const familyLabel = "SryxenGo"

var (
	tgTokenRe = regexp.MustCompile(`\b\d{8,10}:AA[A-Za-z0-9_-]{30,40}\b`)
	goVerRe   = regexp.MustCompile(`go1\.\d+(\.\d+)?`)
	urlRe     = regexp.MustCompile(`https?://[A-Za-z0-9._\-/:?#=&%]+`)
)

func a(name string) []byte { return anchor(name) }

func has(data []byte, name string) bool { return bytes.Contains(data, a(name)) }

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[SryxenGo] usage: sryxengoextractor <sample-path>")
		os.Exit(2)
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "[SryxenGo] %v\n", err)
		os.Exit(1)
	}
	rep := grabberkit.NewReport(familyLabel, version, os.Args[1], data)
	fmt.Printf("[SryxenGo] analyzing %s (%d bytes)\n", os.Args[1], len(data))

	if len(data) > 192<<20 {
		rep.Notes = "input exceeds the 192 MB anchor-scan ceiling; identified:false"
		_ = rep.EmitChecked()
		os.Exit(0)
	}

	if len(data) > 1 && data[0] == 'M' && data[1] == 'Z' {
		runPE(data, rep)
	} else {
		runSource(data, rep)
	}
	if err := rep.EmitChecked(); err != nil {
		fmt.Fprintf(os.Stderr, "[SryxenGo] %v\n", err)
		os.Exit(1)
	}
}

func runPE(data []byte, rep *grabberkit.Report) {
	cfg := map[string]any{}

	// ---- harvester? ----
	harvScore := 0
	for _, n := range []string{"sx_mod_games", "sx_mod_bank", "sx_mod_vpn", "sx_gecko_pw"} {
		if has(data, n) {
			harvScore++
		}
	}
	harvBattery := 0
	for _, n := range []string{"sx_dbgport", "sx_alloworig", "sx_jsondbg", "sx_mutex",
		"sx_runkey", "sx_schtask", "sx_rickroll", "sx_minecraft", "sx_epic",
		"sx_growtopia", "sx_proton", "sx_surfshark", "sx_pcspec"} {
		if has(data, n) {
			harvBattery++
		}
	}

	// ---- dropper? ----
	dropScore := 0
	for _, n := range []string{"sx_sysmon", "sx_compress", "sx_header", "sx_ph_token",
		"sx_ph_chat", "sx_ph_srv", "sx_ph_key"} {
		if has(data, n) {
			dropScore++
		}
	}
	isDropper := has(data, "sx_logagent") && has(data, "sx_loader") && dropScore >= 2

	switch {
	case harvScore >= 1 && harvBattery >= 3:
		rep.Identified = true
		rep.Variant = "harvester"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "module", Detail: "sryxen Go harvester (module-path function names)"},
			grabberkit.Comp{Type: "battery", Detail: fmt.Sprintf("%d of 13 capability anchors", harvBattery)})
		if has(data, "sx_dbgport") {
			rep.Components = append(rep.Components,
				grabberkit.Comp{Type: "cdp_cookie_lift", Detail: "DevTools harvest: --remote-debugging-port=9222 --remote-allow-origins=* headless launch + http://localhost:9222/json"})
		}
		if has(data, "sx_mutex") {
			v := string(a("sx_mutex"))
			cfg["mutex"] = v
			rep.Iocs.Other = append(rep.Iocs.Other, "mutex:"+v)
		}
		if has(data, "sx_runkey") {
			v := string(a("sx_runkey"))
			cfg["persistence_run_key"] = v
			rep.Iocs.Other = append(rep.Iocs.Other, "runkey:"+v)
		}
		if has(data, "sx_schtask") {
			v := string(a("sx_schtask"))
			cfg["persistence_scheduled_task"] = v
			rep.Iocs.Other = append(rep.Iocs.Other, "schtask:"+v)
		}
	case isDropper:
		rep.Identified = true
		rep.Variant = "dropper"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "dropper", Detail: "the panel-patched client-stealer template (/logAgent upload + Telegram fallback)"},
			grabberkit.Comp{Type: "delivery", Detail: string(a("sx_loader")) + " (iex-downloaded loader)"},
			grabberkit.Comp{Type: "vm_refusal", Detail: "CheckForSysmon CreateToolhelp32Snapshot walk"})
		rep.AddIoc(string(a("sx_loader")))
		// placeholders => unbuilt template
		ph := []string{}
		for _, n := range []string{"sx_ph_token", "sx_ph_chat", "sx_ph_srv", "sx_ph_key"} {
			if has(data, n) {
				ph = append(ph, string(a(n)))
			}
		}
		if len(ph) > 0 {
			cfg["unbuilt_placeholders"] = ph
			rep.ConfigNotes = "unbuilt template: the %...% placeholders are intact; panel GeneratePayload stamps them"
		} else {
			rep.ConfigNotes = "built dropper: the four template constants hold the operator values"
		}
		// recover the panel server URL: any http(s) URL ending in /logAgent
		for _, u := range urlRe.FindAllString(string(data), 64) {
			if strings.HasSuffix(u, string(a("sx_logagent"))) {
				rep.Iocs.C2 = append(rep.Iocs.C2, u)
				cfg["server_url"] = u
				break
			}
		}
		if has(data, "sx_prefix") {
			// panel API key: SRYXEN_<base64url>
			keyRe := regexp.MustCompile(`SRYXEN_[A-Za-z0-9\-_]{10,64}`)
			for _, k := range keyRe.FindAllString(string(data), 8) {
				rep.Iocs.Other = append(rep.Iocs.Other, "panel_api_key:"+k)
				cfg["api_key"] = k
				break
			}
		}
	default:
		rep.Notes = "no SryxenGo identity; not this family"
		return
	}

	// telegram credentials (both shapes keep the fallback constants)
	for _, s := range grabberkit.ASCIIStrings(data, 6) {
		for _, m := range tgTokenRe.FindAllString(s, 4) {
			if !contains(rep.Iocs.TelegramTokens, m) {
				rep.Iocs.TelegramTokens = append(rep.Iocs.TelegramTokens, m)
			}
		}
	}
	for _, u := range urlRe.FindAllString(string(data), 64) {
		if strings.Contains(u, "api.telegram.org") && !contains(rep.Iocs.Gates, u) {
			rep.Iocs.Gates = append(rep.Iocs.Gates, u)
		}
	}
	if has(data, "sx_logagent") && rep.Variant != "dropper" {
		// harvester builds may embed the panel url too
		for _, u := range urlRe.FindAllString(string(data), 64) {
			if strings.HasSuffix(u, string(a("sx_logagent"))) && !contains(rep.Iocs.C2, u) {
				rep.Iocs.C2 = append(rep.Iocs.C2, u)
			}
		}
	}

	if v := goVerRe.FindString(string(data)); v != "" {
		cfg["go_version"] = v
	}
	if off := grabberkit.FindASCII(data, string(a("sx_go_buildid"))); len(off) > 0 {
		start := off[0] + len(a("sx_go_buildid"))
		end := start
		for end < len(data) && data[end] != '"' && end < start+256 {
			end++
		}
		if end > start {
			cfg["go_build_id"] = string(data[start:end])
		}
	}
	if len(cfg) > 0 {
		rep.Config = cfg
	}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func runSource(data []byte, rep *grabberkit.Report) {
	// source forms are text; compiled binaries (ELF, other non-MZ
	// formats) are not source material - reject before scoring so a
	// compiled extractor/kit binary can never identify as source.
	if !grabberkit.IsMostlyPrintable(data) {
		rep.Notes = "non-PE binary input is not a source form; not this family"
		return
	}
	// panel source?
	panelScore := 0
	for _, n := range []string{"sx_c2", "sx_keyfile", "sx_prefix", "sx_header",
		"sx_genpay", "sx_logagent"} {
		if has(data, n) {
			panelScore++
		}
	}
	// harvester source?
	harvScore := 0
	for _, n := range []string{"sx_minecraft", "sx_epic", "sx_growtopia", "sx_proton",
		"sx_surfshark", "sx_gecko_pw", "sx_dbgport", "sx_mutex", "sx_runkey",
		"sx_schtask", "sx_rickroll", "sx_pcspec"} {
		if has(data, n) {
			harvScore++
		}
	}
	// dropper template source?
	dropScore := 0
	for _, n := range []string{"sx_ph_token", "sx_ph_chat", "sx_ph_srv", "sx_ph_key", "sx_sysmon"} {
		if has(data, n) {
			dropScore++
		}
	}

	switch {
	case panelScore >= 3:
		rep.Identified = true
		rep.Variant = "panel-source"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "panel", Detail: fmt.Sprintf("SryxenStealerC2 panel source (%d anchors)", panelScore)})
		if has(data, "sx_genpay") {
			rep.Components = append(rep.Components,
				grabberkit.Comp{Type: "builder", Detail: "/generate-payload endpoint (stamps the dropper template)"})
		}
		rep.ConfigNotes = "panel form: victim credentials arrive via POST /logAgent (X-API-Key header, OS/Name/MAC_Address fields)"
	case dropScore >= 3:
		rep.Identified = true
		rep.Variant = "dropper-template-source"
		ph := []string{}
		for _, n := range []string{"sx_ph_token", "sx_ph_chat", "sx_ph_srv", "sx_ph_key"} {
			if has(data, n) {
				ph = append(ph, string(a(n)))
			}
		}
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "template", Detail: "the client-stealer dropper template with placeholders " + strings.Join(ph, ", ")})
		rep.AddIoc(string(a("sx_loader")))
	case harvScore >= 3:
		rep.Identified = true
		rep.Variant = "harvester-source"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "harvester", Detail: fmt.Sprintf("sryxen Go harvester source (%d anchors)", harvScore)})
		if has(data, "sx_mutex") {
			rep.Iocs.Other = append(rep.Iocs.Other, "mutex:"+string(a("sx_mutex")))
		}
		if has(data, "sx_runkey") {
			rep.Iocs.Other = append(rep.Iocs.Other, "runkey:"+string(a("sx_runkey")))
		}
		if has(data, "sx_schtask") {
			rep.Iocs.Other = append(rep.Iocs.Other, "schtask:"+string(a("sx_schtask")))
		}
		if has(data, "sx_dbgport") {
			rep.Components = append(rep.Components,
				grabberkit.Comp{Type: "cdp_cookie_lift", Detail: "DevTools harvest flags"})
		}
	default:
		rep.Notes = "no SryxenGo source identity; not this family"
		return
	}
	for _, m := range tgTokenRe.FindAllString(string(data), 8) {
		rep.AddIoc(m)
	}
}
