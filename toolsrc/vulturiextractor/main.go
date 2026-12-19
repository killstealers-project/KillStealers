// VulturiExtractor — KillStealers family extractor for Vulturi Stealer
// (cracked lamp-ret.fun build; builder + embedded stub template + RC4 gate).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [Vulturi] progress lines;
//	Vulturi_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/vulturi-stealer):
//
//	BUILDER (VulturiBuilder.exe, .NET Reactor-style obfuscated): its #US
//	  heap holds the UI defaults — panel domain 'panel.com', gate suffix
//	  ':5050/gate' + 'http://' concat pieces, username default 'root', and
//	  the DEFAULT RC4 KEY 'Vulturi_YCMTgsBLMsQBcQYDfnjkuUXXorST' @0x62d51 —
//	  plus the whole stub template as one giant base64 MZ Ldstr (decodes to
//	  a 297,984-byte VulturiClient assembly, sha256 a755f151…).
//	  The builder builds the gate URL as String.Concat("http://", panel,
//	  ":5050/gate") and byte-replaces the stub's RC4 key slot.
//
//	STUB (built VulturiClient): the RC4 key slot sits verbatim in the
//	  #Strings region (template offset 0x3342c) among the ~1193 obfuscated
//	  'Vulturi_<26+>' type names; the gate URL and owner username are
//	  AES-GCM-obfuscated base64 literals in #US (key derivation not
//	  recovered — documented as not statically recoverable).
//
// Identification uses ONLY family-specific markers per anchors.json:
// 'VulturiBuilder' in #Strings (w3), the ':5050/gate' wide marker (w3),
// the 'Vulturi_<26+>' identifier cluster x100+ (w3), with fetch_options/
// send_report (w2) as gate-API support. The old Discord v6 API string is
// semi-generic and never used for identification.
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
	familyLabel = "Vulturi"

	templateKey = "Vulturi_YCMTgsBLMsQBcQYDfnjkuUXXorST"

	// #Strings-heap-relative offset of the RC4 key slot in the stub
	// template (file offset 0x3342c per the analysis; heap starts at
	// 0x2b570 in the shipped template). The builder byte-replaces the
	// slot in place, so built stubs carry the operator key at the same
	// heap offset.
	templateKeySlotOff = 0x7ebc
)

var (
	vulturiIdentRe = regexp.MustCompile(`Vulturi_[A-Za-z0-9]{26,}`)
	keyCandRe      = regexp.MustCompile(`^[A-Za-z0-9_-]{20,40}$`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Vulturi] usage: vulturiextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Vulturi] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[Vulturi] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[Vulturi] not a PE file; nothing to do")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[Vulturi] %v\n", err)
		return rep.EmitChecked()
	}

	// ---- identification gate (family-specific anchors) ----------------------
	cluster := len(vulturiIdentRe.FindAllStringIndex(string(data), 200000))
	gateSuffix := len(grabberkit.FindWide(data, ":5050/gate")) > 0
	isBuilderPE := false
	if pe.IsDotNet() {
		if meta, err := grabberkit.CLIMetadata(pe); err == nil {
			isBuilderPE = meta.StringsHeapSubstring("VulturiBuilder")
		}
	}
	if !isBuilderPE && cluster < 50 && !gateSuffix {
		fmt.Println("[Vulturi] no Vulturi markers (VulturiBuilder / :5050/gate / Vulturi_ identifier cluster); not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true

	fields := map[string]string{}
	if isBuilderPE || gateSuffix {
		analyzeBuilder(rep, pe, data, fields)
	}
	if cluster >= 50 && !isBuilderPE {
		analyzeStub(rep, data, fields)
	}
	rep.Config["fields"] = fields

	fmt.Printf("[Vulturi] identified=true variant=%s rc4key=%s gate=%s cluster=%d\n",
		rep.Variant, clip(fields["rc4_key"], 20), clip(fields["gate_url"], 40), cluster)
	return rep.EmitChecked()
}

// analyzeBuilder handles the VulturiBuilder.exe side: UI defaults from the
// #US heap, the default RC4 key, the gate pieces, and the embedded stub
// template (giant base64 MZ Ldstr).
func analyzeBuilder(rep *grabberkit.Report, pe *grabberkit.PEFile, data []byte, fields map[string]string) {
	rep.Variant = "builder"
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "builder",
		Detail: "VulturiBuilder.exe (cracked lamp-ret.fun edition, .NET Reactor-style obfuscated, dnlib-based rebuild of the stub template)",
	})
	if strings.Contains(string(data), "Cracked by: Trouble and Eshelon Mayskih") {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "credits",
			Detail: "Cracked by: Trouble and Eshelon Mayskih (lamp-ret.fun cracked build, 2021)",
		})
		rep.AddIoc("https://lamp-ret.fun/")
	}
	if strings.Contains(string(data), "L1ghtM3n@protonmail.com") {
		rep.AddIoc("mailto:L1ghtM3n@protonmail.com")
	}

	var strs []string
	if meta, err := grabberkit.CLIMetadata(pe); err == nil {
		if us, ok := meta.Stream("#US"); ok {
			for _, s := range grabberkit.DualWalkUS(us) {
				strs = append(strs, s.Text)
			}
		}
	}
	fmt.Printf("[Vulturi] builder #US heap: %d user strings\n", len(strs))

	panelDomain, username := "", ""
	for _, s := range strs {
		if vulturiIdentRe.MatchString(s) && len(s) == len(templateKey) {
			// exact-length Vulturi_ literal = default template RC4 key slot
			if fields["rc4_key"] == "" {
				fields["rc4_key"] = s
			}
		}
		switch s {
		case "panel.com", "panel.com ":
			panelDomain = s
		case "root":
			username = s
		}
	}
	if fields["rc4_key"] == "" && strings.Contains(string(data), templateKey) {
		fields["rc4_key"] = templateKey
	}
	if panelDomain != "" || len(grabberkit.FindWide(data, ":5050/gate")) > 0 {
		if panelDomain == "" {
			panelDomain = "<operator-panel>"
		}
		fields["panel_domain"] = panelDomain
		fields["gate_url"] = "http://" + panelDomain + ":5050/gate"
		rep.AddIoc(fields["gate_url"])
	}
	if username != "" {
		fields["owner_username"] = username
	}

	// embedded stub template: the giant base64 MZ Ldstr is one #US heap
	// entry of the builder's metadata.
	for _, s := range strs {
		if len(s) < 100000 {
			continue
		}
		raw, err := grabberkit.B64Std(s)
		if err != nil || len(raw) < 2 || raw[0] != 'M' || raw[1] != 'Z' {
			continue
		}
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:    "embedded_stub",
			Version: "297984-byte VulturiClient assembly (base64 MZ Ldstr)",
			Detail:  fmt.Sprintf("embedded stub template decoded: %d bytes, sha256 %s", len(raw), grabberkit.Sha256Hex(raw)),
		})
		rep.Artifacts = append(rep.Artifacts, grabberkit.Artifact{
			Kind:   "embedded_stub_template",
			Detail: fmt.Sprintf("base64 MZ blob -> %d-byte VulturiClient assembly, sha256 %s (RC4 key slot + fetch_options/send_report gate API inside)", len(raw), grabberkit.Sha256Hex(raw)),
		})
		// run the stub analysis on the decoded template bytes in-memory
		stubFields := map[string]string{}
		analyzeStub(rep, raw, stubFields)
		if k := stubFields["rc4_key"]; k != "" && fields["rc4_key"] == "" {
			fields["rc4_key"] = k
		}
		if g := stubFields["gate_url"]; g != "" && fields["gate_url"] == "" {
			fields["gate_url"] = g
		}
	}
	rep.ConfigNotes = "builder-side config: gate URL pieces ('http://' + panel + ':5050/gate') + username default 'root' in #US; stub-side gate/username are AES-GCM-obfuscated literals (not statically recoverable per the analysis)"
}

// analyzeStub handles a stub (standalone or the embedded template): the
// Vulturi_ identifier cluster, the RC4 key slot and the gate API markers.
func analyzeStub(rep *grabberkit.Report, data []byte, fields map[string]string) {
	if rep.Variant == "" {
		rep.Variant = "stub"
	}
	cluster := len(vulturiIdentRe.FindAllStringIndex(string(data), 200000))
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "stub",
		Detail: fmt.Sprintf("VulturiClient stub: %d 'Vulturi_<26+>' obfuscated identifiers in #Strings", cluster),
	})
	// RC4 key slot: template default key verbatim, else a built stub's
	// operator key (non-Vulturi_ alnum literal in the identifier region).
	if strings.Contains(string(data), templateKey) {
		fields["rc4_key"] = templateKey
		fields["rc4_key_state"] = "template_default"
	} else {
		// built stub: the builder byte-replaced the key slot with the
		// operator's key (per-owner, from the panel 'encryption'
		// table). Prefer the exact slot offset, then the
		// Vulturi_-flanked heuristic.
		region := string(data)
		var heap []byte
		if pe, err := grabberkit.NewPEFile(data); err == nil && pe.IsDotNet() {
			if meta, err := grabberkit.CLIMetadata(pe); err == nil {
				if sh, ok := meta.Stream("#Strings"); ok {
					heap = sh
					region = string(sh)
				}
			}
		}
		if heap != nil && templateKeySlotOff < len(heap) {
			seg := heap[templateKeySlotOff:]
			if n := bytes.IndexByte(seg, 0); n >= 0 {
				seg = seg[:n]
			}
			if len(seg) >= 20 && keyCandRe.MatchString(string(seg)) {
				fields["rc4_key"] = string(seg)
				fields["rc4_key_state"] = "operator_key (RC4 key slot at the template #Strings heap offset, byte-replaced by the builder)"
			}
		}
		if fields["rc4_key"] == "" {
			segs := strings.Split(region, "\x00")
			pick := func(neighbor bool) string {
				for i, s := range segs {
					if len(s) < 20 || !keyCandRe.MatchString(s) || strings.HasPrefix(s, "Vulturi_") {
						continue
					}
					if !neighbor {
						return s
					}
					prev, next := "", ""
					if i > 0 {
						prev = segs[i-1]
					}
					if i+1 < len(segs) {
						next = segs[i+1]
					}
					if strings.HasPrefix(prev, "Vulturi_") || strings.HasPrefix(next, "Vulturi_") {
						return s
					}
				}
				return ""
			}
			if k := pick(true); k != "" {
				fields["rc4_key"] = k
				fields["rc4_key_state"] = "operator_key (non-Vulturi_ alnum literal flanked by Vulturi_ identifiers in #Strings)"
			} else if k := pick(false); k != "" {
				fields["rc4_key"] = k
				fields["rc4_key_state"] = "operator_key (heuristic: non-Vulturi_ alnum literal in the #Strings identifier region)"
			}
		}
	}
	if fields["rc4_key"] != "" {
		rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
			Scheme: "RC4 (custom S-box impl, identical both ends) — gate payload encryption",
			KeyHex: fmt.Sprintf("%x", fields["rc4_key"]),
			Notes:  "per-owner key from the panel SQLite 'encryption' table; template default slot byte-replaced by the builder",
		})
	}
	if len(grabberkit.FindWide(data, "fetch_options")) > 0 && len(grabberkit.FindWide(data, "send_report")) > 0 {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "gate_api",
			Detail: "gate functions fetch_options (RC4-encrypted SUCCESS:<apps>|<extensions>|<paths>|<maxsize>) + send_report (RC4-encrypted ZIP) via http://<panel>:5050/gate?username=<owner>",
		})
		if fields["gate_url"] == "" {
			fields["gate_url"] = "http://<panel>:5050/gate (AES-GCM-obfuscated in stub; recover at the network layer with the RC4 key)"
		}
	}
	if len(grabberkit.FindWide(data, "?username=")) > 0 {
		// owner username is one of the AES-GCM literals — documented
		fields["owner_username"] = "<AES-GCM-obfuscated>"
	}
	if len(grabberkit.FindWide(data, "https://discordapp.com/api/v6/users/@me")) > 0 {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "feature",
			Detail: "Discord token validation via old v6 API",
		})
	}
	if strings.Contains(string(data), "loliland") || len(grabberkit.FindWide(data, "loliland")) > 0 {
		rep.AddIoc("filezilla-template:Hostname: https://loliland.ru")
	}
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
