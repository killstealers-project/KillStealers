// GremlinStealerExtractor — KillStealers family extractor for Gremlin
// Stealer (Mars Stealer crack-era lineage by @LLCPPC_REVERSE; native PE32
// FASM-style dialog builder + PHP gate/panel i.php; generated stub
// Gremlin_build.exe.llcppc masquerading as
// CefSharp.BrowsersSubprocess.exe).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [GremlinStealer] progress
//	lines; GremlinStealer_extractor_output.json written to the CWD and
//	announced with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to
//	completion (even when the sample is not this family); non-zero only
//	for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/gremlin-stealer):
// the operator config is a single GATE URL entered into the builder dialog
// ("Address to the gate (ex.: http://127.0.0.1/i.php): " @0x47092, wide)
// and patched into the embedded Mars-lineage stub template (fixed-offset
// patching; Mars uses stub offsets gate=0x15790/host=0x15740/key=0x17A26
// — Gremlin's exact offsets sit inside the ~68KB packed template blob
// 0x2a200-0x3b200, not recoverable without unpacking). The stub exfils a
// multipart POST field 'file' to the gate i.php which stores uploads/ and
// logs request_log.txt; the panel's operator config is the USERNAME /
// PASSWORD consts in i.php (default admin/admin). No crypto is
// byte-verifiable (template blob packed, unresolved — honest status per
// the analysis).
//
// Identification: weight-3 wide anchors in the builder (dialog title
// "GREMLIN STEALER | BUILDER (@LLCPPC_REVERSE)", button "GENERATE BUILD
// GREMLIN STEALER", gate prompt "Address to the gate"); the stub leg uses
// the LLCPPC section names + CefSharp.BrowsersSubprocess/"LLC 'Windows'"
// version-info masquerade + a gate URL ending in /i.php (the Gremlin
// exfil signature — LLCPPC/CefSharp alone are Mars-lineage-shared and
// never identify on their own, per the anchors.json weights).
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
	familyLabel = "GremlinStealer"
)

type anchor struct {
	val    string
	weight int
	wide   bool
}

// Family anchors (work/analysis/gremlin-stealer/anchors.json). Wide anchors
// live as UTF-16LE dialog strings in the builder; the same texts appear as
// ASCII in kit-side files (manual.txt quotes the dialog). The LLCPPC
// section name and the CefSharp masquerade are weight-1 lineage markers
// (shared with the Mars cracked-build corpus) and never identify alone.
var anchors = []anchor{
	{"GREMLIN STEALER | BUILDER (@LLCPPC_REVERSE)", 3, true},
	{"GENERATE BUILD GREMLIN STEALER", 3, true},
	{"Address to the gate", 3, true},
	{"Gremlin (LLCPPC)", 2, false}, // i.php panel <title>
	{"Gremlin Access", 2, false},   // i.php auth page title
	{"Gremlin_build.exe.llcppc", 2, false},
	{"request_log.txt", 1, false},
	{"LLCPPC", 1, false},                      // section names (Mars-lineage)
	{"CefSharp.BrowsersSubprocess", 1, false}, // masquerade (FP vs legit CefSharp)
	{"LLC 'Windows'", 1, false},
}

var (
	gateURLRe  = regexp.MustCompile(`https?://[!-~]+/i\.php`)
	exampleURL = "http://127.0.0.1/i.php"
	// i.php operator creds consts
	phpUserRe = regexp.MustCompile(`(?m)^\s*const\s+USERNAME\s*=\s*'([^']*)'`)
	phpPassRe = regexp.MustCompile(`(?m)^\s*const\s+PASSWORD\s*=\s*'([^']*)'`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[GremlinStealer] usage: gremlinstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[GremlinStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[GremlinStealer] analyzing %s (%d bytes)\n", path, len(data))

	text := string(data)
	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		pe, err := grabberkit.NewPEFile(data)
		if err != nil {
			fmt.Printf("[GremlinStealer] %v\n", err)
			return rep.EmitChecked()
		}
		// Builder leg: weight-3 wide dialog anchors.
		wide := grabberkit.WideStrings(data, 8)
		ascii := grabberkit.ASCIIStrings(data, 6)
		cands := append(append([]string{}, wide...), ascii...)
		score, hits, w3 := scoreAnchors(cands)
		if w3 > 0 {
			return handleBuilder(pe, rep, text, wide, score, hits)
		}
		// Stub leg: LLCPPC sections + CefSharp masquerade + /i.php gate URL.
		llcppc := 0
		for _, s := range pe.Sections {
			if strings.HasPrefix(s.Name, "LLCPPC") {
				llcppc++
			}
		}
		hasCef := strings.Contains(text, "CefSharp.BrowsersSubprocess") || containsStr(wide, "CefSharp.BrowsersSubprocess")
		hasLLCWin := strings.Contains(text, "LLC 'Windows'") || containsStr(wide, "LLC 'Windows'")
		gate := gateURLRe.FindString(text)
		if llcppc > 0 && hasCef && hasLLCWin && gate != "" {
			return handleStub(rep, gate)
		}
		fmt.Println("[GremlinStealer] PE without Gremlin wide anchors or the LLCPPC+CefSharp+i.php stub signature; not this family")
		return rep.EmitChecked()
	}

	// Source-side artifacts (i.php / manual.txt).
	score, hits, w3 := scoreAnchors([]string{text})
	w2 := 0
	for _, a := range anchors {
		if a.weight == 2 && containsStr(hits, a.val) {
			w2++
		}
	}
	if w3 == 0 && w2 < 2 {
		fmt.Println("[GremlinStealer] no Gremlin Stealer anchors (need w3 or 2x w2); not this family")
		return rep.EmitChecked()
	}
	return handleSource(rep, text, score, hits)
}

func scoreAnchors(cands []string) (int, []string, int) {
	score := 0
	w3 := 0
	var hits []string
	seen := map[string]bool{}
	for _, a := range anchors {
		for _, c := range cands {
			if strings.Contains(c, a.val) && !seen[a.val] {
				seen[a.val] = true
				hits = append(hits, a.val)
				score += a.weight
				if a.weight == 3 {
					w3++
				}
				break
			}
		}
	}
	return score, hits, w3
}

// handleBuilder reports the shipped Gremlin_Builder.exe.
func handleBuilder(pe *grabberkit.PEFile, rep *grabberkit.Report, text string, wide []string, score int, hits []string) error {
	rep.Identified = true
	fmt.Printf("[GremlinStealer] identified builder via %s (score %d)\n", strings.Join(hits, ","), score)
	rep.Variant = "builder"
	rep.Components = append(rep.Components,
		grabberkit.Comp{
			Type:   "builder",
			Detail: fmt.Sprintf("native PE32 i386 dialog builder (FASM-style, %d sections, minimal kernel32/user32 imports)", len(pe.Sections)),
		},
		grabberkit.Comp{
			Type:   "stub-template",
			Detail: "packed Mars-lineage stub template blob (~68KB high-entropy, not zlib; .NET ResourceReader string present) patched with the gate URL at build",
		})
	llcppc := 0
	for _, s := range pe.Sections {
		if strings.HasPrefix(s.Name, "LLCPPC") {
			llcppc++
		}
	}
	if llcppc > 0 {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "lineage",
			Detail: fmt.Sprintf("%d PE sections named LLCPPC (@LLCPPC_REVERSE Mars-crack lineage)", llcppc),
		})
	}
	if strings.Contains(text, "CefSharp.BrowsersSubprocess") || containsStr(wide, "CefSharp.BrowsersSubprocess") {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "masquerade",
			Detail: "CefSharp.BrowsersSubprocess 1.0.1.2 / \"LLC 'Windows'\" version-info template (generated stub masquerades as the CefSharp helper)",
		})
	}

	fields := map[string]string{
		"gate_url": exampleURL + " (dialog example placeholder; operator supplies the live gate URL at build)",
	}
	// The full prompt carries the example URL; surface the wide prompt text.
	for _, w := range wide {
		if strings.HasPrefix(w, "Address to the gate") {
			fields["gate_prompt"] = w
		}
	}
	rep.Config["fields"] = fields
	rep.ConfigNotes = "builder-side config vector: the dialog's 'Address to the gate' URL is patched into the packed stub template (Mars-lineage fixed-offset patching); no shipped stub in corpus — the stub leg keys on LLCPPC sections + CefSharp masquerade + a gate URL ending /i.php"
	fmt.Printf("[GremlinStealer] identified=true variant=%s fields=%d\n", rep.Variant, len(fields))
	return rep.EmitChecked()
}

// handleStub reports a generated Gremlin_build.exe.llcppc stub.
func handleStub(rep *grabberkit.Report, gate string) error {
	rep.Identified = true
	fmt.Printf("[GremlinStealer] identified stub via LLCPPC sections + CefSharp masquerade + gate URL %s\n", gate)
	rep.Variant = "built_sample"
	rep.Components = append(rep.Components,
		grabberkit.Comp{
			Type:   "stub",
			Detail: "Gremlin_build.exe.llcppc (Mars-lineage stub masquerading as CefSharp.BrowsersSubprocess.exe; LLCPPC sections)",
		},
		grabberkit.Comp{
			Type:   "exfil-channel",
			Detail: "multipart POST file field 'file' -> gate i.php (uploads/ + request_log.txt on the panel side)",
		})
	fields := map[string]string{
		"gate_url": gate,
	}
	rep.Config["fields"] = fields
	rep.AddIoc(gate)
	rep.ConfigNotes = "gate URL recovered as the /i.php literal (the Mars-lineage patch offsets sit inside the packed template; heuristic scan per analysis)"
	fmt.Printf("[GremlinStealer] identified=true variant=%s fields=1 iocs=1\n", rep.Variant)
	return rep.EmitChecked()
}

// handleSource reports kit-side artifacts (i.php gate/panel, manual.txt).
func handleSource(rep *grabberkit.Report, text string, score int, hits []string) error {
	rep.Identified = true
	fmt.Printf("[GremlinStealer] identified source artifact via %s (score %d)\n", strings.Join(hits, ","), score)
	fields := map[string]string{}
	switch {
	case phpUserRe.MatchString(text) || strings.Contains(text, "request_log.txt"):
		// i.php gate/panel.
		rep.Variant = "gate_panel"
		if m := phpUserRe.FindStringSubmatch(text); m != nil {
			fields["panel_username"] = m[1]
		}
		if m := phpPassRe.FindStringSubmatch(text); m != nil {
			fields["panel_password"] = m[1]
		}
		if fields["panel_username"] == "admin" && fields["panel_password"] == "admin" {
			fields["panel_credentials"] = "admin/admin (shipped defaults; manual instructs operators to change)"
		}
		telltale := 0
		for _, t := range []string{"request_log.txt", "upload_errors.txt", "uploads/"} {
			if strings.Contains(text, t) {
				telltale++
			}
		}
		if telltale > 0 {
			rep.Components = append(rep.Components, grabberkit.Comp{
				Type:   "gate",
				Detail: fmt.Sprintf("i.php exfil gate: multipart POST field 'file', %d server telltales (request_log.txt/upload_errors.txt/uploads/)", telltale),
			})
		}
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "panel",
			Detail: "PHP gate/panel 'Gremlin (LLCPPC)' (Europe/Moscow tz; USERNAME/PASSWORD consts)",
		})
		rep.ConfigNotes = "gate/panel artifact: operator config = USERNAME/PASSWORD consts; stub exfil = multipart POST 'file' field"
	case strings.Contains(text, "Gremlin_build.exe.llcppc"):
		rep.Variant = "manual"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "manual",
			Detail: "build manual: change i.php password, upload gate, run Gremlin_Builder.exe, output Gremlin_build.exe.llcppc",
		})
		fields["generated_stub_name"] = "Gremlin_build.exe.llcppc"
		rep.ConfigNotes = "kit manual (config vector documented: gate URL -> builder -> patched stub)"
	default:
		rep.Variant = "kit-artifact"
		rep.ConfigNotes = "family artifact without operator config (identification-only)"
	}
	rep.Config["fields"] = fields
	fmt.Printf("[GremlinStealer] identified=true variant=%s fields=%d\n", rep.Variant, len(fields))
	return rep.EmitChecked()
}

func containsStr(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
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
