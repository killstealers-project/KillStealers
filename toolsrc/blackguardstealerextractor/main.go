// BlackGuardExtractor — KillStealers family extractor for the BlackGuard
// Stealer v3.0 kit (builder "StringHuing", embedded stub assembly
// "BrusnikaSHOP", native VikaRT/Protect runtimes, PHP+MySQL panel).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [BlackGuard] progress lines;
//	BlackGuard_extractor_output.json written to the CWD and announced
//	with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even
//	when the sample is not this family); non-zero only for operational
//	failures.
//
// Config storage (from work/analysis/blackguard-stealer): the shipped
// victim stub keeps its single operator value — the gate URL — as a
// plaintext UTF-16 literal in the .NET #US heap (template default
// "http://h163153.srv12.test-hf.su/"; the builder asks for the operator
// domain and patches the stub, wrapped by VikaRT which leaves a ".vika0"
// section). The gate is concatenated with the fixed report endpoint
//
//	files/upgrade.php?user={0}&hwid={1}&antivirus={2}&os={3}&passCount=...
//
// and the log ZIP is POSTed there. The same markers sit as raw wide bytes
// inside the builder's embedded stub resource, so both #US and whole-file
// wide scans are used. No statically recoverable crypto for the config
// (stub strings are base64-obfuscated; the second-stage resource is
// DPAPI/BCrypt machine-bound). Static analysis only; never executed.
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
	familyLabel = "BlackGuard"
)

// Family-specific markers (anchors, corpus FP-clean).
const (
	markBanner  = "BlackGuard_v3.0"         // stub log banner (wide)
	markGateEP  = "files/upgrade.php?user=" // stub report endpoint (wide)
	markStubNS  = "BrusnikaSHOP"            // stub #Strings namespace (ascii)
	markBuildr  = "StringHuing"             // builder assembly (ascii)
	markObf     = "bregloiuy"               // obfuscated identifier cluster (ascii)
	markVika    = "VikaRT32.dll"            // native protector (wide in builder #US)
	secVika     = ".vika0"                  // VikaRT-protected build section
	defaultGate = "http://h163153.srv12.test-hf.su/"
)

// gate literal shape: scheme://host/ — a single trailing slash, no format
// placeholders, no path (the endpoint path is concatenated in code).
var gateRe = regexp.MustCompile(`^https?://[A-Za-z0-9.\-_]+/?$`)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[BlackGuard] usage: blackguardstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[BlackGuard] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[BlackGuard] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[BlackGuard] not a PE file; nothing to do")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[BlackGuard] %v\n", err)
		return rep.EmitChecked()
	}

	hasWide := func(sub string) bool { return len(grabberkit.FindWide(data, sub)) > 0 }
	hasASCII := func(sub string) bool { return strings.Contains(string(data), sub) }
	hasSection := func(name string) bool {
		for _, s := range pe.Sections {
			if s.Name == name {
				return true
			}
		}
		return false
	}

	// Identification gate: family-specific markers only.
	stubM := hasWide(markBanner) || hasWide(markGateEP) || hasASCII(markStubNS) ||
		(hasASCII(markObf) && hasASCII(markStubNS))
	buildrM := hasASCII(markBuildr) || hasWide(markVika) ||
		hasWide("Enter domain example(https://Lamp-Ret.club/):")
	vikaSec := hasSection(secVika)
	if !stubM && !buildrM && !vikaSec {
		fmt.Println("[BlackGuard] no BlackGuard markers (BlackGuard_v3.0 / files/upgrade.php / BrusnikaSHOP / StringHuing / .vika0); not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true

	// Variant: .vika0-wrapped builds encrypt the .NET body — low confidence.
	if vikaSec && !pe.IsDotNet() {
		rep.Variant = "protected_build"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "stub", Detail: "VikaRT-protected BlackGuard build (.vika0 section; .NET body encrypted — config not statically recoverable)"})
		rep.ConfigNotes = "VikaRT-wrapped build: gate URL is inside the encrypted body; only the .vika0 packer signature identifies it"
		fmt.Println("[BlackGuard] VikaRT-protected build (.vika0 section): low-confidence identification, config encrypted")
		return rep.EmitChecked()
	}
	if !pe.IsDotNet() {
		fmt.Println("[BlackGuard] not a .NET assembly and no .vika0 packer layer; markers absent")
		rep.Identified = false
		return rep.EmitChecked()
	}

	// Harvest the #US heap of the sample itself (standalone stub) — the
	// embedded-stub markers inside the builder are raw wide bytes.
	var usStrs []grabberkit.USString
	if meta, err := grabberkit.CLIMetadata(pe); err == nil {
		if us, ok := meta.Stream("#US"); ok {
			usStrs = grabberkit.DualWalkUS(us)
		}
	}
	gate := ""
	for _, s := range usStrs {
		if gate == "" && gateRe.MatchString(s.Text) && !strings.ContainsAny(s.Text, "{}") &&
			s.Text != "https://" && s.Text != "http://" {
			gate = s.Text
		}
	}
	// whole-file wide scan (builder's embedded stub / #US-unreachable
	// cases): anchor on each wide "http(s)://" occurrence and read the
	// following strictly-ASCII wide chars (WideStrings runs would swallow
	// the heap's flag/prefix bytes as >0xa0 runes and break the anchors).
	if gate == "" {
		for _, off := range append(grabberkit.FindWide(data, "http://"), grabberkit.FindWide(data, "https://")...) {
			if w := wideASCIIAt(data, off, 200); gateRe.MatchString(w) &&
				!strings.ContainsAny(w, "{}") && hasWide(markGateEP) {
				gate = w
				break
			}
		}
	}
	fmt.Printf("[BlackGuard] #US strings=%d gate=%q\n", len(usStrs), gate)

	fields := map[string]string{}
	if buildrM {
		rep.Variant = "builder"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "builder", Detail: "StringHuing builder console (asks 'Enter domain example(https://Lamp-Ret.club/):', patches embedded stub resource, wraps with Protect/VikaRT)"})
	} else {
		rep.Variant = "stub"
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "stub", Detail: "BrusnikaSHOP stub (gate + files/upgrade.php?user= report endpoint, multipart log upload)"})
	}
	if hasWide(markBanner) {
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "marker", Detail: "log banner " + markBanner})
	}
	if hasWide(markVika) || hasWide("Protect32.dll") || hasWide("Protect64.dll") {
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "protector",
			Detail: "native protect runtimes Protect32/64.dll + VikaRT32/64.dll (.vika0 section on wrapped builds)"})
	}
	if i := strings.Index(string(data), "https://lamp-ret.club/"); i >= 0 || hasWide("lamp-ret.club") {
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "leak_forum",
			Detail: "kit leak thread https://lamp-ret.club/r/blackguard-stealer-analiz-sliv-paneli-anpak.116/"})
	}
	if hasASCII(markStubNS) {
		rep.Components = append(rep.Components, grabberkit.Comp{Type: "attribution", Detail: "BrusnikaSHOP namespace cluster (bregloiuy/Garavouy/Lysakipuy renamer output)"})
	}

	if gate != "" {
		fields["gate_url"] = gate
		rep.AddIoc(gate)
		if gate == defaultGate {
			fields["gate_note"] = "template default gate (kit author infra, test-hf.su hosting)"
			rep.ConfigNotes = "template stub: gate slot holds the kit default domain; a built sample carries the operator domain in the same slot"
		} else {
			rep.ConfigNotes = "gate URL recovered from the #US/wide literal; concatenated with files/upgrade.php?user=... for exfil"
		}
	} else {
		rep.ConfigNotes = "no gate-shaped literal recovered (gate regex ^https?://host/$ with the files/upgrade.php?user= marker co-present)"
	}
	rep.Config["fields"] = fields
	fmt.Printf("[BlackGuard] identified=true variant=%s gate=%q\n", rep.Variant, gate)
	return rep.EmitChecked()
}

// wideASCIIAt reads a strictly-ASCII wide (UTF-16LE) string starting at
// the given file offset, up to max chars, stopping at the first
// non-printable rune (heap length/flag bytes break the run cleanly).
func wideASCIIAt(data []byte, off, max int) string {
	var sb strings.Builder
	for i := off; i+1 < len(data) && sb.Len() < max; i += 2 {
		r := rune(int16(uint16(data[i]) | uint16(data[i+1])<<8))
		if r < 0x20 || r > 0x7e {
			break
		}
		sb.WriteRune(r)
	}
	return sb.String()
}
