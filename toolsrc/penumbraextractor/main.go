// Penumbra family extractor for KillStealers.
//
// Implements the KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1]           = working sample path (extra kit flags optional,
//	                    may appear before or after the sample path)
//	stdout            = free-form progress lines ([penumbra] prefix) plus
//	                    the transcript-shaped human report
//	Penumbra_extractor_output.json written to the CWD (contract shape),
//	KSEXTRACT:JSONFILE:<path> marker announces the JSON artifact.
//
// Exit codes (KillStealers contract mapping of the kit's matrix):
//
//	default:  0 = ran to completion (family recognized or not, config
//	          recovered or not); 2 = usage / IO operational failure.
//	--strict: reproduces the original kit exit-code matrix:
//	          0 = config recovered, 1 = family recognized, no config,
//	          2 = usage/IO, 3 = not-Penumbra / parse failure.
//
// Detected component types (all static analysis, sample never executed):
//   - loader-packaged build   Penumbra.exe (loader strings + RCDATA
//     payload resource + 44-byte key handoff resource); the kit's
//     penumbraunbind carving is folded in as JSON artifact reporting
//     (the KillStealers contract forbids loose file writes)
//   - standalone loader        Penumbra.loader.exe
//   - final stealer payload    Penumbra.exe.payload (UMRBLCFG config with
//     embedded blob key) and carved/dumped payload blobs
//   - unbuilt payload template Penumbra.payload (sentinel, zeroed body)
//   - .NET ClickOnce host stub PenumbraHost.exe
//   - deployment chain files   .lnk / .vbs / .application / .manifest
//
// PROVENANCE (fresh re-derivation): the ZAI extractor kit shipped this
// family as compiled binaries only (penumbraextractor.exe/_linux,
// penumbraunbind.exe/_linux, ~2-2.4 MB each) with NO source code and NO
// samples. The format logic below was re-derived from the kit author's
// documentation (writeup.md, progress.md) and the captured run
// transcripts in Penumbra_Extractor_Work/ (usage text, CLI flags, human
// report shape, kit-style --json output, exit-code matrix). The original
// kit binaries are NOT redistributed by this toolkit; this directory is
// the re-derived source. The kit's own Go module was families/penumbra/
// (pe.go/cfg.go/chain.go/report.go per its method appendix) — the file
// split here mirrors that layout.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	version  = "1.0.0"
	toolName = "PenumbraExtractor"
	family   = "Penumbra"
)

// options carries the CLI state (kit flags may appear in any position).
type options struct {
	sample  string
	keyfile string
	keyHex  string
	jsonOut bool
	verbose bool
	strict  bool
}

func usage() {
	fmt.Fprintln(os.Stderr, "penumbraextractor — static config extractor for the Penumbra info stealer")
	fmt.Fprintln(os.Stderr, "Usage: penumbraextractor <sample> [--json] [--verbose] [--strict]")
	fmt.Fprintln(os.Stderr, "                                    [--keyfile <handoff.k>] [--key-hex <88 hex chars>]")
	fmt.Fprintln(os.Stderr, "Inputs: any file of the Penumbra bundle (loader-packaged exe, *.payload,")
	fmt.Fprintln(os.Stderr, "        PenumbraHost.exe, loader, .lnk, .vbs, .application, .manifest) or a")
	fmt.Fprintln(os.Stderr, "        carved/dumped blob containing a UMRBLCFG struct.")
	fmt.Fprintln(os.Stderr, "Flags may appear before or after the sample path.")
	fmt.Fprintln(os.Stderr, "Default exit (KillStealers contract): 0 = ran to completion, 2 = usage/IO.")
	fmt.Fprintln(os.Stderr, "--strict exit (original kit matrix):  0 config recovered | 1 family recognized,")
	fmt.Fprintln(os.Stderr, "                                       no config | 2 usage/IO | 3 not-Penumbra/parse failure")
}

// parseArgs implements the kit's reorderArgs behaviour: Go's flag package
// stops parsing at the first positional argument, but the kit accepts
// flags after the sample path, so argv is scanned manually.
func parseArgs(argv []string) (*options, bool) {
	opts := &options{}
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch a {
		case "--json":
			opts.jsonOut = true
		case "--verbose":
			opts.verbose = true
		case "--strict":
			opts.strict = true
		case "--keyfile":
			if i+1 >= len(argv) {
				fmt.Fprintln(os.Stderr, "error: --keyfile requires a value")
				return nil, false
			}
			i++
			opts.keyfile = argv[i]
		case "--key-hex":
			if i+1 >= len(argv) {
				fmt.Fprintln(os.Stderr, "error: --key-hex requires a value")
				return nil, false
			}
			i++
			opts.keyHex = argv[i]
		default:
			if opts.sample == "" {
				opts.sample = a
			} else {
				fmt.Fprintf(os.Stderr, "error: unexpected argument %q\n", a)
				return nil, false
			}
		}
	}
	if opts.sample == "" {
		return nil, false
	}
	return opts, true
}

func main() {
	opts, ok := parseArgs(os.Args[1:])
	if !ok {
		usage()
		os.Exit(2)
	}
	data, err := os.ReadFile(opts.sample)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[penumbra] cannot read %s: %v\n", opts.sample, err)
		os.Exit(2)
	}

	fmt.Printf("[penumbra] Penumbra config extractor v%s (static analysis only)\n", version)
	fmt.Printf("[penumbra] sample: %s (%d bytes)\n", opts.sample, len(data))

	res := analyze(opts.sample, data, opts)

	printHumanReport(res, opts)

	// ---- KillStealers contract JSON artifact ---------------------------
	outName := "Penumbra_extractor_output.json"
	blob := buildContractJSON(res)
	if err := os.WriteFile(outName, blob, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "[penumbra] cannot write %s: %v\n", outName, err)
		os.Exit(2)
	}
	abs, _ := filepath.Abs(outName)
	fmt.Printf("[penumbra] wrote %s (%d bytes)\n", outName, len(blob))
	fmt.Printf("KSEXTRACT:JSONFILE:%s\n", abs)

	// ---- kit-parity mode ------------------------------------------------
	if opts.jsonOut {
		fmt.Println(string(buildKitJSON(res)))
	}

	// ---- exit codes -----------------------------------------------------
	if opts.strict {
		switch {
		case res.config != nil:
			os.Exit(0) // config recovered
		case res.identified:
			os.Exit(1) // family recognized, no config
		default:
			os.Exit(3) // not-Penumbra / parse failure
		}
	}
	os.Exit(0) // contract: ran to completion
}

// ---------------------------------------------------------------------
// top-level analysis
// ---------------------------------------------------------------------

// analyze runs every detector over the sample bytes and assembles the
// result consumed by the human report and both JSON shapes.
func analyze(sample string, data []byte, opts *options) *result {
	sum := sha256.Sum256(data)
	res := &result{
		sample:     sample,
		size:       len(data),
		sha256:     hex.EncodeToString(sum[:]),
		warnings:   []string{},
		components: []component{},
		artifacts:  []artifact{},
	}

	// ---- LNK shell link --------------------------------------------------
	if lnk := parseLNK(data); lnk != nil {
		if lnkFamilyHit(lnk) {
			res.identified = true
			res.kind = "shell link"
			res.role = "shell link"
			res.roleLine2 = []string{
				"Target      : " + firstNonEmpty(lnk.relativePath, lnk.localBase),
				"LocalBase   : " + firstNonEmpty(lnk.localBase, joinPath(lnk.workDir, lnk.relativePath)),
				"WorkDir     : " + lnk.workDir,
				"no config recovered for this build",
			}
			res.components = append(res.components, component{
				Kind: "shell link", Detail: "target " + firstNonEmpty(lnk.localBase, lnk.relativePath) +
					", workdir " + lnk.workDir})
			if lnk.workDir != "" {
				res.iocsCampaign = append(res.iocsCampaign, "builder working dir (LNK): "+lnk.workDir)
			}
			return res
		}
		res.notes = "shell link parsed but no Penumbra target"
		return res
	}

	if isMZ(data) {
		analyzePE(res, data, opts)
	} else {
		analyzeNonPE(res, data, opts)
	}

	if !res.identified {
		res.kind = "unknown"
		res.role = ""
		res.notes = "no Penumbra structures recognized; not a Penumbra family sample (or an unsupported stage)"
	}
	return res
}

// analyzePE handles every PE-shaped input: loader, packaged exe, payload,
// template, host stub, or a PE dump carrying a config blob.
func analyzePE(res *result, data []byte, opts *options) {
	pi := parsePE(data)

	loaderStr := hasLoaderStrings(data)
	payloadStr := hasPayloadStrings(data)
	hostStr := hasHostStrings(data)

	if loaderStr {
		res.components = append(res.components, component{
			Kind:   "loader strings",
			Detail: "PENUMBRA_KEYFILE/PENUMBRA_AV_DONE env namespace + Pen%08x.exe / PenK%08x.k drop names"})
	}
	if payloadStr {
		res.components = append(res.components, component{
			Kind:   "payload strings",
			Detail: "PENUMBRA_SI_*/PENUMBRA_ANTIVM_* env readers + webhook/LoadSettings log strings"})
	}
	if hostStr {
		res.components = append(res.components, component{
			Kind:   "clickonce host strings",
			Detail: "PenumbraHost + BaseDirectory + ProcessStartInfo + wide \"Penumbra.exe\""})
	}

	// Embedded RCDATA payload + 44-byte key handoff resources (the shapes
	// penumbraunbind used to carve).
	var embed, keyres *resourceEntry
	if pi != nil {
		embed = findPayloadResource(pi, data)
		keyres = findKeyResource(pi)
		if embed != nil {
			psha := sha256.Sum256(data[embed.fileOffset : embed.fileOffset+embed.dataSize])
			embed.sha256 = hex.EncodeToString(psha[:])
			res.artifacts = append(res.artifacts, artifact{
				Type: "embedded_payload", Resource: embed.label(),
				Offset: int(embed.fileOffset), Size: int(embed.dataSize),
				SHA256:      hex.EncodeToString(psha[:]),
				Description: "carved-equivalent of the loader's %LOCALAPPDATA%\\Temp\\Pen%08x.exe drop (kit penumbraunbind: *_payload.bin)",
			})
		}
		if keyres != nil {
			ksha := sha256.Sum256(data[keyres.fileOffset : keyres.fileOffset+keyres.dataSize])
			keyres.sha256 = hex.EncodeToString(ksha[:])
			res.artifacts = append(res.artifacts, artifact{
				Type: "key_handoff", Resource: keyres.label(),
				Offset: int(keyres.fileOffset), Size: int(keyres.dataSize),
				SHA256:      hex.EncodeToString(ksha[:]),
				Description: "44-byte AES-256 key + GCM nonce; static equivalent of the %LOCALAPPDATA%\\Temp\\PenK%08x.k handoff (kit penumbraunbind: *_keyfile.bin)",
			})
		}
	}

	// ---- role resolution -------------------------------------------------
	switch {
	case loaderStr && embed != nil:
		res.identified = true
		res.kind = "loader-packaged exe"
		res.role = "loader-packaged build (Penumbra loader + embedded payload + key handoff)"
		res.roleLine2 = append(res.roleLine2,
			"Embedded    : RCDATA payload @ 0x"+fmtHex(uint64(embed.fileOffset))+
				" ("+itoa(int(embed.dataSize))+" bytes, MZ), sha256 "+truncSha(embed)+"\u2026",
			"Key handoff : "+keyHandoffLine(keyres)+
				" (44 bytes = AES-256 key + GCM nonce)",
			"Runtime     : UAC runas relaunch -> BIOS VM check -> AV real-time stop (best effort)",
			"              -> drops Pen%08x.exe + PenK%08x.k to %LOCALAPPDATA%\\Temp -> PENUMBRA_KEYFILE -> CreateProcess")
		res.iocsOther = append(res.iocsOther,
			"drop path: %LOCALAPPDATA%\\Temp\\Pen%08x.exe",
			"key handoff path: %LOCALAPPDATA%\\Temp\\PenK%08x.k",
			"env: PENUMBRA_KEYFILE (loader->payload key handoff)",
			"env: PENUMBRA_AV_DONE (AV-first already executed)",
			"guardrail: loud AV-stop skipped when VM/sandbox detected",
			"anti-VM inputs: HARDWARE\\DESCRIPTION\\System\\BIOS (SystemManufacturer/VendorName/SystemFamily/BaseBoardManufacturer)")
	case loaderStr:
		res.identified = true
		res.kind = "loader"
		res.role = "Penumbra loader (standalone — payload/key resources absent)"
		res.roleLine2 = append(res.roleLine2,
			"no config recovered for this build",
			"[penumbra] loader carries no UMRBLCFG config: the config lives in the final payload")
		res.iocsOther = append(res.iocsOther,
			"drop path: %LOCALAPPDATA%\\Temp\\Pen%08x.exe",
			"key handoff path: %LOCALAPPDATA%\\Temp\\PenK%08x.k",
			"env: PENUMBRA_KEYFILE", "env: PENUMBRA_AV_DONE")
	case hostStr:
		res.identified = true
		res.kind = "clickonce host stub"
		res.role = "ClickOnce host stub (.NET) — launches \"Penumbra.exe\" from BaseDirectory,"
		res.roleLine2 = append(res.roleLine2,
			"              hidden window, no console",
			"no config recovered for this build")
		res.iocsOther = append(res.iocsOther,
			"hidden launch: ProcessStartInfo{UseShellExecute, CreateNoWindow=true, WindowStyle=Hidden} of <BaseDirectory>\\Penumbra.exe")
	}

	// ---- UMRBLCFG config (payload / packaged / carved dump) --------------
	cfg := tryExtractConfig(res, data, pi, opts)
	if cfg != nil {
		res.config = cfg
		res.identified = true
	}

	// payload strings without an assigned role: plain standalone payload
	if payloadStr && res.kind == "" {
		res.identified = true
		if templateDetected(data, res.sentinelCandidates) {
			res.kind = "payload template"
			res.role = "Penumbra payload TEMPLATE (unbuilt — config slot zeroed)"
			res.roleLine2 = append(res.roleLine2, "no config recovered for this build — unbuilt builder template")
		} else {
			res.kind = "payload"
			res.role = "Penumbra payload (final stealer stage)"
			if res.config == nil {
				res.roleLine2 = append(res.roleLine2, "no config recovered for this build")
			}
		}
	}

	// config recovered from a blob inside a file with no other role: a
	// carved/dumped payload blob
	if res.config != nil && res.kind == "" {
		res.kind = "carved blob"
		res.role = "Penumbra payload (final stealer stage)"
	}

	// sentinel found but nothing else identified this PE: a carved dump
	if len(res.sentinelCandidates) > 0 && !res.identified {
		res.identified = true
		if templateDetected(data, res.sentinelCandidates) {
			res.kind = "carved blob"
			res.role = "Penumbra payload TEMPLATE (unbuilt — config slot zeroed)"
			res.roleLine2 = append(res.roleLine2, "no config recovered for this build — unbuilt builder template")
		} else {
			res.kind = "carved blob"
			res.role = "Penumbra payload (final stealer stage)"
			res.roleLine2 = append(res.roleLine2, "no config recovered for this build")
		}
	}
}

// analyzeNonPE handles VBS / XML / raw carved blobs.
func analyzeNonPE(res *result, data []byte, opts *options) {
	if isProbablyText(data) {
		if strings.Contains(string(data), "WScript.Shell") && containsFoldASCII(data, "Penumbra") {
			res.identified = true
			res.kind = "vbs launcher"
			res.role = "VBS launcher — WScript.Shell hidden launch of Penumbra.exe"
			res.roleLine2 = []string{"no config recovered for this build"}
			res.components = append(res.components, component{
				Kind: "vbs launcher", Detail: "WScript.Shell + hidden launch of Penumbra.exe"})
			return
		}
		if strings.Contains(string(data), "<deployment") && containsFoldASCII(data, "Penumbra") {
			res.identified = true
			res.kind = "clickonce deployment manifest"
			res.role = "ClickOnce deployment manifest (.application) — deploys PenumbraHost"
			entry := xmlEntry(data)
			res.roleLine2 = []string{"Entry       : " + entry, "no config recovered for this build"}
			res.components = append(res.components, component{
				Kind: "clickonce deployment manifest", Detail: "deployment XML naming " + entry})
			return
		}
		if (strings.Contains(string(data), "<entryPoint") || strings.Contains(string(data), "assemblyIdentity")) &&
			(containsFoldASCII(data, "PenumbraHost") || containsFoldASCII(data, "Penumbra")) {
			res.identified = true
			res.kind = "clickonce application manifest"
			res.role = "ClickOnce application manifest (.manifest) — entry point PenumbraHost.exe"
			entry := xmlEntry(data)
			res.roleLine2 = []string{"Entry       : " + entry, "no config recovered for this build"}
			res.components = append(res.components, component{
				Kind: "clickonce application manifest", Detail: "application XML entry point " + entry})
			return
		}
	}

	// raw carved/dumped blob carrying the config struct
	cfg := tryExtractConfig(res, data, nil, opts)
	if cfg != nil {
		res.config = cfg
		res.identified = true
		res.kind = "carved blob"
		res.role = "Penumbra payload (final stealer stage)"
	} else if len(res.sentinelCandidates) > 0 {
		res.identified = true
		if templateDetected(data, res.sentinelCandidates) {
			res.kind = "carved blob"
			res.role = "Penumbra payload TEMPLATE (unbuilt — config slot zeroed)"
			res.roleLine2 = append(res.roleLine2, "no config recovered for this build — unbuilt builder template")
		} else {
			res.kind = "carved blob"
			res.role = "Penumbra payload (final stealer stage)"
			res.roleLine2 = append(res.roleLine2, "no config recovered for this build")
		}
	}
}

// ---------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// joinPath joins Windows-style LNK paths (samples may be analysed on
// non-Windows hosts, so path/filepath is not applicable to the content).
func joinPath(dir, rel string) string {
	if dir == "" {
		return rel
	}
	if rel == "" {
		return dir
	}
	rel = strings.TrimPrefix(strings.TrimPrefix(rel, ".\\"), "./")
	if !strings.HasSuffix(dir, "\\") && !strings.HasSuffix(dir, "/") {
		dir += "\\"
	}
	return dir + rel
}

func itoa(n int) string { return fmt.Sprintf("%d", n) }

func fmtHex(v uint64) string { return fmt.Sprintf("%X", v) }

func truncSha(e *resourceEntry) string {
	return e.sha256[:16]
}

func keyHandoffLine(keyres *resourceEntry) string {
	if keyres == nil {
		return "none (template or old build) — payload relies on blob key"
	}
	return keyres.label() + " @ 0x" + fmtHex(uint64(keyres.fileOffset))
}

func isMZ(data []byte) bool {
	return len(data) >= 2 && data[0] == 'M' && data[1] == 'Z'
}

func isProbablyText(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	n := len(data)
	if n > 4096 {
		n = 4096
	}
	printable := 0
	for _, c := range data[:n] {
		if c == 0x09 || c == 0x0A || c == 0x0D || (c >= 0x20 && c < 0x7F) || c >= 0x80 {
			printable++
		}
	}
	return printable*10 >= n*9
}

func containsFoldASCII(data []byte, needle string) bool {
	return strings.Contains(strings.ToLower(string(data)), strings.ToLower(needle))
}

// xmlEntry pulls the first PenumbraHost-ish entry-file attribute out of a
// ClickOnce XML manifest.
func xmlEntry(data []byte) string {
	s := string(data)
	for _, pat := range []string{"PenumbraHost.exe", "Penumbra.exe", "PenumbraHost"} {
		if strings.Contains(s, pat) {
			return pat
		}
	}
	return ""
}
