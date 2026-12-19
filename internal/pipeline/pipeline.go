// Package pipeline implements the six-stage KillStealers triage flow
// described in the build specification:
//
//  1. PE triage (hashes, language, entropy, flags)
//  2. Detect-It-Easy second opinion (external diec)
//  3. Generic packer/obfuscation YARA detection
//  4. Conditional, layered unpacking via mapped external tools
//  5. Family YARA scoring
//  6. Family-specific extractor dispatch
//
// The pipeline never executes the sample. External tools are invoked
// through internal/proc with argument vectors, captured output and
// hard timeouts.
package pipeline

import (
        "crypto/md5"
        "crypto/sha1"
        "crypto/sha256"
        "encoding/hex"
        "fmt"
        "io"
        "os"
        "path/filepath"
        "sort"
        "strings"
        "time"

        "killstealers/internal/cliutil"
        "killstealers/internal/config"
        "killstealers/internal/pe"
        "killstealers/internal/proc"
        "killstealers/internal/report"
        "killstealers/internal/yara"
)

// Version is the tool version stamped into reports.
const Version = "0.5.0"

// Exit codes (documented in README; distinct values make CI usable).
const (
        ExitOK           = 0 // classified + extractor ran (or clean run)
        ExitError        = 1 // hard error: bad input, engine failure
        ExitUnclassified = 2 // pipeline completed, no family rule matched
        ExitTie          = 3 // family tie, no auto-pick (spec section 4, stage 5)
        ExitNoExtractor  = 4 // family matched but extractor binary missing
)

// executableExtensions trigger the rename-safety confirmation (spec 3).
var executableExtensions = map[string]bool{
        ".exe": true, ".scr": true, ".com": true, ".dll": true, ".cpl": true,
}

// Options configures one pipeline run. Functions are injectable so the
// integration tests can drive prompts without a terminal.
type Options struct {
        // Directories.
        RulesDir        string
        GenericRulesDir string
        ToolsDir        string
        ExtractorsDir   string
        ConfigDir       string

        // Behavior.
        Verbose        bool
        Yes            bool
        NoUnpack       bool
        DryRun         bool
        JSONOut        string
        TimeoutSec     int // 0 = per-stage defaults (DIE 30s, tools per config)
        MinScore       int // default 1
        MaxUnpackDepth int // default 3
        ForceFamily    string

        // Engine selection: "auto" (default), "libyara", "cli".
        YaraEngine string
        YaraBin    string
        DieBin     string

        // I/O injection (tests).
        Stdout   io.Writer
        Prompt   func(string) string
        Confirm  func(string) bool
        Interact func() bool
}

// Pipeline carries the state of one run.
type Pipeline struct {
        opts  Options
        out   *cliutil.Printer
        start time.Time

        engine    yara.Engine
        families  *config.Families
        unpackers config.Unpackers
        blocklist *config.CertBlocklist

        originalPath string
        workingPath  string
        tiedWinner   string

        report report.Report
        exit   int
}

// Run executes the whole pipeline on samplePath and returns an exit code.
func Run(opts Options, samplePath string) (int, error) {
        p := &Pipeline{opts: opts, start: time.Now()}
        w := opts.Stdout
        if w == nil {
                w = os.Stdout
        }
        p.out = cliutil.NewPrinter(w)
        p.report.ToolVersion = Version
        p.report.StartedUTC = p.start.UTC().Format(time.RFC3339)

        if p.opts.MinScore <= 0 {
                p.opts.MinScore = 1
        }
        if p.opts.MaxUnpackDepth <= 0 {
                p.opts.MaxUnpackDepth = 3
        }

        // Resolve config files.
        cfg := p.opts.ConfigDir
        if cfg == "" {
                cfg = "config"
        }
        var err error
        if p.families, err = config.LoadFamilies(filepath.Join(cfg, "families.json")); err != nil {
                return ExitError, err
        }
        if p.unpackers, err = config.LoadUnpackers(filepath.Join(cfg, "unpackers.json")); err != nil {
                return ExitError, err
        }
        if p.blocklist, err = config.LoadCertBlocklist(filepath.Join(cfg, "cert_blocklist.json")); err != nil {
                return ExitError, err
        }

        // Resolve the YARA engine once (auto -> libyara if compiled in, else cli).
        if err := p.initEngine(); err != nil {
                p.out.Warn("%s", err)
                return ExitError, err
        }

        // Input hygiene: symlinks, extension policy, PE validity.
        if p.exit, err = p.prepareInput(samplePath); err != nil || p.exit != 0 {
                return p.exit, err
        }

        p.originalPath = samplePath
        p.workingPath = samplePath
        p.report.InputPath = samplePath
        p.report.WorkingPath = samplePath

        // Stage 1.
        p.stage1Triage()

        // Stage 2.
        p.stage2DIE()

        // Stages 3+4 (the loop re-scans generic rules after each unpack step).
        p.stages3and4()

        // Stage 5 + 6.
        p.stages5and6()

        p.finish()
        return p.exit, nil
}

// ------------------------------------------------------------------
// Input preparation
// ------------------------------------------------------------------

func (p *Pipeline) prepareInput(samplePath string) (int, error) {
        // Resolve symlinks / junctions to the real path and re-validate.
        real, err := filepath.EvalSymlinks(samplePath)
        if err != nil {
                p.out.Warn("cannot resolve input path: %s", err)
                return ExitError, err
        }
        samplePath = real

        st, err := os.Stat(samplePath)
        if err != nil {
                p.out.Warn("cannot stat input: %s", err)
                return ExitError, err
        }
        if st.IsDir() {
                p.out.Warn("input is a directory; KillStealers processes one file at a time")
                return ExitError, fmt.Errorf("directory input: %s", samplePath)
        }
        if st.Size() == 0 {
                p.out.Warn("input file is empty")
                return ExitError, fmt.Errorf("empty file: %s", samplePath)
        }

        // Extension policy.
        ext := strings.ToLower(filepath.Ext(samplePath))
        if executableExtensions[ext] {
                p.out.Verbatim(fmt.Sprintf("[!] Warning: input has an executable extension (%s).\n"+
                        "    Rename to .bin for safety before handling this file outside KillStealers.\n"+
                        "    Continuing analysis (read-only; the sample itself will not be executed)...", ext))
                if p.opts.Confirm != nil {
                        if !p.opts.Confirm(fmt.Sprintf("Analyze %s anyway?", filepath.Base(samplePath))) {
                                p.out.Warn("aborted by operator; rename the file to .bin and re-run")
                                return ExitError, fmt.Errorf("operator declined .%s confirmation", ext)
                        }
                }
        }

        // PE validation (fail fast, spec section 7).
        data, err := os.ReadFile(samplePath)
        if err != nil {
                p.out.Warn("cannot read input: %s", err)
                return ExitError, err
        }
        if _, err := pe.Parse(data); err != nil {
                p.out.Warn("input is not a valid PE file: %s", err)
                p.out.Info("KillStealers only processes PE executables; aborting before any later stage")
                return ExitError, err
        }
        return 0, nil
}

// ------------------------------------------------------------------
// Stage 1 — PE triage
// ------------------------------------------------------------------

func (p *Pipeline) stage1Triage() {
        data, err := os.ReadFile(p.workingPath)
        if err != nil {
                p.out.Warn("re-read of working sample failed: %s", err)
                p.exit = ExitError
                return
        }
        f, err := pe.Parse(data)
        if err != nil {
                p.out.Warn("working sample is no longer a valid PE: %s", err)
                p.exit = ExitError
                return
        }
        tri := f.Analyze()

        // Hashes: md5, sha1, sha256, imphash (all four; sha256+imphash shown
        // by default per the spec).
        m5 := md5.Sum(data)
        s1 := sha1.Sum(data)
        s256 := sha256.Sum256(data)
        imp := f.ImpHash()
        tri.Hashes = pe.Hashes{
                MD5:     hex.EncodeToString(m5[:]),
                SHA1:    hex.EncodeToString(s1[:]),
                SHA256:  hex.EncodeToString(s256[:]),
                ImpHash: imp,
        }
        p.report.Hashes = report.Hashes(tri.Hashes)

        p.report.Language = report.LanguageInfo(tri.Language)
        p.report.Entropy = report.EntropyInfo{File: tri.FileEntropy}
        for _, se := range tri.SectionEntropy {
                p.report.Entropy.Sections = append(p.report.Entropy.Sections, report.SectionEntropy(se))
        }
        p.report.Flags = tri.Flags
        p.report.Cert = report.CertInfo{
                Signed:     f.Cert.Present,
                Thumbprint: f.Cert.Thumbprint,
                Serial:     f.Cert.Serial,
        }

        // Certificate blocklist enrichment.
        flags := tri.Flags
        if f.Cert.Present {
                if name, hit := f.CheckCertBlocklist(certBlocklistFrom(p.blocklist)); hit {
                        flags = append(flags, "CERT-BLOCKLIST")
                        p.report.Cert.BlocklistHit = name
                }
        }

        p.out.Section("-- File PE Triage --")
        p.out.KV("Hash", tri.Hashes.SHA256)
        p.out.KV("Imphash", imp)
        if p.opts.Verbose {
                p.out.KV("MD5", tri.Hashes.MD5)
                p.out.KV("SHA1", tri.Hashes.SHA1)
        }
        p.out.KV("Language", fmt.Sprintf("%s (%s: %s)", tri.Language.Name, tri.Language.Confidence, tri.Language.Detail))
        p.out.KV("Entropy", fmt.Sprintf("%.2f", tri.FileEntropy))
        if p.opts.Verbose {
                for _, se := range tri.SectionEntropy {
                        p.out.Linef("  %-12s  %.2f%s", se.Name, se.Entropy, entropyNote(se.Entropy))
                }
        }
        p.out.KV("Flags", strings.Join(flags, " "))
        if p.report.Cert.BlocklistHit != "" {
                p.out.KV("Cert", fmt.Sprintf("BLOCKLIST: %s", p.report.Cert.BlocklistHit))
        }
        p.out.RawDivider()
}

func entropyNote(e float64) string {
        if e > 7.2 {
                return "  (high - likely packed/encrypted/compressed)"
        }
        return ""
}

func certBlocklistFrom(b *config.CertBlocklist) *pe.CertBlocklist {
        if b == nil {
                return nil
        }
        out := &pe.CertBlocklist{Thumbprints: map[string]string{}, Serials: map[string]string{}}
        for k, v := range b.Thumbprints {
                out.Thumbprints[strings.ToLower(k)] = v.Name
        }
        for k, v := range b.Serials {
                out.Serials[strings.ToLower(k)] = v.Name
        }
        return out
}

// ------------------------------------------------------------------
// Shared helpers
// ------------------------------------------------------------------

func (p *Pipeline) ruleFiles(dir, note string) []yara.RuleFile {
        st, err := os.Stat(dir)
        if err != nil || !st.IsDir() {
                p.out.Warn("%s directory %q not found - %s will be skipped", note, dir, note)
                return nil
        }
        entries, err := os.ReadDir(dir)
        if err != nil {
                p.out.Warn("cannot list %s directory: %s", note, err)
                return nil
        }
        var out []yara.RuleFile
        for _, e := range entries {
                n := e.Name()
                if e.IsDir() || (!strings.HasSuffix(n, ".yar") && !strings.HasSuffix(n, ".yara")) {
                        continue
                }
                out = append(out, yara.RuleFile{Path: filepath.Join(dir, n)})
        }
        if len(out) == 0 {
                p.out.Warn("%s: no rule files in %q - %s stage degraded", note, dir, note)
        }
        sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
        return out
}

func (p *Pipeline) timeout(defaultSec int) int {
        if p.opts.TimeoutSec > 0 {
                return p.opts.TimeoutSec
        }
        return defaultSec
}

// scanAll runs the engine over every rule file, printing nothing.
func (p *Pipeline) scanAll(target string, files []yara.RuleFile) []yara.ScanResult {
        var results []yara.ScanResult
        for _, rf := range files {
                results = append(results, p.engine.ScanFile(target, rf))
        }
        return results
}

// genericMatchNames extracts rule names in scan order.
func genericMatchNames(results []yara.ScanResult) []string {
        var names []string
        for _, r := range results {
                if r.CompileError != "" || r.ScanError != "" {
                        continue
                }
                for _, m := range r.Matches {
                        names = append(names, m.Rule)
                }
        }
        return names
}

func (p *Pipeline) finish() {
        p.report.FinishedUTC = time.Now().UTC().Format(time.RFC3339)
        if p.opts.JSONOut != "" {
                if err := writeJSON(p.opts.JSONOut, &p.report); err != nil {
                        p.out.Warn("could not write JSON report: %s", err)
                } else {
                        p.out.Info("JSON report written to %s", p.opts.JSONOut)
                }
        }
}

// LibYaraAvailable reports whether this binary embeds the in-process
// libyara engine (build tag libyara). Used by the doctor subcommand.
func LibYaraAvailable() bool {
        _, err := newLibEngine()
        return err == nil
}

// initEngine resolves the YARA engine for this run.
func (p *Pipeline) initEngine() error {
        mode := strings.ToLower(p.opts.YaraEngine)
        if mode == "" {
                mode = "auto"
        }
        switch mode {
        case "libyara":
                eng, err := newLibEngine()
                if err != nil {
                        return fmt.Errorf("libyara engine unavailable: %w (build with -tags libyara)", err)
                }
                p.engine = eng
        case "cli":
                eng, err := yara.DiscoverCLI(p.opts.YaraBin, p.opts.ToolsDir)
                if err != nil {
                        return err
                }
                p.engine = eng
        case "auto":
                if eng, err := newLibEngine(); err == nil {
                        p.engine = eng
                } else {
                        eng, err := yara.DiscoverCLI(p.opts.YaraBin, p.opts.ToolsDir)
                        if err != nil {
                                return fmt.Errorf("no YARA engine available: %v", err)
                        }
                        p.engine = eng
                }
        default:
                return fmt.Errorf("unknown --yara-engine %q (want auto|libyara|cli)", mode)
        }
        p.out.Info("YARA engine: %s", p.engine.Name())
        return nil
}

// ------------------------------------------------------------------
// Stage 5 family resolution helpers
// ------------------------------------------------------------------

// suiteResolver returns the per-suite mapping with the documented
// fallback chain: families.json entry -> meta.family (sanitized) ->
// rule file base name (sanitized).
func (p *Pipeline) suiteResolver(ruleFile string, m yara.Match) yara.SuiteResolution {
        if s, ok := p.families.Lookup(ruleFile); ok {
                return yara.SuiteResolution{Family: s.Family, Extractor: s.Extractor}
        }
        if mf := m.MetaString("family"); mf != "" {
                fam := yara.SanitizeFamilyName(mf)
                if p.opts.Verbose {
                        p.out.Info("suite %s: no families.json entry, using meta.family %q", ruleFile, fam)
                }
                return yara.SuiteResolution{Family: fam, Extractor: fam}
        }
        base := yara.SanitizeFamilyName(strings.TrimSuffix(ruleFile, filepath.Ext(ruleFile)))
        return yara.SuiteResolution{Family: base, Extractor: base}
}

// proc is re-exported for the stages file.
var _ = proc.Exists
