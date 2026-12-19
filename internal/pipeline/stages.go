package pipeline

import (
        "crypto/sha256"
        "encoding/hex"
        "encoding/json"
        "fmt"
        "os"
        "path/filepath"
        "runtime"
        "sort"
        "strconv"
        "strings"
        "time"

        "killstealers/internal/proc"
        "killstealers/internal/report"
        "killstealers/internal/yara"
)

// ------------------------------------------------------------------
// Stage 2 — Detect-It-Easy
// ------------------------------------------------------------------

func (p *Pipeline) stage2DIE() {
        p.out.Section("Detect-It-Easy Output :")

        bin := p.opts.DieBin
        if bin == "" {
                bin = "diec"
        }
        path, ok := proc.LookPath(bin, p.opts.ToolsDir)
        if !ok {
                note := "[DIE: unavailable - diec not found in tools dir or PATH]"
                p.out.Verbatim(note)
                p.report.DIE = report.DIEInfo{Available: false, Note: note}
                return
        }

        timeout := time.Duration(p.timeout(30)) * time.Second
        // Prefer JSON mode (-j) when the installed DIE supports it; fall back
        // to the plain text output otherwise.
        r := proc.Run(path, []string{"-j", p.workingPath}, proc.Options{Timeout: timeout})
        if r.ExitCode != 0 && r.Stdout == "" &&
                (strings.Contains(strings.ToLower(r.Stderr), "unknown option") ||
                        strings.Contains(strings.ToLower(r.Stderr), "invalid option") ||
                        strings.Contains(strings.ToLower(r.Stderr), "usage")) {
                r = proc.Run(path, []string{p.workingPath}, proc.Options{Timeout: timeout})
        }

        switch {
        case r.TimedOut:
                note := fmt.Sprintf("[DIE: timed out after %s]", timeout)
                p.out.Verbatim(note)
                p.report.DIE = report.DIEInfo{Available: true, Note: note}
        case r.ExitCode != 0 && strings.TrimSpace(r.Stdout) == "":
                note := fmt.Sprintf("[DIE: failed - %s]", firstLine(r.Stderr))
                p.out.Verbatim(note)
                p.report.DIE = report.DIEInfo{Available: true, Note: note, Raw: r.Stderr}
        default:
                p.out.Verbatim(strings.TrimRight(r.Stdout, "\n"))
                p.report.DIE = report.DIEInfo{Available: true, Raw: r.Stdout}
        }
        p.out.RawDivider()
}

// ------------------------------------------------------------------
// Stages 3 + 4 — generic detection and layered unpacking
// ------------------------------------------------------------------

// firstMappedRule returns the first generic match (scan order) that has
// an unpacker mapping.
func (p *Pipeline) firstMappedRule(results []yara.ScanResult) (string, bool) {
        for _, r := range results {
                for _, m := range r.Matches {
                        if _, ok := p.unpackers.Lookup(m.Rule); ok {
                                return m.Rule, true
                        }
                }
        }
        return "", false
}

func (p *Pipeline) genericDir() string {
        if p.opts.GenericRulesDir != "" {
                return p.opts.GenericRulesDir
        }
        return filepath.Join(p.opts.RulesDir, "generic")
}

func (p *Pipeline) stages3and4() {
        files := p.ruleFiles(p.genericDir(), "generic rules")
        if len(files) == 0 {
                return
        }

        if p.opts.DryRun || p.opts.NoUnpack {
                results := p.scanAll(p.workingPath, files)
                p.printGenericSection(results)
                p.recordGeneric(results)
                if p.opts.DryRun {
                        p.printWouldRunUnpackers(results)
                }
                if p.opts.NoUnpack {
                        p.out.Info("--no-unpack set: stage 4 skipped by request")
                }
                return
        }

        seen := map[string]bool{}
        depth := 0
        first := true
        for {
                results := p.scanAll(p.workingPath, files)
                if first {
                        p.printGenericSection(results)
                        first = false
                } else {
                        p.printRescan(results)
                }
                p.recordGeneric(results)

                rule, mapped := p.firstMappedRule(results)
                if !mapped {
                        if names := genericMatchNames(results); len(names) > 0 {
                                p.out.Info("no unpacker mapped for %s - continuing with the current sample", strings.Join(names, ", "))
                        }
                        return
                }
                if depth >= p.opts.MaxUnpackDepth {
                        p.out.Warn("max unpacking depth (%d) reached - stopping the unpacking loop", p.opts.MaxUnpackDepth)
                        return
                }
                step := p.runUnpacker(rule, depth+1)
                if step.OutputPath == "" {
                        return
                }
                // Cycle detection keys on the CONTENT hash of the intermediate
                // (per the spec): identical outputs across steps = a loop.
                key := step.OutputSHA256
                if key == "" {
                        if h, err := fileSHA256(step.OutputPath); err == nil {
                                key = h
                        } else {
                                key = step.OutputPath
                        }
                }
                if seen[key] {
                        p.out.Warn("possible unpacking loop: %s produced an already-seen output - stopping", rule)
                        return
                }
                seen[key] = true
                p.workingPath = step.OutputPath
                p.report.WorkingPath = step.OutputPath
                p.out.Info("working sample is now %s", step.OutputPath)
                depth++
        }
}

// printGenericSection renders the stage-3 block (spec format).
func (p *Pipeline) printGenericSection(results []yara.ScanResult) {
        p.out.Section("Checking for generic obfuscation/packing rules :")
        p.out.Blank()
        for _, r := range results {
                if r.CompileError != "" {
                        p.out.Warn("%s", r.CompileError)
                } else if r.ScanError != "" {
                        p.out.Warn("%s: %s", filepath.Base(r.RuleFile.Path), r.ScanError)
                }
        }
        names := genericMatchNames(results)
        if len(names) == 0 {
                p.out.Linef("No known generic packer/obfuscator signatures matched.")
        } else {
                for _, n := range names {
                        p.out.Linef("%s detected!", n)
                }
        }
        p.out.RawDivider()
}

// printRescan renders the compact re-scan notes for layered unpacking.
func (p *Pipeline) printRescan(results []yara.ScanResult) {
        names := genericMatchNames(results)
        p.out.Info("re-scanning unpacked output for further generic packers")
        if len(names) == 0 {
                p.out.Info("no further generic packer/obfuscator signatures matched")
                return
        }
        for _, n := range names {
                p.out.Linef("  %s detected!", n)
        }
}

func (p *Pipeline) printWouldRunUnpackers(results []yara.ScanResult) {
        printed := false
        for _, r := range results {
                for _, m := range r.Matches {
                        up, ok := p.unpackers.Lookup(m.Rule)
                        if !ok {
                                continue
                        }
                        if !printed {
                                p.out.Info("dry-run: stage 4 unpacking would run:")
                                printed = true
                        }
                        p.out.Linef("  %s -> %s %s", m.Rule, up.Tool, strings.Join(up.Args, " "))
                }
        }
}

// recordGeneric stores the latest generic scan in the report.
func (p *Pipeline) recordGeneric(results []yara.ScanResult) {
        g := report.GenericInfo{}
        for _, r := range results {
                if r.CompileError != "" {
                        g.Errors = append(g.Errors, r.CompileError)
                }
                for _, m := range r.Matches {
                        meta := map[string]string{}
                        for _, mt := range m.Metas {
                                meta[mt.Key] = mt.Value
                        }
                        g.Matches = append(g.Matches, report.GenericMatch{
                                Rule: m.Rule, File: filepath.Base(r.RuleFile.Path), Meta: meta,
                        })
                }
        }
        p.report.Generic = g
}

// runUnpacker executes one mapped unpacker (stage 4 block) and returns
// the step record; OutputPath empty means "no output produced".
func (p *Pipeline) runUnpacker(rule string, stepNo int) report.UnpackStep {
        step := report.UnpackStep{Step: stepNo, Rule: rule}

        up, _ := p.unpackers.Lookup(rule)
        tool, found := proc.LookPath(up.Tool, p.opts.ToolsDir)
        if !found {
                p.out.Warn("unpacker tool %q (mapped for %s) was not found - unpacking stage cannot run", up.Tool, rule)
                step.Tool = up.Tool
                return step
        }
        step.Tool = tool

        outDir, err := os.MkdirTemp("", fmt.Sprintf("killstealers-unpack-%02d-*", stepNo))
        if err != nil {
                p.out.Warn("cannot create unpack output dir: %s", err)
                return step
        }

        // Placeholder substitution, then argument vectors (never a shell).
        args := make([]string, 0, len(up.Args))
        for _, a := range up.Args {
                a = strings.ReplaceAll(a, "{input}", p.workingPath)
                a = strings.ReplaceAll(a, "{output_dir}", outDir)
                args = append(args, a)
        }
        step.Args = args

        p.out.Section(fmt.Sprintf("running %s (%s)", rule+"-Unpacker", up.Tool))
        p.out.Blank()

        t := time.Duration(p.timeout(up.TimeoutSeconds)) * time.Second
        r := proc.Run(tool, args, proc.Options{Timeout: t, Live: p.out.W})

        step.ExitCode = r.ExitCode
        step.TimedOut = r.TimedOut
        step.DurationMS = r.DurationMS

        if r.TimedOut {
                p.out.Warn("%s timed out after %s; output may be incomplete", filepath.Base(tool), t)
        } else if r.ExitCode != 0 {
                p.out.Warn("%s exited with code %d", filepath.Base(tool), r.ExitCode)
                if strings.TrimSpace(r.Stdout) == "" && strings.TrimSpace(r.Stderr) != "" {
                        p.out.Verbatim(strings.TrimRight(r.Stderr, "\n"))
                }
        }

        // Output detection: explicit marker line first, then newest PE in
        // the output directory.
        out := findMarkerPath(r.Stdout, "KSUNPACK:OUTPUT:")
        if out == "" {
                out = newestPEIn(outDir)
        }
        if out == "" {
                p.out.Info("unpacker produced no recognizable output - keeping current sample")
        } else {
                step.OutputPath = out
                if h, err := fileSHA256(out); err == nil {
                        step.OutputSHA256 = h
                }
        }
        p.out.RawDivider()
        p.report.Unpacking = append(p.report.Unpacking, step)
        return step
}

// ------------------------------------------------------------------
// Stages 5 + 6 — family scoring and extractor dispatch
// ------------------------------------------------------------------

func (p *Pipeline) stages5and6() {
        files := p.ruleFiles(p.opts.RulesDir, "family rules")
        if len(files) == 0 {
                p.out.Linef("No family YARA rule matched. Sample is unclassified — no extractor will be run.")
                p.report.Classification = "unclassified"
                p.exit = ExitUnclassified
                return
        }

        results := p.scanAll(p.workingPath, files)
        for _, r := range results {
                if r.CompileError != "" {
                        p.out.Warn("%s", r.CompileError)
                } else if r.ScanError != "" {
                        p.out.Warn("%s: %s", filepath.Base(r.RuleFile.Path), r.ScanError)
                }
        }

        scores := yara.Score(results, p.suiteResolver)
        p.printFamilySection(scores)

        p.report.Families.MinScore = p.opts.MinScore
        for _, s := range scores {
                p.report.Families.Scores = append(p.report.Families.Scores, report.FamilyScoreInfo{
                        Family: s.Family, Score: s.Score, Priority: s.Priority, Rules: s.Rules, Suites: s.Suites,
                })
        }

        if len(scores) == 0 || scores[0].Score < p.opts.MinScore {
                if len(scores) > 0 {
                        p.out.Info("best score %d is below the minimum threshold (--min-score %d)", scores[0].Score, p.opts.MinScore)
                }
                p.out.Linef("No family YARA rule matched. Sample is unclassified — no extractor will be run.")
                p.report.Classification = "unclassified"
                p.exit = ExitUnclassified
                return
        }

        ties := yara.Tied(scores)
        if ties != nil {
                if p.resolveTie(ties) {
                        // p.tiedWinner carries the operator's pick.
                } else {
                        names := make([]string, len(ties))
                        for i, t := range ties {
                                names[i] = t.Family
                        }
                        p.out.Warn("exact tie at score %d between: %s", ties[0].Score, strings.Join(names, ", "))
                        p.out.Warn("refusing to auto-pick an extractor; see the scores above to disambiguate")
                        p.report.Classification = "tie(" + strings.Join(names, "|") + ")"
                        p.report.Families.Ties = names
                        p.exit = ExitTie
                        return
                }
        }

        winner := scores[0]
        if ties != nil {
                for _, t := range ties {
                        if t.Family == p.tiedWinner {
                                winner = t
                        }
                }
        }

        p.report.Classification = winner.Family
        p.report.Families.Winner = winner.Family

        if p.opts.DryRun {
                name := yara.SanitizeFamilyName(winner.Extract)
                display := filepath.Join(p.opts.ExtractorsDir, name)
                if runtime.GOOS == "windows" {
                        display += ".exe"
                }
                p.out.Info("dry-run: stage 6 extractor dispatch would run:")
                p.out.Linef("  %s %s", display, p.workingPath)
                p.out.Info("[dry-run] no external tool was invoked")
                p.summary(winner)
                return
        }
        p.stage6Extract(winner)
}

func (p *Pipeline) printFamilySection(scores []yara.FamilyScore) {
        p.out.Section("Family YARA scoring :")
        p.out.Blank()
        if len(scores) == 0 {
                p.out.Linef("no family rule matched")
                p.out.RawDivider()
                return
        }
        for _, s := range scores {
                p.out.Linef("  %-16s : %3d  (rules: %s)", s.Family, s.Score, strings.Join(s.Rules, ", "))
        }
        p.out.RawDivider()
}

// resolveTie asks the operator (interactive) or honors --family to break
// a tie. Returns true when a choice was made.
func (p *Pipeline) resolveTie(ties []yara.FamilyScore) bool {
        names := make([]string, len(ties))
        for i, t := range ties {
                names[i] = t.Family
        }

        // Explicit --family flag: honored only when it names one of the tied
        // families (never a speculative pick).
        if p.opts.ForceFamily != "" {
                for _, t := range ties {
                        if strings.EqualFold(t.Family, p.opts.ForceFamily) {
                                p.out.Info("--family %s selected from the tied set", t.Family)
                                p.tiedWinner = t.Family
                                return true
                        }
                }
                p.out.Warn("--family %s is not among the tied families; ignoring it", p.opts.ForceFamily)
        }

        interact := p.opts.Interact != nil && p.opts.Interact()
        if !interact || p.opts.Prompt == nil {
                return false
        }
        p.out.Warn("exact tie at score %d between: %s", ties[0].Score, strings.Join(names, ", "))
        for i, t := range ties {
                p.out.Linef("  %d) %s (rules: %s)", i+1, t.Family, strings.Join(t.Rules, ", "))
        }
        for attempt := 0; attempt < 3; attempt++ {
                ans := p.opts.Prompt("Choose a family (1-" + strconv.Itoa(len(ties)) + ", Enter aborts): ")
                if ans == "" {
                        return false
                }
                n, err := strconv.Atoi(ans)
                if err == nil && n >= 1 && n <= len(ties) {
                        p.tiedWinner = ties[n-1].Family
                        return true
                }
                p.out.Warn("invalid choice %q - enter 1-%d or press Enter", ans, len(ties))
        }
        return false
}

func (p *Pipeline) stage6Extract(winner yara.FamilyScore) {
        name := yara.SanitizeFamilyName(winner.Extract)
        display := filepath.Join(p.opts.ExtractorsDir, name)
        if runtime.GOOS == "windows" {
                display += ".exe"
        }
        target := filepath.Join(p.opts.ExtractorsDir, name)
        path, ok := proc.LookPath(target, p.opts.ExtractorsDir)
        if !ok {
                p.out.Warn("Family '%s' matched but no extractor found at %s", winner.Family, display)
                p.exit = ExitNoExtractor
                return
        }

        p.out.Section(fmt.Sprintf("running %s", display))
        p.out.Blank()
        t := time.Duration(p.timeout(120)) * time.Second
        r := proc.Run(path, []string{p.workingPath}, proc.Options{Timeout: t, Live: p.out.W})

        run := &report.ExtractorRun{Family: winner.Family, Path: path, ExitCode: r.ExitCode, TimedOut: r.TimedOut, Stdout: r.Stdout}
        p.report.Extractor = run

        if r.TimedOut {
                p.out.Warn("extractor timed out after %s", t)
        } else if r.ExitCode != 0 {
                p.out.Warn("extractor exited with code %d", r.ExitCode)
                if strings.TrimSpace(r.Stderr) != "" {
                        p.out.Verbatim(strings.TrimRight(r.Stderr, "\n"))
                }
        }

        // Structured output files (KSEXTRACT:JSONFILE: contract).
        for _, f := range markerPaths(r.Stdout, "KSEXTRACT:JSONFILE:") {
                if st, err := os.Stat(f); err == nil && !st.IsDir() {
                        run.Files = append(run.Files, f)
                        p.out.Info("extractor wrote %s", f)
                }
        }
        p.out.RawDivider()
        p.summary(winner)
}

// summary prints the compact end-of-run block (spec section 5).
func (p *Pipeline) summary(winner yara.FamilyScore) {
        p.out.Section("-- KillStealers Summary --")
        p.out.KV("Sample", p.originalPath)
        p.out.KV("Working", p.workingPath)

        verdict := fmt.Sprintf("%s (score %d)", winner.Family, winner.Score)
        if len(p.report.Families.Scores) > 1 {
                runnerUp := p.report.Families.Scores[1]
                verdict += fmt.Sprintf("; runner-up %s at %d", runnerUp.Family, runnerUp.Score)
        }
        p.out.KV("Family", verdict)

        if p.report.Extractor != nil {
                p.out.KV("Extractor", fmt.Sprintf("%s (exit %d)", p.report.Extractor.Path, p.report.Extractor.ExitCode))
        }
        if len(p.report.Unpacking) > 0 {
                pieces := make([]string, 0, len(p.report.Unpacking))
                steps := 0
                for _, s := range p.report.Unpacking {
                        if s.OutputPath == "" {
                                continue // failed attempt; recorded in the JSON report only
                        }
                        pieces = append(pieces, fmt.Sprintf("%s->%s", s.Rule, filepath.Base(s.OutputPath)))
                        steps++
                }
                if steps > 0 {
                        p.out.KV("Unpack chain", fmt.Sprintf("%s (%d step(s))", strings.Join(pieces, " -> "), steps))
                } else {
                        p.out.KV("Unpack chain", fmt.Sprintf("none (%d attempt(s) produced no output)", len(p.report.Unpacking)))
                }
        }
        p.out.RawDivider()
}

// ------------------------------------------------------------------
// helpers
// ------------------------------------------------------------------

func firstLine(s string) string {
        s = strings.TrimSpace(s)
        if i := strings.IndexByte(s, '\n'); i >= 0 {
                s = s[:i]
        }
        return s
}

// findMarkerPath extracts the first path after a KSUNPACK:OUTPUT:/KSEXTRACT:
// JSONFILE: style marker in captured output.
func findMarkerPath(out, marker string) string {
        i := strings.Index(out, marker)
        if i < 0 {
                return ""
        }
        rest := out[i+len(marker):]
        if j := strings.IndexAny(rest, "\r\n"); j >= 0 {
                rest = rest[:j]
        }
        rest = strings.TrimSpace(rest)
        if rest == "" {
                return ""
        }
        return rest
}

// markerPaths extracts every path after the given marker line.
func markerPaths(out, marker string) []string {
        var out2 []string
        for {
                i := strings.Index(out, marker)
                if i < 0 {
                        break
                }
                rest := out[i+len(marker):]
                end := strings.IndexAny(rest, "\r\n")
                var path string
                if end >= 0 {
                        path = strings.TrimSpace(rest[:end])
                        out = rest[end:]
                } else {
                        path = strings.TrimSpace(rest)
                        out = ""
                }
                if path != "" {
                        out2 = append(out2, path)
                } else {
                        break
                }
                if out == "" {
                        break
                }
        }
        return out2
}

// newestPEIn returns the most recently modified MZ file directly in dir.
func newestPEIn(dir string) string {
        entries, err := os.ReadDir(dir)
        if err != nil {
                return ""
        }
        var best string
        var bestTime int64 = -1
        for _, e := range entries {
                if e.IsDir() {
                        continue
                }
                path := filepath.Join(dir, e.Name())
                st, err := os.Stat(path)
                if err != nil || st.IsDir() {
                        continue
                }
                if mt := st.ModTime().Unix(); mt > bestTime {
                        if isPEFile(path) {
                                best, bestTime = path, mt
                        }
                }
        }
        return best
}

func isPEFile(path string) bool {
        f, err := os.Open(path)
        if err != nil {
                return false
        }
        defer f.Close()
        var buf [2]byte
        if _, err := f.ReadAt(buf[:], 0); err != nil {
                return false
        }
        return buf[0] == 'M' && buf[1] == 'Z'
}

func fileSHA256(path string) (string, error) {
        data, err := os.ReadFile(path)
        if err != nil {
                return "", err
        }
        sum := sha256.Sum256(data)
        return hex.EncodeToString(sum[:]), nil
}

func writeJSON(path string, r *report.Report) error {
        data, err := json.MarshalIndent(r, "", "  ")
        if err != nil {
                return err
        }
        return os.WriteFile(path, append(data, '\n'), 0o644)
}

// sort.Strings alias used by stage helpers (kept for readability).
var _ = sort.Strings
