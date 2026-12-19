// Package doctor implements the "killstealers doctor" environment
// self-diagnosis introduced in v0.2.0.
//
// Doctor answers the questions an operator hits right after unzipping a
// kit: is there a usable YARA engine, where did it come from, is diec
// visible, which rule files ship, and does every configured extractor /
// unpacker mapping resolve to a real file on this machine. When a CLI
// yara is found it additionally compiles every shipped rule file so a
// broken suite is reported here instead of mid-run.
//
// Exit codes: 0 = a YARA engine is available (warnings allowed);
// 1 = no YARA engine at all (the pipeline would abort in stage 3/5).
package doctor

import (
        "fmt"
        "os"
        "path/filepath"
        "runtime"
        "sort"
        "strings"
        "time"

        "killstealers/internal/cliutil"
        "killstealers/internal/config"
        "killstealers/internal/pipeline"
        "killstealers/internal/proc"
        "killstealers/internal/yara"
)

// Run prints the diagnosis to stdout and returns the process exit code.
func Run(opts pipeline.Options) int {
        out := cliutil.NewPrinter(os.Stdout)
        ok := 0

        out.Section(fmt.Sprintf("killstealers %s doctor - environment check", pipeline.Version))

        if self, err := os.Executable(); err == nil {
                out.KV("executable", self)
        }
        if wd, err := os.Getwd(); err == nil {
                out.KV("working dir", wd)
        }
        out.KV("platform", fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH))

        // ------------------------------------------------------- YARA engine
        out.Section("YARA engine")
        mode := strings.ToLower(opts.YaraEngine)
        if mode == "" {
                mode = "auto"
        }
        out.KV("engine mode", mode)
        libOK := pipeline.LibYaraAvailable()
        if libOK {
                out.KV("libyara", "compiled in (build tag libyara)")
        } else {
                out.KV("libyara", "not compiled in (subprocess backend is used)")
        }

        var cliPath string
        if eng, err := yara.DiscoverCLI(opts.YaraBin, opts.ToolsDir); err == nil {
                cliPath = eng.Bin()
                out.KV("yara cli", fmt.Sprintf("%s (engine: %s)", cliPath, eng.Name()))
                if v := toolVersion(cliPath, "--version"); v != "" {
                        out.KV("yara version", v)
                }
        } else {
                out.Warn("yara CLI not found: %v", err)
                if !libOK {
                        out.Warn("NO YARA ENGINE AVAILABLE - the pipeline would abort before family scoring.")
                        out.Info("fix: place yara(.exe) in the tools directory (%s), or install YARA on PATH, or pass --yara-bin <path>", opts.ToolsDir)
                        out.Info("see docs/INSTALL_YARA.md in the kit for step-by-step instructions")
                        ok = 1
                } else if mode == "cli" {
                        out.Warn("--yara-engine cli was requested but no CLI binary exists; use the default auto")
                        ok = 1
                }
        }

        // ------------------------------------------------------- Detect-It-Easy
        out.Section("Detect-It-Easy (optional, stage 2)")
        dieBin := opts.DieBin
        if dieBin == "" {
                dieBin = "diec"
        }
        if p, found := proc.LookPath(dieBin, opts.ToolsDir); found {
                out.KV("diec", p)
                if v := toolVersion(p, "--version"); v != "" {
                        out.KV("diec version", v)
                }
                out.Info("DIE signature database: if scans report nothing, make sure diec's db/ (die.dbase) sits next to the binary")
        } else {
                out.Warn("diec not found in tools dir (%s) or PATH - stage 2 will be skipped gracefully", opts.ToolsDir)
                out.Info("fix (optional): place diec(.exe) and its db/ folder inside the tools directory")
        }

        // ------------------------------------------------------- directories
        out.Section("Directories and inventory")
        rules := listRuleFiles(opts.RulesDir)
        genericDir := opts.GenericRulesDir
        if genericDir == "" {
                genericDir = filepath.Join(opts.RulesDir, "generic")
        }
        generic := listRuleFiles(genericDir)
        out.KV("rules dir", fmt.Sprintf("%s (%d family suite(s))", opts.RulesDir, len(rules)))
        out.KV("generic rules", fmt.Sprintf("%s (%d file(s))", genericDir, len(generic)))
        out.KV("config dir", opts.ConfigDir)
        out.KV("extractors dir", opts.ExtractorsDir)
        out.KV("tools dir", opts.ToolsDir)
        if entries, err := os.ReadDir(opts.ToolsDir); err == nil {
                var names []string
                for _, f := range entries {
                        if !f.IsDir() {
                                names = append(names, f.Name())
                        }
                }
                sort.Strings(names)
                if len(names) == 0 {
                        out.Warn("tools directory is empty - drop yara(.exe), diec(.exe) + db/ and your unpackers here")
                } else {
                        out.KV("tools files", strings.Join(names, ", "))
                }
        } else {
                out.Warn("tools directory not found: %s", opts.ToolsDir)
        }

        // ------------------------------------------------------- families.json
        out.Section("Family suites (config/families.json)")
        fams, err := config.LoadFamilies(filepath.Join(opts.ConfigDir, "families.json"))
        if err != nil {
                out.Warn("families.json unreadable: %v", err)
        } else if len(fams.Suites) == 0 {
                out.Info("no suite mapping configured; scoring falls back to meta.family")
        } else {
                keys := make([]string, 0, len(fams.Suites))
                for k := range fams.Suites {
                        keys = append(keys, k)
                }
                sort.Strings(keys)
                for _, k := range keys {
                        s := fams.Suites[k]
                        rf := filepath.Join(opts.RulesDir, filepath.Base(k))
                        rstat := " "
                        if _, err := os.Stat(rf); err != nil {
                                rstat = " [rule file MISSING]"
                        }
                        xt := filepath.Join(opts.ExtractorsDir, yara.SanitizeFamilyName(s.Extractor))
                        found := false
                        for _, cand := range []string{xt, xt + ".exe"} {
                                if st, err := os.Stat(cand); err == nil && !st.IsDir() {
                                        found = true
                                        break
                                }
                        }
                        xstat := " [extractor MISSING]"
                        if found {
                                xstat = ""
                        }
                        out.Linef("  %-34s %-16s -> %-26s%s%s", filepath.Base(k), s.Family, s.Extractor, rstat, xstat)
                }
        }

        // ------------------------------------------------------- unpackers.json
        out.Section("Generic unpackers (config/unpackers.json)")
        ups, err := config.LoadUnpackers(filepath.Join(opts.ConfigDir, "unpackers.json"))
        if err != nil {
                out.Warn("unpackers.json unreadable: %v", err)
        } else if len(ups) == 0 {
                out.Info("no unpacker mapping configured; stage 4 reports detections only")
        } else {
                keys := make([]string, 0, len(ups))
                for k := range ups {
                        keys = append(keys, k)
                }
                sort.Strings(keys)
                for _, k := range keys {
                        up := ups[k]
                        if p, found := proc.LookPath(up.Tool, opts.ToolsDir); found {
                                out.Linef("  %-16s -> %s", k, p)
                        } else {
                                out.Warn("  %-16s -> %s [tool MISSING]", k, up.Tool)
                        }
                }
        }

        // ------------------------------------------------------- rule compile smoke
        if cliPath != "" {
                out.Section("Rule file compile check")
                target, err := os.CreateTemp("", "killstealers-doctor-*.bin")
                if err != nil {
                        out.Warn("could not create a compile target: %v", err)
                } else {
                        target.Write([]byte("MZ not a real PE, only a compile target"))
                        target.Close()
                        defer os.Remove(target.Name())
                        engine := yara.NewCLIEngine(cliPath)
                        all := append(append([]yara.RuleFile{}, rules...), generic...)
                        for _, rf := range all {
                                res := engine.ScanFile(target.Name(), rf)
                                name := filepath.Base(rf.Path)
                                switch {
                                case res.CompileError != "":
                                        out.Warn("  %-34s COMPILE ERROR: %s", name, res.CompileError)
                                case res.ScanError != "":
                                        out.Warn("  %-34s SCAN ERROR: %s", name, res.ScanError)
                                default:
                                        out.Info("  %-34s compiles clean", name)
                                }
                        }
                }
        }

        out.Section("Result")
        if ok == 0 {
                out.Info("a YARA engine is available - the pipeline is operational.")
        } else {
                out.Warn("no usable YARA engine - fix the items above, then re-run killstealers doctor.")
        }
        out.RawDivider()
        return ok
}

// listRuleFiles returns the .yar/.yara files directly inside dir.
func listRuleFiles(dir string) []yara.RuleFile {
        var out []yara.RuleFile
        entries, err := os.ReadDir(dir)
        if err != nil {
                return nil
        }
        for _, e := range entries {
                n := e.Name()
                if e.IsDir() || (!strings.HasSuffix(n, ".yar") && !strings.HasSuffix(n, ".yara")) {
                        continue
                }
                out = append(out, yara.RuleFile{Path: filepath.Join(dir, n)})
        }
        sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
        return out
}

// toolVersion runs "<bin> <versionFlag>" and returns the first stdout
// line ("" when the tool does not support it). Short timeout: a doctor
// hang would be worse than a missing version string.
func toolVersion(bin, versionFlag string) string {
        r := proc.Run(bin, []string{versionFlag}, proc.Options{Timeout: 10 * time.Second})
        if r.ExitCode != 0 {
                return ""
        }
        line := strings.TrimSpace(r.Stdout)
        if i := strings.IndexByte(line, '\n'); i >= 0 {
                line = line[:i]
        }
        if len(line) > 60 {
                line = line[:60]
        }
        return line
}
