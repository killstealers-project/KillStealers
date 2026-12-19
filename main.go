// killstealers: a static triage pipeline for stealer-family samples.
//
// KillStealers takes a suspicious PE sample, triages it, identifies
// packing/obfuscation, optionally unpacks it through mapped external
// tools, scores it against family YARA suites and dispatches the
// matching family-specific IOC extractor. It is an orchestrator and
// static-analysis front-end only: the untrusted sample is never
// executed, interpreted or emulated by this tool.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"killstealers/internal/cliutil"
	"killstealers/internal/doctor"
	"killstealers/internal/pipeline"
)

const usage = `killstealers ` + pipeline.Version + ` - stealer triage, family scoring and extractor dispatch

Usage:
  killstealers <path-to-sample>      non-interactive (scripting/CI)
  killstealers                       interactive prompt
  killstealers doctor                environment self-diagnosis (engines, tools, rules)

Stages: PE triage -> Detect-It-Easy -> generic packer YARA ->
        conditional layered unpacking -> family YARA scoring ->
        family extractor dispatch

Flags:
  --verbose                    per-section entropy, all hashes, extra detail
  --no-unpack                  skip stage 4 (unpacking) entirely
  --dry-run                    stages 1-3+5 live; print what stages 4/6 would run
  --json-out <path>            write the structured run report
  --rules-dir <path>           family rules        (default: rules)
  --generic-rules-dir <path>  generic packer rules (default: <rules-dir>/generic)
  --tools-dir <path>           unpacker tools      (default: tools)
  --extractors-dir <path>     family extractors   (default: extractors)
  --config-dir <path>          mapping config      (default: config)
  --timeout <seconds>          global override for every subprocess timeout
  --min-score <n>              minimum family score to act on (default 1)
  --max-unpack-depth <n>       layered unpacking cap (default 3)
  --yara-engine auto|libyara|cli   engine selection (default auto)
  --yara-bin <path>            explicit yara CLI path
  --die-bin <path>             explicit diec path
  --family <name>              operator tie-break: pick one tied family
  --yes                        non-interactive confirmation for .exe inputs
  --version                    print version

Tool discovery (v0.2.0): the yara and diec binaries are looked up in the
tools directory and on PATH. The default directories (rules/, tools/,
extractors/, config/) resolve next to killstealers.exe first, then in the
working directory. On Windows every regular file in the tools directory
is a launch candidate (there is no exec bit to set after unzipping);
on Unix a discovered tool must be chmod +x. Explicit --yara-bin/--die-bin
values always win. Run "killstealers doctor" after installing a fresh kit
to verify the engines, rule files and extractor mappings.

Exit codes: 0 ok, 1 error, 2 unclassified, 3 family tie, 4 extractor missing
`

func main() {
	args := os.Args[1:]

	// Subcommand: killstealers doctor [flags]
	doctorMode := false
	if len(args) > 0 && args[0] == "doctor" {
		doctorMode = true
		args = args[1:]
	}

	sample, opts, errs := parseArgs(args)
	if len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintln(os.Stderr, "[!] "+e)
		}
		fmt.Fprint(os.Stderr, usage)
		os.Exit(1)
	}

	// Directory defaults. A relative directory (explicit flag or default)
	// resolves against the working directory first; when it does not
	// exist there, the directory next to the killstealers executable is
	// used, so the kit works no matter where it is invoked from.
	exeDir := exeDir()
	opts.RulesDir = resolveDir(opts.RulesDir, "rules", exeDir)
	opts.ToolsDir = resolveDir(opts.ToolsDir, "tools", exeDir)
	opts.ExtractorsDir = resolveDir(opts.ExtractorsDir, "extractors", exeDir)
	opts.ConfigDir = resolveDir(opts.ConfigDir, "config", exeDir)

	if doctorMode {
		os.Exit(doctor.Run(opts))
	}

	// Interactive vs non-interactive input (spec section 3).
	if sample == "" {
		if !cliutil.StdinIsInteractive() {
			fmt.Fprintln(os.Stderr, "[!] no sample path given and stdin is not interactive")
			fmt.Fprintln(os.Stderr, "    usage: killstealers <path-to-sample>")
			os.Exit(1)
		}
		for sample == "" {
			sample = cliutil.DefaultPrompt("Enter Exe : ")
			if sample == "" {
				fmt.Println("[!] empty path - try again (or Ctrl+C to quit)")
			}
		}
	}

	// Confirmation wiring: interactive prompts ask, --yes answers yes,
	// anything else aborts the .exe analysis.
	opts.Confirm = func(msg string) bool {
		if opts.Yes {
			return true
		}
		if cliutil.StdinIsInteractive() {
			return cliutil.DefaultConfirm(msg)
		}
		fmt.Println("[!] non-interactive run on an executable extension: re-run with --yes to proceed")
		return false
	}
	opts.Interact = cliutil.StdinIsInteractive
	opts.Prompt = cliutil.DefaultPrompt

	abs, err := filepath.Abs(sample)
	if err != nil {
		abs = sample
	}

	fmt.Printf("killstealers %s - static pipeline (the sample will not be executed)\n", pipeline.Version)
	exit, err := pipeline.Run(opts, abs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] run failed: %s\n", err)
	}
	os.Exit(exit)
}

// parseArgs implements the shared flag grammar for run and doctor modes.
func parseArgs(args []string) (sample string, opts pipeline.Options, errs []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		take := func(name string) string {
			if i+1 >= len(args) {
				errs = append(errs, "missing value for "+name)
				return ""
			}
			i++
			return args[i]
		}
		switch a {
		case "--verbose":
			opts.Verbose = true
		case "--no-unpack":
			opts.NoUnpack = true
		case "--dry-run":
			opts.DryRun = true
		case "--yes", "-y":
			opts.Yes = true
		case "--version":
			fmt.Println("killstealers " + pipeline.Version)
			os.Exit(0)
		case "--help", "-h":
			fmt.Print(usage)
			os.Exit(0)
		case "--json-out":
			opts.JSONOut = take("--json-out")
		case "--rules-dir":
			opts.RulesDir = take("--rules-dir")
		case "--generic-rules-dir":
			opts.GenericRulesDir = take("--generic-rules-dir")
		case "--tools-dir":
			opts.ToolsDir = take("--tools-dir")
		case "--extractors-dir":
			opts.ExtractorsDir = take("--extractors-dir")
		case "--config-dir":
			opts.ConfigDir = take("--config-dir")
		case "--timeout":
			n, err := strconv.Atoi(take("--timeout"))
			if err != nil {
				errs = append(errs, "--timeout must be seconds")
			}
			opts.TimeoutSec = n
		case "--min-score":
			n, err := strconv.Atoi(take("--min-score"))
			if err != nil {
				errs = append(errs, "--min-score must be an integer")
			}
			opts.MinScore = n
		case "--max-unpack-depth":
			n, err := strconv.Atoi(take("--max-unpack-depth"))
			if err != nil {
				errs = append(errs, "--max-unpack-depth must be an integer")
			}
			opts.MaxUnpackDepth = n
		case "--yara-engine":
			opts.YaraEngine = take("--yara-engine")
		case "--yara-bin":
			opts.YaraBin = take("--yara-bin")
		case "--die-bin":
			opts.DieBin = take("--die-bin")
		case "--family":
			opts.ForceFamily = take("--family")
		default:
			if len(a) > 0 && a[0] == '-' {
				errs = append(errs, "unknown flag "+a)
			} else if sample == "" {
				sample = a
			} else {
				errs = append(errs, "unexpected extra argument "+a)
			}
		}
	}
	return sample, opts, errs
}

// exeDir returns the directory of the running executable ("" on error),
// following symlinks so /usr/local/bin links keep working.
func exeDir() string {
	self, err := os.Executable()
	if err != nil {
		return ""
	}
	if r, err := filepath.EvalSymlinks(self); err == nil {
		self = r
	}
	return filepath.Dir(self)
}

// resolveDir applies the v0.2.0 directory-resolution order to a relative
// directory: working directory first, then the directory next to the
// killstealers binary. Empty cur falls back to name (the shipped default).
func resolveDir(cur, name, exeDir string) string {
	if cur == "" {
		cur = name
	}
	if filepath.IsAbs(cur) || exeDir == "" {
		return cur
	}
	if st, err := os.Stat(cur); err == nil && st.IsDir() {
		return cur
	}
	cand := filepath.Join(exeDir, cur)
	if st, err := os.Stat(cand); err == nil && st.IsDir() {
		return cand
	}
	return cur
}
