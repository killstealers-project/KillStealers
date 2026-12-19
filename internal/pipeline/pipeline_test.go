package pipeline

import (
        "bytes"
        "os"
        "os/exec"
        "path/filepath"
        "strings"
        "testing"
)

const repoRoot = "../.."

func fixture(t *testing.T, name string) string {
        t.Helper()
        return filepath.Join(repoRoot, "testdata", "fixtures", name)
}

type run struct {
        exit int
        out  string
}

// runPipeline drives the pipeline in-process with the repo's real rules
// and the real yara CLI (skipped when yara is unavailable).
func runPipeline(t *testing.T, sample string, mutate func(*Options)) run {
        t.Helper()
        if _, err := exec.LookPath("yara"); err != nil {
                t.Skip("yara binary not on PATH")
        }
        var buf bytes.Buffer
        opts := Options{
                RulesDir:      filepath.Join(repoRoot, "rules"),
                ToolsDir:      filepath.Join(repoRoot, "tools"),
                ExtractorsDir: filepath.Join(repoRoot, "extractors"),
                ConfigDir:     filepath.Join(repoRoot, "config"),
                Stdout:        &buf,
                YaraEngine:    "cli",
                Interact:      func() bool { return false },
                Confirm:       func(string) bool { return true },
                Prompt:        func(string) string { return "" },
        }
        if mutate != nil {
                mutate(&opts)
        }
        exit, err := Run(opts, sample)
        if err != nil && exit == 0 {
                t.Fatalf("Run err=%v exit=%d", err, exit)
        }
        return run{exit: exit, out: buf.String()}
}

// TestTableEndToEnd exercises the full 6-stage pipeline per fixture,
// asserting the exit code and the console contract from the spec.
func TestTableEndToEnd(t *testing.T) {
        tests := []struct {
                name     string
                mutate   func(*Options)
                wantExit int
                contains []string
                lacks    []string
        }{
                {
                        name:     "salat upx loader -> unpack -> extractor",
                        wantExit: ExitOK,
                        contains: []string{
                                "UPX detected!",
                                "running UPX-Unpacker (",
                                "KSUNPACK:OUTPUT:",
                                "working sample is now",
                                "SalatStealer",
                                "SalatStealer_Extractor",
                                "KSEXTRACT:JSONFILE:",
                                "-- KillStealers Summary --",
                        },
                },
                {
                        name:     "redline confuserex2 -> CE2 unpacker -> RedMetaSuite",
                        wantExit: ExitOK,
                        contains: []string{
                                "ConfuserEx2 detected!",
                                "running ConfuserEx2-Unpacker (", // spec format: rule display name + mapped tool
                                "RedMeta",
                                "RedMetaSuite",
                        },
                },
                {
                        name:     "meta stub scores into RedMeta family",
                        wantExit: ExitOK,
                        contains: []string{
                                "META_HOMOGLYPH_MARKER_DIR", // exercises the QA-fixed rule
                                "RedMeta",
                        },
                },
                {
                        name:     "acr amatera loader",
                        wantExit: ExitOK,
                        contains: []string{
                                "ACRStealer",
                                "KSEXTRACT:JSONFILE:",
                        },
                },
                {
                        name:     "aura stealer",
                        wantExit: ExitOK,
                        contains: []string{"AuraStealer"},
                },
                {
                        name:     "clean msvc is unclassified",
                        wantExit: ExitUnclassified,
                        contains: []string{
                                "No known generic packer/obfuscator signatures matched.",
                                "No family YARA rule matched. Sample is unclassified — no extractor will be run.",
                        },
                },
                {
                        name:     "tie fixture reports tie without auto-pick",
                        wantExit: ExitTie,
                        contains: []string{
                                "exact tie at score 2 between: ACRStealer, AuraStealer, SalatStealer",
                                "refusing to auto-pick",
                        },
                        lacks: []string{"running extractors/"},
                },
                {
                        name:     "dry run prints would-run lines and runs no tools",
                        mutate:   func(o *Options) { o.DryRun = true },
                        wantExit: ExitOK,
                        contains: []string{
                                "dry-run: stage 4 unpacking would run:",
                                "UPX -> tools/UPX-Unpacker.exe {input} --out {output_dir}",
                                "dry-run: stage 6 extractor dispatch would run:",
                                "SalatStealer_Extractor",
                                "[dry-run] no external tool was invoked",
                        },
                        lacks: []string{"KSUNPACK:OUTPUT:"},
                },
                {
                        name:     "no-unpack skips stage 4",
                        mutate:   func(o *Options) { o.NoUnpack = true },
                        wantExit: ExitOK,
                        contains: []string{"UPX detected!", "--no-unpack set"},
                        lacks:    []string{"running UPX-Unpacker ("},
                },
                {
                        name:     "missing extractor reports exact spec message",
                        mutate:   func(o *Options) { o.ExtractorsDir = t.TempDir() },
                        wantExit: ExitNoExtractor,
                        contains: []string{
                                "Family 'SalatStealer' matched but no extractor found at",
                                "SalatStealer_Extractor",
                        },
                },
        }
        for _, tc := range tests {
                t.Run(tc.name, func(t *testing.T) {
                        sample := tc.name // overriden below
                        switch {
                        case strings.Contains(tc.name, "salat upx"):
                                sample = fixture(t, "salat_upx_loader.bin")
                        case strings.Contains(tc.name, "redline"):
                                sample = fixture(t, "redline_confuserex2.bin")
                        case strings.Contains(tc.name, "meta stub"):
                                sample = fixture(t, "meta_stub.bin")
                        case strings.Contains(tc.name, "acr amatera"):
                                sample = fixture(t, "acr_amatera.dll.bin")
                        case strings.Contains(tc.name, "aura"):
                                sample = fixture(t, "aura_stealer.bin")
                        case strings.Contains(tc.name, "clean msvc"):
                                sample = fixture(t, "clean_msvc_hello.bin")
                        case strings.Contains(tc.name, "tie fixture"):
                                sample = fixture(t, "tie_c2_ioc.bin")
                        case strings.Contains(tc.name, "dry run"):
                                sample = fixture(t, "salat_upx_loader.bin")
                        case strings.Contains(tc.name, "no-unpack"):
                                sample = fixture(t, "salat_upx_loader.bin")
                        case strings.Contains(tc.name, "missing extractor"):
                                sample = fixture(t, "salat_upx_loader.bin")
                        }
                        r := runPipeline(t, sample, tc.mutate)
                        if r.exit != tc.wantExit {
                                t.Errorf("exit = %d, want %d\noutput:\n%s", r.exit, tc.wantExit, r.out)
                        }
                        for _, w := range tc.contains {
                                if !strings.Contains(r.out, w) {
                                        t.Errorf("output missing %q\n---\n%s", w, r.out)
                                }
                        }
                        for _, l := range tc.lacks {
                                if strings.Contains(r.out, l) {
                                        t.Errorf("output unexpectedly contains %q", l)
                                }
                        }
                })
        }
}

func TestNonPEFailsFast(t *testing.T) {
        r := runPipeline(t, fixture(t, "not_a_pe.bin"), nil)
        if r.exit != ExitError {
                t.Errorf("exit = %d, want %d (fail fast on non-PE)", r.exit, ExitError)
        }
        if !strings.Contains(r.out, "not a valid PE") {
                t.Errorf("expected clear parse error, got:\n%s", r.out)
        }
}

func TestExecutableExtensionWarningAndConfirmation(t *testing.T) {
        sample := fixture(t, "salat_upx_loader.bin")
        copyExe := filepath.Join(t.TempDir(), "sample.exe")
        data, err := os.ReadFile(sample)
        if err != nil {
                t.Fatal(err)
        }
        if err := os.WriteFile(copyExe, data, 0o644); err != nil {
                t.Fatal(err)
        }

        // Declined confirmation aborts.
        r := runPipeline(t, copyExe, func(o *Options) {
                o.Confirm = func(string) bool { return false }
        })
        if r.exit != ExitError {
                t.Errorf("declined: exit = %d, want error", r.exit)
        }
        for _, w := range []string{
                "[!] Warning: input has an executable extension (.exe).",
                "Rename to .bin for safety",
                "the sample itself will not be executed",
        } {
                if !strings.Contains(r.out, w) {
                        t.Errorf("warning text missing %q\n%s", w, r.out)
                }
        }

        // Accepted confirmation proceeds (Yes flag path).
        r2 := runPipeline(t, copyExe, func(o *Options) {
                o.Confirm = func(string) bool { return true }
        })
        if r2.exit == ExitError {
                t.Errorf("accepted: run errored:\n%s", r2.out)
        }
}

func TestFakeDIEIntegration(t *testing.T) {
        dir := t.TempDir()
        script := filepath.Join(dir, "diec")
        dummy := filepath.Join(dir, "sample.bin")
        if err := os.WriteFile(dummy, []byte("MZ.."), 0o644); err != nil {
                t.Fatal(err)
        }
        fake := "#!/bin/sh\n" + `echo '{"detects":[{"name":"UPX","type":"packer","version":""}]}'` + "\n"
        if err := os.WriteFile(script, []byte(fake), 0o755); err != nil {
                t.Fatal(err)
        }
        sample := fixture(t, "salat_upx_loader.bin")
        r := runPipeline(t, sample, func(o *Options) {
                o.ToolsDir = dir
        })
        if !strings.Contains(r.out, `"name":"UPX"`) {
                t.Errorf("DIE canned output not displayed verbatim:\n%s", r.out)
        }
        if !strings.Contains(r.out, "Detect-It-Easy Output :") {
                t.Error("DIE section header missing")
        }
}

func TestDIETimeoutIsGraceful(t *testing.T) {
        dir := t.TempDir()
        script := filepath.Join(dir, "diec")
        fake := "#!/bin/sh\nsleep 5\n"
        if err := os.WriteFile(script, []byte(fake), 0o755); err != nil {
                t.Fatal(err)
        }
        sample := fixture(t, "clean_msvc_hello.bin")
        r := runPipeline(t, sample, func(o *Options) {
                o.ToolsDir = dir
                o.TimeoutSec = 1
        })
        if r.exit == ExitError {
                t.Fatalf("DIE hang must not kill the run:\n%s", r.out)
        }
        if !strings.Contains(r.out, "[DIE: timed out") {
                t.Errorf("expected timeout note, got:\n%s", r.out)
        }
}

// TestJSONReportShape writes a report for the full-success path and
// checks the structured fields the spec requires.
func TestJSONReportShape(t *testing.T) {
        out := filepath.Join(t.TempDir(), "report.json")
        sample := fixture(t, "salat_upx_loader.bin")
        r := runPipeline(t, sample, func(o *Options) { o.JSONOut = out })
        if r.exit != ExitOK {
                t.Fatalf("exit=%d\n%s", r.exit, r.out)
        }
        data, err := os.ReadFile(out)
        if err != nil {
                t.Fatal(err)
        }
        blob := string(data)
        for _, w := range []string{
                `"input_path"`, `"working_path"`, `"sha256"`, `"imphash"`, `"language"`,
                `"flags"`, `"die"`, `"generic"`, `"unpacking"`, `"families"`,
                `"extractor"`, `"classification": "SalatStealer"`, `"tool_version"`,
        } {
                if !strings.Contains(blob, w) {
                        t.Errorf("JSON report missing %s", w)
                }
        }
        // The unpack chain must record the step and its output hash.
        if !strings.Contains(blob, `"output_sha256"`) {
                t.Error("unpack step missing output_sha256")
        }
}
