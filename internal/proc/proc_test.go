package proc

import (
        "os"
        "path/filepath"
        "runtime"
        "strings"
        "testing"
        "time"
)

func TestLookPathFindsExtensionlessOnUnix(t *testing.T) {
        if runtime.GOOS == "windows" {
                t.Skip("unix-specific")
        }
        dir := t.TempDir()
        // Both a Windows binary and a Linux binary in the same dir: the
        // extensionless variant must win when asked for the .exe name.
        if err := os.WriteFile(filepath.Join(dir, "foo.exe"), []byte("MZfake"), 0o755); err != nil {
                t.Fatal(err)
        }
        if err := os.WriteFile(filepath.Join(dir, "foo"), []byte("#!/bin/sh\n"), 0o755); err != nil {
                t.Fatal(err)
        }
        p, ok := LookPath("foo.exe", dir)
        if !ok {
                t.Fatal("expected to find foo")
        }
        if strings.HasSuffix(p, ".exe") {
                t.Errorf("resolved %q (the Windows binary) - the extensionless variant must win", p)
        }
}

func TestLookPathMiss(t *testing.T) {
        if _, ok := LookPath("definitely-not-a-killstealers-tool-xyz"); ok {
                t.Error("unexpected find")
        }
}

// TestLookPathDiscoversNonExecLiteral is the regression test for the
// v0.1.0 Windows bug (yara.exe/diec.exe in tools\ were invisible): an
// operator-supplied path must resolve even when the file carries no exec
// bit, matching how tools\yara.exe arrives on a Windows box (zip
// extraction grants no execute permissions there - there is no such bit).
func TestLookPathDiscoversNonExecLiteral(t *testing.T) {
        dir := t.TempDir()
        name := filepath.Join(dir, "yara.exe")
        if err := os.WriteFile(name, []byte("MZfake"), 0o644); err != nil {
                t.Fatal(err)
        }
        p, ok := LookPath(name)
        if !ok {
                t.Fatal("explicit non-executable tool path was rejected (v0.1.0 regression)")
        }
        if p != name {
                t.Errorf("resolved %q, want %q", p, name)
        }
}

// TestLookPathBareNameNeedsExecBitOnUnix pins the Unix discovery
// behaviour: a bare name is only auto-discovered in a lookup dir when
// the file is launchable there (the exec-bit guard is Unix-only by
// design; on Windows isLaunchable short-circuits to true).
func TestLookPathBareNameNeedsExecBitOnUnix(t *testing.T) {
        if runtime.GOOS == "windows" {
                t.Skip("unix-specific")
        }
        // A probe name that can never collide with anything on the real PATH.
        const probe = "killstealers-test-probe-xyz"
        dir := t.TempDir()
        noluck := filepath.Join(dir, probe)
        if err := os.WriteFile(noluck, []byte("MZfake"), 0o644); err != nil {
                t.Fatal(err)
        }
        if _, ok := LookPath(probe, dir); ok {
                t.Error("bare name must not be discovered without the exec bit on Unix")
        }
        if err := os.Chmod(noluck, 0o755); err != nil {
                t.Fatal(err)
        }
        if p, ok := LookPath(probe, dir); !ok || p != noluck {
                t.Errorf("after chmod 0755, want %q, got %q (found=%v)", noluck, p, ok)
        }
}

func TestRunCapturesStdout(t *testing.T) {
        r := Run("/bin/echo", []string{"hello", "a;b&c|d>e"}, Options{})
        if r.ExitCode != 0 || r.TimedOut {
                t.Fatalf("run failed: %+v", r)
        }
        if !strings.Contains(r.Stdout, "hello a;b&c|d>e") {
                t.Errorf("stdout = %q; the argument must survive uninterpreted (no shell)", r.Stdout)
        }
}

func TestRunExitCodeAndStderr(t *testing.T) {
        r := Run("/bin/sh", []string{"-c", "echo boom >&2; exit 3"}, Options{})
        if r.ExitCode != 3 {
                t.Errorf("exit = %d, want 3", r.ExitCode)
        }
        if !strings.Contains(r.Stderr, "boom") {
                t.Errorf("stderr = %q", r.Stderr)
        }
}

func TestRunTimeoutKills(t *testing.T) {
        start := time.Now()
        r := Run("/bin/sh", []string{"-c", "sleep 10"}, Options{Timeout: 300 * time.Millisecond})
        if !r.TimedOut {
                t.Error("expected timeout")
        }
        if time.Since(start) > 3*time.Second {
                t.Errorf("process tree was not killed promptly (%s)", time.Since(start))
        }
}

func TestRunMissingBinary(t *testing.T) {
        r := Run("/definitely/not/here", []string{}, Options{})
        if r.ExitCode != -1 {
                t.Errorf("exit = %d, want -1", r.ExitCode)
        }
        if r.Stderr == "" {
                t.Error("expected error text in stderr")
        }
}
