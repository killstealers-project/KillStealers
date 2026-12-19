// Package proc implements hardened subprocess execution for the external
// tools KillStealers shells out to (diec, unpackers, extractors, yara CLI).
//
// Hard rules (per the KillStealers spec, section 2):
//   - argument arrays only, never a shell string, so a hostile filename
//     can't inject;
//   - stdout/stderr are captured (and optionally streamed live), never
//     inherited;
//   - every invocation has a timeout; on expiry the whole process tree is
//     killed, not just the parent handle.
package proc

import (
        "bytes"
        "context"
        "errors"
        "fmt"
        "io"
        "os"
        "os/exec"
        "path/filepath"
        "runtime"
        "strings"
        "time"
)

// Result carries the captured output of one execution.
type Result struct {
        ExitCode   int
        Stdout     string
        Stderr     string
        TimedOut   bool
        DurationMS int64
        CmdLine    string // for reporting: shell-free arg list joined for display
}

// Options controls one execution.
type Options struct {
        Timeout time.Duration // zero means no timeout (not recommended)
        Live    io.Writer     // if non-nil, stdout is streamed here as it arrives
}

// ErrTimedOut is returned when the process had to be killed on timeout.
var ErrTimedOut = errors.New("process timed out")

// LookPath resolves an external tool binary by trying, in order:
// the literal path, the path with ".exe" appended, the path with ".exe"
// stripped, each of the given extra dirs (joined with the base name), and
// finally the system PATH. This keeps one config working across Windows
// (tool.exe) and Linux (tool).
//
// Launchability (see isLaunchable): on Unix a *discovered* candidate
// must carry an exec bit; on Windows every regular file is a candidate
// (Windows filesystems have no exec bit - the v0.1.0 mode&0111 check
// silently rejected every binary dropped into tools\, which is why
// yara.exe and diec.exe were "not found" there). An operator-supplied
// path (an explicit --yara-bin/--die-bin value containing a separator)
// is trusted on mere existence, so a precise exec error surfaces at
// run time instead of a bogus "not found".
func LookPath(bin string, dirs ...string) (string, bool) {
        // Ordered candidates. On non-Windows an extensionless variant leads
        // so a Windows binary sitting next to it (tools/Foo.exe) is never
        // picked and then fail with ENOEXEC. On Windows the literal path
        // leads and a ".exe" suffixed variant follows.
        ordered := []string{bin}
        lower := strings.ToLower(bin)
        if runtime.GOOS == "windows" {
                if !strings.HasSuffix(lower, ".exe") {
                        ordered = append(ordered, bin+".exe")
                }
        } else if strings.HasSuffix(lower, ".exe") {
                ordered = append([]string{strings.TrimSuffix(bin, ".exe")}, ordered...)
        }

        // An operator-supplied path (a value containing a separator) as
        // opposed to a bare tool name the pipeline is discovering:
        literal := strings.ContainsAny(bin, ":\\/")

        // Phase 1: literal paths (absolute or relative to cwd).
        for _, c := range ordered {
                st, err := os.Stat(c)
                if err != nil {
                        continue
                }
                if literal {
                        if !st.IsDir() {
                                return c, true
                        }
                } else if isLaunchable(st) {
                        return c, true
                }
        }

        // Phase 2: the given directories, in candidate order.
        for _, d := range dirs {
                if d == "" {
                        continue
                }
                for _, c := range ordered {
                        p := c
                        if !filepath.IsAbs(c) {
                                p = filepath.Join(d, filepath.Base(c))
                        }
                        if st, err := os.Stat(p); err == nil && isLaunchable(st) {
                                return p, true
                        }
                }
        }

        // Phase 3: the system PATH.
        for _, c := range ordered {
                if filepath.IsAbs(c) {
                        continue
                }
                if p, err := exec.LookPath(c); err == nil {
                        return p, true
                }
        }
        return "", false
}

// isLaunchable reports whether a stat-ed file may be executed as a tool.
// Windows filesystems have no executable permission bit; every regular
// file is a launch candidate and the loader applies PATHEXT semantics.
// Only Unix demands the exec bit for *discovered* candidates (explicit
// operator paths are exempt - see LookPath).
func isLaunchable(st os.FileInfo) bool {
        if st.IsDir() {
                return false
        }
        if runtime.GOOS == "windows" {
                return true
        }
        return st.Mode()&0111 != 0
}

// Run executes bin with args under the given options. It never uses a shell.
func Run(bin string, args []string, opts Options) Result {
        cmdLine := bin
        for _, a := range args {
                cmdLine += " " + a
        }
        res := Result{CmdLine: cmdLine, ExitCode: -1}

        ctx := context.Background()
        var cancel context.CancelFunc
        if opts.Timeout > 0 {
                ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
                defer cancel()
        }

        // CommandContext wires cmd.Cancel invocation into ctx expiry; the
        // custom Cancel below upgrades the default kill to a tree kill.
        cmd := exec.CommandContext(ctx, bin, args...)
        var stdout, stderr bytes.Buffer
        writers := []io.Writer{&stdout}
        if opts.Live != nil {
                writers = append(writers, opts.Live)
        }
        cmd.Stdout = io.MultiWriter(writers...)
        cmd.Stderr = &stderr

        // Kill the whole process tree when the context expires.
        cmd.Cancel = func() error {
                killTree(cmd.Process)
                return cmd.Process.Kill()
        }
        // Safety net: don't block forever on pipes held by grandchildren.
        cmd.WaitDelay = 5 * time.Second

        setupProcGroup(cmd)

        start := time.Now()
        err := cmd.Start()
        if err != nil {
                res.Stderr = err.Error()
                res.ExitCode = -1
                return res
        }
        err = cmd.Wait()
        res.DurationMS = time.Since(start).Milliseconds()
        res.Stdout = stdout.String()
        res.Stderr = stderr.String()
        if ctx.Err() == context.DeadlineExceeded {
                res.TimedOut = true
                res.Stderr += "\n" + ErrTimedOut.Error()
                return res
        }
        if err != nil {
                var ee *exec.ExitError
                if errors.As(err, &ee) {
                        res.ExitCode = ee.ExitCode()
                } else {
                        res.ExitCode = -1
                        res.Stderr += "\n" + err.Error()
                }
                return res
        }
        res.ExitCode = 0
        return res
}

// Exists reports whether a path points at a regular, executable-looking file.
func Exists(path string) bool {
        st, err := os.Stat(path)
        return err == nil && !st.IsDir()
}

// Errf formats a subprocess failure for display.
func (r Result) Errf(what string) error {
        if r.TimedOut {
                return fmt.Errorf("%s timed out after %d ms", what, r.DurationMS)
        }
        return fmt.Errorf("%s exited with code %d: %s", what, r.ExitCode, strings.TrimSpace(r.Stderr))
}
