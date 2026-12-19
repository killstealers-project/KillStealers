package yara

import (
        "fmt"
        "path/filepath"
        "strconv"
        "strings"

        "killstealers/internal/proc"
)

// CLIEngine shells out to the yara command-line scanner, one rule file
// per invocation:
//
//      yara --print-meta --print-namespace RULES_FILE TARGET
//
// 4.5.2 output (verified empirically):
//
//      default:TestRule [family="SalatStealer",weight =5] t.bin
//
// The parser is deliberately tolerant of exit-code differences between
// yara versions (some builds exit 1 on "no match"): stdout lines are the
// source of truth, stderr only promotes to an error when nothing parsed.
type CLIEngine struct {
        bin string
}

// NewCLIEngine returns an engine that will invoke the yara binary at bin.
func NewCLIEngine(bin string) *CLIEngine { return &CLIEngine{bin: bin} }

// Name implements Engine.
func (e *CLIEngine) Name() string { return "yara-cli (" + filepath.Base(e.bin) + ")" }

// Bin exposes the resolved binary path (used by the doctor subcommand
// for version probes).
func (e *CLIEngine) Bin() string { return e.bin }

// ScanFile implements Engine.
func (e *CLIEngine) ScanFile(target string, rules RuleFile) ScanResult {
        res := ScanResult{RuleFile: rules}
        r := proc.Run(e.bin, []string{"--print-meta", "--print-namespace", rules.Path, target},
                proc.Options{Timeout: scanTimeout})

        if r.TimedOut {
                res.ScanError = "yara scan timed out"
                return res
        }
        if strings.TrimSpace(r.Stdout) == "" && strings.TrimSpace(r.Stderr) != "" && r.ExitCode != 0 {
                res.CompileError = firstErrorLine(r.Stderr)
                if res.CompileError == "" {
                        res.ScanError = strings.TrimSpace(r.Stderr)
                }
                return res
        }
        res.Matches = parseCLIOutput(r.Stdout)
        return res
}

// firstErrorLine extracts the first "error: ..." line from yara stderr.
func firstErrorLine(stderr string) string {
        for _, line := range strings.Split(stderr, "\n") {
                l := strings.TrimSpace(line)
                if strings.HasPrefix(l, "error:") || strings.Contains(l, "error:") {
                        return l
                }
        }
        return ""
}

// parseCLIOutput parses the yara CLI's stdout lines into Match values.
func parseCLIOutput(out string) []Match {
        var ms []Match
        for _, line := range strings.Split(out, "\n") {
                line = strings.TrimRight(line, "\r")
                if strings.TrimSpace(line) == "" {
                        continue
                }
                if strings.HasPrefix(line, "[") || strings.Contains(line, "--") && !strings.Contains(line, " ") {
                        // Some versions print section headers; ignore.
                        continue
                }
                m, ok := parseCLILine(line)
                if ok {
                        ms = append(ms, m)
                }
        }
        return ms
}

func parseCLILine(line string) (Match, bool) {
        m := Match{}
        rest := line
        // Strip the "namespace:" prefix emitted with --print-namespace.
        if i := strings.IndexByte(rest, ':'); i >= 0 && !strings.Contains(rest[:i], " ") && !strings.Contains(rest[:i], "\\") {
                rest = rest[i+1:]
        }
        // Rule identifier: up to first space.
        sp := strings.IndexByte(rest, ' ')
        if sp < 0 {
                if rest == "" {
                        return m, false
                }
                m.Rule = rest
                return m, true
        }
        m.Rule = rest[:sp]
        rest = rest[sp+1:]
        // Optional "[metas]" block, then the target path.
        if strings.HasPrefix(rest, "[") {
                metaBlock, tail, ok := takeBracketed(rest)
                if !ok {
                        return m, false
                }
                m.Metas = parseMetaBlock(metaBlock)
                rest = tail
        }
        // Whatever remains is the scanned target path; ignore it.
        _ = rest
        return m, true
}

// takeBracketed splits "..... ] tail" at the closing bracket, honouring
// double-quoted strings so meta values containing ']' survive.
func takeBracketed(s string) (block string, tail string, ok bool) {
        inQuote := false
        esc := false
        for i := 1; i < len(s); i++ { // s[0] == '['
                c := s[i]
                if esc {
                        esc = false
                        continue
                }
                switch c {
                case '\\':
                        if inQuote {
                                esc = true
                        }
                case '"':
                        inQuote = !inQuote
                case ']':
                        if !inQuote {
                                return s[1:i], s[i+1:], true
                        }
                }
        }
        return "", "", false
}

// parseMetaBlock parses `family="SalatStealer",weight =5,d=1` (also handles
// escaped quotes inside string values).
func parseMetaBlock(block string) []Meta {
        var metas []Meta
        var parts []string
        inQuote, esc := false, false
        depth := 0
        cur := strings.Builder{}
        for _, c := range block {
                if esc {
                        cur.WriteRune(c)
                        esc = false
                        continue
                }
                switch c {
                case '\\':
                        if inQuote {
                                cur.WriteRune(c)
                                esc = true
                        } else {
                                cur.WriteRune(c)
                        }
                case '"':
                        inQuote = !inQuote
                        cur.WriteRune(c)
                case ',':
                        if inQuote || depth > 0 {
                                cur.WriteRune(c)
                        } else {
                                parts = append(parts, cur.String())
                                cur.Reset()
                        }
                default:
                        cur.WriteRune(c)
                }
        }
        parts = append(parts, cur.String())

        for _, p := range parts {
                p = strings.TrimSpace(p)
                if p == "" {
                        continue
                }
                eq := strings.IndexByte(p, '=')
                if eq < 0 {
                        continue
                }
                key := strings.TrimSpace(p[:eq])
                val := strings.TrimSpace(p[eq+1:])
                if key == "" {
                        continue
                }
                if strings.HasPrefix(val, `"`) && strings.HasSuffix(val, `"`) && len(val) >= 2 {
                        inner := val[1 : len(val)-1]
                        inner = strings.ReplaceAll(inner, `\"`, `"`)
                        inner = strings.ReplaceAll(inner, `\\`, `\`)
                        metas = append(metas, Meta{Key: key, Value: inner})
                        continue
                }
                if n, err := strconv.ParseInt(val, 10, 64); err == nil {
                        metas = append(metas, Meta{Key: key, Value: val, Int: n, IsInt: true})
                        continue
                }
                switch val {
                case "true", "false":
                        metas = append(metas, Meta{Key: key, Value: val})
                default:
                        metas = append(metas, Meta{Key: key, Value: val})
                }
        }
        return metas
}

// DiscoverCLI locates the yara binary: explicit bin, then the tools dir,
// then PATH (which also covers yara.exe on Windows via exec.LookPath).
func DiscoverCLI(bin string, dirs ...string) (*CLIEngine, error) {
        candidates := []string{}
        if bin != "" {
                candidates = append(candidates, bin)
        }
        candidates = append(candidates, "yara", "yara64", "yara.exe")
        for _, c := range candidates {
                if p, ok := proc.LookPath(c, dirs...); ok {
                        return NewCLIEngine(p), nil
                }
        }
        return nil, fmt.Errorf("yara binary not found (looked in %v and PATH); install YARA or pass --yara-bin", dirs)
}
