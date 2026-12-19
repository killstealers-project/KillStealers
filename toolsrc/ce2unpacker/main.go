// CE2-Unpacker - KillStealers STAND-IN stub for the ConfuserEx2 mapping
// (config/unpackers.json). It satisfies the unpacker contract and
// demonstrates the spec's own example flow: ConfuserEx2 detected -> run
// CE2-Unpacker -> re-scan -> family scoring on the output.
//
// It simulates the result of de-protection by scrubbing the
// ConfusedByAttribute lineage marker that the generic ConfuserEx/
// ConfuserEx2 rules key on. Replace this stub with the real ConfuserEx2
// unpacker when it lands in tools/.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var scrubs = []string{
	"ConfusedByAttribute", // ConfuserEx lineage artifact
	"Confuser.Core ",      // builder namespace string
}

// utf16le renders s as UTF-16LE bytes (the .NET metadata heap encoding).
func utf16le(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for _, c := range s {
		out = append(out, byte(c), byte(c>>8))
	}
	return out
}

func scrubAll(data []byte, marker []byte) int {
	n := 0
	for {
		i := indexOf(data, marker)
		if i < 0 {
			return n
		}
		for j := i; j < i+len(marker); j++ {
			data[j] = 0
		}
		n++
	}
}

func indexOf(data, pat []byte) int {
	for i := 0; i+len(pat) <= len(data); i++ {
		match := true
		for j := range pat {
			if data[i+j] != pat[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func main() {
	in, outDir := parseArgs(os.Args[1:])
	data, err := os.ReadFile(in)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[stub-ce2] cannot read input: %s\n", err)
		os.Exit(2)
	}
	fmt.Printf("[stub-ce2] simulating ConfuserEx2 de-protection on %s (%d bytes)\n", in, len(data))

	total := 0
	for _, s := range scrubs {
		total += scrubAll(data, []byte(s))  // ASCII/UTF-8 copies
		total += scrubAll(data, utf16le(s)) // UTF-16 metadata copies
	}
	fmt.Printf("[stub-ce2] scrubbed %d marker occurrence(s)\n", total)

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "[stub-ce2] cannot create output dir: %s\n", err)
		os.Exit(2)
	}
	base := filepath.Base(in)
	if strings.HasSuffix(base, ".bin") {
		base = strings.TrimSuffix(base, ".bin")
	}
	out := filepath.Join(outDir, base+"_unpacked.bin")
	if err := os.WriteFile(out, data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "[stub-ce2] cannot write output: %s\n", err)
		os.Exit(3)
	}
	fmt.Printf("[stub-ce2] wrote %s (%d bytes)\n", out, len(data))
	fmt.Printf("KSUNPACK:OUTPUT:%s\n", out)
}

func parseArgs(args []string) (in, out string) {
	in = ""
	out = "."
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--out":
			if i+1 < len(args) {
				i++
				out = args[i]
			}
		default:
			if in == "" {
				in = args[i]
			}
		}
	}
	if in == "" {
		fmt.Fprintln(os.Stderr, "usage: CE2-Unpacker <input> --out <dir>")
		os.Exit(1)
	}
	return in, out
}
