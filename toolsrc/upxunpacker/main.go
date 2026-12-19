// UPX-Unpacker - KillStealers STAND-IN stub.
//
// This is a placeholder that satisfies the unpacker contract
// (input path + `--out <dir>`, writes an output PE, prints
// `KSUNPACK:OUTPUT:<path>`) so the pipeline can be exercised before the
// real UPX handler is wired in. It simulates unpacking by renaming the
// UPX0/UPX1/UPX2 section headers to standard compiler names - enough to
// drop the generic UPX signature on the re-scan and demonstrate the
// layered-unpacking loop. Replace with `upx -d` in
// config/unpackers.json when running against real samples.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	in, outDir := parseArgs(os.Args[1:])
	data, err := os.ReadFile(in)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[stub-upx] cannot read input: %s\n", err)
		os.Exit(2)
	}
	if len(data) < 0x400 || binary.LittleEndian.Uint16(data) != 0x5A4D {
		fmt.Fprintf(os.Stderr, "[stub-upx] input is not a PE\n")
		os.Exit(2)
	}
	fmt.Printf("[stub-upx] simulating UPX unpack on %s (%d bytes)\n", in, len(data))

	eLfanew := binary.LittleEndian.Uint32(data[0x3c:])
	numSec := int(binary.LittleEndian.Uint16(data[eLfanew+4+2:]))
	optSize := binary.LittleEndian.Uint16(data[eLfanew+4+16:])
	secStart := int(eLfanew) + 4 + 20 + int(optSize)

	renames := map[string]string{"UPX0": ".text", "UPX1": ".rdata", "UPX2": ".data"}
	renamed := 0
	for i := 0; i < numSec; i++ {
		off := secStart + i*40
		if off+8 > len(data) {
			break
		}
		name := strings.TrimRight(string(data[off:off+8]), "\x00")
		if new, ok := renames[name]; ok {
			var nb [8]byte
			copy(nb[:], new)
			copy(data[off:off+8], nb[:])
			renamed++
			fmt.Printf("[stub-upx] section %-4s -> %s\n", name, new)
		}
	}
	if renamed == 0 {
		fmt.Println("[stub-upx] no UPX sections found; copying input unchanged")
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "[stub-upx] cannot create output dir: %s\n", err)
		os.Exit(2)
	}
	base := filepath.Base(in)
	if strings.HasSuffix(base, ".bin") {
		base = strings.TrimSuffix(base, ".bin")
	}
	out := filepath.Join(outDir, base+"_unpacked.bin")
	if err := os.WriteFile(out, data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "[stub-upx] cannot write output: %s\n", err)
		os.Exit(3)
	}
	fmt.Printf("[stub-upx] wrote %s (%d bytes)\n", out, len(data))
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
		fmt.Fprintln(os.Stderr, "usage: UPX-Unpacker <input> --out <dir>")
		os.Exit(1)
	}
	_ = bytes.MinRead
	return in, out
}
