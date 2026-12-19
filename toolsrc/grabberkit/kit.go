// Package grabberkit is the shared static-analysis framework for the
// KillStealers v0.3 family extractors.
//
// It centralizes everything the ~90 family extractors need so each remains a
// thin family-specific main: PE + .NET metadata parsing (including the
// dnlib-processed #US heap layout), PyInstaller CArchive/PYZ reading, the
// crypto toolbox (RC4/XOR/AES/3DES/ChaCha20/PBKDF2 with hand-rolled PBKDF2 so
// the kit stays stdlib-only), and the extractor output contract
// (EXTRACTOR_SPEC.md §3: argv[1] sample, [Family] progress lines,
// <Family>_extractor_output.json + KSEXTRACT:JSONFILE marker).
//
// Everything here is byte-level static parsing. Nothing in this package
// executes, loads, emulates or otherwise runs sample code.
package grabberkit

import (
	"crypto/sha256"
	"encoding/hex"
)

// Sha256Hex returns the hex sha256 of b.
func Sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Clamp returns n capped to [lo, hi].
func Clamp(n, lo, hi int) int {
	if n < lo {
		return lo
	}
	if n > hi {
		return hi
	}
	return n
}
