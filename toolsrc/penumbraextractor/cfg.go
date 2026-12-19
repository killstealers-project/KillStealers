// cfg.go — UMRBLCFG config blob handling, re-derived from the kit
// documentation (writeup §4/§6, progress.md "CONFIRMED FINDINGS"):
//
//	struct layout (nominal 853 bytes in the payload's .rdata):
//	  +0x000  16-byte sentinel  "UMRBLCFG" DE AD BE EF 01 02 03 04
//	  +0x010  32-byte AES-256 key            (zeroed in loader-embedded builds)
//	  +0x030  12-byte GCM nonce              (zeroed in loader-embedded builds)
//	  +0x03C  fields: [1-byte len][ciphertext][16-byte GCM tag]
//	          len counts ct+tag; all fields share the single key/nonce pair
//
//	field slot map (offsets relative to the sentinel; roles √ are
//	value-verified, roles ? are tentative, inferred from LoadSettings
//	log-string pairings):
//	  +0x3C webhook √   +0x13C version ?   +0x17C mutex ?
//	  +0x1D1 killurl ?   +0x251 webhook2 √  +0x3B4 delay ?
//
//	key resolution order (writeup §6): CLI --keyfile / --key-hex →
//	44-byte RT handoff resource → blob key at struct+0x10.
//
//	The authenticated scan attempts AES-256-GCM Open at every
//	[len][ct][tag] offset in a 0x400 window after the sentinel; only
//	builder-encrypted fields can pass the tag check, so no reported value
//	can be a false positive. A second "reference sentinel" constant block
//	whose key slot is ASCII text is rejected via the printable-fraction
//	heuristic (real random keys < 0.5 printable, text >= 0.5).
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"os"
)

var umrblcfgSentinel = []byte{
	'U', 'M', 'R', 'B', 'L', 'C', 'F', 'G',
	0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04,
}

// slotMap: documented field offsets relative to the sentinel.
var slotMap = map[int]struct {
	role      string
	tentative bool
}{
	0x3C:  {role: "webhook", tentative: false},
	0x13C: {role: "version", tentative: true},
	0x17C: {role: "mutex", tentative: true},
	0x1D1: {role: "killurl", tentative: true},
	0x251: {role: "webhook2", tentative: false},
	0x3B4: {role: "delay", tentative: true},
}

// documentedStructSize is the struct length LoadSettings copies (853
// bytes per the kit writeup). The authenticated scan window (0x400)
// is wider because the documented delay slot at +0x3B4 lies past it —
// a quirk of the kit's own numbers that the scan window covers.
const (
	documentedStructSize = 853
	scanWindow           = 0x400
)

type sentinelCandidate struct {
	offset     int
	printable  float64 // printable fraction of the +0x10 key slot
	allZeroKey bool
	rejected   bool // reference-sentinel block (ASCII key slot)
}

type configField struct {
	Role      string
	Offset    int // absolute file offset of the length byte
	RelOffset int // offset relative to the sentinel
	Tentative bool
	Plaintext string
}

type configResult struct {
	SentinelOffset int
	StructSize     int
	Key            []byte
	Nonce          []byte
	KeySource      string // "cli-keyfile" | "cli-key-hex" | "resource11" | "blob"
	KeySourceOff   int    // file offset of the resource/keyfile data (if any)
	Fields         []configField
	Attempts       int
	Warnings       []string
}

// kindFor names the component the config was recovered from.
func (c *configResult) kindFor(res *result) string {
	return res.kind
}

// findSentinelCandidates scans the whole file for the 16-byte magic and
// classifies each occurrence (reference block vs config struct).
func findSentinelCandidates(data []byte) []sentinelCandidate {
	var out []sentinelCandidate
	for off := 0; off+16 <= len(data); off++ {
		if !bytes.Equal(data[off:off+16], umrblcfgSentinel) {
			continue
		}
		c := sentinelCandidate{offset: off}
		if off+0x30+12 <= len(data) {
			key := data[off+0x10 : off+0x30]
			printable := 0
			zero := true
			for _, b := range key {
				if b >= 0x20 && b < 0x7F {
					printable++
				}
				if b != 0 {
					zero = false
				}
			}
			c.printable = float64(printable) / float64(len(key))
			c.allZeroKey = zero
			// reference constant block: ASCII text in the "key slot"
			// (real random keys are < 0.5 printable, text >= 0.5)
			c.rejected = c.printable >= 0.5
		}
		out = append(out, c)
	}
	return out
}

// gcmOpen authenticates ct||tag with AES-256-GCM (12-byte nonce).
func gcmOpen(key, nonce, ct, tag []byte) ([]byte, bool) {
	if len(key) != 32 || len(nonce) != 12 {
		return nil, false
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}
	combined := make([]byte, 0, len(ct)+len(tag))
	combined = append(combined, ct...)
	combined = append(combined, tag...)
	pt, err := g.Open(nil, nonce, combined, nil)
	if err != nil {
		return nil, false
	}
	return pt, true
}

// resolveExternalKey implements the two CLI key sources of the kit
// resolution order: --keyfile (44-byte handoff file: 32 key + 12 nonce)
// and --key-hex (88 hex chars = the same 44 bytes).
func resolveExternalKey(opts *options) (key, nonce []byte, source string, offset int, warn string) {
	if opts.keyfile != "" {
		kd, err := os.ReadFile(opts.keyfile)
		if err != nil {
			return nil, nil, "", 0, fmt.Sprintf("keyfile %s unreadable: %v", opts.keyfile, err)
		}
		if len(kd) < 44 {
			return nil, nil, "", 0, fmt.Sprintf("keyfile %s is %d bytes, need >= 44 (32 key + 12 nonce)", opts.keyfile, len(kd))
		}
		return kd[:32], kd[32:44], "cli-keyfile", 0, ""
	}
	if opts.keyHex != "" {
		h := opts.keyHex
		if len(h) != 88 {
			return nil, nil, "", 0, fmt.Sprintf("--key-hex must be 88 hex chars (44 bytes), got %d", len(h))
		}
		var raw []byte
		for i := 0; i+2 <= len(h); i += 2 {
			hi := hexVal(h[i])
			lo := hexVal(h[i+1])
			if hi < 0 || lo < 0 {
				return nil, nil, "", 0, "--key-hex is not valid hexadecimal"
			}
			raw = append(raw, byte(hi<<4|lo))
		}
		return raw[:32], raw[32:44], "cli-key-hex", 0, ""
	}
	return nil, nil, "", 0, ""
}

func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// tryExtractConfig runs the full key-resolution + authenticated scan.
// Returns nil when no field authenticates (unbuilt template, keyless
// build, or no sentinel at all).
func tryExtractConfig(res *result, data []byte, pi *peInfo, opts *options) *configResult {
	res.sentinelCandidates = findSentinelCandidates(data)
	candidates := res.sentinelCandidates
	for _, c := range candidates {
		if c.rejected {
			res.warnings = append(res.warnings,
				fmt.Sprintf("reference sentinel block ignored at 0x%X (ASCII key slot, printable fraction %.2f)",
					c.offset, c.printable))
		}
	}
	if len(candidates) == 0 {
		return nil
	}

	// ---- key resolution (kit order) --------------------------------------
	var key, nonce []byte
	var source string
	var srcOffset int
	warn := ""
	key, nonce, source, srcOffset, warn = resolveExternalKey(opts)
	if warn != "" {
		res.warnings = append(res.warnings, warn)
	}
	if key == nil && pi != nil {
		if kr := findKeyResource(pi); kr != nil {
			key = data[kr.fileOffset : kr.fileOffset+32]
			nonce = data[kr.fileOffset+32 : kr.fileOffset+44]
			source = "resource11"
			srcOffset = int(kr.fileOffset)
		}
	}

	cfg := &configResult{StructSize: documentedStructSize, Warnings: []string{}}

	// ---- per-candidate authenticated scan ---------------------------------
	for _, c := range candidates {
		if c.rejected {
			continue
		}
		k, n := key, nonce
		src := source
		srcOff := srcOffset
		if k == nil {
			// blob key fallback (standalone built payloads embed it)
			if c.offset+0x3C <= len(data) {
				bk := data[c.offset+0x10 : c.offset+0x30]
				bn := data[c.offset+0x30 : c.offset+0x3C]
				if !c.allZeroKey {
					k, n, src = bk, bn, "blob"
					srcOff = c.offset + 0x10
				} else if len(candidates) == 1 {
					res.warnings = append(res.warnings,
						"blob key slot zeroed (loader-embedded or template build) and no loader key provided — try --keyfile/--key-hex or run against the packaged exe")
				}
			}
		}
		if k == nil {
			continue
		}
		usedKey := k
		usedNonce := n
		cfg.Key = append([]byte{}, usedKey...)
		cfg.Nonce = append([]byte{}, usedNonce...)
		cfg.KeySource = src
		cfg.KeySourceOff = srcOff

		start := c.offset + 0x10 // scan the whole documented window
		end := c.offset + scanWindow
		if end > len(data) {
			end = len(data)
		}
		for o := start; o < end; o++ {
			l := int(data[o])
			if l < 0x10 { // len counts ct+tag; 0x10 is the empty-field floor
				continue
			}
			if o+1+l > end {
				continue
			}
			cfg.Attempts++
			ct := data[o+1 : o+1+l-16]
			tag := data[o+1+l-16 : o+1+l]
			pt, ok := gcmOpen(usedKey, usedNonce, ct, tag)
			if !ok {
				continue
			}
			rel := o - c.offset
			slot, known := slotMap[rel]
			f := configField{
				Offset:    o,
				RelOffset: rel,
				Plaintext: string(pt),
			}
			if known {
				f.Role = slot.role
				f.Tentative = slot.tentative
			} else {
				f.Role = fmt.Sprintf("field@+0x%X", rel)
				f.Tentative = true
			}
			cfg.Fields = append(cfg.Fields, f)
		}
		if len(cfg.Fields) > 0 {
			cfg.SentinelOffset = c.offset
			res.warnings = append(res.warnings, cfg.Warnings...)
			return cfg
		}
	}
	return nil
}

// templateDetected reports whether every candidate sentinel carries a
// fully zeroed body (unbuilt builder template: sentinel present, key and
// field regions all zero).
func templateDetected(data []byte, candidates []sentinelCandidate) bool {
	if len(candidates) == 0 {
		return false
	}
	anyReal := false
	for _, c := range candidates {
		if c.rejected {
			continue
		}
		if !c.allZeroKey {
			anyReal = true
			continue
		}
		end := c.offset + scanWindow
		if end > len(data) {
			end = len(data)
		}
		for o := c.offset + 0x10; o < end; o++ {
			if data[o] != 0 {
				return false // zeroed key but non-zero body: not a template
			}
		}
	}
	return !anyReal
}

// ---------------------------------------------------------------------
// marker-string detectors (the YARA suite's anchors, wide+ascii)
// ---------------------------------------------------------------------

func utf16Bytes(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for _, c := range s {
		out = append(out, byte(c), byte(c>>8))
	}
	return out
}

func hasWideOrASCII(data []byte, s string) (wide, ascii bool) {
	wide = bytes.Index(data, utf16Bytes(s)) >= 0
	ascii = bytes.Index(data, []byte(s)) >= 0
	return
}

// hasLoaderStrings mirrors Penumbra_Loader_Stage: 1 of the env-namespace
// strings + 1 of the drop-name format strings.
func hasLoaderStrings(data []byte) bool {
	env := false
	for _, s := range []string{"PENUMBRA_KEYFILE", "PENUMBRA_AV_DONE"} {
		if w, a := hasWideOrASCII(data, s); w || a {
			env = true
			break
		}
	}
	drop := false
	for _, s := range []string{"Pen%08x.exe", "PenK%08x.k"} {
		if w, a := hasWideOrASCII(data, s); w || a {
			drop = true
			break
		}
	}
	return env && drop
}

// hasPayloadStrings mirrors Penumbra_Payload_Stage: 2 of the env-reader
// anchors + 1 of the webhook/LoadSettings logs or the sentinel.
func hasPayloadStrings(data []byte) bool {
	hits := 0
	for _, s := range []string{"PENUMBRA_SI_NAME", "PENUMBRA_SI_UUID", "PENUMBRA_AV_DONE", "PENUMBRA_ANTIVM_"} {
		if bytes.Index(data, []byte(s)) >= 0 {
			hits++
		}
	}
	if hits < 2 {
		return false
	}
	for _, s := range []string{"Process: webhook is empty, exit",
		"LoadSettings: webhook decrypt failed (wrong key?)"} {
		if bytes.Index(data, []byte(s)) >= 0 {
			return true
		}
	}
	return bytes.Index(data, umrblcfgSentinel) >= 0
}

// hasHostStrings mirrors Penumbra_ClickOnce_Host.
func hasHostStrings(data []byte) bool {
	for _, s := range []string{"PenumbraHost", "BaseDirectory", "ProcessStartInfo"} {
		if bytes.Index(data, []byte(s)) < 0 {
			return false
		}
	}
	return bytes.Index(data, utf16Bytes("Penumbra.exe")) >= 0
}

// uint16LE is a tiny convenience used by the LNK parser (chain.go).
func uint16LE(b []byte) uint16 { return binary.LittleEndian.Uint16(b) }
