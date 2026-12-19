// AuraStealerExtractor — KillStealers real extractor for the AuraCorp
// AuraStealer MaaS infostealer (replaces the v0.2.0 stand-in stub, v0.4.2).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = working
// sample path, [Aura] progress lines, AuraStealer_extractor_output.json
// written to the CWD and announced with KSEXTRACT:JSONFILE:<path>, exit 0
// unless operationally broken.
//
// Material (rules/AuraStealer_suite.yar, byte-verified against the reference
// build c2aaba4e... / AuraStealer 1.8.0, build_id a2215fa6-bd44-4248-a2b9-):
//
//	native x64 C++ stealer, morphed .text, MurmurHash3 API hashing with the
//	0xDEADBEEF seed, XMM stack strings (movaps store density is the morphed-
//	code marker), AES-256-CBC config records stored as
//	[KEY 32][IV 16][LEN^MASK 4][MASK 4][CT].
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "AuraStealer"
)

// MurmurHash3 constants (LE byte order) and the AES S-box head.
var (
	murmurSeed = []byte{0xEF, 0xBE, 0xAD, 0xDE}
	murmurC1   = []byte{0x51, 0x2D, 0x9E, 0xCC}
	murmurC2   = []byte{0x93, 0x35, 0x87, 0x1B}
	aesSbox16  = []byte{0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76}
)

// movaps [rsp...] store forms (morphed XMM stack-string decryptor sites).
var movapsForms = [][]byte{
	{0x0F, 0x29, 0x44, 0x24},
	{0x0F, 0x29, 0x84, 0x24},
	{0x0F, 0x29, 0x04, 0x24},
}

var buildIDRe = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Aura] usage: auraextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Aura] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[Aura] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[Aura] not a PE file; not this family")
		return rep.EmitChecked()
	}
	if len(data) >= 20<<20 {
		fmt.Println("[Aura] above the size gate; not this family")
		return rep.EmitChecked()
	}

	fields := map[string]any{}
	notes := []string{}
	var comps []grabberkit.Comp

	hasSbox := bytes.Contains(data, aesSbox16)
	hasSeed := bytes.Contains(data, murmurSeed)
	hasC1 := bytes.Contains(data, murmurC1)
	hasC2 := bytes.Contains(data, murmurC2)
	murmurHits := 0
	for _, ok := range []bool{hasSeed, hasC1, hasC2} {
		if ok {
			murmurHits++
		}
	}
	movapsCount := 0
	for _, f := range movapsForms {
		movapsCount += bytes.Count(data, f)
	}

	// structural PE context (sections + gdiplus) for the family gate
	sections, importsGdiplus := peContext(data)

	if !(hasSbox && murmurHits >= 2) {
		fmt.Println("[Aura] no AuraStealer anchor combination; not this family")
		return rep.EmitChecked()
	}

	rep.Identified = true
	variant := "morphed native x64 core (AES + MurmurHash3(0xDEADBEEF) stack)"
	if sections > 0 && sections <= 6 && importsGdiplus {
		variant = "AuraStealer core (AES S-box + Murmur constants + gdiplus surface, <=6 sections)"
	} else {
		notes = append(notes, "AES+Murmur anchors present but the PE shape gate (gdiplus/<=6 sections) not satisfied - variant confidence reduced")
	}
	rep.Variant = variant
	fmt.Printf("[Aura] identified: %s\n", variant)

	fields["murmur_seed_deadbeef"] = hasSeed
	fields["murmur_constants"] = murmurHits
	fields["movaps_stack_store_count"] = movapsCount
	if b := buildIDRe.FindString(string(data)); b != "" {
		fields["build_id_candidates"] = b
	}
	if movapsCount > 300 {
		comps = append(comps, grabberkit.Comp{Type: "technique",
			Detail: "high-density XMM movaps stack-string decryptor sites (morphed code marker)"})
		notes = append(notes, "morphed .text: >300 movaps [rsp] store sites")
	} else {
		notes = append(notes, fmt.Sprintf("movaps store density %d (morphed-code heuristic threshold 300)", movapsCount))
	}

	// config records: [KEY 32][IV 16][LEN^MASK 4][MASK 4][CT]
	cfg, cfgOff, ok := recoverConfig(data)
	if ok {
		fields["config_blob_offset"] = fmt.Sprintf("0x%x", cfgOff)
		fields["config_record"] = cfg
		notes = append(notes, "AES-256-CBC config record decrypted (KEY/IV from blob header; LEN^MASK/MASK framing verified)")
	} else {
		notes = append(notes, "no [KEY][IV][LEN^MASK][MASK][CT] record decrypted on this layer (packed/morphed builds keep it in the decrypted stage)")
	}

	if len(notes) > 0 {
		rep.Notes = strings.Join(notes, "; ")
	}
	rep.Config = fields
	rep.Components = comps
	return rep.EmitChecked()
}

// recoverConfig scans for the documented record framing and decrypts the
// first record whose plaintext is mostly printable.
func recoverConfig(data []byte) (map[string]string, int, bool) {
	for off := 0; off+52+16 <= len(data); off++ {
		lenX := le32(data[off+48:])
		mask := le32(data[off+52-4:])
		ctLen := int(lenX ^ mask)
		if ctLen <= 16 || ctLen > 65536 || ctLen%16 != 0 {
			continue
		}
		if off+56+ctLen > len(data) {
			continue
		}
		key := data[off : off+32]
		iv := data[off+32 : off+48]
		ct := data[off+56 : off+56+ctLen]
		if pt, ok := grabberkit.AESCBCDecrypt(key, iv, ct); ok && grabberkit.IsMostlyPrintable(pt) {
			out := map[string]string{
				"key_hex": fmt.Sprintf("%x", key),
				"iv_hex":  fmt.Sprintf("%x", iv),
			}
			s := printablePrefix(pt)
			if len(s) > 0 {
				out["plaintext"] = s
			}
			return out, off, true
		}
	}
	return nil, 0, false
}

func le32(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func printablePrefix(b []byte) string {
	for i := 0; i < len(b); i++ {
		if b[i] < 0x20 || b[i] >= 0x7F {
			return strings.TrimRight(string(b[:i]), "\x00")
		}
	}
	return strings.TrimRight(string(b), "\x00")
}

// peContext returns the section count and whether gdiplus.dll is imported.
func peContext(data []byte) (int, bool) {
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		return 0, false
	}
	gdiplus := bytes.Contains(data, []byte("gdiplus.dll"))
	return len(pe.Sections), gdiplus
}
