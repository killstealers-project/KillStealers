// MysticExtractor — KillStealers family extractor for Mystic Stealer
// (info-stealer-as-a-service first advertised April 2023, $150/month;
// C client + Django panel, per Zscaler/InQuest research of June 2023).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [Mystic] progress lines;
//	MysticStealer_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// What this extractor targets (from the v0.3.5 analysis of the 6-sample
// corpus, 100% static — the sample is never executed):
//
//   - the morphed MSVC C builds (the canonical wild form). The seller's
//     "morpher" recompiles per build: random project dirs (PDB
//     "G:\Projects\stealer\<rand>\tmp_compiler\output.pdb"), polymorphic
//     ADVobfuscator-style stack strings (per-string add/xor/sub imm8 loops
//     over inline-built byte tables) and runtime-computed constants.
//   - the C2 endpoint storage of the Sept-2023 generation: a 3-4 block
//     blob (24/32 bytes, .rdata/.data) holding a NUL-terminated C2 URL
//     string, encrypted with a *modified XTEA*: 32 rounds, sum seeded
//     0xC6EF3720 and stepped by 0x9E3779B9 (encoded as add 0x61C88647),
//     with four per-build 32-bit constants replacing the key schedule and
//     no "+v0" term:
//     v1 -= ((v0<<4)+K0) ^ ((v0>>5)+K1) ^ (sum+v0)
//     v0 -= ((v1<<4)+K2) ^ ((v1>>5)+K3) ^ (sum+v1)   // K3 may subtract
//     The round code leaves the four constants as immediates next to a
//     shl 4 / shr 5 pair, so the extractor recovers K0..K3 straight from
//     the instruction stream, then brute-forces every file offset as a
//     candidate blob (first block must decrypt to "http"/"https") —
//     identification and extraction are cryptographic, not cosmetic.
//     Byte-verified on the corpus build: constants
//     {0x3d7965ba, 0x38dbbd97, 0x45c6f3ac, -0x065f1070} decrypt the
//     24-byte blob at .rdata+0x10eb0 to "http://138.201.200.124".
//   - the stack-string loops of the classic (March-2023) form: the
//     decoder re-derives the plaintext tables from the mov-immediate
//     stores preceding each loop (recovered corpus strings include
//     "encrypted_key", "SQLite format 3", zlib "1.2.13").
//   - the MinGW-w64 x64 generation (Nov 2023, GCC 13.2, DWARF debug
//     sections intact, "project.cpp" COFF overlay, big encrypted .data
//     table) and the IExpress SFX delivery form (payload names
//     1Sd13MT2.exe / 7Sf8iL96.exe inside a deliberately corrupted-CAB
//     package) are identified and their boundaries documented.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "MysticStealer"
)

// xteaK is one recovered modified-XTEA key set (per-build material).
type xteaK struct {
	k0, k1, k2, k3 uint32
	off            int // file offset of the round code
	subK3          bool
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Mystic] usage: mysticextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Mystic] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[Mystic] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[Mystic] not a PE file; nothing to do")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[Mystic] %v\n", err)
		return rep.EmitChecked()
	}

	// ---- structural anchors ------------------------------------------------
	pdbRe := regexp.MustCompile(`[A-Za-z]:\\Projects\\stealer\\[^\x00]{1,90}`)
	pdb := ""
	if m := pdbRe.Find(data); m != nil {
		pdb = string(m)
	}
	stackStrings := scanStackStringLoops(data)
	keys := scanXTEARounds(data)
	mingw := bytes.Contains(data, []byte("GCC: (Rev2, Built by MSYS2 project)")) ||
		bytes.Contains(data, []byte("mingw-w64"))
	helloMagic := countLE32(data, 0x946F19B5) > 0 // C2 hello constant (runtime-built in some builds)
	vmCensus := censusVMStrings(data)
	iexpress := bytes.Contains(data, []byte("IExpress")) && bytes.Contains(data, []byte("RUNPROGRAM"))
	debugBuild := bytes.Contains(data, []byte("scammymamont")) &&
		bytes.Contains(data, []byte("source\\repos\\")) // the corpus operator's MSVC debug companion build

	// Per the project's delivery-form convention (Meduza/AgentTesla rounds),
	// wrapper layers with no Mystic-specific static anchor (the IExpress SFX
	// packager is shared with the Oksi campaign) are NOT claimed; they are
	// documented as boundaries in the family doc instead.
	identified := pdb != "" || len(keys) > 0 || helloMagic ||
		len(stackStrings) >= 3 || debugBuild ||
		(mingw && bytes.Contains(data, []byte("project.cpp")) && hasDwarfSections(pe))
	if !identified {
		if iexpress {
			fmt.Println("[Mystic] IExpress SFX delivery wrapper without a Mystic-specific anchor; not claiming (documented boundary)")
		}
		fmt.Printf("[Mystic] no Mystic anchors (pdb=%v xtea=%d stackstr=%d mingw=%v dbg=%v); not this family\n",
			pdb != "", len(keys), len(stackStrings), mingw, debugBuild)
		return rep.EmitChecked()
	}
	rep.Identified = true
	fields := map[string]any{}
	rep.Variant = "morphed MSVC C build (Mystic stealer client)"
	if pdb != "" {
		fields["pdb_path"] = pdb
		rep.Iocs.Other = append(rep.Iocs.Other, "pdb:"+pdb)
	}
	if mingw {
		fields["mingw_generation"] = true
		rep.Variant = "MinGW-w64 x64 generation (GCC 13.2, DWARF intact)"
	}
	if debugBuild {
		fields["debug_companion_build"] = true
		rep.Variant = "same-generation MSVC debug build (Project7 / scammymamont)"
	}
	fields["stack_strings_recovered"] = len(stackStrings)
	fields["vm_vendor_strings"] = vmCensus
	if helloMagic {
		fields["c2_hello_magic_0x946f19b5"] = true
	}

	// ---- the C2: modified-XTEA key recovery + brute-force decrypt ----------
	var c2s []string
	for _, k := range keys {
		rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
			Scheme: "modified-XTEA (32 rounds, sum=0xC6EF3720, delta=0x9E3779B9)",
			KeyHex: fmt.Sprintf("%08x %08x %08x %08x%s", k.k0, k.k1, k.k2, k.k3, map[bool]string{true: " (K3 subtracted)", false: ""}[k.subK3]),
			Notes: fmt.Sprintf("per-build constant set from the round code at file offset %#x; "+
				"replaces the XTEA key schedule, no +v0 term; decrypts the 24/32-byte C2 blob to a NUL-terminated URL", k.off),
		})
		found := bruteC2(data, k)
		for _, u := range found {
			if !contains(c2s, u) {
				c2s = append(c2s, u)
			}
		}
	}
	if len(c2s) > 0 {
		fields["c2_endpoints"] = c2s
		for _, u := range c2s {
			rep.AddIoc(u)
		}
	}

	// ---- stack strings (classic form) --------------------------------------
	var interesting []string
	for _, s := range stackStrings {
		if len(s) >= 6 && len(s) <= 200 {
			interesting = append(interesting, s)
		}
	}
	if len(interesting) > 0 {
		fields["stack_strings"] = interesting
	}

	// ---- section census ----------------------------------------------------
	var secs []string
	for _, s := range pe.Sections {
		secs = append(secs, fmt.Sprintf("%s(v %#x/r %#x)", s.Name, s.VirtualSize, s.RawSize))
	}
	fields["sections"] = secs

	rep.Config = fields
	rep.ConfigNotes = "Mystic Stealer: morphed C builds carry the C2 URL in a " +
		"3-4 block modified-XTEA-encrypted blob (four per-build constants recovered " +
		"straight from the round code; decrypted endpoints listed in c2_endpoints when " +
		"present) plus ADVobfuscator-style stack strings. The full feature config is " +
		"delivered by the C2 after an RC4 key exchange (C2 sends 256 key bytes; hello " +
		"magic 0x946F19B5) and is therefore not present in the binary. The MinGW x64 " +
		"generation carries an encrypted .data table (offset table + high-entropy blob, " +
		"not statically decoded this round) and the IExpress delivery form wraps the " +
		"payloads in a deliberately corrupted CAB package - both boundaries documented."
	rep.Notes = "Material: 6-sample corpus (2x morphed MSVC x86 builds Mar/Sep 2023 incl. " +
		"the PDB 'G:\\Projects\\stealer\\oGnSUE7arNOZser\\tmp_compiler\\output.pdb', 1x same-day " +
		"MSVC debug build 'C:\\Users\\scammymamont\\source\\repos\\Project7\\Debug\\Project7.pdb', " +
		"2x MinGW-w64 GCC 13.2 x64 builds Nov 2023, 1x IExpress SFX). XTEA chain and C2 " +
		"recovery byte-verified against the Sep-2023 build's own bytes " +
		"(constants 3d7965ba/38dbbd97/45c6f3ac/065f1070-sub -> http://138.201.200.124). " +
		"Family background per Zscaler/InQuest ThreatLabz (June 2023): $150/month MaaS, " +
		"40 browsers, 70+ extensions, custom binary protocol, RC4 session keys, binary " +
		"expiry epochs, Pafish-derived CPUID anti-VM."
	return rep.EmitChecked()
}

// ------------------------------------------------------------ XTEA hunt ----

// scanXTEARounds finds the modified-XTEA decrypt round code around every
// 0x61C88647 occurrence (the round code lays out as shl 4 / shr 5 / add K0 /
// add K1 / xor / lea / xor / sub ... shl 4 / shr 5 / add K2 / sub K3 ... with
// the delta update inside the same basic block) and harvests the constant
// set; the decrypt replay validates the candidate.
func scanXTEARounds(data []byte) []xteaK {
	var out []xteaK
	delta := le32(0x61C88647)
	for i := 0; i+4 <= len(data); i++ {
		if !bytes.Equal(data[i:i+4], delta) {
			continue
		}
		lo := i - 96
		if lo < 0 {
			lo = 0
		}
		hi := i + 96
		if hi > len(data) {
			hi = len(data)
		}
		k := parseXTEAWindow(data[lo:hi])
		if k != nil && !dupKey(out, *k) {
			k.off = lo
			out = append(out, *k)
		}
		if len(out) > 12 {
			break
		}
	}
	return out
}

// parseXTEAWindow extracts one candidate constant set: a shl r/m32,4 must be
// present, and the first four large add/sub imm32 values after it are taken
// as K0..K3 in code order (shift instructions in between are skipped so
// their displacement bytes are not misread as opcodes; a wrong assignment
// simply fails the brute-force gate and is discarded).
func parseXTEAWindow(w []byte) *xteaK {
	shlAt := -1
	for i := 0; i+2 < len(w); i++ {
		if w[i] == 0xC1 && (w[i+1]>>3)&7 == 4 && w[i+2] == 0x04 {
			shlAt = i
			break
		}
	}
	if shlAt < 0 {
		return nil
	}
	var imms []struct {
		val uint32
		sub bool
	}
	j := shlAt + 3
	for j+5 <= len(w) && len(imms) < 4 {
		switch {
		case w[j] == 0xC1 && j+2 < len(w) && (w[j+2] == 0x04 || w[j+2] == 0x05):
			j += 3 // shift r/m32, imm8 - not an immediate source
		case w[j] == 0x05 || w[j] == 0x2D: // add/sub eax, imm32 (short form)
			v := binary.LittleEndian.Uint32(w[j+1 : j+5])
			if v > 0x10000 {
				imms = append(imms, struct {
					val uint32
					sub bool
				}{v, w[j] == 0x2D})
				j += 4
			}
			j++
		case w[j] == 0x81 && j+6 <= len(w): // add/sub r/m32, imm32
			reg := (w[j+1] >> 3) & 7
			if reg == 0 || reg == 5 {
				v := binary.LittleEndian.Uint32(w[j+2 : j+6])
				if v > 0x10000 {
					imms = append(imms, struct {
						val uint32
						sub bool
					}{v, reg == 5})
					j += 5
				}
			}
			j++
		default:
			j++
		}
	}
	if len(imms) < 4 {
		return nil
	}
	if imms[0].sub || imms[1].sub || imms[2].sub {
		return nil
	}
	k3 := imms[3].val
	if imms[3].sub {
		k3 = -imms[3].val
	}
	return &xteaK{k0: imms[0].val, k1: imms[1].val, k2: imms[2].val, k3: k3, subK3: imms[3].sub}
}

func dupKey(keys []xteaK, k xteaK) bool {
	for _, e := range keys {
		if e == k {
			return true
		}
	}
	return false
}

// xteaDecryptBlock runs the recovered modified-XTEA decrypt rounds.
func xteaDecryptBlock(v0, v1 uint32, k xteaK) (uint32, uint32) {
	const sumInit uint32 = 0xC6EF3720
	const step uint32 = 0x61C88647
	s := sumInit
	for r := 0; r < 32; r++ {
		t := v0<<4 + k.k0
		u := v0>>5 + k.k1
		v1 = v1 - (t ^ u ^ (s + v0))
		t = v1<<4 + k.k2
		u = v1>>5 + k.k3
		v0 = v0 - (t ^ u ^ (s + v1))
		s += step
	}
	return v0, v1
}

// bruteC2 decrypts candidate blobs at every file offset: block 0 must yield
// an "http" prefix, then up to 4 blocks are decrypted to a NUL-terminated
// string.
func bruteC2(data []byte, k xteaK) []string {
	var out []string
	for off := 0; off+8 <= len(data); off++ {
		v0 := binary.LittleEndian.Uint32(data[off : off+4])
		v1 := binary.LittleEndian.Uint32(data[off+4 : off+8])
		d0, _ := xteaDecryptBlock(v0, v1, k)
		b := []byte{byte(d0), byte(d0 >> 8), byte(d0 >> 16), byte(d0 >> 24)}
		if !bytes.HasPrefix(b, []byte("http")) {
			continue
		}
		var sb []byte
		for n := 0; n < 4 && off+8*n+8 <= len(data); n++ {
			a := binary.LittleEndian.Uint32(data[off+8*n : off+8*n+4])
			bv := binary.LittleEndian.Uint32(data[off+8*n+4 : off+8*n+8])
			x, y := xteaDecryptBlock(a, bv, k)
			sb = append(sb, byte(x), byte(x>>8), byte(x>>16), byte(x>>24), byte(y), byte(y>>8), byte(y>>16), byte(y>>24))
		}
		if idx := bytes.IndexByte(sb, 0); idx > 4 {
			s := string(sb[:idx])
			if isURLish(s) {
				out = append(out, s)
				if len(out) > 8 {
					return out
				}
			}
		}
	}
	return out
}

func isURLish(s string) bool {
	if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
		return false
	}
	for _, c := range s {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return len(s) >= 10 && len(s) <= 40
}

// ------------------------------------------------------- stack strings ----

// scanStackStringLoops finds the morpher's per-string loops:
// mov al,[base+idx+disp] ; add|xor|sub al,imm ; mov [base+idx+disp2],al ;
// inc idx ; cmp idx,imm ; jl — and replays them over the mov-immediate
// dword stores that precede the loop (the ciphertext table).
func scanStackStringLoops(data []byte) []string {
	var out []string
	for i := 0; i+18 < len(data); i++ {
		// mov al, [reg2+ecx+disp8]: 8A 44 XX disp  (modrm 0x44 = mod01 reg=al rm=100 sib)
		if data[i] != 0x8A || data[i+1] != 0x44 {
			continue
		}
		sib := data[i+2]
		if sib != 0x0D && sib != 0x0C && sib != 0x15 && sib != 0x14 { // ebp/esp + ecx/edx
			continue
		}
		srcDisp := int(int8(data[i+3]))
		j := i + 4
		if j+2 >= len(data) {
			continue
		}
		var op byte
		var key byte
		if data[j] == 0x04 { // add al, imm8
			op, key = '+', data[j+1]
			j += 2
		} else if data[j] == 0x34 { // xor al, imm8
			op, key = '^', data[j+1]
			j += 2
		} else if data[j] == 0x2C { // sub al, imm8
			op, key = '-', data[j+1]
			j += 2
		} else {
			continue
		}
		// mov [reg2+ecx+disp2], al: 88 44 sib disp
		if data[j] != 0x88 || data[j+1] != 0x44 || data[j+2] != sib {
			continue
		}
		j += 4
		// inc ecx (0x41), cmp ecx, imm8 (83 F9 ib), jl (7C xx)
		if j+5 >= len(data) || data[j] != 0x41 || data[j+1] != 0x83 || data[j+2] != 0xF9 || data[j+4] != 0x7C {
			continue
		}
		n := int(data[j+3])
		if n < 5 || n > 0x60 {
			continue
		}
		// ciphertext table: mov dword [ebp+disp8], imm32 (C7 45 dd iiiiiiii)
		table := map[int]byte{}
		start := i - 7*n - 64
		if start < 0 {
			start = 0
		}
		for p := start; p+7 <= i; p++ {
			if data[p] == 0xC7 && data[p+1] == 0x45 {
				disp := int(int8(data[p+2]))
				v := binary.LittleEndian.Uint32(data[p+3 : p+7])
				for b := 0; b < 4; b++ {
					table[disp+b] = byte(v >> (8 * uint(b)))
				}
			}
		}
		var sb []byte
		ok := true
		for x := 0; x < n; x++ {
			c, found := table[srcDisp+x]
			if !found {
				ok = false
				break
			}
			switch op {
			case '+':
				c += key
			case '^':
				c ^= key
			case '-':
				c -= key
			}
			sb = append(sb, c)
		}
		if ok && len(sb) > 0 && grabberkit.IsMostlyPrintable(sb) {
			out = append(out, string(sb))
		}
	}
	seen := map[string]bool{}
	var uniq []string
	for _, s := range out {
		if !seen[s] {
			seen[s] = true
			uniq = append(uniq, s)
		}
	}
	return uniq
}

// ---------------------------------------------------------------- misc ----

// hasDwarfSections reports whether the PE carries the /NN long-name COFF
// debug sections (DWARF) typical of the Mystic MinGW generation.
func hasDwarfSections(pe *grabberkit.PEFile) bool {
	for _, s := range pe.Sections {
		if len(s.Name) > 0 && s.Name[0] == '/' {
			return true
		}
	}
	return false
}

func censusVMStrings(data []byte) []string {
	var out []string
	for _, v := range []string{"VMwareVMware", "VBoxVBoxVBox", "XenVMMXenVMM", "KVMKVMKVM", "Microsoft Hv", "prl hyperv"} {
		if bytes.Contains(data, []byte(v)) {
			out = append(out, v)
		}
	}
	return out
}

func countLE32(data []byte, v uint32) int {
	return bytes.Count(data, le32(v))
}

func le32(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

func contains(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}
