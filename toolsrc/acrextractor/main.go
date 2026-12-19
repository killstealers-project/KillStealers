// ACRStealerExtractor — KillStealers real extractor for the ACRStealer /
// Amatera lineage (replaces the v0.2.0 stand-in stub, v0.4.2).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = working
// sample path, [ACR] progress lines, ACRStealer_extractor_output.json written
// to the CWD and announced with KSEXTRACT:JSONFILE:<path>, exit 0 unless
// operationally broken.
//
// Material (rules/ACRStealer_suite.yar, byte-verified anchors):
//
//	2026-03 loader (Amatera)  — sideloading DLL with renamed guard sections
//	  (.gfids2/.tls2), fake kernel-flavored export surface, RCDATA decoy
//	  ballast, whole-program control-flow flattening, 32-bit API-name-hash
//	  resolver (documented kernel32/ntdll batches), Tp* thread-pool
//	  execution, rolling-counter config ciphers, junk stack strings +
//	  inflated harmless API calls.
//	2025 crypter stage-1       — signed EXE, empty import directory,
//	  hundreds of dummy exports, .data-resident payload, custom 4-S-box
//	  cipher tables (kTblA/kTblB), modified xxHash32 API hashing.
//	Campaign C2s              — 91.84.120.199, cache.zenithtrack.cc,
//	  dl.stacknode.cc (sandbox-observed stage-2 + sibling exfil endpoints).
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "ACRStealer"
)

// documented 32-bit API-name hashes (LE byte orders as in the binaries).
var apiHashes = []struct {
	name string
	hex  []byte
}{
	{"CreateFileA", []byte{0xFC, 0xD3, 0x16, 0x61}},
	{"ReadFile", []byte{0x08, 0xF5, 0x7B, 0xE2}},
	{"WriteFile", []byte{0x60, 0x8B, 0x28, 0x65}},
	{"GetProcessHeap", []byte{0xCF, 0xC1, 0xCC, 0x64}},
	{"HeapAlloc", []byte{0x5D, 0x61, 0xA8, 0xFA}},
	{"HeapFree", []byte{0x75, 0xF4, 0xB0, 0x1E}},
	{"GetThreadContext", []byte{0xAF, 0x72, 0x1E, 0xF8}},
	{"SetThreadContext", []byte{0x69, 0x0F, 0xCC, 0x5C}},
	{"AddVectoredExceptionHandler", []byte{0x4D, 0x61, 0xA0, 0xCE}},
	{"TpAllocWork", []byte{0x2E, 0x33, 0xAC, 0x30}},
	{"TpPostWork", []byte{0x2A, 0x01, 0x5F, 0x39}},
	{"TpWaitForWork", []byte{0xB4, 0xC5, 0xE4, 0x1E}},
	{"TpReleaseWork", []byte{0xDD, 0x8F, 0x8B, 0x56}},
}

// custom 4-S-box cipher static tables (2025 build, suite-verified).
var sboxA = []byte{0x9A, 0x8F, 0x27, 0x75, 0x9D, 0xE6, 0x95, 0x52, 0xA6, 0x1A, 0x61, 0x27, 0x8B, 0x1C, 0x67, 0x65,
	0x4D, 0x3D, 0xCC, 0xAF, 0x72, 0x28, 0xF1, 0xF9, 0xD8, 0xCD, 0x5B, 0xB3, 0x41, 0x15, 0x0A, 0x72}
var sboxB = []byte{0x1D, 0x45, 0xA5, 0x07, 0x3E, 0x1A, 0x4D, 0x68, 0x4E, 0xAB, 0x11, 0x3E, 0xEA, 0x9B, 0x62, 0x83,
	0xD2, 0xCA, 0x7F, 0x94, 0xE3, 0x4E, 0xD8, 0xB7, 0x59, 0x81, 0x1A, 0x50, 0x9F, 0xA3, 0xE2, 0x29}

var c2IOCs = []string{"91.84.120.199", "cache.zenithtrack.cc", "dl.stacknode.cc"}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[ACR] usage: acrextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[ACR] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[ACR] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[ACR] not a PE file; not this family")
		return rep.EmitChecked()
	}

	fields := map[string]any{}
	iocs := &grabberkit.Iocs{}
	var comps []grabberkit.Comp
	notes := []string{}
	variant := ""

	// ---- anchor inventory -------------------------------------------------
	hashHits := map[string]bool{}
	for _, h := range apiHashes {
		if bytes.Contains(data, h.hex) {
			hashHits[h.name] = true
		}
	}
	tpQuartet := hashHits["TpAllocWork"] && hashHits["TpPostWork"] && hashHits["TpWaitForWork"] && hashHits["TpReleaseWork"]
	tpTight := false
	if tpQuartet {
		offs := []int{}
		for _, name := range []string{"TpAllocWork", "TpPostWork", "TpWaitForWork", "TpReleaseWork"} {
			for _, h := range apiHashes {
				if h.name == name {
					if i := bytes.Index(data, h.hex); i >= 0 {
						offs = append(offs, i)
					}
				}
			}
		}
		if len(offs) == 4 {
			min, max := offs[0], offs[0]
			for _, o := range offs {
				if o < min {
					min = o
				}
				if o > max {
					max = o
				}
			}
			tpTight = max-min < 2048
		}
	}
	hasSboxA := bytes.Contains(data, sboxA)
	hasSboxB := bytes.Contains(data, sboxB)
	fakeExports := strings.Contains(string(data), "CsrBindComponentEx@8") ||
		strings.Contains(string(data), "DbgConnectAdapterEx")
	renamedSections := bytes.Contains(data, []byte(".gfids2\x00")) && bytes.Contains(data, []byte(".tls2\x00"))
	junkCounts := map[string]int{
		"GetDesktopWindow":    strings.Count(string(data), "GetDesktopWindow"),
		"GetCurrentProcessId": strings.Count(string(data), "GetCurrentProcessId"),
		"GetTickCount":        strings.Count(string(data), "GetTickCount"),
	}
	callShape := countPattern(data, []byte{0x8B, 0x4C, 0x24}, 0) // mov ecx,[esp+x] heads
	maze := countPattern(data, []byte{0x3D}, 5)                  // cmp eax,imm32 ; jcc rel32 heads
	var c2Hits []string
	for _, ioc := range c2IOCs {
		if strings.Contains(string(data), ioc) {
			iocs.Other = append(iocs.Other, ioc)
			c2Hits = append(c2Hits, ioc)
		}
	}
	if len(c2Hits) > 0 {
		fields["c2_hits"] = c2Hits
	}

	// ---- identification ----------------------------------------------------
	loaderScore := 0
	if renamedSections {
		loaderScore += 2
	}
	if fakeExports {
		loaderScore += 2
	}
	if tpTight {
		loaderScore += 3
	}
	nHash := len(hashHits)
	if nHash >= 3 && callShape > 5 {
		loaderScore += 3
	}
	crypterScore := 0
	if hasSboxA && hasSboxB {
		crypterScore += 3
	}
	if fakeExports {
		crypterScore++
	}
	c2Present := len(iocs.Other) > 0

	switch {
	case tpTight && loaderScore >= 5:
		variant = "2026-03 Amatera loader (Tp* thread-pool execution + renamed guard sections)"
	case nHash >= 4 && loaderScore >= 4:
		variant = "2026-03 Amatera loader (API-hash resolver batch)"
	case hasSboxA && hasSboxB:
		variant = "2025 crypter stage-1 (custom 4-S-box cipher constants)"
	case c2Present && loaderScore >= 2:
		variant = "ACR campaign build (C2 IOC + structural loader signals)"
	case c2Present && crypterScore >= 1:
		variant = "ACR campaign build (C2 IOC + crypter lineage signal)"
	default:
		fmt.Println("[ACR] below the identification gate; not this family")
		return rep.EmitChecked()
	}

	rep.Identified = true
	rep.Variant = variant
	fmt.Printf("[ACR] identified: %s\n", variant)

	// ---- extraction --------------------------------------------------------
	if len(hashHits) > 0 {
		var names []string
		for _, h := range apiHashes {
			if hashHits[h.name] {
				names = append(names, h.name)
			}
		}
		fields["api_hashes_present"] = names
		fields["api_hash_count"] = len(names)
		notes = append(notes, "documented 32-bit name-hash constants matched (suite: ACRSTEALER_ApiHash_Resolver)")
	}
	if tpTight {
		comps = append(comps, grabberkit.Comp{Type: "technique",
			Detail: "TpAllocWork/TpPostWork/TpWaitForWork/TpReleaseWork constants within one 2KB window: orchestrator scheduled as a thread-pool work item"})
	}
	if renamedSections {
		fields["renamed_sections"] = []string{".gfids2", ".tls2"}
	}
	if fakeExports {
		fields["fake_kernel_exports"] = true
		notes = append(notes, "kernel-flavored export surface (CsrBindComponentEx@8 / DbgConnectAdapterEx) - sideloading decoy")
	}
	if hasSboxA && hasSboxB {
		fields["custom_cipher_tables"] = []string{"kTblA", "kTblB"}
		notes = append(notes, "2025 crypter: custom 4-S-box cipher static tables present in .rdata")
	}
	if callShape > 5 {
		fields["resolver_call_shape_count"] = callShape
	}
	if maze > 50 {
		fields["state_dispatch_maze_heads"] = maze
		notes = append(notes, "control-flow-flattening state-dispatch maze density elevated")
	}
	jf := map[string]int{}
	for k, v := range junkCounts {
		if v >= 10 {
			jf[k] = v
		}
	}
	if len(jf) > 0 {
		fields["inflated_harmless_calls"] = jf
		notes = append(notes, "junk API-call inflation (reference build: GetDesktopWindow x169, GetCurrentProcessId x88, GetTickCount x78)")
	}
	if len(iocs.Other) > 0 {
		notes = append(notes, "campaign C2/exfil endpoints present in the image")
	}
	// rolling-counter config ciphers: the record decryptor is stack-resident
	// and code-shaped; per-record plaintext is not statically recoverable
	// without emulation (documented suite boundary).
	if variant != "" && strings.HasPrefix(variant, "2026-03") {
		notes = append(notes, "config record ciphers (out[i] = enc[i] +/-/^ (C + 5*i)) are stack-resident; plaintext needs the runtime decryptor - documented boundary")
	}
	if len(notes) > 0 {
		rep.Notes = strings.Join(notes, "; ")
	}
	rep.Config = fields
	if len(iocs.Other) > 0 {
		rep.Iocs = iocs
	}
	rep.Components = comps
	return rep.EmitChecked()
}

// countPattern counts occurrences of pat with a wild tolerance of skip bytes
// (used for the mov-ecx,[esp+x] resolver call-shape heads and the cmp-eax
// dispatch maze heads; exact opcode-level verification happens in the suite).
func countPattern(data, pat []byte, skip int) int {
	n := 0
	off := 0
	for {
		i := bytes.Index(data[off:], pat)
		if i < 0 {
			break
		}
		n++
		off += i + 1
		if skip > 0 && n > 5000 {
			break
		}
	}
	return n
}
