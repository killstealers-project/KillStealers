// LummaExtractor — KillStealers family extractor for Lumma Stealer
// (native x86 core; MaaS commodity stealer, 2022–2026, Microsoft-led C2
// seizures May 2025, Europol/Bitsight-linked disruptions 2026).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [Lumma] progress lines;
//      LummaStealer_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational
//      failures.
//
// What this extractor targets (from the v0.3.2 analysis of the R00-K
// recovery corpus, work/analysis/lumma-stealer):
//
//   * the NATIVE CORE (the recovered second-stage payload). The core stores
//     its strings in cleartext for runtime hashing: a build-wide hex-pair
//     table, the base-36 alphabet, the dynamic-resolution API-name cluster,
//     and the two 32-hex request literals — the request uid and the
//     campaign id that every exfil POST carries (uid=…&cid=…, WinHTTP
//     POST /main). Byte-verified in the 2026-04 core
//     (sha256 1ec23927346873cf…, uid 224a02cd4db4c27f37230f0a4080fcb3 at
//     file+0x4cc7d, cid 0d5b0d6e95037f7d0d4d809554f3b6d0 at file+0x4ccce —
//     the exact pair the source research captured leaving the host).
//     The 2026 generation does NOT store the C2 in the core: the crypter
//     layer hands the C2 to the core at runtime through its config/key
//     buffer (R00-K: WinHttpConnect(L"genusgq.best", 80), POST /main).
//     This is documented, not guessed around.
//
//   * the CRYPTER-PACKED DELIVERY FORM (the shipped 18.4 MB sample). The
//     loader stub carries the API-hash constants (VirtualAlloc
//     0x1BC2C88A, VirtualProtect 0x5337DD3C, VirtualFree 0xFD08D565), the
//     "App.exe" module name and a 245-name decoy export-name table
//     ("_AcceptDispatcher@12", "CacheBindConfig", …). The payload, config
//     and key material live in the ent>7.9 .rdata/.data blobs and are
//     decrypted by the reflective loader at runtime — statically
//     identified here, config honestly NOT extracted.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "LummaStealer"
)

// Core-form anchors (byte-verified in the 2026-04 core build).
var (
	hexPairTable = []byte("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
	base36Alph   = []byte("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")

	apiCluster = []string{
		"CreateThread", "ExitProcess", "GetCurrentProcessId", "GetCurrentThreadId",
		"GetDiskFreeSpaceA", "GetDiskFreeSpaceExA", "GetExitCodeProcess",
		"GlobalLock", "GlobalUnlock", "BitBlt", "CreateCompatibleBitmap",
		"CreateCompatibleDC", "CreateDIBSection", "DeleteDC", "DeleteObject",
		"GetCurrentObject", "GetObjectW", "SelectObject", "CoCreateInstance",
		"CoInitialize", "CoInitializeSecurity", "CoSetProxyBlanket",
		"CoTaskMemAlloc", "CoTaskMemFree", "CoUninitialize", "CloseClipboard",
		"GetClipboardData", "GetSystemMetrics", "GetWindowRect",
		"OpenClipboard", "ReleaseDC", "SHGetFileInfoW",
	}
	coreAPIMin = 14
)

// Crypter-form anchors (byte-verified in the 18.4 MB delivery form).
var (
	hashVirtualAlloc   = []byte{0x8A, 0xC8, 0xC2, 0x1B} // 0x1BC2C88A LE
	hashVirtualProtect = []byte{0x3C, 0xDD, 0x37, 0x53} // 0x5337DD3C LE
	hashVirtualFree    = []byte{0x65, 0xD5, 0x08, 0xFD} // 0xFD08D565 LE
	appExeName         = []byte("App.exe")
	decoyCluster       = []string{
		"_AcceptDispatcher@12", "AcceptVerifier", "CacheBindConfig",
		"ArchiveCorrectSetting", "AllocateDispatcherSafe",
		"_CertificateInitialize@0", "CertificateManager", "CheckList",
		"_CompressEnableCertificate@24", "ArchiveEncrypter",
	}
)

var (
	hex32Re  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	decoyAtN = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]{4,30}@(?:4|8|12|16|20|24)\x00`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Lumma] usage: lummaextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Lumma] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[Lumma] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[Lumma] not a PE file; nothing to do")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[Lumma] %v\n", err)
		return rep.EmitChecked()
	}

	// ---- identification gates (family-specific anchors only) ---------------
	coreAPI := countCluster(data, apiCluster)
	hasHexTable := bytes.Contains(data, hexPairTable)
	hasBase36 := bytes.Contains(data, base36Alph)
	isCore := hasHexTable && hasBase36 && coreAPI >= coreAPIMin

	hashHits := countAll(data, hashVirtualAlloc) +
		countAll(data, hashVirtualProtect) +
		countAll(data, hashVirtualFree)
	decoyHits := countCluster(data, decoyCluster)
	decoyTotal := len(decoyAtN.FindAll(data, -1))
	isCrypter := hashHits >= 2 && (decoyHits >= 3 || decoyTotal >= 20) &&
		bytes.Contains(data, appExeName)

	if !isCore && !isCrypter {
		fmt.Printf("[Lumma] no Lumma markers (hex-table=%v base36=%v api=%d hashdwords=%d decoys=%d/%d); not this family\n",
			hasHexTable, hasBase36, coreAPI, hashHits, decoyHits, decoyTotal)
		return rep.EmitChecked()
	}
	rep.Identified = true

	fields := map[string]any{}
	switch {
	case isCore:
		analyzeCore(rep, pe, data, fields, coreAPI)
	case isCrypter:
		analyzeCrypterForm(rep, pe, data, fields, hashHits, decoyTotal)
	}

	rep.Config = fields
	fmt.Printf("[Lumma] identified=true variant=%s api_hits=%d\n",
		rep.Variant, numField(rep, "api_cluster_hits"))
	return rep.EmitChecked()
}

// analyzeCore extracts the static per-build identifiers from the native core.
func analyzeCore(rep *grabberkit.Report, pe *grabberkit.PEFile, data []byte,
	fields map[string]any, coreAPI int) {
	rep.Variant = "native core (recovered stage; 2026 generation)"

	// the two 32-hex request literals, in .rdata order: uid first, cid second
	// (order verified against the source research's captured request pair).
	var hexLits []string
	for _, s := range grabberkit.ASCIIStrings(data, 32) {
		if len(s) == 32 && hex32Re.MatchString(s) {
			hexLits = append(hexLits, s)
		}
	}
	hexLits = dedupe(hexLits)
	if len(hexLits) >= 1 {
		fields["request_uid"] = hexLits[0]
		rep.Iocs.Other = append(rep.Iocs.Other, "uid="+hexLits[0])
	}
	if len(hexLits) >= 2 {
		fields["campaign_id"] = hexLits[1]
		rep.Iocs.Other = append(rep.Iocs.Other, "cid="+hexLits[1])
	}
	fields["hex32_literals"] = hexLits

	// API-name cluster present in the core (runtime-hash resolution table)
	var present []string
	for _, a := range apiCluster {
		if bytes.Contains(data, []byte(a)) {
			present = append(present, a)
		}
	}
	fields["api_cluster_hits"] = coreAPI
	fields["api_inventory"] = present
	fields["base36_alphabet"] = true
	fields["hex_pair_table"] = true

	// section census
	fields["sections"] = sectionCensus(pe)

	// full short-string inventory of the core (the core's .rdata is tiny)
	strs := grabberkit.ASCIIStrings(data, 5)
	sort.Strings(strs)
	if len(strs) > 400 {
		strs = strs[:400]
	}
	fields["strings_sample"] = strs

	rep.ConfigNotes = "2026-generation Lumma core: the C2 is handed to the core at " +
		"runtime by the crypter's config/key buffer (R00-K: WinHttpConnect " +
		"L\"genusgq.best\" port 80, POST /main with uid/cid forms), so it is not " +
		"statically present in the core bytes — the per-build request uid and " +
		"campaign id recovered here are the static part of the same exchange. " +
		"Earlier self-contained generations (XOR-base64 / ChaCha20 C2 arrays in " +
		".rdata) are documented in RULES_SOURCES.md but are not part of this " +
		"material."
	rep.Notes = "Runtime C2 (source research, dynamic): genusgq.best:80 POST /main " +
		"(uid=<request_uid>&cid=<campaign_id>); included as attributed context, " +
		"not recovered from these bytes."
}

// analyzeCrypterForm identifies the packed delivery form without pretending
// its runtime-decrypted payload is statically recoverable.
func analyzeCrypterForm(rep *grabberkit.Report, pe *grabberkit.PEFile, data []byte,
	fields map[string]any, hashHits, decoyTotal int) {
	rep.Variant = "crypter-packed delivery form"

	fields["api_hash_dwords"] = hashHits
	fields["decoy_export_names"] = decoyTotal
	fields["module_name"] = "App.exe"
	var present []string
	for _, d := range decoyCluster {
		if bytes.Contains(data, []byte(d)) {
			present = append(present, d)
		}
	}
	fields["decoy_anchors"] = present
	fields["sections"] = sectionCensus(pe)

	rep.ConfigNotes = "Lumma crypter delivery form: payload, config and key " +
		"material sit in the high-entropy .data/.rsrc blobs and are decrypted " +
		"at runtime by the API-hash reflective loader (the second stage is " +
		"memory-resident). Static extraction is out of scope by design; run " +
		"the recovered core through this extractor instead."
}

// ------------------------------------------------------------ helpers ----

func sectionCensus(pe *grabberkit.PEFile) []string {
	var secs []string
	for _, s := range pe.Sections {
		secs = append(secs, fmt.Sprintf("%s(v %#x/r %#x)", s.Name, s.VirtualSize, s.RawSize))
	}
	return secs
}

func countCluster(data []byte, cluster []string) int {
	n := 0
	for _, s := range cluster {
		if bytes.Contains(data, []byte(s)) {
			n++
		}
	}
	return n
}

func countAll(data, pat []byte) int {
	n := 0
	for off := 0; off+4 <= len(data); {
		i := bytes.Index(data[off:], pat)
		if i < 0 {
			break
		}
		n++
		off += i + 1
	}
	return n
}

func dedupe(ss []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range ss {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func numField(rep *grabberkit.Report, key string) int {
	if v, ok := rep.Config[key]; ok {
		if n, ok := v.(int); ok {
			return n
		}
	}
	return 0
}

var _ = strings.TrimSpace
