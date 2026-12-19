// RaccoonV2Extractor — KillStealers family extractor for Raccoon Stealer v2
// ("Record Breaker" / "Marksman": the C-language rewrite of the Raccoon MaaS,
// first seen 2022-07-03 after the v1 takedown; per Zscaler ThreatLabz
// (July 2022) and Sekoia (June 2022) research).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [RaccoonV2] progress lines;
//	RaccoonStealerV2_extractor_output.json written to the CWD and announced
//	with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//	the sample is not this family); non-zero only for operational failures.
//
// What this extractor targets (from the v0.3.5 analysis of the 4-sample
// corpus, 100% static — the sample is never executed):
//
//   - the MSG_NET .NET crypter delivery form: a small loader (types
//     MSG_NET.Eugene / MSG_NET.Angelo / MSG_NET.RemoteObjects) that
//     carries the stealer as CLR static arrays (`<PrivateImplementation
//     Details>` __StaticArrayInitTypeSize=NNN fields mapped via the
//     FieldRVA table). In the corpus build the layout is
//     [1196-byte array][82432-byte RC4 payload][16-byte key], the payload
//     decrypting with textbook RC4 straight to an MZ PE. The extractor
//     walks the FieldRVA table, tries every [blob][16-byte key] adjacency
//     as an RC4 combination and gates on the MZ signature — a
//     cryptographic unpack: the recovered inner PE (corpus sha256
//     56e5bf81da8dcea83b9b34352d67428e602ee199feaa58162de3e2eef22188c1,
//     an unpacked Nov-2023 Raccoon v2 build) is dumped as an artifact.
//   - the unpacked native form (or the artifact above): the marker
//     census — feature flags sgnl_/tlgrm_/ews_/grbr_/dscrd_/wlts_/
//     scrnsht_/sstmnfo_/xtntns_, the "machineId="/"&configId=" beacon
//     format, the S-1-5-18 SYSTEM check, MachineGuid, the
//     Content-Type set — plus the per-build configId (a standalone
//     32-hex-char C-string; corpus key 8401e21bbb0060afb24ce21fda90f5cb,
//     the RC4 key the sample beacons to its C2) and the per-build random
//     named-object table (MTX* mutexes, SMPHR_* semaphores, WTMR_*
//     waitable timers, ev_* events, reg* values).
//   - the classic base64+RC4 string storage of the 2022 generation is
//     attempted with the research-documented keys ("edinayarossiya" for
//     generic strings; the recovered configId for C2 lists) against
//     every base64 candidate in the binary.
//   - the remaining delivery forms (native crypters with unnamed
//     high-entropy sections; a VB6 crypter with keyboard-mashed version
//     info) are identified with their packed-layer boundary documented.
package main

import (
	"bytes"
	"crypto/rc4"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.1.0"
	familyLabel = "RaccoonStealerV2"
)

var (
	b64Re      = regexp.MustCompile(`[A-Za-z0-9+/]{8,}={0,2}`)
	configRe   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	mtxRe      = regexp.MustCompile(`^(MTX|SMPHR_|WTMR_)[A-Za-z0-9_]{4,16}$`)
	payloadRe  = regexp.MustCompile(`[A-Za-z0-9]{6,12}\.exe`)
	featureSet = []string{"sgnl_", "tlgrm_", "ews_", "grbr_", "dscrd_", "wlts_",
		"scrnsht_", "sstmnfo_", "xtntns_"}
	knownKeys = []string{"edinayarossiya"}
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[RaccoonV2] usage: raccoonv2extractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[RaccoonV2] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[RaccoonV2] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[RaccoonV2] not a PE file; nothing to do")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[RaccoonV2] %v\n", err)
		return rep.EmitChecked()
	}

	fields := map[string]any{}

	// ---- stage 1: the .NET crypter (MSG_NET) unpack ------------------------
	var inner []byte
	if pe.IsDotNet() {
		inner = tryMsgNetUnpack(pe, data, rep, fields)
	}

	// ---- stage 2: marker census on the working image (inner if recovered) --
	work := data
	workTag := "outer sample"
	if inner != nil {
		work = inner
		workTag = "unpacked inner payload"
		fmt.Printf("[RaccoonV2] analyzing %s (%d bytes)\n", workTag, len(work))
	}

	strong, weak := censusMarkers(work)
	// v1.1.0 (v0.4.2 double-check): the marker quorum is ALWAYS required.
	// The previous `&& inner == nil` bypass let any MSG_NET-unpackable
	// .NET sample with zero Raccoon markers identify (four Destiny-Stealer
	// builds in the corpus); a recovered inner payload is now only the
	// working image for the census, never identification on its own.
	if !markerQuorum(strong, weak) {
		// Per the project's delivery-form convention (Meduza/AgentTesla
		// rounds), wrapper layers without a Raccoon-specific static anchor
		// (the VB6 crypter and the unnamed-section native crypters are
		// generic campaign tooling) are NOT claimed; they are documented as
		// boundaries in the family doc.
		if vb6Crypter(data) || nativeCrypterShape(pe) {
			fmt.Println("[RaccoonV2] packed delivery wrapper without a Raccoon-specific anchor; not claiming (documented boundary)")
		} else {
			fmt.Println("[RaccoonV2] no Raccoon v2 markers and no crypter shape; not this family")
		}
		return rep.EmitChecked()
	}

	// ---- stage 3: config extraction ----------------------------------------
	rep.Identified = true
	rep.Variant = "unpacked Raccoon Stealer v2 (Record Breaker) native build"
	if inner != nil {
		rep.Variant = "MSG_NET .NET crypter -> unpacked Raccoon Stealer v2"
	}
	fields["strong_markers"] = strong
	fields["weak_markers"] = weak
	fields["marker_count"] = len(strong) + len(weak)

	// the per-build configId (RC4 key beaconed to the C2)
	var configIDs []string
	for _, s := range cStrings(work, 8, 64) {
		if configRe.MatchString(s) {
			configIDs = append(configIDs, s)
		}
	}
	configIDs = unique(configIDs)
	if len(configIDs) > 0 {
		fields["config_id_keys"] = configIDs
		for _, s := range configIDs {
			rep.Iocs.Other = append(rep.Iocs.Other, "configId:"+s)
		}
	}

	// the per-build named-object table
	var namedObjs []string
	for _, s := range cStrings(work, 4, 32) {
		if mtxRe.MatchString(s) || strings.HasPrefix(s, "ev_") || (len(s) == 8 && isLowerAlnum(s)) {
			namedObjs = append(namedObjs, s)
		}
	}
	sort.Strings(namedObjs)
	namedObjs = unique(namedObjs)
	if len(namedObjs) > 0 {
		fields["named_objects"] = firstN(namedObjs, 80)
		fields["named_object_count"] = len(namedObjs)
	}

	// classic base64+RC4 attempts with documented keys
	keys := append([]string{}, knownKeys...)
	keys = append(keys, configIDs...)
	var recovered []string
	for _, k := range keys {
		for _, s := range unique(stringSlice(b64Re.FindAll(work, -1))) {
			pt, ok := rc4B64(k, s)
			if ok && printableRatioStr(pt) > 0.9 && len(pt) >= 6 {
				recovered = append(recovered, fmt.Sprintf("key=%s: %s", k, pt))
			}
		}
	}
	if len(recovered) > 0 {
		fields["b64_rc4_strings"] = firstN(unique(recovered), 40)
		for _, r := range recovered {
			if v := strings.TrimPrefix(r, "key="+keys[len(keys)-1]+": "); strings.HasPrefix(v, "http") {
				rep.AddIoc(v)
			}
		}
	}

	var secs []string
	for _, s := range pe.Sections {
		secs = append(secs, fmt.Sprintf("%s(v %#x/r %#x)", s.Name, s.VirtualSize, s.RawSize))
	}
	fields["sections"] = secs

	if inner != nil {
		dump := "RaccoonV2_inner_payload.bin"
		if err := os.WriteFile(dump, inner, 0o644); err == nil {
			rep.Artifacts = append(rep.Artifacts, grabberkit.Artifact{
				Kind:   "unpacked-payload",
				Path:   dump,
				Detail: fmt.Sprintf("RC4-decrypted inner PE carved from the MSG_NET loader arrays (%d bytes, MZ-verified)", len(inner)),
			})
			fmt.Printf("[RaccoonV2] dumped unpacked inner payload (%d bytes)\n", len(inner))
		}
		fields["inner_payload_sha256"] = grabberkit.SHA256HexOf(inner)
	}

	return finish(rep, fields, "Raccoon Stealer v2: the loader beacons 'machineId=<MachineGuid>|"+
		"<User>&configId=<RC4 key>' to its initial C2 over plain HTTP and receives the full "+
		"feature configuration at runtime (Sekoia) - the per-build configId key recovered "+
		"here is the beaconed key. The MSG_NET delivery form is unpacked cryptographically "+
		"(FieldRVA array adjacency + RC4 + MZ gate) and the inner native build's markers, "+
		"configId and per-build named-object table are extracted. The classic 2022 "+
		"base64+RC4 string storage is attempted with the documented keys "+
		"('edinayarossiya', configId) - in this Nov-2023 generation the initial C2 is not "+
		"stored as base64+RC4 C-strings (both keys fail), which is documented as a "+
		"boundary; packed native/VB6 delivery wrappers are identified as packed.", work)
}

// ---------------------------------------------------------- MSG_NET unpack --

type fieldRvaRow struct {
	rva  uint32
	fidx uint32
}

// tryMsgNetUnpack walks the FieldRVA table and tries every [blob][16-byte
// key] adjacency of mapped static arrays as an RC4 combination; success is
// gated on the decrypted prefix being an MZ PE.
func tryMsgNetUnpack(pe *grabberkit.PEFile, data []byte, rep *grabberkit.Report, fields map[string]any) []byte {
	cli, err := grabberkit.CLIMetadata(pe)
	if err != nil || cli == nil {
		return nil
	}
	if !cli.StringsHeapSubstring("__StaticArrayInitTypeSize") {
		return nil
	}
	t, err := cli.T()
	if err != nil || t == nil {
		return nil
	}
	var rows []fieldRvaRow
	for rid := 1; rid <= 512; rid++ {
		row := t.RowData(0x1D, rid)
		if row == nil {
			break
		}
		if len(row) < 6 {
			break
		}
		rows = append(rows, fieldRvaRow{binary.LittleEndian.Uint32(row[0:4]), uint32(binary.LittleEndian.Uint16(row[4:6]))})
	}
	if len(rows) < 2 {
		return nil
	}
	var offs []int
	for _, r := range rows {
		if off, ok := pe.RVAToOff(r.rva); ok && off < len(data) {
			offs = append(offs, off)
		}
	}
	sort.Ints(offs)
	for i := 0; i < len(offs); i++ {
		keyOff := offs[i]
		if keyOff+16 > len(data) {
			continue
		}
		key := data[keyOff : keyOff+16]
		for j := 0; j < i; j++ {
			blobOff := offs[j]
			n := keyOff - blobOff
			if n < 4096 || n > 1<<20 {
				continue
			}
			if out := rc4Try(key, data[blobOff:keyOff]); out != nil {
				fields["msgnet_loader"] = true
				fields["loader_arrays"] = fmt.Sprintf("blob@%#x len=%d, key@%#x", blobOff, n, keyOff)
				rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
					Scheme: "RC4",
					KeyHex: fmt.Sprintf("%x", key),
					Notes: fmt.Sprintf("MSG_NET loader static-array key (FieldRVA-mapped, %#x); "+
						"decrypts the adjacent %d-byte payload array to an MZ PE", keyOff, n),
				})
				return out
			}
		}
	}
	return nil
}

func rc4Try(key, blob []byte) []byte {
	if len(blob) < 2 {
		return nil
	}
	c, err := rc4.NewCipher(key)
	if err != nil {
		return nil
	}
	head := make([]byte, 2)
	c.XORKeyStream(head, blob[:2])
	if head[0] != 'M' || head[1] != 'Z' {
		return nil
	}
	out := make([]byte, len(blob))
	c2, _ := rc4.NewCipher(key)
	c2.XORKeyStream(out, blob)
	if out[0] != 'M' || out[1] != 'Z' {
		return nil
	}
	return out
}

// ---------------------------------------------------------------- markers --

// censusMarkers returns the found strong and weak markers. Strong markers
// are family-specific (feature flags, beacon format); weak markers are
// generic browser-credential-theft strings that many stealers share - they
// never identify alone.
func censusMarkers(data []byte) (strong, weak []string) {
	strongCands := append([]string{}, featureSet...)
	strongCands = append(strongCands, "machineId=", "&configId=", "application/x-object", "URL:%s")
	weakCands := []string{"S-1-5-18", "MachineGuid", "token:", "Login Data", "Local State",
		"cookies.sqlite", "formhistory.sqlite", "PK11SDR_Decrypt", "nss3.dll",
		"sqlite3.dll", "GdiPlus.dll", "SOFTWARE\\Microsoft\\Cryptography",
		"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", "explorer.exe"}
	for _, s := range strongCands {
		if bytes.Contains(data, []byte(s)) {
			strong = append(strong, s)
		}
	}
	for _, s := range weakCands {
		if bytes.Contains(data, []byte(s)) {
			weak = append(weak, s)
		}
	}
	return strong, weak
}

// markerQuorum reports whether the marker census identifies Raccoon v2:
// two or more strong markers, or one strong marker backed by four weak ones.
func markerQuorum(strong, weak []string) bool {
	return len(strong) >= 2 || (len(strong) >= 1 && len(weak) >= 4)
}

func vb6Crypter(data []byte) bool {
	hasVB := bytes.Contains(data, []byte("MSVBVM60")) || bytes.Contains(data, []byte("MSVBVM60.DLL"))
	hasCrypt := bytes.Contains(data, []byte("CryptDeriveKey")) || bytes.Contains(data, []byte("CryptDecrypt"))
	return hasVB && hasCrypt
}

func nativeCrypterShape(pe *grabberkit.PEFile) bool {
	unnamed := 0
	high := 0
	for _, s := range pe.Sections {
		name := bytes.TrimRight([]byte(s.Name), "\x00")
		if len(name) == 0 {
			unnamed++
		}
		if s.RawSize > 0 && sectionEntropy(pe, s) > 7.4 {
			high++
		}
	}
	return unnamed >= 2 && high >= 2
}

func sectionEntropy(pe *grabberkit.PEFile, s grabberkit.PESection) float64 {
	if s.RawPtr == 0 || int(s.RawPtr)+int(s.RawSize) > len(pe.Data) {
		return 0
	}
	blob := pe.Data[s.RawPtr : s.RawPtr+s.RawSize]
	if len(blob) == 0 {
		return 0
	}
	var freq [256]int
	for _, c := range blob {
		freq[c]++
	}
	e := 0.0
	n := float64(len(blob))
	for _, f := range freq {
		if f > 0 {
			p := float64(f) / n
			e -= p * math.Log2(p)
		}
	}
	return e
}

// ---------------------------------------------------------------- helpers --

func rc4B64(key, s string) (string, bool) {
	ss := s
	switch len(ss) % 4 {
	case 2:
		ss += "=="
	case 3:
		ss += "="
	}
	ct, err := base64.StdEncoding.DecodeString(ss)
	if err != nil || len(ct) < 4 {
		return "", false
	}
	c, err := rc4.NewCipher([]byte(key))
	if err != nil {
		return "", false
	}
	out := make([]byte, len(ct))
	c.XORKeyStream(out, ct)
	if i := bytes.IndexByte(out, 0); i >= 0 {
		out = out[:i]
	}
	return string(out), true
}

func printableRatioStr(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	ok := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x20 && s[i] <= 0x7e {
			ok++
		}
	}
	return float64(ok) / float64(len(s))
}

func printable(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	ok := 0
	for _, c := range b {
		if c >= 0x20 && c <= 0x7e {
			ok++
		}
	}
	return float64(ok) / float64(len(b))
}

func cStrings(data []byte, min, max int) []string {
	var out []string
	i := 0
	for i < len(data) {
		j := bytes.IndexByte(data[i:], 0)
		if j < 0 {
			break
		}
		s := data[i : i+j]
		if len(s) >= min && len(s) <= max {
			ok := true
			for _, c := range s {
				if c < 0x20 || c > 0x7e {
					ok = false
					break
				}
			}
			if ok {
				out = append(out, string(s))
			}
		}
		i += j + 1
	}
	return out
}

func isLowerAlnum(s string) bool {
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func stringSlice(bs [][]byte) []string {
	out := make([]string, 0, len(bs))
	for _, b := range bs {
		out = append(out, string(b))
	}
	return out
}

func unique(ss []string) []string {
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

func firstN(ss []string, n int) []string {
	if len(ss) <= n {
		return ss
	}
	return ss[:n]
}

func finish(rep *grabberkit.Report, fields map[string]any, notes string, work []byte) error {
	if _, ok := fields["sfx_payload_names"]; !ok {
		if bytes.Contains(work, []byte("IExpress")) && bytes.Contains(work, []byte("RUNPROGRAM")) {
			fields["sfx_payload_names"] = unique(stringSlice(payloadRe.FindAll(work, 16)))
		}
	}
	rep.Config = fields
	rep.ConfigNotes = notes
	rep.Notes = "Corpus: 4 delivery samples - the MSG_NET .NET crypter (unpacked here, inner " +
		"PE sha256 56e5bf81da8dcea83b9b34352d67428e602ee199feaa58162de3e2eef22188c1, " +
		"Nov-2023 build with the full marker set, configId 8401e21bbb0060afb24ce21fda90f5cb), " +
		"two native crypters (unnamed-section packers) and a VB6 crypter " +
		"('mscdxqwsdcs.exe'). Family background per Zscaler ThreatLabz (July 2022: " +
		"base64+RC4 strings keyed 'edinayarossiya', C2 lists keyed per-build, mutex " +
		"8724643052, S-1-5-18 check) and Sekoia (June 2022: config delivered by the C2, " +
		"configId = the RC4 key)."
	return rep.EmitChecked()
}
