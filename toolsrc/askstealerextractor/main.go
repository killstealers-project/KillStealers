// askstealerextractor - static config/IOC extractor for the ASK Stealer
// kit (the thread-community.net cracked-kit round, v0.4.3).
//
// Input shapes, all handled 100% statically - nothing is ever executed,
// interpreted or emulated:
//
//   - payload.dll (mingw-w64 C++17 x64, exports Run): full capability
//     inventory - the IElevator COM ABE-bypass battery (Chrome/Brave/Edge
//     elevation-service CLSIDs + v1/v2 IIDs), the Local State
//     app_bound_encrypted_key read, the six collection SQLs (logins /
//     cookies / credit_cards + local_stored_cvc / local_ibans /
//     token_service), the nolock=1 SQLite URI trick, the NT
//     handle-duplication locked-file fallback, the MetaMask/Phantom
//     extension harvest, the v20 AES-256-GCM bcrypt profile and the
//     %TEMP%\browser_data staging layout.
//
//   - DWrite.dll / ask_loader.dll (Rust x86_64-pc-windows-gnu cdylib,
//     exports DWriteCreateFactory + bz_internal_error): the sideloading
//     loader - the build-configured Discord webhook exfil channel, the
//     genuine-browser APC injection targets, the MachineGuid HWID +
//     ip-api.com geolocation staging, and the embedded sRDI shellcode +
//     raw payload DLL, both carved as forensic artifacts and the carved
//     payload fully analyzed in place.
//
//   - shellcode.bin (the sRDI 0.1.0 output): the sRDI bootstrap is
//     located, the embedded raw payload DLL is carved (last valid MZ/PE
//     image heuristic) and analyzed; the carve is emitted as an artifact.
//
//   - sideloading.zip: the Notion.exe + DWrite.dll DLL-sideloading
//     delivery package (central-directory parse; entries inventoried).
//
//   - browser_data_<hwid>.zip log artifacts: victim-metadata IOCs
//     (systeminfo.json) recovered, per-browser credential object counts
//     computed by inflating the kit's own JSON members - credential
//     values are never read or stored.
//
//   - the kit's source files (main.cpp/recon.cpp/abe_decrypt.cpp/
//     data_collector.cpp/unlock.cpp, loader lib.rs + lib_template.rs,
//     discord_bot.py + .pyc, gate/builder route.ts, prisma schema,
//     docker-compose.yml/.env, compile.rs/com) and the builder_manager
//     Rust ELF: component classification with the same anchor battery,
//     webhook/endpoint/credential extraction.
//
// Anchor needles are stored XOR-hex-encoded (toolsrc convention, see
// INTEGRATION.md) so the compiled extractor never contains plain family
// bytes and the family YARA suite cannot self-match.
//
// Stdlib-only Go, standalone module per EXTRACTOR_SPEC.md
// (KSEXTRACT:JSONFILE: + AskStealer_extractor_output.json).
package main

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

const version = "1.0.0"
const familyLabel = "ASK Stealer"
const maxScan = 192 << 20 // anchor-scan ceiling (the corpus hot-path lesson from v0.4.2)
const maxArtifact = 32 << 20

// ------------------------------------------------------------- report ----

type Input struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	Sha256 string `json:"sha256"`
}

type Comp struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
}

type CryptoInfo struct {
	Scheme string `json:"scheme,omitempty"`
	Notes  string `json:"notes,omitempty"`
}

type IOC struct {
	Kind  string `json:"kind"`
	Value string `json:"value,omitempty"`
	At    string `json:"at,omitempty"`
	Note  string `json:"note,omitempty"`
}

type Iocs struct {
	DiscordWebhooks []string `json:"discord_webhooks,omitempty"`
	C2              []string `json:"c2,omitempty"`
	Gates           []string `json:"gates,omitempty"`
	Other           []IOC    `json:"other,omitempty"`
}

type Artifact struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	Detail string `json:"detail"`
}

type Report struct {
	Tool        string                 `json:"tool"`
	Version     string                 `json:"version"`
	Input       Input                  `json:"input"`
	Family      string                 `json:"family"`
	Identified  bool                   `json:"identified"`
	Variant     string                 `json:"variant,omitempty"`
	Components  []Comp                 `json:"components,omitempty"`
	Config      map[string]interface{} `json:"config,omitempty"`
	ConfigNotes string                 `json:"config_notes,omitempty"`
	Crypto      []CryptoInfo           `json:"crypto,omitempty"`
	Iocs        *Iocs                  `json:"iocs,omitempty"`
	Artifacts   []Artifact             `json:"artifacts,omitempty"`
	Notes       string                 `json:"notes,omitempty"`
	Limitations []string               `json:"limitations,omitempty"`
}

// ------------------------------------------------------------- helpers ---

func findNeedle(data, needle []byte, limit int) []int {
	var out []int
	off := 0
	for len(needle) > 0 {
		i := bytes.Index(data[off:], needle)
		if i < 0 {
			break
		}
		out = append(out, off+i)
		off += i + 1
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func findWide(data, needle []byte, limit int) []int {
	w := make([]byte, 0, len(needle)*2)
	for _, b := range needle {
		w = append(w, b, 0)
	}
	return findNeedle(data, w, limit)
}

func wideOf(s string) []byte {
	b := []byte(s)
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, c, 0)
	}
	return out
}

func hexOff(off int) string { return fmt.Sprintf("%#x", off) }

func a(name string) []byte { return anchor(name) }

func countNeedle(data, needle []byte) int { return len(findNeedle(data, needle, 0)) }

// urlRun expands an occurrence at data[at:] to the full URL-ish token both
// ways using a URL-character set.
func urlRun(data []byte, at int) string {
	const urlChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:/?#[]@!$&'()*+,;=%"
	lo := at
	for lo > 0 && strings.ContainsRune(urlChars, rune(data[lo-1])) {
		lo--
	}
	hi := at
	for hi < len(data) && strings.ContainsRune(urlChars, rune(data[hi])) {
		hi++
	}
	return string(data[lo:hi])
}

// scanWebhooks finds every discord webhook URL in data (ascii + wide).
func scanWebhooks(data []byte) []string {
	seen := map[string]bool{}
	var out []string
	for _, off := range findNeedle(data, a("discord_webhook_path"), 0) {
		u := urlRun(data, off)
		if len(u) > len("https://discord.com/api/webhooks/")+30 && strings.HasPrefix(u, "https://") {
			if !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
	}
	for _, off := range findWide(data, a("discord_webhook_path"), 0) {
		// wide run: expand on the utf16 buffer
		lo := off
		for lo >= 2 && data[lo-1] != 0 {
			lo -= 2
		}
		hi := off
		for hi+1 < len(data) && data[hi+1] == 0 && data[hi] != 0 {
			hi += 2
		}
		var sb strings.Builder
		for i := lo; i+1 < hi; i += 2 {
			sb.WriteByte(data[i])
		}
		u := sb.String()
		if strings.HasPrefix(u, "https://") && len(u) > 60 && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	sort.Strings(out)
	return out
}

// --------------------------------------------------------------- PE ------

type peSection struct {
	Name           string
	VirtualSize    uint32
	VirtualAddress uint32
	RawSize        uint32
	RawPtr         uint32
}

type peInfo struct {
	Machine     uint16
	Character   uint16
	NumSections int
	Sections    []peSection
	Exports     []string
	ImportDLLs  []string
	Imports     map[string][]string
}

func u16(b []byte, o int) uint16 { return binary.LittleEndian.Uint16(b[o:]) }
func u32(b []byte, o int) uint32 { return binary.LittleEndian.Uint32(b[o:]) }

func parsePE(data []byte) (*peInfo, error) {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return nil, fmt.Errorf("not an MZ file")
	}
	lfanew := int(u32(data, 0x3c))
	if lfanew <= 0 || lfanew+24 > len(data) || !bytes.Equal(data[lfanew:lfanew+4], []byte("PE\x00\x00")) {
		return nil, fmt.Errorf("bad PE header")
	}
	fh := lfanew + 4
	machine := u16(data, fh)
	numSec := int(u16(data, fh+2))
	character := u16(data, fh+18)
	if numSec < 1 || numSec > 96 {
		return nil, fmt.Errorf("bad section count %d", numSec)
	}
	optSize := int(u16(data, fh+16))
	opt := fh + 20
	if opt+optSize > len(data) {
		return nil, fmt.Errorf("truncated optional header")
	}
	magic := u16(data, opt)
	_ = magic
	secOff := opt + optSize
	secs := make([]peSection, 0, numSec)
	for i := 0; i < numSec; i++ {
		s := secOff + i*40
		if s+40 > len(data) {
			break
		}
		name := strings.TrimRight(string(data[s:s+8]), "\x00")
		secs = append(secs, peSection{
			Name:           name,
			VirtualSize:    u32(data, s+8),
			VirtualAddress: u32(data, s+12),
			RawSize:        u32(data, s+16),
			RawPtr:         u32(data, s+20),
		})
	}
	pi := &peInfo{Machine: machine, Character: character, NumSections: numSec, Sections: secs, Imports: map[string][]string{}}
	rva2off := func(rva uint32) int {
		for _, s := range secs {
			if rva >= s.VirtualAddress && rva < s.VirtualAddress+s.VirtualSize {
				return int(rva-s.VirtualAddress) + int(s.RawPtr)
			}
		}
		return -1
	}
	dd := opt + 112 // PE32+ data directories
	if dd+8*16 <= len(data) {
		expRVA := u32(data, dd)
		impRVA := u32(data, dd+8)
		if expRVA != 0 {
			e := rva2off(expRVA)
			if e >= 0 && e+40 <= len(data) {
				nNames := u32(data, e+24)
				namesRVA := u32(data, e+32)
				nOff := rva2off(namesRVA)
				if nOff >= 0 {
					for i := uint32(0); i < nNames && i < 4096; i++ {
						p := nOff + int(i*4)
						if p+4 > len(data) {
							break
						}
						sRVA := u32(data, p)
						so := rva2off(sRVA)
						if so < 0 {
							continue
						}
						end := bytes.IndexByte(data[so:], 0)
						if end > 0 {
							pi.Exports = append(pi.Exports, string(data[so:so+end]))
						}
					}
				}
			}
		}
		if impRVA != 0 {
			d := rva2off(impRVA)
			for d >= 0 && d+20 <= len(data) {
				oft := u32(data, d)
				nameRVA := u32(data, d+12)
				ft := u32(data, d+16)
				if oft == 0 {
					oft = ft
				}
				if nameRVA == 0 && oft == 0 {
					break
				}
				no := rva2off(nameRVA)
				if no >= 0 {
					end := bytes.IndexByte(data[no:], 0)
					if end > 0 {
						dll := string(data[no : no+end])
						pi.ImportDLLs = append(pi.ImportDLLs, dll)
						var funcs []string
						t := rva2off(oft)
						for t >= 0 && t+8 <= len(data) {
							v := u64At(data, t)
							if v == 0 {
								break
							}
							if v&0x8000000000000000 == 0 {
								fo := rva2off(uint32(v))
								if fo >= 0 {
									if fe := bytes.IndexByte(data[fo+2:], 0); fe > 0 {
										funcs = append(funcs, string(data[fo+2:fo+2+fe]))
									}
								}
							}
							t += 8
						}
						pi.Imports[dll] = funcs
					}
				}
				d += 20
			}
		}
	}
	return pi, nil
}

func u64At(b []byte, o int) uint64 {
	return binary.LittleEndian.Uint64(b[o:])
}

// findEmbeddedPE locates the last valid MZ/PE image inside data starting
// at from (the sRDI-wrapped payload), returning its offset and raw end
// (max section raw end, 0x200-aligned, certificate directory included).
func findEmbeddedPE(data []byte, from int) (int, int, bool) {
	bestOff, bestEnd := -1, -1
	off := from
	for off < len(data)-0x40 {
		i := bytes.Index(data[off:], []byte("MZ"))
		if i < 0 {
			break
		}
		p := off + i
		off = p + 1
		if p+0x40 > len(data) {
			continue
		}
		lfa := int(u32(data, p+0x3c))
		if lfa < 0x40 || lfa > 0x400 || p+lfa+24 > len(data) {
			continue
		}
		if !bytes.Equal(data[p+lfa:p+lfa+4], []byte("PE\x00\x00")) {
			continue
		}
		if u16(data, p+lfa+4) != 0x8664 {
			continue
		}
		ns := int(u16(data, p+lfa+6))
		if ns < 1 || ns > 96 {
			continue
		}
		osz := int(u16(data, p+lfa+20)) // SizeOfOptionalHeader (FileHeader offset 16)
		so := p + lfa + 24 + osz
		if so+ns*40 > len(data) {
			continue
		}
		end := 0x400
		for s := 0; s < ns; s++ {
			rp := u32(data, so+s*40+20)
			rs := u32(data, so+s*40+16)
			if rp < 0x200 || rs < 0x200 {
				continue
			}
			e := int(rp) + int(rs)
			if e > end {
				end = e
			}
		}
		// certificate directory
		cdd := p + lfa + 24 + 112 + 4*8
		if cdd+8 <= len(data) {
			cr, cs := u32(data, cdd), u32(data, cdd+4)
			if cr != 0 && cs != 0 && int(cr)+int(cs) > end && int(cr)+int(cs) <= len(data)-p {
				end = int(cr) + int(cs)
			}
		}
		end = (end + 0x1ff) &^ 0x1ff
		if end < 0x1000 {
			continue // no plausible raw section payload
		}
		if p+end > len(data) {
			continue // the candidate's raw image must fit the host buffer
		}
		if end >= 0x400 {
			bestOff, bestEnd = p, p+end
		}
	}
	return bestOff, bestEnd, bestOff >= 0
}

// ------------------------------------------------------ payload battery --

type payloadEvidence struct {
	guids            map[string]int // anchor name -> byte offset (wide)
	guideNames       []string
	abeKeyOff        int
	profilesOrderOff int
	sqlHits          []string
	sqlOffs          []string
	stagingHits      []string
	ntHits           []string
	extIDs           []string
	gateExes         []string
	userDataDirs     []string
	nolockOff        int
	userDataWideOff  int
	gcmWideOff       int
	v20Count         int
	sqliteVer        int
}

func scanPayloadBattery(data []byte) payloadEvidence {
	ev := payloadEvidence{guids: map[string]int{}}
	guidNames := []string{"clsid_chrome", "clsid_brave", "clsid_edge",
		"iid_chromium_v1", "iid_chromium_v2", "iid_edge_v1", "iid_edge_v2"}
	for _, g := range guidNames {
		if off := findWide(data, a(g), 1); len(off) > 0 {
			ev.guids[g] = off[0]
			ev.guideNames = append(ev.guideNames, g)
		}
	}
	if off := findNeedle(data, a("abe_key"), 1); len(off) > 0 {
		ev.abeKeyOff = off[0]
	}
	if off := findNeedle(data, a("profiles_order"), 1); len(off) > 0 {
		ev.profilesOrderOff = off[0]
	}
	for _, sql := range []string{"sql_logins", "sql_cookies", "sql_cvc", "sql_cards", "sql_ibans", "sql_tokens"} {
		if off := findNeedle(data, a(sql), 1); len(off) > 0 {
			ev.sqlHits = append(ev.sqlHits, sql)
			ev.sqlOffs = append(ev.sqlOffs, hexOff(off[0]))
		}
	}
	for _, m := range []string{"master_key_fmt", "userdata_fmt", "profiles_fmt", "browser_data", "extensions_data"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.stagingHits = append(ev.stagingHits, m+"@"+hexOff(off[0]))
		}
	}
	for _, m := range []string{"nt_qsi", "nt_dup", "nt_qo", "nt_rf", "nt_qif", "nt_op"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.ntHits = append(ev.ntHits, m+"@"+hexOff(off[0]))
		}
	}
	for _, m := range []string{"metamask_id", "phantom_id"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.extIDs = append(ev.extIDs, string(a(m)))
		}
	}
	for _, m := range []string{"chrome_exe", "edge_exe", "brave_exe"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.gateExes = append(ev.gateExes, string(a(m)))
		}
	}
	for _, m := range []string{"user_data_paths", "user_data_brave", "user_data_edge"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.userDataDirs = append(ev.userDataDirs, string(a(m)))
		}
	}
	if off := findNeedle(data, a("nolock"), 1); len(off) > 0 {
		ev.nolockOff = off[0]
	}
	if off := findWide(data, a("userdata_dir"), 1); len(off) > 0 {
		ev.userDataWideOff = off[0]
	}
	if off := findWide(data, a("gcm_mode"), 1); len(off) > 0 {
		ev.gcmWideOff = off[0]
	}
	ev.v20Count = countNeedle(data, a("v20"))
	ev.sqliteVer = countNeedle(data, a("sqlite_ver"))
	return ev
}

// payloadScore returns (score, decisive) for the battery evidence.
func payloadScore(ev payloadEvidence) (int, bool) {
	score := 0
	if len(ev.guids) >= 3 {
		score += 2
	}
	if ev.abeKeyOff >= 0 && ev.profilesOrderOff >= 0 {
		score += 2
	}
	if len(ev.sqlHits) >= 2 {
		score += 2
	}
	if len(ev.stagingHits) >= 3 {
		score++
	}
	if len(ev.ntHits) >= 3 {
		score++
	}
	decisive := len(ev.guids) >= 3 && ev.abeKeyOff >= 0 && ev.profilesOrderOff >= 0 && len(ev.sqlHits) >= 2
	return score, decisive
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[AskStealer] usage: askstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[AskStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sum := sha256Of(data)
	rep := Report{
		Tool:    "AskStealerExtractor",
		Version: version,
		Input:   Input{Path: path, Size: int64(len(data)), Sha256: sum},
		Family:  familyLabel,
		Iocs:    &Iocs{},
	}
	fmt.Printf("[AskStealer] analyzing %s (%d bytes, sha256 %s...)\n", path, len(data), sum[:16])

	if len(data) > maxScan {
		rep.Notes = fmt.Sprintf("input exceeds the %d MB anchor-scan ceiling; identified:false", maxScan>>20)
		return emit(rep)
	}

	switch {
	case len(data) >= 2 && data[0] == 'M' && data[1] == 'Z':
		analyzePE(path, data, &rep)
	case len(data) >= 4 && bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'}):
		analyzeELF(data, &rep)
	case len(data) >= 4 && bytes.Equal(data[:2], []byte("PK")):
		analyzeZip(data, &rep)
	default:
		if len(findNeedle(data, a("srdi_boot"), 1)) > 0 {
			analyzeShellcode(data, &rep)
		} else {
			analyzeSourceText(path, data, &rep)
		}
	}
	return emit(rep)
}

// ------------------------------------------------------------- shapes ----

type carveBuf struct {
	name string
	buf  []byte
	kind string
}

func analyzePE(path string, data []byte, rep *Report) {
	pe, err := parsePE(data)
	if err != nil {
		fmt.Printf("[AskStealer] %v\n", err)
		return
	}
	_ = path
	loader := false
	for _, e := range pe.Exports {
		if e == string(a("dwrite_factory")) {
			loader = true
		}
	}
	for _, e := range pe.Exports {
		if e == string(a("bz_internal")) {
			loader = loader || len(findNeedle(data, a("dwrite_factory"), 1)) > 0
		}
	}
	ev := scanPayloadBattery(data)
	pScore, payloadDecisive := payloadScore(ev)

	loaderEv := scanLoaderBattery(data)

	var carves []carveBuf

	if loader && len(loaderEv.exfil) >= 3 && loaderEv.browserDataOff >= 0 {
		score := 4
		if payloadDecisive {
			score += 3
		}
		loaderEv.report(rep, score)
		// embedded sRDI shellcode + raw payload
		if boot := findNeedle(data, a("srdi_boot"), 1); len(boot) > 0 {
			if pOff, pEnd, ok := findEmbeddedPE(data, boot[0]); ok {
				shell := data[boot[0]:pEnd]
				pay := data[pOff:pEnd]
				carves = append(carves,
					carveBuf{"AskStealer_carved_shellcode.bin", shell, "carved_shellcode"},
					carveBuf{"AskStealer_carved_payload.dll", pay, "carved_payload"})
				fmt.Printf("ops] embedded sRDI shellcode @ %s (bootstrap) .. %s; raw payload DLL @ %s (%d bytes)\n",
					hexOff(boot[0]), hexOff(pEnd), hexOff(pOff), pEnd-pOff)
			}
		}
		if payloadDecisive {
			reportPayloadComponents(ev, rep, "embedded")
			rep.Variant = "loader-with-embedded-payload"
		} else {
			rep.Variant = "loader"
		}
		rep.Identified = true
	} else if payloadDecisive {
		reportPayloadComponents(ev, rep, "")
		rep.Variant = "payload-dll"
		peComp(rep, pe)
		rep.Identified = true
	} else if pScore >= 4 {
		// strong corroboration but not decisive - honest partial report
		reportPayloadComponents(ev, rep, "partial")
		rep.Variant = "payload-partial"
		rep.Identified = false
		rep.ConfigNotes = "strong ASK payload markers present but the decisive GUID+ABE+SQL conjunction is incomplete; reported as informational"
	} else {
		// last resort: source-like text inside a PE (built from the template)
		analyzeSourceText(path, data, rep)
		if rep.Identified {
			return
		}
		fmt.Println("[AskStealer] no ASK Stealer component identified (identified:false)")
	}
	writeCarves(carves, rep)
}

func peComp(rep *Report, pe *peInfo) {
	dll := ""
	if pe.Character&0x2000 != 0 {
		dll = " DLL"
	}
	arch := "unknown"
	if pe.Machine == 0x8664 {
		arch = "x64"
	} else if pe.Machine == 0x14c {
		arch = "x86"
	}
	rep.Components = append(rep.Components, Comp{Type: "binary",
		Detail: fmt.Sprintf("mingw-w64 %s%s, %d sections, exports [%s]", arch, dll, pe.NumSections, strings.Join(pe.Exports, ", "))})
}

func reportPayloadComponents(ev payloadEvidence, rep *Report, scope string) {
	prefix := ""
	if scope == "embedded" {
		prefix = "embedded "
	}
	if scope == "partial" {
		prefix = "partial "
	}
	if len(ev.guideNames) > 0 {
		var det []string
		for _, g := range ev.guideNames {
			det = append(det, fmt.Sprintf("%s(wide@%s)", g, hexOff(ev.guids[g])))
		}
		rep.Components = append(rep.Components, Comp{Type: prefix + "abe_bypass",
			Detail: fmt.Sprintf("IElevator COM elevation-service battery: %s - base64 decode, 4-byte APPB prefix strip, CoCreateInstance(CLSCTX_LOCAL_SERVER) + CoSetProxyBlanket(PKT_PRIVACY|DYNAMIC_CLOAKING) DecryptData unwrap of the Local State app-bound key", strings.Join(det, ", "))})
		rep.Iocs.addOther("com_clsid", "708860E0-F641-4611-8895-7D867DD3675B", "Chrome elevator")
		rep.Iocs.addOther("com_clsid", "576B31AF-6369-4B6B-8560-E4B203A97A8B", "Brave elevator")
		rep.Iocs.addOther("com_clsid", "1FCBE96C-1697-43AF-9140-2897C7C69767", "Edge elevator")
		rep.Iocs.addOther("com_iid", "463ABECF-410D-407F-8AF5-0DF35A005CC8", "Chrome/Brave IElevator v1")
		rep.Iocs.addOther("com_iid", "1BF5208B-295F-4992-B5F4-3A9BB6494838", "Chrome/Brave IElevator v2")
		rep.Iocs.addOther("com_iid", "C9C2B807-7731-4F34-81B7-44FF7779522B", "Edge IElevator")
		rep.Iocs.addOther("com_iid", "8F7B6792-784D-4047-845D-1782EFBEF205", "Edge 144+ Elevator2")
	}
	if len(ev.sqlHits) > 0 {
		rep.Components = append(rep.Components, Comp{Type: prefix + "collection",
			Detail: fmt.Sprintf("six-table SQLite collection battery present (%d/6 queries @ %s) over the no-lock readonly SQLite URI form", len(ev.sqlHits), strings.Join(ev.sqlOffs, ", "))})
	}
	if len(ev.ntHits) > 0 {
		rep.Components = append(rep.Components, Comp{Type: prefix + "locked_file_read",
			Detail: fmt.Sprintf("NT handle-duplication fallback: the system-handle enumeration (class 64) -> handle duplication out of the live browser -> object-name match on %q (wide@%s) -> raw handle reads", "\\user data\\", hexOff(ev.userDataWideOff))})
	}
	if len(ev.extIDs) > 0 {
		rep.Components = append(rep.Components, Comp{Type: prefix + "wallet_extensions",
			Detail: fmt.Sprintf("MetaMask + Phantom extension harvest: the extension local-storage LevelDB + IndexedDB (+ legacy blob) copied into the per-profile staging subtree")})
		for _, id := range ev.extIDs {
			name := "MetaMask"
			if id == string(a("phantom_id")) {
				name = "Phantom"
			}
			rep.Iocs.addOther("extension_target", id, name)
		}
	}
	if len(ev.gateExes) > 0 {
		rep.Components = append(rep.Components, Comp{Type: prefix + "process_gate",
			Detail: fmt.Sprintf("self-gates on its own host process name (%s) via GetModuleFileNameA - the payload only acts inside a real browser process", strings.Join(ev.gateExes, " / "))})
	}
	if ev.gcmWideOff >= 0 && ev.v20Count > 0 {
		rep.Components = append(rep.Components, Comp{Type: prefix + "credential_decrypt",
			Detail: fmt.Sprintf("bcrypt AES-256-GCM envelope decryption (GCM chaining-mode property wide@%s, %d versioned ASCII marker(s)) of logins/cookies/cards+CVC/IBANs/token_service blobs; 32-byte cookie domain-hash prefix stripped", hexOff(ev.gcmWideOff), ev.v20Count)})
		rep.Crypto = append(rep.Crypto, CryptoInfo{Scheme: "AES-256-GCM (bcrypt)",
			Notes: "per-record Chromium app-bound envelopes: 3-byte versioned prefix + 12-byte IV + ciphertext + 16-byte GCM tag; key = the COM-unwrapped app-bound master key"})
		rep.Crypto = append(rep.Crypto, CryptoInfo{Scheme: "Chrome App-Bound Encryption unwrap via IElevator COM",
			Notes: "the Local State app-bound key -> base64 -> strip 4-byte prefix -> elevator DecryptData; both the v1 and v2 elevator IIDs are attempted per browser"})
	}
	if ev.sqliteVer > 0 {
		rep.Components = append(rep.Components, Comp{Type: "embedded_runtime",
			Detail: "the SQLite amalgamation statically linked as an object file"})
	}
}

// ------------------------------------------------------------- loader ----

type loaderEvidence struct {
	exfil          []string
	webhook        []string
	browserDataOff int
	bdFmtOff       int
	hwidOff        int
	sysinfoOff     int
	regOff         int
	ipapiOff       int
	browserPaths   []string
	askLoaderOff   int
	embeddedSc     int
}

func scanLoaderBattery(data []byte) loaderEvidence {
	lev := loaderEvidence{browserDataOff: -1, bdFmtOff: -1, hwidOff: -1,
		sysinfoOff: -1, regOff: -1, ipapiOff: -1, askLoaderOff: -1}
	if off := findNeedle(data, a("exfil_msg"), 1); len(off) > 0 {
		lev.exfil = append(lev.exfil, "exfil_message@"+hexOff(off[0]))
	}
	if off := findNeedle(data, a("sysinfo_fail"), 1); len(off) > 0 {
		lev.exfil = append(lev.exfil, "sysinfo_fail@"+hexOff(off[0]))
	}
	if off := findNeedle(data, a("inject_msg"), 1); len(off) > 0 {
		lev.exfil = append(lev.exfil, "inject_msg@"+hexOff(off[0]))
	}
	if off := findNeedle(data, a("hwid_fmt"), 1); len(off) > 0 {
		lev.exfil = append(lev.exfil, "hwid_fmt@"+hexOff(off[0]))
		lev.hwidOff = off[0]
	}
	lev.webhook = scanWebhooks(data)
	if off := findNeedle(data, a("loader_data"), 1); len(off) > 0 {
		lev.browserDataOff = off[0]
	}
	if off := findNeedle(data, a("browser_zip_fmt"), 1); len(off) > 0 {
		lev.bdFmtOff = off[0]
	}
	if off := findNeedle(data, a("sysinfo_file"), 1); len(off) > 0 {
		lev.sysinfoOff = off[0]
	}
	if off := findNeedle(data, a("reg_crypt"), 1); len(off) > 0 {
		lev.regOff = off[0]
	}
	if off := findNeedle(data, a("ipapi"), 1); len(off) > 0 {
		lev.ipapiOff = off[0]
	}
	for _, m := range []string{"chrome_path", "edge_path", "brave_path"} {
		if findNeedle(data, a(m), 1) != nil {
			lev.browserPaths = append(lev.browserPaths, string(a(m)))
		}
	}
	if off := findNeedle(data, a("ask_loader"), 1); len(off) > 0 {
		lev.askLoaderOff = off[0]
	}
	if off := findNeedle(data, a("srdi_boot"), 1); len(off) > 0 {
		lev.embeddedSc = off[0]
	}
	return lev
}

func (lev loaderEvidence) report(rep *Report, score int) {
	_ = score
	rep.Components = append(rep.Components, Comp{Type: "loader",
		Detail: "Rust GNU-x64 cdylib exporting the hijacked DirectWrite factory entry (+ the zip crate's bzip2 error export) - the Notion DWrite.dll sideloading hijack"})
	rep.Components = append(rep.Components, Comp{Type: "injection",
		Detail: "CreateProcessA(CREATE_SUSPENDED|CREATE_NO_WINDOW) -> VirtualAllocEx -> WriteProcessMemory -> VirtualProtectEx(PAGE_EXECUTE) -> QueueUserAPC -> ResumeThread APC injection of the embedded shellcode into the genuine browser executables, then a 10s settle wait"})
	if len(lev.browserPaths) > 0 {
		for _, p := range lev.browserPaths {
			rep.Iocs.addOther("browser_target", p, "")
		}
	}
	if len(lev.exfil) > 0 {
		rep.Components = append(rep.Components, Comp{Type: "exfil",
			Detail: fmt.Sprintf("stages the %%TEMP%% browser-data tree, zips it per HWID, multipart-POSTs to the build webhook, splitting >7MB archives into numbered part files; evidence: %s", strings.Join(lev.exfil, ", "))})
	}
	for _, wh := range lev.webhook {
		rep.Iocs.DiscordWebhooks = append(rep.Iocs.DiscordWebhooks, wh)
	}
	if lev.regOff >= 0 || lev.sysinfoOff >= 0 {
		rep.Components = append(rep.Components, Comp{Type: "victim_fingerprint",
			Detail: "stages the system-info JSON: machine-GUID registry value, OS string and public IP-geolocation (ip/country/state/city)"})
	}
	if lev.regOff >= 0 {
		rep.Iocs.addOther("registry_key", string(a("reg_crypt")), "machine GUID registry source")
	}
	if lev.ipapiOff >= 0 {
		rep.Iocs.addOther("geo_endpoint", "http://"+string(a("ipapi"))+".com/json/", "victim geolocation lookup")
	}
}

// ------------------------------------------------------------- shellcode -

func analyzeShellcode(data []byte, rep *Report) {
	boot := findNeedle(data, a("srdi_boot"), 1)
	if len(boot) == 0 {
		return
	}
	pOff, pEnd, ok := findEmbeddedPE(data, 0)
	if !ok {
		fmt.Println("[AskStealer] sRDI bootstrap present but no embedded PE identified (identified:false)")
		return
	}
	pay := data[pOff:pEnd]
	ev := scanPayloadBattery(pay)
	_, decisive := payloadScore(ev)
	if !decisive {
		fmt.Printf("[AskStealer] sRDI bootstrap with an embedded PE @ %s, but the payload battery is not ASK (identified:false)\n", hexOff(pOff))
		return
	}
	rep.Identified = true
	rep.Variant = "srdi-shellcode"
	rep.Components = append(rep.Components, Comp{Type: "srdi_wrapper",
		Detail: fmt.Sprintf("sRDI 0.1.0 position-independent bootstrap @ %s (call+pop r10, stack align, flag store 0x5) with the reflective-loader stub and the raw payload DLL embedded byte-exact @ %s (%d bytes)", hexOff(boot[0]), hexOff(pOff), pEnd-pOff)})
	reportPayloadComponents(ev, rep, "embedded")
	rep.Config = map[string]interface{}{
		"srdi_function": "Run",
		"srdi_flags":    "1 (execute the exported function, not DllMain)",
	}
	rep.Artifacts = append(rep.Artifacts, writeCarve("AskStealer_carved_payload.dll", pay, "carved_payload"))
}

// ----------------------------------------------------------------- ELF ---

func analyzeELF(data []byte, rep *Report) {
	hits := 0
	var found []string
	for _, m := range []string{"gpp", "srdi_bin", "rload", "tmpl", "api_builder", "ask_loader", "wgnu", "cargo_manifest", "sideloading_zip", "webhook_placeholder"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			hits++
			found = append(found, m+"@"+hexOff(off[0]))
		}
	}
	if hits >= 4 {
		rep.Identified = true
		rep.Variant = "builder-manager"
		rep.Components = append(rep.Components, Comp{Type: "builder_manager",
			Detail: fmt.Sprintf("the kit's Rust build daemon (Dockerized): polls the panel for pending builds (webhook + browser list), patches the loader template placeholders, drives the mingw cross-compile, the public sRDI wrapper and the cargo loader build, packages the side-loading bundle and posts it back; evidence: %s", strings.Join(found, ", "))})
		rep.Iocs.addOther("panel_endpoint", "http://"+string(a("api_builder"))+"/list", "build queue poll")
		rep.Iocs.addOther("panel_endpoint", "http://"+string(a("api_builder"))+"/result", "build result upload")
		for _, wh := range scanWebhooks(data) {
			rep.Iocs.DiscordWebhooks = append(rep.Iocs.DiscordWebhooks, wh)
		}
	} else {
		fmt.Println("[AskStealer] no ASK Stealer component identified (identified:false)")
	}
}

// ----------------------------------------------------------------- zip ---

type zipEntry struct {
	name  string
	csize int64
	usize int64
	off   int64 // local header offset
}

func parseZipCentral(data []byte) ([]zipEntry, error) {
	eocd := bytes.LastIndex(data, []byte("PK\x05\x06"))
	if eocd < 0 {
		return nil, fmt.Errorf("no EOCD")
	}
	n := int(u16(data, eocd+10))
	off := int(u32(data, eocd+16))
	var out []zipEntry
	for i := 0; i < n; i++ {
		if off+46 > len(data) || !bytes.Equal(data[off:off+4], []byte("PK\x01\x02")) {
			break
		}
		csize := int64(u32(data, off+20))
		usize := int64(u32(data, off+24))
		nl := int(u16(data, off+28))
		el := int(u16(data, off+30))
		cl := int(u16(data, off+32))
		lho := int64(u32(data, off+42))
		name := string(data[off+46 : off+46+nl])
		out = append(out, zipEntry{name: name, csize: csize, usize: usize, off: lho})
		off += 46 + nl + el + cl
	}
	return out, nil
}

func inflateEntry(data []byte, e zipEntry, limit int64) ([]byte, bool) {
	lho := int(e.off)
	if lho+30 > len(data) {
		return nil, false
	}
	nl := int(u16(data, lho+26))
	el := int(u16(data, lho+28))
	start := lho + 30 + nl + el
	if start+int(e.csize) > len(data) {
		return nil, false
	}
	raw := data[start : start+int(e.csize)]
	if e.csize == e.usize { // stored
		return raw, true
	}
	fr := flate.NewReader(bytes.NewReader(raw))
	defer fr.Close()
	var out bytes.Buffer
	buf := make([]byte, 64<<10)
	total := int64(0)
	for {
		n, err := fr.Read(buf)
		out.Write(buf[:n])
		total += int64(n)
		if err != nil || total > limit {
			break
		}
	}
	if out.Len() == 0 {
		return nil, false
	}
	return out.Bytes(), true
}

func analyzeZip(data []byte, rep *Report) {
	entries, err := parseZipCentral(data)
	if err != nil {
		fmt.Printf("[AskStealer] %v (identified:false)\n", err)
		return
	}
	names := map[string]bool{}
	top := map[string]bool{}
	for _, e := range entries {
		names[e.name] = true
		parts := strings.SplitN(e.name, "/", 2)
		if len(parts) == 2 {
			top[parts[0]] = true
		}
	}
	if names[string(a("dwrite_dll"))] && names[string(a("notion_exe"))] {
		rep.Identified = true
		rep.Variant = "sideloading-package"
		var det []string
		for _, e := range entries {
			det = append(det, fmt.Sprintf("%s (%d bytes)", e.name, e.usize))
		}
		rep.Components = append(rep.Components, Comp{Type: "delivery_package",
			Detail: fmt.Sprintf("the Notion DWrite.dll sideloading bundle: %s - the genuine signed Electron host loads the malicious DWrite.dll (the Rust loader) which APC-injects the embedded sRDI-wrapped payload; run this extractor on the extracted DWrite.dll for config recovery", strings.Join(det, ", "))})
		return
	}
	// log artifact?
	logMarkers := 0
	for _, m := range []string{"Passwords.json", "Ibans.json", "Tokens.json", "Extensions_Data"} {
		for n := range names {
			if strings.Contains(n, m) {
				logMarkers++
				break
			}
		}
	}
	if logMarkers >= 2 {
		rep.Identified = true
		rep.Variant = "log-artifact"
		rep.Components = append(rep.Components, Comp{Type: "log_artifact",
			Detail: fmt.Sprintf("an ASK Stealer exfil archive (the per-HWID staged form): %d entries, browsers staged: %s", len(entries), strings.Join(sortedKeysS(top), ", "))})
		// victim metadata (systeminfo.json) - values are IOC-class metadata only
		for _, e := range entries {
			if e.name == "systeminfo.json" {
				if body, ok := inflateEntry(data, e, 1<<20); ok {
					var si map[string]interface{}
					if json.Unmarshal(body, &si) == nil {
						cfg := rep.Config
						if cfg == nil {
							cfg = map[string]interface{}{}
						}
						for _, k := range []string{"hwid", "os", "ip", "country", "state", "city"} {
							if v, ok := si[k]; ok {
								cfg[k] = v
								kind := "victim_" + k
								note := "from systeminfo.json"
								if k == "hwid" {
									note = "MachineGuid-based victim HWID"
								}
								if k == "ip" {
									note = "victim IP per the kit's ip-api.com lookup"
								}
								rep.Iocs.addOther(kind, fmt.Sprintf("%v", v), note)
							}
						}
						rep.Config = cfg
					}
				}
				break
			}
		}
		// approximate credential object counts per browser - values never read
		counts := map[string]int{}
		for _, e := range entries {
			for _, m := range []string{"Passwords.json", "Cookies.json", "Cards.json", "Ibans.json", "Tokens.json"} {
				if strings.HasSuffix(e.name, m) {
					if body, ok := inflateEntry(data, e, 64<<20); ok {
						counts[m] += bytes.Count(body, []byte(`{"`))
					}
				}
			}
		}
		if len(counts) > 0 {
			var det []string
			for _, k := range sortedKeys(counts) {
				det = append(det, fmt.Sprintf("%s=%d", k, counts[k]))
			}
			rep.Components = append(rep.Components, Comp{Type: "credential_inventory",
				Detail: fmt.Sprintf("approximate JSON object counts by kit output file (values never read): %s", strings.Join(det, ", "))})
		}
		rep.ConfigNotes = "credential values are never read, stored or printed; only object counts and the systeminfo.json metadata fields are surfaced"
		return
	}
	fmt.Println("[AskStealer] ZIP without ASK Stealer markers (identified:false)")
}

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedKeysS(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// --------------------------------------------------------------- source --

func analyzeSourceText(path string, data []byte, rep *Report) {
	has := func(n string) bool {
		return findNeedle(data, a(n), 1) != nil
	}
	switch {
	case (has("abe_key") && (has("profiles_order") || has("dmk") || has("sql_logins"))) ||
		(has("browser_data") && has("dall")) || (has("nolock") && has("nt_qsi")) ||
		(has("nolock") && has("sql_logins")) ||
		(has("nt_qsi") && has("nt_dup") && has("userdata_dir")) ||
		(has("dmk") && (has("clsid_chrome") || has("clsid_brave") || has("clsid_edge"))):
		rep.Identified = true
		rep.Variant = "payload-source"
		rep.Components = append(rep.Components, Comp{Type: "payload_source",
			Detail: "ASK Stealer C++ payload source (main.cpp/recon.cpp/abe_decrypt.cpp/data_collector.cpp/unlock.cpp class): the ABE unwrap chain, the six-table collection SQLs, the no-lock SQLite URI trick and/or the NT handle-duplication fallback in source form"})
	case has("gpp") || (has("srdi_bin") && has("tmpl")) || (has("tmpl") && has("webhook_placeholder")) ||
		(has("gen_loader") && has("webhook_placeholder")) || (has("gen_loader") && has("browsers_vec")):
		rep.Identified = true
		rep.Variant = "builder-infra-source"
		rep.Components = append(rep.Components, Comp{Type: "builder_infra",
			Detail: "ASK Stealer build-pipeline source (builder_manager compile.rs/config.rs, the mingw command file, Dockerfile): the g++ payload compile, the sRDI shellcode generation, the loader cargo build and the bundle packaging"})
	case has("part_pattern") || has("part_pattern_uuid") || (has("discord_ext") && has("api_gate")) ||
		has("message_content"):
		rep.Identified = true
		rep.Variant = "relay-source"
		rep.Components = append(rep.Components, Comp{Type: "relay_source",
			Detail: "ASK Stealer Discord relay source (stealer_c2 discord_bot.py/token_manager.py class): per-token discord.py bots reassemble the split part uploads, forward them to the panel gate and delete the channel evidence"})
		rep.Iocs.addOther("gate_endpoint", "http://frontend:3000"+string(a("api_gate")), "reassembled-log forward target")
	case has("dwrite_factory") || has("webhook_placeholder") || (has("machineguid") && has("ipapi")) ||
		has("exfil_msg") || has("browser_zip_fmt"):
		rep.Identified = true
		rep.Variant = "loader-source"
		rep.Components = append(rep.Components, Comp{Type: "loader_source",
			Detail: "ASK Stealer Rust loader source (loader lib.rs / lib_template.rs / sysinfo.rs / exfill.rs class): the DirectWrite hijack export, browser APC-injection targets and the Discord exfil channel"})
		if has("webhook_placeholder") {
			rep.Config = map[string]interface{}{"template_state": "unbuilt - the webhook/browsers template placeholders not yet patched by the builder daemon"}
		}
	case has("api_builder") || has("prisma_logs") || has("prisma_builder") || has("prisma_token") ||
		has("dc_network") || has("tk_model"):
		rep.Identified = true
		rep.Variant = "panel-source"
		rep.Components = append(rep.Components, Comp{Type: "panel_source",
			Detail: "ASK Stealer control-panel source (Next.js routes / prisma schema / docker-compose): builder queue, the gate log collector, the Discord-token registry and the five-service postgres stack"})
		rep.Iocs.addOther("gate_endpoint", "http://frontend:3000"+string(a("api_gate")), "log collector (POST multipart, AdmZip parse, Logs table)")
		if has("dc_pass") {
			rep.Iocs.addOther("db_credential", "postgresql://"+string(a("dc_user"))+":"+string(a("dc_pass"))+"@"+string(a("dc_pg"))+":5432/ask", "shipped default (docker-compose/.env)")
		}
	default:
		fmt.Println("[AskStealer] no ASK Stealer component identified (identified:false)")
		return
	}
	for _, wh := range scanWebhooks(data) {
		rep.Iocs.DiscordWebhooks = append(rep.Iocs.DiscordWebhooks, wh)
	}
	if has("chrome_path") || has("edge_path") || has("brave_path") {
		for _, m := range []string{"chrome_path", "edge_path", "brave_path"} {
			if has(m) {
				rep.Iocs.addOther("browser_target", string(a(m)), "")
			}
		}
	}
}

// --------------------------------------------------------------- emit ----

func (io *Iocs) addOther(kind, value, note string) {
	if io == nil {
		return
	}
	io.Other = append(io.Other, IOC{Kind: kind, Value: value, Note: note})
}

func sha256Of(b []byte) string {
	return hex.EncodeToString(sha256Sum(b))
}

func sha256Sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

func writeCarve(name string, buf []byte, kind string) Artifact {
	if len(buf) > maxArtifact {
		return Artifact{Kind: kind, Path: name, Detail: fmt.Sprintf("carve skipped (%d bytes exceeds %d MB cap)", len(buf), maxArtifact>>20)}
	}
	if err := os.WriteFile(name, buf, 0o644); err != nil {
		return Artifact{Kind: kind, Path: name, Detail: fmt.Sprintf("write failed: %v", err)}
	}
	return Artifact{Kind: kind, Path: name,
		Detail: fmt.Sprintf("%d bytes, sha256 %s", len(buf), hex.EncodeToString(sha256Sum(buf)))}
}

func writeCarves(cs []carveBuf, rep *Report) {
	for _, c := range cs {
		rep.Artifacts = append(rep.Artifacts, writeCarve(c.name, c.buf, c.kind))
	}
}

func emit(rep Report) error {
	if rep.Identified {
		for _, c := range rep.Components {
			fmt.Printf("ops] component [%s]: %s\n", c.Type, c.Detail)
		}
	}
	if rep.Iocs != nil {
		if len(rep.Iocs.DiscordWebhooks) > 0 {
			fmt.Printf("ops] discord webhook(s): %s\n", strings.Join(rep.Iocs.DiscordWebhooks, ", "))
		}
		for _, o := range rep.Iocs.Other {
			fmt.Printf("ops] %s: %s %s\n", o.Kind, o.Value, o.Note)
		}
	}
	rep.Limitations = []string{
		"the loader exfil webhook and browser list are per-build values patched by builder_manager; the extractor reports what is compiled into the analyzed sample",
		"log-artifact credential values are never read - only object counts and systeminfo.json metadata are surfaced",
		"the genuine Notion host and the public sRDI tooling ship unchanged from upstream sources; identification targets the malicious DWrite.dll / payload forms",
	}
	out, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	outName := "AskStealer_extractor_output.json"
	if err := os.WriteFile(outName, out, 0o644); err != nil {
		return fmt.Errorf("cannot write %s: %w", outName, err)
	}
	fmt.Printf("KSEXTRACT:JSONFILE:%s\n", outName)
	return nil
}
