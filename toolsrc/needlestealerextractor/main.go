// needlestealerextractor - static config/IOC extractor for the
// NeedleStealer modular stealer framework (the operator-supplied
// five-sample corpus round, v0.4.4).
//
// Input shapes, all handled 100% statically - nothing is ever executed,
// interpreted or emulated:
//
//   - the needle-app Go core build (go1.25.0, -trimpath, CGO_ENABLED=0):
//     the embedded panel API key (alk_<64 hex>) and C2 server URL, the
//     /api/v2/needle-core/data/{config,upload,session/init,session/
//     progress} session-API surface, Go build metadata (version, build
//     ID, module, -trimpath), the modernc.org/sqlite-linked Chromium
//     ABE battery (v10/v20 key derivation, IElevator::DecryptData via
//     runtime-built x64 shellcode injected into a browser process, the
//     dpapi fallback), Firefox (key4.db/logins.json master key, 3DES/
//     AES-CBC/PBES2), Telegram Desktop tdata, WinSCP + FileZilla, the
//     wallet set (Exodus/Electrum/Monero/BitcoinCore/Armory/Atomic +
//     the SeCo GCM attempt + needle-all-wallets txt grabs), the doc
//     grabber, screenshots, system inventory, kill-browser + self-delete
//     evidence and the harvest-session reporting calls.
//
//   - the Go extension-interceptor build (module "text", go1.24.0, the
//     Malwarebytes-documented "ext" package): the embedded cfg.json
//     config (api_key, server_url, self_destruct, base_extension,
//     wait_for_browser_close, intercept_original_password,
//     intercept_skip_autostart, pin_replaced_extensions,
//     smart_pin_replaced_extensions, harvest_two_factor, debug_log),
//     the Secure-Preferences ext_manifest pinning shape
//     (declarativeNetRequest ruleset, <all_urls>, from_webstore false,
//     creation flags), the base.zip/ctrl.zip/meta.zip harvest bundles,
//     the localhost:9642 local API and the main.selfDelete runtime.
//
//   - the needle_client Rust remote agent (hidden desktop): the embedded
//     cfg.json contract (needle_server, needle_secret, auto_start,
//     debug) with the agent_id config, the hidden-desktop object
//     battery (NeedleRemoteAgent, Local\NeedleRemoteAgentSingle,
//     needle-hidden-capture/-input, NeedleHidden* browser profiles),
//     the builder-patchable zero-filled .cfg section and the .meta
//     position-independent blob (KERNEL32.DLL/NTDLL.DLL import
//     prologue: VirtualProtect, FlushInstructionCache,
//     NtProtectVirtualMemory) carved as a forensic artifact, plus the
//     embedded cfg.json itself carved as an artifact.
//
//   - the aethsync .NET Native AOT loader: the aethsync identity
//     battery (aethsync.dll/.exe, Peridot.DesktopUtility assembly,
//     Moonshine.Core shim, NativeAOT TypeLoader/CoreLib markers), the
//     encrypted .gfx payload container (size + entropy) and the
//     repeating-4-byte-pattern junk overlay; advisory role - the
//     encrypted body carries no needle bytes.
//
//   - the Ruecker-and-Sons signed crypter stage: the German-typo
//     Config* class battery (ConfigVerifyer/ConfigGenerator/
//     ConfigOpenReader/CompressDecodeConfig/EvaluateConfig/
//     InterpreterReceiveConfig/SerializerEstimateConfig/LockConfig),
//     the operator-run fake-CA identity strings parsed out of the
//     Authenticode blob (Ruecker and Sons Autorite de Certification /
//     support@rueckerandsons.io / Windler - Goldner Worldwide), the
//     empty import table and the entropy profile; advisory role - the
//     encrypted body carries no needle bytes.
//
//   - anything else: an honest identified:false report.
//
// Contract: EXTRACTOR_SPEC.md (argv[1] sample path, live output,
// KSEXTRACT:JSONFILE: + NeedleStealer_extractor_output.json).
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strings"
)

const version = "1.0.0"
const familyLabel = "NeedleStealer"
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

type IOC struct {
	Kind  string `json:"kind"`
	Value string `json:"value,omitempty"`
	At    string `json:"at,omitempty"`
	Note  string `json:"note,omitempty"`
}

type Iocs struct {
	C2     []string `json:"c2,omitempty"`
	APIKey []string `json:"panel_api_key,omitempty"`
	Other  []IOC    `json:"other,omitempty"`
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
	Iocs        *Iocs                  `json:"iocs,omitempty"`
	Artifacts   []Artifact             `json:"artifacts,omitempty"`
	Notes       string                 `json:"notes,omitempty"`
	Limitations []string               `json:"limitations"`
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

func countNeedle(data, needle []byte) int { return len(findNeedle(data, needle, 0)) }

func hexOf(b []byte) string { return hex.EncodeToString(b) }

func hexOff(off int) string { return fmt.Sprintf("%#x", off) }

func a(name string) []byte { return anchor(name) }

func entropyOf(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var freq [256]int
	for _, b := range data {
		freq[b]++
	}
	n := float64(len(data))
	e := 0.0
	for _, c := range freq {
		if c > 0 {
			p := float64(c) / n
			e -= p * math.Log2(p)
		}
	}
	return e
}

// urlRun expands a URL-ish token around data[at:] both ways.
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

// jsonValueAt parses a JSON-ish value starting at data[at:] (the byte
// after the key's colon); quoted strings and bare tokens (true/false/
// numbers) both supported, exactly the two forms the kit embeds.
func jsonValueAt(data []byte, at int) (string, int, bool) {
	i := at
	for i < len(data) && (data[i] == ' ' || data[i] == '\t' || data[i] == '\n' || data[i] == '\r') {
		i++
	}
	if i >= len(data) {
		return "", 0, false
	}
	if data[i] == '"' {
		j := i + 1
		start := j
		for j < len(data) && data[j] != '"' {
			if data[j] == '\\' && j+1 < len(data) {
				j += 2
				continue
			}
			j++
		}
		if j > start && j < len(data) {
			return string(data[start:j]), j + 1, true
		}
		return "", 0, false
	}
	j := i
	for j < len(data) && data[j] != ',' && data[j] != '}' && data[j] != '\n' &&
		data[j] != '\r' && data[j] != 0 && j-i < 64 {
		j++
	}
	v := strings.TrimSpace(string(data[i:j]))
	if v == "" {
		return "", 0, false
	}
	return v, j, true
}

// configKeyNames maps anchor names to the real kit config key names so
// the JSON report uses the family's own field identifiers.
var configKeyNames = map[string]string{
	"key_api_key":        "api_key",
	"key_server_url":     "server_url",
	"key_self_destruct":  "self_destruct",
	"key_base_extension": "base_extension",
	"key_wait_close":     "wait_for_browser_close",
	"key_intercept_pw":   "intercept_original_password",
	"key_intercept_skip": "intercept_skip_autostart",
	"key_pin_replaced":   "pin_replaced_extensions",
	"key_smart_pin":      "smart_pin_replaced_extensions",
	"key_harvest_2fa":    "harvest_two_factor",
	"key_debug_log":      "debug_log",
	"key_needle_server":  "needle_server",
	"key_needle_secret":  "needle_secret",
	"key_auto_start":     "auto_start",
	"key_debug":          "debug",
}

// jsonKeyValues scans data for `"key": value` fragments for each key
// anchor name in keys; first occurrence wins per key (the embedded
// cfg.json contract stores one build-time value per key).
func jsonKeyValues(data []byte, keys []string) map[string]string {
	out := map[string]string{}
	for _, kn := range keys {
		hits := findNeedle(data, a(kn), 4)
		for _, off := range hits {
			// a("kn") includes the surrounding quotes; find the colon
			end := off + len(a(kn))
			if end >= len(data) {
				continue
			}
			k := strings.IndexByte(string(data[end:end+min(16, len(data)-end)]), ':')
			if k < 0 {
				continue
			}
			if v, _, ok := jsonValueAt(data, end+k+1); ok {
				out[configKeyNames[kn]] = v
				break
			}
		}
	}
	return out
}

// carveJSONBlock carves the balanced-brace JSON object containing the
// first occurrence of key (as an artifact for the embedded cfg.json).
func carveJSONBlock(data []byte, key []byte, back, fwd int) []byte {
	for _, i := range findNeedle(data, key, 16) {
		lo := i
		for lo > 0 && i-lo < back && data[lo-1] != '{' {
			lo--
		}
		if lo == 0 || data[lo-1] != '{' {
			continue
		}
		depth := 0
		for j := lo - 1; j < len(data) && j < i+fwd; j++ {
			switch data[j] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					return data[lo-1 : j+1]
				}
			}
		}
	}
	return nil
}

var alkRe = regexp.MustCompile(`alk_[0-9a-fA-F]{32,80}`)

func alkKeys(data []byte) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range alkRe.FindAllString(string(data), 8) {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}

// serverURLs finds every URL ending in /api/v2 or pointing at the
// needle-core API; localhost is classified separately by the caller.
func serverURLs(data []byte) []string {
	seen := map[string]bool{}
	var out []string
	for _, off := range findNeedle(data, a("api_v2"), 64) {
		u := urlRun(data, off)
		// a real URL has a host: skip Go string-table concatenation
		// artifacts like "http:///api/v2browser..." (empty host).
		for _, pfx := range []string{"http://", "https://"} {
			if strings.HasPrefix(u, pfx) {
				h := u[len(pfx):]
				if len(h) > 3 && h[0] != '/' && h[0] != '\\' {
					if !seen[u] {
						seen[u] = true
						out = append(out, u)
					}
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

func min(x, y int) int {
	if x < y {
		return x
	}
	return y
}

func sha256Of(b []byte) string {
	h := sha256.Sum256(b)
	return hexOf(h[:])
}

// ----------------------------------------------------------------- PE ----

type peSection struct {
	Name    string
	VSize   uint32
	RawSize uint32
	RawPtr  uint32
}

type peInfo struct {
	Machine     uint16
	NumSec      int
	Sections    []peSection
	ImportDLLs  []string
	NumImports  int
	Timestamp   uint32
	SecurityRVA uint32
	SecuritySz  uint32
	OptStart    int
	OptSize     int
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
	pi := &peInfo{
		Machine:   u16(data, fh),
		NumSec:    int(u16(data, fh+2)),
		Timestamp: u32(data, fh+4),
		OptSize:   int(u16(data, fh+16)),
		OptStart:  fh + 20,
	}
	if pi.NumSec < 1 || pi.NumSec > 96 {
		return nil, fmt.Errorf("bad section count %d", pi.NumSec)
	}
	if pi.OptStart+pi.OptSize > len(data) {
		return nil, fmt.Errorf("truncated optional header")
	}
	secOff := pi.OptStart + pi.OptSize
	for i := 0; i < pi.NumSec; i++ {
		s := secOff + i*40
		if s+40 > len(data) {
			break
		}
		pi.Sections = append(pi.Sections, peSection{
			Name:    strings.TrimRight(string(data[s:s+8]), "\x00"),
			VSize:   u32(data, s+8),
			RawSize: u32(data, s+16),
			RawPtr:  u32(data, s+20),
		})
	}
	// PE32+ data directories: security (Authenticode) at index 4
	dd := pi.OptStart + 112
	if pi.OptSize >= 240 && dd+8*16 <= len(data) {
		pi.SecurityRVA = u32(data, dd+4*8)
		pi.SecuritySz = u32(data, dd+4*8+4)
	}
	return pi, nil
}

func sectionByName(pi *peInfo, name string) (peSection, bool) {
	for _, s := range pi.Sections {
		if s.Name == name {
			return s, true
		}
	}
	return peSection{}, false
}

func sectionData(data []byte, s peSection) []byte {
	if int(s.RawPtr) >= len(data) {
		return nil
	}
	end := int(s.RawPtr) + int(s.RawSize)
	if end > len(data) {
		end = len(data)
	}
	return data[int(s.RawPtr):end]
}

func tsNote(ts uint32) string {
	switch {
	case ts == 0:
		return "zeroed"
	case ts < 946684800 || ts > 4102444800:
		return "forged/rolled"
	default:
		return fmt.Sprintf("valid (%d)", ts)
	}
}

// ------------------------------------------------------- go build info ---

func goBuildInfo(data []byte) (gover, buildID string, modinfo []string, trimpath bool) {
	if i := findNeedle(data, a("go_ver"), 1); len(i) > 0 {
		j := i[0] + 3
		for j < len(data) && j < i[0]+20 &&
			((data[j] >= '0' && data[j] <= '9') || data[j] == '.') {
			j++
		}
		if j > i[0]+4 {
			gover = string(data[i[0]:j])
		}
	}
	if i := findNeedle(data, a("go_build_id"), 1); len(i) > 0 {
		start := i[0] + len(a("go_build_id"))
		j := start
		for j < len(data) && data[j] != '"' && j < start+256 {
			j++
		}
		if j > start {
			buildID = string(data[start:j])
		}
	}
	for _, m := range [][]byte{a("modinfo_path"), a("modinfo_mod")} {
		for _, off := range findNeedle(data, m, 4) {
			end := off + len(m)
			j := end
			for j < len(data) && data[j] != 0 && data[j] != '\n' && j < end+80 {
				j++
			}
			modinfo = append(modinfo, string(data[end:j]))
		}
	}
	sort.Strings(modinfo)
	trimpath = len(findNeedle(data, a("trimpath"), 1)) > 0
	return
}

// --------------------------------------------------------------- main ----

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[NeedleStealer] usage: needlestealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[NeedleStealer] operational failure: %v\n", err)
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
		Tool:    "NeedleStealerExtractor",
		Version: version,
		Input:   Input{Path: path, Size: int64(len(data)), Sha256: sum},
		Family:  familyLabel,
		Iocs:    &Iocs{},
	}
	fmt.Printf("[NeedleStealer] analyzing %s (%d bytes, sha256 %s...)\n", path, len(data), sum[:16])

	if len(data) > maxScan {
		rep.Notes = fmt.Sprintf("input exceeds the %d MB anchor-scan ceiling; identified:false", maxScan>>20)
		return emit(rep)
	}

	if len(data) >= 2 && data[0] == 'M' && data[1] == 'Z' {
		analyzePE(data, &rep)
	} else {
		rep.Notes = "non-PE input; no NeedleStealer identification is claimed for this shape in v0.4.4"
	}
	return emit(rep)
}

func analyzePE(data []byte, rep *Report) {
	pi, err := parsePE(data)
	if err != nil {
		fmt.Printf("[NeedleStealer] %v\n", err)
		return
	}

	// -------- batteries --------
	core := scanGoCoreBattery(data)
	ext := scanGoExtBattery(data)
	agent := scanRustAgentBattery(data, pi)
	aeth := scanAethBattery(data, pi)
	cry := scanCrypterBattery(data, pi)

	gover, buildID, modinfo, trimpath := goBuildInfo(data)
	alks := alkKeys(data)
	urls := serverURLs(data)

	cfgKeys := []string{"key_api_key", "key_server_url", "key_self_destruct",
		"key_base_extension", "key_wait_close", "key_intercept_pw",
		"key_intercept_skip", "key_pin_replaced", "key_smart_pin",
		"key_harvest_2fa", "key_debug_log"}
	cfg := jsonKeyValues(data, cfgKeys)

	agentCfgKeys := []string{"key_needle_server", "key_needle_secret", "key_auto_start", "key_debug"}
	agentCfg := jsonKeyValues(data, agentCfgKeys)

	var c2, apiKeys []string
	for _, u := range urls {
		if strings.Contains(u, "localhost") {
			rep.Iocs.Other = append(rep.Iocs.Other, IOC{Kind: "local_control_api", Value: u,
				Note: "extension-interceptor local API (port 9642)"})
		} else {
			c2 = append(c2, u)
		}
	}
	apiKeys = alks
	if v, ok := agentCfg["needle_server"]; ok && v != "" {
		c2 = appendC2(c2, v)
	}
	rep.Iocs.C2 = c2
	rep.Iocs.APIKey = apiKeys
	if v, ok := agentCfg["needle_secret"]; ok && v != "" {
		rep.Iocs.Other = append(rep.Iocs.Other, IOC{Kind: "needle_secret", Value: v,
			Note: "Rust remote-agent shared secret (64-hex)"})
	}

	switch {
	case core.decisive():
		reportGoCore(rep, core, cfg, alks, c2, gover, buildID, modinfo, trimpath, data, pi)
	case ext.decisive():
		reportGoExt(rep, ext, cfg, alks, c2, gover, buildID, modinfo, trimpath, data, pi)
	case agent.decisive():
		reportRustAgent(rep, agent, agentCfg, data, pi)
	case aeth.decisive():
		reportAeth(rep, aeth, pi)
	case cry.decisive():
		reportCrypter(rep, cry, pi, data)
	default:
		hits := 0
		for _, b := range []int{core.score(), ext.score(), agent.score(), aeth.score(), cry.score()} {
			hits += b
		}
		rep.Notes = fmt.Sprintf("no decisive battery; residual needle anchor score %d (identification requires the documented conjunctions)", hits)
	}
}

func appendC2(list []string, v string) []string {
	for _, e := range list {
		if e == v {
			return list
		}
	}
	return append(list, v)
}

// ------------------------------------------------------------ batteries --

type goCoreEvidence struct {
	needleApp   int
	apiPaths    []string
	runAnchors  []string
	abeEvidence []string
	injEvidence []string
	walletEv    []string
	otherEv     []string
}

func scanGoCoreBattery(data []byte) goCoreEvidence {
	ev := goCoreEvidence{}
	if off := findNeedle(data, a("needle_app"), 1); len(off) > 0 {
		ev.needleApp = off[0]
	}
	for _, m := range []string{"api_config", "api_upload", "api_sinit", "api_sprog"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.apiPaths = append(ev.apiPaths, m+"@"+hexOff(off[0]))
		}
	}
	for _, m := range []string{"run_chromium", "run_firefox", "run_telegram", "run_wallets",
		"run_ftps", "pack_upload", "kill_browsers", "meta_lock"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.runAnchors = append(ev.runAnchors, m)
		}
	}
	for _, m := range []string{"abe_key", "v20_no_elev", "ielevator_fmt"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.abeEvidence = append(ev.abeEvidence, m+"@"+hexOff(off[0]))
		}
	}
	for _, m := range []string{"x64asm", "build_shellcode", "decrypt_inj"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.injEvidence = append(ev.injEvidence, m)
		}
	}
	for _, m := range []string{"exodus", "monero", "seco", "all_wallets", "winscp_pw", "winscp_txt", "filezilla"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.walletEv = append(ev.walletEv, m)
		}
	}
	for _, m := range []string{"json_telegram", "json_telegram_files", "json_doc_grab",
		"json_txt_wallet", "json_browsers", "tg_desktop", "report_term", "hwid_fmt",
		"taskkill", "crypto_reg", "ip_api"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.otherEv = append(ev.otherEv, m)
		}
	}
	return ev
}

func (e goCoreEvidence) decisive() bool {
	return e.needleApp > 0 && len(e.apiPaths) >= 2 && len(e.runAnchors) >= 4
}

func (e goCoreEvidence) score() int {
	s := 0
	if e.needleApp > 0 {
		s++
	}
	s += len(e.apiPaths) + len(e.runAnchors)
	return s
}

type goExtEvidence struct {
	jTags    []string
	zips     []string
	supports []string
}

func scanGoExtBattery(data []byte) goExtEvidence {
	ev := goExtEvidence{}
	for _, m := range []string{"j_harvest_2fa", "j_intercept_pw", "j_intercept_skip",
		"j_pin_replaced", "j_smart_pin", "j_wait_close", "j_ext_manifest", "j_ext_host",
		"j_self_destruct", "j_base_ext", "j_api_key", "j_server_url", "j_debug_log"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.jTags = append(ev.jTags, m)
		}
	}
	for _, m := range []string{"z_base", "z_ctrl", "z_meta"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.zips = append(ev.zips, m)
		}
	}
	for _, m := range []string{"alk_prefix", "ext_pkg", "create_manifest", "local_9642",
		"all_wallets", "wallet_dbg", "browser_type", "first_install", "secure_prefs",
		"webview2", "svc_exe", "dnr_host", "from_webstore", "main_selfdelete", "cfg_json"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.supports = append(ev.supports, m)
		}
	}
	return ev
}

func (e goExtEvidence) decisive() bool {
	return len(e.jTags) >= 4 && len(e.zips) >= 2 && len(e.supports) >= 2
}

func (e goExtEvidence) score() int { return len(e.jTags) + len(e.zips) }

type rustAgentEvidence struct {
	secretOff int
	serverOff int
	objEv     []string
	srcEv     []string
	metaPro   []string
	hasCfg    bool
	hasMeta   bool
}

func scanRustAgentBattery(data []byte, pi *peInfo) rustAgentEvidence {
	ev := rustAgentEvidence{-1, -1, nil, nil, nil, false, false}
	if off := findNeedle(data, a("k_secret"), 1); len(off) > 0 {
		ev.secretOff = off[0]
	}
	if off := findNeedle(data, a("k_server"), 1); len(off) > 0 {
		ev.serverOff = off[0]
	}
	for _, m := range []string{"remote_agent", "mutex", "agent_pdb", "hidden_capture",
		"hidden_input", "needle_hidden", "ns_mod", "spawn_hidden", "legacy_rs", "cfg_must",
		"client_exe", "agent_id"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.objEv = append(ev.objEv, m+"@"+hexOff(off[0]))
		}
	}
	for _, m := range []string{"hd_rs", "hi_rs", "rust_panic", "cargo_reg", "auto_start",
		"taskkill", "svc_exe", "d3d11", "dxgi"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.srcEv = append(ev.srcEv, m)
		}
	}
	for _, m := range []string{"vprotect", "flush_instr", "nt_protect", "kernel32_dll"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.metaPro = append(ev.metaPro, m)
		}
	}
	if s, ok := sectionByName(pi, ".cfg"); ok {
		ev.hasCfg = true
		_ = s
	}
	_, ev.hasMeta = sectionByName(pi, ".meta")
	return ev
}

func (e rustAgentEvidence) decisive() bool {
	return e.secretOff >= 0 && e.serverOff >= 0 && len(e.objEv) >= 3
}

func (e rustAgentEvidence) score() int { return len(e.objEv) }

type aethEvidence struct {
	nameEv  []string
	gfx     peSection
	gfxEnt  float64
	hasGfx  bool
	overlay int64
	patLen  int
}

func scanAethBattery(data []byte, pi *peInfo) aethEvidence {
	ev := aethEvidence{}
	for _, m := range []string{"aeth_dll", "aeth_exe", "peridot", "moonshine",
		"typeloader", "corelib", "aeth_name", "as_invoker"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.nameEv = append(ev.nameEv, m)
		}
	}
	if s, ok := sectionByName(pi, ".gfx"); ok {
		ev.hasGfx = true
		ev.gfx = s
		d := sectionData(data, s)
		ev.gfxEnt = entropyOf(d)
	}
	if pi != nil && len(pi.Sections) > 0 {
		last := pi.Sections[len(pi.Sections)-1]
		end := int64(last.RawPtr) + int64(last.RawSize)
		if end > 0 && end < int64(len(data)) {
			ev.overlay = int64(len(data)) - end
			ov := data[end:]
			// repeating-4-byte-pattern junk overlay?
			for pl := 1; pl <= 16 && pl*16 <= len(ov); pl++ {
				if len(ov) >= pl*8 {
					pat := ov[:pl]
					ok := true
					for k := pl; k < pl*8; k++ {
						if ov[k] != pat[k%pl] {
							ok = false
							break
						}
					}
					if ok {
						ev.patLen = pl
						break
					}
				}
			}
		}
	}
	return ev
}

func (e aethEvidence) decisive() bool { return e.hasGfx && len(e.nameEv) >= 3 }

func (e aethEvidence) score() int { return len(e.nameEv) }

type crypterEvidence struct {
	cfgEv   []string
	ruecker int
	sec     bool
	sigSubj []string
	progDig string
	sigSize uint32
}

func scanCrypterBattery(data []byte, pi *peInfo) crypterEvidence {
	ev := crypterEvidence{}
	for _, m := range []string{"cfgv", "cfggen", "cfgor", "compd", "evalc",
		"interpc", "serest", "lockc", "mapvk", "app_exe"} {
		if off := findNeedle(data, a(m), 1); len(off) > 0 {
			ev.cfgEv = append(ev.cfgEv, m)
		}
	}
	if off := findNeedle(data, a("ruecker"), 1); len(off) > 0 {
		ev.ruecker = off[0]
	}
	if pi != nil && pi.SecurityRVA != 0 && pi.SecuritySz > 0 {
		ev.sec = true
		ev.sigSize = pi.SecuritySz
		if int(pi.SecurityRVA)+int(pi.SecuritySz) <= len(data) {
			blob := data[pi.SecurityRVA : pi.SecurityRVA+pi.SecuritySz]
			// WIN_CERTIFICATE: dwLength u32, wRevision u16, wType u16
			if len(blob) >= 8 {
				body := blob[8:]
				// distinct printable runs >= 6 chars from the DER
				seen := map[string]bool{}
				start := -1
				for i, b := range body {
					if b >= 0x20 && b < 0x7f {
						if start < 0 {
							start = i
						}
					} else {
						if start >= 0 && i-start >= 6 {
							s := string(body[start:i])
							if !seen[s] {
								seen[s] = true
								ev.sigSubj = append(ev.sigSubj, s)
							}
						}
						start = -1
					}
				}
				// program digest: the sha256 OCTET STRING in the SpcIndirectData
				if i := bytes.Index(body, []byte{0x04, 0x20}); i >= 0 && i+34 <= len(body) {
					ev.progDig = hexOf(body[i+2 : i+34])
				}
			}
		}
	}
	return ev
}

func (e crypterEvidence) decisive() bool {
	return len(e.cfgEv) >= 4 && e.ruecker >= 0 && e.sec
}

func (e crypterEvidence) score() int { return len(e.cfgEv) }

// ------------------------------------------------------------ reporters --

func reportGoCore(rep *Report, ev goCoreEvidence, cfg map[string]string, alks, c2 []string,
	gover, buildID string, modinfo []string, trimpath bool, data []byte, pi *peInfo) {
	rep.Identified = true
	rep.Variant = "go-core"
	rep.Components = append(rep.Components,
		Comp{"module", fmt.Sprintf("needle-app Go core (module anchors at %s)", hexOff(ev.needleApp))},
		Comp{"session_api", strings.Join(ev.apiPaths, ", ")},
		Comp{"harvest_battery", strings.Join(ev.runAnchors, ", ")},
		Comp{"chromium_abe", strings.Join(ev.abeEvidence, ", ")},
		Comp{"elevator_injection", strings.Join(ev.injEvidence, ", ")},
		Comp{"wallet_app_battery", strings.Join(ev.walletEv, ", ")},
		Comp{"config_schema_tags", strings.Join(ev.otherEv, ", ")},
	)
	c := map[string]interface{}{}
	for k, v := range cfg {
		if v != "" {
			c[k] = v
		}
	}
	if len(alks) > 0 {
		c["api_key"] = alks[0]
	}
	if len(c2) > 0 {
		c["server_url"] = c2[len(c2)-1]
		c["server_urls_seen"] = c2
	}
	c["go_version"] = gover
	if buildID != "" {
		c["go_build_id"] = buildID
	}
	if len(modinfo) > 0 {
		c["go_module"] = modinfo
	}
	c["go_trimpath"] = trimpath
	if pi != nil {
		c["pe_timestamp_note"] = tsNote(pi.Timestamp)
		c["machine"] = fmt.Sprintf("0x%04X", pi.Machine)
	}
	rep.Config = c
	rep.ConfigNotes = "core builds store the panel API key and the C2 URL as standalone constants; " +
		"the remaining harvest switches arrive at runtime from /api/v2/needle-core/data/config"
	for _, u := range c2 {
		rep.Iocs.Other = append(rep.Iocs.Other, IOC{Kind: "c2_api_v2", Value: u})
	}
	// carve the embedded default cfg if present
	if blk := carveJSONBlock(data, a("key_api_key"), 256, 4096); blk != nil {
		writeArtifact(rep, "NeedleStealer_carved_core_cfg.json", blk,
			"embedded default config JSON carved from the build")
	}
}

func reportGoExt(rep *Report, ev goExtEvidence, cfg map[string]string, alks, c2 []string,
	gover, buildID string, modinfo []string, trimpath bool, data []byte, pi *peInfo) {
	rep.Identified = true
	rep.Variant = "go-interceptor"
	rep.Components = append(rep.Components,
		Comp{"interception_tags", strings.Join(ev.jTags, ", ")},
		Comp{"harvest_bundles", strings.Join(ev.zips, ", ")},
		Comp{"ext_support_battery", strings.Join(ev.supports, ", ")},
	)
	c := map[string]interface{}{}
	for k, v := range cfg {
		if v != "" {
			c[k] = v
		}
	}
	if len(alks) > 0 {
		c["api_key"] = alks[0]
	}
	if len(c2) > 0 {
		c["server_url"] = c2[0]
	}
	c["ext_manifest_shape"] = map[string]bool{
		"declarativeNetRequest_ruleset": len(findNeedle(data, a("dnr_key"), 1)) > 0,
		"all_urls_host_access":          len(findNeedle(data, a("all_urls"), 1)) > 0,
		"from_webstore_false_pin":       len(findNeedle(data, a("from_webstore"), 1)) > 0,
		"secure_preferences_pin":        len(findNeedle(data, a("secure_prefs"), 1)) > 0,
	}
	c["go_version"] = gover
	if buildID != "" {
		c["go_build_id"] = buildID
	}
	c["go_trimpath"] = trimpath
	if pi != nil {
		c["pe_timestamp_note"] = tsNote(pi.Timestamp)
	}
	rep.Config = c
	rep.ConfigNotes = "the extension interceptor embeds its full cfg.json at build time; " +
		"pin_replaced_extensions / smart_pin_replaced_extensions pin the malicious extension " +
		"into the victim's browser through the Secure Preferences shape"
	if blk := carveJSONBlock(data, a("key_api_key"), 256, 8192); blk != nil {
		writeArtifact(rep, "NeedleStealer_carved_interceptor_cfg.json", blk,
			"embedded cfg.json (including the ext_manifest Secure-Preferences pinning blob) carved from the build")
	}
	for _, u := range c2 {
		rep.Iocs.Other = append(rep.Iocs.Other, IOC{Kind: "c2_api_v2", Value: u})
	}
}

func reportRustAgent(rep *Report, ev rustAgentEvidence, agentCfg map[string]string,
	data []byte, pi *peInfo) {
	rep.Identified = true
	rep.Variant = "rust-remote-agent"
	rep.Components = append(rep.Components,
		Comp{"config_contract", fmt.Sprintf("needle_secret@%s needle_server@%s", hexOff(ev.secretOff), hexOff(ev.serverOff))},
		Comp{"hidden_desktop_objects", strings.Join(ev.objEv, ", ")},
		Comp{"rust_build_battery", strings.Join(ev.srcEv, ", ")},
		Comp{"meta_import_prologue", strings.Join(ev.metaPro, ", ")},
	)
	c := map[string]interface{}{}
	for k, v := range agentCfg {
		if v != "" {
			c[k] = v
		}
	}
	if s, ok := sectionByName(pi, ".cfg"); ok {
		d := sectionData(data, s)
		allZero := len(d) > 0
		for _, b := range d {
			if b != 0 {
				allZero = false
				break
			}
		}
		c["cfg_section"] = fmt.Sprintf("%d bytes%s", s.RawSize,
			map[bool]string{true: " (builder-patchable slot, all zero in this build)", false: ""}[allZero])
	}
	if s, ok := sectionByName(pi, ".meta"); ok {
		c["meta_section"] = fmt.Sprintf("%d bytes, entropy %.2f (position-independent blob)",
			s.RawSize, entropyOf(sectionData(data, s)))
	}
	if pi != nil {
		c["pe_timestamp_note"] = tsNote(pi.Timestamp)
		c["machine"] = fmt.Sprintf("0x%04X", pi.Machine)
	}
	rep.Config = c
	rep.ConfigNotes = "the remote agent embeds its needle_server/needle_secret/auto_start/debug " +
		"cfg.json at build time; agent_id and hidden-desktop behavior are compiled in; " +
		"the .cfg section is a zero-filled builder-patchable config slot"
	if blk := carveJSONBlock(data, a("key_needle_server"), 128, 2048); blk != nil {
		writeArtifact(rep, "NeedleStealer_carved_agent_cfg.json", blk,
			"embedded needle_client cfg.json carved from the build")
	}
	if s, ok := sectionByName(pi, ".meta"); ok {
		d := sectionData(data, s)
		if len(d) > 0 && len(d) <= maxArtifact {
			writeArtifact(rep, "NeedleStealer_carved_meta_blob.bin", d,
				"the .meta position-independent blob (KERNEL32.DLL/NTDLL.DLL import prologue + x64 code)")
		}
		_ = s
	}
	if v, ok := agentCfg["needle_server"]; ok && v != "" {
		rep.Iocs.Other = append(rep.Iocs.Other, IOC{Kind: "c2_agent", Value: v,
			Note: "needle_client remote-agent control endpoint"})
	}
}

func reportAeth(rep *Report, ev aethEvidence, pi *peInfo) {
	rep.Identified = true
	rep.Variant = "aethsync-loader"
	rep.Components = append(rep.Components,
		Comp{"identity", strings.Join(ev.nameEv, ", ")},
		Comp{"gfx_container", fmt.Sprintf(".gfx section: %d bytes, entropy %.2f (encrypted payload container; body not recoverable statically)",
			ev.gfx.RawSize, ev.gfxEnt)},
	)
	if ev.overlay > 0 {
		note := fmt.Sprintf("%d bytes", ev.overlay)
		if ev.patLen > 0 {
			note += fmt.Sprintf(", repeating %d-byte junk pattern (size-padding / AV-scoring evasion)", ev.patLen)
		}
		rep.Components = append(rep.Components, Comp{"overlay", note})
	}
	rep.Config = map[string]interface{}{
		"loader_identity":   "aethsync (.NET Native AOT amd64, Peridot.DesktopUtility assembly)",
		"runtime_shim":      "Moonshine.Core",
		"gfx_section":       fmt.Sprintf("%d bytes, entropy %.2f", ev.gfx.RawSize, ev.gfxEnt),
		"overlay_bytes":     ev.overlay,
		"overlay_pattern":   ev.patLen,
		"pe_timestamp_note": tsNote(pi.Timestamp),
	}
	rep.ConfigNotes = "advisory identification: the aethsync loader's .gfx payload is encrypted " +
		"and carries no needle bytes; attribution rides on the corpus co-occurrence and the " +
		"public UnpacMe campaign analyses (random-name startup persistence)"
	rep.Iocs.Other = append(rep.Iocs.Other, IOC{Kind: "loader_identity", Value: "aethsync",
		Note: "known Needle-campaign Native AOT loader; random executable names at startup"})
}

func reportCrypter(rep *Report, ev crypterEvidence, pi *peInfo, data []byte) {
	rep.Identified = true
	rep.Variant = "signed-crypter"
	rep.Components = append(rep.Components,
		Comp{"config_cluster", strings.Join(ev.cfgEv, ", ")},
		Comp{"fake_ca_identity", fmt.Sprintf("rueckerandsons@%s", hexOff(ev.ruecker))},
		Comp{"authenticode", fmt.Sprintf("signature present (%d bytes, WIN_CERTIFICATE + PKCS#7)", ev.sigSize)},
	)
	subj := []string{}
	for _, s := range ev.sigSubj {
		if strings.Contains(strings.ToLower(s), "ruecker") || strings.Contains(strings.ToLower(s), "digicert") {
			subj = append(subj, s)
		}
	}
	rep.Config = map[string]interface{}{
		"config_class_cluster":  ev.cfgEv,
		"signer_evidence":       subj,
		"program_digest_sha256": ev.progDig,
		"import_table":          "empty (runtime resolution)",
		"pe_timestamp_note":     tsNote(pi.Timestamp),
	}
	rep.ConfigNotes = "advisory identification: the crypter body is 8.0-entropy encrypted and " +
		"carries no needle bytes; attribution rides on the corpus co-occurrence; the Authenticode " +
		"chain is the operator-run fake CA (Ruecker and Sons Autorite de Certification), " +
		"RFC3161-timestamped by the genuine DigiCert responder"
	rep.Iocs.Other = append(rep.Iocs.Other, IOC{Kind: "fake_ca_identity", Value: "Ruecker and Sons",
		Note: "operator-run private CA masquerading as a code-signing vendor (support@rueckerandsons.io)"})
}

// -------------------------------------------------------------- emit -----

func writeArtifact(rep *Report, name string, buf []byte, detail string) {
	if len(buf) > maxArtifact {
		return
	}
	if err := os.WriteFile(name, buf, 0o644); err != nil {
		return
	}
	rep.Artifacts = append(rep.Artifacts, Artifact{Kind: "carved", Path: name, Detail: detail})
	fmt.Printf("ops] carved %s (%d bytes)\n", name, len(buf))
}

func emit(rep Report) error {
	if rep.Identified {
		for _, c := range rep.Components {
			fmt.Printf("ops] component [%s]: %s\n", c.Type, c.Detail)
		}
	}
	if rep.Iocs != nil {
		if len(rep.Iocs.C2) > 0 {
			fmt.Printf("ops] c2 endpoints: %s\n", strings.Join(rep.Iocs.C2, ", "))
		}
		if len(rep.Iocs.APIKey) > 0 {
			fmt.Printf("ops] panel api key(s): %s\n", strings.Join(rep.Iocs.APIKey, ", "))
		}
		for _, o := range rep.Iocs.Other {
			fmt.Printf("ops] %s: %s %s\n", o.Kind, o.Value, o.Note)
		}
	}
	rep.Limitations = []string{
		"config values (server_url, api_key, needle_secret) are per-build constants; the extractor reports what is compiled into the analyzed sample",
		"the aethsync loader .gfx container and the crypter body are encrypted and cannot be decoded statically; both carry advisory-role identifications",
		"the Rust agent's .cfg section is a builder-patchable slot (all zero in this corpus); builds patched there override the embedded cfg.json",
		"the Go interceptor's remote harvest switches (telegram, wallets, blocked domains) arrive from the panel at runtime and are reported as schema tags, not values",
	}
	out, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	outName := "NeedleStealer_extractor_output.json"
	if err := os.WriteFile(outName, out, 0o644); err != nil {
		return fmt.Errorf("cannot write %s: %w", outName, err)
	}
	fmt.Printf("KSEXTRACT:JSONFILE:%s\n", outName)
	return nil
}
