// rustystealerextractor - static config/IOC extractor for the RustyStealer
// kit (Rust credential-stealer / RAT family, MalwareBazaar tag "RustyStealer").
//
// It reverses the kit's config storage 100% statically:
//   - the Rust &str static table ((VA ptr, len) 16-byte slots) is rebuilt from
//     every section, giving the per-component app-string inventory;
//   - per-component config models are decoded:
//   - LLM dropper      : Telegram bot tokens + Groq (gsk_) API key +
//     LLM tool-call framing
//   - TD pool agent    : @@TDBOOT@@ fixed-width builder slot (pool URL),
//     /<secret>/ pool|ws|https gate paths, gate token,
//     TD_* env knobs, persistence task + mutex
//   - panel RAT        : host + port + /reg /tasks/ /results/ endpoints +
//     base64 AES-256 key cluster
//   - shell agent      : host &str slot + adjacent u16 port slot (the
//     format!("{}:{}") layout), cmd.exe piping
//   - GitHub C2 agent  : api.github.com/repos/<owner>/<repo>/contents/,
//     ghp_ token, command.txt, screenshot upload
//   - pack_crypt loader: single-byte XOR 0xA7 string layer (PE_STUB_*
//     knobs, Defender exclusion paths, resource ids),
//     AES-GCM RCDATA payload map, UPX-tamper detection
//   - memory loader dll: hex-encoded embedded PE carving (DWrite
//     sideloading shell)
//   - RDP RAT core     : module inventory (rdp_child, invdump, camera,
//     sound, keytest), X-HWIDX-Offset protocol header
//   - operator console : agent-list endpoint + remote-control event set +
//     build path /root/rat/op
//   - nothing is ever executed or interpreted.
//
// Output contract (EXTRACTOR_SPEC.md): argv[1] = sample path, progress lines
// on stdout, structured result written to RustyStealer_extractor_output.json
// in the working directory plus the KSEXTRACT:JSONFILE:<path> marker line.
// Exit 0 = analyzed (identified or not); 1 = bad input.
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const version = "1.1.0"

// ---------------------------- output envelope ----------------------------

type IOC struct {
	Kind  string `json:"kind"`  // c2_url, tg_bot_token, api_key, github_token, gate_path, ...
	Value string `json:"value"` // the IOC itself
	At    string `json:"at"`    // file offset context
	Note  string `json:"note,omitempty"`
}

type Finding struct {
	Component string   `json:"component"`          // detected kit role
	Evidence  []string `json:"evidence,omitempty"` // anchor strings that fired
	Detail    string   `json:"detail,omitempty"`   // human summary
	Note      string   `json:"note,omitempty"`     // extra context
	IOCs      []IOC    `json:"iocs,omitempty"`     // extracted config/IOCs
	Advisory  bool     `json:"-"`                  // informational only: never identifies by itself (v1.1.0)
}

type Report struct {
	Family      string    `json:"family"`
	Identified  bool      `json:"identified"`
	ToolVersion string    `json:"tool_version"`
	Sample      string    `json:"sample"`
	SHA256      string    `json:"sha256"`
	Size        int64     `json:"size"`
	PE          *peInfo   `json:"pe,omitempty"`
	Components  []Finding `json:"components,omitempty"`
	Limitations []string  `json:"limitations,omitempty"`
}

// ---------------------------- minimal PE reader ---------------------------

type sectionInfo struct {
	Name    string  `json:"name"`
	VA      uint64  `json:"va"`
	VSize   uint32  `json:"vsize"`
	RawPtr  uint32  `json:"raw_ptr"`
	RawSize uint32  `json:"raw_size"`
	Entropy float64 `json:"entropy"`
}

type peInfo struct {
	Arch        string        `json:"arch"`
	ImageBase   uint64        `json:"image_base"`
	Sections    []sectionInfo `json:"sections"`
	OverlaySize int64         `json:"overlay_size"`
	UPX         bool          `json:"upx"`
	UPXTampered bool          `json:"upx_tampered,omitempty"`
}

func parsePE(data []byte) (*peInfo, error) {
	if len(data) < 0x40 || string(data[:2]) != "MZ" {
		return nil, fmt.Errorf("not an MZ file")
	}
	eLfanew := int(binary.LittleEndian.Uint32(data[0x3c:0x40]))
	if eLfanew <= 0 || eLfanew+0x18+0xf0 > len(data) || string(data[eLfanew:eLfanew+4]) != "PE\x00\x00" {
		return nil, fmt.Errorf("not a PE file")
	}
	machine := binary.LittleEndian.Uint16(data[eLfanew+4:])
	arch := map[uint16]string{0x14c: "x86", 0x8664: "x64", 0xAA64: "arm64"}[machine]
	if arch == "" {
		arch = fmt.Sprintf("machine_0x%x", machine)
	}
	numSections := int(binary.LittleEndian.Uint16(data[eLfanew+6:]))
	optSize := int(binary.LittleEndian.Uint16(data[eLfanew+20:]))
	opt := eLfanew + 24
	var imageBase uint64
	magic := binary.LittleEndian.Uint16(data[opt:])
	if magic == 0x20b {
		imageBase = binary.LittleEndian.Uint64(data[opt+24:])
	} else {
		imageBase = uint64(binary.LittleEndian.Uint32(data[opt+28:]))
	}

	secTable := opt + optSize
	pe := &peInfo{Arch: arch, ImageBase: imageBase}
	var maxEnd int64
	for i := 0; i < numSections && secTable+i*40+40 <= len(data); i++ {
		s := secTable + i*40
		name := strings.TrimRight(string(data[s:s+8]), "\x00")
		vsize := binary.LittleEndian.Uint32(data[s+8:])
		va := binary.LittleEndian.Uint32(data[s+12:])
		rawSize := binary.LittleEndian.Uint32(data[s+16:])
		rawPtr := binary.LittleEndian.Uint32(data[s+20:])
		var ent float64
		if rawPtr < uint32(len(data)) && rawSize > 0 {
			end := int(rawPtr) + int(rawSize)
			if end > len(data) {
				end = len(data)
			}
			ent = shannon(data[rawPtr:end])
		}
		pe.Sections = append(pe.Sections, sectionInfo{name, uint64(va), vsize, rawPtr, rawSize, ent})
		if rawSize > 0 && int64(rawPtr)+int64(rawSize) > maxEnd {
			maxEnd = int64(rawPtr) + int64(rawSize)
		}
		if name == "UPX0" || name == "UPX1" || name == "UPX2" {
			pe.UPX = true
		}
	}
	if maxEnd > 0 && int64(len(data)) > maxEnd {
		pe.OverlaySize = int64(len(data)) - maxEnd
	}
	if pe.UPX && !strings.Contains(string(data), "UPX!") {
		pe.UPXTampered = true
	}
	return pe, nil
}

func shannon(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var freq [256]int
	for _, c := range b {
		freq[c]++
	}
	var e float64
	n := float64(len(b))
	for _, c := range freq {
		if c > 0 {
			p := float64(c) / n
			e -= p * math.Log2(p)
		}
	}
	return e
}

// ------------------------- Rust &str slot recovery -------------------------

type rustStr struct {
	VA   uint64 // virtual address of the string bytes
	Off  int    // file offset of the string bytes
	Len  int
	Text string
	Slot int // file offset of the (ptr,len) slot that referenced it
}

// rustStringTable rebuilds the static &str table: every 8-aligned (ptr,len)
// pair in a section whose ptr lands inside the image and whose bytes are
// printable. Slots may live anywhere (.rdata descriptor arrays etc.).
func rustStringTable(data []byte, pe *peInfo) []rustStr {
	if pe == nil {
		return nil
	}
	type span struct{ start, end, raw uint64 }
	var spans []span
	for _, s := range pe.Sections {
		if s.RawSize > 0 {
			start := pe.ImageBase + s.VA
			spans = append(spans, span{start, start + uint64(maxU32(s.VSize, s.RawSize)), uint64(s.RawPtr)})
		}
	}
	va2Off := func(va uint64) int {
		for _, sp := range spans {
			if va >= sp.start && va < sp.end {
				off := int(sp.raw) + int(va-sp.start)
				if off >= 0 && off < len(data) {
					return off
				}
			}
		}
		return -1
	}
	var out []rustStr
	seen := map[string]bool{}
	for _, sec := range pe.Sections {
		if sec.RawSize < 16 {
			continue
		}
		base := int(sec.RawPtr)
		end := base + int(sec.RawSize)
		if end > len(data) {
			end = len(data)
		}
		for off := base; off+16 <= end; off += 8 {
			ptr := binary.LittleEndian.Uint64(data[off : off+8])
			l := int(binary.LittleEndian.Uint64(data[off+8 : off+16]))
			if l < 2 || l > 512 {
				continue
			}
			if ptr < pe.ImageBase || ptr >= pe.ImageBase+0x10000000 {
				continue
			}
			so := va2Off(ptr)
			if so < 0 || so+l > len(data) {
				continue
			}
			b := data[so : so+l]
			if !printable(b) {
				continue
			}
			key := fmt.Sprintf("%d:%s", so, string(b))
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, rustStr{ptr, so, l, string(b), off})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Off < out[j].Off })
	return out
}

func printable(b []byte) bool {
	for _, c := range b {
		if c < 0x09 || (c > 0x0d && c < 0x20) || c >= 0x7f {
			return false
		}
	}
	return true
}

func maxU32(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}

// ------------------------------ matchers ----------------------------------

// Anchor-free regexes: token shapes and generic URL/host patterns only.
var (
	reTGBotToken  = regexp.MustCompile(`[0-9]{8,10}:AA[A-Za-z0-9_-]{30,40}`)
	reGroqKey     = regexp.MustCompile(`gsk_[A-Za-z0-9]{52}`)
	reGitHubToken = regexp.MustCompile(`ghp_[A-Za-z0-9]{36}`)
	reGitHubFine  = regexp.MustCompile(`github_pat_[A-Za-z0-9_]{22,}`)
	reWorkersURL  = regexp.MustCompile(`https?://[A-Za-z0-9.-]+\.workers\.dev[^\x00\s"']*`)
	reHTTPURL     = regexp.MustCompile(`https?://[A-Za-z0-9._:/-]{6,120}`)
	reB64Key      = regexp.MustCompile(`[A-Za-z0-9+/]{42,44}={1,2}`)
	reHostSlot    = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$`)
	reHexPE       = regexp.MustCompile(`(?:[0-9a-fA-F]{2}){256,}`)
	reRCName      = regexp.MustCompile(`([0-9]{4,6})([A-Z]{5})src`)
)

// anchor-bearing regexes, assembled from the obfuscated anchor map
var (
	rePoolURL   *regexp.Regexp
	reGateToken *regexp.Regexp
	reGatePath  *regexp.Regexp
)

func init() {
	rePoolURL = regexp.MustCompile(A["x_boot"])
	reGateToken = regexp.MustCompile(A["x_gtok"])
	reGatePath = regexp.MustCompile(A["x_gate"])
}

const xorKeyCrypter = 0xA7

func dropperMarkers() []string {
	return []string{A["d1"], A["d2"], A["d3"], A["d4"], A["d5"], A["d6"]}
}

func tdAgentMarkers() []string {
	return []string{A["t1"], A["t2"], A["t3"], A["t4"], A["t5"], A["t6"],
		A["t7"], A["t8"], A["t9"], A["t10"]}
}

func gateWords() []string {
	return []string{A["g1"], A["g2"], A["g3"], A["g4"]}
}

func rdpCoreMarkers() []string {
	return []string{A["r1"], A["r2"], A["r3"], A["r4"], A["r5"], A["r6"], A["r7"], A["r8"]}
}

func consoleMarkers() []string {
	return []string{A["c1"], A["c2"], A["c3"], A["c4"], A["c5"], A["c6"], A["c7"]}
}

func githubAgentMarkers() []string {
	return []string{A["h1"], A["h2"], A["h3"], A["h4"], A["h5"], A["h6"], A["h7"]}
}

func loaderMarkers() []string {
	return []string{A["l1"], A["l2"], A["l3"]}
}

func crypterPlainMarkers() []string {
	return []string{A["p1"], A["p2"], A["p3"], A["p4"], A["p5"], A["p6"]}
}

func crypterXorMarkers() []string {
	return []string{A["m1"], A["m2"], A["m3"], A["m4"], A["m5"], A["m6"], A["m7"], A["m8"]}
}

func crypterInteresting() []string {
	return []string{A["q1"], A["q2"], A["q3"], A["q4"], A["q5"], A["q6"], A["q7"], A["q8"], A["q9"]}
}

func shellAgentMarkers() []string {
	return []string{A["s1"], A["s2"], A["s3"], A["s4"]}
}

func panelMarkers() []string {
	return []string{A["v1"], A["v2"], A["v3"], A["v4"], A["v5"]}
}

func avNames() []string {
	return []string{A["a1"], A["a2"], A["a3"], A["a4"], A["a5"], A["a6"]}
}

func capabilityMap() map[string]string {
	return map[string]string{
		A["k1"]: "interactive RDP session", A["k2"]: "webcam capture",
		A["k3"]: "microphone capture", A["k4"]: "screen capture",
		A["k5"]: "keylogger", A["k6"]: "chromium credential dump",
		A["k7"]: "gecko credential dump", A["k8"]: "wallet dump",
		A["k9"]: "steam dump", A["k10"]: "file manager",
		A["k11"]: "privilege escalation", A["k12"]: "installer",
		A["k13"]: "proxying", A["k14"]: "tunneling",
	}
}

// ------------------------------- main --------------------------------------

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: %s <sample-path>\n", filepath.Base(os.Args[0]))
	}
	ver := flag.Bool("version", false, "print version")
	flag.Parse()
	if *ver {
		fmt.Println("rustystealerextractor", version)
		return
	}
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(1)
	}
	path := flag.Arg(0)
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[rusty] read error: %v\n", err)
		os.Exit(1)
	}
	rep := &Report{
		Family:      "RustyStealer",
		ToolVersion: version,
		Sample:      filepath.Base(path),
		Size:        int64(len(data)),
	}
	sum := sha256.Sum256(data)
	rep.SHA256 = hex.EncodeToString(sum[:])

	fmt.Printf("[rusty] RustyStealer extractor %s - static analysis (nothing is executed)\n", version)
	fmt.Printf("[rusty] sample: %s (%d bytes, sha256 %s)\n", rep.Sample, len(data), rep.SHA256[:16]+"...")

	pe, err := parsePE(data)
	if err != nil {
		fmt.Printf("[rusty] PE parse failed (%v); running raw scans only\n", err)
	} else {
		rep.PE = pe
		fmt.Printf("[rusty] PE %s, %d sections, overlay %d bytes", pe.Arch, len(pe.Sections), pe.OverlaySize)
		if pe.UPXTampered {
			fmt.Print(" [UPX header tampered]")
		} else if pe.UPX {
			fmt.Print(" [UPX]")
		}
		fmt.Println()
	}

	table := rustStringTable(data, pe)
	raw := string(data)
	xored := xorString(data, xorKeyCrypter)

	var all []Finding
	all = append(all, findDropper(raw)...)
	all = append(all, findTDAgent(raw)...)
	all = append(all, findPanelRAT(data, table, raw)...)
	all = append(all, findShellAgent(data, table, pe)...)
	all = append(all, findGitHubAgent(table, raw)...)
	all = append(all, findCrypter(data, xored)...)
	all = append(all, findMemoryLoader(raw)...)
	all = append(all, findRDPCore(raw)...)
	all = append(all, findConsole(raw)...)
	all = append(all, findUPXForm(pe)...)

	rep.Components = all
	for _, f := range all {
		if !f.Advisory {
			rep.Identified = true
		}
		fmt.Printf("[rusty] component: %s - %s\n", f.Component, f.Detail)
		if f.Note != "" {
			fmt.Printf("[rusty]   %s\n", f.Note)
		}
		for _, ioc := range f.IOCs {
			v := ioc.Value
			if len(v) > 72 {
				v = v[:72] + "..."
			}
			fmt.Printf("[rusty]   %s: %s (at %s)\n", ioc.Kind, v, ioc.At)
		}
	}
	if !rep.Identified {
		fmt.Printf("[rusty] no RustyStealer component identified (identified:false)\n")
	}
	rep.Limitations = limitationsFor(rep)

	out, _ := json.MarshalIndent(rep, "", "  ")
	outName := "RustyStealer_extractor_output.json"
	if err := os.WriteFile(outName, out, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "[rusty] cannot write %s: %v\n", outName, err)
		os.Exit(1)
	}
	fmt.Printf("KSEXTRACT:JSONFILE:%s\n", outName)
	os.Exit(0)
}

// XOR only the first 8 MB: the crypter's own strings live before the huge
// payload blobs and full-file XOR of an 18 MB overlay buys nothing.
func xorString(data []byte, key byte) string {
	limit := len(data)
	if limit > 8*1024*1024 {
		limit = 8 * 1024 * 1024
	}
	b := make([]byte, limit)
	for i := 0; i < limit; i++ {
		b[i] = data[i] ^ key
	}
	return string(b)
}

func countAny(hay string, needles []string) (int, []string) {
	n := 0
	var hits []string
	for _, s := range needles {
		if strings.Contains(hay, s) {
			n++
			hits = append(hits, s)
		}
	}
	return n, hits
}

func offOf(hay, needle string) string {
	i := strings.Index(hay, needle)
	if i < 0 {
		return "-"
	}
	return fmt.Sprintf("0x%x", i)
}

// -------------------------- component finders ------------------------------

func findDropper(raw string) []Finding {
	score, ev := countAny(raw, dropperMarkers())
	if score < 2 {
		return nil
	}
	f := Finding{Component: "llm-telegram-dropper", Evidence: ev}
	f.Detail = "Rust dropper/agent that delegates folder exfiltration to an LLM " +
		"(Groq API) and reports through Telegram bots"
	for _, m := range reTGBotToken.FindAllString(raw, -1) {
		f.IOCs = append(f.IOCs, IOC{"tg_bot_token", m, offOf(raw, m), ""})
	}
	for _, m := range reGroqKey.FindAllString(raw, -1) {
		f.IOCs = append(f.IOCs, IOC{"groq_api_key", m, offOf(raw, m), "LLM agent backend (Groq OpenAI-compatible endpoint)"})
	}
	for _, m := range reHTTPURL.FindAllString(raw, -1) {
		if strings.Contains(m, A["w1"]) || strings.Contains(m, A["w2"]) {
			f.IOCs = append(f.IOCs, IOC{"service_url", m, offOf(raw, m), ""})
		}
	}
	f.IOCs = dedupeIOCs(f.IOCs)
	if len(f.IOCs) == 0 {
		f.Detail += " (no live tokens recovered from this copy)"
	}
	return []Finding{f}
}

func findTDAgent(raw string) []Finding {
	score, ev := countAny(raw, tdAgentMarkers())
	gateScore, gateEv := countAny(raw, gateWords())
	if score+gateScore < 2 {
		return nil
	}
	f := Finding{Component: "td-pool-agent", Evidence: append(ev, gateEv...)}
	f.Detail = "TD pool agent: WebSocket/HTTPS RAT client with Cloudflare-Worker pool C2, " +
		"secret gate paths, schtasks persistence and system-process masquerading"
	if m := rePoolURL.FindStringSubmatch(raw); m != nil {
		f.IOCs = append(f.IOCs, IOC{"c2_pool", m[1], offOf(raw, m[1]), "TDBOOT fixed-width builder slot (space padded)"})
	}
	for _, m := range reWorkersURL.FindAllString(raw, -1) {
		if !containsIOC(f.IOCs, m) {
			f.IOCs = append(f.IOCs, IOC{"c2_url", m, offOf(raw, m), "workers.dev pool endpoint"})
		}
	}
	for _, m := range reGatePath.FindAllStringSubmatch(raw, -1) {
		v := "/" + m[1] + "/" + m[2]
		if !containsIOC(f.IOCs, v) {
			f.IOCs = append(f.IOCs, IOC{"gate_path", v, offOf(raw, v), "secret gate segment + endpoint"})
		}
	}
	for _, m := range reGateToken.FindAllString(raw, -1) {
		f.IOCs = append(f.IOCs, IOC{"gate_token", m, offOf(raw, m), "default gate token (TD_TOKEN env overrides)"})
	}
	return []Finding{f}
}

func findPanelRAT(data []byte, table []rustStr, raw string) []Finding {
	score, ev := countAny(raw, panelMarkers())
	if score < 3 {
		return nil
	}
	f := Finding{Component: "panel-rat", Evidence: ev}
	f.Detail = "HTTP panel RAT/stealer: registers with a web panel (reg endpoint), polls tasks, " +
		"posts results, executes powershell/cmd, AES key on board"
	for i, s := range table {
		if !reHostSlot.MatchString(s.Text) {
			continue
		}
		host := s.Text
		port := ""
		if i+1 < len(table) && len(table[i+1].Text) <= 5 && isDigits(table[i+1].Text) {
			port = table[i+1].Text
		}
		if !isPrivateIP(host) {
			ep := host
			if port != "" {
				ep = host + ":" + port
			}
			f.IOCs = append(f.IOCs, IOC{"c2_endpoint", ep, fmt.Sprintf("0x%x", s.Off), "panel host[:port] &str slot"})
		}
	}
	for _, m := range reHTTPURL.FindAllString(raw, -1) {
		if strings.Contains(m, A["w3"]) || strings.Contains(m, A["w4"]) || strings.Contains(m, A["w5"]) {
			if !containsIOC(f.IOCs, m) {
				f.IOCs = append(f.IOCs, IOC{"c2_url", m, offOf(raw, m), ""})
			}
		}
	}
	for _, m := range reB64Key.FindAllString(raw, -1) {
		i := strings.Index(raw, m)
		lo := i - 600
		if lo < 0 {
			lo = 0
		}
		hi := i + 600
		if hi > len(raw) {
			hi = len(raw)
		}
		ctx := raw[lo:hi]
		if strings.Contains(ctx, A["v2"]) || strings.Contains(ctx, A["v3"]) || strings.Contains(ctx, A["v1"]) {
			f.IOCs = append(f.IOCs, IOC{"aes_key_b64", m, fmt.Sprintf("0x%x", i), "base64 AES-256 key (44 chars, panel traffic crypto)"})
		}
	}
	f.IOCs = dedupeIOCs(f.IOCs)
	return []Finding{f}
}

func findShellAgent(data []byte, table []rustStr, pe *peInfo) []Finding {
	score, ev := countAny(string(data), shellAgentMarkers())
	if score < 3 {
		return nil
	}
	f := Finding{Component: "shell-agent", Evidence: ev}
	f.Detail = "Minimal Rust reverse shell: pipes cmd.exe stdio over a raw TCP socket"
	for _, s := range table {
		if !reHostSlot.MatchString(s.Text) || isPrivateIP(s.Text) {
			continue
		}
		f.IOCs = append(f.IOCs, IOC{"c2_host", s.Text, fmt.Sprintf("0x%x", s.Off), "host &str slot"})
		// the format!("{}:{}") layout stores the u16 port right after the
		// host &str slot (value ptr of args[1]), with the ':' literal 4
		// bytes later; recover the port statically.
		slotOff := s.Slot
		if slotOff+0x16 <= len(data) {
			port := binary.LittleEndian.Uint16(data[slotOff+0x10 : slotOff+0x12])
			if port >= 1 && port <= 65535 && data[slotOff+0x14] == ':' {
				f.IOCs = append(f.IOCs, IOC{"c2_port", fmt.Sprintf("%d", port),
					fmt.Sprintf("0x%x", slotOff+0x10), "u16 port slot adjacent to host &str ({}:{} format)"})
			}
		}
		break // one C2 for this component
	}
	return []Finding{f}
}

func findGitHubAgent(table []rustStr, raw string) []Finding {
	score, ev := countAny(raw, githubAgentMarkers())
	if score < 3 {
		return nil
	}
	f := Finding{Component: "github-c2-agent", Evidence: ev}
	f.Detail = "GitHub-as-C2 agent: pulls the command file from a repo via the contents API, " +
		"executes commands, uploads screenshots/results back to the repo"
	owner, repo := "", ""
	ownerOff := ""
	for _, s := range table {
		switch s.Text {
		case A["h7"]:
			owner = s.Text
			ownerOff = fmt.Sprintf("0x%x", s.Off)
		case A["h8"], A["h9"]:
			if repo == "" || s.Text == A["h8"] {
				repo = s.Text
			}
		}
	}
	if owner != "" && repo != "" {
		f.IOCs = append(f.IOCs, IOC{"github_c2_repo", owner + "/" + repo, ownerOff,
			"repos/OWNER/REPO/contents/ URL template"})
	}
	for _, m := range reGitHubToken.FindAllString(raw, -1) {
		f.IOCs = append(f.IOCs, IOC{"github_token", m, offOf(raw, m), "Bearer token for the contents API"})
	}
	for _, m := range reGitHubFine.FindAllString(raw, -1) {
		f.IOCs = append(f.IOCs, IOC{"github_token", m, offOf(raw, m), "fine-grained PAT"})
	}
	if i := strings.Index(raw, A["h6"]); i >= 0 {
		f.IOCs = append(f.IOCs, IOC{"service_url", "https://" + A["h6"], fmt.Sprintf("0x%x", i), "public IP check"})
	}
	return []Finding{f}
}

func findCrypter(data []byte, xored string) []Finding {
	score, ev := countAny(xored, crypterXorMarkers())
	score2, ev2 := countAny(string(data), crypterPlainMarkers())
	if score+score2 < 2 {
		return nil
	}
	f := Finding{Component: "pack-crypt-loader", Evidence: append(ev, ev2...)}
	f.Detail = "pack_crypt crypter/loader: AES-GCM (BCrypt) encrypted RCDATA payload, " +
		"single-byte XOR 0xA7 string layer, PE_STUB_* env knobs, Defender-exclusion " +
		"deployment, self-hollowing (loadpe) with disk-drop fallback"
	for _, s := range crypterInteresting() {
		if strings.Contains(xored, s) {
			f.Evidence = append(f.Evidence, "xor0xA7: "+s)
		}
	}
	if m := reRCName.FindStringSubmatch(string(data)); m != nil {
		f.IOCs = append(f.IOCs, IOC{"payload_resource", "type=" + m[2] + " id=" + m[1], "",
			"AES-GCM encrypted payload RCDATA (key lives in the loader's code path)"})
	}
	return []Finding{f}
}

func findMemoryLoader(raw string) []Finding {
	score, ev := countAny(raw, loaderMarkers())
	if score < 2 {
		return nil
	}
	f := Finding{Component: "memory-loader-dll", Evidence: ev}
	f.Detail = "DWrite-sideloading memory loader: exports the fake DWrite factory, " +
		"resolves VirtualAlloc/LoadLibrary/GetProcAddress at runtime and maps a " +
		"hex-encoded payload PE"
	m := reHexPE.FindString(raw)
	if m != "" {
		b, err := hex.DecodeString(m)
		if err == nil && len(b) > 2 && string(b[:2]) == "MZ" {
			sum := sha256.Sum256(b)
			f.IOCs = append(f.IOCs, IOC{
				"embedded_payload", fmt.Sprintf("%d-byte PE, sha256 %s", len(b), hex.EncodeToString(sum[:])),
				offOf(raw, m), "hex-encoded embedded payload (decoded statically, never executed)"})
			_, avh := countAny(string(b), avNames())
			if len(avh) > 0 {
				f.Evidence = append(f.Evidence, "payload AV-check: "+strings.Join(avh, ", "))
			}
		}
	}
	return []Finding{f}
}

func findRDPCore(raw string) []Finding {
	score, ev := countAny(raw, rdpCoreMarkers())
	if score < 2 {
		return nil
	}
	f := Finding{Component: "rdp-rat-core", Evidence: ev}
	f.Detail = "Full Rust RAT core (rdp_child): complete client-side RDP stack (tpkt/x224/mcs/" +
		"dynvc/gfx, credssp+sspi), screen (DXGI) and webcam capture, audio, " +
		"keylogger, browser/wallet inventory (invdump tree: chromium/gecko/crypto/steam), " +
		"file manager, shell, task manager, HTTP/3 (quinn) + WebSocket transport, DoH"
	if i := strings.Index(raw, A["r2"]); i >= 0 {
		f.IOCs = append(f.IOCs, IOC{"protocol_marker", A["n_hwidx"], fmt.Sprintf("0x%x", i), "custom C2 header carrying the hardware id offset"})
	}
	if i := strings.Index(raw, A["r3"]); i >= 0 {
		f.IOCs = append(f.IOCs, IOC{"protocol_marker", A["r3"], fmt.Sprintf("0x%x", i), "undocumented gate/key constant"})
	}
	caps := capabilityMap()
	var foundCaps []string
	for mod, desc := range caps {
		if strings.Contains(raw, mod) {
			foundCaps = append(foundCaps, desc)
		}
	}
	sort.Strings(foundCaps)
	if len(foundCaps) > 0 {
		f.Note = fmt.Sprintf("capabilities: %s", strings.Join(foundCaps, ", "))
		f.Evidence = append(f.Evidence, foundCaps...)
	}
	return []Finding{f}
}

func findConsole(raw string) []Finding {
	score, ev := countAny(raw, consoleMarkers())
	if score < 3 {
		return nil
	}
	f := Finding{Component: "operator-console", Evidence: ev}
	f.Detail = "egui operator console: live agent list (hostname/os/user/cpu/ram/ip/" +
		"last_seen/online), remote mouse and keyboard control, websocket polling of " +
		"the agents endpoint"
	if i := strings.Index(raw, A["c5"]); i >= 0 {
		f.IOCs = append(f.IOCs, IOC{"svc_name", A["c5"], fmt.Sprintf("0x%x", i), "agent service name"})
	}
	return []Finding{f}
}

func findUPXForm(pe *peInfo) []Finding {
	if pe == nil || !pe.UPX {
		return nil
	}
	// v1.1.0: advisory only - a UPX section layout alone is NOT a
	// RustyStealer identification (stock upx.exe itself and any
	// UPX-packed binary in any family trip this shape; the corpus
	// carries 11 such FPs). The real delivery-form samples identify
	// post-unpack via the core anchors, exactly as INTEGRATION.md
	// documents ("the two UPX delivery forms fire only post-unpack").
	f := Finding{Component: "upx-delivery-form", Advisory: true}
	if pe.UPXTampered {
		f.Detail = "UPX delivery form with a stripped/modified UPX trailer (upx -d refuses " +
			"the file): the unpacked image is not statically recoverable without the " +
			"trailer; embedded RCDATA payload blobs remain AES-GCM encrypted"
	} else {
		f.Detail = "standard UPX delivery form - unpack via the pipeline's UPX stage, " +
			"then re-run this extractor on the working sample"
	}
	return []Finding{f}
}

// ------------------------------- helpers -----------------------------------

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func isPrivateIP(s string) bool {
	return strings.HasPrefix(s, "127.") || strings.HasPrefix(s, "10.") ||
		strings.HasPrefix(s, "192.168.") || strings.HasPrefix(s, "172.") ||
		s == "0.0.0.0" || s == "8.8.8.8" || s == "1.1.1.1" ||
		strings.HasPrefix(s, "255.")
}

func containsIOC(iocs []IOC, v string) bool {
	for _, i := range iocs {
		if i.Value == v {
			return true
		}
	}
	return false
}

func dedupeIOCs(in []IOC) []IOC {
	var out []IOC
	for _, i := range in {
		if !containsIOC(out, i.Value) {
			out = append(out, i)
		}
	}
	return out
}

func limitationsFor(rep *Report) []string {
	out := []string{
		"AES-GCM payload blobs (pack-crypt loader RCDATA + overlay, and the tampered-UPX " +
			"build's RCDATA entries) are not decrypted: the key is derived inside the " +
			"loader's code path and never appears as a static blob.",
		"The RDP RAT core carries no static C2 string: connection parameters reach it at " +
			"runtime from the parent loader over its named pipe (rdp_child architecture).",
	}
	for _, f := range rep.Components {
		if f.Component == "upx-delivery-form" && rep.PE != nil && rep.PE.UPXTampered {
			out = append(out, "Tampered-UPX sample: image unpacking requires manual UPX trailer "+
				"reconstruction; only the wrapper layer is analyzed statically here.")
		}
	}
	return out
}
