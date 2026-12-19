// Vidar family extractor for KillStealers ("vidar 194" cracked kit +
// genuine Vidar 1.9.4 lineage).
//
// Implements the KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1]           = working sample path
//	stdout            = free-form progress lines, prefix "[Vidar] "
//	<Family>_extractor_output.json ("Vidar_extractor_output.json") written
//	                   to the current working directory, then announced with
//	KSEXTRACT:JSONFILE:<path>
//	exit 0 = ran to completion (even if "not my family" / nothing extracted);
//	non-zero = operational failure. Timeout budget: < 120 s on 50 MB input.
//
// The sample is parsed, NEVER executed. No network. No writes outside the
// CWD JSON artifact (bundle entries are summarised in the JSON, not written
// out as loose files).
//
// Component types recognised (all static):
//
//	[A] kit stub / built sample: marker strings of the vidar 194 C11
//	    reconstruction (launch flag --puiyxdrpf9, recon report format,
//	    stealer summary, live SQLite queries, ABE key names, wallet paths)
//	[B] VD01 build-config overlay appended by the kit builder:
//	    url[256] | build[64] | token[64] | u32 length | "VD01"
//	[C] string-cipher VM keygen tables (three 256-byte S-boxes + eight
//	    615-byte bytecode programs), byte-identical in the genuine unpacked
//	    Vidar 1.9.4 sample and every kit build -> fires on lineage evidence
//	[D] gate exfiltration bundle: u16 name_len | u64 data_size | utf-8
//	    relative path | raw bytes (the %TEMP%\vidar_<hex> staging tree as
//	    POSTed to /api/gate)
//	[E] Python panel backend replacement (server.py) and the config.ini
//	    [c2] fallback artifact
//
// Provenance of the logic: ported to Go (stdlib only) from the ZAI Vidar
// extractor kit authored by GLM-5.x ("Vidar_(194)_Extractor_Work"):
//   - vidar_config_extractor.py  -> overlay + marker scan (MARKERS table)
//   - vidar_vm_crypto.py         -> bytecode-VM keygen + string stream cipher
//     (tables embedded in tables.go, generated from the kit's vm_tables.json;
//     the binary never reads the JSON from disk)
//   - vidar_bundle_parser.py     -> gate-bundle parse + recon/stealer-file
//     indexing (in-memory port; panel-dir/SQLite mode is out of scope for the
//     single-file extractor contract)
//   - vidar_kit.yar               -> detection thresholds mirrored in the
//     identification logic
package main

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"debug/pe"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
	"time"
)

const (
	version      = "1.0.0"
	overlayMagic = "VD01"
	cfgURLLen    = 256
	cfgBuildLen  = 64
	cfgTokenLen  = 64
	cfgTotal     = cfgURLLen + cfgBuildLen + cfgTokenLen // 384
	bundleMaxMB  = 64
	vmKeyLen     = 32
)

// marker -> module attribution (ported verbatim from the kit's
// vidar_config_extractor.py MARKERS list).
var markers = []struct {
	s   string
	why string
}{
	{"--puiyxdrpf9", "mandatory launch flag (original sub_142312A9C / main.c gate)"},
	{"HWID: %s", "recon report template (recon.c recon_format)"},
	{"Local Time: %s", "recon report template (recon.c recon_format)"},
	{"cores: %u threads", "recon report template (recon.c recon_format)"},
	{"antivirus: %s", "recon report template (recon.c recon_format)"},
	{"[stealer] %u files, %.1f MB", "stealer summary line (stealer.c)"},
	{"[sandbox score too high", "evasion early-exit message (main.c run)"},
	{"VD01", "C2 overlay magic (c2.c C2_MAGIC)"},
	{"config.ini", "fallback config file name (c2.c read_ini)"},
	{"X-Block", "chunked upload header (c2.c post_block)"},
	{"reconstructed/1.0", "WinHTTP user-agent of the reconstruction (c2.c)"},
	{"winsqlite3.dll", "SQLite resolved at runtime (chromium.c sq_load)"},
	{"SELECT origin_url, username_value, password_value FROM logins", "Chromium Login Data query (chromium.c dump_profile)"},
	{"SELECT host_key, name, value, encrypted_value FROM cookies", "Chromium Cookies query (chromium.c dump_profile)"},
	{"encrypted_key", "Chromium v10 key in Local State (chromium.c)"},
	{"app_bound_encrypted_key", "Chromium v20 ABE key (v20.c)"},
	{"Google Chromekey1", "CNG key storage name (v20.c flag 3/4 path)"},
	{"winlogon.exe", "SYSTEM impersonation target (v20.c impersonate_winlogon)"},
	{"SeDebugPrivilege", "privilege escalation for impersonation (v20.c)"},
	{"dQw4w9WgXcQ", "Discord leveldb encrypted token prefix (discord.c)"},
	{"discordcanary", "Discord Canary profile (discord.c discord_dump)"},
	{"loginusers.vdf", "Steam account config (steam.c)"},
	{"steam_jwt", "Steam JWT extraction output (steam.c)"},
	{`Telegram Desktop\tdata`, "Telegram tdata copy (stealer.c)"},
	{`Exodus\exodus.wallet`, "Exodus wallet copy (stealer.c)"},
	{`Ethereum\keystore`, "Ethereum keystore copy (stealer.c)"},
	{`Electrum\wallets`, "Electrum wallet copy (stealer.c)"},
	{"DRIVE_REMOVABLE", "removable-drive sweep (stealer.c)"},
	{`SOFTWARE\Oracle\VirtualBox Guest Additions`, "evasion registry probe (evasion.c)"},
	{"SystemBiosVersion", "evasion BIOS probe (evasion.c)"},
	{"vmmouse.sys", "evasion driver probe (evasion.c)"},
	{"x64dbg.exe", "evasion analyst-process blacklist (evasion.c)"},
	{"wireshark.exe", "evasion analyst-process blacklist (evasion.c)"},
	{"powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden", "loader hidden execution command (loader.c)"},
}

// Staging-tree entry names fixed by the client (kit iocs.json
// host_indicators.staging_files).
var stagingNames = []string{"_recon.txt", "passwords.txt", "cookies.txt", "discord.txt", "steam_jwt.txt"}

// Panel-backend markers (kit server.py).
var panelMarkers = []struct {
	s   string
	why string
}{
	{`"/api/gate"`, "gate route (server.py)"},
	{"cracked by t.me/europoldogs", "release brand patch (panel + served HTML)"},
	{"_parse_bundle", "gate ingest helper (server.py)"},
	{`b"VD01"`, "builder overlay magic (_make_build)"},
	{`"admin": {"password": "admin"`, "default owner account (server.py defaults)"},
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: vidar-extractor <sample-path>")
		os.Exit(2)
	}
	path := os.Args[1]
	fmt.Printf("[Vidar] input: %s\n", path)

	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[Vidar] operational failure: %v\n", err)
		os.Exit(3)
	}
	out, err := run(path, data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[Vidar] operational failure: %v\n", err)
		os.Exit(4)
	}
	blob, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "[Vidar] operational failure: %v\n", err)
		os.Exit(5)
	}
	const jsonName = "Vidar_extractor_output.json"
	if err := os.WriteFile(jsonName, blob, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "[Vidar] operational failure: cannot write %s: %v\n", jsonName, err)
		os.Exit(6)
	}
	fmt.Printf("[Vidar] result: identified=%v components=%v\n", out["identified"], out["components"])
	fmt.Printf("KSEXTRACT:JSONFILE:%s\n", jsonName)
	os.Exit(0)
}

// ---------------- top-level result ----------------

type markerHit struct {
	Marker  string `json:"marker"`
	Meaning string `json:"meaning"`
	Offset  string `json:"offset"`
}

type bundleEntry struct {
	Name   string `json:"name"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
}

func run(path string, data []byte) (map[string]any, error) {
	s256 := sha256.Sum256(data)
	s1 := sha1.Sum(data)
	out := map[string]any{
		"tool":    "VidarExtractor",
		"version": version,
		"input": map[string]any{
			"path":   path,
			"size":   len(data),
			"md5":    fmt.Sprintf("%x", md5.Sum(data)),
			"sha1":   fmt.Sprintf("%x", s1),
			"sha256": fmt.Sprintf("%x", s256),
		},
		"family":     "Vidar",
		"identified": false,
		"components": []string{},
	}

	isPE := len(data) >= 2 && data[0] == 'M' && data[1] == 'Z'
	if isPE {
		out["pe"] = peInfo(data)
	}

	components := []string{}
	var notes []string
	artifacts := []map[string]any{}
	iocsC2 := []string{}
	iocsCampaign := []string{}
	iocsOther := []string{}
	config := map[string]any{}

	// --- [B] VD01 build-config overlay ------------------------------
	overlay := readOverlay(data)
	if overlay != nil {
		components = append(components, "vd01-overlay")
		config["gate_url"] = overlay["url"]
		config["build_id"] = overlay["build"]
		config["panel_token"] = overlay["token"]
		config["overlay_offset"] = overlay["offset"]
		config["overlay_len"] = overlay["len"]
		config["version"] = "1.9.4 (vidar 194 kit build)"
		if u, ok := overlay["url"].(string); ok && u != "" {
			iocsC2 = append(iocsC2, u)
		}
		if b, ok := overlay["build"].(string); ok && b != "" {
			iocsCampaign = append(iocsCampaign, b)
		}
		if t, ok := overlay["token"].(string); ok && t != "" {
			iocsOther = append(iocsOther, "panel token (X-Token): "+t)
		}
		artifacts = append(artifacts, map[string]any{
			"type": "vd01-build-config", "detail": overlay,
		})
		fmt.Printf("[Vidar] VD01 overlay: gate=%q build=%q token=%q\n",
			overlay["url"], overlay["build"], overlay["token"])
	}

	// --- [A] kit client marker strings -------------------------------
	hits := scanMarkers(data)
	strong := 0
	for _, h := range hits {
		if h.Marker == "--puiyxdrpf9" {
			strong++
		}
	}
	if isPE && strong > 0 && len(hits) >= 6 {
		components = append(components, "kit-stub-strings")
		artifacts = append(artifacts, map[string]any{
			"type": "kit-stub-markers", "count": len(hits),
		})
		fmt.Printf("[Vidar] %d kit client markers found (incl. launch flag)\n", len(hits))
	} else if len(hits) > 0 {
		notes = append(notes, fmt.Sprintf("%d marker string(s) present but below the identification threshold", len(hits)))
	}

	// --- [C] VM keygen tables (lineage evidence) ---------------------
	vmFound := findVMTables(data)
	if vmFound != nil {
		components = append(components, "vm-keygen-tables")
		config["version"] = "1.9.4 (VM tables byte-identical with genuine lineage)"
		artifacts = append(artifacts, map[string]any{"type": "vm-keygen-tables", "offsets": vmFound})
		fmt.Printf("[Vidar] VM keygen tables present at %s\n", fmtOffsets(vmFound))
	}

	// --- [D] gate exfiltration bundle --------------------------------
	bundle := parseBundle(data)
	if bundle != nil {
		components = append(components, "gate-bundle")
		artifacts = append(artifacts, map[string]any{"type": "gate-exfil-bundle", "detail": bundle["summary"]})
		if r, ok := bundle["summary"].(map[string]any); ok {
			if hw, ok := r["recon"].(map[string]any); ok {
				if h, ok := hw["hwid"].(string); ok && h != "" {
					iocsOther = append(iocsOther, "victim HWID (from _recon.txt): "+h)
				}
				if m, ok := hw["md5"].(string); ok && m != "" {
					iocsOther = append(iocsOther, "victim MD5 (from _recon.txt): "+m)
				}
			}
		}
		fmt.Printf("[Vidar] gate bundle: %v entries\n", bundle["entries_total"])
	}

	// --- [E] panel backend / config.ini ------------------------------
	if n := countPanelMarkers(data); n >= 3 {
		components = append(components, "panel-backend")
		artifacts = append(artifacts, map[string]any{"type": "panel-backend", "markers": n})
		iocsOther = append(iocsOther, "panel default creds admin/admin (owner), worker/worker (staff)",
			"panel register action creates owner accounts without invite check")
		fmt.Printf("[Vidar] %d panel-backend markers\n", n)
	} else if n > 0 {
		notes = append(notes, fmt.Sprintf("%d panel-backend marker(s) present but below threshold", n))
	}
	if !isPE && len(data) < 4096 && strings.Contains(string(data), "[c2]") &&
		strings.Contains(string(data), "url=") && strings.Contains(string(data), "build=") &&
		strings.Contains(string(data), "token=") {
		components = append(components, "config-ini-fallback")
		artifacts = append(artifacts, map[string]any{"type": "config-ini-fallback"})
		notes = append(notes, "config.ini [c2] fallback artifact (support evidence; not sufficient alone)")
		fmt.Println("[Vidar] config.ini [c2] fallback layout detected")
	}

	// --- VM crypto self-check (port fidelity proof) ------------------
	vm := vmSelftest()
	out["vm_crypto_selftest"] = vm

	// --- identification ----------------------------------------------
	identified := false
	for _, c := range components {
		switch c {
		case "vd01-overlay", "vm-keygen-tables", "kit-stub-strings", "gate-bundle", "panel-backend":
			identified = true
		}
	}
	out["identified"] = identified

	// fixed host/campaign facts of this family (kit iocs.json), scoped to
	// the client lineages they describe
	peLineage := hasComponent(components, "vd01-overlay") ||
		hasComponent(components, "vm-keygen-tables") ||
		hasComponent(components, "kit-stub-strings")
	if identified {
		if peLineage && len(iocsCampaign) == 0 {
			iocsCampaign = append(iocsCampaign, "no VD01 overlay: pristine kit stub template, genuine unpacked 1.9.4, or config supplied via sidecar config.ini [c2]")
		}
		if peLineage {
			iocsOther = append(iocsOther,
				"mandatory launch argument: --puiyxdrpf9",
				"staging directory: %TEMP%\\vidar_<8 lowercase hex> (persists; no self-cleanup in dry runs)",
				"kit-build user agent: reconstructed/1.0",
				"exfil: POST /api/gate, Content-Type application/octet-stream, headers X-Build/X-Token/X-Block, 1 MiB blocks",
				"TLS: certificate errors ignored by the client",
				"no mutex is used by this family; the staging directory is the execution marker")
			if _, ok := config["launch_flag"]; !ok {
				config["launch_flag"] = "--puiyxdrpf9"
			}
			if _, ok := config["staging_dir"]; !ok {
				config["staging_dir"] = `%TEMP%\vidar_<8 hex>`
			}
			if _, ok := config["user_agent"]; !ok {
				config["user_agent"] = "reconstructed/1.0"
			}
		}
		if hasComponent(components, "gate-bundle") {
			iocsOther = append(iocsOther,
				"gate exfil bundle: victim staging tree as POSTed to /api/gate (treat all entries as exposed victim data)",
				"server-side SQLite rows are the authoritative record - client success detection is substring-based ('ok') and unreliable")
		}
	}

	out["components"] = components
	out["config"] = config
	out["markers"] = markerJSON(hits)
	out["iocs"] = map[string]any{"c2": iocsC2, "campaign": iocsCampaign, "other": iocsOther}
	out["artifacts"] = artifacts
	if identified {
		notes = append(notes, "verdict: Vidar component identified; see components/artifacts for which lineage evidence fired")
	} else {
		notes = append(notes, "verdict: no Vidar component identified (not this family, or a packed genuine build whose VM tables are not visible)")
	}
	out["notes"] = strings.Join(notes, "; ")
	return out, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func hasComponent(components []string, name string) bool { return contains(components, name) }

// ---------------- overlay (kit vidar_config_extractor.py read_overlay) ----

func readOverlay(data []byte) map[string]any {
	if len(data) < cfgTotal+12 {
		return nil
	}
	tail := data[len(data)-8:]
	magic := tail[4:]
	if string(magic) != overlayMagic {
		return nil
	}
	ln := binary.LittleEndian.Uint32(tail[:4])
	if ln > 4096 || int(ln)+8 > len(data) {
		return nil
	}
	off := len(data) - int(ln) - 8
	cfg := data[off : off+int(ln)]
	if len(cfg) < cfgTotal {
		padded := make([]byte, cfgTotal)
		copy(padded, cfg)
		cfg = padded
	}
	cut := func(b []byte) string {
		if i := bytes.IndexByte(b, 0); i >= 0 {
			b = b[:i]
		}
		return strings.TrimSpace(string(b))
	}
	return map[string]any{
		"url":    cut(cfg[:cfgURLLen]),
		"build":  cut(cfg[cfgURLLen : cfgURLLen+cfgBuildLen]),
		"token":  cut(cfg[cfgURLLen+cfgBuildLen : cfgURLLen+cfgBuildLen+cfgTokenLen]),
		"offset": off,
		"len":    int(ln),
	}
}

// ---------------- marker scan ----------------

func scanMarkers(data []byte) []markerHit {
	var hits []markerHit
	for _, m := range markers {
		i := bytes.Index(data, []byte(m.s))
		if i >= 0 {
			hits = append(hits, markerHit{Marker: m.s, Meaning: m.why, Offset: fmt.Sprintf("0x%x", i)})
		}
	}
	return hits
}

func markerJSON(hits []markerHit) []markerHit {
	if hits == nil {
		return []markerHit{}
	}
	return hits
}

func countPanelMarkers(data []byte) int {
	n := 0
	for _, m := range panelMarkers {
		if bytes.Contains(data, []byte(m.s)) {
			n++
		}
	}
	return n
}

// ---------------- VM tables / keygen / stream cipher ----------------
// (Go port of the kit's vidar_vm_crypto.py, written by GLM-5.x; tables in
// tables.go were generated from the kit's vm_tables.json)

func ror8(v, n byte) byte { return (v >> n) | (v << (8 - n)) }

func ror32(v uint32, n uint) uint32 { return (v >> n) | (v << (32 - n)) }

// runVMProgram executes one 615-byte keygen program -> 32 output bytes.
// Unrecognized opcodes are no-ops (the original interpreter's switch has
// no default case); seeds acc_a=0x3B, acc_b=159.
func runVMProgram(code []byte) [vmKeyLen]byte {
	accA, accB := byte(0x3B), byte(159)
	pc, written := 0, 0
	var key [vmKeyLen]byte
	for pc < len(code) && written < vmKeyLen {
		op := code[pc]
		pc++
		switch op {
		case 0x03: // emit: out = acc_a ^ imm; update both accumulators
			imm := code[pc]
			pc++
			v := accA ^ imm
			key[written] = v
			written++
			accA ^= v
			accB = v ^ ror8(accB, 7)
		case 0x1B: // not
			accA = ^accA
		case 0x30, 0x6F: // xor written-count
			accA ^= byte(written)
		case 0x31: // double sbox
			accA = g_box_b[g_box_a[accA]]
		case 0x36: // mul 109
			accA *= 109
		case 0x6C: // ror 6
			accA = ror8(accA, 6)
		case 0x77: // third accumulator, never read (fidelity)
		case 0x8D: // sub imm
			imm := code[pc]
			pc++
			accA -= imm
		case 0x9F: // swap a/b
			accA, accB = accB, accA
		case 0xB2: // add imm
			imm := code[pc]
			pc++
			accA += imm
		case 0xCB: // ror 5
			accA = ror8(accA, 5)
		case 0xD5: // sbox mix
			accA = g_box_b[accA^accB] ^ 0xE5
		case 0xE5: // xor imm
			imm := code[pc]
			pc++
			accA ^= imm
		}
	}
	return key
}

// streamDecrypt is the recovered string stream cipher (16-byte key, 8-byte
// nonce drive four 32-bit mixers folded through g_box_c).
func streamDecrypt(key16, nonce8, ct []byte) []byte {
	edi, esi := uint32(0xD52E7E83), uint32(0x740CE757)
	for _, b := range key16[:16] {
		esi += uint32(b)
		edi = (uint32(b) ^ edi) * 0x01000193 // FNV-1a prime
	}
	ebx, r10 := uint32(0xDA673023), uint32(0x2129E8AB)
	for _, b := range nonce8[:8] {
		ebx ^= uint32(b)
		r10 = (r10 ^ (uint32(b) << 8)) + 0x9E3779B9 // golden ratio
	}
	out := make([]byte, len(ct))
	for k := range ct {
		eax := esi + edi
		r10 = ror32(r10, 0x19)
		r8 := eax * 0x21022083
		diff := esi - 0x687F35BE
		ebx = ror32(ebx, 0x18) - 0x01EADC2F
		edx := (diff >> 16) ^ diff
		low := byte(r10 & 0xFF)
		r10 &= 0xFFFFFF00
		ecx := uint32(g_box_c[low]) | r10
		esi = edx + 0x4C4F192C
		edx = edx - r8
		r10 = ecx * 0xA93ED997
		edi = edx*0xECBD86B5 + 0x399D282E
		mix := ebx ^ r10 ^ esi ^ edi
		kb := byte(mix>>24) ^ byte(mix>>16) ^ byte(mix>>8) ^ byte(mix)
		out[k] = ct[k] ^ kb
	}
	return out
}

func deriveNonce(salt8 []byte, key32 [32]byte) []byte {
	nonce := make([]byte, 8)
	for i := 0; i < 8; i++ {
		nonce[i] = salt8[i] ^ key32[16+i]
	}
	return nonce
}

// keygenAll reproduces the 8-key ring from the embedded bytecode programs.
func keygenAll() [][32]byte {
	keys := make([][32]byte, len(vmBlobs))
	for i := range vmBlobs {
		keys[i] = runVMProgram(vmBlobs[i][:])
	}
	return keys
}

// vmSelftest reproduces the kit's vidar_vm_crypto.py --verify proof:
// 8/8 master keys + the two recovered check strings.
func vmSelftest() map[string]any {
	keys := keygenAll()
	keysOK := 0
	keyHex := make([]string, len(keys))
	for i, k := range keys {
		keyHex[i] = fmt.Sprintf("%x", k[:])
		if k == recoveredMasterKeys[i] {
			keysOK++
		}
	}
	sites := map[string]any{}
	ct1 := streamDecrypt(keys[4][:], deriveNonce(verifySalt1[:], keys[4]), verifyCT1[:])
	ct2 := streamDecrypt(keys[3][:], deriveNonce(verifySalt2[:], keys[3]), verifyCT2[:])
	ok1 := string(ct1) == "--puiyxdrpf9"
	ok2 := string(ct2) == "\nLogin: "
	sites["launch_flag_sub_142337B18"] = map[string]any{"expect": "--puiyxdrpf9", "got": strings.TrimRight(string(ct1), "\x00"), "ok": ok1}
	sites["log_line_sub_1422FAE04"] = map[string]any{"expect": "\\nLogin: ", "got": strings.TrimRight(string(ct2), "\x00"), "ok": ok2}
	return map[string]any{
		"note":             "Go port of the kit's VM keygen + string cipher, verified against the recovered key ring and the two recovered verification blobs",
		"programs":         len(vmBlobs),
		"keys_match":       fmt.Sprintf("%d/%d", keysOK, len(keys)),
		"keys":             keyHex,
		"check_strings_ok": ok1 && ok2,
		"sites":            sites,
	}
}

// findVMTables locates the byte-identical S-boxes / keygen programs in the
// sample (fires on the genuine unpacked 1.9.4 stub and on kit builds).
func findVMTables(data []byte) map[string]int {
	if len(data) < 1024 {
		return nil
	}
	found := map[string]int{}
	if i := bytes.Index(data, g_box_a[:]); i >= 0 {
		found["g_box_a"] = i
	}
	if i := bytes.Index(data, g_box_b[:]); i >= 0 {
		found["g_box_b"] = i
	}
	if i := bytes.Index(data, g_box_c[:]); i >= 0 {
		found["g_box_c"] = i
	}
	blobs := 0
	first := -1
	for i := range vmBlobs {
		if j := bytes.Index(data, vmBlobs[i][:]); j >= 0 {
			blobs++
			if first < 0 {
				first = j
			}
		}
	}
	if blobs > 0 {
		found["g_vm_blobs_first"] = first
		found["g_vm_blobs_identical"] = blobs
	}
	// lineage evidence requires both S-boxes of the keygen VM; box_c alone
	// (string cipher) is not sufficient.
	if _, a := found["g_box_a"]; !a {
		return nil
	}
	if _, b := found["g_box_b"]; !b {
		return nil
	}
	if blobs == 0 {
		return nil
	}
	return found
}

func fmtOffsets(m map[string]int) string {
	var parts []string
	for k, v := range m {
		parts = append(parts, fmt.Sprintf("%s=0x%x", k, v))
	}
	return strings.Join(parts, " ")
}

// ---------------- gate bundle (kit vidar_bundle_parser.py parse_bundle +
// summarise_entries, in-memory port) ----------------

type bundleEntryRaw struct {
	name string
	data []byte
}

func parseBundle(data []byte) map[string]any {
	if len(data) < 10 || len(data) > bundleMaxMB<<20 {
		return nil
	}
	var entries []bundleEntryRaw
	p, truncated := 0, false
	maxEntry := bundleMaxMB << 20
	for p+10 <= len(data) {
		nlen := int(binary.LittleEndian.Uint16(data[p : p+2]))
		p += 2
		size := binary.LittleEndian.Uint64(data[p : p+8])
		p += 8
		if nlen == 0 || nlen > 260 || p+nlen > len(data) {
			truncated = true
			break
		}
		name := string(data[p : p+nlen])
		p += nlen
		if size > uint64(maxEntry) || uint64(len(data)-p) < size {
			truncated = true
			break
		}
		// plausibility: staging paths are ASCII relative paths
		if !isPlausiblePath(name) {
			truncated = true
			break
		}
		entries = append(entries, bundleEntryRaw{name, data[p : p+int(size)]})
		p += int(size)
	}
	if len(entries) < 2 {
		return nil
	}
	// require the fixed staging-name set before calling this a Vidar bundle
	staging := 0
	for _, e := range entries {
		for _, s := range stagingNames {
			if strings.HasSuffix(e.name, s) {
				staging++
				break
			}
		}
	}
	if staging < 2 {
		return nil
	}

	sum := map[string]any{
		"files":                    []bundleEntry{},
		"sensitive_files":          []string{},
		"passwords":                0,
		"passwords_with_plaintext": 0,
		"cookies":                  0,
		"discord_tokens":           0,
		"steam_jwt_rows":           0,
		"recon":                    map[string]string{},
		"truncated":                truncated,
	}
	for _, e := range entries {
		h := sha256.Sum256(e.data)
		sum["files"] = append(sum["files"].([]bundleEntry), bundleEntry{Name: e.name, Size: len(e.data), SHA256: fmt.Sprintf("%x", h)})
		base := e.name
		if i := strings.LastIndexAny(base, `/\`); i >= 0 {
			base = base[i+1:]
		}
		low := strings.ToLower(base)
		switch {
		case strings.HasSuffix(low, "_recon.txt"):
			rec := parseRecon(e.data)
			m := sum["recon"].(map[string]string)
			for k, v := range rec {
				m[k] = v
			}
		case low == "passwords.txt":
			for _, line := range strings.Split(string(e.data), "\n") {
				parts := strings.Split(line, "|")
				if len(parts) >= 3 {
					sum["passwords"] = sum["passwords"].(int) + 1
					if strings.TrimSpace(parts[2]) != "" {
						sum["passwords_with_plaintext"] = sum["passwords_with_plaintext"].(int) + 1
					}
				}
			}
		case low == "cookies.txt":
			for _, line := range strings.Split(string(e.data), "\n") {
				if len(strings.Split(line, "|")) >= 3 {
					sum["cookies"] = sum["cookies"].(int) + 1
				}
			}
		case low == "discord.txt":
			for _, line := range strings.Split(string(e.data), "\n") {
				if len(strings.TrimSpace(line)) >= 20 {
					sum["discord_tokens"] = sum["discord_tokens"].(int) + 1
				}
			}
		case low == "steam_jwt.txt":
			for _, line := range strings.Split(string(e.data), "\n") {
				parts := strings.SplitN(line, "|", 2)
				if len(parts) == 2 && len(parts[1]) >= 20 {
					sum["steam_jwt_rows"] = sum["steam_jwt_rows"].(int) + 1
				}
			}
		}
		lowFull := strings.ToLower(e.name)
		if strings.Contains(low, "login data") || low == "cookies" || low == "web data" ||
			low == "local state" || low == "history" || low == "logins.json" ||
			low == "key4.db" || low == "cookies.sqlite" || low == "places.sqlite" || low == "prefs.js" {
			sum["sensitive_files"] = append(sum["sensitive_files"].([]string), e.name)
		}
		for _, k := range []string{"wallet", "keystore", "tdata", "exodus", "electrum"} {
			if strings.Contains(lowFull, k) {
				sum["sensitive_files"] = append(sum["sensitive_files"].([]string), e.name)
				break
			}
		}
	}
	return map[string]any{
		"entries_total": len(entries),
		"summary":       sum,
	}
}

func isPlausiblePath(name string) bool {
	if len(name) == 0 {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r > 0x7E {
			return false
		}
	}
	return !strings.Contains(name, "..")
}

// parseRecon parses _recon.txt key:value lines (server.py: split on first ':').
func parseRecon(data []byte) map[string]string {
	rec := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.Index(line, ":"); i >= 0 {
			rec[strings.ToLower(strings.TrimSpace(line[:i]))] = strings.TrimSpace(line[i+1:])
		}
	}
	return rec
}

// ---------------- PE metadata ----------------

func peInfo(data []byte) map[string]any {
	info := map[string]any{"is_pe": true}
	f, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		info["parse_error"] = err.Error()
		return info
	}
	defer f.Close()
	info["machine"] = fmt.Sprintf("0x%x", f.FileHeader.Machine)
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		info["subsystem"] = int(oh.Subsystem)
		info["timestamp_utc"] = time.Unix(int64(f.FileHeader.TimeDateStamp), 0).UTC().Format(time.RFC3339)
	case *pe.OptionalHeader32:
		info["subsystem"] = int(oh.Subsystem)
		info["timestamp_utc"] = time.Unix(int64(f.FileHeader.TimeDateStamp), 0).UTC().Format(time.RFC3339)
	default:
		info["subsystem"] = "unknown"
	}
	secs := []map[string]any{}
	for _, s := range f.Sections {
		data, _ := s.Data()
		secs = append(secs, map[string]any{
			"name":     strings.TrimRight(s.Name, "\x00"),
			"raw_size": s.Size,
			"entropy":  math.Round(entropy(data)*100) / 100,
		})
	}
	info["sections"] = secs
	return info
}

func entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var freq [256]int
	for _, c := range b {
		freq[c]++
	}
	n := float64(len(b))
	var e float64
	for _, c := range freq {
		if c > 0 {
			p := float64(c) / n
			e -= p * math.Log2(p)
		}
	}
	return e
}
