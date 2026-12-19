// RemusExtractor — KillStealers family extractor for Remus Stealer
// (the 64-bit Lumma Stealer successor per Gen Threat Labs, April 2026:
// "Remus: Unmasking The 64-bit Variant of the Infamous Lumma Stealer";
// first campaigns February 2026, Tenzor test builds September 2025,
// EtherHiding C2 resolution, stack-string obfuscation, direct syscalls,
// the Lumma-lineage App-Bound Encryption shellcode bypass).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [Remus] progress lines;
//	RemusStealer_extractor_output.json written to the CWD and announced
//	with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//	the sample is not this family); non-zero only for operational failures.
//
// What this extractor targets (from the v0.3.6 analysis of the 12-file
// corpus — 7 collected samples + the 5 shipped kit binaries — 100%
// static; the sample is never executed):
//
//   - the Remus log-format kit stub ("stel.exe" form, MinGW-w64): the
//     whole build configuration is a plaintext JSON document appended
//     after the PE image as [json][u32 len]["STELCFG1"]. The panel
//     (panel/lib/build.js of the leaked "remus-source-2026-11-13" kit)
//     appends upload_url (the panel's /api/upload), a fresh 32-byte
//     AES-256-GCM key (base64) that seals every exfiltrated log
//     container, the build tag, the collector toggles, the clipper
//     config (with BTC/XMR address substitution), the reverse-proxy
//     control URL, anti-VM/screenshot/persist flags. The extractor
//     reads the tail and decodes every field; the stub's own static
//     anchors (log-format strings info.json/screenshot.bmp/
//     Clipboard/clipboard.txt, the Chrome/Firefox SQL, Steam
//     config.vdf, Discord tokens, /api/rp/control?build_id=, the
//     multipart build_id upload) are censused as identification.
//   - the kit loader ("loader.exe" form): [json][u32 len]["LOADER1"]
//     with a single {url} pointing at the build to download and run
//     via URLDownloadToFile (per LOADER.md of the kit).
//   - the "Backup Helper" CTF1 crypter delivery form (corpus sample
//     b116218d, fake "Yrsa Analytics AG" version info): the payload
//     sits in an RCDATA resource as a "CTF1" container and is unwrapped
//     by a fully static ChaCha20-Poly1305 chain reversed from the
//     crypter's own code and byte-verified here on the sample:
//     a static 32-byte master key sits in .rdata between the third
//     "expand 32-byte k" constant and the doubled hex alphabet; the
//     per-build payload key is container[0x40:0x60] XOR ChaCha20
//     (master, container[0x20:0x2c]) — verified by the two embedded
//     check blocks — and the payload key comes from a custom KDF
//     (raw ChaCha permutation of [consts|key|container[0x08:0x18]],
//     output words 0-3 and 12-15, no feed-forward). The recovered
//     inner image is dumped as an artifact with its Poly1305 tag
//     verified.
//   - the native Remus core build (corpus samples 63b85297/df6ca804 —
//     an unpacked pair differing only in the per-build key material —
//     and the section-appended crypter build 870f7eb8 sharing the same
//     .text): MSVC x64, zero readable strings (the Lumma-lineage stack
//     strings), cpuid 0x40000000 anti-VM, the Mersenne Twister 0x9908B0DF
//     constant table (the random hidden-desktop-name generator per Gen)
//     directly preceding the per-build encrypted config region in
//     .rdata, a 32-hex-char build id in .data and an (address,flag)
//     overlay table. The per-build key-material blob is carved and
//     reported; the config itself is decrypted at runtime (documented
//     boundary).
//   - the Go campaign tools (corpus samples 3efb4e69/45e30b8c, 17-18 MB
//     go1.21.9 builds with randomized main-package identifiers,
//     self-signed Authenticode identities "Nova Sphere Holdings" /
//     "Iron Grid Solutions"): the Go build metadata and the
//     certificate identity are extracted; the obfuscated logic is a
//     documented boundary.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.1.0"
	familyLabel = "RemusStealer"
)

var (
	hex32Re   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	buildIDRe = regexp.MustCompile(`[0-9a-f]{32}`)
)

// -------------------------------------------------------------- tail kit --

const (
	tailStub   = "STELCFG1"
	tailLoader = "LOADER1\x00" // 7-byte magic zero-padded to the 12-byte tail
)

// parseTailConfig handles the kit's [json][u32 len][magic] trailer used
// by both the stub (magic "STELCFG1", 8 bytes) and the loader (magic
// "LOADER1" right-padded with a zero to the same 12-byte tail layout —
// buildLoaderFile in panel/server.js allocates Buffer.alloc(12) and
// copies the 7-byte magic at offset 4).
func parseTailConfig(data []byte, magic string) ([]byte, bool) {
	m := len(magic)
	if len(data) < m+4 {
		return nil, false
	}
	if string(data[len(data)-m:]) != magic {
		return nil, false
	}
	n := int(binary.LittleEndian.Uint32(data[len(data)-m-4 : len(data)-m]))
	if n <= 0 || n > len(data)-m-4 || n > 1<<20 {
		return nil, false
	}
	js := data[len(data)-m-4-n : len(data)-m-4]
	if !json.Valid(js) {
		return nil, false
	}
	return js, true
}

// kitStubConfig is the decoded STELCFG1 JSON (panel/lib/build.js, v2).
type kitStubConfig struct {
	V          int            `json:"v"`
	BuildID    string         `json:"build_id"`
	UploadURL  string         `json:"upload_url"`
	Key        string         `json:"key"`
	Tag        string         `json:"tag"`
	Title      string         `json:"title,omitempty"`
	Collectors map[string]any `json:"collectors,omitempty"`
	MaxFileMB  int            `json:"max_file_mb,omitempty"`
	AntiVM     bool           `json:"antivm,omitempty"`
	Screen     bool           `json:"screen,omitempty"`
	Clipper    map[string]any `json:"clipper,omitempty"`
	Reverse    bool           `json:"reverse,omitempty"`
	ReverseURL string         `json:"reverse_url,omitempty"`
	Persist    bool           `json:"persist,omitempty"`
	Email      bool           `json:"email,omitempty"`
}

// --------------------------------------------------------- CTF1 crypter ---

var (
	chachaConsts = [4]uint32{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574}
	hexAlphabet  = []byte("0123456789abcdef0123456789abcdef")
	expandConst  = []byte("expand 32-byte k")
)

// findCrypterMasterKey locates the static master key of the CTF1
// crypter: the .rdata layout is ["expand 32-byte k"]["expand 32-byte k"]
// [16-byte ff/00 mask]["expand 32-byte k"][32-byte KEY][hex alphabet
// doubled]. Verified at .rdata 0x6a50..0x6ad0 of the corpus crypter.
func findCrypterMasterKey(data []byte) ([]byte, int) {
	for i := 0; i+128 <= len(data); i++ {
		if !bytes.Equal(data[i:i+16], expandConst) {
			continue
		}
		if !bytes.Equal(data[i+16:i+32], expandConst) {
			continue
		}
		if !bytes.Equal(data[i+48:i+64], expandConst) {
			continue
		}
		if !bytes.Equal(data[i+96:i+128], hexAlphabet) {
			continue
		}
		key := make([]byte, 32)
		copy(key, data[i+64:i+96])
		return key, i + 64
	}
	return nil, -1
}

// chachaPermute runs the 20-round permutation on state and returns the
// raw working words (no feed-forward) — the crypter KDF's custom core.
func chachaPermute(state [16]uint32) [16]uint32 {
	x := state
	for r := 0; r < 10; r++ {
		qr(&x, 0, 4, 8, 12)
		qr(&x, 1, 5, 9, 13)
		qr(&x, 2, 6, 10, 14)
		qr(&x, 3, 7, 11, 15)
		qr(&x, 0, 5, 10, 15)
		qr(&x, 1, 6, 11, 12)
		qr(&x, 2, 7, 8, 13)
		qr(&x, 3, 4, 9, 14)
	}
	return x
}

func qr(s *[16]uint32, a, b, c, d int) {
	s[a] += s[b]
	s[d] ^= s[a]
	s[d] = s[d]<<16 | s[d]>>16
	s[c] += s[d]
	s[b] ^= s[c]
	s[b] = s[b]<<12 | s[b]>>20
	s[a] += s[b]
	s[d] ^= s[a]
	s[d] = s[d]<<8 | s[d]>>24
	s[c] += s[d]
	s[b] ^= s[c]
	s[b] = s[b]<<7 | s[b]>>25
}

// crypterKDF derives the ChaCha20-Poly1305 payload key: a raw ChaCha
// permutation over [consts | keyB | container[0x08:0x18]], output words
// 0-3 and 12-15 (disassembly 0x140002698-0x1400026cc of the crypter).
func crypterKDF(keyB, tail16 []byte) [32]byte {
	var st [16]uint32
	st[0], st[1], st[2], st[3] = chachaConsts[0], chachaConsts[1], chachaConsts[2], chachaConsts[3]
	for i := 0; i < 8; i++ {
		st[4+i] = binary.LittleEndian.Uint32(keyB[i*4:])
	}
	for i := 0; i < 4; i++ {
		st[12+i] = binary.LittleEndian.Uint32(tail16[i*4:])
	}
	x := chachaPermute(st)
	var out [32]byte
	for i, w := range []uint32{x[0], x[1], x[2], x[3], x[12], x[13], x[14], x[15]} {
		binary.LittleEndian.PutUint32(out[i*4:], w)
	}
	return out
}

// poly1305Tag computes the RFC 8439 MAC of msg under key32.
func poly1305Tag(key32, msg []byte) []byte {
	rb := make([]byte, 16)
	copy(rb, key32[:16])
	rb[3] &= 15
	rb[7] &= 15
	rb[11] &= 15
	rb[15] &= 15
	rb[4] &= 252
	rb[8] &= 252
	rb[12] &= 252
	r := leBig(rb)
	s := leBig(key32[16:32])
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))
	acc := new(big.Int)
	for i := 0; i < len(msg); i += 16 {
		end := i + 16
		if end > len(msg) {
			end = len(msg)
		}
		buf := make([]byte, end-i+1)
		copy(buf, msg[i:end])
		buf[len(buf)-1] = 1
		n := leBig(buf)
		acc.Add(acc, n)
		acc.Mod(acc, p)
		acc.Mul(acc, r)
		acc.Mod(acc, p)
	}
	acc.Add(acc, s)
	acc.And(acc, new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1)))
	out := make([]byte, 16)
	b := acc.Bytes() // big-endian, shortest form
	for i := 0; i < 16 && i < len(b); i++ {
		out[i] = b[len(b)-1-i] // reverse into little-endian
	}
	return out
}

func leBig(b []byte) *big.Int {
	// little-endian bytes -> integer
	v := new(big.Int)
	for i := len(b) - 1; i >= 0; i-- {
		v.Lsh(v, 8)
		v.Or(v, big.NewInt(int64(b[i])))
	}
	return v
}

// ctf1Container is the parsed "CTF1" resource header.
type ctf1Container struct {
	off        int
	nonce      []byte // 12B at +0x20
	kdfTail    []byte // 16B at +0x08
	aeadNonce  []byte // [0]*4 + blob[0x18:0x20]
	imageSize  uint32 // +0x30
	payloadLen uint32 // +0x34
	mode       byte   // +0x38
	encKeyB    []byte // 32B at +0x40
	check1     []byte // 16B at +0x60
	check2     []byte // 32B at +0x70
	payload    []byte // +0x90
	tag        []byte // after payload
}

func parseCTF1(blob []byte, off int) (*ctf1Container, bool) {
	if len(blob) < off+0xa0+16 {
		return nil, false
	}
	if string(blob[off:off+4]) != "CTF1" {
		return nil, false
	}
	if binary.LittleEndian.Uint16(blob[off+4:]) != 1 {
		return nil, false
	}
	c := &ctf1Container{off: off}
	c.kdfTail = blob[off+0x08 : off+0x18]
	c.aeadNonce = append([]byte{0, 0, 0, 0}, blob[off+0x18:off+0x20]...)
	c.nonce = blob[off+0x20 : off+0x2c]
	c.imageSize = binary.LittleEndian.Uint32(blob[off+0x30:])
	c.payloadLen = binary.LittleEndian.Uint32(blob[off+0x34:])
	c.mode = blob[off+0x38]
	if c.payloadLen == 0 || int(c.payloadLen) > len(blob) || off+0x90+int(c.payloadLen)+16 > len(blob) {
		return nil, false
	}
	c.encKeyB = blob[off+0x40 : off+0x60]
	c.check1 = blob[off+0x60 : off+0x70]
	c.check2 = blob[off+0x70 : off+0x90]
	c.payload = blob[off+0x90 : off+0x90+int(c.payloadLen)]
	c.tag = blob[off+0x90+int(c.payloadLen) : off+0x90+int(c.payloadLen)+16]
	return c, true
}

// ------------------------------------------------------------------ main --

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Remus] usage: remusextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Remus] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[Remus] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[Remus] not a PE file; nothing to do")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[Remus] %v\n", err)
		return rep.EmitChecked()
	}
	fields := map[string]any{}

	// ---- form 1/2: the kit stub / loader tail config ----------------------
	if js, ok := parseTailConfig(data, tailStub); ok {
		return reportKitStub(rep, fields, data, pe, js)
	}
	if js, ok := parseTailConfig(data, tailLoader); ok {
		return reportKitLoader(rep, fields, data, js)
	}

	// ---- form 3: the CTF1 crypter ------------------------------------------
	if master, keyOff := findCrypterMasterKey(data); master != nil {
		for _, rc := range pe.RCDATA() {
			if c, ok := parseCTF1(data, rc.Off); ok {
				return reportCTF1Crypter(rep, fields, master, keyOff, c, rc.ID)
			}
		}
		if i := bytes.Index(data, []byte("CTF1")); i >= 0 {
			if c, ok := parseCTF1(data, i); ok {
				return reportCTF1Crypter(rep, fields, master, keyOff, c, "scan")
			}
		}
	}

	// ---- form 4: the native core build --------------------------------------
	if combo := bytes.Index(data, mtMarker); combo >= 0 {
		return reportNativeCore(rep, fields, data, pe, combo)
	}

	// ---- form 5: the Go campaign tools --------------------------------------
	if goVer, ok := goBuildInfo(data); ok {
		return reportGoTool(rep, fields, data, pe, goVer)
	}

	// ---- documented boundaries ----------------------------------------------
	if isCampaignInjectorDLL(data, pe) {
		fmt.Println("[Remus] campaign injector/watchdog DLL shape (CreateProcessW+Process32+token walk) without a Remus static anchor; not claiming (documented boundary)")
		fields["boundary"] = "campaign injector/watchdog DLL: process enumeration + CreateProcessW + token/SID walk, no family-specific statics in this build"
	} else if bytes.Contains(data, []byte("STELCFG1")) || bytes.Contains(data, []byte("LOADER1")) {
		fmt.Println("[Remus] kit template binary (magic present) without an appended config; template form documented")
		fields["boundary"] = "kit template: the STELCFG1/LOADER1 reader magic is embedded but no config tail is appended (pre-build template)"
	} else {
		fmt.Println("[Remus] no Remus markers; not this family")
	}
	return rep.EmitChecked()
}

// mtMarker is the Mersenne Twister 0x9908B0DF constant table of the
// random hidden-desktop-name generator, preceded by the 0x7fffffff
// mask table — byte-verified at .rdata+0x14d0 of all three native
// corpus builds, immediately before the per-build config region.
var mtMarker = append(bytes.Repeat([]byte{0xff, 0xff, 0xff, 0x7f}, 4),
	bytes.Repeat([]byte{0xdf, 0xb0, 0x08, 0x99}, 4)...)

// ------------------------------------------------------------- kit stub ---

var kitStubAnchors = []string{
	"screenshot.bmp", "info.json", "Clipboard/clipboard.txt",
	"Discord/tokens.txt", "Steam/config.vdf", "Steam/loginusers.vdf",
	"Steam/registry.vdf", "Telegram/tdata", "Wallets/",
	"/api/rp/control?build_id=", "PK11_CheckUserPassword",
	"SELECT origin_url,username_value,password_value FROM logins",
	"SELECT host_key,name,encrypted_value,path,expires_utc FROM cookies",
	"SELECT name_on_card,expiration_month,expiration_year,card_number_encrypted FROM credit_cards",
	"SELECT host,name,value,path,expiry FROM moz_cookies",
	"steamLoginSecure", "Content-Disposition: form-data; name=\"build_id\"",
	"{\"version\":2,\"build_id\":", "v20 browser not running",
}

func reportKitStub(rep *grabberkit.Report, fields map[string]any, data []byte, pe *grabberkit.PEFile, js []byte) error {
	rep.Identified = true
	rep.Variant = "Remus log-format kit stub (STELCFG1 tail config)"
	fmt.Println("[Remus] STELCFG1 kit-stub tail config found")

	var cfg kitStubConfig
	if err := json.Unmarshal(js, &cfg); err != nil {
		fields["tail_json_parse_error"] = err.Error()
		fields["tail_json_raw"] = string(js)
	} else {
		fields["config_version"] = cfg.V
		fields["build_id"] = cfg.BuildID
		fields["upload_url"] = cfg.UploadURL
		fields["tag"] = cfg.Tag
		if cfg.Title != "" {
			fields["title"] = cfg.Title
		}
		fields["persist"] = cfg.Persist
		fields["antivm"] = cfg.AntiVM
		fields["screen"] = cfg.Screen
		fields["email_intercept"] = cfg.Email
		fields["max_file_mb"] = cfg.MaxFileMB
		if cfg.Reverse {
			fields["reverse"] = true
			fields["reverse_url"] = cfg.ReverseURL
		}
		if len(cfg.Collectors) > 0 {
			fields["collectors"] = cfg.Collectors
		}
		if len(cfg.Clipper) > 0 {
			fields["clipper"] = cfg.Clipper
		}
		// the AES-256-GCM log-transport key
		if raw, err := base64.StdEncoding.DecodeString(cfg.Key); err == nil && len(raw) == 32 {
			rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
				Scheme: "AES-256-GCM",
				KeyHex: fmt.Sprintf("%x", raw),
				Notes: "per-build log-transport key from the STELCFG1 tail (panel/lib/ingest.js: " +
					"logs are sealed as \"STEL\"+ver+nonce+tag+ciphertext containers)",
			})
			fields["log_transport_key_b64"] = cfg.Key
		}
		if cfg.UploadURL != "" {
			rep.AddIoc(cfg.UploadURL)
		}
		if cfg.ReverseURL != "" {
			rep.AddIoc(cfg.ReverseURL)
		}
		if cfg.BuildID != "" {
			rep.Iocs.Other = append(rep.Iocs.Other, "build_id:"+cfg.BuildID)
		}
		if cfg.Tag != "" {
			rep.Iocs.Other = append(rep.Iocs.Other, "tag:"+cfg.Tag)
		}
	}

	// stub identification census
	var found []string
	for _, a := range kitStubAnchors {
		if bytes.Contains(data, []byte(a)) {
			found = append(found, a)
		}
	}
	fields["stub_anchors"] = found
	fields["stub_anchor_count"] = len(found)
	fmt.Printf("[Remus] kit-stub anchors: %d/%d\n", len(found), len(kitStubAnchors))

	var secs []string
	for _, s := range pe.Sections {
		secs = append(secs, fmt.Sprintf("%s(v %#x/r %#x)", s.Name, s.VirtualSize, s.RawSize))
	}
	fields["sections"] = secs
	fields["compiler_hint"] = "MinGW-w64 (msvcrt.dll import; matches the shipped kit toolchain)"

	rep.Config = fields
	rep.ConfigNotes = "The Remus log-format kit (leaked 'remus-source-2026-11-13' / deployed " +
		"panel form) embeds the entire build configuration as a plaintext JSON tail " +
		"[json][u32 len][STELCFG1] on the MinGW stub: the panel's /api/upload URL, the " +
		"per-build 32-byte AES-256-GCM log key, the tag, collector toggles, clipper " +
		"config (BTC/XMR substitution addresses), reverse-proxy control URL and the " +
		"anti-VM/screenshot/persist/email flags — all recovered verbatim here. The " +
		"stub itself speaks the Remus log format (info.json + screenshot.bmp + " +
		"Clipboard + browser SQL + Steam/Discord/Telegram collection, multipart " +
		"build_id upload)."
	rep.Notes = "Corpus: the kit ships stub/stel.exe (3,537,245 B, sha256 257c8a1a790e3e4d88" +
		"10f5d4ce4fb3fd1419432d43142ace7c61e4b7adc243d), tools/loader/loader.exe and " +
		"tools/patcher/patcher.exe alongside a Node.js panel and a Chrome v20 " +
		"App-Bound cookie-collection extension. Family background per Gen Threat " +
		"Labs (Apr 2026): Remus is the 64-bit Lumma successor — the kit is a " +
		"third-party Remus-compatible rebuild ('local panel + stub compatible " +
		"with the Remus log format'), not the MaaS core itself."
	return rep.EmitChecked()
}

// ------------------------------------------------------------ kit loader ---

func reportKitLoader(rep *grabberkit.Report, fields map[string]any, data []byte, js []byte) error {
	rep.Identified = true
	rep.Variant = "Remus kit loader (LOADER1 tail config)"
	fmt.Println("[Remus] LOADER1 kit-loader tail config found")

	var cfg struct {
		URL  string `json:"url"`
		Name string `json:"name,omitempty"`
	}
	if err := json.Unmarshal(js, &cfg); err != nil {
		fields["tail_json_raw"] = string(js)
	} else {
		fields["download_url"] = cfg.URL
		if cfg.Name != "" {
			fields["file_name"] = cfg.Name
		}
		if cfg.URL != "" {
			rep.AddIoc(cfg.URL)
		}
	}
	if bytes.Contains(data, []byte("URLDownloadToFile")) {
		fields["download_api"] = "URLDownloadToFile (urlmon)"
	}
	fields["behavior"] = "downloads the pointed build to %TEMP%\\svc_<ticks>.exe, runs it, deletes the file (per the kit's LOADER.md)"
	rep.Config = fields
	rep.ConfigNotes = "The kit loader carries its whole configuration as a [json][u32 len]" +
		"[LOADER1] tail with the download URL of a Remus build; it is a plain " +
		"URLDownloadToFile dropper with no persistence of its own."
	rep.Notes = "Corpus kit loader: tools/loader/loader.exe (648,287 B, sha256 54c9925b1c8ae4" +
		"7981076e008cf948ab9f475b0a990fe3cbae8164d5cccf6535, MinGW-w64, urlmon import)."
	return rep.EmitChecked()
}

// --------------------------------------------------------- CTF1 crypter ---

func reportCTF1Crypter(rep *grabberkit.Report, fields map[string]any, master []byte, keyOff int, c *ctf1Container, srcID string) error {
	rep.Identified = true
	rep.Variant = "'Backup Helper' CTF1 crypter -> Remus campaign payload"
	fmt.Printf("[Remus] CTF1 container in %s (payload %d B, mode %d)\n", srcID, c.payloadLen, c.mode)

	// KEY_B = container[0x40:0x60] XOR ChaCha20(master, nonce1, ctr 0)
	keyB := grabberkit.ChaCha20Crypt(master, c.nonce, 0, c.encKeyB)
	fields["master_key_hex"] = fmt.Sprintf("%x", master)
	fields["master_key_at"] = fmt.Sprintf("%#x (rdata)", keyOff)
	fields["nonce1_hex"] = fmt.Sprintf("%x", c.nonce)
	fields["key_b_hex"] = fmt.Sprintf("%x", keyB)

	// verification blocks (both must hold on genuine containers)
	zero := make([]byte, 12)
	ksCheck := grabberkit.ChaCha20Crypt(keyB, zero, 0, make([]byte, 64))
	verify1 := bytes.Equal(ksCheck[:16], c.check1)
	verify2 := bytes.Equal(xorBytes(keyB, hexAlphabet), c.check2)
	fields["verify_keyblock"] = verify1
	fields["verify_hexmask"] = verify2
	fmt.Printf("[Remus] KEY_B check blocks: keyblock=%v hexmask=%v\n", verify1, verify2)
	if !verify2 {
		fields["warning"] = "hex-mask check failed; derived key is unreliable"
	}

	aeadKey := crypterKDF(keyB, c.kdfTail)
	fields["aead_key_hex"] = fmt.Sprintf("%x", aeadKey)
	fields["aead_nonce_hex"] = fmt.Sprintf("%x", c.aeadNonce)
	fields["image_size"] = c.imageSize
	fields["payload_size"] = c.payloadLen
	fields["container_mode"] = int(c.mode)

	rep.Crypto = append(rep.Crypto,
		grabberkit.CryptoInfo{
			Scheme: "ChaCha20",
			KeyHex: fmt.Sprintf("%x", master),
			Notes: fmt.Sprintf("static master key at rdata %#x; decrypts the per-build key "+
				"block (container+0x40) with nonce container+0x20", keyOff),
		},
		grabberkit.CryptoInfo{
			Scheme: "ChaCha20-Poly1305",
			KeyHex: fmt.Sprintf("%x", aeadKey),
			IVHex:  fmt.Sprintf("%x", c.aeadNonce),
			Notes: "payload key from the custom raw-ChaCha KDF (permutation of " +
				"[consts|keyB|container+0x08], words 0-3+12-15, no feed-forward); " +
				"counter 0 seals the Poly1305 key, counter 1+ the payload",
		})

	// Poly1305 tag over the ciphertext (no AAD) with the block-0 key
	polyKey := grabberkit.ChaCha20Crypt(aeadKey[:], c.aeadNonce[:12], 0, make([]byte, 32))
	mac := append(pad16(nil), pad16(c.payload)...)
	mac = append(mac, le64(0)...)
	mac = append(mac, le64(uint64(len(c.payload)))...)
	calcTag := poly1305Tag(polyKey, mac)
	tagOK := bytes.Equal(calcTag, c.tag)
	fields["poly1305_tag_verified"] = tagOK
	fmt.Printf("[Remus] Poly1305 tag: %v\n", tagOK)

	if tagOK {
		pt := grabberkit.ChaCha20Crypt(aeadKey[:], c.aeadNonce[:12], 1, c.payload)
		dump := "Remus_CTF1_payload.bin"
		if err := os.WriteFile(dump, pt, 0o644); err == nil {
			rep.Artifacts = append(rep.Artifacts, grabberkit.Artifact{
				Kind:   "unpacked-payload",
				Path:   dump,
				Detail: fmt.Sprintf("ChaCha20-Poly1305-decrypted inner image from the CTF1 container (%d bytes, tag-verified)", len(pt)),
			})
			fields["inner_payload_sha256"] = grabberkit.SHA256HexOf(pt)
			fields["inner_payload_head"] = fmt.Sprintf("%x", pt[:16])
			fmt.Printf("[Remus] dumped CTF1 inner payload (%d bytes)\n", len(pt))
		}
	}

	rep.Config = fields
	rep.ConfigNotes = "The 'Backup Helper' delivery form wraps the campaign payload in an " +
		"RCDATA 'CTF1' container: [magic|ver][kdf-tail 16][aead-nonce 8][nonce 12]" +
		"[image-size][payload-size][mode][enc-key 32][check 16][hex-masked key 32]" +
		"[ChaCha20-Poly1305 ciphertext][tag 16]. The full key schedule was reversed " +
		"statically from the crypter (master key in .rdata between the third " +
		"'expand 32-byte k' and the doubled hex alphabet; per-build key = enc-key " +
		"XOR ChaCha20(master, nonce); payload key = raw-ChaCha-permutation KDF) and " +
		"is byte-verified here on the sample's own bytes: both key check blocks " +
		"and the Poly1305 tag validate before the payload is dumped. The inner " +
		"image is a header-mangled PE (MZ at +1, DOS header compacted to 28 bytes, " +
		"no e_lfanew) that the crypter maps with its own parser."
	rep.Notes = "Corpus crypter: b116218d66d4651948c4efdb0c0dd8aa7f8a51d84bb655bbcf70672555a53b38 " +
		"(167 KB, MinGW-w64, fake 'Yrsa Analytics AG / Backup Helper 2.1.28.1235' " +
		"version info, ts 2021-10-28, AMSI/ETW/WLDP patch strings AmsiScanBuffer/" +
		"EtwEventWrite/WldpQueryDynamicCodeTrust). The crypter shares the " +
		"campaign's fake-corporate Authenticode identity pattern with the Go tools " +
		"('Nova Sphere Holdings', 'Iron Grid Solutions')."
	return rep.EmitChecked()
}

// ---------------------------------------------------------- native core ---

func reportNativeCore(rep *grabberkit.Report, fields map[string]any, data []byte, pe *grabberkit.PEFile, combo int) error {
	rep.Identified = true
	rep.Variant = "native Remus core build (MSVC x64, runtime-decrypted config)"
	fmt.Printf("[Remus] native core markers at %#x\n", combo)

	fields["mt19937_marker_at"] = fmt.Sprintf("%#x", combo)
	fields["marker_layout"] = "0x7fffffff mask table + Mersenne Twister 0x9908b0df constant " +
		"table (the random hidden-desktop-name generator per Gen Threat Labs), " +
		"immediately preceding the per-build encrypted config region in .rdata"

	// cpuid 0x40000000 anti-VM load inside .text
	if cpuidOff := bytes.Index(data, []byte{0xb8, 0x00, 0x00, 0x00, 0x40}); cpuidOff >= 0 {
		fields["cpuid_40000000_at"] = fmt.Sprintf("%#x", cpuidOff)
	}
	fields["antivm"] = "cpuid leaf 0x40000000 hypervisor-census check (KVM/QEMU/VMware/VBox/Xen ECX signatures per Gen)"

	// per-build config blob: the 240 bytes right after the marker
	blobOff := combo + len(mtMarker)
	if blobOff+240 <= len(data) {
		blob := data[blobOff : blobOff+240]
		fields["config_blob_at"] = fmt.Sprintf("%#x", blobOff)
		fields["config_blob_len"] = 240
		fields["config_blob_hex"] = fmt.Sprintf("%x", blob)
		rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
			Scheme: "ChaCha20 (per Gen Threat Labs)",
			Notes: "per-build key-material region directly after the MT19937 table; " +
				"the C2 configuration itself is a ChaCha20 blob+key+nonce set " +
				"statically embedded in .rdata and decrypted at runtime - " +
				"documented boundary (strings are per-string stack-encrypted, " +
				"each with a unique transform)",
		})
	}

	// per-build 32-hex build id in .data
	if dsec, ok := pe.Section(".data"); ok && dsec.RawPtr > 0 {
		region := data[dsec.RawPtr : int(dsec.RawPtr)+int(dsec.RawSize)]
		for _, m := range buildIDRe.FindAllString(string(region), -1) {
			if hex32Re.MatchString(m) {
				fields["build_id_hex"] = m
				rep.Iocs.Other = append(rep.Iocs.Other, "build_id:"+m)
				break
			}
		}
	}

	// overlay (address, flag) table census
	if pe.OverlaySize > 0 {
		ov := data[pe.OverlayOff:]
		pairs := 0
		for i := 0; i+8 <= len(ov); i += 8 {
			flag := binary.LittleEndian.Uint32(ov[i+4:])
			if flag == 0 || flag == 1 {
				pairs++
			}
		}
		fields["overlay_size"] = pe.OverlaySize
		fields["overlay_pairs"] = pairs
	}

	// section census + delivery-form detection
	var secs []string
	for _, s := range pe.Sections {
		secs = append(secs, fmt.Sprintf("%s(v %#x/r %#x)", s.Name, s.VirtualSize, s.RawSize))
	}
	fields["sections"] = secs
	if len(pe.Sections) > 4 && pe.OverlaySize > 20000 {
		fields["delivery_form"] = "appended-section crypter (entry redirected, core .text intact)"
	}
	var weak []string
	for _, m := range []string{"ADVAPI32.dll", "USER32.dll", "KERNEL32.dll"} {
		if bytes.Contains(data, []byte(m)) {
			weak = append(weak, m)
		}
	}
	fields["visible_import_dlls"] = weak

	rep.Config = fields
	rep.ConfigNotes = "The native Remus core generation (Dec-2026 corpus builds) is an MSVC " +
		"x64 image with zero readable strings: the Lumma-lineage per-string stack " +
		"encryption, direct-syscall SSN table, cpuid 0x40000000 anti-VM census and " +
		"the Mersenne Twister 0x9908b0df table that feeds the random hidden " +
		"desktop-name generator (Gen Threat Labs). Statically recovered here: the " +
		"per-build key-material blob (240 bytes directly after the MT table), the " +
		"32-hex build id in .data and the (address,flag) overlay table. The C2 " +
		"configuration (a ChaCha20 blob+key+nonce set in .rdata) is decrypted at " +
		"runtime — each string's decryption loop uses a unique transform, so a " +
		"static config dump requires loop emulation: documented boundary. The C2 " +
		"is itself resolved through an Ethereum smart-contract EtherHiding call " +
		"(eth_call against a hardcoded contract via a public RPC endpoint)."
	rep.Notes = "Corpus: 63b85297a50a9358ef6e9325b39eda86db388777d1cfcddc27fa119994fbf9fb and " +
		"df6ca804f754a886446cb6bb2de21fdc5fdeca5baffcabb1b16fe16432cdaf92 are " +
		"byte-identical 256 KB builds differing only in the 240-byte key blob, the " +
		"32-hex build id and relocation-grade .data pointers; " +
		"870f7eb8dc97a021545d1c1e5dd20bc4268635f0e85f060280a94787558dcbcc is the " +
		"same core with three appended random-named sections (.Q2KuH/.yJA0E/" +
		".uZF7N) and the entry point redirected into the crypter stub — its .text " +
		"is byte-identical at the same raw offsets."
	return rep.EmitChecked()
}

// ------------------------------------------------------------- Go tools ---

func goBuildInfo(data []byte) (string, bool) {
	if i := bytes.Index(data, []byte("\xff Go buildinf:")); i >= 0 {
		rest := data[i+14:]
		// the variable-length buildinfo encodes the toolchain version as
		// a NUL-terminated [0-9a-z.]+ string right after the varint header
		if j := bytes.Index(rest[:80], []byte("go1.")); j >= 0 {
			end := j
			for end < len(rest) && end < j+24 &&
				((rest[end] >= '0' && rest[end] <= '9') || (rest[end] >= 'a' && rest[end] <= 'z') || rest[end] == '.') {
				end++
			}
			if v := strings.TrimSpace(string(rest[j:end])); strings.HasPrefix(v, "go1.") && len(v) >= 6 {
				return v, true
			}
		}
	}
	return "", false
}

func reportGoTool(rep *grabberkit.Report, fields map[string]any, data []byte, pe *grabberkit.PEFile, goVer string) error {
	// v1.1.0 (v0.4.2 double-check): "is an obfuscated self-signed Go
	// binary" is a campaign-TOOL shape, not a family identification - the
	// Titan Stealer Go agent (stealer_v7) matches it exactly. The corpus
	// Remus campaign tools carry the documented signer identities
	// ("Nova Sphere Holdings" / "Iron Grid Solutions"); other self-signed
	// Go builds are reported as informational (identified:false) with the
	// build metadata extracted.
	knownSigner := false
	if pe.OverlaySize > 128 {
		for _, cn := range extractCertCNs(data[pe.OverlayOff:]) {
			if strings.Contains(cn, "Nova Sphere Holdings") || strings.Contains(cn, "Iron Grid Solutions") {
				knownSigner = true
			}
		}
	}
	if knownSigner {
		rep.Identified = true
		rep.Variant = "Go campaign tool (obfuscated, self-signed Authenticode; documented signer identity)"
	} else {
		rep.Variant = ""
		rep.Notes = "obfuscated self-signed Go build outside the documented Remus campaign-tool signer identities (Nova Sphere Holdings / Iron Grid Solutions); reported as informational, not claimed"
	}
	fmt.Printf("[Remus] Go campaign build (%s, knownSigner=%v)\n", goVer, knownSigner)

	fields["go_version"] = goVer
	if i := bytes.Index(data, []byte("path\t")); i >= 0 && i+5 < len(data) {
		end := bytes.IndexByte(data[i+5:], '\n')
		if end > 0 && end < 96 {
			fields["module_path"] = strings.TrimSpace(string(data[i+5 : i+5+end]))
		}
	}
	if bytes.Contains(data, []byte("-trimpath=true")) {
		fields["trimpath"] = true
	}
	// census of the obfuscated main-package symbol names
	mainSyms := 0
	for _, s := range grabberkit.ASCIIStrings(data, 6) {
		if strings.HasPrefix(s, "main.") &&
			!strings.Contains(s, "main.main") && !strings.Contains(s, "main.init") &&
			!strings.Contains(s, "..inittask") {
			mainSyms++
		}
	}
	fields["main_symbol_census"] = mainSyms
	fields["obfuscated_main_symbols"] = mainSyms > 30

	// self-signed Authenticode identity from the certificate overlay
	if pe.OverlaySize > 128 {
		ov := data[pe.OverlayOff:]
		if bytes.Contains(ov, []byte{0x06, 0x03, 0x55, 0x04, 0x03}) {
			fields["authenticode_overlay_size"] = pe.OverlaySize
			if cns := extractCertCNs(ov); len(cns) > 0 {
				// the signer (leaf) certificate is the first CN in the
				// PKCS#7; the chain behind it (DigiCert roots, timestamp
				// CAs) is dropped
				fields["cert_subject_cn"] = cns[0]
				rep.Iocs.Other = append(rep.Iocs.Other, "cert-cn:"+cns[0])
			}
			if t := extractCertDates(ov); len(t) >= 2 {
				fields["cert_notbefore"] = t[0]
				fields["cert_notafter"] = t[1]
			}
		}
	}

	rep.Config = fields
	rep.ConfigNotes = "The campaign's Go tools are 17-18 MB go1.21.9 windows/amd64 builds " +
		"with randomized main-package identifiers (70+ scrambled symbols, " +
		"control-flow jump stubs), -trimpath, and self-signed Authenticode " +
		"identities using invented corporate names. Statically recovered: the Go " +
		"build metadata and the certificate identity. The tool logic itself is " +
		"obfuscated per-function and its role is not statically decidable " +
		"without deobfuscation — documented boundary. The stdlib census " +
		"(encoding/json, crypto/sha256, crypto/hmac, encoding/base64, hash/crc64, " +
		"encoding/ascii85, internal/syscall/windows/registry) marks them as " +
		"offline tooling (config/JSON processing, signing, no HTTP stack)."
	rep.Notes = "Corpus: 3efb4e694a0b405f236f4aeac06d1419795858710be62fc85ece2444e6ee9f2e " +
		"('NovaSphereHoldings', signed 2026-11-26, valid to 2027-12-03) and " +
		"45e30b8c4d22f2d2d83a07f8e067464a2f77b1ee818128992ca3aaf06eb24c10 " +
		"('IronGridSolutions', signed 2026-11-25, valid to 2027-12-02) — both " +
		"18/17 MB, identical toolchain, consecutive-day fake-corporate " +
		"self-certificates matching the crypter's 'Yrsa Analytics AG'."
	return rep.EmitChecked()
}

// extractCertCNs pulls the printable CN strings out of a DER PKCS#7 blob.
func extractCertCNs(der []byte) []string {
	var out []string
	for i := 0; i+8 < len(der); i++ {
		if der[i] == 0x55 && der[i+1] == 0x04 && der[i+2] == 0x03 {
			j := i + 3
			if j+2 > len(der) {
				continue
			}
			tag, l := der[j], int(der[j+1])
			if (tag == 0x0c || tag == 0x13 || tag == 0x16) && l > 0 && l < 64 && j+2+l <= len(der) {
				s := string(der[j+2 : j+2+l])
				if isPrintableASCII(s) {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

func extractCertDates(der []byte) []string {
	// DER UTCTime: tag 0x17, length 0x0d, "yyMMddHHmmssZ"
	var out []string
	for i := 0; i+15 <= len(der); i++ {
		if der[i] != 0x17 || der[i+1] != 0x0d {
			continue
		}
		s := string(der[i+2 : i+15])
		if !strings.HasSuffix(s, "Z") {
			continue
		}
		ok := true
		for k := 0; k < 12; k++ {
			if !isDigitASCII(s[k]) {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, s)
			if len(out) == 2 {
				return out
			}
		}
	}
	return out
}

func isDigitASCII(b byte) bool { return b >= '0' && b <= '9' }
func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return len(s) > 0
}

// ------------------------------------------------------ boundary helpers --

func isCampaignInjectorDLL(data []byte, pe *grabberkit.PEFile) bool {
	if pe == nil {
		return false
	}
	has := func(s string) bool { return bytes.Contains(data, []byte(s)) }
	if !has("DisableThreadLibraryCalls") {
		return false
	}
	return has("CreateProcessW") && has("Process32FirstW") &&
		(has("OpenProcessToken") || has("ConvertSidToStringSidA"))
}

// -------------------------------------------------------------- helpers ---

func xorBytes(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i%len(b)]
	}
	return out
}

func pad16(b []byte) []byte {
	if r := len(b) % 16; r != 0 {
		return append(append([]byte{}, b...), make([]byte, 16-r)...)
	}
	return b
}

func le64(v uint64) []byte {
	out := make([]byte, 8)
	binary.LittleEndian.PutUint64(out, v)
	return out
}

func uniqueStrings(ss []string) []string {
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
