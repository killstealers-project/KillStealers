// BloodyStealerExtractor — KillStealers family extractor for the
// BloodyStealer kit (Win32.BloodyStealer, Agile.NET-protected .NET 4.0 x86).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [BloodyStealer] progress lines;
//	BloodyStealer_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/bloodystealer):
// the operator config lives in the Application.Settings static ctor — every
// value is an Agile.NET XOR-encrypted string literal: the shipped binary's
// #US heap entries decrypt at runtime with the key baked into .text
// (c0000c0.f000088; 105 bytes in the shipped build, reported as "128-byte"
// in the analysis prose), plain[i] = cipher[i] ^ key[i mod len] over UTF-16
// code units. The corpus ships the decompiled source of a real operator
// build (c0000c0.m00000f("<cipher>") literals), so the extractor accepts
// both a .NET PE and the decompiled .cs text and decrypts either.
// Verified by the analysis: Domen = http://a0524310.xsph.ru/, Id =
// 1397676851, full VmNames/BadProcesses/CisCountries lists.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.1.0"
	familyLabel = "BloodyStealer"
)

// Kit-generation XOR key recovered from the shipped build's c0000c0 cctor
// (analysis anchor #1; verified by full decryption of the real config — the
// shipped-build initializer is 105 bytes).
var kitKey = []byte{
	145, 1, 77, 100, 166, 105, 51, 55, 172, 114, 78, 44, 8, 151, 77, 103,
	150, 130, 110, 102, 45, 196, 26, 173, 83, 190, 119, 222, 23, 184, 227, 182,
	29, 55, 74, 108, 152, 141, 32, 240, 62, 109, 200, 149, 155, 57, 162, 53,
	244, 248, 25, 215, 192, 53, 22, 204, 229, 158, 16, 231, 240, 83, 32, 242,
	142, 150, 14, 208, 76, 224, 205, 8, 98, 124, 40, 191, 251, 131, 17, 26,
	27, 65, 233, 29, 159, 12, 244, 231, 33, 125, 133, 248, 125, 55, 0, 233,
	76, 212, 7, 5, 42, 208, 232, 20, 43,
}

const (
	agileRes1 = "997a1167-7bb0-44ff-b365-068a78fb7e77"
	agileRes2 = "741fd376-58f5-42d1-99b8-479964e5844c"
)

var (
	callRe        = regexp.MustCompile(`c0000c0\.m00000f\("((?:[^"\\]|\\.)*)"\)`)
	assignRe      = regexp.MustCompile(`(?:Settings\.)?(Id|Domen|InformationDescription|InformationFormat|ZipNameFormat)\s*=\s*c0000c0\.m00000f\("((?:[^"\\]|\\.)*)"\)`)
	arrayAssignRe = regexp.MustCompile(`(?s)(?:Settings\.)?(FileTypes|AntiRepeatDirectories|VmNames|BadProcesses|CisCountries)\s*=\s*new string\[\]\s*\{(.*?)\};`)
	keyArrRe      = regexp.MustCompile(`new byte\[\]\s*\{([0-9,\s]+)\}`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[BloodyStealer] usage: bloodystealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[BloodyStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[BloodyStealer] analyzing %s (%d bytes)\n", path, len(data))

	fields := map[string]string{}
	lists := map[string][]string{}
	var decrypted []string

	addC2 := func(s string) {
		for _, e := range rep.Iocs.C2 {
			if e == s {
				return
			}
		}
		rep.Iocs.C2 = append(rep.Iocs.C2, s)
	}

	isPE := len(data) > 2 && data[0] == 'M' && data[1] == 'Z'
	if isPE {
		decrypted, err = runPE(rep, data, path)
	} else {
		decrypted, err = runSource(rep, data, path, fields, lists)
	}
	if err != nil {
		return err
	}

	if !rep.Identified {
		return rep.EmitChecked()
	}

	// ---- classify decrypted strings (both paths) ----
	for _, s := range decrypted {
		if !printableish(s) {
			continue
		}
		switch {
		case strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://"):
			addC2(s)
			if _, ok := fields["domen"]; !ok {
				fields["domen"] = s
			}
		case len(s) >= 8 && len(s) <= 12 && isDigits(s):
			if _, ok := fields["id"]; !ok {
				fields["id"] = s
				rep.Iocs.Other = append(rep.Iocs.Other, "build_id:"+s)
			}
		case strings.Contains(s, "Bloody"):
			if _, ok := fields["report_header"]; !ok {
				fields["report_header"] = strings.TrimSpace(strings.SplitN(s, "\n", 2)[0])
			}
		case s == "[{0}] {1}.zip":
			fields["zipnameformat"] = s
		}
	}

	if len(fields) > 0 {
		rep.Variant = "built_sample"
		rep.ConfigNotes = "Agile.NET XOR string protection decrypted; operator config recovered from Settings literals"
	} else {
		rep.Variant = "protected_build"
		rep.ConfigNotes = "identified by Agile.NET/BloodyStealer markers; XOR decryption produced no recognizable config values (key differs from this build's constant)"
	}
	for k, v := range fields {
		if len(v) > 120 {
			fields[k] = v[:120] + "..."
		}
	}
	rep.Config["fields"] = fields
	for name, l := range lists {
		if len(l) > 0 {
			rep.Config[strings.ToLower(name)+"_list"] = l
		}
	}
	fmt.Printf("[BloodyStealer] identified=true variant=%s fields=%d strings=%d iocs=%d\n",
		rep.Variant, len(fields), len(decrypted), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// runPE handles a .NET PE sample: identification via the 128-byte key
// constant in .text / VimeWorld / Agile.NET protector markers, then #US
// heap XOR decryption.
func runPE(rep *grabberkit.Report, data []byte, path string) ([]string, error) {
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[BloodyStealer] %v\n", err)
		return nil, nil
	}
	if !pe.IsDotNet() {
		fmt.Println("[BloodyStealer] not a .NET assembly; not this family")
		return nil, nil
	}
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		fmt.Printf("[BloodyStealer] %v\n", err)
		return nil, nil
	}

	keyPresent := bytes.Contains(data, kitKey)
	vime := meta.StringsHeapSubstring("VimeWorld") || bytes.Contains(data, []byte("VimeWorld"))
	agile := (bytes.Contains(data, []byte(agileRes1)) || bytes.Contains(data, []byte(agileRes2))) &&
		(bytes.Contains(data, []byte("AgileDotNetRT")) || meta.StringsHeapSubstring("AgileDotNetRT"))

	var decrypted []string
	if us, ok := meta.Stream("#US"); ok {
		decrypted = decryptUSHeap(us, kitKey)
	}
	// v1.1.0 (v0.4.2 double-check): "VimeWorld" is shared RU-game
	// targeting across the whole Reborn-adjacent cluster (the UnixStealer
	// V1 stub ships it and was mis-identified). It corroborates but never
	// identifies alone; identification needs the kit XOR key constant or
	// the Agile.NET resource GUIDs with decoded strings.
	confirmed := keyPresent || (aggileConfirmed(agile, decrypted))
	_ = vime // corroborating only (see the note above); reported in the component detail below

	if !confirmed {
		fmt.Println("[BloodyStealer] no BloodyStealer markers (XOR key constant / VimeWorld / Agile.NET GUID resources); not this family")
		return nil, nil
	}
	rep.Identified = true
	rep.Components = append(rep.Components,
		grabberkit.Comp{Type: "stub", Detail: "Win32.BloodyStealer .NET 4.0 x86 WinExe (shipped victim build)"})
	if agile {
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "protector", Detail: "Agile.NET (SecureTeam): XOR string protection + delegate proxies + control-flow flattening"})
	}
	if keyPresent {
		rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
			Scheme: "XOR (Agile.NET string protection)",
			KeyHex: fmt.Sprintf("%x", kitKey),
			Notes:  fmt.Sprintf("%d-byte key found in .text (c0000c0.f000088); plain[i]=cipher[i]^key[i%%len] over UTF-16 units", len(kitKey)),
		})
	} else {
		rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
			Scheme: "XOR (Agile.NET string protection)",
			Notes:  "kit key not present verbatim (per-assembly key); decrypted with the known-build key as fallback",
		})
	}
	fmt.Printf("[BloodyStealer] markers: key=%v vimeworld=%v agile=%v; decrypted %d #US strings\n",
		keyPresent, vime, agile, len(decrypted))
	return decrypted, nil
}

func aggileConfirmed(agile bool, decrypted []string) bool {
	if !agile {
		return false
	}
	for _, s := range decrypted {
		if strings.Contains(s, "http://") || strings.Contains(s, "Bloody") {
			return true
		}
	}
	return false
}

// runSource handles the decompiled .cs corpus form: recover the key from
// the c0000c0 byte-array initializer if present, decrypt the
// c0000c0.m00000f("...") literals and map Settings.* assignments.
func runSource(rep *grabberkit.Report, data []byte, path string, fields map[string]string, lists map[string][]string) ([]string, error) {
	text := string(data)
	if !strings.Contains(text, "c0000c0.m00000f(") &&
		!strings.Contains(text, "VimeWorld") &&
		!strings.Contains(text, "AgileDotNetRT") &&
		!strings.Contains(text, "Win32.BloodyStealer") {
		fmt.Println("[BloodyStealer] no BloodyStealer markers in text sample; not this family")
		return nil, nil
	}

	key := kitKey
	if m := keyArrRe.FindStringSubmatch(text); m != nil {
		parts := strings.Split(m[1], ",")
		var nums []byte
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if v, err := strconv.Atoi(p); err == nil && v >= 0 && v <= 255 {
				nums = append(nums, byte(v))
			} else {
				nums = nil
				break
			}
		}
		if len(nums) >= 64 && len(nums) <= 256 {
			key = nums
			fmt.Printf("[BloodyStealer] recovered %d-byte XOR key from c0000c0 byte-array initializer\n", len(nums))
		}
	}

	// mapped Settings.* scalar assignments
	seen := map[string]bool{}
	for _, m := range assignRe.FindAllStringSubmatch(text, -1) {
		name, raw := m[1], m[2]
		if seen[name] {
			continue
		}
		seen[name] = true
		dec := decryptUnits(csUnescapeUnits(raw), key)
		s := unitsToString(dec)
		fields[strings.ToLower(name)] = s
		if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
			rep.Iocs.C2 = append(rep.Iocs.C2, s)
		}
	}
	// array-typed Settings.* fields (all elements of new string[]{...})
	for _, m := range arrayAssignRe.FindAllStringSubmatch(text, -1) {
		name, body := m[1], m[2]
		for _, c := range callRe.FindAllStringSubmatch(body, -1) {
			s := unitsToString(decryptUnits(csUnescapeUnits(c[1]), key))
			if printableish(s) {
				lists[name] = append(lists[name], s)
			}
		}
	}
	// all literals (for the generic classification pass)
	var decrypted []string
	for _, m := range callRe.FindAllStringSubmatch(text, -1) {
		dec := decryptUnits(csUnescapeUnits(m[1]), key)
		decrypted = append(decrypted, unitsToString(dec))
	}

	rep.Identified = true
	rep.Variant = "built_sample"
	rep.Components = append(rep.Components,
		grabberkit.Comp{Type: "source", Detail: "decompiled shipped build (dnSpy-style sources) of Win32.BloodyStealer"})
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "XOR (Agile.NET string protection)",
		KeyHex: fmt.Sprintf("%x", key),
		Notes:  fmt.Sprintf("%d-byte key; plain[i]=cipher[i]^key[i%%len] over UTF-16 units; key from c0000c0.f000088 initializer (kit constant when absent)", len(key)),
	})
	fmt.Printf("[BloodyStealer] source form: %d literals decrypted, %d mapped fields\n", len(decrypted), len(fields))
	return decrypted, nil
}

// decryptUSHeap walks the #US heap raw entries (both csc and dnlib layouts)
// and XORs every UTF-16LE code unit with key[i mod len(key)].
func decryptUSHeap(us []byte, key []byte) []string {
	var out []string
	for _, raw := range walkUSRaw(us) {
		units := make([]uint16, len(raw)/2)
		for i := range units {
			units[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
			units[i] ^= uint16(key[i%len(key)])
		}
		out = append(out, unitsToString(units))
	}
	return out
}

// walkUSRaw returns the raw UTF-16LE payloads of #US entries in the layout
// that consumes the heap cleanly (mirrors grabberkit's dual walk).
func walkUSRaw(us []byte) [][]byte {
	try := func(withFlag bool) ([][]byte, bool) {
		var out [][]byte
		p := 1
		for p < len(us) {
			ln, hdr := compressedUint(us[p:])
			if ln <= 0 || p+hdr+ln > len(us) {
				return nil, false
			}
			payload := us[p+hdr : p+hdr+ln]
			if withFlag {
				if len(payload) < 1 {
					return nil, false
				}
				payload = payload[:len(payload)-1]
			}
			out = append(out, payload)
			p += hdr + ln
		}
		return out, p == len(us)
	}
	a, aOK := try(true)
	b, bOK := try(false)
	switch {
	case aOK && !bOK:
		return a
	case bOK && !aOK:
		return b
	case aOK && bOK:
		if len(a) >= len(b) {
			return a
		}
		return b
	default:
		if len(a) >= len(b) {
			return a
		}
		return b
	}
}

func compressedUint(b []byte) (int, int) {
	if len(b) == 0 {
		return 0, 0
	}
	if b[0]&0x80 == 0 {
		return int(b[0]), 1
	}
	if len(b) >= 2 && b[0]&0xC0 == 0x80 {
		return int(b[0]&0x3F)<<8 | int(b[1]), 2
	}
	if len(b) >= 4 {
		return int(b[0]&0x1F)<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3]), 4
	}
	return 0, 0
}

func decryptUnits(units []uint16, key []byte) []uint16 {
	out := make([]uint16, len(units))
	for i, u := range units {
		out[i] = u ^ uint16(key[i%len(key)])
	}
	return out
}

func unitsToString(units []uint16) string {
	return string(utf16.Decode(units))
}

// csUnescapeUnits unescapes a C# string literal body into UTF-16 code units
// (keeps surrogate pairs and lone surrogates intact).
func csUnescapeUnits(s string) []uint16 {
	var out []uint16
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		if r != '\\' || i+1 >= len(rs) {
			if r < 0x10000 {
				out = append(out, uint16(r))
			} else {
				out = append(out, utf16.Encode([]rune{r})...)
			}
			continue
		}
		i++
		n := rs[i]
		switch n {
		case 'u':
			if i+4 < len(rs) {
				if v, err := strconv.ParseUint(string(rs[i+1:i+5]), 16, 32); err == nil {
					out = append(out, uint16(v))
					i += 4
				}
			}
		case 'U':
			if i+8 < len(rs) {
				if v, err := strconv.ParseUint(string(rs[i+1:i+9]), 16, 64); err == nil {
					r2 := rune(v)
					if r2 < 0x10000 {
						out = append(out, uint16(r2))
					} else {
						out = append(out, utf16.Encode([]rune{r2})...)
					}
					i += 8
				}
			}
		case 'x':
			j := i + 1
			h := ""
			for j < len(rs) && len(h) < 4 && isHexRune(rs[j]) {
				h += string(rs[j])
				j++
			}
			if v, err := strconv.ParseUint(h, 16, 32); err == nil {
				out = append(out, uint16(v))
				i = j - 1
			}
		default:
			out = append(out, csSimpleEscape(n))
		}
	}
	return out
}

func isHexRune(r rune) bool {
	return r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F'
}

func csSimpleEscape(n rune) uint16 {
	switch n {
	case 'n':
		return '\n'
	case 'r':
		return '\r'
	case 't':
		return '\t'
	case 'v':
		return '\v'
	case 'a':
		return '\a'
	case 'b':
		return '\b'
	case 'f':
		return '\f'
	case '0':
		return 0
	}
	return uint16(n)
}

func printableish(s string) bool {
	if s == "" {
		return false
	}
	n := 0
	for _, r := range s {
		if r >= 0x20 && r < 0x7f || r == '\n' || r == '\r' || r == '\t' {
			n++
		}
	}
	return n*10 >= len([]rune(s))*9
}

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
