// MarsExtractor — KillStealers family extractor for the Mars Stealer
// native kit generations v3 / v6 / v8 (LLCPPC cracked builds).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = sample
// path, [Mars] progress lines, Mars_extractor_output.json +
// KSEXTRACT:JSONFILE marker, exit 0 unless operationally broken.
//
// Config storage (work/analysis/mars-stealer, roundtrip-verified on copies
// of the real stubs):
//
//	version = file size (0x17C00 v3 / 0x1AE00 v6 / 0x27E00 v8)
//	v3: host = RC4(base64(slot @0x15740, until NUL), pw '85297062256884302049')
//	    gate likewise @0x15790; code key = bytes @0x17A26 until NUL;
//	    string table = RC4(key, file[0x400 : 0x400+0x11600]) records.
//	v6: keystone = file[0x1AD00 : +128];
//	    host = XOR(slot @0x1AC00 until NUL, keystone); gate @0x1AC80;
//	    key @0x1AD80 (32-byte buffer); string table = XOR over
//	    file[0x400 : 0x400+0x12E00] with the cycling code key.
//	v8: rec = file[0x27C00 : +352]; hkey = rec[0x100:0x120];
//	    host = XOR(rec[0:128], hkey cycle 32) until NUL;
//	    gate = rec[0x80:0x100] XOR hkey; ckey = rec[0x140:0x160].
//
// String-table records: u32 length + bytes, resilient walk with
// NUL-pad resynchronization (mid-stream records begin right after a zero
// pad byte). Static analysis only; the sample is never executed.
package main

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.1.0"
	familyLabel = "Mars"
	rc4Pw       = "85297062256884302049"
)

// v8 template image anchors: 16-byte windows at fixed offsets of the
// unbuilt v8 stub (fcec8574...) OUTSIDE the 352-byte config record at
// 0x27C00. Operator builds are patched copies of this fixed image (the
// menu writes only the config record), so the anchors survive every
// built sample - and they are byte-verified unique across the whole
// corpus (v1.1.0: two unrelated .pyd builds ship at exactly 0x27E00,
// which the previous size-only gate mis-identified, one of them crashing
// the extractor's empty-key path).
var v8Anchors = []struct {
	off   int
	bytes [16]byte
}{
	{0x1000, [16]byte{0x44, 0x78, 0x42, 0x00, 0x6a, 0x11, 0x68, 0x18, 0xe6, 0x41, 0x00, 0x68, 0x2c, 0xe6, 0x41, 0x00}},
	{0x15000, [16]byte{0x00, 0x83, 0xc4, 0x10, 0xb8, 0xf0, 0x7f, 0x42, 0x00, 0x8b, 0xe5, 0x5d, 0xc3, 0xcc, 0xcc, 0xcc}},
	{0x20000, [16]byte{0x5a, 0x24, 0x2d, 0x3c, 0x37, 0x38, 0x3c, 0x65, 0x76, 0x3b, 0x2c, 0x23, 0x24, 0x75, 0x03, 0x28}},
	{0x27000, [16]byte{0xc9, 0x36, 0xce, 0x36, 0x10, 0x37, 0x22, 0x37, 0x3b, 0x37, 0x9a, 0x37, 0xa3, 0x37, 0x16, 0x38}},
}

func hasV8Anchors(d []byte) bool {
	for _, a := range v8Anchors {
		if a.off+16 > len(d) {
			return false
		}
		if d[a.off] != a.bytes[0] {
			return false
		}
		for i := 1; i < 16; i++ {
			if d[a.off+i] != a.bytes[i] {
				return false
			}
		}
	}
	return true
}

func allNUL(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Mars] usage: marsextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Mars] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[Mars] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[Mars] not a PE file")
		return rep.EmitChecked()
	}

	var version string
	switch len(data) {
	case 0x17C00:
		version = "v3"
	case 0x1AE00:
		version = "v6"
	case 0x27E00:
		// v8 ships UNBUILT (all-NUL config record) and uses standard
		// section names, so the exact size alone is NOT a safe signal
		// (v1.1.0: two unrelated MSVC .pyd builds in the corpus ship at
		// exactly 0x27E00). Require the v8 template image anchors too:
		// built samples are patched copies of the fixed stub image.
		if hasV8Anchors(data) {
			version = "v8"
		} else {
			fmt.Printf("[Mars] size %d matches v8 but template image anchors absent (unrelated same-size build); not this family\n", len(data))
			return rep.EmitChecked()
		}
	}
	if version == "" {
		fmt.Printf("[Mars] size %d matches no Mars generation; not this family\n", len(data))
		return rep.EmitChecked()
	}
	// v3/v6 carry the LLCPPC marker; v8 builds use standard section names,
	// so for v8 the exact size is the identifying signal.
	if version != "v8" && grabberkit.FindASCII(data, "LLCPPC") == nil &&
		grabberkit.FindASCII(data, "Mars Stealer") == nil {
		fmt.Println("[Mars] no Mars markers; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	rep.Variant = version
	rep.Components = append(rep.Components, grabberkit.Comp{Type: "stub", Version: version,
		Detail: "Mars Stealer " + version + " (LLCPPC cracked build)"})
	fmt.Printf("[Mars] identified Mars generation %s by size\n", version)

	switch version {
	case "v3":
		extractV3(data, rep)
	case "v6":
		extractV6(data, rep)
	case "v8":
		extractV8(data, rep)
	}
	return rep.EmitChecked()
}

func extractV3(d []byte, rep *grabberkit.Report) {
	pw := []byte(rc4Pw)
	host := rc4B64(d, 0x15740, 0x50, pw)
	gate := rc4B64(d, 0x15790, 0x70, pw)
	// raw key slot until NUL (the shipped unconfigured stub stores the
	// 0x90 filler here, which is still the RC4 key of the table as shipped)
	key := rawUntilNUL(d, 0x17A26, 32)
	emit(rep, printableIfAny(key), host, gate)
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "RC4 with fixed kit password '85297062256884302049'; host/gate slots are base64(RC4(pw)) and the whole-file base64 table entries decode the same way",
	})
	// string table: whole-file base64 runs, RC4-decrypted with the fixed pw
	ss := scanB64RC4(d, pw, 600)
	if host == "" {
		// shipped/default C2 lives inside the table (http:// host + /gate.php)
		h := tableHost(ss)
		if h != "" {
			rep.Config["fields"] = map[string]string{"host": h}
			rep.AddIoc(h)
		}
	}
	rep.Config["string_table"] = ss
	rep.Config["string_table_count"] = len(ss)
}

func extractV6(d []byte, rep *grabberkit.Report) {
	if len(d) < 0x1AD80 {
		rep.ConfigNotes = "truncated v6 image: keystone/key slots out of bounds"
		return
	}
	ks := d[0x1AD00 : 0x1AD00+128]
	host := xorSlot(d, 0x1AC00, ks)
	gate := xorSlot(d, 0x1AC80, ks)
	key := rawUntilNUL(d, 0x1AD80, 32)
	emit(rep, printableIfAny(key), host, gate)
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "128-byte keystone XOR (host/gate slots); string table XOR with the cycling 32-byte code key",
		KeyHex: grabberkit.SHA256HexOf(ks),
	})
	// unconfigured stub: key slot is NULs, XOR is identity
	tbl := d[0x400 : 0x400+0x12E00]
	if len(key) > 0 {
		if k := grabberkit.XORKey(tbl, key); len(k) > 0 {
			tbl = k
		}
	}
	ss := walkRecords(tbl, 500)
	rep.Config["string_table"] = ss
	rep.Config["string_table_count"] = len(ss)
}

func extractV8(d []byte, rep *grabberkit.Report) {
	if len(d) < 0x27C00+352 {
		rep.ConfigNotes = "truncated v8 image: config record out of bounds"
		return
	}
	rec := d[0x27C00 : 0x27C00+352]
	if allNUL(rec) {
		// The shipped v8 stub is unbuilt: host/gate/key slots all NUL
		// (round-trip extraction is documented on a configured copy).
		rep.ConfigNotes = "unconfigured v8 template stub (shipped unbuilt): host/gate/key slots all NUL"
		return
	}
	hkey := rawUntilNUL(rec, 0x100, 32)
	host := xorUntil(rec[0:128], hkey)
	gate := xorUntil(rec[0x80:0x100], hkey)
	if len(hkey) == 0 {
		// Non-NUL record with an empty key: the XOR keystream is
		// undefined; report honestly instead of decoding garbage
		// (v1.1.0: this path crashed with a divide-by-zero before).
		rep.ConfigNotes = "v8 config record present but key slot empty; host/gate not decodable"
		return
	}
	ckey := printableIfAny(rawUntilNUL(rec, 0x140, 32))
	emit(rep, ckey, host, gate)
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "352-byte config record; host/gate XOR with 32-byte half-key @0x100/0x140",
		KeyHex: fmt.Sprintf("%x", hkey),
	})
}

// ------------------------------------------------------------- helpers ----

func rc4B64(d []byte, off, size int, pw []byte) string {
	slot := grabberkit.CStr(d, off, size)
	if slot == "" {
		return ""
	}
	ct, err := base64.StdEncoding.DecodeString(slot)
	if err != nil {
		return ""
	}
	return string(grabberkit.RC4Crypt(pw, ct))
}

func xorSlot(d []byte, off int, ks []byte) string {
	enc := grabberkit.CStr(d, off, 128)
	out := make([]byte, len(enc))
	for i := 0; i < len(enc); i++ {
		out[i] = enc[i] ^ ks[i]
	}
	return string(out)
}

func xorUntil(b, key []byte) string {
	if len(key) == 0 {
		return ""
	}
	var out []byte
	for i := 0; i < len(b) && b[i] != 0; i++ {
		out = append(out, b[i]^key[i%len(key)])
	}
	return string(out)
}

// scanB64RC4 scans for base64 runs and RC4-decrypts them with pw;
// printable results are the kit's string table (validated: 429 entries
// on the shipped v3 stub, including the default C2).
func scanB64RC4(d, pw []byte, limit int) []string {
	var out []string
	i := 0
	for i < len(d) && len(out) < limit {
		if !isB64Char(d[i]) {
			i++
			continue
		}
		j := i
		for j < len(d) && isB64Char(d[j]) {
			j++
		}
		if j-i >= 8 {
			if s, ok := b64RC4String(d[i:j], pw); ok {
				out = append(out, s)
			}
		}
		i = j
	}
	return out
}

func isB64Char(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
		c == '+' || c == '/' || c == '='
}

func b64RC4String(enc []byte, pw []byte) (string, bool) {
	// strip padding '='
	for len(enc) > 0 && enc[len(enc)-1] == '=' {
		enc = enc[:len(enc)-1]
	}
	if len(enc) < 8 {
		return "", false
	}
	ct, err := grabberkit.B64Std(string(enc))
	if err != nil || len(ct) < 4 {
		return "", false
	}
	pt := grabberkit.RC4Crypt(pw, ct)
	if !grabberkit.IsMostlyPrintable(pt) {
		return "", false
	}
	return string(pt), true
}

// tableHost heuristically picks the C2 from the recovered table: the
// entry after a bare 'http://' or an IP-shaped entry.
func tableHost(ss []string) string {
	for i, s := range ss {
		if s == "http://" && i+1 < len(ss) {
			h := ss[i+1]
			if len(h) >= 7 && len(h) < 64 {
				return "http://" + h
			}
		}
		if s == "https://" && i+1 < len(ss) {
			h := ss[i+1]
			if len(h) >= 7 && len(h) < 64 {
				return "https://" + h
			}
		}
		if grabberkit.IsHTTPURL(s) && len(s) < 80 {
			return s
		}
	}
	return ""
}
func rawUntilNUL(d []byte, off, max int) []byte {
	if off < 0 || off >= len(d) {
		return nil
	}
	end := off + max
	if end > len(d) {
		end = len(d)
	}
	seg := d[off:end]
	for i, b := range seg {
		if b == 0 {
			return seg[:i]
		}
	}
	return seg
}

func printableIfAny(b []byte) string {
	if grabberkit.IsMostlyPrintable(b) {
		return string(b)
	}
	return fmt.Sprintf("%x", b) // hex for non-printable fillers like the 0x90 pad
}

func emit(rep *grabberkit.Report, key, host, gate string) {
	cfg := map[string]string{}
	if key != "" {
		cfg["code_key"] = key
	}
	if host != "" {
		cfg["host"] = host
		rep.AddIoc(host)
	}
	if gate != "" {
		cfg["gate"] = gate
	}
	rep.Config["fields"] = cfg
	fmt.Printf("[Mars] host=%q gate=%q code_key=%q\n", host, gate, key)
}

// walkRecords walks length-prefixed records: [u32 len][bytes]; resilient:
// on a bad length it resyncs (records begin right after a zero pad byte).
func walkRecords(tbl []byte, limit int) []string {
	var out []string
	off := 0
	for off+4 < len(tbl) && len(out) < limit {
		l := int(binary.LittleEndian.Uint32(tbl[off:]))
		if l > 0 && l < 4096 && off+4+l <= len(tbl) &&
			grabberkit.IsMostlyPrintable(tbl[off+4:off+4+l]) {
			out = append(out, string(tbl[off+4:off+4+l]))
			off += 4 + l
			// skip NUL pad to the next 4-byte alignment
			for off < len(tbl) && tbl[off] == 0 {
				off++
			}
		} else {
			off++ // resync
		}
	}
	return out
}
