// AmnesiastealerExtractor — KillStealers family extractor for the
// AmnesiaStealer kit (Python/PyInstaller archetype: placeholder-injected
// stub.py -> AES-256-GCM container 'amnesia.aes' in a PyInstaller onefile).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [AmnesiaStealer] progress
//      lines; AmnesiaStealer_extractor_output.json written to the CWD and
//      announced with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion
//      (even when the sample is not this family); non-zero only for
//      operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/amnesiastealer):
// the builder GUI builds a settings JSON and process.py injects it into
// the stub.py source by plain placeholder replacement; sensitive fields
// land as base64 literals (C2=(mode,'b64(webhook|token$chat_id)'),
// Mutex, ArchivePassword 'amnesia'). The build pipeline then compiles
// stub-o.pyc, zips it, encrypts with AES-256-GCM (pyaes, random 32B key +
// 12B IV per build, embedded as base64 literals in the loader bytecode),
// zlib-compresses, reverses, and stores it as the PyInstaller data
// member 'amnesia.aes' inside based.exe (onefile); the outer layer is a
// RAR SFX with header password 'beznogym'. The loader entry name is
// randomized, so it is located behaviorally (the member whose bytecode
// references 'amnesia.aes').
//
// Extraction therefore: CArchive walk -> amnesia.aes member + loader pyc
// -> base64 key/iv consts -> reverse+zlib+AES-GCM(no-tag, pyaes quirk)
// -> inner zip -> stub-o.pyc -> marshal-string const scan -> C2 endpoint,
// mutex, archive password. Source-form kit files identify via the unique
// anchors (MQAZWERPASDZXW / RAMRANCHREALLYROCKS / amnesia.aes / beznogym
// / amnesiavxcz.com / t.me/Shadunabus / hacn.conf / bound.amnesia /
// "# Amnesia Stealer"); the Blank-lineage 'PyInstallem:' /
// 'bye-runtime-tmpdir' markers are NEVER sufficient for identification.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "archive/zip"
        "bytes"
        "compress/zlib"
        "crypto/aes"
        "crypto/cipher"
        "encoding/base64"
        "encoding/binary"
        "fmt"
        "io"
        "os"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.1.0"
        familyLabel = "AmnesiaStealer"
)

// unique text anchors (each verified 0 hits corpus-wide).
var amnAnchors = []string{
        "MQAZWERPASDZXW",          // w3 embed marker
        "RAMRANCHREALLYROCKS",      // w3 embed password
        "amnesia.aes",              // w2 container member name
        "beznogym",                 // w2 RAR SFX password
        "amnesiavxcz.com",          // w2 update server
        "t.me/Shadunabus",          // w2 author channel
        "hacn.conf",                // w2 SFX runtime name
        "bound.amnesia",            // w2 bound-exe member name
        "# Amnesia Stealer",        // w2 obfuscated output comment
}

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[AmnesiaStealer] usage: amnesiastealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[AmnesiaStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[AmnesiaStealer] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                analyzePE(rep, data)
        } else {
                analyzeText(rep, data)
        }
        return rep.EmitChecked()
}

// ----------------------------------------------------------------- PE ------

func analyzePE(rep *grabberkit.Report, data []byte) {
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[AmnesiaStealer] %v\n", err)
                return
        }
        _ = pe

        // PyInstaller CArchive walk (the built victim artifact form).
        start, entries, pyver := grabberkit.CArchive(data)
        var aesEntry, loaderEntry *grabberkit.PyEntry
        if start > 0 {
                fmt.Printf("[AmnesiaStealer] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)
                for i := range entries {
                        e := entries[i]
                        if e.Name == "amnesia.aes" {
                                aesEntry = &entries[i]
                        }
                        if loaderEntry == nil && (e.Type == 'm' || e.Type == 's') {
                                if d, ok := grabberkit.EntryData(data, start, e); ok {
                                        strs := grabberkit.MarshalStringsFast(d)
                                        for _, s := range strs {
                                                if strings.Contains(s, "amnesia.aes") {
                                                        loaderEntry = &entries[i]
                                                        break
                                                }
                                        }
                                }
                        }
                }
        }
        mqaz := bytes.Contains(data, []byte("MQAZWERPASDZXW"))
        ramranch := bytes.Contains(data, []byte("RAMRANCHREALLYROCKS"))
        bound := false
        for _, e := range entries {
                if e.Name == "bound.amnesia" {
                        bound = true
                }
        }

        fmt.Printf("[AmnesiaStealer] carchive=%v amnesia.aes=%v loader=%v mqaz=%v ramranch=%v bound=%v\n",
                start > 0, aesEntry != nil, loaderEntry != nil, mqaz, ramranch, bound)

        // Identification gate: unique anchors only; the Blank-lineage
        // 'PyInstallem:'/'bye-runtime-tmpdir' patch never suffices.
        if !(aesEntry != nil || mqaz || ramranch || bound) {
                fmt.Println("[AmnesiaStealer] no AmnesiaStealer markers (PyInstallem:/bye-tmpdir lineage markers are not identification); not this family")
                return
        }
        rep.Identified = true
        rep.Variant = "built_sample"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "stub",
                Detail: "AmnesiaStealer victim artifact (PyInstaller onefile based.exe form; AES-256-GCM container 'amnesia.aes')",
        })
        if bound {
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "bound",
                        Detail: "bound.amnesia member present (reverse(zlib(bound exe)))",
                })
        }
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "AES-256-GCM (pyaes, no tag on decrypt) over reverse(zlib(zip(stub-o.pyc)))",
                Notes:  "random 32B key / 12B IV per build, embedded base64 in the loader bytecode; RAR SFX outer password 'beznogym', log archive password 'amnesia'",
        })
        if mqaz || ramranch {
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "embed",
                        Detail: "MQAZWERPASDZXW/RAMRANCHREALLYROCKS embed chain marker present (extractor.py chain; blob = [16B IV][AES-GCM PKCS7], key=sha256('RAMRANCHREALLYROCKS'))",
                })
        }

        fields := map[string]string{}
        if aesEntry == nil {
                if mqaz || ramranch {
                        rep.ConfigNotes = "embed-chain marker present without the amnesia.aes container (bound-exe embed form); container extraction n/a"
                } else {
                        rep.ConfigNotes = "'amnesia.aes' container absent (bound.amnesia member form); no config vector"
                }
                rep.Config["fields"] = fields
                return
        }

        // --- container extraction ---
        blob, ok := grabberkit.EntryData(data, start, *aesEntry)
        if !ok {
                rep.ConfigNotes = "amnesia.aes member present but not inflatable"
                return
        }
        fmt.Printf("[AmnesiaStealer] amnesia.aes member: %d bytes\n", len(blob))

        var key, iv []byte
        if loaderEntry != nil {
                if ld, ok := grabberkit.EntryData(data, start, *loaderEntry); ok {
                        key, iv = extractKeyIV(ld)
                        fmt.Printf("[AmnesiaStealer] loader consts: key=%v iv=%v\n", key != nil, iv != nil)
                }
        } else {
                fmt.Println("[AmnesiaStealer] loader entry not located (randomized entry name); scanning whole CArchive pyc entries for key/iv consts")
                for i := range entries {
                        e := entries[i]
                        if e.Type != 'm' && e.Type != 's' {
                                continue
                        }
                        if d, ok := grabberkit.EntryData(data, start, e); ok {
                                if k, v := extractKeyIV(d); k != nil && v != nil {
                                        key, iv = k, v
                                        break
                                }
                        }
                }
        }
        if key == nil || iv == nil {
                rep.ConfigNotes = "amnesia.aes container present but key/iv not recovered from loader consts"
                return
        }

        // reverse -> zlib -> AES-GCM (no tag) -> inner zip
        rev := reverseBytes(blob)
        ct, err := zlibDecompress(rev)
        if err != nil {
                fmt.Printf("[AmnesiaStealer] zlib(reversed blob) failed: %v\n", err)
                rep.ConfigNotes = "amnesia.aes: zlib(reversed) layer failed"
                return
        }
        inner := gcmDecryptNoTag(key, iv, ct)
        if len(inner) < 4 || !bytes.HasPrefix(inner, []byte("PK\x03\x04")) {
                fmt.Println("[AmnesiaStealer] decrypted layer is not a zip archive")
                rep.ConfigNotes = "amnesia.aes: GCM decrypt produced a non-zip payload (wrong key/iv?)"
                return
        }
        fmt.Printf("[AmnesiaStealer] container decrypted: %d-byte zip\n", len(inner))
        rep.Crypto[len(rep.Crypto)-1].KeyHex = fmt.Sprintf("%x", key)
        rep.Crypto[len(rep.Crypto)-1].IVHex = fmt.Sprintf("%x", iv)

        pyc := zipMember(inner, "stub-o.pyc")
        if pyc == nil {
                if all := zipMembers(inner); len(all) > 0 {
                        for _, n := range all {
                                if strings.HasSuffix(n, ".pyc") {
                                        pyc = zipMember(inner, n)
                                        break
                                }
                        }
                }
        }
        if pyc == nil {
                rep.ConfigNotes = "container decrypted but no stub pyc member found in the zip"
                return
        }
        fmt.Printf("[AmnesiaStealer] stub pyc: %d bytes\n", len(pyc))
        extractStubConfig(rep, fields, pyc)
        rep.Config["fields"] = fields
        if len(fields) == 0 {
                rep.ConfigNotes = "stub pyc recovered but no config consts recognized"
        }
}

// extractKeyIV pulls the base64 key (32B -> 44-char b64) / IV (12B ->
// 16-char b64) literals out of the loader bytecode. Uses a direct
// printable-run scan (marshal-desync-safe) over the pyc bytes.
func extractKeyIV(pyc []byte) ([]byte, []byte) {
	var key, iv []byte
	runs := base64Runs(pyc)
	keyRun := -1
	for idx, run := range runs {
		if key == nil && len(run) >= 44 && run[43] == '=' {
			if b, err := base64.StdEncoding.DecodeString(run[:44]); err == nil && len(b) == 32 {
				key = b
				keyRun = idx
			}
		}
	}
	for idx, run := range runs {
		if idx == keyRun || len(run) < 16 {
			continue
		}
		if iv == nil {
			if b, err := base64.StdEncoding.DecodeString(run[:16]); err == nil && len(b) == 12 {
				iv = b
			}
		}
	}
	return key, iv
}

// base64Runs returns maximal printable base64-charset runs in data.
func base64Runs(data []byte) []string {
	var out []string
	start := -1
	flush := func(end int) {
		if start >= 0 && end-start > 0 {
			out = append(out, string(data[start:end]))
		}
	}
	for i := 0; i < len(data); i++ {
		c := data[i]
		ok := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '+' || c == '/' || c == '='
		if ok {
			if start < 0 {
				start = i
			}
		} else {
			flush(i)
			start = -1
		}
	}
	flush(len(data))
	return out
}

// extractStubConfig reads the C2 endpoint / mutex / archive password out
// of the stub pyc consts (base64 literals per process.py EncryptString).
// Uses printable-run scans (marshal-desync-safe).
func extractStubConfig(rep *grabberkit.Report, fields map[string]string, pyc []byte) {
	var runs []string
	seen := map[string]bool{}
	for _, r := range base64Runs(pyc) {
		if len(r) >= 8 && !seen[r] {
			seen[r] = true
			runs = append(runs, r)
		}
	}
	for _, r := range grabberkit.ASCIIStrings(pyc, 8) {
		if !seen[r] {
			seen[r] = true
			runs = append(runs, r)
		}
	}
	for _, s := range runs {
		if grabberkit.IsDiscordWebhook(s) {
			fields["c2_mode"] = "discord"
			fields["c2_endpoint"] = s
			rep.AddIoc(s)
			continue
		}
		if i := strings.Index(s, "$"); i > 5 && grabberkit.IsTelegramToken(s[:i]) {
			fields["c2_mode"] = "telegram"
			fields["c2_endpoint"] = s
			rep.AddIoc(s[:i])
			rep.AddIoc(s[i+1:])
			continue
		}
		if !grabberkit.LooksBase64(s) || len(s) < 8 {
			continue
		}
		// marshal type bytes ('z'...) may merge into the literal run: try
		// the full run and stripped prefixes as base64 payloads.
		for _, v := range b64Candidates(s) {
			switch {
			case grabberkit.IsDiscordWebhook(v):
				fields["c2_mode"] = "discord"
				fields["c2_endpoint"] = v
				rep.AddIoc(v)
			case strings.Contains(v, "$") && len(v) > 12:
				if i := strings.Index(v, "$"); i > 5 && grabberkit.IsTelegramToken(v[:i]) {
					fields["c2_mode"] = "telegram"
					fields["c2_endpoint"] = v
					rep.AddIoc(v[:i])
					rep.AddIoc(v[i+1:])
				}
			case v == "amnesia":
				fields["archivePassword"] = v
			case len(v) == 16 && isAlnum(v):
				fields["mutex"] = v
			}
		}
	}
}

// b64Candidates decodes the run with leading/trailing skips of up to 3
// bytes each (marshal type/length bytes merge into b64-charset runs),
// returning deduped decoded payloads.
func b64Candidates(run string) []string {
	var out []string
	seen := map[string]bool{}
	for skip := 0; skip <= 3; skip++ {
		for trim := 0; trim <= 3; trim++ {
			if skip+trim >= len(run) {
				continue
			}
			c := run[skip : len(run)-trim]
			if len(c) < 8 || len(c)%4 != 0 {
				continue
			}
			if b, err := base64.StdEncoding.DecodeString(c); err == nil {
				v := string(b)
				if !seen[v] {
					seen[v] = true
					out = append(out, v)
				}
			}
		}
	}
	return out
}

// ----------------------------------------------------------------- text ----

func analyzeText(rep *grabberkit.Report, data []byte) {
        if !grabberkit.IsMostlyPrintable(data) {
                fmt.Println("[AmnesiaStealer] not a PE and not printable text; not this family")
                return
        }
        txt := string(data)
        var hits []string
        for _, a := range amnAnchors {
                if strings.Contains(txt, a) {
                        hits = append(hits, a)
                }
        }
        fmt.Printf("[AmnesiaStealer] text: anchors=%d %v\n", len(hits), hits)
        if len(hits) == 0 {
                fmt.Println("[AmnesiaStealer] no AmnesiaStealer anchors in text; not this family")
                return
        }
        rep.Identified = true
        rep.Variant = "source_kit"
        rep.Components = append(rep.Components, grabberkit.Comp{
                Type:   "builder",
                Detail: "AmnesiaStealer kit source/builder artifact (anchors: " + strings.Join(hits, ", ") + ")",
        })
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "AES-256-GCM (pyaes, no tag) + reverse(zlib()) container; base64 config literals",
                Notes:  "container amnesia.aes = [::-1]zlib(GCM(zip(stub-o.pyc))); RAR SFX 'beznogym'; log archive 'amnesia'",
        })
        // IOC recovery from kit sources
        if strings.Contains(txt, "amnesiavxcz.com") {
                rep.AddIoc("https://amnesiavxcz.com (builder update server)")
        }
        if strings.Contains(txt, "t.me/Shadunabus") {
                rep.AddIoc("https://t.me/Shadunabus (author channel)")
        }
        if strings.Contains(txt, "RAMRANCHREALLYROCKS") {
                rep.AddIoc("MQAZWERPASDZXW/RAMRANCHREALLYROCKS embed chain present")
        }
        if strings.Contains(txt, "beznogym") {
                rep.Config["rar_sfx_password"] = "beznogym"
        }
        // stub.py source form: base64 literal slots
        if strings.Contains(txt, "base64.b64decode") {
                rep.ConfigNotes = "kit source form: config lands via placeholder injection into stub.py with base64 literals (C2=(mode,b64), Mutex, ArchivePassword='amnesia')"
        }
        fmt.Printf("[AmnesiaStealer] identified=true variant=%s\n", rep.Variant)
}

// ---------------------------------------------------------------- helpers ---

// gcmDecryptNoTag decrypts AES-GCM without tag verification (the pyaes
// quirk documented in the analysis): the keystream is AES-CTR starting at
// counter IV||0x00000002.
func gcmDecryptNoTag(key, iv, ct []byte) []byte {
        if len(iv) != 12 || len(key) != 32 {
                return nil
        }
        block, err := aes.NewCipher(key)
        if err != nil {
                return nil
        }
        ctrIV := make([]byte, 16)
        copy(ctrIV, iv)
        binary.BigEndian.PutUint32(ctrIV[12:], 2)
        out := make([]byte, len(ct))
        cipher.NewCTR(block, ctrIV).XORKeyStream(out, ct)
        return out
}

func reverseBytes(b []byte) []byte {
        out := make([]byte, len(b))
        for i := range b {
                out[len(b)-1-i] = b[i]
        }
        return out
}

func zlibDecompress(b []byte) ([]byte, error) {
        zr, err := zlib.NewReader(bytes.NewReader(b))
        if err != nil {
                return nil, err
        }
        defer zr.Close()
        return io.ReadAll(zr)
}

func zipMember(z []byte, name string) []byte {
        zf, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
        if err != nil {
                return nil
        }
        for _, f := range zf.File {
                if f.Name == name {
                        rc, err := f.Open()
                        if err != nil {
                                return nil
                        }
                        defer rc.Close()
                        d, _ := io.ReadAll(rc)
                        return d
                }
        }
        return nil
}

func zipMembers(z []byte) []string {
        zf, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
        if err != nil {
                return nil
        }
        var out []string
        for _, f := range zf.File {
                out = append(out, f.Name)
        }
        return out
}

func isAlnum(s string) bool {
        for _, c := range s {
                if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
                        return false
                }
        }
        return s != ""
}
