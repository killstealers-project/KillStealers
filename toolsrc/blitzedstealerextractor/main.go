// BlitzedStealerExtractor — KillStealers family extractor for the Blitzed
// Grabber / Blitzed Stealer kit lineage (V1..V13 generations).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [BlitzedStealer] progress lines;
//	BlitzedStealer_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/blitzed-stealer):
// V1-V12 store operator config via builder-side marker replacement inside an
// in-memory CodeDOM-compiled C# stub whose source is embedded in the builder
// (marker '//INSERT_WEBHOOK//' and '//MARKER//' toggles; V7/V9/V10 wrap the
// webhook in base64 helper SussyBaka; V11/V12 wrap it in
// Crypter.Niggerified.Unniggerify("<b64-ct>", "<passPhrase>") =
// RijndaelManaged-256-CBC with PBKDF2-SHA1(1000) key). V13 ("Blitzed
// Grabber X") ships a .NET stub loader Entry.exe with a UTF-16 '//CONFIG//'
// marker in the #US heap (patched with an AES_Crypter'd + base64
// BlitzedConfig.config JSON by the builder) that drops and runs an embedded
// packed native payload as 'Entry.WindowsTelemetry.exe --cfg <config>'.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "BlitzedStealer"
)

// Family-specific identification markers (analysis anchors.json, weight 3
// and the V13 pair). Shared-lineage constants are never used for ID.
const (
	mInsertWebhook = "//INSERT_WEBHOOK//"
	mSussyBaka     = "SussyBaka"
	mNiggerified   = "Niggerified"
	mUnniggerify   = "Unniggerify"
	mKyaniteProd   = "A Kyanite Production"
	mTelemetry     = "Entry.WindowsTelemetry.exe"
	mConfig        = "//CONFIG//"
	mCfgFile       = "BlitzedConfig.config"
	mBlitzedConf   = "BlitzedConfuser"
	mSnow          = "SnowGrabber"
)

var (
	// Stub-source patterns (embedded ASCII source in builders / templates).
	sussyRe     = regexp.MustCompile(`(?i:webhookurll?)\s*=\s*SussyBaka\("([^"\r\n]*)"\)`)
	urlOpenRe   = regexp.MustCompile(`URLToOpen\s*=\s*"([^"\r\n]*)"`)
	unniggRe    = regexp.MustCompile(`Unniggerify\("([^"\r\n]*)"\s*,\s*"([^"\r\n]*)"\)`)
	ftitleRe    = regexp.MustCompile(`(?:public\s+static\s+string\s+)?ftitle\s*=\s*"([^"\r\n]*)"\s*;`)
	fmsgRe      = regexp.MustCompile(`(?:public\s+static\s+string\s+)?fmsg\s*=\s*"([^"\r\n]*)"\s*;`)
	toggleRe    = regexp.MustCompile(`(true|false);//([A-Z][A-Z0-9_]+)//`)
	b64ishRe    = regexp.MustCompile(`^[A-Za-z0-9+/]{24,}={0,2}$`)
	jsonFieldRe = regexp.MustCompile(`"([A-Za-z]+)"\s*:\s*"([^"]*)"`)
	baseURLRe   = regexp.MustCompile(`"BaseUrl"\s*:\s*"([^"]+)"`)
	apiKeyRe    = regexp.MustCompile(`[0-9a-f]{64}`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[BlitzedStealer] usage: blitzedstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[BlitzedStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[BlitzedStealer] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[BlitzedStealer] not a PE file; nothing to do")
		return rep.EmitChecked()
	}

	// ---- identification gate (family-specific markers only) ----
	asc := func(s string) bool { return bytes.Contains(data, []byte(s)) }
	wide := func(s string) bool { return len(grabberkit.FindWide(data, s)) > 0 }

	hasInsert := asc(mInsertWebhook) || wide(mInsertWebhook)
	hasSussy := asc(mSussyBaka)
	hasNigg := asc(mNiggerified) || asc(mUnniggerify)
	hasKyanite := wide(mKyaniteProd)
	hasTelem := asc(mTelemetry) || wide(mTelemetry)
	hasCfgMarker := wide(mConfig) || asc(mConfig)
	hasCfgFile := wide(mCfgFile)

	core := hasInsert || hasSussy || hasNigg || hasKyanite
	v13 := hasTelem && (hasCfgMarker || hasCfgFile) || (hasCfgMarker && hasCfgFile)
	if !core && !v13 {
		fmt.Println("[BlitzedStealer] no Blitzed Grabber markers (//INSERT_WEBHOOK// / SussyBaka / Niggerified / Kyanite / //CONFIG//+telemetry); not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[BlitzedStealer] markers: insert=%v sussy=%v niggerified=%v kyanite=%v v13=%v\n",
		hasInsert, hasSussy, hasNigg, hasKyanite, v13)

	fields := map[string]string{}
	var placeholders []string
	text := string(data) // stub source is embedded as plain ASCII text

	// ---- generation detection ----
	gen := "unknown"
	switch {
	case hasCfgMarker || hasTelem || hasCfgFile:
		gen = "V13"
	case hasNigg:
		gen = "V11/V12"
	case hasSussy:
		gen = "V7/V9/V10"
	case hasInsert:
		gen = "V1/V2"
	}
	fmt.Printf("[BlitzedStealer] generation: %s\n", gen)

	switch gen {
	case "V1/V2", "V7/V9/V10":
		extractBase64Gen(rep, fields, &placeholders, text, hasSussy, hasInsert)
	case "V11/V12":
		extractUnniggerify(rep, fields, &placeholders, text)
	case "V13":
		extractV13(rep, fields, &placeholders, data, text, hasTelem)
	}

	// ---- common: gate/product IOCs (family constants from the analysis) ----
	captureGate := func(needle string) {
		for _, off := range grabberkit.FindASCII(data, needle) {
			if s := grabberkit.CStr(data, off, 220); strings.Contains(s, "://") {
				rep.AddIoc(s)
			}
		}
		for _, off := range grabberkit.FindWide(data, needle) {
			if s := wideStringAt(data, off, 220); strings.Contains(s, "://") {
				rep.AddIoc(s)
			}
		}
	}
	captureGate("https://raw.githubusercontent.com/StvnedEagle1337")
	captureGate("https://blitzed.cc")
	// default V13 ApiKey template constant
	for _, m := range apiKeyRe.FindAllString(text, -1) {
		if m == "f3a9c2d4e1b57f08a7e6d9c4b1f03e7d8a2c5f1b4e9d3a67c8f2b0e1d4c7a9f0" {
			rep.AddIoc(m)
		}
	}

	if len(fields) == 0 && len(placeholders) == 0 {
		rep.ConfigNotes = "identified by markers; no stub-source config region recovered (packed or post-UltraEmbeddable build)"
	}
	rep.Config["fields"] = fields
	if len(placeholders) > 0 {
		rep.Config["placeholder_fields"] = placeholders
	}
	fmt.Printf("[BlitzedStealer] identified=true generation=%s variant=%s fields=%d iocs=%d\n",
		gen, rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// extractBase64Gen handles V1-V10: WebhookURL = SussyBaka("<b64>") (or a
// plain base64 constant on built stubs), URLToOpen, fake-error strings and
// the true;//X// toggle markers of the unbuilt template.
func extractBase64Gen(rep *grabberkit.Report, fields map[string]string, placeholders *[]string, text string, hasSussy, hasInsert bool) {
	unbuilt := hasInsert
	if m := sussyRe.FindStringSubmatch(text); m != nil {
		if m[1] == mInsertWebhook {
			unbuilt = true
			*placeholders = append(*placeholders, mInsertWebhook)
		} else if dec, ok := decodeB64(m[1]); ok {
			wh := string(dec)
			fields["webhookurl"] = wh
			rep.AddIoc(wh)
			rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{Scheme: "base64 (SussyBaka)", Notes: "webhook stored base64-encoded; decoded"})
		} else {
			fields["webhookurl"] = "<base64: " + m[1] + ">"
		}
	}
	if m := urlOpenRe.FindStringSubmatch(text); m != nil {
		if strings.HasPrefix(m[1], "//") {
			*placeholders = append(*placeholders, m[1])
		} else {
			fields["urltoopen"] = m[1]
			if grabberkit.IsHTTPURL(m[1]) {
				rep.AddIoc(m[1])
			}
		}
	}
	for _, rx := range []*regexp.Regexp{ftitleRe, fmsgRe} {
		if m := rx.FindStringSubmatch(text); m != nil {
			key := "ftitle"
			if rx == fmsgRe {
				key = "fmsg"
			}
			if strings.HasPrefix(m[1], "//") {
				*placeholders = append(*placeholders, m[1])
			} else {
				fields[key] = m[1]
			}
		}
	}
	for _, m := range toggleRe.FindAllStringSubmatch(text, -1) {
		fields[strings.ToLower(m[2])] = m[1]
	}
	if unbuilt || len(*placeholders) > 0 {
		rep.Variant = "unbuilt_builder_template"
		if rep.ConfigNotes == "" {
			rep.ConfigNotes = "stub source markers intact: builder/template artifact, operator values not yet patched"
		}
	} else if len(fields) > 0 {
		rep.Variant = "built_sample"
	}
	if hasSussy {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type: "stub-source", Detail: "SnowGrabber-lineage stub (SussyBaka base64 helper)"})
	}
}

// extractUnniggerify handles V11/V12: Unniggerify("<b64 ct>", "<pass>"):
// ct = b64decode; salt = ct[0:32]; IV = ct[32:64]; key =
// PBKDF2-HMAC-SHA1(pass, salt, 1000, 32); plain = Rijndael-256-CBC-PKCS7.
// The 256-bit-block Rijndael roundtrip is documented (analysis §9) but not
// implemented here; the derived key + IV are reported.
func extractUnniggerify(rep *grabberkit.Report, fields map[string]string, placeholders *[]string, text string) {
	m := unniggRe.FindStringSubmatch(text)
	if m == nil {
		rep.ConfigNotes = "Niggerified markers present but no Unniggerify literal recovered (packed/obfuscated build)"
		return
	}
	ctB64, pass := m[1], m[2]
	if ctB64 == mInsertWebhook || pass == "//PADDING//" {
		*placeholders = append(*placeholders, mInsertWebhook, "//PADDING//")
		rep.Variant = "unbuilt_builder_template"
		rep.ConfigNotes = "unbuilt template: //INSERT_WEBHOOK// + //PADDING// markers intact in stub source"
		return
	}
	fields["webhookurl_ciphertext_b64"] = ctB64
	fields["passphrase"] = pass
	rep.Variant = "built_sample"
	ct, ok := decodeB64(ctB64)
	if !ok || len(ct) < 64 {
		rep.ConfigNotes = "ciphertext present but not decodable as base64 >= 64 bytes"
		return
	}
	salt, iv, body := ct[:32], ct[32:64], ct[64:]
	key := grabberkit.PBKDF2SHA1([]byte(pass), salt, 1000, 32)
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "RijndaelManaged-256-CBC-PKCS7 (V11/V12 Unniggerify)",
		KDF:    "PBKDF2-HMAC-SHA1(pass, salt=ct[0:32], 1000 iters, dkLen=32)",
		KeyHex: fmt.Sprintf("%x", key),
		IVHex:  fmt.Sprintf("%x", iv),
		Notes:  fmt.Sprintf("layout b64(salt32||iv32||ct); body %d bytes; 256-bit-block Rijndael decrypt not run (documented, unverified in analysis)", len(body)),
	})
	rep.ConfigNotes = "operator ciphertext present: webhook = Unniggerify ct; salt/IV/key recovered, Rijndael-256-CBC body left encrypted (see crypto)"
}

// extractV13 handles the V13 generation: Entry.exe stub loader (with the
// embedded packed native payload + //CONFIG// marker) and the V13 builder
// (BlitzedConfig.config JSON template + patch messages).
func extractV13(rep *grabberkit.Report, fields map[string]string, placeholders *[]string, data []byte, _ string, hasTelemetry bool) {
	if !hasCfgFileWide(data) {
		// stub loader (Entry.exe template): //CONFIG// in #US, --cfg arg,
		// drop name, embedded packed payload in CLR resources.
		rep.Components = append(rep.Components,
			grabberkit.Comp{Type: "stub-loader", Detail: "V13 Entry.exe .NET loader; drops Entry.WindowsTelemetry.exe with --cfg <config>"},
		)
		fields["config"] = mConfig
		*placeholders = append(*placeholders, mConfig)
		fields["drop_name"] = mTelemetry
		fields["config_arg"] = "--cfg"
		rep.Variant = "unbuilt_stub_template"
		rep.ConfigNotes = "V13 stub loader template: //CONFIG// marker intact in #US heap (builder patches it with AES_Crypter'd BlitzedConfig.config); AES key/IV are .text statics (get_AES_KEY/get_AES_IV) not recovered"
		if pe, err := grabberkit.NewPEFile(data); err == nil && pe.IsDotNet() {
			if meta, err := grabberkit.CLIMetadata(pe); err == nil && meta.ResRVA != 0 {
				if off, ok := pe.RVAToOff(meta.ResRVA); ok {
					// find the embedded native PE inside the managed
					// resource blob (ResourceSet, payload at ~0xbc; the
					// 4 bytes before the MZ carry the entry length)
					end := off + int(meta.ResSize)
					if end > len(data) {
						end = len(data)
					}
					for i := off; i+0x200 < end; i++ {
						if data[i] == 'M' && data[i+1] == 'Z' {
							lfa := int(uint32(data[i+0x3c]) | uint32(data[i+0x3d])<<8 | uint32(data[i+0x3e])<<16 | uint32(data[i+0x3f])<<24)
							if lfa > 0 && i+lfa+4 < end &&
								data[i+lfa] == 'P' && data[i+lfa+1] == 'E' {
								blobEnd := end
								if i-4 >= off {
									if ln := int(uint32(data[i-4]) | uint32(data[i-3])<<8 | uint32(data[i-2])<<16 | uint32(data[i-1])<<24); ln > 0x1000 && i+ln <= end {
										blobEnd = i + ln
									}
								}
								blob := data[i:blobEnd]
								rep.Components = append(rep.Components, grabberkit.Comp{
									Type:    "packed-payload",
									Version: fmt.Sprintf("%d bytes", len(blob)),
									Detail:  "embedded native x86 PE inside CLR ResourceSet (dropped as Entry.WindowsTelemetry.exe)",
								})
								fmt.Printf("[BlitzedStealer] embedded native payload at file offset 0x%x (%d bytes, sha256 %s)\n",
									i, len(blob), grabberkit.SHA256HexOf(blob))
								return
							}
						}
					}
				}
			}
		}
		return
	}

	// V13 builder: BlitzedConfig.config JSON template + patcher strings.
	rep.Components = append(rep.Components,
		grabberkit.Comp{Type: "builder", Version: "V13 (Blitzed Grabber X)", Detail: "patches //CONFIG// in Entry.exe with AES_Crypter'd config"})
	rep.Variant = "builder"
	// JSON template fields (decoded wide text).
	jtext := strings.Join(grabberkit.WideStrings(data, 8), "\n") + "\n"
	for _, s := range usStrings(data) {
		jtext += s + "\n"
	}
	if m := baseURLRe.FindStringSubmatch(jtext); m != nil {
		fields["template_baseurl"] = m[1]
		rep.AddIoc(m[1])
	}
	for _, m := range jsonFieldRe.FindAllStringSubmatch(jtext, -1) {
		name, val := m[1], m[2]
		if !printableASCII(val) || len(val) > 80 {
			continue // #US-heap interleaved junk / template default artifacts
		}
		switch name {
		case "DiscordWebhook", "TelegramBotToken", "ChatID", "CryptoWallet", "ApiKey", "MutexName", "SelfCopyPath", "StartupRegistryKey":
			key := "template_" + strings.ToLower(name)
			if _, dup := fields[key]; !dup {
				fields[key] = val
			}
		}
	}
	rep.ConfigNotes = "V13 builder: config template fields (ServerSettings/Modules/PersistenceSettings) recovered from BlitzedConfig.config template; no operator build present"
}

// usStrings returns the #US user-string texts of a .NET sample (best effort).
func usStrings(data []byte) []string {
	var out []string
	pe, err := grabberkit.NewPEFile(data)
	if err != nil || !pe.IsDotNet() {
		return nil
	}
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		return nil
	}
	if us, ok := meta.Stream("#US"); ok {
		for _, s := range grabberkit.DualWalkUS(us) {
			out = append(out, s.Text)
		}
	}
	return out
}

// hasCfgFileWide reports the V13-builder marker BlitzedConfig.config (UTF-16).
func hasCfgFileWide(data []byte) bool {
	return len(grabberkit.FindWide(data, mCfgFile)) > 0
}

func printableASCII(s string) bool {
	for _, r := range s {
		if r < 0x20 || r >= 0x7f {
			return false
		}
	}
	return true
}

// wideStringAt decodes a UTF-16LE run starting at file offset off (up to max
// chars); tolerates #US-heap interleaving by stopping at non-printable runes.
func wideStringAt(data []byte, off, max int) string {
	var out []rune
	for i := 0; i+1 < len(data) && len(out) < max; i += 2 {
		r := rune(int16(data[off+i]) | int16(data[off+i+1])<<8)
		if r < 0x20 || r >= 0x7f {
			break
		}
		out = append(out, r)
	}
	return string(out)
}

func decodeB64(s string) ([]byte, bool) {
	if !b64ishRe.MatchString(s) {
		return nil, false
	}
	dec, err := grabberkit.B64Std(s)
	if err != nil {
		return nil, false
	}
	return dec, true
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
