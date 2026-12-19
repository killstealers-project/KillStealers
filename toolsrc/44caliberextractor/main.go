// 44caliberExtractor — KillStealers family extractor for the 44CALIBER
// Stealer kit (Reborn-Stealer-2021 lineage, .NET Framework source-only kit).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [44caliber] progress lines;
//	44caliber_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/44caliber):
// compile-time C# constants — the kit ships no builder; every operator edit
// happens in source and lands as plain #US user-string literals (ldstr) in a
// compiled build: the Discord webhook (DiscordWebhook.cs:13 defaultWebhook),
// user agent / username / avatar literals (DiscordWebhook.cs:14-16), zip
// password "44" (Config.cs:7 zipPass), AES secret "Ql9.9e" (Config.cs:10
// key), the VimeWorld/freegeoip endpoints (Help.cs:38-39) and the
// family-unique banner "44 CALIBER STEALER" + actor string
// "Maded by ChaosInsurgency | lolz.guru/thanatophobia" (Program.cs:67-70,
// the ZipFile comment of every exfiltrated log).
//
// Inputs handled:
//  1. compiled PE (.NET): identification via the family-unique anchors
//     (banner / ChaosInsurgency / api.vimeworld.ru) — never via the
//     lineage-shared constants alone (youknowcaliber namespace, Ql9.9e key,
//     o6806642kbM7c5 salt are shared with RLStealer and are corroboration
//     only, per the analysis anchor weights) — then #US field extraction.
//  2. recovered VimeWorld log blob (base64 of
//     [int32 LE IVlen][IV][AES-256-CBC PKCS7 CT]): decrypted with the
//     documented chain PBKDF2-HMAC-SHA1(pw=aes_key, salt="o6806642kbM7c5",
//     1000 iters, dklen=32) — verified round-trip in
//     analysis/_w2a/verify_44caliber.py.
//  3. kit source drop (.cs text): the source-only kit's own artifacts;
//     fields parsed from the compile-time constants.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.1.0"
	familyLabel = "44caliber"

	// Documented kit constants (analysis/44caliber/anchors.json).
	vimeSalt  = "o6806642kbM7c5" // AES.cs:10 Rfc2898 salt (lineage-shared)
	defAESKey = "Ql9.9e"         // Config.cs:10 (lineage-shared)
	pbkIters  = 1000             // .NET Rfc2898DeriveBytes default
)

// Family-unique identification anchors (weight>=2; see anchors.json).
// v1.1.0 (v0.4.2 double-check): api.vimeworld.ru demoted to the lineage
// set - the Reborn-lineage UnixStealer V1 stub ships the same VimeWorld
// endpoint and was mis-identified by this single anchor. Identification
// now requires one of the three strong anchors (banner / actor handle /
// XMR donation wallet).
var uniqueAnchors = []string{
	"44 CALIBER STEALER", // w3 zip-comment banner
	"ChaosInsurgency",    // w3 actor handle
	"48f3giiLzUxNawqSb46ZWpMMyFFsSpvepQ4dHcVH1wS4jYNteUSom1k1RU4moDERpdF9mDNfZgUzQXrtsZa2ajWA4LfTe4w", // w2 README XMR donation wallet
}

// Lineage-shared constants (Reborn/RLStealer) — corroboration only.
var lineageMarkers = []string{"youknowcaliber", defAESKey, vimeSalt, "api.vimeworld.ru/user/name/"}

// srcVarFields maps C# source constant names to canonical config fields
// (Config.cs / DiscordWebhook.cs / Help.cs compile-time constants).
var srcVarFields = map[string]string{
	"defaultWebhook":   "webhook",
	"defaultUserAgent": "user_agent",
	"defaultUserName":  "username",
	"defaultAvatar":    "avatar_url",
	"zipPass":          "zip_pass",
	"key":              "aes_key",
	"VimeAPI":          "vime_api",
	"GeoIP":            "geoip_api",
	"VimeWorld":        "vimeworld_flag",
	"sizefile":         "max_filesize",
}

var (
	webhookRe = regexp.MustCompile(`https?://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+`)
	extRe     = regexp.MustCompile(`^\.[A-Za-z0-9]{1,8}$`)
	xmrRe     = regexp.MustCompile(`^4[0-9A-Za-z]{94,106}$`)
	srcVarRe  = regexp.MustCompile(`(?:string|bool|int)\s+(defaultWebhook|defaultUserAgent|defaultUserName|defaultAvatar|zipPass|key|VimeAPI|GeoIP|VimeWorld|sizefile)\s*=\s*(?:"([^"]*)"|(\d+)|(true|false))`)
	srcExtRe  = regexp.MustCompile(`"(\.[A-Za-z0-9]{1,8})"`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[44caliber] usage: 44caliberextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[44caliber] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[44caliber] analyzing %s (%d bytes)\n", path, len(data))

	isPE := len(data) > 2 && data[0] == 'M' && data[1] == 'Z'
	if !isPE {
		// Non-PE inputs: recovered VimeWorld AES log blob, or a kit source drop.
		if pt, ok := tryVimeWorldBlob(data); ok {
			return emitBlobReport(rep, pt)
		}
		if handleSourceDrop(data, rep) {
			return rep.EmitChecked()
		}
		fmt.Println("[44caliber] not a PE file, not a VimeWorld AES log blob, not a kit source drop; nothing to do")
		return rep.EmitChecked()
	}

	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[44caliber] %v\n", err)
		return rep.EmitChecked()
	}
	if !pe.IsDotNet() {
		fmt.Println("[44caliber] not a .NET assembly; not this family")
		return rep.EmitChecked()
	}
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		fmt.Printf("[44caliber] %v\n", err)
		return rep.EmitChecked()
	}

	// ------------------------------------------------------------ gate --
	// Unique anchors: #US heap walk plus raw ASCII/wide finds (robust when
	// the metadata walk is degraded). Lineage markers never identify alone.
	var usStrs []grabberkit.USString
	if us, ok := meta.Stream("#US"); ok {
		usStrs = grabberkit.DualWalkUS(us)
	}
	var uniqueHits []string
	for _, a := range uniqueAnchors {
		if usContains(usStrs, a) || bytesHit(data, a) {
			uniqueHits = append(uniqueHits, a)
		}
	}
	var lineageHits []string
	for _, m := range lineageMarkers {
		if usContains(usStrs, m) || bytesHit(data, m) ||
			(m == "youknowcaliber" && meta.StringsHeapSubstring("youknowcaliber")) {
			lineageHits = append(lineageHits, m)
		}
	}
	if len(uniqueHits) == 0 {
		if len(lineageHits) > 0 {
			fmt.Printf("[44caliber] only lineage markers found (%s) — shared with the Reborn/RLStealer lineage, not family-unique; not identified\n",
				strings.Join(lineageHits, ","))
		} else {
			fmt.Println("[44caliber] no 44caliber markers; not this family")
		}
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[44caliber] identified via unique anchors: %s\n", strings.Join(uniqueHits, ","))

	// --------------------------------------------------------- extract --
	fields := map[string]string{}
	for _, s := range usStrs {
		t := s.Text
		switch {
		case webhookRe.MatchString(t):
			if _, seen := fields["webhook"]; !seen {
				fields["webhook"] = t
				rep.AddIoc(t)
			}
		case strings.Contains(t, "Mozilla/"):
			fields["user_agent"] = t
		case strings.Contains(t, "freegeoip.app"):
			fields["geoip_api"] = t
		case strings.Contains(t, "api.vimeworld.ru"):
			fields["vime_api"] = t
		case t == "44":
			fields["zip_pass"] = t
		case t == defAESKey:
			fields["aes_key"] = t
		case grabberkit.IsHTTPURL(t) && !strings.Contains(t, "vimeworld") && !strings.Contains(t, "freegeoip"):
			fields["avatar_url"] = t
		case extRe.MatchString(t):
			fields["grab_extension:"+t] = t
		case xmrRe.MatchString(t):
			rep.AddIoc(t) // XMR donation wallet (actor IOC)
		}
	}
	// Fallback raw scan when the #US walk yielded nothing (tampered heaps).
	if len(fields) == 0 {
		for _, w := range grabberkit.WideStrings(data, 5) {
			switch {
			case webhookRe.MatchString(w):
				fields["webhook"] = w
				rep.AddIoc(w)
			case strings.Contains(w, "Mozilla/"):
				fields["user_agent"] = w
			case w == "44":
				fields["zip_pass"] = w
			case w == defAESKey:
				fields["aes_key"] = w
			case strings.Contains(w, "api.vimeworld.ru"):
				fields["vime_api"] = w
			}
		}
	}
	rep.Variant = "built_sample"
	if _, hasHook := fields["webhook"]; !hasHook {
		rep.Variant = "unconfigured_build"
		rep.ConfigNotes = "no webhook literal in the #US heap (fields may be empty or the build is unconfigured)"
	}
	if len(fields) == 0 {
		rep.ConfigNotes = "no config literals recovered from the #US heap"
	}
	rep.Config["fields"] = fields
	aesKey := fields["aes_key"]
	if aesKey == "" {
		aesKey = defAESKey
	}
	key := grabberkit.PBKDF2SHA1([]byte(aesKey), []byte(vimeSalt), pbkIters, 32)
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "AES-256-CBC/PKCS7 (RijndaelManaged defaults) over the VimeWorld log blob: base64([i32 LE IVlen][IV][CT])",
		KDF:    fmt.Sprintf("PBKDF2-HMAC-SHA1(pw=%q, salt=%q, %d iters, dklen=32)", aesKey, vimeSalt, pbkIters),
		KeyHex: fmt.Sprintf("%x", key),
		Notes:  "key/salt are lineage-shared with RLStealer (Reborn lineage); used for victim-side VimeWorld config encryption, not for identification",
	}, grabberkit.CryptoInfo{
		Scheme: "ZipCrypto (DotNetZip legacy) on the exfiltrated log zip",
		KDF:    "password = zip_pass field (default '44')",
	})
	rep.Components = append(rep.Components, grabberkit.Comp{Type: "stub", Detail: "44CALIBER stealer stub (Reborn Stealer 2021 derivative, youknowcaliber namespace)"})
	fmt.Printf("[44caliber] identified=true variant=%s fields=%d\n", rep.Variant, len(fields))
	return rep.EmitChecked()
}

// ------------------------------------------------------------- helpers --

func usContains(us []grabberkit.USString, sub string) bool {
	for _, s := range us {
		if strings.Contains(s.Text, sub) {
			return true
		}
	}
	return false
}

// bytesHit reports an ASCII or UTF-16LE hit of s anywhere in the file.
func bytesHit(data []byte, s string) bool {
	return len(grabberkit.FindASCII(data, s)) > 0 || len(grabberkit.FindWide(data, s)) > 0
}

// tryVimeWorldBlob decrypts a recovered VimeWorld log blob with the
// documented chain and returns the plaintext when it matches the family
// format (username:<name>||||<osuuid>, VimeWorld.cs:35-36).
func tryVimeWorldBlob(data []byte) (string, bool) {
	txt := strings.TrimSpace(string(data))
	if len(txt) < 24 || len(txt) > 4096 || !grabberkit.LooksBase64(txt) {
		return "", false
	}
	raw, err := grabberkit.B64Std(txt)
	if err != nil || len(raw) < 4+16+16 {
		return "", false
	}
	ivLen := int(int32(binary.LittleEndian.Uint32(raw[0:4])))
	if ivLen < 8 || ivLen > 32 || 4+ivLen+16 > len(raw) {
		return "", false
	}
	iv, ct := raw[4:4+ivLen], raw[4+ivLen:]
	if len(ct)%16 != 0 {
		return "", false
	}
	key := grabberkit.PBKDF2SHA1([]byte(defAESKey), []byte(vimeSalt), pbkIters, 32)
	pt, ok := grabberkit.AESCBCDecrypt(key, iv, ct)
	if !ok || !grabberkit.IsMostlyPrintable(pt) {
		return "", false
	}
	s := string(pt)
	if strings.HasPrefix(s, "username:") && strings.Contains(s, "||||") {
		return s, true
	}
	return "", false
}

func emitBlobReport(rep *grabberkit.Report, pt string) error {
	rep.Identified = true
	rep.Variant = "vimeworld_log_artifact"
	parts := strings.SplitN(pt, "||||", 2)
	fields := map[string]string{"plaintext": pt}
	if len(parts) == 2 {
		fields["vimeworld_username"] = strings.TrimPrefix(parts[0], "username:")
		fields["os_uuid"] = parts[1]
	}
	rep.Config["fields"] = fields
	rep.ConfigNotes = "recovered VimeWorld AES log blob decrypted with the documented chain; format marker 'username:...||||uuid' — the AES chain itself is Reborn-lineage-shared (RLStealer uses the same key/salt)"
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "AES-256-CBC/PKCS7, blob = base64([i32 LE IVlen][IV][CT])",
		KDF:    fmt.Sprintf("PBKDF2-HMAC-SHA1(pw=%q, salt=%q, %d iters, dklen=32)", defAESKey, vimeSalt, pbkIters),
	})
	fmt.Printf("[44caliber] decrypted VimeWorld log blob: %q\n", pt)
	fmt.Printf("[44caliber] identified=true variant=%s\n", rep.Variant)
	return rep.EmitChecked()
}

// handleSourceDrop parses a kit .cs source drop (source-only corpus) for the
// compile-time config constants. Returns true when the family was identified.
func handleSourceDrop(data []byte, rep *grabberkit.Report) bool {
	txt := string(data)
	if len(txt) < 32 {
		return false
	}
	// Text gate: kit sources are UTF-8 (Russian comments included) — reject
	// only binary content (NUL bytes), not non-ASCII text.
	head := data
	if len(head) > 4096 {
		head = head[:4096]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return false
	}
	var uniqueHits []string
	for _, a := range uniqueAnchors {
		if strings.Contains(txt, a) {
			uniqueHits = append(uniqueHits, a)
		}
	}
	if len(uniqueHits) == 0 {
		return false // not a 44caliber source drop (lineage-only files, e.g. RLStealer, must not identify)
	}
	rep.Identified = true
	rep.Variant = "source_drop"
	fmt.Printf("[44caliber] kit source drop identified via %s\n", strings.Join(uniqueHits, ","))

	fields := map[string]string{}
	for _, m := range srcVarRe.FindAllStringSubmatch(txt, -1) {
		if name, ok := srcVarFields[m[1]]; ok {
			val := ""
			for _, g := range m[2:] {
				if g != "" {
					val = g
					break
				}
			}
			fields[name] = val
		}
	}
	for _, m := range srcExtRe.FindAllStringSubmatch(txt, 16) {
		fields["grab_extension:"+m[1]] = m[1]
	}
	// README-style artifacts: actor handles + donation wallet IOCs.
	if v, ok := fields["webhook"]; ok && v != "" {
		rep.AddIoc(v)
	}
	for _, a := range uniqueAnchors {
		if strings.HasPrefix(a, "48f3") && strings.Contains(txt, a) {
			rep.AddIoc(a) // XMR donation wallet
		}
	}
	if strings.Contains(txt, "@chaosinsurgency") || strings.Contains(txt, "lolz.guru/thanatophobia") {
		rep.AddIoc("actor: lolz.guru/thanatophobia telegram @chaosinsurgency")
	}
	rep.Config["fields"] = fields
	rep.ConfigNotes = "source-only kit: config is compile-time constants in the shipped sources; the compiled-build vector is the same set of values as #US ldstr literals"
	rep.Components = append(rep.Components, grabberkit.Comp{Type: "source", Detail: "44CALIBER source tree (no builder, no shipped PE in corpus)"})
	fmt.Printf("[44caliber] identified=true variant=source_drop fields=%d\n", len(fields))
	return true
}
