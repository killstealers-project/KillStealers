// UmbralStealerExtractor — KillStealers family extractor for Umbral Stealer
// v1.3 (Blank-c, https://github.com/Blank-c/Umbral-Stealer; .NET Framework
// payload patched by the builder via Mono.Cecil).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [Umbral] progress lines;
//	Umbral_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/umbral-stealer):
// the builder opens the Umbral.payload template with Mono.Cecil and patches
// the Settings static constructor (.cctor) Ldstr operands IN ORDER:
//
//	Ldstr #1 = base64(32-byte AES key)     — random per build
//	Ldstr #2 = base64(12-byte AES nonce)    — random per build
//	Ldstr #3 = base64(AES-256-GCM(webhook)) — base64(ct || 16-byte tag)
//	Ldstr #4 = base64(AES-256-GCM(version))— builder constant v1.3
//	Ldstr #5 = base64(AES-256-GCM(mutex))  — 20-char alphanum
//
// plus 14 Ldc_I4 booleans in the same cctor (IL-level; not statically
// extracted here). The template ships the 5 slots empty (unbuilt). The
// extractor is order-tolerant (a 44-char b64 decoding to 32 bytes followed
// by a 16-char b64 decoding to 12 bytes = key/iv pair; remaining blobs =
// GCM payloads) because forks (Penumbra/Rahid) may shift the order.
//
// Identification uses ONLY family-specific markers per anchors.json: the
// wide "==================Umbral Stealer==================" banner, the
// https://github.com/Blank-c/Umbral-Stealer credit URL and the distinctive
// Opera UA (all w3, survive the Quasar-Renamer identifier renaming applied
// to builds). The .ligma / Umbral.payload markers are lineage-level (w2/w1,
// shared with Penumbra/Rahid forks) and never identify on their own.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "Umbral"
)

var (
	mutexRe   = regexp.MustCompile(`^[A-Za-z0-9]{20}$`)
	versionRe = regexp.MustCompile(`^v\d+\.\d+$`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Umbral] usage: umbralstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Umbral] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[Umbral] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[Umbral] not a PE file; nothing to do")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[Umbral] %v\n", err)
		return rep.EmitChecked()
	}
	if !pe.IsDotNet() {
		fmt.Println("[Umbral] not a .NET assembly")
		return rep.EmitChecked()
	}
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		fmt.Printf("[Umbral] %v\n", err)
		return rep.EmitChecked()
	}

	// ---- identification gate (family-specific w3 anchors only) -----------
	banner := len(grabberkit.FindWide(data, "==================Umbral Stealer==================")) > 0
	credit := strings.Contains(string(data), "https://github.com/Blank-c/Umbral-Stealer") ||
		len(grabberkit.FindWide(data, "https://github.com/Blank-c/Umbral-Stealer")) > 0
	ua := len(grabberkit.FindWide(data, "Opera/9.80 (Windows NT 6.1; YB/4.0.0) Presto/2.12.388 Version/12.17")) > 0
	if !banner && !credit && !ua {
		fmt.Println("[Umbral] no Umbral Stealer anchors (banner / GitHub credit / Opera UA); not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true

	// builder assembly detection (its #Strings names itself Umbral.builder)
	isBuilder := meta.StringsHeapSubstring("Umbral.builder")
	if isBuilder {
		rep.Variant = "builder"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "builder",
			Detail: "Umbral.builder (WinForms, Bunifu UI; Mono.Cecil-patches Umbral.payload Settings..cctor Ldstrs + VERSIONINFO + icon; Quasar Renamer on output)",
		})
	}
	// lineage markers (shared with Penumbra/Rahid forks): components only
	if strings.Contains(string(data), ".ligma") || len(grabberkit.FindWide(data, ".ligma")) > 0 {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "lineage",
			Detail: "Umbral lineage: .ligma temp-archive marker (also present in Penumbra/Rahid forks)",
		})
	}
	if meta.StringsHeapSubstring("Umbral.payload") {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "lineage",
			Detail: "Umbral.payload namespace in #Strings (destroyed by Renamer in real builds)",
		})
	}

	// ---- config chain: #US base64 Ldstrs -> key/iv pair -> AES-256-GCM ----
	var strs []grabberkit.USString
	if us, ok := meta.Stream("#US"); ok {
		strs = grabberkit.DualWalkUS(us)
	}
	fmt.Printf("[Umbral] #US heap: %d user strings\n", len(strs))

	var b64s []string
	for _, s := range strs {
		t := s.Text
		if looksB64(t) {
			b64s = append(b64s, t)
		}
	}
	fmt.Printf("[Umbral] %d base64 Ldstrs\n", len(b64s))

	key, iv, keyIdx, ivIdx := findKeyIV(b64s)
	fields := map[string]string{}
	type encVal struct {
		Field    string `json:"field"`
		Base64   string `json:"base64"`
		Plaintxt string `json:"plaintext,omitempty"`
		OK       bool   `json:"ok"`
		Note     string `json:"note,omitempty"`
	}
	var encVals []encVal

	if key != nil && iv != nil && !isBuilder {
		used := map[int]bool{keyIdx: true, ivIdx: true}
		for i, b := range b64s {
			if used[i] {
				continue
			}
			raw, err := grabberkit.B64Std(b)
			if err != nil || len(raw) < 17 { // at least tag(16) + 1 ciphertext byte
				continue
			}
			ct := raw[:len(raw)-16]
			tag := raw[len(raw)-16:]
			pt, err := grabberkit.AESGCMDecrypt(key, iv, append(ct, tag...))
			ev := encVal{Base64: b}
			if err == nil {
				ev.OK = true
				ev.Plaintxt = string(pt)
			} else {
				ev.Note = "gcm tag mismatch under recovered key"
			}
			switch {
			case err == nil && grabberkit.IsDiscordWebhook(string(pt)):
				ev.Field = "webhook"
				if fields["webhook"] == "" {
					fields["webhook"] = string(pt)
					rep.AddIoc(string(pt))
				}
			case err == nil && versionRe.MatchString(strings.TrimSpace(string(pt))):
				ev.Field = "version"
				if fields["version"] == "" {
					fields["version"] = strings.TrimSpace(string(pt))
				}
			case err == nil && mutexRe.MatchString(string(pt)):
				ev.Field = "mutex"
				if fields["mutex"] == "" {
					fields["mutex"] = string(pt)
				}
			case err == nil && strings.HasPrefix(string(pt), "https://") || strings.HasPrefix(string(pt), "http://"):
				ev.Field = "url"
				rep.AddIoc(string(pt))
			default:
				ev.Field = "unknown"
			}
			encVals = append(encVals, ev)
		}
		rep.Variant = "built_sample"
		rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
			Scheme: "AES-256-GCM (key/iv = base64 Ldstr pair from Settings..cctor; blob = base64(ct||tag16), no AAD)",
			KeyHex: fmt.Sprintf("%x", key),
			IVHex:  fmt.Sprintf("%x", iv),
			Notes:  "builder (Mono.Cecil) patches Ldstr #1/#2 with random 32/12-char alphanumerics per build",
		})
		rep.ConfigNotes = "AES-256-GCM config chain decrypted from the Settings cctor Ldstrs; the 14 build booleans live as Ldc_I4 constants in the same method (IL-level, not statically extracted)"
	} else if !isBuilder {
		rep.Variant = "unbuilt_template"
		fields["webhook"] = ""
		fields["version"] = ""
		fields["mutex"] = ""
		rep.ConfigNotes = "unbuilt template: Settings..cctor slots ship empty (no key/iv Ldstr pair in the #US heap); the builder patches key/iv/webhook/version/mutex at build time"
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "stub",
			Detail: "Umbral.payload template (Quasar Renamer applied to builds destroys identifiers; string anchors survive)",
		})
	}
	rep.Config["fields"] = fields
	if len(encVals) > 0 {
		rep.Config["encrypted_values"] = encVals
	}

	// ---- family IOCs from the #US heap (documented infra endpoints) -------
	for _, s := range strs {
		for _, ioc := range []string{
			"http://ip-api.com/json/?fields=225545",
			"https://gstatic.com/generate_204",
			"https://discord.com/api/v10/users/@me",
			"https://discord.com/api/v10/users/@me/outbound-promotions/codes",
			"https://discordapp.com/api/v9/users/@me/billing/payment-sources",
		} {
			if strings.Contains(s.Text, ioc) && !iocAdded(rep, ioc) {
				rep.AddIoc(ioc)
			}
		}
	}

	fmt.Printf("[Umbral] identified=true variant=%s webhook=%q version=%q mutex=%q\n",
		rep.Variant, clip(fields["webhook"], 40), fields["version"], fields["mutex"])
	return rep.EmitChecked()
}

// findKeyIV locates the builder's key/iv pair order-tolerantly: a base64
// Ldstr decoding to exactly 32 bytes followed by one decoding to 12 bytes.
func findKeyIV(b64s []string) (key, iv []byte, keyIdx, ivIdx int) {
	for i, s := range b64s {
		raw, err := grabberkit.B64Std(s)
		if err != nil || len(raw) != 32 {
			continue
		}
		if i+1 >= len(b64s) {
			break
		}
		raw2, err := grabberkit.B64Std(b64s[i+1])
		if err != nil || len(raw2) != 12 {
			continue
		}
		return raw, raw2, i, i + 1
	}
	return nil, nil, -1, -1
}

func looksB64(s string) bool {
	if len(s) < 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
			return false
		}
	}
	return true
}

func iocAdded(rep *grabberkit.Report, v string) bool {
	if rep.Iocs == nil {
		return false
	}
	for _, g := range rep.Iocs.Gates {
		if g == v {
			return true
		}
	}
	return false
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
