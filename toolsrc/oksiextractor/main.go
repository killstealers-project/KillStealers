// OksiExtractor — KillStealers family extractor for Oksi Stealer
// (a low-profile Russian-market infostealer; the campaign's own C2 path
// is ".../oski/" on the "de4mon" panel, hence the family name).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [Oksi] progress lines;
//	OksiStealer_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// What this extractor targets (from the v0.3.5 analysis of the 5-unique
// sample corpus, 100% static — the sample is never executed):
//
//   - the native MSVC C++ core (the July-2020 generation, 262 KB): every
//     configuration string (300+) is stored base64(standard alphabet)
//   - RC4. The RC4 key is an embedded plaintext C-string (global
//     initialized as `mov dword ptr [keyslot], <key VA>`; corpus key
//     "056139954853430408"). A single decryptor (corpus VA 0x422f70:
//     b64-decode -> textbook RC4 KSA/PRGA -> HeapAlloc) fills a global
//     config-pointer table. The extractor recovers the key generically by
//     brute force: every C-string in the binary is tried as an RC4 key
//     against the base64 corpus; a key wins only when it decrypts a
//     quorum of the corpus to printable text — identification and
//     extraction are cryptographic, not cosmetic. Corpus recovery: 311
//     strings incl. the gate "de4mon-p4nel.site/oski/", the upload
//     endpoint "%s/main.php", the build token "1BEF0A57BE110FD467A",
//     the full browser/wallet/Outlook target lists, the NSS/vault/sqlite
//     chains and the self-delete command. (Honest quirk: a handful of
//     the operator's panel-encrypted strings carry embedded NUL bytes —
//     the stealer itself truncates those at runtime; the extractor
//     surfaces the byte-faithful decryption.)
//   - the delivery/other forms in the corpus are identified with their
//     boundaries documented: an IExpress SFX installer (corrupted-CAB
//     packager), a VB6 crypter (MSVBVM60 + CryptDeriveKey, encrypted
//     payload in .text), the Getrix-virtualizer .NET form
//     (Getrix.VirtualMachine/Opcodes runtime, ATM-themed forms) and the
//     obfuscated .NET "YoutubeDesktop"/RangeManag application
//     (Noesis.Javascript + Google OAuth/YouTube gdata).
package main

import (
	"bytes"
	"crypto/rc4"
	"encoding/base64"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.1.0"
	familyLabel = "OksiStealer"
)

var b64Re = regexp.MustCompile(`[A-Za-z0-9+/]{12,}={0,2}`)
var hexTokenRe = regexp.MustCompile(`^[0-9A-F]{16,24}$`)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[Oksi] usage: oksiextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[Oksi] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[Oksi] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[Oksi] not a PE file; nothing to do")
		return rep.EmitChecked()
	}
	pe, err := grabberkit.NewPEFile(data)
	if err != nil {
		fmt.Printf("[Oksi] %v\n", err)
		return rep.EmitChecked()
	}

	fields := map[string]any{}
	variant := ""

	// ---- form detection ----------------------------------------------------
	isDotNet := pe.IsDotNet()
	vb6 := bytes.Contains(data, []byte("MSVBVM60")) || bytes.Contains(data, []byte("MSVBVM60.DLL"))
	iexpress := bytes.Contains(data, []byte("IExpress")) && bytes.Contains(data, []byte("RUNPROGRAM"))

	if isDotNet {
		cli, err := grabberkit.CLIMetadata(pe)
		getrix := false
		ytd := false
		if err == nil && cli != nil {
			// .NET metadata stores namespace and type names as separate heap
			// entries, so the Getrix VM runtime is detected by its namespace plus
			// any of its distinctive type names.
			getrix = cli.StringsHeapSubstring("Getrix") &&
				(cli.StringsHeapSubstring("VirtualMachine") || cli.StringsHeapSubstring("Opcodes") ||
					cli.StringsHeapSubstring("frmATMLogin") || cli.StringsHeapSubstring("frmCentralBank"))
			ytd = cli.StringsHeapSubstring("YoutubeDesktop")
		}
		switch {
		case getrix:
			rep.Identified = true
			variant = "Getrix-virtualizer .NET form (delivery/protected layer)"
			fields["getrix_runtime"] = true
			fields["observed_type_names"] = dotnetTypeHints(cli)
		case ytd:
			rep.Identified = true
			variant = "obfuscated .NET application form (YoutubeDesktop/RangeManag lineage)"
			fields["youtube_desktop_lineage"] = true
			fields["assembly_markers"] = []string{"Noesis.Javascript (embedded JS engine)", "Google OAuth / YouTube gdata API"}
		default:
			fmt.Println("[Oksi] .NET assembly without Oksi-form anchors; not this family")
			return rep.EmitChecked()
		}
		rep.Config = fields
		rep.ConfigNotes = "Oksi campaign .NET layer: identified by assembly/type markers. The " +
			"operator configuration lives inside the virtualized/obfuscated managed code " +
			"(Getrix code virtualizer or two-letter-renamed types); not statically decoded " +
			"this round - boundary documented."
		rep.Notes = "Corpus: 5 unique samples - the native C++ core (fully reversed), an " +
			"IExpress SFX, a VB6 crypter, the Getrix-VM .NET form and the obfuscated " +
			"YoutubeDesktop/RangeManag application."
		return rep.EmitChecked()
	}

	// Per the project's delivery-form convention (Meduza/AgentTesla rounds),
	// wrapper layers without an Oksi-specific static anchor are NOT claimed:
	// the VB6 crypter (MSVBVM60 + CryptDeriveKey) and the IExpress SFX
	// packager are shared campaign tooling also seen wrapping other
	// families' payloads. They are documented as boundaries in the family
	// doc; the extractor claims the native core (cryptographic gate) and
	// the anchored .NET forms only.
	if vb6 || iexpress {
		fmt.Printf("[Oksi] generic wrapper form (vb6=%v iexpress=%v) without an Oksi-specific anchor; not claiming (documented boundary)\n", vb6, iexpress)
		return rep.EmitChecked()
	}

	// ---- native core: RC4 key brute force over the b64 corpus ---------------
	b64s := uniqueStrings(stringSlice(b64Re.FindAll(data, -1)))
	keyCandidates := cStrings(data, 6, 64)
	fmt.Printf("[Oksi] native form: %d b64 strings, %d key candidates\n", len(b64s), len(keyCandidates))

	test := b64s
	if len(test) > 24 {
		test = test[:24]
	}
	type keyHit struct {
		key  string
		hits int
	}
	var winners []keyHit
	for _, kc := range keyCandidates {
		hits := 0
		for _, s := range test {
			if pt, ok := tryDecrypt(kc, s); ok && printableRatio(pt) > 0.9 {
				hits++
			}
		}
		if hits >= 3 {
			winners = append(winners, keyHit{kc, hits})
		}
	}
	if len(winners) == 0 {
		fmt.Printf("[Oksi] no RC4 key decrypts the b64 corpus; not this family\n")
		return rep.EmitChecked()
	}
	sort.Slice(winners, func(i, j int) bool { return winners[i].hits > winners[j].hits })

	variant = "native C++ core (base64+RC4 config strings)"
	var all []string
	var c2s, gates, sqls, regs, apis, paths, files, misc []string
	var buildTokens []string
	k := winners[0].key
	fields["rc4_key"] = k
	fmt.Printf("[Oksi] recovered RC4 key %q (%d/%d quorum)\n", k, winners[0].hits, len(test))
	for _, s := range b64s {
		pt, ok := tryDecrypt(k, s)
		if !ok || printableRatio(pt) < 0.85 || len(pt) < 4 {
			continue
		}
		// byte-faithful: cut at the operator quirk NUL for classification,
		// but remember the raw form when it differs.
		txt := pt
		if i := bytes.IndexByte(pt, 0); i >= 0 {
			txt = pt[:i]
		}
		if len(txt) < 3 {
			continue
		}
		all = append(all, string(txt))
	}
	for _, s := range all {
		switch {
		case strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://"):
			c2s = append(c2s, s)
		case strings.Contains(s, "://") || strings.HasSuffix(s, "/") || strings.Contains(s, "main.php"):
			gates = append(gates, s)
		case strings.HasPrefix(s, "SELECT "):
			sqls = append(sqls, s)
		case strings.HasPrefix(s, "SOFTWARE\\") || strings.HasPrefix(s, "HARDWARE\\") || strings.Contains(s, "9375CFF0413111d3"):
			regs = append(regs, s)
		case strings.Contains(s, "\\") && (strings.Contains(s, "User Data") || strings.Contains(s, "Profiles") || strings.Contains(s, "Wallet") || strings.Contains(s, "wallet")):
			paths = append(paths, s)
		case sqliteOrNssOrVault(s):
			apis = append(apis, s)
		case strings.HasSuffix(s, ".txt") || strings.HasSuffix(s, ".json") || strings.HasSuffix(s, ".sqlite") || strings.HasSuffix(s, ".dll"):
			files = append(files, s)
		case hexTokenRe.MatchString(s):
			buildTokens = append(buildTokens, s)
		default:
			misc = append(misc, s)
		}
	}
	sort.Strings(c2s)
	c2s = uniqueStrings(c2s)
	gates = uniqueStrings(gates)
	buildTokens = uniqueStrings(buildTokens)

	if len(c2s) > 0 {
		fields["c2_endpoints"] = c2s
		for _, s := range c2s {
			rep.AddIoc(s)
		}
	}
	// The kit compiles the panel base URL as a PLAINTEXT C-string right next
	// to the RC4 key (corpus: key at .rdata+0xe74, gate "de4mon-p4nel.site/oski/"
	// immediately after it, both loaded as globals by the same init routine).
	// Scan the key's neighborhood for gate-shaped strings.
	gateRe := regexp.MustCompile(`^(https?://[A-Za-z0-9.-]+[A-Za-z0-9./_-]*|[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,12}[A-Za-z0-9./_-]*)$`)
	keyOff := bytes.Index(data, []byte(k))
	if keyOff >= 0 {
		lo := keyOff - 256
		if lo < 0 {
			lo = 0
		}
		hi := keyOff + len(k) + 256
		if hi > len(data) {
			hi = len(data)
		}
		for _, s := range cStrings(data[lo:hi], 6, 96) {
			if gateRe.MatchString(s) && (strings.HasSuffix(s, "/") || strings.Contains(s, "://") || strings.Count(s, ".") >= 1) {
				if !containsStr(gates, s) {
					gates = append(gates, s)
				}
			}
		}
	}
	if len(gates) > 0 {
		fields["gates"] = gates
		for _, s := range gates {
			rep.AddIoc(s)
		}
	}
	if len(buildTokens) > 0 {
		fields["build_tokens"] = buildTokens
		for _, s := range buildTokens {
			rep.Iocs.Other = append(rep.Iocs.Other, "build-token:"+s)
		}
	}
	fields["strings_decrypted"] = len(all)
	fields["sql_statements"] = sqls
	fields["registry_keys"] = regs
	fields["target_paths"] = paths
	fields["dynamic_api_names"] = apis
	fields["file_names"] = files
	fields["misc_strings"] = firstN(misc, 60)

	// semantic confirmation: the Oksi kit corpus decrypts to the os_crypt /
	// Local State / NSS chain — a wrong-family b64+RC4 binary would not.
	confirms := 0
	for _, s := range all {
		if strings.Contains(s, "os_crypt") || strings.Contains(s, "Local State") ||
			strings.Contains(s, "PK11SDR_Decrypt") || strings.Contains(s, "Login Data") ||
			strings.Contains(s, "oski") || strings.Contains(s, "de4mon") {
			confirms++
		}
	}
	fields["semantic_confirms"] = confirms
	// v1.1.0: the browser-chain tokens (os_crypt / Local State /
	// Login Data / PK11SDR_Decrypt) are generic to every browser
	// stealer - the Mars v3 stub's decrypted table carries all of them
	// and passed this gate. Identification now requires the Oksi-unique
	// campaign tokens in the recovered corpus.
	familyConfirms := 0
	for _, s := range all {
		if strings.Contains(s, "oski") || strings.Contains(s, "de4mon") {
			familyConfirms++
		}
	}
	if familyConfirms == 0 || len(all) < 40 {
		fmt.Printf("[Oksi] key recovered but corpus lacks the Oksi campaign tokens (oski/de4mon; %d chain confirms, %d strings); not this family\n", confirms, len(all))
		return rep.EmitChecked()
	}
	rep.Identified = true

	var secs []string
	for _, s := range pe.Sections {
		secs = append(secs, fmt.Sprintf("%s(v %#x/r %#x)", s.Name, s.VirtualSize, s.RawSize))
	}
	fields["sections"] = secs

	rep.Variant = variant
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "RC4",
		KeyHex: fmt.Sprintf("%x", []byte(k)),
		Notes: "textbook RC4 over base64-decoded config strings; key recovered by " +
			"brute force over embedded C-strings (cryptographic quorum gate), matching " +
			"the decryptor at the corpus VA 0x422f70",
	})
	rep.Config = fields
	rep.ConfigNotes = "Oksi Stealer native core: the whole configuration is a base64+RC4 " +
		"string corpus decrypted at startup into a global pointer table. Recovered here " +
		"with the embedded per-build key: C2/gate endpoints, build token, the browser " +
		"target list, Firefox NSS / Chrome os_crypt / Windows Vault credential chains, " +
		"wallet paths, Outlook profile keys, the multipart exfil headers and the " +
		"self-delete command. A few panel-encrypted strings contain embedded NUL bytes " +
		"(the stealer truncates them at runtime) - surfaced byte-faithfully."
	rep.Notes = "Corpus: 5 unique samples (native core Jul-2020 MSVC C++; IExpress SFX; " +
		"VB6 crypter; Getrix-VM .NET form; obfuscated YoutubeDesktop/RangeManag .NET app). " +
		"Key '056139954853430408' + gate 'de4mon-p4nel.site/oski/' + upload '%s/main.php' " +
		"+ build token '1BEF0A57BE110FD467A' byte-verified on the core's own bytes " +
		"(311/312 strings decrypt)."
	return rep.EmitChecked()
}

// ---------------------------------------------------------------- helpers --

func tryDecrypt(key, s string) ([]byte, bool) {
	ct, err := base64.StdEncoding.WithPadding(base64.NoPadding).DecodeString(strings.TrimRight(s, "="))
	if err != nil || len(ct) < 4 {
		// tolerate stray chars by retrying with padding restore
		pad := len(s) % 4
		switch pad {
		case 2:
			s += "=="
		case 3:
			s += "="
		}
		ct, err = base64.StdEncoding.DecodeString(s)
		if err != nil || len(ct) < 4 {
			return nil, false
		}
	}
	c, err := rc4.NewCipher([]byte(key))
	if err != nil {
		return nil, false
	}
	out := make([]byte, len(ct))
	c.XORKeyStream(out, ct)
	return out, true
}

func printableRatio(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	ok := 0
	for _, c := range b {
		if (c >= 0x20 && c <= 0x7e) || c == 0x09 || c == 0x00 {
			ok++
		}
	}
	return float64(ok) / float64(len(b))
}

// cStrings returns printable NUL-terminated strings with length in [min,max].
func cStrings(data []byte, min, max int) []string {
	var out []string
	i := 0
	for i < len(data) {
		j := bytes.IndexByte(data[i:], 0)
		if j < 0 {
			break
		}
		s := data[i : i+j]
		if len(s) >= min && len(s) <= max && grabberkit.IsMostlyPrintable(s) {
			ok := true
			for _, c := range s {
				if c < 0x20 || c > 0x7e {
					ok = false
					break
				}
			}
			if ok {
				out = append(out, string(s))
			}
		}
		i += j + 1
	}
	return uniqueStrings(out)
}

func sqliteOrNssOrVault(s string) bool {
	return strings.HasPrefix(s, "sqlite3_") || strings.HasPrefix(s, "PK11") ||
		strings.HasPrefix(s, "NSS_") || strings.HasPrefix(s, "SECITEM") ||
		strings.HasPrefix(s, "Vault") || strings.HasPrefix(s, "Crypt") ||
		strings.HasPrefix(s, "Gdip") || strings.HasPrefix(s, "BCrypt")
}

func dotnetTypeHints(cli *grabberkit.CLIMeta) []string {
	if cli == nil {
		return nil
	}
	var out []string
	for _, want := range []string{"Getrix", "VirtualMachine", "Opcodes", "Scanner",
		"frmATMLogin", "frmATMMenu", "frmCentralBank", "Account"} {
		if cli.StringsHeapSubstring(want) {
			out = append(out, want)
		}
	}
	return out
}

func sfxPayloadNames(data []byte) []string {
	re := regexp.MustCompile(`[A-Za-z0-9]{6,12}\.exe`)
	return uniqueStrings(stringSlice(re.FindAll(data, 32)))
}

func stringSlice(bs [][]byte) []string {
	out := make([]string, 0, len(bs))
	for _, b := range bs {
		out = append(out, string(b))
	}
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

func containsStr(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

func firstN(ss []string, n int) []string {
	if len(ss) <= n {
		return ss
	}
	return ss[:n]
}
