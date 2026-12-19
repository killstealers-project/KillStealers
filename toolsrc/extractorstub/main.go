// Family extractor STAND-IN stub. One source, one binary per family: the
// family is derived from the executable's own name (ACRStealer,
// AuraStealer, RedMetaSuite, SalatStealer_Extractor, ...).
//
// It satisfies the KillStealers extractor contract (see
// EXTRACTOR_SPEC.md): takes the working sample path as argv[1], prints
// progress to stdout, writes a canned IOC/config JSON artifact and
// announces it with `KSEXTRACT:JSONFILE:<path>`. The canned data is drawn
// from the project's own validated rule suites - it demonstrates the
// pipeline, it does NOT parse the sample. Replace per family with the
// real extractors as they land in extractors/.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: <family-extractor> <sample-path>")
		os.Exit(1)
	}
	sample := os.Args[1]
	family := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	fmt.Printf("[stub] %s extractor stand-in\n", family)
	fmt.Printf("[stub] sample: %s\n", sample)
	fmt.Println("[stub] NOTE: this is the shipped stub - canned IOCs from the rule suites, no sample parsing.")

	payload := canned(family)
	if payload == nil {
		fmt.Printf("[stub] no canned dataset for '%s'; emitting skeleton\n", family)
		payload = map[string]any{"family": family, "note": "stub - no canned data"}
	}

	out := family + "_extractor_output.json"
	blob := marshal(payload)
	if err := os.WriteFile(out, []byte(blob), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "[stub] cannot write %s: %s\n", out, err)
		os.Exit(3)
	}
	fmt.Printf("[stub] wrote %s (%d bytes)\n", out, len(blob))
	fmt.Printf("KSEXTRACT:JSONFILE:%s\n", out)
}

func canned(family string) map[string]any {
	switch family {
	case "ACRStealer":
		return map[string]any{
			"family":   "ACRStealer/Amatera",
			"c2":       []string{"91.84.120.199", "cache.zenithtrack.cc", "dl.stacknode.cc"},
			"lineages": []string{"2025 crypter (7007225e...)", "2026-03 Amatera loader (d1bacffd...)"},
			"api_hashes": map[string]string{
				"CreateFileA": "0x6116d3fc", "ReadFile": "0xe27bf508", "WriteFile": "0x65288b60",
				"GetThreadContext": "0xf81e72af", "SetThreadContext": "0x5ccc0f69",
				"TpAllocWork": "0x30ac332e",
			},
			"config_cipher": "per-record rolling counter, step 5 (add/xor) / 0x11 (sub)",
			"stub_note":     "replace with real extractor",
		}
	case "AuraStealer":
		return map[string]any{
			"family": "AuraStealer (AuraCorp MaaS)",
			"build":  "1.8.0 reference a2215fa6-bd44-4248-a2b9-31258a6191f4",
			"c2": []string{"memaiagent.cfd", "secupd.cfd", "apachesrv.cfd", "argametop.cfd",
				"armydevice.shop", "browsertools.shop", "calibrated.cfd", "clocktok.cfd",
				"connupdate.cfd", "coralpoint.cfd", "cybertool.shop", "gamedb.shop",
				"goldenring.cfd", "greenapi.cfd", "magicupdate.cfd", "mscloud.cfd",
				"mushub.cfd", "privateconnect.cfd", "searchagent.cfd", "searchservice.cfd",
				"stmservice.cfd", "sysrequest.cfd", "systemupdate.cfd", "updservice.cfd"},
			"config_blob": "[KEY 32][IV 16][LEN^MASK 4][MASK 4][CIPHERTEXT] in .data, AES-256-CBC",
			"api_hashing": "MurmurHash3, seed 0xDEADBEEF",
			"stub_note":   "replace with real extractor",
		}
	case "RedMetaSuite":
		return map[string]any{
			"family": "RedLine / Meta (shared codebase)",
			"auth_keys": map[string]string{
				"RedLine": "c74790bd166600f1f665c8ce201776eb",
				"Meta":    "2a5583aca2535aad03d3989b4fac929b",
			},
			"c2_protocol":   "WCF net.tcp:// + Authorization/ns1 MessageHeader",
			"config_format": "B64(XOR(B64(config), Key)) - extract with the Key field",
			"grabbing":      []string{"GrabBrowsers", "GrabWallets", "GrabDiscord", "GrabTelegram", "GrabPaths", "DDPatterns"},
			"stub_note":     "replace with real RedMetaSuite extractor",
		}
	case "SalatStealer_Extractor":
		return map[string]any{
			"family": "SalatStealer / WEB_RAT",
			"lineages": []string{
				"original WEB_RAT: UPX + garble Go loader + CBOR{c,n} ChaCha20-Poly1305 chunks + zstd",
				"MOLAX rebuild: Go -X config, AES-GCM C2, schtasks/fodhelper",
			},
			"chacha20_master_key": "f222227925253d5b827a363444728c667e3fde ff5a122556cd8935893154c1ba (hex, documented)",
			"cbor_container":      "map(2) {\"c\": bytes[], \"n\": bytes[]}",
			"c2": []string{"websalat.top", "salator.es", "webrat.top", "wruser.org",
				"webr.at", "webrat.org", "pidorasina.ru", "salat.cn", "wrat.in", "webrat.in",
				"webrat.su", "nyash.team", "sa1atik.cn", "salatstealer.ton"},
			"gate_url":      "https://wruser.org:992/sa1at/",
			"ton_wallet":    "EQC3dNlesgVD8YbAazcauaZz-7hWFRSgV1S3lHmKirjJwt9v",
			"doh_resolvers": []string{"1.1.1.1/dns-query", "cloudflare-dns.com/dns-query", "dns.google/resolve"},
			"stub_note":     "replace with real SalatStealer extractor",
		}
	}
	return nil
}

func marshal(v any) string {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(data)
}
