// SalsaStealerExtractor — KillStealers family extractor for the Salsa
// Stealer kit (the "Stealer3.dll"/"Stealer.dll" plugin module of the Sheet
// RAT v2.6 / "LebRecode" ecosystem; .NET Fx 4.8 class library).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [SalsaStealer] progress lines;
//	SalsaStealer_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/salsastealer):
// the plugin ships NO embedded config — the C2 socket, the pinned operator
// X509Certificate2 and the hwid are passed at runtime by the parent RAT
// host via Plugin.Run(Socket, X509Certificate2, string Hwid, byte[] Pack)
// (Plugin.cs); Client.Connect reuses the endpoint from
// tcpClient.RemoteEndPoint. So the extractor reports the plugin identity,
// its module inventory, the LEB128/TLS protocol constants and the
// per-behavior constants (geolocation endpoint api.country.is, Servers\Rdp
// output paths); C2 extraction for this family requires the parent RAT
// host stub (not in corpus), which the ConfigNotes point to.
//
// Transport: TLS 1.2 SslStream with operator-cert pinning; framing
// [int32 LE length][LEB128 object array]; first packet
// ("Recovery", hwid, LEB128(files[])). Browser crypto: Chromium v10/v11
// AES-GCM + v20 app-bound key, DPAPI, Firefox NSS.
//
// Identification gates (anchors.json, unique:true corpus-wide): the #US
// literals "api.country.is" and "Collected Discord Tokens: {0}", and the
// #Strings class names PlayitGrabber / CyberDuckGrabber / HideMyNameGrabber
// / PaleFileProtocol. The "Stealer.Salsa" namespace (also carried by the
// Antarctida stub), "Ya Passman Data" (ToxSteal/UnixStealerV2 share it) and
// "Leb128" are lineage markers and never gate.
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
	familyLabel = "SalsaStealer"
)

// Family-specific identification markers (anchors.json, unique:true).
var famMarkers = []string{
	"api.country.is",
	"Collected Discord Tokens: {0}",
	"PlayitGrabber",
	"CyberDuckGrabber",
	"HideMyNameGrabber",
	"PaleFileProtocol",
}

// Module inventory class names (Sheet RAT plugin grabber set).
var moduleClasses = []string{
	"PlayitGrabber", "CyberDuckGrabber", "HideMyNameGrabber", "PaleFileProtocol",
	"RdpGrabber", "TeamViewerGrabber", "AnyDeskGrabber", "WinSCPG grabber",
	"NgrokGrabber", "NoIPGrabber", "PuTTY", "FileZillaGrabber",
}

var pdbPathRe = regexp.MustCompile(`[A-Za-z]:\\[^\x00\n\r]{1,120}\.pdb`)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[SalsaStealer] usage: salsastealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[SalsaStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[SalsaStealer] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		runPE(rep, data)
	} else {
		runSource(rep, data)
	}
	fmt.Printf("[SalsaStealer] identified=%v variant=%s iocs=%d\n",
		rep.Identified, rep.Variant, countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// presentASCIIOrWide reports whether s occurs in data as ASCII or UTF-16LE.
func presentASCIIOrWide(data []byte, s string) bool {
	return bytes.Contains(data, []byte(s)) || len(grabberkit.FindWide(data, s)) > 0
}

// ------------------------------------------------------------------ PE form --

func runPE(rep *grabberkit.Report, data []byte) {
	hasMarker := false
	for _, m := range famMarkers {
		if presentASCIIOrWide(data, m) {
			hasMarker = true
			break
		}
	}
	if !hasMarker {
		fmt.Println("[SalsaStealer] no Salsa Stealer markers (api.country.is / Collected Discord Tokens: {0} / PlayitGrabber / CyberDuckGrabber / HideMyNameGrabber / PaleFileProtocol); not this family")
		return
	}
	rep.Identified = true

	var stringsHeap []string
	var usTexts []string
	var mvid string
	isLib := false
	if pe, err := grabberkit.NewPEFile(data); err == nil {
		if pe.IsDotNet() {
			isLib = true
			if meta, err := grabberkit.CLIMetadata(pe); err == nil {
				stringsHeap = meta.StringsHeapAll()
				if us, ok := meta.Stream("#US"); ok {
					for _, s := range grabberkit.DualWalkUS(us) {
						usTexts = append(usTexts, s.Text)
					}
				}
				if guid, ok := meta.Stream("#GUID"); ok && len(guid) >= 16 {
					mvid = formatGUID(guid[:16])
				}
			}
		}
	}
	fmt.Printf("[SalsaStealer] .NET=%v #Strings=%d #US=%d\n", isLib, len(stringsHeap), len(usTexts))

	// Module inventory from the #Strings heap class names.
	var modules []string
	for _, cls := range moduleClasses {
		for _, s := range stringsHeap {
			if s == cls || strings.HasSuffix(s, "."+cls) {
				modules = append(modules, cls)
				break
			}
		}
		if bytes.Contains(data, []byte(cls)) && !contains(modules, cls) {
			modules = append(modules, cls)
		}
	}

	rep.Components = append(rep.Components, grabberkit.Comp{
		Type: "plugin",
		Detail: fmt.Sprintf("Salsa stealer plugin module of the Sheet RAT v2.6 / LebRecode ecosystem (.NET Fx 4.8 class library, ILMerge'd with BouncyCastle+DotNetZip+Leb128): browsers (Chromium v10/v11/v20 app-bound, Gecko, Yandex), Discord/Telegram/Signal/Viber/Pidgin/WhatsApp/MAX, Steam/Riot/Epic/BattleNet/Roblox/XBox/Ubisoft/Minecraft, ~12 VPN configs, wallets, server tools (AnyDesk, TeamViewer, Rdp, WinSCP, PuTTY, FileZilla, Cloud/CyberDuck, Ngrok/NoIP/Playit tunneling), screenshot, WLAN, sysinfo, file grabber, PaleFileProtocol unpacker; module classes: %s",
			strings.Join(modules, ", ")),
	})

	fields := map[string]string{}
	// Per-behavior constants (not per-build config).
	if presentASCIIOrWide(data, "api.country.is") {
		fields["geolocation_endpoint"] = "https://api.country.is/"
		rep.AddIoc("https://api.country.is/")
	}
	if presentASCIIOrWide(data, "Servers\\Rdp") {
		fields["rdp_output_path"] = "Servers\\Rdp"
	}
	if presentASCIIOrWide(data, "Recovery") {
		fields["first_packet"] = `("Recovery", hwid, LEB128(files[]))`
	}
	if mvid != "" {
		fields["mvid"] = mvid
	}
	// Developer workspace hint from the debug-directory PDB path.
	if m := pdbPathRe.Find(data); m != nil {
		fields["pdb_path"] = string(m)
		rep.AddIoc("dev-path:" + string(m))
	}

	rep.ConfigNotes = "plugin has NO embedded config: C2 socket, pinned operator X509Certificate2 and hwid arrive at runtime via Plugin.Run(Socket, X509Certificate2, Hwid, Pack) from the parent Sheet RAT v2.6 / LebRecode host — extract ip:port + cert + hwid from that host stub, not from this plugin"
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "none for config (runtime-supplied by parent RAT host)",
		Notes:  "transport: TLS 1.2 SslStream with operator-cert pinning; [int32 LE length][LEB128 object[]] framing; browser crypto: Chromium v10/v11 AES-GCM (12B nonce + trailing tag), v20 app-bound key AES-GCM, legacy DPAPI, Firefox NSS PK11SDR_Decrypt + SHA1-AAD variant",
	})
	rep.Variant = "plugin_module_no_config"
	if len(fields) > 0 {
		rep.Config["fields"] = fields
	}
}

// -------------------------------------------------------------- source form --

// runSource handles the plugin source form.
func runSource(rep *grabberkit.Report, data []byte) {
	text := string(data)
	hasMarker := false
	for _, m := range famMarkers {
		if strings.Contains(text, m) {
			hasMarker = true
			break
		}
	}
	if !hasMarker {
		fmt.Println("[SalsaStealer] no Salsa Stealer markers in text sample; not this family")
		return
	}
	rep.Identified = true
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:   "plugin-source",
		Detail: "Salsa stealer plugin source (Sheet RAT ecosystem; class library, PDB paths D:\\bb\\sources\\salsa)",
	})

	fields := map[string]string{}
	if strings.Contains(text, "api.country.is") {
		fields["geolocation_endpoint"] = "https://api.country.is/"
		rep.AddIoc("https://api.country.is/")
	}
	if strings.Contains(text, "Plugin.Run(Socket") || strings.Contains(text, "Run(Socket TcpClient") {
		fields["plugin_entry"] = "Run(Socket, X509Certificate2, string Hwid, byte[] Pack)"
	}
	if strings.Contains(text, `"Recovery"`) || strings.Contains(text, "\"Recovery\"") {
		fields["first_packet"] = `("Recovery", hwid, LEB128(files[]))`
	}
	if m := pdbPathRe.FindString(text); m != "" {
		fields["pdb_path"] = m
	}
	rep.ConfigNotes = "plugin source with no embedded config: C2/cert/hwid are runtime-supplied by the parent Sheet RAT host (Plugin.Run)"
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "none for config",
		Notes:  "transport: TLS 1.2 SslStream with cert pinning; LEB128 object-array framing; browser crypto per source (Chromium AES-GCM v10/v11/v20, Firefox NSS)",
	})
	rep.Variant = "plugin_source_no_config"
	if len(fields) > 0 {
		rep.Config["fields"] = fields
	}
	fmt.Printf("[SalsaStealer] source form: %d fields\n", len(fields))
}

// formatGUID renders a .NET GUID (Data1/2/3 little-endian, Data4 in order).
func formatGUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	d1 := uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
	d2 := uint16(b[4]) | uint16(b[5])<<8
	d3 := uint16(b[6]) | uint16(b[7])<<8
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

func contains(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
