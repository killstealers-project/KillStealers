// OctalynExtractor — KillStealers family extractor for the Octalyn
// stealer/RAT builder kit.
//
// Implements the KillStealers extractor contract (EXTRACTOR_SPEC.md §3,
// INTEGRATION_CONTRACT.md):
//
//	argv[1]           = path to the working sample (never executed)
//	stdout            = free-form progress lines, prefixed "[octalyn] "
//	writes Octalyn_extractor_output.json into the current working
//	                   directory, then prints
//	                   "KSEXTRACT:JSONFILE:<path>"
//	exit 0            = ran to completion (also when the sample is not an
//	                   Octalyn artifact — identified:false then)
//	exit non-zero    = operational failure (unreadable input, bad JSON)
//	no network, no writes outside the CWD JSON artifact
//
// Merged sub-analyzers, all ported from the ZAI extractor kit
// Octalyn_ResponseKit_v1.0_r1 (authored by an earlier GLM version,
// 2026-11-01; see docs/families/Octalyn.md for provenance):
//   - detector  (source/detector/main.go): evidence-scoring classifier,
//     stub-build vs kit-component tiers
//   - extractor (source/extractor/main.go + octype.go): RT_RCDATA slot
//     recovery (ids 101..110, UTF-16LE) and channel classification
//   - tg_extractor (source/tg_extractor/main.go): strict Telegram bot
//     token / chat id format validation. The kit's optional --validate
//     liveness probe (api.telegram.org getMe) is NOT ported: the
//     KillStealers extractor contract forbids any network access.
//
// Kit-component support added for KillStealers (logic re-derived from the
// kit's writeup §1 + verified against the real kit binaries): the Lazarus
// C2 panel and Telegram handler embed the pristine stub template PE; this
// tool locates the embedded image, hashes it and reports its channel hint
// (the panel template statically imports WINHTTP, the Telegram template
// does not). No bytes are written to disk — everything goes into the JSON.
package main

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const version = "1.0.0"

// familyAnchors are strong strings from the observed build templates
// (ported from the kit's detector; checked ASCII and UTF-16LE).
var familyAnchors = map[string]string{
	"cookies_output_path": `\Octalyn\all_browsers_cookies.txt`,
	"steam_module":        "Steam Token Dumper",
	"template_watermark":  "873d4e274b4988d260ba8354a9718324a1c26187a4ab4c1cc0227c03d0f10e70",
	"brand_path":          `\Octalyn`,
}

const watermark = "873d4e274b4988d260ba8354a9718324a1c26187a4ab4c1cc0227c03d0f10e70"

func main() {
	if len(os.Args) < 2 || os.Args[1] == "" {
		fmt.Fprintln(os.Stderr, "usage: OctalynExtractor <sample-path>")
		os.Exit(1)
	}
	sample := os.Args[1]

	b, err := os.ReadFile(sample)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[octalyn] cannot read %s: %v\n", sample, err)
		os.Exit(3)
	}
	fmt.Printf("[octalyn] Octalyn extractor v%s (static analysis only, sample never executed)\n", version)
	fmt.Printf("[octalyn] sample: %s (%d bytes)\n", sample, len(b))

	sum := sha256.Sum256(b)
	sha := hex.EncodeToString(sum[:])
	fmt.Printf("[octalyn] sha256: %s\n", sha)

	out := map[string]any{
		"tool":    "OctalynExtractor",
		"version": version,
		"input": map[string]any{
			"path":   sample,
			"size":   len(b),
			"sha256": sha,
			"md5":    fmt.Sprintf("%x", md5.Sum(b)),
		},
		"family":     "Octalyn",
		"identified": false,
		"components": []any{},
		"config":     map[string]any{},
		"iocs":       map[string]any{"c2": []any{}, "campaign": []any{}, "other": []any{}},
		"artifacts":  []any{},
		"notes":      "",
	}

	pi, err := ParsePE(b)
	if err != nil {
		out["notes"] = "no Octalyn structures recognized: " + err.Error()
		fmt.Printf("[octalyn] not a parseable PE (%v) — reporting identified:false\n", err)
		emit(out)
		return
	}

	an := analyze(b, pi, sample)
	out["identified"] = an.identified
	out["components"] = an.components
	out["config"] = an.config
	out["iocs"] = an.iocs
	out["artifacts"] = an.artifacts
	out["notes"] = an.notes

	if !an.identified {
		fmt.Printf("[octalyn] component: unknown — not an Octalyn artifact (or unrecognized stage)\n")
	} else {
		for _, c := range an.components {
			m, _ := c.(map[string]any)
			ch, _ := m["channel"].(string)
			if ch == "" {
				if h, _ := m["channel_hint"].(string); h != "" {
					ch = h
				}
			}
			sc, ok := m["score"]
			if !ok {
				sc = "-"
			}
			fmt.Printf("[octalyn] component: %v role=%v score=%v channel=%v\n", m["type"], m["role"], sc, ch)
		}
	}
	emit(out)
}

// emit writes the JSON artifact and prints the KS marker. Exit 0 regardless
// of identification (non-family input is a valid negative result).
func emit(out map[string]any) {
	blob, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "[octalyn] json marshal failed: %v\n", err)
		os.Exit(3)
	}
	outName := "Octalyn_extractor_output.json"
	if err := os.WriteFile(outName, blob, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "[octalyn] cannot write %s: %v\n", outName, err)
		os.Exit(3)
	}
	fmt.Printf("[octalyn] wrote %s (%d bytes)\n", outName, len(blob))
	abs, _ := filepath.Abs(outName)
	fmt.Printf("KSEXTRACT:JSONFILE:%s\n", abs)
}

// analysis is the accumulated verdict of the sub-analyzers.
type analysis struct {
	identified bool
	components []any
	config     map[string]any
	iocs       map[string]any
	artifacts  []any
	notes      string
}

// analyze runs the merged detector/extractor/tg pipeline (kit evidence
// model, score >= 6 = Octalyn, same weights as the kit's Detector.exe).
func analyze(b []byte, pi *PEInfo, sample string) analysis {
	an := analysis{
		components: []any{},
		config:     map[string]any{},
		iocs:       map[string]any{"c2": []any{}, "campaign": []any{}, "other": []any{}},
		artifacts:  []any{},
	}

	score := 0
	var evidence []string

	hasFptable := false
	for _, s := range pi.Sections {
		if s == ".fptable" {
			hasFptable = true
			break
		}
	}
	if hasFptable {
		score += 2
		evidence = append(evidence, "structural: .fptable section present")
	}

	slots := RCDataSlots(pi, 101, 110)
	if len(slots) >= 2 {
		score += 2
		evidence = append(evidence, fmt.Sprintf("structural: RT_RCDATA config pair present (slots %v)", slotKeys(slots)))
	} else if len(slots) == 1 {
		// kit counts a pair; a single slot still deserves one structural point
		score += 1
		evidence = append(evidence, fmt.Sprintf("structural: single RT_RCDATA config slot present (slot %v)", slotKeys(slots)))
	}

	// family string evidence — ASCII and UTF-16LE forms (kit: stub stores
	// some module strings wide: "Steam Token Dumper" is UTF-16LE on disk)
	var anchorsFound []string
	for label, pat := range familyAnchors {
		wide := make([]byte, 0, len(pat)*2)
		for _, r := range pat {
			wide = append(wide, byte(r), 0)
		}
		switch {
		case bytes.Contains(b, []byte(pat)):
			score += 3
			anchorsFound = append(anchorsFound, label)
			evidence = append(evidence, "family: "+label+" string present")
		case bytes.Contains(b, wide):
			score += 3
			anchorsFound = append(anchorsFound, label)
			evidence = append(evidence, "family: "+label+" string present (UTF-16LE)")
		}
	}

	var cfg *Config
	if len(slots) > 0 {
		cfg = Classify(slots)
		if cfg.Channel != "unknown" {
			score += 2
			evidence = append(evidence, "channel: "+cfg.Channel+" config schema matched")
		}
	}

	an.identified = score >= 6
	if !an.identified {
		an.config = map[string]any{
			"channel":   "none",
			"confident": false,
			"fields":    map[string]string{},
			"slots":     map[string]string{},
			"notes":     []string{"no RT_RCDATA config slots (101..110), no .fptable section, no family anchor strings"},
		}
		an.notes = "not an Octalyn artifact (no structural, config or anchor evidence)"
		return an
	}

	// ---- tier + role -------------------------------------------------
	tier, role := "kit-component", ""
	if hasFptable {
		if len(slots) > 0 {
			tier = "stub-build"
		} else {
			tier = "stub-template"
		}
		role = "stealer stub"
	} else {
		// Lazarus-side tool embedding the template bytes
		switch {
		case bytes.Contains(b, []byte("OctalynTelegram.exe")):
			role = "telegram handler + telegram-channel stub builder"
		case bytes.Contains(b, []byte("ServerPort")):
			role = "c2 panel + panel-channel stub builder"
		default:
			role = "kit tool (template embedded)"
		}
	}
	// builder machinery evidence (both kit components carry it)
	isBuilder := bytes.Contains(b, utf16le(`\OctalynStub_temp.exe`)) &&
		(bytes.Contains(b, []byte("BeginUpdateResource")) || bytes.Contains(b, []byte("UpdateResource")))
	if isBuilder {
		evidence = append(evidence, "builder: \\OctalynStub_temp.exe working path + Win32 resource-update API strings")
	}

	// ---- per-tier output ---------------------------------------------
	comp := map[string]any{
		"type":     tier,
		"role":     role,
		"score":    score,
		"evidence": evidence,
		"machine":  machStr(pi.Machine),
		"sections": pi.Sections,
	}
	if pi.Timestamp != 0 {
		comp["pe_timestamp"] = peTimestamp(pi.Timestamp)
		comp["pe_timestamp_note"] = "untrusted (builder-controlled)"
	}

	switch tier {
	case "stub-build", "stub-template":
		comp["channel"] = channelOf(cfg)
		an.components = append(an.components, comp)
		an.config = configPayload(cfg, tier)
		an.iocs = iocsFor(cfg, b)
		an.artifacts = artifactsForStub(cfg, pi)
		an.notes = notesFor(cfg, tier)

	case "kit-component":
		channel := "unknown (template embedded; config supplied per build)"
		emb := findEmbeddedTemplates(b)
		if len(emb) > 0 {
			emb[0]["role"] = role
			if s, ok := emb[0]["channel_hint"].(string); ok && s != "" {
				channel = s
			}
			for _, e := range emb {
				an.components = append(an.components, e)
			}
			// artifact entry describing the embedded template (info only;
			// nothing is carved to disk)
			for _, e := range emb {
				an.artifacts = append(an.artifacts, map[string]any{
					"kind":   "embedded_stub_template",
					"offset": e["offset"],
					"size":   e["size"],
					"sha256": e["sha256"],
					"note":   "template bytes reside inside the kit component; no file was written",
				})
			}
		}
		comp["channel"] = channel
		comp["embedded_templates"] = len(emb)
		an.components = append(an.components, comp)
		an.config = map[string]any{
			"channel":   "none (kit-side component; config slots are patched into stub builds at build time)",
			"confident": true,
			"slots":     map[string]string{},
			"fields":    map[string]string{},
			"notes":     []string{"kit components embed the unconfigured stub template; the operator config lives only in built stubs"},
		}
		an.iocs = iocsFor(nil, b)
		an.notes = "kit-side Octalyn component (Lazarus). Use the embedded-template sha256 to correlate stub builds produced by this kit instance."
	}
	return an
}

// channelOf reports the classified channel ("unknown" when nil/none).
func channelOf(cfg *Config) string {
	if cfg == nil {
		return "unknown"
	}
	return cfg.Channel
}

// configPayload builds the top-level config object for stub artifacts.
func configPayload(cfg *Config, tier string) map[string]any {
	if cfg == nil {
		cfg = &Config{Fields: map[string]string{}, Channel: "unknown", Slots: map[uint32]string{}}
	}
	out := map[string]any{
		"channel":   cfg.Channel,
		"confident": cfg.Confident,
		"fields":    cfg.Fields,
		"slots":     map[string]string{},
		"notes":     notesSlice(cfg.Notes),
	}
	m := out["slots"].(map[string]string)
	for id, v := range cfg.Slots {
		m[fmt.Sprintf("%d", id)] = v
	}
	// notesSlice keeps the JSON shape stable ([] instead of null).
	notes := cfg.Notes
	if tier == "stub-template" {
		notes = append(notes, "pristine/unconfigured stub template: no RT_RCDATA config slots found (ids 101..110)")
	}
	if cfg.Channel == "telegram" {
		tok := cfg.Fields["bot_token"]
		chat := cfg.Fields["chat_id"]
		val := map[string]any{
			"bot_token_format_valid": reBotToken.MatchString(tok),
			"chat_id_format_valid":   reChatID.MatchString(chat),
		}
		if reChatID.MatchString(chat) && strings.HasPrefix(chat, "-100") {
			val["chat_id_kind"] = "supergroup or channel (prefix -100)"
		}
		out["telegram_validation"] = val
	}
	out["notes"] = notesSlice(notes)
	return out
}

// notesSlice coerces nil note slices to empty arrays for stable JSON.
func notesSlice(n []string) []string {
	if n == nil {
		return []string{}
	}
	return n
}

// iocsFor turns the classified config into ioc entries; static kit anchors
// are added when the anchors are present in the binary.
func iocsFor(cfg *Config, b []byte) map[string]any {
	c2 := []any{}
	campaign := []any{}
	other := []any{}

	if cfg != nil {
		switch cfg.Channel {
		case "panel":
			entry := map[string]any{"host": cfg.Fields["host"], "port": cfg.Fields["port"]}
			if h := cfg.Fields["host"]; dottedPlaceholder(h) {
				entry["note"] = "host looks like a dotted-decimal literal but is not a valid IPv4 address (placeholder/sanitized builder default?)"
			}
			for _, n := range cfg.Notes {
				entry["note"] = n
			}
			c2 = append(c2, entry)
		case "telegram":
			campaign = append(campaign, map[string]any{"type": "telegram_bot_token", "value": cfg.Fields["bot_token"]})
			campaign = append(campaign, map[string]any{"type": "telegram_chat_id", "value": cfg.Fields["chat_id"]})
		case "discord":
			campaign = append(campaign, map[string]any{"type": "discord_webhook_url", "value": cfg.Fields["webhook_url"]})
		case "smtp":
			campaign = append(campaign, map[string]any{"type": "smtp_config", "value": cfg.Fields})
		}
	}

	// static (template-supplied, not per-build) indicators
	if bytes.Contains(b, []byte(`\Octalyn\all_browsers_cookies.txt`)) {
		other = append(other, map[string]string{"type": "output_path", "value": `%APPDATA%\Octalyn\all_browsers_cookies.txt`})
	}
	for _, m := range []string{
		`Local\BraveSoftware\Brave-Browser\User`,
		`Local\Google\Chrome\User`,
		`Local\Microsoft\Edge\User`,
	} {
		if bytes.Contains(b, []byte(m)) {
			other = append(other, map[string]string{"type": "mutex", "value": m})
		}
	}
	if bytes.Contains(b, []byte(watermark)) {
		other = append(other, map[string]string{"type": "template_watermark", "value": "2025-02-18 13:38:58 " + watermark})
	}
	if bytes.Contains(b, []byte("# Netscape HTTP Cookie File")) {
		other = append(other, map[string]string{"type": "capability_marker", "value": "# Netscape HTTP Cookie File (cookie export format)"})
	}
	return map[string]any{"c2": c2, "campaign": campaign, "other": other}
}

// artifactsForStub describes the config-slot resources of a stub artifact.
func artifactsForStub(cfg *Config, pi *PEInfo) []any {
	out := []any{}
	seen := map[uint32]bool{}
	for _, r := range pi.Resources {
		if r.Type == rtRCDATA && r.Name >= 101 && r.Name <= 110 && !seen[r.Name] {
			seen[r.Name] = true
			out = append(out, map[string]any{
				"kind":   "config_slot",
				"slot":   r.Name,
				"length": len(r.Data),
				"note":   "RT_RCDATA resource, UTF-16LE string patched at build time",
			})
		}
	}
	return out
}

func notesFor(cfg *Config, tier string) string {
	var n []string
	if tier == "stub-build" {
		n = append(n, "configured Octalyn stub build; channel and fields recovered from RT_RCDATA slots 101..110 (UTF-16LE)")
	}
	if cfg != nil {
		switch cfg.Channel {
		case "telegram":
			n = append(n, "telegram channel: bot token + chat id recovered; format validation ported from the kit's OctalynTGExtractor (no liveness probe — KillStealers forbids network)")
		case "panel":
			n = append(n, "panel channel: host + port recovered (stubs of this template import WINHTTP statically)")
		case "smtp", "discord":
			n = append(n, "channel schema is inferred (no such build in the observed corpus); raw slot values are reported unchanged")
		}
	}
	return strings.Join(n, "; ")
}

// findEmbeddedTemplates scans a kit component for embedded Octalyn stub
// template PEs (MZ header -> plausible e_lfanew -> PE sig -> section table
// containing ".fptable" -> watermark present). Returns descriptive entries
// only; no bytes are carved to disk.
func findEmbeddedTemplates(b []byte) []map[string]any {
	out := []map[string]any{}
	for off := 0; off+0x40 < len(b); off++ {
		if b[off] != 'M' || b[off+1] != 'Z' || off == 0 {
			continue
		}
		e := int(binary.LittleEndian.Uint32(b[off+0x3c:]))
		if e <= 0 || e >= 0x400 || off+e+4 > len(b) || string(b[off+e:off+e+4]) != "PE\x00\x00" {
			continue
		}
		coff := off + e + 4
		if coff+20 > len(b) {
			continue
		}
		nSec := int(binary.LittleEndian.Uint16(b[coff+2 : coff+4]))
		optSize := int(binary.LittleEndian.Uint16(b[coff+16 : coff+18]))
		if optSize < 112 || coff+20+optSize+nSec*40 > len(b) || nSec == 0 || nSec > 96 {
			continue
		}
		secOff := coff + 20 + optSize
		end, hasFp := 0, false
		for i := 0; i < nSec; i++ {
			s := b[secOff+i*40 : secOff+(i+1)*40]
			if bytes.Equal(bytes.TrimRight(s[0:8], "\x00"), []byte(".fptable")) {
				hasFp = true
			}
			raw := int(binary.LittleEndian.Uint32(s[20:24]))
			rawsz := int(binary.LittleEndian.Uint32(s[16:20]))
			if raw+rawsz > end {
				end = raw + rawsz
			}
		}
		if !hasFp || end <= 0 || off+end > len(b) {
			continue
		}
		blob := b[off : off+end]
		if !bytes.Contains(blob, []byte(watermark)) {
			continue
		}
		hint := "telegram (template has no static WINHTTP import)"
		if bytes.Contains(blob, []byte("WINHTTP")) {
			hint = "panel (template statically imports WINHTTP)"
		}
		s := sha256.Sum256(blob)
		out = append(out, map[string]any{
			"type":         "embedded-stub-template",
			"offset":       fmt.Sprintf("%#x", off),
			"size":         end,
			"sha256":       hex.EncodeToString(s[:]),
			"channel_hint": hint,
			"machine":      machStr(binary.LittleEndian.Uint16(b[coff : coff+2])),
			"pe_timestamp": peTimestamp(binary.LittleEndian.Uint32(b[coff+4 : coff+8])),
			"note":         "embedded copy of the Octalyn stub template carried by this kit component; described in JSON only, not written to disk",
		})
		// skip past this image (embedded copies do not nest)
		off += end - 1
	}
	return out
}

// ---- small helpers -------------------------------------------------

func utf16le(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for _, r := range s {
		out = append(out, byte(r), 0)
	}
	return out
}

func slotKeys(m map[uint32]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, fmt.Sprintf("%d", k))
	}
	sort.Strings(ks)
	return ks
}

func machStr(m uint16) string {
	switch m {
	case 0x8664:
		return "x64"
	case 0x14c:
		return "x86"
	case 0xaa64:
		return "arm64"
	default:
		return fmt.Sprintf("%#x", m)
	}
}

func peTimestamp(ts uint32) string {
	// PE timestamps are 32-bit unix seconds (kit observed 2025-04-16 stamps)
	return fmt.Sprintf("%d (%s)", ts, time.Unix(int64(ts), 0).UTC().Format(time.RFC3339))
}
