// SoranStealerExtractor — KillStealers family extractor for the Soran
// Stiller / Soran Stealer builder kit (Russian-language Telegram-C2
// pseudo-builder).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [SoranStealer] progress lines;
//      SoranStealer_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/soran-stealer):
// the kit is a PyInstaller onefile tkinter GUI builder (VMProtect-wrapped;
// the bootloader + CArchive survive unprotected). It writes a generated
// victim "stealer.py" with EXACTLY three plaintext config lines
//
//      TOKEN = '<bot token>'
//      CHAT_ID = '<chat id>'
//      TARGETS = ('tdata', 'ayugramdata', 'discord', 'passwords', 'cookies')
//      # Добавьте сюда логику сбора и отправки данных   (scam marker: the
//      kit ships NO stealing logic — buyer must add it themselves)
//
// The template pieces live as marshal constants of the embedded
// SoranStiller script (CArchive TOC entry name 'SoranStiller', the only
// strong raw anchor). Victim artifacts (generated stealer.py or a
// PyInstaller exe built from it) carry the TOKEN/CHAT_ID/TARGETS
// assignments.
//
// Identification anchors (anchors.json): 'SoranStiller' TOC name (w3,
// raw), 'Sdelano,…Pyinstaller и укажи noconsole' (w2 post-decompress),
// '# Добавьте сюда логику сбора и отправки данных' (w2), 'ayugramdata'
// (w2, 0 hits corpus-wide), MEI cookie + .fptable section (w1). No
// crypto anywhere (plaintext assignments).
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
	toolVersion = "1.0.0"
	familyLabel = "SoranStealer"
)

// Russian anchor (UTF-8): the scam-marker comment appended to the
// generated stealer.py ("add the collection and sending logic yourself").
const ruComment = "Добавьте сюда логику сбора и отправки данных"

type anchor struct {
	val    string
	weight int
}

var anchors = []anchor{
	{"SoranStiller", 3},               // raw TOC entry name (uncompressed bytes)
	{"ayugramdata", 2},                // rare target name, 0 hits corpus-wide
	{"Sdelano, ", 2},                   // success messagebox prefix (post-decompress)
	{ruComment, 2},                     // scam-marker comment (post-decompress)
	{"Stealer Builder", 1},             // GUI title (generic)
	{"Bot Token:", 1},                  // GUI field label
	{"Chat ID:", 1},                    // GUI field label
}

var (
	tokRe    = regexp.MustCompile(`(?m)^TOKEN\s*=\s*'([^']*)'`)
	chatRe   = regexp.MustCompile(`(?m)^CHAT_ID\s*=\s*'([^']*)'`)
	targetRe = regexp.MustCompile(`(?m)^TARGETS\s*=\s*\(([^)]*)\)`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[SoranStealer] usage: soranstealerextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[SoranStealer] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[SoranStealer] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		return handlePE(data, rep)
	}
	return handleVictimText(data, rep)
}

// -------------------------------------------------------- CArchive walk ----

// findCArchiveSoran parses the PyInstaller CArchive handling BOTH cookie
// layouts seen in kit material: the classic 24-byte cookie and the newer
// 88-byte one (magic + 4 BE fields + 64-byte pylib name — this kit is
// Python 3.12 / pyinstaller 6.x). The walk must consume the TOC exactly up
// to the cookie.
func findCArchiveSoran(data []byte) (int, []grabberkit.PyEntry, int) {
	magic := []byte{'M', 'E', 'I', 0o14, 0o13, 0o12, 0o13, 0o16}
	cookiePos := bytes.LastIndex(data, magic)
	if cookiePos < 0 || cookiePos+24 > len(data) {
		return grabberkit.CArchive(data)
	}
	pkgLen := int(binary.BigEndian.Uint32(data[cookiePos+8:]))
	toc := int(binary.BigEndian.Uint32(data[cookiePos+12:]))
	tocLen := int(binary.BigEndian.Uint32(data[cookiePos+16:]))
	pyver := int(binary.BigEndian.Uint32(data[cookiePos+20:]))
	for _, cookieLen := range []int{88, 24, 64} {
		start := cookiePos + cookieLen - pkgLen
		if start < 0 || toc < 0 || tocLen < 18 {
			continue
		}
		if entries := parseTOCAt(data, start+toc, tocLen, cookiePos); len(entries) > 0 {
			return start, entries, pyver
		}
	}
	return grabberkit.CArchive(data)
}

// parseTOCAt walks the big-endian CArchive TOC at tocAbs and requires it
// to end exactly at cookiePos (sanity gate).
func parseTOCAt(data []byte, tocAbs, tocLen, cookiePos int) []grabberkit.PyEntry {
	if tocAbs < 0 || tocAbs+tocLen > len(data) || tocLen < 18 {
		return nil
	}
	end := tocAbs + tocLen
	p := tocAbs
	var entries []grabberkit.PyEntry
	for p+18 <= end {
		entryLen := int(binary.BigEndian.Uint32(data[p:]))
		if entryLen < 18 || p+entryLen > end {
			return nil
		}
		e := grabberkit.PyEntry{
			Pos:       int(binary.BigEndian.Uint32(data[p+4:])),
			CmprLen:   int(binary.BigEndian.Uint32(data[p+8:])),
			UncmprLen: int(binary.BigEndian.Uint32(data[p+12:])),
			Flag:      data[p+16],
			Type:      data[p+17],
			Name:      string(bytes.TrimRight(data[p+18:p+entryLen], "\x00")),
		}
		if e.CmprLen > len(data) || e.CmprLen < 0 || e.Pos < 0 || e.Pos > len(data) {
			return nil
		}
		entries = append(entries, e)
		p += entryLen
	}
	if p != end || end != cookiePos || len(entries) < 2 {
		return nil
	}
	return entries
}

// ------------------------------------------------------------------- PE ----

func handlePE(data []byte, rep *grabberkit.Report) error {
	start, entries, pyver := findCArchiveSoran(data)
	if start == 0 || len(entries) == 0 {
		fmt.Println("[SoranStealer] PE without a readable PyInstaller CArchive; not this family")
		return rep.EmitChecked()
	}
	fmt.Printf("[SoranStealer] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)

	// Identification: raw TOC entry name 'SoranStiller' (w3) or the
	// post-inflation anchors inside the script entry.
	var script *grabberkit.PyEntry
	var scriptBuf []byte
	hasSoranName := false
	for i := range entries {
		if entries[i].Name == "SoranStiller" {
			hasSoranName = true
			script = &entries[i]
		}
	}
	if script != nil {
		if buf, ok := grabberkit.EntryData(data, start, *script); ok {
			scriptBuf = buf
		}
	}
	innerScore, innerHits := 0, []string{}
	if scriptBuf != nil {
		innerScore, innerHits = scoreBytes(scriptBuf)
	}
	if !hasSoranName && !anchorScoreOK(innerScore, innerHits) {
		fmt.Println("[SoranStealer] no SoranStiller TOC entry / soran anchors; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	hits := innerHits
	if hasSoranName {
		hits = append([]string{"SoranStiller(TOC)"}, hits...)
	}
	fmt.Printf("[SoranStealer] identified builder via %s\n", strings.Join(hits, ","))
	rep.Variant = "builder"

	// VMProtect structural marker (.fptable section).
	if pe, err := grabberkit.NewPEFile(data); err == nil {
		for _, s := range pe.Sections {
			if s.Name == ".fptable" {
				rep.Components = append(rep.Components, grabberkit.Comp{
					Type:   "packer",
					Detail: "VMProtect (.fptable section, virtualized entry); bootloader + CArchive survive unprotected"})
			}
		}
	}
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:    "builder",
		Version: fmt.Sprintf("python %d, %d CArchive entries", pyver, len(entries)),
		Detail:  "tkinter 'Stealer Builder' GUI (Bot Token:/Chat ID: fields) writing stealer.py"})

	fields := map[string]string{}
	if scriptBuf != nil {
		// Template pieces = the config scaffold the builder emits.
		fields["output_file"] = "stealer.py"
		fields["config_format"] = "TOKEN = '<tg bot token>' / CHAT_ID = '<id>' / TARGETS = ('tdata','ayugramdata','discord','passwords','cookies')"
		if m := tokRe.FindSubmatch(scriptBuf); m != nil {
			fields["template_token"] = string(m[1])
		}
		if bytes.Contains(scriptBuf, []byte("ayugramdata")) {
			fields["targets_options"] = "tdata, ayugramdata, discord, passwords, cookies"
			rep.Config["targets_options"] = []string{"tdata", "ayugramdata", "discord", "passwords", "cookies"}
		}
		if bytes.Contains(scriptBuf, []byte(ruComment)) {
			fields["scam_marker"] = ruComment + " (kit ships no stealing logic)"
		}
		if m := regexp.MustCompile(`Sdelano[^[:cntrl:]]{0,130}`).Find(scriptBuf); m != nil {
			fields["success_msg"] = string(m)
		}
		if bytes.Contains(scriptBuf, []byte("Заполните Token и Chat ID")) {
			fields["validation_msg"] = "Ошибка / Заполните Token и Chat ID"
		}
	}
	if hasSoranName {
		fields["builder_entry"] = "SoranStiller"
	}
	rep.Config["fields"] = fields
	rep.ConfigNotes = "pseudo-builder kit: generated stealer.py contains only the TOKEN/CHAT_ID/TARGETS scaffold + a RU comment telling the buyer to write the stealing logic; no crypto anywhere"
	fmt.Printf("[SoranStealer] identified=true fields=%d\n", len(fields))
	return rep.EmitChecked()
}

// ------------------------------------------------------------ victim art --

// handleVictimText covers the generated stealer.py victim artifact (or any
// text carrying the same markers).
func handleVictimText(data []byte, rep *grabberkit.Report) error {
	score, hits := scoreBytes(data)
	if score < 4 { // need ≥ the ayugramdata / RU-comment / Sdelano weight
		fmt.Printf("[SoranStealer] anchors insufficient (score %d); not this family\n", score)
		return rep.EmitChecked()
	}
	// family-specific gate: rare anchors required
	if !bytes.Contains(data, []byte("ayugramdata")) &&
		!bytes.Contains(data, []byte(ruComment)) &&
		!bytes.Contains(data, []byte("Sdelano")) {
		fmt.Println("[SoranStealer] no family-specific soran markers; not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true
	fmt.Printf("[SoranStealer] identified victim artifact via %s\n", strings.Join(hits, ","))
	rep.Variant = "built_sample"

	fields := map[string]string{}
	if m := tokRe.FindSubmatch(data); m != nil {
		fields["tg_bot_token"] = string(m[1])
		if grabberkit.IsTelegramToken(string(m[1])) {
			rep.AddIoc(string(m[1]))
		}
	}
	if m := chatRe.FindSubmatch(data); m != nil {
		fields["tg_chat_id"] = string(m[1])
		if grabberkit.IsTelegramChatID(string(m[1])) {
			rep.AddIoc(string(m[1]))
		}
	}
	if m := targetRe.FindSubmatch(data); m != nil {
		fields["targets"] = strings.TrimSpace(string(m[1]))
		rep.Config["targets"] = strings.FieldsFunc(string(m[1]), func(r rune) bool {
			return r == ',' || r == '\'' || r == ' '
		})
	}
	if bytes.Contains(data, []byte(ruComment)) {
		fields["scam_marker"] = ruComment
	}
	rep.Config["fields"] = fields
	fmt.Printf("[SoranStealer] identified=true fields=%d iocs=%d\n", len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// ------------------------------------------------------------- scoring ----

func scoreBytes(data []byte) (int, []string) {
	score := 0
	var hits []string
	for _, a := range anchors {
		if bytes.Contains(data, []byte(a.val)) {
			hits = append(hits, a.val)
			score += a.weight
		}
	}
	// TOKEN/CHAT_ID scaffold pieces of the generated output
	for _, piece := range []string{"TOKEN = '", "CHAT_ID = '", "TARGETS = "} {
		if bytes.Contains(data, []byte(piece)) {
			hits = append(hits, piece)
			score += 1
		}
	}
	return score, hits
}

func anchorScoreOK(score int, hits []string) bool { return score >= 4 }

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
