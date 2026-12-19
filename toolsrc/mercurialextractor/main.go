// MercurialExtractor — KillStealers family extractor for the Mercurial
// Grabber kit (NightfallGT lineage; %INSERT_WEBHOOK% splice-builder
// archetype).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = working
// sample path; stdout = [Mercurial] progress lines; Mercurial_extractor_
// output.json written to the CWD and announced with KSEXTRACT:JSONFILE:
// <path>; exit 0 = ran to completion (even when the sample is not this
// family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/mercurial):
// the builder embeds the whole stub C# source as a raw ASCII managed
// resource (~0x2a000 in .text, Mercurial.Properties.Resources) carrying
// 15 splice placeholders — %INSERT_WEBHOOK% (the only secret, the webhook
// URL) plus %FAKE_ERROR% %HIDE_CONSOLE% %CHECK_DEBUG% %CHECK_REGISTRY%
// %CHECKBOX1..8,10,11. The builder substitutes/splices them and compiles
// via CodeDom csc /win32icon. In a BUILT stub the webhook is a plaintext
// UTF-16 literal in the #US heap; enabled features keep their method
// references (GrabToken / Browser.StealPasswords / GrabIP / StartUp /
// Roblox / Minecraft / Capture / ProductKey / Detect* / HideConsole) in
// #Strings. The builder ships unconfigured (placeholders intact).
//
// Identification is by family-specific anchors per anchors.json only
// (weight-3 embed footer / imgur avatar / operator invite / %CHECKBOXn%
// splice cluster, weight-2 %CHECK_REGISTRY% %HIDE_CONSOLE% %FAKE_ERROR%
// %CHECK_DEBUG%). The lineage-shared %INSERT_WEBHOOK%, "Developer:
// NightfallGT" and ip4.seeip.org never identify this family on their own
// (kudeta + blackcap/muck share them).
//
// Static byte-level parsing only; the sample is never executed. The
// builder/stub PEs in this lineage corrupt SizeOfOptionalHeader as an
// anti-ildasm trick, so the section table is re-read at the standard
// offset when the metadata lookup fails.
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
        familyLabel = "Mercurial"
)

var (
        // splice placeholders documented for this kit all have long tokens
        // (%INSERT_WEBHOOK%, %CHECKBOX1%...); >=4-char token filter keeps binary
        // noise (Costura-compressed DLLs) like %K%/%V% out of the set
        placeholderRe = regexp.MustCompile(`%[A-Z0-9_]{4,}%`)
)

// Family-specific anchors (anchors.json weights). unique=true entries are
// sufficient for identification; shared entries are supporting only.
var (
        anchorFooter    = "Mercurial Grabber | github.com/nightfallgt/mercurial-grabber" // w3 unique
        anchorAvatar    = "https://i.imgur.com/vgxBhmx.png"                             // w3 unique
        anchorInvite    = "discord.gg/e8Qy8JKbUK"                                        // w3 unique
        anchorLineage   = "%INSERT_WEBHOOK%"                                             // w2 SHARED (kudeta/blackcap/muck)
        anchorNightfall = "Developer: NightfallGT"                                       // w2 SHARED (kudeta)
        anchorIPAPI     = "ip4.seeip.org"                                                // w1 SHARED (kudeta/blitzed)
        // w3 unique splice cluster (per anchors.json %CHECKBOX8% is the exemplar)
        spliceUnique = []string{"%CHECKBOX1%", "%CHECKBOX2%", "%CHECKBOX3%", "%CHECKBOX4%",
                "%CHECKBOX5%", "%CHECKBOX6%", "%CHECKBOX7%", "%CHECKBOX8%", "%CHECKBOX10%", "%CHECKBOX11%"}
        spliceAnti = []string{"%CHECK_REGISTRY%", "%HIDE_CONSOLE%", "%FAKE_ERROR%", "%CHECK_DEBUG%"} // w2 unique each
)

// Feature markers left in a BUILT stub's #Strings heap per the analysis
// (each enabled %CHECKBOXn% splice keeps the referenced method).
var featureMarkers = []struct {
        field  string
        marker string
}{
        {"grab_tokens", "GrabToken"},
        {"passwords", "StealPasswords"},
        {"cookies", "StealCookies"},
        {"grab_ip", "GrabIP"},
        {"startup", "StartUp"},
        {"roblox", "Roblox"},
        {"minecraft", "Minecraft"},
        {"screenshot", "Capture"},
        {"product_key", "ProductKey"},
        {"hardware_info", "HardwareInfo"},
}

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[Mercurial] usage: mercurialextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[Mercurial] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[Mercurial] analyzing %s (%d bytes)\n", path, len(data))

        var meta *grabberkit.CLIMeta
        haveMeta := false
        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                if pe, perr := grabberkit.NewPEFile(data); perr == nil {
                        if pe.IsDotNet() {
                                if m, merr := grabberkit.CLIMetadata(pe); merr == nil {
                                        meta, haveMeta = m, true
                                } else if fixSectionsStd(pe, data) { // anti-ildasm: corrupted SizeOfOptionalHeader
                                        fmt.Printf("[Mercurial] standard-offset section re-parse (%v); retrying metadata\n", merr)
                                        if m, merr2 := grabberkit.CLIMetadata(pe); merr2 == nil {
                                                meta, haveMeta = m, true
                                        }
                                }
                        }
                }
        } else {
                fmt.Println("[Mercurial] not a PE file; scanning raw bytes for anchors")
        }

        // ---- identification gate: family-specific anchors only ----
        score, found := anchorScan(data)
        unique := hasUniqueAnchor(found)
        if !unique || score < 2 {
                fmt.Printf("[Mercurial] anchor score %d unique=%v; not this family\n", score, unique)
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[Mercurial] identified via anchors: %v (score=%d)\n", found, score)

        fields := map[string]string{}
        var placeholders []string
        var webhook string

        if haveMeta {
                // BUILT STUB branch: webhook plaintext in the #US heap.
                if us, ok := meta.Stream("#US"); ok {
                        strs := grabberkit.DualWalkUS(us)
                        fmt.Printf("[Mercurial] #US heap: %d user strings\n", len(strs))
                        for _, s := range strs {
                                if grabberkit.IsDiscordWebhook(s.Text) {
                                        webhook = s.Text
                                        break
                                }
                        }
                        // unbuilt/placeholder literals in #US (builder keeps the
                        // %INSERT_WEBHOOK% literal it splices into the stub source)
                        for _, s := range strs {
                                if placeholderRe.MatchString(s.Text) {
                                        placeholders = appendUnique(placeholders, s.Text)
                                }
                        }
                }
        }
        // Builder / source branch: placeholder tokens in the raw ASCII image
        // (embedded stub source blob) or, for unpacked source, plain text.
        for _, s := range grabberkit.ASCIIStrings(data, 4) {
                for _, m := range placeholderRe.FindAllString(s, -1) {
                        placeholders = appendUnique(placeholders, m)
                }
        }

        if webhook != "" {
                // built stub: webhook recovered, features from #Strings markers
                rep.Variant = "built_sample"
                fields["webhook"] = webhook
                rep.AddIoc(webhook)
                if haveMeta {
                        for _, fm := range featureMarkers {
                                if meta.StringsHeapSubstring(fm.marker) {
                                        fields[fm.field] = "enabled"
                                }
                        }
                }
                rep.ConfigNotes = "built stub: operator webhook recovered from the #US heap literal (csc output); feature set from #Strings method markers"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "stub", Detail: "CodeDom csc-compiled Mercurial console stub"})
        } else if len(placeholders) > 0 {
                rep.Variant = "builder"
                for _, p := range placeholders {
                        fields[strings.ToLower(strings.Trim(p, "%"))] = p
                }
                rep.ConfigNotes = "unconfigured builder: embedded stub source keeps all %...% splice placeholders intact; builder substitutes them at build time (webhook + feature splices)"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "builder", Detail: "Mercurial WinForms+Bunifu builder (NightfallGT); stub C# source embedded as managed resource (~0x2a000 .text)"})
                if haveMeta && meta.StringsHeapSubstring("Mercurial.Properties.Resources") {
                        rep.Components = append(rep.Components,
                                grabberkit.Comp{Type: "stub-source", Detail: "embedded C# stub template in Mercurial.Properties.Resources"})
                }
        } else {
                rep.Variant = "source"
                rep.ConfigNotes = "anchors present but no placeholders and no webhook literal (partial/packed artifact)"
        }

        // placeholder set as a flat list too (house pattern)
        if len(placeholders) > 0 {
                rep.Config["placeholders"] = placeholders
        }
        rep.Config["fields"] = fields

        // IOCs carried by every build (analysis §7): operator invite, fixed
        // webhook avatar, IP-geo endpoint.
        if hitAny(data, anchorInvite) {
                rep.AddIoc(anchorInvite)
        }
        if hitAny(data, anchorAvatar) {
                rep.AddIoc(anchorAvatar)
        }
        if hitAny(data, "https://"+anchorIPAPI) {
                rep.AddIoc("https://" + anchorIPAPI)
        } else if hitAny(data, anchorIPAPI) {
                rep.AddIoc(anchorIPAPI)
        }

        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "none (config plaintext)",
                Notes:  "no key material on the config path; victim-data side uses DPAPI + BCrypt AES-GCM for Discord tokens / Chromium v10/v20 values",
        })

        fmt.Printf("[Mercurial] identified=true variant=%s placeholders=%d webhook=%v iocs=%d\n",
                rep.Variant, len(placeholders), webhook != "", countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// anchorScan scores the anchors over the raw image (ASCII + UTF-16).
func anchorScan(data []byte) (int, []string) {
        score := 0
        var found []string
        add := func(s string, w int) {
                score += w
                found = append(found, s)
        }
        if hitAny(data, anchorFooter) {
                add(anchorFooter, 3)
        }
        if hitAny(data, anchorAvatar) {
                add(anchorAvatar, 3)
        }
        if hitAny(data, anchorInvite) {
                add(anchorInvite, 3)
        }
        splices := 0
        for _, s := range spliceUnique {
                if hitAny(data, s) {
                        splices++
                }
        }
        if splices > 0 {
                add(fmt.Sprintf("%%CHECKBOXn%% cluster (%d markers)", splices), 3)
        }
        for _, s := range spliceAnti {
                if hitAny(data, s) {
                        add(s, 2)
                }
        }
        // supporting-only lineage markers (never sufficient — see header)
        if hitAny(data, anchorLineage) {
                add(anchorLineage+" (lineage, supporting only)", 2)
        }
        if hitAny(data, anchorNightfall) {
                add(anchorNightfall+" (lineage, supporting only)", 2)
        }
        if hitAny(data, anchorIPAPI) {
                add(anchorIPAPI+" (shared, supporting only)", 1)
        }
        return score, found
}

// hasUniqueAnchor reports whether at least one non-lineage-shared anchor
// fired (footer / avatar / invite / splice markers).
func hasUniqueAnchor(found []string) bool {
        for _, f := range found {
                if strings.Contains(f, "supporting only") {
                        continue
                }
                return true
        }
        return false
}

func hitAny(data []byte, s string) bool {
        return bytes.Contains(data, []byte(s)) || len(grabberkit.FindWide(data, s)) > 0
}

func appendUnique(list []string, v string) []string {
        for _, x := range list {
                if x == v {
                        return list
                }
        }
        return append(list, v)
}

// fixSectionsStd re-reads the section table at the standard PE32/PE32+
// optional-header size (e_lfanew+24+224 / +240), working around the
// documented anti-ildasm SizeOfOptionalHeader corruption of this lineage.
// Returns true when the section set changed.
func fixSectionsStd(pe *grabberkit.PEFile, data []byte) bool {
        if len(data) < 0x40 {
                return false
        }
        peOff := int(binary.LittleEndian.Uint32(data[0x3c:]))
        if peOff+26 > len(data) || string(data[peOff:peOff+4]) != "PE\x00\x00" {
                return false
        }
        magic := binary.LittleEndian.Uint16(data[peOff+24:])
        stdOpt := 224 // PE32
        if magic == 0x20b {
                stdOpt = 240 // PE32+
        }
        numSec := int(binary.LittleEndian.Uint16(data[peOff+6:]))
        secOff := peOff + 24 + stdOpt
        var secs []grabberkit.PESection
        valid := true
        for i := 0; i < numSec; i++ {
                so := secOff + i*40
                if so+40 > len(data) {
                        valid = false
                        break
                }
                name := string(bytes.TrimRight(data[so:so+8], "\x00"))
                if name == "" || !grabberkit.IsMostlyPrintable([]byte(name)) {
                        valid = false
                        break
                }
                s := grabberkit.PESection{
                        Name:        name,
                        VirtualSize: binary.LittleEndian.Uint32(data[so+8:]),
                        VirtualAddr: binary.LittleEndian.Uint32(data[so+12:]),
                        RawSize:     binary.LittleEndian.Uint32(data[so+16:]),
                        RawPtr:      binary.LittleEndian.Uint32(data[so+20:]),
                        Characteris: binary.LittleEndian.Uint32(data[so+36:]),
                }
                if s.RawPtr != 0 && int64(s.RawPtr)+int64(s.RawSize) > int64(len(data)) {
                        valid = false
                        break
                }
                secs = append(secs, s)
        }
        if !valid || len(secs) == 0 || sameSections(pe.Sections, secs) {
                return false
        }
        pe.Sections = secs
        return true
}

func sameSections(a, b []grabberkit.PESection) bool {
        if len(a) != len(b) {
                return false
        }
        for i := range a {
                if a[i] != b[i] {
                        return false
                }
        }
        return true
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
