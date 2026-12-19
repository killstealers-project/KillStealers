// NullPointStealerExtractor — KillStealers family extractor for the
// Nullpoint Stealer kit (builder + ZeroTrace-branded stub; Destiny/Stealerium
// lineage; Cecil raw-resource config archetype).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = working
// sample path; stdout = [NullPoint] progress lines; NullPoint_extractor_
// output.json written to the CWD and announced with KSEXTRACT:JSONFILE:<path>;
// exit 0 = ran to completion (even when the sample is not this family);
// non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/nullpoint-stealer):
// the builder (WinForms+DevExpress, namespace Stealerium.Builder, Mono.Cecil)
// injects the operator config into the stub as raw UTF-8 managed resources —
// 'ZeroTrace.Resources.ip.txt' (C2 IP/DNS), '.port.txt' (TCP port), '.inj.txt'
// (injection target, "NOTHING" = disabled) — via UpdateResource (Cecil
// remove+re-add). The shipped template stub carries its defaults in the
// 'ZeroTrace.Properties.Resources.resources' BEEFCACE .resources blob
// (UTF-16 names ip/port/inj/hwid; verified template values ip=127.0.0.1
// port=9000). The stub uploads AES+HMAC-encrypted zipped logs to ip:port
// over TCP. Config crypto: none (plaintext UTF-8 injection).
//
// Identification uses family-specific anchors per anchors.json, with an
// I2-b direct FP check against the zero-trace corpus: 'ZeroTrace.Resources
// .ip.txt' (w3, unique — the Cecil config slot), 'nullico' (w2 unique brand)
// and 'Nullpoint Stealer.exe' (w2 unique self-name) are sufficient;
// 'ZeroTrace.Stub' (present in the zero-trace family's stub too) and
// 'Stealerium.Builder' (Stealerium/Destiny lineage) are supporting only and
// never identify this family on their own.
//
// Static byte-level parsing only; the sample is never executed.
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
        familyLabel = "NullPoint"
)

// Config resource slots written by the builder (Cecil UpdateResource).
const (
        slotIP   = "ZeroTrace.Resources.ip.txt"
        slotPort = "ZeroTrace.Resources.port.txt"
        slotInj  = "ZeroTrace.Resources.inj.txt"
        slotHwid = "ZeroTrace.Resources.hwid.txt"
        // template .resources blob (BEEFCACE)
        templateResName = "ZeroTrace.Properties.Resources"
)

var (
        tgHandleRe = regexp.MustCompile(`(?i)(?:telegram|channel|group|dev)\s*:?\s*(@[A-Za-z0-9_]{4,})`)
        ipv4Re     = regexp.MustCompile(`^(?:\d{1,3}\.){3}\d{1,3}$`)
        dnsRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{2,62}$`)
        portRe     = regexp.MustCompile(`^\d{1,5}$`)
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[NullPoint] usage: nullpointstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[NullPoint] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[NullPoint] analyzing %s (%d bytes)\n", path, len(data))

        // ---- identification: family-specific anchors only ----
        hasIPSlot := hitAny(data, slotIP)
        hasPortSlot := hitAny(data, slotPort)
        hasInjSlot := hitAny(data, slotInj)
        hasNullico := hitAny(data, "nullico")
        hasSelfName := bytes.Contains(data, []byte("Nullpoint Stealer.exe"))
        hasBuilderNS := hitAny(data, "Stealerium.Builder") // lineage: Stealerium/Destiny
        hasZTStub := hitAny(data, "ZeroTrace.Stub")         // shared with zero-trace family
        var support []string
        if hasZTStub {
                support = append(support, "ZeroTrace.Stub (shared with zero-trace family)")
        }
        if hasBuilderNS {
                support = append(support, "Stealerium.Builder (Stealerium/Destiny lineage)")
        }
        if !(hasIPSlot || hasNullico || hasSelfName) {
                fmt.Printf("[NullPoint] no family anchors (ip.txt slot=%v nullico=%v self-name=%v; support=%v); not this family\n",
                        hasIPSlot, hasNullico, hasSelfName, support)
                return rep.EmitChecked()
        }
        rep.Identified = true

        // ---- branch: builder vs stub ----
        if hasNullico || hasSelfName || hasBuilderNS {
                return builderBranch(rep, data, hasIPSlot, hasPortSlot, hasInjSlot, support)
        }
        return stubBranch(rep, data, path, support)
}

// builderBranch handles the 102MB WinForms+DevExpress builder/panel.
func builderBranch(rep *grabberkit.Report, data []byte, hasIP, hasPort, hasInj bool, support []string) error {
        fmt.Println("[NullPoint] builder/panel artifact (nullico / Stealerium.Builder namespace)")
        rep.Variant = "builder"
        rep.Components = append(rep.Components,
                grabberkit.Comp{Type: "builder", Detail: "Nullpoint Stealer.exe — WinForms+DevExpress panel; Stealerium.Builder Build.UpdateIPAndPort injects ip/port/inj via Mono.Cecil (Destiny-fork lineage)"},
                grabberkit.Comp{Type: "stub", Detail: "loads \\\\Stub\\\\ZeroStub.exe at build time (ZeroTrace-branded console stub)"})
        slots := []string{}
        for _, ok := range []struct {
                b    bool
                name string
        }{{hasIP, slotIP}, {hasPort, slotPort}, {hasInj, slotInj}} {
                if ok.b {
                        slots = append(slots, ok.name)
                }
        }
        rep.Config["injection_slots"] = slots
        rep.ConfigNotes = "builder: config entered at runtime (textEdit fields) and injected as raw UTF-8 Cecil resources into the stub; no operator config persisted in the builder"
        if len(support) > 0 {
                rep.Notes = "supporting markers: " + strings.Join(support, "; ")
        }

        // builder-side branding IOCs (wide strings): ZeroTrace panel github,
        // telegram channels, Destiny-lineage dev handle
        seen := map[string]bool{}
        for _, s := range grabberkit.WideStrings(data, 8) {
                if !strings.Contains(s, "ZeroTrace") && !strings.Contains(s, "Destiny") {
                        continue
                }
                if grabberkit.IsHTTPURL(strings.TrimSpace(s)) && !strings.Contains(s, " ") {
                        rep.AddIoc(strings.TrimSpace(s))
                        continue
                }
                if m := tgHandleRe.FindStringSubmatch(s); m != nil {
                        if !seen[m[1]] {
                                seen[m[1]] = true
                                rep.AddIoc(m[1])
                        }
                }
        }
        fmt.Printf("[NullPoint] identified=true variant=builder slots=%d iocs=%d\n",
                len(slots), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// stubBranch handles the ZeroTrace-branded stub (template or operator-built).
func stubBranch(rep *grabberkit.Report, data []byte, path string, support []string) error {
        fmt.Println("[NullPoint] ZeroTrace stub artifact (config resource slots present)")
        rep.Components = append(rep.Components,
                grabberkit.Comp{Type: "stub", Detail: "ZeroTrace-branded console stub; TCP upload of AES+HMAC-encrypted zipped logs to ip:port"})

        fields := map[string]string{}
        injected := map[string]string{} // operator values from Cecil-injected raw resources

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                if pe, err := grabberkit.NewPEFile(data); err == nil && pe.IsDotNet() {
                        if meta, err := grabberkit.CLIMetadata(pe); err == nil {
                                // 1) named manifest resources (operator-injected raw UTF-8 slots)
                                if t, terr := meta.T(); terr == nil {
                                        for _, r := range t.ManifestResources() {
                                                switch r.Name {
                                                case slotIP, slotPort, slotInj, slotHwid:
                                                        if blob := t.ManagedResourceBlob(pe, r.Name); len(blob) > 0 {
                                                                v := strings.TrimSpace(string(blob))
                                                                if grabberkit.IsMostlyPrintable(blob) && v != "" {
                                                                        injected[strings.TrimSuffix(strings.TrimPrefix(r.Name, "ZeroTrace.Resources."), ".txt")] = v
                                                                }
                                                        }
                                                }
                                        }
                                        // 2) template .resources blob by manifest name
                                        if blob := t.ManagedResourceBlob(pe, templateResName); len(blob) > 4 {
                                                readTemplateEntries(rep, fields, blob, "manifest resource "+templateResName)
                                        }
                                }
                                // 3) managed-resources heap walk: template blob via raw
                                // BEEFCACE search + unclaimed raw blobs (built stubs with a
                                // faked/unwalkable ManifestResource table)
                                if off, ok := pe.RVAToOff(meta.ResRVA); ok && meta.ResSize > 0 {
                                        heapEnd := off + int(meta.ResSize)
                                        if heapEnd > len(data) {
                                                heapEnd = len(data)
                                        }
                                        walkResourceHeap(rep, fields, injected, data, off, heapEnd)
                                }
                        }
                }
        }
        // raw fallback if the PE walk found nothing at all (e.g. dump/truncated)
        if len(fields) == 0 && len(injected) == 0 {
                for _, i := range grabberkit.FindASCII(data, "BE\xEF\xCA\xCE") {
                        _ = i
                        break
                }
                if idx := bytes.Index(data, []byte{0xCE, 0xCA, 0xEF, 0xBE}); idx >= 0 {
                        // take the first BEEFCACE blob and parse as far as it goes
                        end := idx + 4096
                        if end > len(data) {
                                end = len(data)
                        }
                        readTemplateEntries(rep, fields, data[idx:end], "raw BEEFCACE scan")
                }
        }

        // merge: injected (operator) values win over template defaults
        var iocC2 []string
        for k, v := range injected {
                fields[k] = v
                if k == "ip" || k == "port" {
                        iocC2 = append(iocC2, v)
                }
        }

        switch {
        case len(injected) > 0:
                rep.Variant = "built_sample"
                rep.ConfigNotes = "built stub: operator values recovered from the Cecil-injected raw resources (ZeroTrace.Resources.*.txt)"
        case len(fields) > 0:
                rep.Variant = "stub_template"
                rep.ConfigNotes = "unbuilt template stub: defaults from the ZeroTrace.Properties.Resources .resources blob (builder injects ip/port/inj via Cecil at build time)"
        default:
                rep.Variant = "stub"
                rep.ConfigNotes = "config slots present but no resource blobs recovered"
        }
        rep.Config["fields"] = fields

        // C2 IOC: ip:port pair when both known
        if ip := fields["ip"]; ip != "" {
                if p := fields["port"]; p != "" {
                        c2 := ip + ":" + p
                        fmt.Printf("[NullPoint] stub C2 = %s\n", c2)
                        rep.AddIoc(c2)
                        if c2 == "127.0.0.1:9000" {
                                rep.ConfigNotes += " [template C2 127.0.0.1:9000 — kit default, not an operator endpoint]"
                        }
                }
        }
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "none on config injection (plaintext UTF-8 resources)",
                Notes:  "stub-internal report encryption: RijndaelManaged/AesManaged + HMACSHA1/SHA256 + DPAPI browser-decrypt; key material not statically recoverable",
        })
        if len(support) > 0 {
                rep.Notes = "supporting markers: " + strings.Join(support, "; ")
        }
        fmt.Printf("[NullPoint] identified=true variant=%s fields=%d injected=%d iocs=%d\n",
                rep.Variant, len(fields), len(injected), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// walkResourceHeap walks the managed-resources heap ([u32 len][blob] entries):
// the BEEFCACE blob = template .resources; unclaimed printable blobs =
// Cecil-injected raw operator values (ip/port/inj).
func walkResourceHeap(rep *grabberkit.Report, fields, injected map[string]string, data []byte, off, end int) {
        p := off
        var rawCandidates []string
        for p+4 <= end {
                ln := int(binary.LittleEndian.Uint32(data[p:]))
                if ln < 0 || p+4+ln > end {
                        break
                }
                blob := data[p+4 : p+4+ln]
                if len(blob) >= 4 && binary.LittleEndian.Uint32(blob[0:]) == 0xBEEFCACE {
                        readTemplateEntries(rep, fields, blob, "resource heap BEEFCACE blob")
                } else if ln >= 1 && ln <= 64 && grabberkit.IsMostlyPrintable(blob) {
                        v := strings.TrimSpace(string(blob))
                        if v != "" {
                                rawCandidates = append(rawCandidates, v)
                        }
                }
                p += 4 + ln
        }
        // classify raw candidates into slots; drop exact duplicates of template
        // values (the .resources v1 data section re-encodes the same values)
        for _, v := range rawCandidates {
                if fields["ip"] == v || fields["port"] == v || fields["inj"] == v || fields["hwid"] == v {
                        continue
                }
                switch {
                case ipv4Re.MatchString(v) || (dnsRe.MatchString(v) && strings.Count(v, ".") >= 1):
                        if _, ok := injected["ip"]; !ok {
                                injected["ip"] = v
                        }
                case portRe.MatchString(v):
                        if _, ok := injected["port"]; !ok {
                                injected["port"] = v
                        }
                default:
                        if _, ok := injected["inj"]; !ok {
                                injected["inj"] = v
                        }
                }
        }
}

// readTemplateEntries parses a .NET v2 .resources blob (BEEFCACE) and fills
// fields with the ip/port/inj/hwid entries.
func readTemplateEntries(rep *grabberkit.Report, fields map[string]string, blob []byte, src string) {
        entries, ok := parseResourcesV2(blob)
        if !ok {
                return
        }
        for _, e := range entries {
                switch e.Name {
                case "ip", "port", "inj", "hwid":
                        if _, exists := fields[e.Name]; !exists {
                                fields[e.Name] = e.Value
                        }
                }
        }
        fmt.Printf("[NullPoint] .resources blob (%s): %d entries\n", src, len(entries))
        rep.Components = append(rep.Components,
                grabberkit.Comp{Type: "resources", Detail: "ZeroTrace.Properties.Resources .resources blob: template defaults (" + src + ")"})
}

type resEntry struct {
        Name  string
        Value string
}

// parseResourcesV2 decodes the v2 .NET .resources layout:
//
//      [magic BEEFCACE][u32][u32][7bit+ASCII readerType][7bit+ASCII setType]
//      [u32 version][u32 numResources][u32 numTypes]
//      "PADPADP" + padding, [hashes: numRes*u32][name offsets: numRes*u32]
//      [u32 dataSectionOffset]  (blob-relative)
//      names: numRes x [7bit byteLen][UTF-16 name][u32 dataOffset]
//      data section entries: [7bit typeCode][7bit byteLen][bytes] (typeCode 1 = string)
func parseResourcesV2(blob []byte) ([]resEntry, bool) {
        if len(blob) < 16 || binary.LittleEndian.Uint32(blob[0:]) != 0xBEEFCACE {
                return nil, false
        }
        padIdx := bytes.Index(blob, []byte("PADPADP"))
        if padIdx < 20 {
                return nil, false
        }
        numRes := int(binary.LittleEndian.Uint32(blob[padIdx-8:]))
        if numRes < 1 || numRes > 4096 {
                return nil, false
        }
        p := padIdx + 7 // hash table (skipped) starts right after PADPADP
        p += numRes * 4 // hashes
        p += numRes * 4 // name offsets
        if p+4 > len(blob) {
                return nil, false
        }
        dataOff := int(binary.LittleEndian.Uint32(blob[p:]))
        p += 4 // dataSectionOffset u32
        if dataOff <= 0 || dataOff >= len(blob) {
                return nil, false
        }
        var out []resEntry
        for i := 0; i < numRes && p < len(blob); i++ {
                ln, hdr := read7bit(blob[p:])
                if ln <= 0 || p+hdr+ln > len(blob) {
                        return out, len(out) > 0
                }
                name := decodeUTF16(blob[p+hdr : p+hdr+ln])
                q := p + hdr + ln
                if q+4 > len(blob) {
                        return out, len(out) > 0
                }
                doff := int(binary.LittleEndian.Uint32(blob[q:]))
                p = q + 4
                // value at dataOff + doff: [7bit typeCode][7bit byteLen][bytes]
                v := ""
                if vOff := dataOff + doff; vOff < len(blob) {
                        tc, h1 := read7bit(blob[vOff:])
                        if tc == 1 && vOff+h1 < len(blob) {
                                vln, h2 := read7bit(blob[vOff+h1:])
                                if vln >= 0 && vOff+h1+h2+vln <= len(blob) {
                                        v = string(blob[vOff+h1+h2 : vOff+h1+h2+vln])
                                }
                        }
                }
                out = append(out, resEntry{Name: name, Value: v})
        }
        return out, true
}

func read7bit(b []byte) (int, int) {
        v, n := 0, 0
        for n < len(b) && n < 5 {
                c := b[n]
                n++
                v |= int(c&0x7F) << uint(7*(n-1))
                if c&0x80 == 0 {
                        break
                }
        }
        return v, n
}

func decodeUTF16(b []byte) string {
        var sb strings.Builder
        for i := 0; i+1 < len(b); i += 2 {
                r := rune(binary.LittleEndian.Uint16(b[i:]))
                if r != 0 {
                        sb.WriteRune(r)
                }
        }
        return sb.String()
}

func hitAny(data []byte, s string) bool {
        return bytes.Contains(data, []byte(s)) || len(grabberkit.FindWide(data, s)) > 0
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
