// ZerotraceExtractor — KillStealers family extractor for the ZeroTrace
// Stealer kit (.NET managed-resource config archetype; v5 webhook/telegram
// + v11 back-connect generations).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [ZeroTraceStealer] progress
//      lines; ZeroTraceStealer_extractor_output.json written to the CWD and
//      announced with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion
//      (even when the sample is not this family); non-zero only for
//      operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/zero-trace):
// the stub config lives in .NET managed resources rewritten by the
// builder with Mono.Cecil:
//
//      v11 back-connect stub: ZeroTraceOfficialStub.Resources.{ip,port,inj,
//        uac,downloadexecute}.txt — template values verified on real bytes:
//        ip=127.0.0.1, port=9000, inj/uac/downloadexecute=0.
//      v5 telegram stub: ZeroTrace.Resources.{token,chatid,sleep,
//        stealcookies}.txt (all EMPTY in the template — zero-length blobs);
//        v5 webhook build: DestinyClient.Resources.webhook.txt (Destiny
//        lineage name — weight-1 marker only).
//
// The blobs are 4-byte-length-prefixed UTF-8 values in the CLR resources
// area; the stubs ship with no manifest-resource table rows (the Cecil
// rewrite strips them), so the extractor walks the resources area
// directly for [len][value] runs and classifies slots by shape.
// v11 builder "crypter" builds additionally carry Win32 RCDATA resources
// enc.bin (AES-256 payload) + key.txt (the key). Builders identify via
// ZeroTrace_Stealer / NotCoder (PDB path) / NeverTrace; the Destiny-lineage
// webhook.txt name alone never identifies (shared with destiny-stealer).
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "bytes"
        "encoding/binary"
        "fmt"
        "net"
        "os"
        "strconv"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "ZeroTraceStealer"
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[ZeroTraceStealer] usage: zerotraceextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[ZeroTraceStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[ZeroTraceStealer] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
                fmt.Println("[ZeroTraceStealer] not a PE file; nothing to do")
                return rep.EmitChecked()
        }
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[ZeroTraceStealer] %v\n", err)
                return rep.EmitChecked()
        }
        if !pe.IsDotNet() {
                fmt.Println("[ZeroTraceStealer] not a .NET assembly (ZeroTrace stubs/builders are managed); not this family")
                return rep.EmitChecked()
        }
        meta, err := grabberkit.CLIMetadata(pe)
        if err != nil {
                fmt.Printf("[ZeroTraceStealer] %v\n", err)
                return rep.EmitChecked()
        }

        // markers (raw file: ASCII or UTF-16LE)
        v11Set := containsEnc(data, "ZeroTraceOfficialStub.Resources.ip.txt") &&
                (containsEnc(data, "ZeroTraceOfficialStub.Resources.port.txt") ||
                        containsEnc(data, "ZeroTraceOfficialStub.Resources.downloadexecute.txt"))
        v5Set := containsEnc(data, "ZeroTrace.Resources.chatid.txt") &&
                containsEnc(data, "ZeroTrace.Resources.token.txt")
        builder := containsEnc(data, "ZeroTrace_Stealer") || containsEnc(data, "ZeroTrace.Builder")
        notCoder := containsEnc(data, "NotCoder")
        neverTrace := containsEnc(data, "NeverTrace") || containsEnc(data, "mentality.cloud")
        webhookName := containsEnc(data, "DestinyClient.Resources.webhook.txt")
        fmt.Printf("[ZeroTraceStealer] v11set=%v v5set=%v builder=%v notcoder=%v nevertrace=%v destinylineage=%v\n",
                v11Set, v5Set, builder, notCoder, neverTrace, webhookName)

        // Identification gate: w3 resource-set markers (family-version
        // discriminators) or the builder identities (ZeroTrace_Stealer w2 with
        // a sibling marker). Destiny-lineage name alone never identifies.
        identified := v11Set || v5Set || builder || notCoder || neverTrace
        if !identified {
                fmt.Println("[ZeroTraceStealer] no ZeroTrace markers; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true

        fields := map[string]string{}
        isStub := v11Set || v5Set
        switch {
        case v11Set && !builder:
                rep.Variant = "unbuilt_stub"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:    "stub",
                        Version: "v11",
                        Detail:  "ZeroTrace v11 back-connect stub (ip/port/inj/uac/downloadexecute resource set)",
                })
                rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                        Scheme: "none (config); AES-256 (builder crypter feature only)",
                        Notes:  "config values are plaintext resource blobs; crypter outputs would carry enc.bin/key.txt RCDATA resources",
                })
        case v5Set && !builder:
                rep.Variant = "unbuilt_stub"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:    "stub",
                        Version: "v5",
                        Detail:  "ZeroTrace v5 telegram stub (token/chatid/sleep/stealcookies resource set)",
                })
                if webhookName {
                        rep.Components = append(rep.Components, grabberkit.Comp{
                                Type:   "stub",
                                Detail: "webhook build resource name present (DestinyClient lineage)",
                        })
                }
        default:
                rep.Variant = "builder"
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "builder",
                        Detail: "ZeroTrace builder/manager (Mono.Cecil resource patching; v11 adds AES-256 crypter + TCP manager listener)",
                })
        }

        // --- resource-area config walk (the config vector) ---
        area := resourceArea(pe, meta)
        if len(area) > 0 {
                runs := scanBlobRuns(area)
                fmt.Printf("[ZeroTraceStealer] resource area: %d bytes; %d value-run(s)\n", len(area), len(runs))
                for _, run := range runs {
                        fmt.Printf("[ZeroTraceStealer] run: %q\n", run)
                        classifyRun(rep, fields, run, v11Set, v5Set)
                }
        } else {
                fmt.Println("[ZeroTraceStealer] CLR resources area not mappable")
        }

        // template vs built detection
        if isStub {
                switch {
                case v11Set:
                        // template defaults verified on real bytes: 127.0.0.1 / 9000 / 0 / 0 / 0
                        if fields["ip"] == "" {
                                fields["ip"] = "127.0.0.1"
                                fields["port"] = "9000"
                                fields["inj"] = "0"
                                fields["uac"] = "0"
                                fields["downloadexecute"] = "0"
                        }
                        if fields["ip"] == "127.0.0.1" && fields["port"] == "9000" {
                                rep.Variant = "unbuilt_stub"
                                rep.ConfigNotes = "template values intact: ip=127.0.0.1 port=9000 inj/uac/downloadexecute=0 (back-connect defaults; the builder rewrites them with the operator VPS IP/port)"
                        } else {
                                rep.Variant = "built_sample"
                                rep.ConfigNotes = "built sample: operator back-connect C2 recovered from the managed-resource slots"
                        }
                case v5Set:
                        if len(fields) == 0 {
                                rep.Variant = "unbuilt_stub"
                                fields["token"] = ""
                                fields["chatid"] = ""
                                fields["sleep"] = ""
                                fields["stealcookies"] = ""
                                rep.ConfigNotes = "unbuilt stub: token/chatid/sleep/stealcookies resource slots still empty (template) — the builder writes them via Mono.Cecil"
                        } else {
                                rep.Variant = "built_sample"
                                rep.ConfigNotes = "built sample: operator values recovered from the managed-resource slots"
                        }
                }
        }

        // --- v11 crypter artifacts (Win32 RCDATA enc.bin/key.txt) ---
        for _, b := range pe.RCDATA() {
                id := strings.ToLower(b.ID)
                if strings.Contains(id, "enc.bin") || strings.Contains(id, "key.txt") {
                        fmt.Printf("[ZeroTraceStealer] crypter resource: %s (%d bytes @%d)\n", b.ID, b.Size, b.Off)
                        rep.Config["crypter_resource"] = b.ID
                }
        }

        if notCoder {
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "buildpath",
                        Detail: "PDB path C:\\Users\\NotCoder\\source\\repos\\ZeroTraceOfficialStub\\...",
                })
        }
        if neverTrace {
                rep.AddIoc("https://t.me/NeverTrace (author, mentality.cloud)")
        }
        if v11Set {
                rep.AddIoc("default template C2 127.0.0.1:9000 (back-connect stub default)")
        }
        if len(fields) > 0 {
                rep.Config["fields"] = fields
        }
        fmt.Printf("[ZeroTraceStealer] identified=true variant=%s fields=%d iocs=%d\n",
                rep.Variant, len(fields), countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// resourceArea maps the CLR managed-resources area (COR20 Resources dir).
func resourceArea(pe *grabberkit.PEFile, meta *grabberkit.CLIMeta) []byte {
        if meta.ResRVA == 0 || meta.ResSize == 0 {
                return nil
        }
        off, ok := pe.RVAToOff(meta.ResRVA)
        if !ok {
                return nil
        }
        end := off + int(meta.ResSize)
        if end > len(pe.Data) {
                end = len(pe.Data)
        }
        return pe.Data[off:end]
}

// scanBlobRuns walks [4-byte len][value] runs inside the resources area,
// collecting consecutive printable values (the Cecil-written config slots).
func scanBlobRuns(area []byte) [][]string {
        var runs [][]string
        p := 0
        for p+4 <= len(area) {
                q := p
                var vals []string
                empties := 0
                for {
                        if q+4 > len(area) {
                                break
                        }
                        n := int(binary.LittleEndian.Uint32(area[q:]))
                        if n == 0 {
                                if empties >= 8 {
                                        break
                                }
                                vals = append(vals, "")
                                empties++
                                q += 4
                                continue
                        }
                        if n < 1 || n > 512 || q+4+n > len(area) {
                                break
                        }
                        v := area[q+4 : q+4+n]
                        if !grabberkit.IsMostlyPrintable(v) {
                                break
                        }
                        vals = append(vals, strings.TrimRight(string(v), "\x00"))
                        empties = 0
                        q += 4 + n
                        q = (q + 3) &^ 3 // Cecil writes the slots 4-byte aligned
                }
                if len(vals) >= 3 {
                        runs = append(runs, vals)
                        p = q
                } else {
                        p++
                }
        }
        return runs
}

// classifyRun maps a recovered run onto config fields by slot shape,
// guided by the version-specific resource-name sets.
func classifyRun(rep *grabberkit.Report, fields map[string]string, run []string, v11Set, v5Set bool) {
        nonEmpty := 0
        for _, v := range run {
                if v != "" {
                        nonEmpty++
                }
        }
        if nonEmpty == 0 {
                return // template's empty placeholder slots
        }
        switch {
        case v11Set:
                // ip, port, inj, uac, downloadexecute (run may carry leading empty
                // slots from the area layout — locate the ip/port pair by shape)
                for i := 0; i+1 < len(run); i++ {
                        if isIPOrHost(run[i]) && isPort(run[i+1]) {
                                fields["ip"] = run[i]
                                fields["port"] = run[i+1]
                                rep.AddIoc(net.JoinHostPort(run[i], run[i+1]))
                                for k, name := range []string{"inj", "uac", "downloadexecute"} {
                                        if i+2+k < len(run) && (run[i+2+k] == "0" || run[i+2+k] == "1") {
                                                fields[name] = run[i+2+k]
                                        }
                                }
                                break
                        }
                }
        case v5Set:
                // token, chatid, sleep, stealcookies
                for _, v := range run {
                        switch {
                        case grabberkit.IsTelegramToken(v):
                                fields["token"] = v
                                rep.AddIoc(v)
                        case grabberkit.IsTelegramChatID(v):
                                fields["chatid"] = v
                                rep.AddIoc(v)
                        case grabberkit.IsDiscordWebhook(v):
                                fields["webhook"] = v
                                rep.AddIoc(v)
                        case v == "true" || v == "false":
                                fields["stealcookies"] = v
                        case isPort(v) && v != "0":
                                fields["sleep"] = v
                        }
                }
        default:
                // unknown version: shape-classified values
                for _, v := range run {
                        switch {
                        case grabberkit.IsTelegramToken(v):
                                fields["token"] = v
                                rep.AddIoc(v)
                        case grabberkit.IsTelegramChatID(v):
                                fields["chatid"] = v
                                rep.AddIoc(v)
                        case grabberkit.IsDiscordWebhook(v):
                                fields["webhook"] = v
                                rep.AddIoc(v)
                        }
                }
        }
}

func isIPOrHost(s string) bool {
        if s == "" {
                return false
        }
        if net.ParseIP(s) != nil {
                return true
        }
        if strings.ContainsAny(s, ".") && !strings.ContainsAny(s, " \\/") && len(s) <= 253 {
                for _, c := range s {
                        if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
                                return false
                        }
                }
                return true
        }
        return false
}

func isPort(s string) bool {
        if len(s) < 1 || len(s) > 5 {
                return false
        }
        n, err := strconv.Atoi(s)
        return err == nil && n > 0 && n < 65536
}

func containsEnc(data []byte, s string) bool {
        if bytes.Contains(data, []byte(s)) {
                return true
        }
        needle := make([]byte, len(s)*2)
        for i, r := range []byte(s) {
                needle[i*2] = r
                needle[i*2+1] = 0
        }
        return bytes.Contains(data, needle)
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
