// PirateStealerExtractor — KillStealers family extractor for the
// PirateStealer / PirateMonster kit (Stanley-GF Discord-injection token
// stealer; single-ldstr webhook slot archetype).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3): argv[1] = working
// sample path; stdout = [PirateStealer] progress lines; PirateStealer_
// extractor_output.json written to the CWD and announced with
// KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
// sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/piratestealer):
// the ONLY config field is PirateMonsterInjector.Settings.Webhook (static
// string), set in the type's .cctor by a single ldstr. In the unpatched
// kit stub the slot holds the author taunt "come on noob there no virus."
// (#US token 0x70000001; .cctor IL 2e 72 01 00 00 70 80 01 00 00 04 2a at
// file offset 0x259 of the kit stub); the builder (Mono.Cecil via Costura)
// replaces the ldstr operand with the operator's webhook URL. The stub
// then downloads injection.js from raw.githubusercontent.com/Stanley-GF/
// PirateStealer, substitutes %WEBHOOK_LINK% with Settings.Webhook and hooks
// Discord's discord_desktop_core (PirateStealerBTW folder) + patches
// betterdiscord.asar. No crypto anywhere in the kit.
//
// Identification uses family-specific anchors per anchors.json only:
// weight-3 wide payload URL (survives shipped builds), weight-2 unique
// 'come on noob there no virus.' and 'PirateMonsterInjector'. The
// lineage-shared markers (PirateStealerBTW, hex constants 7374616e6c6579
// 6973676f64 / 6170692f776562686f6f6b73 — shared with the Intersel
// derivative) and bare 'PirateStealer' (mentioned in other kits' READMEs)
// are supporting only and never identify this family.
//
// Static byte-level parsing only; the sample is never executed.
package main

import (
        "bytes"
        "fmt"
        "os"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "PirateStealer"
)

// family-specific anchors (anchors.json).
var (
        anchorPayloadURL = "https://raw.githubusercontent.com/Stanley-GF/PirateStealer/main/src/Injection/injection" // w3 unique
        anchorTaunt      = "come on noob there no virus."                                                          // w2 unique (kit stub default)
        anchorNamespace  = "PirateMonsterInjector"                                                                  // w2 unique (stub+builder)
        // lineage-shared with the Intersel derivative — supporting only
        anchorBTW     = "PirateStealerBTW"
        anchorHexSig  = "7374616e6c65796973676f64" // hex "stanleyisgod"
        anchorHexHook = "6170692f776562686f6f6b73"  // hex "api/webhooks"
)

// coupling strings of the builder side (Mono.Cecil Costura packaging).
var builderMarkers = []string{"costura", "Bonjour"}

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[PirateStealer] usage: piratestealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[PirateStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[PirateStealer] analyzing %s (%d bytes)\n", path, len(data))

        // ---- identification gate: family-specific anchors only ----
        hasPayloadURL := hitAny(data, anchorPayloadURL)
        hasTaunt := hitAny(data, anchorTaunt)
        hasNamespace := hitAny(data, anchorNamespace)
        var support []string
        for _, a := range []string{anchorBTW, anchorHexSig, anchorHexHook} {
                if hitAny(data, a) {
                        support = append(support, a)
                }
        }
        if !(hasPayloadURL || hasTaunt || hasNamespace) {
                fmt.Printf("[PirateStealer] no family anchors (payloadURL=%v taunt=%v namespace=%v; lineage support=%v); not this family\n",
                        hasPayloadURL, hasTaunt, hasNamespace, support)
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[PirateStealer] identified via anchors (payloadURL=%v taunt=%v namespace=%v, lineage support=%v)\n",
                hasPayloadURL, hasTaunt, hasNamespace, support)

        fields := map[string]string{}
        webhook := ""

        // ---- stub path: Settings.Webhook ldstr slot via .cctor IL pattern ----
        isBuilder := !hasPayloadURL && !hasTaunt && hasCostura(data)
        if !isBuilder {
                if len(data) > 1 && data[0] == 'M' && data[1] == 'Z' {
                        if pe, perr := grabberkit.NewPEFile(data); perr == nil && pe.IsDotNet() {
                                if meta, merr := grabberkit.CLIMetadata(pe); merr == nil {
                                        if us, ok := meta.Stream("#US"); ok {
                                                strs := grabberkit.DualWalkUS(us)
                                                fmt.Printf("[PirateStealer] #US heap: %d user strings\n", len(strs))
                                                webhook = findWebhookSlot(data, us)
                                                if webhook == "" {
                                                        // fallback: any #US / wide webhook literal
                                                        for _, s := range strs {
                                                                if grabberkit.IsDiscordWebhook(s.Text) {
                                                                        webhook = s.Text
                                                                        break
                                                                }
                                                        }
                                                        if webhook == "" {
                                                                for _, s := range grabberkit.WideStrings(data, 24) {
                                                                        if grabberkit.IsDiscordWebhook(s) {
                                                                                webhook = s
                                                                                break
                                                                        }
                                                                }
                                                        }
                                                }
                                        }
                                }
                        }
                }
        }

        switch {
        case isBuilder:
                rep.Variant = "builder"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "builder", Detail: "PirateMonsterBuilder.exe — WinForms + Mono.Cecil (Costura-packaged); replaces the Settings.Webhook ldstr operand in the stub's .cctor and saves <File Name>.exe"})
                var coupling []string
                for _, m := range builderMarkers {
                        if hitAny(data, m) {
                                coupling = append(coupling, m)
                        }
                }
                rep.Config["coupling_markers"] = coupling
                rep.ConfigNotes = "builder: no persisted config — the operator webhook is entered at the 'Webhook Link >' prompt and Mono.Cecil-patched into the stub's Settings.Webhook ldstr slot"
        case webhook != "" && grabberkit.IsDiscordWebhook(webhook):
                rep.Variant = "built_sample"
                fields["Webhook"] = webhook
                rep.AddIoc(webhook)
                rep.ConfigNotes = "built sample: operator webhook recovered from the Settings.Webhook ldstr slot of the .cctor IL pattern"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "stub", Detail: "Discord-injection token stealer stub (patches discord_desktop_core + betterdiscord.asar, drops PirateStealerBTW payload)"})
        case webhook != "" && grabberkit.IsHTTPURL(webhook):
                rep.Variant = "built_sample"
                fields["Webhook"] = webhook
                rep.AddIoc(webhook)
                rep.ConfigNotes = "built sample: attacker endpoint recovered from the Settings.Webhook ldstr slot of the .cctor IL pattern"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "stub", Detail: "Discord-injection token stealer stub (patches discord_desktop_core + betterdiscord.asar, drops PirateStealerBTW payload)"})
        case webhook != "" && strings.Contains(webhook, anchorTaunt):
                rep.Variant = "kit_stub_unpatched"
                fields["Webhook"] = webhook
                rep.ConfigNotes = "unpatched kit stub: Settings.Webhook still holds the author taunt 'come on noob there no virus.'; the builder replaces this slot with the operator webhook"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "stub", Detail: "kit-distributed injector stub (default Webhook slot = author taunt)"})
        default:
                rep.Variant = "stub"
                rep.ConfigNotes = "family anchors present but no Settings.Webhook ldstr slot recovered (renamed/heavily rebuilt stub)"
                rep.Components = append(rep.Components,
                        grabberkit.Comp{Type: "stub", Detail: "PirateStealer injector stub artifacts"})
                if webhook != "" {
                        fields["Webhook"] = webhook
                }
        }

        rep.Config["fields"] = fields

        // IOCs: payload download URL (runtime constant, survives builds) and
        // the author signature (hex-encoded in the byte-patch table).
        if hasPayloadURL {
                rep.AddIoc(anchorPayloadURL + ".js")
        }
        if hitAny(data, anchorHexSig) {
                rep.AddIoc("stanleyisgod (author signature written into victim Discord files)")
        }
        if len(support) > 0 {
                rep.Notes = "lineage-shared markers (also in the Intersel derivative): " + strings.Join(support, "; ")
        }
        rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                Scheme: "none",
                Notes:  "no encryption anywhere (byte search/replace injection; plain HTTPS payload download)",
        })

        fmt.Printf("[PirateStealer] identified=true variant=%s webhook=%v iocs=%d\n",
                rep.Variant, webhook != "", countIocs(rep.Iocs))
        return rep.EmitChecked()
}

// findWebhookSlot scans for the documented .cctor IL pattern
// [tiny-hdr 0x2e] ldstr <token 0x70xxxxxx> stsfld <token> ret
// (kit stub bytes: 2e 72 01 00 00 70 80 01 00 00 04 2a) and resolves the
// ldstr token in the #US heap — the Settings.Webhook slot of every
// (built or kit) stub of this family.
func findWebhookSlot(data, us []byte) string {
        for i := 0; i+11 <= len(data); i++ {
                if data[i] != 0x72 || data[i+4] != 0x70 || data[i+5] != 0x80 || data[i+10] != 0x2a {
                        continue
                }
                tok := int(data[i+1]) | int(data[i+2])<<8 | int(data[i+3])<<16
                if tok <= 0 || tok >= len(us) {
                        continue
                }
                if s, ok := grabberkit.USStringAt(us, tok); ok && s != "" {
                        fmt.Printf("[PirateStealer] .cctor ldstr slot @%#x -> %#x: %q\n", i, tok, trunc(s, 80))
                        return s
                }
        }
        return ""
}

func hasCostura(data []byte) bool {
        return bytes.Contains(data, []byte("costura")) || bytes.Contains(data, []byte("Costura"))
}

func hitAny(data []byte, s string) bool {
        return bytes.Contains(data, []byte(s)) || len(grabberkit.FindWide(data, s)) > 0
}

func trunc(s string, n int) string {
        if len(s) > n {
                return s[:n] + "..."
        }
        return s
}

func countIocs(i *grabberkit.Iocs) int {
        if i == nil {
                return 0
        }
        return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
                len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
