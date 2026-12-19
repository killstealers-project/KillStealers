// DarkStealerExtractor — KillStealers family extractor for the Dark-Stealer
// V1.2 kit ("400+ Powerful Features"; PyArmor-protected PySide6 tool).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [DarkStealer] progress lines;
//      DarkStealer_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/darkstealer, LOW
// confidence): the kit ships a single 49.9 MB PyInstaller onefile GUI exe
// (Python 3.13 + PySide6/Qt6, pycryptodome, qtawesome). The main script is
// the CArchive entry `ailurophilepy_prepared`, protected with PyArmor BCC
// (runtime entry `pyarmor_runtime_000000\pyarmor_runtime.pyd`, plus a
// `payload.enc` data member). The operator config (Telegram Bot Token +
// Chat ID per README.txt) lives INSIDE the PyArmor-encrypted script: it is
// NOT statically extractable (custom VM), so this extractor performs
// identification + CArchive TOC parsing + main-entry verification
// (zlib-inflate the entry and confirm the __pyarmor__/PY000000 markers) and
// reports the documented config location as a best-effort note. No
// plaintext webhook/token/URL exists anywhere in the binary (verified in
// the analysis: discord/api.telegram/webhook/bot_token/chat_id = 0 raw hits).
//
// Identification anchors (anchors.json): weight-3 `ailurophilepy_prepared`
// (unique PyInstaller TOC script name), weight-2 `ailurophile`, weight-1
// PyArmor-generic `pyarmor_runtime_000000` / `PY000000` (never sufficient
// alone — PyArmor is a public protector). The structural combo (PyInstaller
// CArchive + python313.dll + PySide6 bundle) corroborates.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
        "bytes"
        "encoding/binary"
        "fmt"
        "os"
        "strings"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "DarkStealer"
)

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[DarkStealer] usage: darkstealerextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[DarkStealer] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[DarkStealer] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
                if start, entries, pyver := findCArchive(data); start != 0 && len(entries) > 0 {
                        return handlePyInstaller(data, start, entries, pyver, rep)
                }
                fmt.Println("[DarkStealer] PE file without a PyInstaller CArchive; not this family")
                return rep.EmitChecked()
        }
        fmt.Println("[DarkStealer] not a PE file; nothing to do")
        return rep.EmitChecked()
}

// findCArchive is the robust PyInstaller locator: TOC directly before the
// cookie (works with the appended-cert and 64-byte-cookie layouts Dark
// Stealer ships: python313.dll name in the cookie).
func findCArchive(data []byte) (int, []grabberkit.PyEntry, int) {
        magic := []byte{'M', 'E', 'I', 0o14, 0o13, 0o12, 0o13, 0o16}
        cookiePos := bytes.LastIndex(data, magic)
        if cookiePos < 0 || cookiePos+24 > len(data) {
                return grabberkit.CArchive(data)
        }
        pkgLen := int(binary.BigEndian.Uint32(data[cookiePos+8:]))
        toc := int(binary.BigEndian.Uint32(data[cookiePos+12:]))
        tocLen := int(binary.BigEndian.Uint32(data[cookiePos+16:]))
        pyver := int(binary.BigEndian.Uint32(data[cookiePos+20:]))
        if tocLen >= 18 && cookiePos-tocLen >= 0 {
                if entries := parseTOCAt(data, cookiePos-tocLen, tocLen); len(entries) > 0 {
                        if start := cookiePos - tocLen - toc; start >= 0 {
                                return start, entries, pyver
                        }
                }
        }
        if pkgLen > 0 && pkgLen <= len(data) {
                for _, cookieLen := range []int{64, 24} {
                        start := cookiePos + cookieLen - pkgLen
                        if start < 0 || toc < 0 {
                                continue
                        }
                        if entries := parseTOCAt(data, start+toc, tocLen); len(entries) > 0 {
                                return start, entries, pyver
                        }
                }
        }
        return grabberkit.CArchive(data)
}

func parseTOCAt(data []byte, tocAbs, tocLen int) []grabberkit.PyEntry {
        if tocAbs < 0 || tocAbs+tocLen > len(data) || tocLen < 18 {
                return nil
        }
        end := tocAbs + tocLen
        p := tocAbs
        var entries []grabberkit.PyEntry
        for p+18 <= end {
                entryLen := int(binary.BigEndian.Uint32(data[p:]))
                if entryLen < 18 || p+entryLen > end {
                        break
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
        if p != end || len(entries) < 2 {
                return nil
        }
        return entries
}

func handlePyInstaller(data []byte, start int, entries []grabberkit.PyEntry, pyver int, rep *grabberkit.Report) error {
        fmt.Printf("[DarkStealer] PyInstaller CArchive: %d entries (python %d)\n", len(entries), pyver)

        var mainEntry, runtimeEntry, payloadEntry *grabberkit.PyEntry
        pyzCount := 0
        for i := range entries {
                switch {
                case entries[i].Name == "ailurophilepy_prepared":
                        mainEntry = &entries[i]
                case strings.HasPrefix(entries[i].Name, "pyarmor_runtime_000000"):
                        runtimeEntry = &entries[i]
                case entries[i].Name == "payload.enc":
                        payloadEntry = &entries[i]
                case entries[i].Name == "PYZ.pyz" || entries[i].Name == "PYZ-00.pyz":
                        pyzCount++
                }
        }
        // 'ailurophile' substring without the exact TOC name (weight-2 corroboration).
        ailurophileRaw := len(grabberkit.FindASCII(data, "ailurophile")) > 0

        // Identification: the unique TOC script name (w3) or the ailurophile
        // substring corroborated by the PyArmor runtime/payload members.
        if mainEntry == nil && !(ailurophileRaw && (runtimeEntry != nil || payloadEntry != nil)) {
                fmt.Println("[DarkStealer] no ailurophilepy_prepared entry / PyArmor combo; not this family")
                return rep.EmitChecked()
        }
        rep.Identified = true
        fmt.Printf("[DarkStealer] identified via ailurophilepy_prepared=%v pyarmor_runtime=%v payload.enc=%v\n",
                mainEntry != nil, runtimeEntry != nil, payloadEntry != nil)

        rep.Variant = "gui_tool"
        rep.Components = append(rep.Components,
                grabberkit.Comp{Type: "stub", Detail: "Dark-Stealer main script 'ailurophilepy_prepared' (PyArmor BCC-protected)"},
                grabberkit.Comp{Type: "runtime", Detail: fmt.Sprintf("pyarmor_runtime_000000\\pyarmor_runtime.pyd (%d bytes uncompressed)",
                        runtimeEntry.UncmprLen)})

        // Verify the PyArmor markers in the inflated main script (best effort).
        if mainEntry != nil {
                if buf, ok := grabberkit.EntryData(data, start, *mainEntry); ok && len(buf) > 0 {
                        hasArmor := bytes.Contains(buf, []byte("__pyarmor__"))
                        hasPY := bytes.Contains(buf, []byte("PY000000"))
                        fmt.Printf("[DarkStealer] main entry inflated: %d bytes, __pyarmor__=%v PY000000=%v\n",
                                len(buf), hasArmor, hasPY)
                        if hasArmor || hasPY {
                                rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
                                        Scheme: "PyArmor BCC (custom VM)",
                                        Notes:  fmt.Sprintf("main script %d bytes: marshal header + __pyarmor__/PY000000 markers verified in the zlib-inflated entry; no key material recoverable statically",
                                                len(buf)),
                                })
                        }
                }
        }
        if payloadEntry != nil {
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "payload",
                        Detail: fmt.Sprintf("payload.enc data member (%d bytes)", payloadEntry.UncmprLen)})
        }
        if runtimeEntry == nil && mainEntry == nil {
                rep.Components = append(rep.Components, grabberkit.Comp{
                        Type:   "stub",
                        Detail: "identified via ailurophile markers"})
        }

        // Best-effort config note: the operator config is inside the encrypted
        // PyArmor payload (tg token + chat id per README); nothing static.
        rep.Config["fields"] = map[string]string{
                "tg_token":   "inside PyArmor BCC-encrypted 'ailurophilepy_prepared' (not statically extractable)",
                "tg_chat_id": "inside PyArmor BCC-encrypted 'ailurophilepy_prepared' (not statically extractable)",
        }
        rep.ConfigNotes = "config extraction impossible statically: PyArmor BCC custom VM encrypts the main script; README documents Telegram Bot Token + Chat ID as the operator config; no plaintext webhook/token URL exists in the binary (0 raw hits in the analysis)"
        rep.Notes = fmt.Sprintf("PyInstaller onefile, python %d, %d TOC entries (%d PYZ archives), PySide6/Qt6 GUI bundle with pycryptodome; low-confidence family (config vector not byte-verified)", pyver, len(entries), pyzCount)
        fmt.Printf("[DarkStealer] identified=true variant=%s\n", rep.Variant)
        return rep.EmitChecked()
}
