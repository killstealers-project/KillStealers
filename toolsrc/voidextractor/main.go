// Void / PhantomNet family extractor for KillStealers.
//
// Implements the KillStealers extractor contract (EXTRACTOR_SPEC.md):
//   argv[1]           = working sample path
//   stdout            = free-form progress lines
//   <Family>_extractor_output.json written to CWD (default name),
//   KSEXTRACT:JSONFILE:<path> marker announces the JSON artifact.
//   exit 0 on success, non-zero on operational failure.
//
// Covered component types (all static analysis, sample is never executed):
//   - Minecraft Fabric mod dropper jars  (p<hex>/q<hex>/C<hex> classes,
//     r<hex>.dat XOR(i*157)^K + zlib stage containers, fabric.mod.json)
//   - PhantomNet sideloader / launcher stub DLLs (embedded XOR'd py.zip at
//     .data+32, bootkit trio in .rdata continuous-index stream, XOR-0x94
//     dead-drop URL)
//   - VoidRAT native client (XOR-0xDB panel config layer)
//   - bootkit installer (MsMpEng/MsMpEngSvc), EFI stage, 512-byte MBR stage
//   - recovered stage-2 agent.py (PANEL_URL/PANEL_TOKEN/WRAPPED_DLL)
//   - raw r<hex>.dat blobs and inflated stage containers
package main

import (
        "archive/zip"
        "bytes"
        "compress/flate"
        "compress/zlib"
        "crypto/md5"
        "crypto/sha1"
        "crypto/sha256"
        "debug/pe"
        "encoding/base64"
        "encoding/binary"
        "encoding/json"
        "fmt"
        "io"
        "math"
        "os"
        "path/filepath"
        "regexp"
        "sort"
        "strings"
)

const version = "1.0.0"

// ---------------- helpers ----------------

func xor157(enc []byte, key [4]byte) []byte {
        out := make([]byte, len(enc))
        for i := 0; i < len(enc); i++ {
                out[i] = enc[i] ^ key[i&3] ^ byte((i*157)&0xFF)
        }
        return out
}

func xorKeyAt(enc []byte, key [4]byte, base int) []byte {
        out := make([]byte, len(enc))
        for i := 0; i < len(enc); i++ {
                out[i] = enc[i] ^ key[(base+i)&3] ^ byte(((base+i)*157)&0xFF)
        }
        return out
}

func entropy(b []byte) float64 {
        if len(b) == 0 {
                return 0
        }
        var freq [256]int
        for _, c := range b {
                freq[c]++
        }
        n := float64(len(b))
        var e float64
        for _, c := range freq {
                if c > 0 {
                        p := float64(c) / n
                        e -= p * math.Log2(p)
                }
        }
        return e
}

func hashInfo(b []byte) map[string]any {
        s256 := sha256.Sum256(b)
        s1 := sha1.Sum(b)
        return map[string]any{
                "size":   len(b),
                "md5":    fmt.Sprintf("%x", md5.Sum(b)),
                "sha1":   fmt.Sprintf("%x", s1),
                "sha256": fmt.Sprintf("%x", s256),
        }
}

var (
        reURL      = regexp.MustCompile(`https?://[!-~]{8,240}`)
        reToken    = regexp.MustCompile(`key=([0-9a-f]{32,80})`)
        rePanelTok = regexp.MustCompile(`([0-9a-f]{40,64})`)
        reIIIKey   = regexp.MustCompile(`iii-[0-9a-f]{16}`)
        reStaticPN = regexp.MustCompile(`/static/pn/[0-9a-fA-F]{8,24}\.json`)
        reJarClass = regexp.MustCompile(`p[0-9a-f]{8}/q[0-9a-f]{8}/C[0-9a-f]{8}(\$1)?\.class`)
        reJarDat   = regexp.MustCompile(`r[0-9a-f]{8}\.dat`)
        reHex      = regexp.MustCompile(`^[0-9a-f]+$`)
)

func findURLs(b []byte) []string {
        seen := map[string]bool{}
        for _, m := range reURL.FindAll(b, -1) {
                seen[strings.TrimSpace(string(m))] = true
        }
        out := []string{}
        for s := range seen {
                out = append(out, s)
        }
        sort.Strings(out)
        return out
}

func findAll(re *regexp.Regexp, b []byte) []string {
        seen := map[string]bool{}
        for _, m := range re.FindAll(b, -1) {
                seen[string(m)] = true
        }
        out := []string{}
        for s := range seen {
                out = append(out, s)
        }
        sort.Strings(out)
        return out
}

func utf16Strings(b []byte, minRun int) []string {
        out := []string{}
        var cur []rune
        for i := 0; i+1 < len(b); i += 2 {
                c := binary.LittleEndian.Uint16(b[i : i+2])
                if c >= 0x20 && c < 0x7F {
                        cur = append(cur, rune(c))
                } else {
                        if len(cur) >= minRun {
                                out = append(out, string(cur))
                        }
                        cur = nil
                }
        }
        if len(cur) >= minRun {
                out = append(out, string(cur))
        }
        seen := map[string]bool{}
        d := []string{}
        for _, s := range out {
                if !seen[s] {
                        seen[s] = true
                        d = append(d, s)
                }
        }
        return d
}

func contains(list []string, v string) bool {
        for _, x := range list {
                if x == v {
                        return true
                }
        }
        return false
}

func sanitize(s string) string {
        var b strings.Builder
        for _, r := range s {
                if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
                        b.WriteRune(r)
                } else {
                        b.WriteRune('_')
                }
        }
        return b.String()
}

// ---------------- stage container ----------------

type stageFile struct {
        Name   string `json:"name"`
        Size   int    `json:"size"`
        SHA256 string `json:"sha256"`
        Saved  string `json:"saved,omitempty"`
}

type containerEntry struct {
        name string
        data []byte
}

func parseVoidContainer(buf []byte) ([]stageFile, []containerEntry, bool) {
        if len(buf) < 8 {
                return nil, nil, false
        }
        count := int(binary.BigEndian.Uint32(buf[0:4]))
        if count <= 0 || count > 64 {
                return nil, nil, false
        }
        off := 4
        files := []stageFile{}
        entries := []containerEntry{}
        for i := 0; i < count; i++ {
                if off+2 > len(buf) {
                        return nil, nil, false
                }
                nlen := int(binary.BigEndian.Uint16(buf[off : off+2]))
                off += 2
                if off+nlen > len(buf) || nlen <= 0 {
                        return nil, nil, false
                }
                name := string(buf[off : off+nlen])
                off += nlen
                if off+4 > len(buf) {
                        return nil, nil, false
                }
                dlen := int(binary.BigEndian.Uint32(buf[off : off+4]))
                off += 4
                if dlen < 0 || off+dlen > len(buf) {
                        return nil, nil, false
                }
                data := buf[off : off+dlen]
                off += dlen
                h := sha256.Sum256(data)
                files = append(files, stageFile{Name: name, Size: dlen, SHA256: fmt.Sprintf("%x", h)})
                entries = append(entries, containerEntry{name, data})
        }
        return files, entries, true
}

func saveContainer(entries []containerEntry, dir string) []string {
        saved := make([]string, len(entries))
        if err := os.MkdirAll(dir, 0o755); err != nil {
                return saved
        }
        for i, e := range entries {
                p := filepath.Join(dir, sanitize(e.name))
                if os.WriteFile(p, e.data, 0o644) == nil {
                        saved[i] = p
                }
        }
        return saved
}

// ---------------- jar / fabric mod ----------------

type datStage struct {
        Dat       string      `json:"dat"`
        XORKey    string      `json:"xor_key"`
        KeySource string      `json:"key_source,omitempty"`
        Inflated  int         `json:"inflated_size"`
        Files     []stageFile `json:"files"`
        Error     string      `json:"error,omitempty"`
        Saved     string      `json:"saved_dir,omitempty"`
}

// recoverKeyFromClass parses the byte[] K initializer from a dropper class
// <clinit>. javac emits: newarray(T_BYTE) then, per element,
//   dup(0x59) iconst_<idx> bipush(0x10 <val>) bastore(0x54)
// so a 4-byte K looks exactly like:
//   bc 08 59 03 10 v0 54 59 04 10 v1 54 59 05 10 v2 54 59 06 10 v3 54
func recoverKeyFromClass(class []byte) ([4]byte, bool) {
	var key [4]byte
	pat := []byte{0xBC, 0x08, 0x59, 0x03, 0x10, 0, 0x54, 0x59, 0x04, 0x10, 0, 0x54,
		0x59, 0x05, 0x10, 0, 0x54, 0x59, 0x06, 0x10, 0, 0x54}
	for i := 0; i+len(pat) <= len(class); i++ {
		if class[i] != 0xBC || class[i+1] != 0x08 || class[i+2] != 0x59 {
			continue
		}
		match := true
		for j, c := range pat {
			if j == 5 || j == 10 || j == 15 || j == 20 {
				continue // value bytes
			}
			if class[i+j] != c {
				match = false
				break
			}
		}
		if match {
			key = [4]byte{class[i+5], class[i+10], class[i+15], class[i+20]}
			return key, true
		}
	}
	return key, false
}

// zipRealEnd trims a zip buffer to the true end of its central directory
// (EOCD comment-length aware), dropping any builder trailer bytes.
func zipRealEnd(b []byte) int {
	start := 0
	if len(b) > 66000 {
		start = len(b) - 66000
	}
	for i := len(b) - 22; i >= start; i-- {
		if b[i] == 'P' && b[i+1] == 'K' && b[i+2] == 5 && b[i+3] == 6 {
			comment := int(binary.LittleEndian.Uint16(b[i+20 : i+22]))
			return i + 22 + comment
		}
	}
	return len(b)
}

func inflateDat(dat []byte, key [4]byte) ([]byte, bool) {
        dec := xor157(dat, key)
        zr, err := zlib.NewReader(bytes.NewReader(dec))
        if err != nil {
                return nil, false
        }
        defer zr.Close()
        out, err := io.ReadAll(io.LimitReader(zr, 96<<20))
        if err != nil {
                return nil, false
        }
        return out, true
}

// builder-stable zlib prefix: every observed Void container opens with the
// MsMpEng.exe entry, so the first inflated bytes are constant.
var voidZlibPrefix = []byte{0x78, 0xDA, 0xEC, 0xBD, 0x09, 0x74, 0x14, 0x55}

func recoverKeyByPrefix(dat []byte) ([4]byte, bool) {
        var key [4]byte
        if len(dat) < 8 {
                return key, false
        }
        for i := 0; i < 8; i++ {
                key[i&3] = dat[i] ^ voidZlibPrefix[i] ^ byte((i*157)&0xFF)
        }
        if _, ok := inflateDat(dat, key); ok {
                return key, true
        }
        return key, false
}

func probeInflate(dat []byte, key [4]byte) bool {
        n := 4096
        if len(dat) < n {
                n = len(dat)
        }
        dec := make([]byte, n)
        for i := 0; i < n; i++ {
                dec[i] = dat[i] ^ key[i&3] ^ byte((i*157)&0xFF)
        }
        if dec[0] != 0x78 {
                return false
        }
        fr := flate.NewReader(bytes.NewReader(dec[2:]))
        defer fr.Close()
        buf := make([]byte, 64)
        if _, err := fr.Read(buf); err != nil {
                return err == io.EOF || err == io.ErrUnexpectedEOF
        }
        return true
}

func recoverKeyByBrute(dat []byte) ([4]byte, bool) {
        var key [4]byte
        if len(dat) < 512 {
                return key, false
        }
        for _, flg := range []byte{0x9C, 0xDA} {
                k0 := dat[0] ^ 0x78
                k1 := dat[1] ^ flg ^ byte(157)
                for hi := 0; hi < 256; hi++ {
                        for lo := 0; lo < 256; lo++ {
                                key = [4]byte{k0, k1, byte(hi), byte(lo)}
                                if probeInflate(dat, key) {
                                        return key, true
                                }
                        }
                }
        }
        return key, false
}

func analyzeJar(path string, out map[string]any, savedir string) (string, bool) {
        zr, err := zip.OpenReader(path)
        if err != nil {
                return "", false
        }
        defer zr.Close()

        modID, modName, modVer, modDesc := "", "", "", ""
        authors := []string{}
        entrypoints := []string{}
        var datNames []string
        var classNames []string
        isVoid := false

        for _, f := range zr.File {
                switch {
                case strings.HasSuffix(f.Name, "fabric.mod.json"):
                        rc, err := f.Open()
                        if err == nil {
                                raw, _ := io.ReadAll(io.LimitReader(rc, 1<<20))
                                rc.Close()
                                var fmj map[string]any
                                if json.Unmarshal(raw, &fmj) == nil {
                                        if s, ok := fmj["id"].(string); ok {
                                                modID = s
                                                if s == "phantomnet" {
                                                        isVoid = true
                                                }
                                        }
                                        if s, ok := fmj["name"].(string); ok {
                                                modName = s
                                        }
                                        if s, ok := fmj["version"].(string); ok {
                                                modVer = s
                                        }
                                        if s, ok := fmj["description"].(string); ok {
                                                modDesc = s
                                        }
                                        if arr, ok := fmj["authors"].([]any); ok {
                                                for _, a := range arr {
                                                        if s, ok := a.(string); ok {
                                                                authors = append(authors, s)
                                                        }
                                                }
                                        }
                                        if ep, ok := fmj["entrypoints"].(map[string]any); ok {
                                                if cl, ok := ep["client"].([]any); ok {
                                                        for _, c := range cl {
                                                                if s, ok := c.(string); ok {
                                                                        entrypoints = append(entrypoints, s)
                                                                }
                                                        }
                                                }
                                        }
                                }
                        }
                case reJarClass.MatchString(f.Name):
                        isVoid = true
                        classNames = append(classNames, f.Name)
                case reJarDat.MatchString(f.Name):
                        isVoid = true
                        datNames = append(datNames, f.Name)
                }
        }

        if !isVoid {
                return "", false
        }

        fmt.Printf("[void] fabric mod id=%q name=%q entrypoints=%v dats=%v\n",
                modID, modName, entrypoints, datNames)

        // per-dat stage recovery
        stages := []datStage{}
        classBytes := map[string][]byte{}
        for _, cn := range classNames {
                for _, f := range zr.File {
                        if f.Name == cn {
                                rc, err := f.Open()
                                if err == nil {
                                        classBytes[cn], _ = io.ReadAll(io.LimitReader(rc, 8<<20))
                                        rc.Close()
                                }
                        }
                }
        }
        for _, dn := range datNames {
                var dat []byte
                for _, f := range zr.File {
                        if f.Name == dn {
                                rc, err := f.Open()
                                if err == nil {
                                        dat, _ = io.ReadAll(io.LimitReader(rc, 96<<20))
                                        rc.Close()
                                }
                        }
                }
                st := datStage{Dat: dn, Files: []stageFile{}}
                var key [4]byte
                var ok bool
                src := ""
                for _, cb := range classBytes {
                        if k, okk := recoverKeyFromClass(cb); okk {
                                if _, inflated := inflateDat(dat, k); inflated {
                                        key, ok, src = k, true, "class <clinit> bipush array"
                                        break
                                }
                        }
                }
                if !ok {
                        if k, okk := recoverKeyByPrefix(dat); okk {
                                key, ok, src = k, true, "builder-stable zlib prefix"
                        }
                }
                if !ok {
                        if k, okk := recoverKeyByBrute(dat); okk {
                                key, ok, src = k, true, "brute-forced on zlib magic"
                        }
                }
                st.XORKey = fmt.Sprintf("%02x %02x %02x %02x", key[0], key[1], key[2], key[3])
                st.KeySource = src
                if !ok {
                        st.Error = "key recovery failed"
                        stages = append(stages, st)
                        continue
                }
                inflated, _ := inflateDat(dat, key)
                st.Inflated = len(inflated)
                files, entries, okf := parseVoidContainer(inflated)
                if okf {
                        st.Files = files
                        dir := filepath.Join(savedir, sanitize(dn))
                        saved := saveContainer(entries, dir)
                        for i := range st.Files {
                                if saved[i] != "" {
                                        st.Files[i].Saved = saved[i]
                                        fmt.Printf("[void] stage file recovered: %s (%d bytes)\n", st.Files[i].Name, st.Files[i].Size)
                                }
                        }
                        st.Saved = dir
                } else {
                        st.Error = "container parse failed after inflate"
                }
                stages = append(stages, st)
        }

        out["fabric_mod"] = map[string]any{
                "mod_id":       modID,
                "mod_name":     modName,
                "version":      modVer,
                "description":  modDesc,
                "authors":      authors,
                "entrypoints":  entrypoints,
                "dat_entries":  datNames,
                "classes":      classNames,
                "stages":       stages,
                "distribution": "Minecraft Fabric mods folder (fake client-side QoL mod for MC 1.21)",
        }
        return "fabric_mod_dropper", true
}

// ---------------- PE components ----------------

type peFacts struct {
        Machine   string   `json:"machine"`
        IsDLL     bool     `json:"is_dll"`
        Subsystem int      `json:"subsystem"`
        Sections  []string `json:"sections"`
        Exports   []string `json:"exports,omitempty"`
        Imports   []string `json:"imports,omitempty"`
}

func peFactsOf(f *pe.File) peFacts {
        facts := peFacts{Sections: []string{}, Exports: []string{}, Imports: []string{}}
        switch f.Machine {
        case pe.IMAGE_FILE_MACHINE_AMD64:
                facts.Machine = "x64"
        case pe.IMAGE_FILE_MACHINE_I386:
                facts.Machine = "i386"
        default:
                facts.Machine = fmt.Sprintf("0x%x", f.Machine)
        }
        if f.Characteristics&pe.IMAGE_FILE_DLL != 0 {
                facts.IsDLL = true
        }
        switch oh := f.OptionalHeader.(type) {
        case *pe.OptionalHeader64:
                facts.Subsystem = int(oh.Subsystem)
        case *pe.OptionalHeader32:
                facts.Subsystem = int(oh.Subsystem)
        }
        for _, s := range f.Sections {
                d, _ := s.Data()
                if len(d) > 1<<20 {
                        d = d[:1<<20]
                }
                facts.Sections = append(facts.Sections,
                        fmt.Sprintf("%s(raw=%d,ent=%.3f)", strings.TrimRight(s.Name, "\x00"), s.Size, entropy(d)))
        }
	for _, e := range peExports(f) {
		if e != "" {
			facts.Exports = append(facts.Exports, e)
		}
	}
	if libs, err := f.ImportedLibraries(); err == nil {
		facts.Imports = append(facts.Imports, libs...)
	}
        return facts
}

// stub DLL / launcher
func analyzeStubDLL(path string, data []byte, out map[string]any, savedir string) (string, bool) {
        f, err := pe.Open(path)
        if err != nil {
                return "", false
        }
        defer f.Close()

        stubMarkers := []string{"voidboot", "MsMpEngSvc.exe", "dl_ok", "py_fail", "pagent.py", "rep('py_start')"}
        hits := 0
        for _, m := range stubMarkers {
                if bytes.Contains(data, []byte(m)) {
                        hits++
                }
        }
        if hits < 3 {
                return "", false
        }

        facts := peFactsOf(f)
        out["pe"] = facts
        comp := "launcher_stub_dll"
        for _, x := range facts.Exports {
                if x == "Direct3DCreate9" {
                        comp = "sideload_stub_dll"
                }
        }

        info := map[string]any{
                "stub_markers_matched": hits,
                "url_layer":            "single-byte XOR 0x94",
                "data_layout":          "[32-byte header v1][XOR(i*157)^K py.zip][~159-byte builder trailer]",
                "rdata_layout":         "[stub strings][boot_stage.bin][boot_agent.efi][MsMpEng.exe] continuous-index XOR stream",
        }

        var key [4]byte
        pk := []byte("PK\x03\x04")
        for _, s := range f.Sections {
                if s.Size < 12<<20 {
                        continue
                }
                raw, err := s.Data()
                if err != nil || len(raw) < 64 {
                        continue
                }
                for i := 0; i < 4; i++ {
                        key[i] = raw[32+i] ^ pk[i] ^ byte((i*157)&0xFF)
                }
                dec := xorKeyAt(raw[32:], key, 0)
                if len(dec) > 4 && dec[0] == 'P' && dec[1] == 'K' {
                        if end := zipRealEnd(dec); end > 0 && end < len(dec) {
                                dec = dec[:end]
                        }
                        if zr, err := zip.NewReader(bytes.NewReader(dec), int64(len(dec))); err == nil {
                                names := []string{}
                                for _, zf := range zr.File {
                                        names = append(names, zf.Name)
                                }
                                dist := []string{}
                                for _, want := range []string{"python.exe", "pythonw.exe", "python311.dll", "python311._pth", "python311.zip", "Crypto/", "win32crypt.pyd", "libssl-3.dll"} {
                                        for _, n := range names {
                                                if n == want || strings.HasPrefix(n, want) {
                                                        dist = append(dist, n)
                                                        break
                                                }
                                        }
                                }
                                h := sha256.Sum256(dec)
                                pyz := map[string]any{
                                        "recovered":   true,
                                        "size":        len(dec),
                                        "sha256":      fmt.Sprintf("%x", h),
                                        "entries":     len(names),
                                        "python_dist": dist,
                                        "note":        "embedded Python 3.11 runtime staged to %TEMP%\\voidboot\\py",
                                }
                                if os.MkdirAll(savedir, 0o755) == nil {
                                        if p := filepath.Join(savedir, "py.zip"); os.WriteFile(p, dec, 0o644) == nil {
                                                pyz["saved"] = p
                                                fmt.Printf("[void] recovered py.zip (%d bytes)\n", len(dec))
                                        }
                                }
                                info["py_zip"] = pyz
                        }
                }
                break
        }
        info["data_xor_key"] = fmt.Sprintf("%02x %02x %02x %02x", key[0], key[1], key[2], key[3])

        // carve bootkit trio from .rdata
        bootkit := []map[string]any{}
        for _, s := range f.Sections {
                if strings.TrimRight(s.Name, "\x00") != ".rdata" {
                        continue
                }
                raw, err := s.Data()
                if err != nil {
                        continue
                }
                dec := xorKeyAt(raw, key, 0)
                mz := []int{}
                for i := 4096; i+2 <= len(dec); i++ {
                        if dec[i] == 'M' && dec[i+1] == 'Z' {
                                mz = append(mz, i)
                        }
                }
                if len(mz) >= 2 {
                        first, second := mz[0], mz[1]
                        if first >= 512 && dec[first-512] == 0xFA && dec[first-511] == 0x31 {
                                cand := dec[first-512 : first]
                                h := sha256.Sum256(cand)
                                item := map[string]any{"name": "boot_stage.bin", "size": len(cand), "sha256": fmt.Sprintf("%x", h),
                                        "note": "512-byte MBR stub; INT 13h read of hidden sector 34 to 0x7c00"}
                                if os.MkdirAll(savedir, 0o755) == nil {
                                        if p := filepath.Join(savedir, "boot_stage.bin"); os.WriteFile(p, cand, 0o644) == nil {
                                                item["saved"] = p
                                        }
                                }
                                bootkit = append(bootkit, item)
                        }
                        efi := dec[first:second]
                        {
                                h := sha256.Sum256(efi)
                                item := map[string]any{"name": "boot_agent.efi", "size": len(efi), "sha256": fmt.Sprintf("%x", h),
                                        "note": "UEFI application (subsystem 10), BlockIo chainloader for hidden sector 34"}
                                if os.MkdirAll(savedir, 0o755) == nil {
                                        if p := filepath.Join(savedir, "boot_agent.efi"); os.WriteFile(p, efi, 0o644) == nil {
                                                item["saved"] = p
                                        }
                                }
                                bootkit = append(bootkit, item)
                        }
                        exe := dec[second:]
                        if end := peRawEnd(exe); end > 0 && end <= len(exe) {
                                exe = exe[:end]
                        }
                        {
                                h := sha256.Sum256(exe)
                                item := map[string]any{"name": "MsMpEng.exe", "size": len(exe), "sha256": fmt.Sprintf("%x", h),
                                        "note": "bootkit installer masquerading as Defender Platform MsMpEngSvc"}
                                if os.MkdirAll(savedir, 0o755) == nil {
                                        if p := filepath.Join(savedir, "MsMpEng.exe"); os.WriteFile(p, exe, 0o644) == nil {
                                                item["saved"] = p
                                        }
                                }
                                bootkit = append(bootkit, item)
                        }
                }
        }
        info["bootkit_trio"] = bootkit
        out["stub_dll"] = info
        return comp, true
}

func peRawEnd(b []byte) int {
        f, err := pe.NewFile(bytes.NewReader(b))
        if err != nil {
                return -1
        }
        defer f.Close()
        end := 0
        for _, s := range f.Sections {
                if e := int(s.Offset) + int(s.Size); e > end {
                        end = e
                }
        }
        if end == 0 || end > len(b) {
                return len(b)
        }
        return end
}

// VoidRAT native client
func analyzeVoidRAT(path string, data []byte, out map[string]any) (string, bool) {
        markers := []string{"VoidRAT", "cxx_tok_discord", "pn_hs_", "pn_ck_", "minecraft_users", "/api/webhooks/zip", "cryptotab"}
        hits := 0
        for _, m := range markers {
                if bytes.Contains(data, []byte(m)) {
                        hits++
                }
        }
        if hits < 2 {
                return "", false
        }
        if f, err := pe.Open(path); err == nil {
                out["pe"] = peFactsOf(f)
                f.Close()
        }
        flipped := make([]byte, len(data))
        for i, c := range data {
                flipped[i] = c ^ 0xDB
        }
        urls := []string{}
        for _, u := range findURLs(flipped) {
                if strings.Contains(u, "trycloudflare") {
                        urls = append(urls, u)
                }
        }
        toks := []string{}
        for _, t := range reToken.FindAllStringSubmatch(string(flipped), -1) {
                if !contains(toks, t[1]) {
                        toks = append(toks, t[1])
                }
        }
        for _, t := range rePanelTok.FindAllString(string(flipped), -1) {
                if reHex.MatchString(t) && !contains(toks, t) {
                        toks = append(toks, t)
                }
        }
        out["voidrat"] = map[string]any{
                "markers_matched":    hits,
                "url_layer":          "single-byte XOR 0xDB over config block",
                "panel_urls":         urls,
                "panel_tokens":       toks,
                "plugin_keys":        findAll(reIIIKey, flipped),
                "static_config_paths": findAll(reStaticPN, flipped),
                "capabilities": []string{
                        "browser cookie/password/token harvesting (embedded SQLite)",
                        "Discord/Telegram token grabbing (cxx_tok_discord, cxx_tok_telegram)",
                        "Minecraft + Xbox Live + MS Graph session theft (minecraft_users table, rp://api.minecraftservices.com)",
                        "screenshot capture (GDI+ jpeg) and exfil (/screenshot, /agent/ endpoints)",
                        "named-pipe browser control (CreateNamedPipeW)",
                        "panel reporting: /api/webhooks/, /api/webhooks/update, /api/webhooks/zip",
                        "remote uninstall (@uninstall), elevation relaunch (--elevated --force --system)",
                        "ChaCha20-Poly1305 crypto layer for config/strings",
                },
        }
        return "voidrat_client", true
}


// peExports parses the export directory name table manually (stdlib pe has
// no export reader).
func peExports(f *pe.File) []string {
	var dir pe.DataDirectory
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		dir = oh.DataDirectory[0]
	case *pe.OptionalHeader32:
		dir = oh.DataDirectory[0]
	}
	if dir.VirtualAddress == 0 || dir.Size == 0 {
		return nil
	}
	rvaToOff := func(rva uint32) int {
		for _, s := range f.Sections {
			if rva >= s.VirtualAddress && rva < s.VirtualAddress+s.Size {
				return int(rva-s.VirtualAddress) + int(s.Offset)
			}
		}
		return -1
	}
	// need raw file bytes: re-read from disk path via section Data (approximate):
	// instead, read name pointers via section data slices
	off := rvaToOff(dir.VirtualAddress)
	if off < 0 {
		return nil
	}
	// assemble a flat view of section data for reading
	secData := func(rva uint32, n int) []byte {
		o := rvaToOff(rva)
		if o < 0 {
			return nil
		}
		for _, s := range f.Sections {
			if o >= int(s.Offset) && o+int(n) <= int(s.Offset)+int(s.Size) {
				d, err := s.Data()
				if err != nil {
					return nil
				}
				return d[o-int(s.Offset) : o-int(s.Offset)+n]
			}
		}
		return nil
	}
	hdr := secData(dir.VirtualAddress, 40)
	if len(hdr) < 40 {
		return nil
	}
	namePtrRVA := binary.LittleEndian.Uint32(hdr[32:36])
	nNames := binary.LittleEndian.Uint32(hdr[24:28])
	out := []string{}
	for i := uint32(0); i < nNames && i < 4096; i++ {
		np := secData(namePtrRVA+4*i, 4)
		if len(np) != 4 {
			break
		}
		nameRVA := binary.LittleEndian.Uint32(np)
		// read NUL-terminated string
		strb := []byte{}
		for n := 0; n < 256; n += 1 {
			c := secData(nameRVA+uint32(n), 1)
			if len(c) != 1 || c[0] == 0 {
				break
			}
			strb = append(strb, c[0])
		}
		if len(strb) > 0 {
			out = append(out, string(strb))
		}
	}
	return out
}

// bootkit installer
func analyzeBootkitInstaller(path string, data []byte, out map[string]any) (string, bool) {
        w := utf16Strings(data, 4)
        checks := []string{
                "EFI\\VOID", "bootx64.orig", "WindowsDefenderHealthService", "UsbMediaCheck",
                "SetupComplete.cmd", "nointegritychecks", "PhysicalDrive0", "boot_agent.efi",
                "boot_stage.bin", "winre.wim", "testsigning",
        }
        indicators := []string{}
        for _, k := range checks {
                hit := false
                for _, s := range w {
                        if strings.Contains(s, k) {
                                hit = true
                                break
                        }
                }
                if !hit && bytes.Contains(data, []byte(k)) {
                        hit = true
                }
                if hit {
                        indicators = append(indicators, k)
                }
        }
        if bytes.Contains(data, []byte("VoidBootH9")) || bytes.Contains(data, []byte("VoidRestore")) {
                indicators = append(indicators, "VoidBootH9/VoidRestore (ASCII)")
        }
        if len(indicators) < 4 {
                return "", false
        }
        if f, err := pe.Open(path); err == nil {
                out["pe"] = peFactsOf(f)
                f.Close()
        }
        out["bootkit_installer"] = map[string]any{
                "indicators":       indicators,
                "masquerade_path":  "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26010.5-0\\MsMpEngSvc.exe",
                "persistence": []string{
                        "Windows service (sc create ... /sc onstart /rl HIGHEST)",
                        "WMI event subscription 'WindowsDefenderHealthService' (wmic CommandLineEventConsumer)",
                        "registry Run keys (HKLM/HKCU ...\\CurrentVersion\\Run)",
                        "scheduled task \\Microsoft\\Windows\\Defender\\UsbMediaCheck (every 5 minutes)",
                        "scheduled task \\Microsoft\\Windows\\Windows Defender\\Windows Defender Health Service",
                },
                "bootkit_actions": []string{
                        "raw write to \\\\.\\PhysicalDrive0 (MBR boot_stage.bin, original partition table destroyed)",
                        "ESP mount (mountvol X: /S); \\EFI\\VOID\\bootx64.efi + bootx64.orig backup",
                        "bcdedit bootmgr path \\EFI\\VOID\\bootx64.efi; testsigning on; nointegritychecks on; displaybootmenu no; bootstatuspolicy ignoreallfailures",
                        "drop boot_agent.efi / boot_stage.bin / agent.py into %TEMP%\\voidboot",
                },
                "image_injection":  "dism mount of winre.wim / boot.wim / install.wim + SetupComplete.cmd backdoor (re-install persistence + install-media worm)",
                "defender_tamper":  "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths added for payload paths",
                "usb_spreading":   "$recycle.bin / System Volume Information traversal, /usb build mode, 5-minute task",
                "elevation":       "SeBackupPrivilege / SeRestorePrivilege / SeSystemEnvironmentPrivilege",
                "efi_variables":   []string{"{8be4df61-93ca-11d2-aa0d-00e098032b8c} (EFI_GLOBAL_VARIABLE - SecureBoot state)", "{a7f3c1d9-4b62-4e8f-9c11-2d5e6f708b3a} (custom Void GUID)"},
                "compiler":         "MinGW-w64 GCC (C++), stripped to external PDB",
        }
        return "bootkit_installer", true
}

// EFI stage
func analyzeEFI(path string, data []byte, out map[string]any) (string, bool) {
        f, err := pe.Open(path)
        if err != nil {
                return "", false
        }
        defer f.Close()
        subsys := 0
        switch oh := f.OptionalHeader.(type) {
        case *pe.OptionalHeader64:
                subsys = int(oh.Subsystem)
        case *pe.OptionalHeader32:
                subsys = int(oh.Subsystem)
        }
        if subsys != 10 {
                return "", false
        }
        markers := []string{"VoidEfi", "VoidStage", "VoidAgent", "VoidTool", "boot_agent.pdb"}
        hits := []string{}
        for _, m := range markers {
                if bytes.Contains(data, []byte(m)) {
                        hits = append(hits, m)
                }
        }
        if len(hits) < 2 {
                return "", false
        }
        out["pe"] = peFactsOf(f)
        out["efi_stage"] = map[string]any{
                "subsystem":  "EFI application (10)",
                "markers":    hits,
                "protocols":  "EFI_BLOCK_IO (raw disk sector access)",
                "behavior":   "chainloads hidden sector 34 written by the installer; part of \\EFI\\VOID boot chain",
                "pdb":        "boot_agent.pdb",
        }
        return "efi_boot_stage", true
}

// MBR stage
var mbrPat = []byte{0xFA, 0x31, 0xC0, 0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0, 0xBC, 0x00, 0x7A, 0xFB, 0xB4, 0x02,
        0xB0, 0x01, 0xB5, 0x00, 0xB1, 0x22, 0xB6, 0x00, 0xBB, 0x00, 0x7C, 0xCD, 0x13, 0x72, 0x05,
        0xEA, 0x00, 0x7C, 0x00, 0x00, 0xEB, 0xFE}

func analyzeMBR(path string, data []byte, out map[string]any) (string, bool) {
        if len(data) != 512 || !bytes.HasPrefix(data, mbrPat) {
                return "", false
        }
        if data[510] != 0x55 || data[511] != 0xAA {
                return "", false
        }
        out["mbr_stage"] = map[string]any{
                "size":          512,
                "behavior":      "CLI; segments zeroed; stack 0x7a00; INT 13h AH=02 read CHS(0,0,0x22) = hidden sector 34 to 0x7c00; far jump; hang on failure",
                "signature":     "0x55AA present; partition table zeroed (original partition table destroyed)",
                "recovery_note": "host recovery requires restoring the original MBR (backup, image, or disk forensics) - the stage destroys the partition table",
        }
        return "mbr_boot_stage", true
}

// agent.py
func analyzeAgentPy(path string, data []byte, out map[string]any) (string, bool) {
        markers := []string{"WRAPPED_DLL", "HD Realtek Audio Player", "PN_PANEL", "app_bound_encrypted_key", "pn_py.log"}
        hits := 0
        for _, m := range markers {
                if bytes.Contains(data, []byte(m)) {
                        hits++
                }
        }
        if hits < 2 {
                return "", false
        }
        src := string(data)
        info := map[string]any{"markers_matched": hits}
        for _, name := range []string{"PANEL_URL", "PANEL_TOKEN"} {
                if m := regexp.MustCompile(name + `\s*=\s*"([^"]*)"`).FindStringSubmatch(src); m != nil {
                        info[strings.ToLower(name)] = m[1]
                }
        }
        if m := regexp.MustCompile(`Source: ([^\r\n]+)`).FindStringSubmatch(src); m != nil {
                info["build_host_leak"] = m[1]
        }
        if m := regexp.MustCompile(`WRAPPED_DLL = '([A-Za-z0-9+/=]{500,})'`).FindStringSubmatch(src); m != nil {
                if blob, err := base64.StdEncoding.DecodeString(m[1]); err == nil {
                        h := sha256.Sum256(blob)
                        info["wrapped_dll"] = map[string]any{
                                "size": len(blob), "sha256": fmt.Sprintf("%x", h),
                                "note": "MinGW x64 DLL injected into suspended browser processes; decrypts the app-bound encryption key and answers over named pipe \\\\.\\pipe\\<pid_to_tag(pid)>; imports kernel32/oleaut32/ole32 only (no network imports)",
                        }
                }
        }
        out["agent_py"] = info
        return "agent_py", true
}

// stage container file
func analyzeContainer(path string, data []byte, out map[string]any, savedir string) (string, bool) {
        files, entries, ok := parseVoidContainer(data)
        if !ok {
                return "", false
        }
        saved := saveContainer(entries, savedir)
        for i := range files {
                if saved[i] != "" {
                        files[i].Saved = saved[i]
                }
        }
        out["stage_container"] = map[string]any{"files": files}
        return "stage_container", true
}

// raw .dat blob
func analyzeDatBlob(path string, data []byte, out map[string]any, savedir string) (string, bool) {
        if !reJarDat.MatchString(filepath.Base(path)) {
                return "", false
        }
        var key [4]byte
        var ok bool
        src := ""
        if k, okk := recoverKeyByPrefix(data); okk {
                key, ok, src = k, true, "builder-stable zlib prefix"
        }
        if !ok {
                if k, okk := recoverKeyByBrute(data); okk {
                        key, ok, src = k, true, "brute-forced on zlib magic"
                }
        }
        if !ok {
                return "", false
        }
        inflated, _ := inflateDat(data, key)
        files, entries, okf := parseVoidContainer(inflated)
        st := map[string]any{
                "dat":         filepath.Base(path),
                "xor_key":     fmt.Sprintf("%02x %02x %02x %02x", key[0], key[1], key[2], key[3]),
                "key_source":  src,
                "inflated":    len(inflated),
                "files":       files,
                "cipher_note": "out[i] = enc[i] XOR K[i mod 4] XOR ((i*157) & 0xff), then zlib",
        }
        if okf {
                saved := saveContainer(entries, savedir)
                for i := range files {
                        if saved[i] != "" {
                                files[i].Saved = saved[i]
                        }
                }
                st["files"] = files
        }
        out["stage_dat"] = st
        return "stage_dat_blob", true
}

// ---------------- dead-drop config ----------------

func deaddropConfig(data []byte) map[string]any {
        flips := map[string][]byte{"plaintext": data}
        for _, k := range []struct {
                name string
                key  byte
        }{{"xor_0x94", 0x94}, {"xor_0xdb", 0xDB}} {
                b := make([]byte, len(data))
                for i, c := range data {
                        b[i] = c ^ k.key
                }
                flips[k.name] = b
        }
        urls := map[string][]string{}
        encOf := map[string][]string{}
        toks := map[string][]string{}
        for enc, buf := range flips {
                for _, u := range findURLs(buf) {
                        if strings.Contains(u, "trycloudflare.com") {
                                if !contains(urls["all"], u) {
                                        urls["all"] = append(urls["all"], u)
                                }
                                encOf[u] = append(encOf[u], enc)
                        }
                }
                for _, t := range reToken.FindAllStringSubmatch(string(buf), -1) {
                        if !contains(toks["all"], t[1]) {
                                toks["all"] = append(toks["all"], t[1])
                        }
                }
        }
        sort.Strings(urls["all"])
        sort.Strings(toks["all"])
        encMap := map[string]string{}
        for u, e := range encOf {
                encMap[u] = strings.Join(e, ", ")
        }
        return map[string]any{
                "urls":        urls["all"],
                "url_encodings": encMap,
                "panel_tokens": toks["all"],
                "endpoints": []string{
                        "/agent/death (stage download + ?s=<stage> status beacons)",
                        "/api/webhooks/ (create log: token,hwid,hostname,os,user,version,kind,user_agent)",
                        "/api/webhooks/update (cookies/passwords/tokens/wallet_files exfil)",
                        "/api/webhooks/zip (bulk zip upload)",
                        "/static/pn/<hex>.json (server-side plugin/config manifest)",
                },
                "beacons": []string{
                        "fabric dropper: GET <url>&s=boot&k=jar",
                        "stub DLL: GET <url>&s=<stage>&k=dll (dl_ok/dl_fail, spawn_ok, py_start/py_ready/pyerr)",
                        "python boot.py: POST error traces to <url>&s=pyerr",
                        "native client: POST JSON to /api/webhooks/*",
                },
                "carrier": "trycloudflare.com quick tunnels (ephemeral; hostnames rotate per deployment - match endpoint/token shape, not the hostname)",
        }
}

// ---------------- main ----------------

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "usage: Void <sample-path>")
                os.Exit(1)
        }
        sample := os.Args[1]
        data, err := os.ReadFile(sample)
        if err != nil {
                fmt.Fprintf(os.Stderr, "cannot read %s: %v\n", sample, err)
                os.Exit(3)
        }

        fmt.Printf("[void] Void/PhantomNet extractor v%s (static analysis only)\n", version)
        fmt.Printf("[void] sample: %s (%d bytes)\n", sample, len(data))

        savedir := filepath.Join("Void_extracted", "input")
        _ = os.MkdirAll(savedir, 0o755)

        out := map[string]any{}
        input := hashInfo(data)
        input["path"] = sample
        out["family"] = "Void (PhantomNet MaaS)"
        out["extractor"] = map[string]any{"tool": "Void extractor", "version": version,
                "analysis_mode": "static only - sample never executed"}
        out["input"] = input

        cfg := deaddropConfig(data)
        out["deaddrop"] = cfg

        var component string
        detected := false

        switch {
        case len(data) >= 2 && data[0] == 'P' && data[1] == 'K':
                if comp, ok := analyzeJar(sample, out, filepath.Join("Void_extracted", "fabric_mod")); ok {
                        component, detected = comp, true
                }
                if !detected {
                        if comp, ok := analyzeDatBlob(sample, data, out, savedir); ok {
                                component, detected = comp, true
                        }
                }
        case len(data) >= 2 && data[0] == 'M' && data[1] == 'Z':
                if comp, ok := analyzeEFI(sample, data, out); ok {
                        component, detected = comp, true
                }
                if !detected {
                        if comp, ok := analyzeStubDLL(sample, data, out, filepath.Join("Void_extracted", "stub_dll")); ok {
                                component, detected = comp, true
                        }
                }
                if !detected {
                        if comp, ok := analyzeVoidRAT(sample, data, out); ok {
                                component, detected = comp, true
                        }
                }
                if !detected {
                        if comp, ok := analyzeBootkitInstaller(sample, data, out); ok {
                                component, detected = comp, true
                        }
                }
        }

        if !detected {
                if comp, ok := analyzeMBR(sample, data, out); ok {
                        component, detected = comp, true
                }
        }
        if !detected {
                if comp, ok := analyzeContainer(sample, data, out, savedir); ok {
                        component, detected = comp, true
                }
        }
        if !detected {
                if comp, ok := analyzeAgentPy(sample, data, out); ok {
                        component, detected = comp, true
                }
        }
        if !detected {
                if comp, ok := analyzeDatBlob(sample, data, out, savedir); ok {
                        component, detected = comp, true
                }
        }

        if !detected {
                out["component"] = "unknown"
                out["notes"] = "no Void structures recognized; sample may be a non-Void artifact or an unsupported stage"
                fmt.Println("[void] component: unknown (JSON still emitted with dead-drop scan results)")
        } else {
                out["component"] = component
                fmt.Printf("[void] component: %s\n", component)
        }

        out["iocs"] = map[string]any{
                "urls":         cfg["urls"],
                "panel_tokens": cfg["panel_tokens"],
                "paths": []string{
                        "%TEMP%\\voidboot", "%TEMP%\\voidboot\\hint.txt", "%TEMP%\\voidboot\\py",
                        "%TEMP%\\voidboot\\agent.py", "%TEMP%\\voidboot\\pagent.py", "%TEMP%\\voidboot\\py.zip",
                        "%TEMP%\\voidboot\\rt", "%TEMP%\\pn_py.log",
                        "%APPDATA%\\Microsoft Store (agent staging)",
                        "%LOCALAPPDATA%\\HD Realtek Audio Player (run marker)",
                        "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26010.5-0\\ (installer masquerade)",
                        "X:\\EFI\\VOID\\bootx64.efi (ESP hijack)",
                },
                "filenames":    []string{"MsMpEng.exe", "MsMpEngSvc.exe", "boot_agent.efi", "boot_stage.bin", "agent.py", "pagent.py", "boot.py", "py.zip", "VoidRestore.exe.exe", "hint.txt", "SetupComplete.cmd"},
                "service_task": []string{"service: Defender Platform MsMpEngSvc masquerade", "WMI sub: WindowsDefenderHealthService", "task: \\Microsoft\\Windows\\Defender\\UsbMediaCheck", "task: \\Microsoft\\Windows\\Windows Defender\\Windows Defender Health Service"},
                "mitre_techs": []string{
                        "T1546.003 WMI Event Subscription", "T1547.003 Windows Service", "T1547.001 Registry Run Keys",
                        "T1542.003 Bootkit (MBR)", "T1542.005 UEFI/bootmgr hijack (\\EFI\\VOID, testsigning, nointegritychecks)",
                        "T1555.003 Web Browser Credential Injection (Chromium v20 ABE via suspended browser + DLL + named pipe)",
                        "T1555.005 Cookies from Web Browsers", "T1539 Steal Web Session Cookie",
                        "T1552.001 Unsecured Credentials in Files (wallets)",
                        "T1213 Data from Information Repositories (MS Graph)", "T1074.001 Local Data Staging",
                        "T1573 Encrypted Channel (ChaCha20-Poly1305 in VoidRAT)", "T1105 Ingress Tool Transfer (dead-drop pagent.py)",
                        "T1071.001 Web Protocols (HTTPS panel/JSON webhooks)", "T1562.001 Impair Defenses (Defender exclusions)",
                        "T1053.005 Scheduled Task (5-minute USB task)",
                },
        }

        blob, err := json.MarshalIndent(out, "", "  ")
        if err != nil {
                fmt.Fprintf(os.Stderr, "[void] json marshal failed: %v\n", err)
                os.Exit(3)
        }
        outName := "Void_extractor_output.json"
        if err := os.WriteFile(outName, blob, 0o644); err != nil {
                fmt.Fprintf(os.Stderr, "[void] cannot write %s: %v\n", outName, err)
                os.Exit(3)
        }
        fmt.Printf("[void] wrote %s (%d bytes)\n", outName, len(blob))
        abs, _ := filepath.Abs(outName)
        fmt.Printf("KSEXTRACT:JSONFILE:%s\n", abs)
}
