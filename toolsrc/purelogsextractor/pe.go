// pe.go - minimal PE / .NET metadata reader for the PureLogs extractor.
// Corruption-tolerant: never assumes the metadata tables parse; works from
// the stream headers and raw heaps only (the stub corrupts the #~ layout
// deliberately - missing Assembly table, EventPtr without Event, bogus
// coded indexes - so table walking is NOT a valid strategy here).
package main

import (
        "bytes"
        "crypto/sha256"
        "encoding/binary"
        "encoding/hex"
        "fmt"
        "math"
)

type sectionInfo struct {
        Name    string  `json:"name"`
        VA      uint32  `json:"va"`
        VSize   uint32  `json:"vsize"`
        RawPtr  uint32  `json:"raw_ptr"`
        RawSize uint32  `json:"raw_size"`
        Entropy float64 `json:"entropy"`
}

type managedRes struct {
        Index   int     `json:"index"`
        Size    int     `json:"size"`
        SHA256  string  `json:"sha256"`
        Entropy float64 `json:"entropy"`
        Head16  string  `json:"head16"`
}

type peInfo struct {
        Arch         string            `json:"arch"`
        ImageBase    uint64            `json:"image_base"`
        EntryRVA     uint32            `json:"entry_rva"`
        Sections     []sectionInfo     `json:"sections"`
        OverlaySize  int64             `json:"overlay_size"`
        DotNet       bool              `json:"dotnet"`
        ClrFlags     uint32            `json:"clr_flags,omitempty"`
        EntryToken   string            `json:"entry_token,omitempty"`
        MetaVer      string            `json:"metadata_version,omitempty"`
        ImportDlls   []string          `json:"import_dlls,omitempty"`
        SingleImport string            `json:"single_import,omitempty"`
        ManagedRes   []managedRes      `json:"managed_resources,omitempty"`
        USHeapSize   int               `json:"us_heap_size,omitempty"`
        USCandidates []string          `json:"us_key_candidates,omitempty"`
        USMarkers    []string          `json:"us_markers,omitempty"`
        ResNamespace string            `json:"res_namespace,omitempty"`
        VersionInfo  map[string]string `json:"version_info,omitempty"`
}

func entropy(b []byte) float64 {
        if len(b) == 0 {
                return 0
        }
        var freq [256]int
        for _, c := range b {
                freq[c]++
        }
        e := 0.0
        n := float64(len(b))
        for _, c := range freq {
                if c > 0 {
                        p := float64(c) / n
                        e -= p * math.Log2(p)
                }
        }
        return e
}

type secSimple struct {
        va, vsize, rawPtr, rawSize uint32
}

func rvaToOff(data []byte, rva uint32, secs []secSimple) (uint32, bool) {
        for _, s := range secs {
                if rva >= s.va && rva < s.va+s.vsize {
                        off := s.rawPtr + (rva - s.va)
                        if int(off) < len(data) {
                                return off, true
                        }
                }
        }
        return 0, false
}

func parsePE(data []byte) (*peInfo, []secSimple, error) {
        if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
                return nil, nil, fmt.Errorf("not an MZ file")
        }
        off := int(binary.LittleEndian.Uint32(data[0x3C:]))
        if off+24 > len(data) || data[off] != 'P' || data[off+1] != 'E' {
                return nil, nil, fmt.Errorf("no PE header")
        }
        machine := binary.LittleEndian.Uint16(data[off+4:])
        nsec := int(binary.LittleEndian.Uint16(data[off+6:]))
        optsz := binary.LittleEndian.Uint16(data[off+20:])
        magic := binary.LittleEndian.Uint16(data[off+24:])
        arch := "unknown"
        switch {
        case machine == 0x8664:
                arch = "x64"
        case machine == 0x14c:
                arch = "x86"
        }
        var ib uint64
        if magic == 0x20b {
                ib = binary.LittleEndian.Uint64(data[off+48:])
        } else {
                ib = uint64(binary.LittleEndian.Uint32(data[off+52:]))
        }
        entry := binary.LittleEndian.Uint32(data[off+40:])
        pi := &peInfo{Arch: arch, ImageBase: ib, EntryRVA: entry}
        var dd int
        if magic == 0x20b {
                dd = off + 24 + 112 // PE32+: 112-byte standard optional header
        } else {
                dd = off + 24 + 96 // PE32: 96-byte standard optional header
        }
        if dd+128 > len(data) {
                return nil, nil, fmt.Errorf("truncated data directories")
        }
        impRVA := binary.LittleEndian.Uint32(data[dd+8:])
        clrRVA := binary.LittleEndian.Uint32(data[dd+112:])
        so := off + 24 + int(optsz)
        var secs []secSimple
        for i := 0; i < nsec && so+40 <= len(data); i++ {
                var name [8]byte
                copy(name[:], data[so:so+8])
                sn := bytes.IndexByte(name[:], 0)
                if sn < 0 {
                        sn = 8
                }
                s := secSimple{
                        va:      binary.LittleEndian.Uint32(data[so+12:]),
                        vsize:   binary.LittleEndian.Uint32(data[so+8:]),
                        rawPtr:  binary.LittleEndian.Uint32(data[so+20:]),
                        rawSize: binary.LittleEndian.Uint32(data[so+16:]),
                }
                secs = append(secs, s)
                if int(s.rawPtr) < len(data) {
                        secData := data[s.rawPtr:]
                        if len(secData) > int(s.rawSize) {
                                secData = secData[:s.rawSize]
                        }
                        pi.Sections = append(pi.Sections, sectionInfo{
                                Name:    string(name[:sn]),
                                VA:      s.va,
                                VSize:   s.vsize,
                                RawPtr:  s.rawPtr,
                                RawSize: s.rawSize,
                                Entropy: entropy(secData),
                        })
                }
                so += 40
        }
        var maxEnd uint32
        for _, s := range secs {
                if e := s.rawPtr + s.rawSize; e > maxEnd {
                        maxEnd = e
                }
        }
        if int(maxEnd) < len(data) {
                pi.OverlaySize = int64(len(data) - int(maxEnd))
        }
        if clrRVA != 0 {
                if co, ok := rvaToOff(data, clrRVA, secs); ok && int(co)+24 <= len(data) {
                        pi.DotNet = true
                        pi.ClrFlags = binary.LittleEndian.Uint32(data[co+16:])
                        pi.EntryToken = fmt.Sprintf("%#x", binary.LittleEndian.Uint32(data[co+20:]))
                        mdRVA := binary.LittleEndian.Uint32(data[co+8:])
                        resRVA := binary.LittleEndian.Uint32(data[co+24:])
                        resSZ := binary.LittleEndian.Uint32(data[co+28:])
                        if mdo, ok2 := rvaToOff(data, mdRVA, secs); ok2 {
                                parseDotNetMetadata(data, mdo, pi)
                        }
                        if resSZ > 0 {
                                carveManagedResources(data, resRVA, resSZ, secs, pi)
                        }
                }
        }
        if impRVA != 0 {
                if io, ok := rvaToOff(data, impRVA, secs); ok {
                        for {
                                if int(io)+20 > len(data) {
                                        break
                                }
                                fn := binary.LittleEndian.Uint32(data[io:])
                                if fn == 0 {
                                        break
                                }
                                nameRVA := binary.LittleEndian.Uint32(data[io+12:])
                                if no, ok2 := rvaToOff(data, nameRVA, secs); ok2 {
                                        if e := bytes.IndexByte(data[no:], 0); e > 0 {
                                                pi.ImportDlls = append(pi.ImportDlls, string(data[no:no+uint32(e)]))
                                        }
                                }
                                io += 20
                        }
                }
                if len(pi.ImportDlls) == 1 && pi.ImportDlls[0] == "mscoree.dll" {
                        if io, ok := rvaToOff(data, impRVA, secs); ok {
                                thunk := binary.LittleEndian.Uint32(data[io+16:])
                                if to, ok2 := rvaToOff(data, thunk, secs); ok2 {
                                        for {
                                                if int(to)+4 > len(data) {
                                                        break
                                                }
                                                hint := binary.LittleEndian.Uint32(data[to:])
                                                if hint == 0 {
                                                        break
                                                }
                                                if hint&0x80000000 == 0 {
                                                        if fo, ok3 := rvaToOff(data, hint+2, secs); ok3 {
                                                                if e := bytes.IndexByte(data[fo:], 0); e > 0 {
                                                                        pi.SingleImport = string(data[fo : fo+uint32(e)])
                                                                }
                                                        }
                                                } else {
                                                        pi.SingleImport = fmt.Sprintf("#%d", hint&0xFFFF)
                                                }
                                                to += 4
                                        }
                                }
                        }
                }
        }
        pi.VersionInfo = scanVersionInfo(data)
        return pi, secs, nil
}

// parseDotNetMetadata reads the BSJB header, streams and the #US heap.
func parseDotNetMetadata(data []byte, mdOff uint32, pi *peInfo) {
        mdo := int(mdOff)
        if mdo+16 > len(data) || string(data[mdo:mdo+4]) != "BSJB" {
                return
        }
        verLen := int(binary.LittleEndian.Uint32(data[mdo+12:]))
        if mdo+16+verLen+4 > len(data) {
                return
        }
        nStreams := int(binary.LittleEndian.Uint16(data[mdo+16+verLen+2:]))
        pi.MetaVer = string(bytes.TrimRight(data[mdo+16:mdo+16+verLen], "\x00"))
        so := mdo + 16 + verLen + 4
        var usOff, usSz, strOff, strSz int
        for i := 0; i < nStreams && so+8 <= len(data); i++ {
                o := binary.LittleEndian.Uint32(data[so:])
                sz := binary.LittleEndian.Uint32(data[so+4:])
                cur := so + 8
                nm := []byte{}
                for len(nm) < 40 {
                        b := data[cur]
                        nm = append(nm, b)
                        cur++
                        if b == 0 && (cur-so)%4 == 0 {
                                break
                        }
                }
                name := string(bytes.TrimRight(nm, "\x00"))
                switch name {
                case "#US":
                        usOff, usSz = mdo+int(o), int(sz)
                case "#Strings":
                        strOff, strSz = mdo+int(o), int(sz)
                }
                for (cur-so)%4 != 0 {
                        cur++
                }
                so = cur
        }
        pi.USHeapSize = usSz
        if usSz > 0 && usOff+usSz <= len(data) {
                blob := data[usOff : usOff+usSz]
                us := parseUSHeap(blob)
                pi.USCandidates = append(pi.USCandidates, us...)
                classifyUS(pi)
        }
        if strSz > 0 && strOff+strSz <= len(data) {
                ss := data[strOff : strOff+strSz]
                if bytes.Contains(ss, []byte("Properties.Resources")) {
                        i := bytes.Index(ss, []byte("Properties.Resources"))
                        j := i
                        for j > 0 {
                                c := ss[j-1]
                                if (c >= 'A' && c <= 'z') || c == '_' || c == '.' {
                                        j--
                                        continue
                                }
                                break
                        }
                        pi.ResNamespace = string(ss[j : i+len("Properties.Resources")])
                }
        }
}

func classifyUS(pi *peInfo) {
        markerSet := map[string]bool{
                "ResourceA": true, "Find ": true, "Virtual ": true, "Alloc": true,
                "Write ": true, "Process ": true, "Memory": true, "Protect": true,
                "Open ": true, "Close ": true, "Handle": true, "kernel ": true,
                "32.dll": true, "file:///": true, "Location": true,
                "System.Security.Cryptography.AesCryptoServiceProvider": true,
                "GetDelegateForFunctionPointer": true,
        }
        cands := []string{}
        for _, s := range pi.USCandidates {
                if markerSet[s] {
                        pi.USMarkers = append(pi.USMarkers, s)
                        continue
                }
                if bytes.Contains([]byte(s), []byte("System.")) {
                        continue
                }
                if len(s) >= 12 && len(s) <= 40 {
                        ok := true
                        for _, c := range s {
                                if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_') {
                                        ok = false
                                        break
                                }
                        }
                        if ok {
                                cands = append(cands, s)
                        }
                }
        }
        pi.USCandidates = cands
}

// parseUSHeap decodes the #US heap blobs (length-prefixed UTF-16 strings,
// single trailing flag byte).
func parseUSHeap(blob []byte) []string {
        out := []string{}
        i := 1
        for i < len(blob) {
                b := blob[i]
                var ln int
                if b&0x80 != 0 {
                        if i+1 >= len(blob) {
                                break
                        }
                        ln = int(b&0x7F)<<8 | int(blob[i+1])
                        i += 2
                } else {
                        ln = int(b)
                        i++
                }
                if ln <= 0 || i+ln > len(blob) {
                        break
                }
                s := blob[i : i+ln]
                i += ln
                if ln%2 == 1 {
                        s = s[:ln-1]
                }
                u := make([]rune, 0, len(s)/2)
                for j := 0; j+1 < len(s); j += 2 {
                        u = append(u, rune(binary.LittleEndian.Uint16(s[j:])))
                }
                out = append(out, string(u))
        }
        return out
}

// carveManagedResources reads the CLI resource blob (length-prefixed streams).
func carveManagedResources(data []byte, resRVA, resSZ uint32, secs []secSimple, pi *peInfo) {
        ro, ok := rvaToOff(data, resRVA, secs)
        if !ok {
                return
        }
        if int(ro)+int(resSZ) > len(data) {
                resSZ = uint32(len(data) - int(ro))
        }
        blob := data[ro : ro+resSZ]
        off := 0
        idx := 0
        for off+4 <= len(blob) && idx < 12 {
                ln := int(binary.LittleEndian.Uint32(blob[off:]))
                if ln <= 0 || off+4+ln > len(blob) {
                        break
                }
                r := blob[off+4 : off+4+ln]
                sum := sha256.Sum256(r)
                hl := len(r)
                if hl > 16 {
                        hl = 16
                }
                pi.ManagedRes = append(pi.ManagedRes, managedRes{
                        Index:   idx,
                        Size:    ln,
                        SHA256:  hex.EncodeToString(sum[:]),
                        Entropy: entropy(r),
                        Head16:  hex.EncodeToString(r[:hl]),
                })
                off += 4 + ln
                idx++
        }
}

// scanVersionInfo pulls RT_VERSION strings (UTF-16) out of the whole file.
func scanVersionInfo(data []byte) map[string]string {
        out := map[string]string{}
        for _, key := range []string{"FileDescription", "ProductName", "CompanyName", "OriginalFilename", "FileVersion"} {
                needle := utf16Bytes(key)
                i := bytes.Index(data, needle)
                if i < 0 {
                        continue
                }
                j := i + len(needle)
                var val []byte
                for j+1 < len(data) {
                        c := data[j : j+2]
                        if c[0] == 0 && c[1] == 0 {
                                break
                        }
                        val = append(val, c...)
                        j += 2
                }
                out[key] = utf16ToString(val)
        }
        if len(out) == 0 {
                return nil
        }
        return out
}

func utf16Bytes(s string) []byte {
        out := make([]byte, 0, len(s)*2)
        for _, c := range s {
                out = append(out, byte(c), 0)
        }
        return out
}

func utf16ToString(b []byte) string {
        out := make([]rune, 0, len(b)/2)
        for i := 0; i+1 < len(b); i += 2 {
                out = append(out, rune(binary.LittleEndian.Uint16(b[i:])))
        }
        return string(out)
}
