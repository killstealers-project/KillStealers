// FormBookXLoaderExtractor — KillStealers family extractor for
// FormBook / XLoader (the form-grabbing infostealer MaaS, 2016–2026; renamed
// XLoader in 2020, latest observed generation 8.7 per Zscaler ThreatLabz).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//      argv[1] = working sample path; stdout = [FormBook] progress lines;
//      FormBookXLoader_extractor_output.json written to the CWD and announced
//      with KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when
//      the sample is not this family); non-zero only for operational failures.
//
// What this extractor targets (from the v0.3.4 analysis of the 2020–2023
// delivery corpus, 100% static — the sample is never executed):
//
//   * the NATIVE CORE ENVELOPE (the dropped FormBook payload): the classic
//     one-section, no-import, whole-section-encrypted PE with a 512-byte
//     all-zero overlay (byte-verified in the 2022-12 dropped core
//     sha256 d0b843d4…426f5f2a, 189 440 B: single .text, entropy 8.00
//     across every 4 KB block, EP inside the section, zero imports, overlay
//     512×0x00). The envelope self-decrypts at runtime; the operator config
//     (C2 list / campaign serial / grabber strings) sits behind the envelope
//     AND the VM+RC4 string chain documented publicly by JPCERTCC
//     MalConfScan and tildedennis/malware (the config code patterns
//     `83 C4 0C 6A 14 E8 …` + the stack-VM decoder). This extractor proves
//     the envelope boundary on the bytes (uniform entropy + absent config
//     patterns) and surfaces the envelope metrics — it does not pretend to
//     decrypt what only exists in runtime memory.
//
//   * the DELPHI INSTALLER DELIVERY FORM (the 2020 jstrosch corpus sample,
//     sha256 b721bab0…1ffe99): a Delphi RTL dropper whose FormBook core is
//     split across a run of ≥ 20 fake RT_BITMAP resources of near-constant
//     size (35 × 5 660 B in the corpus sample, IDs 264–298, contiguous
//     spacing, chunk entropies ~7.3) — the encrypted payload container is
//     inventoried chunk-by-chunk and dumped as an artifact.
//
// Identification gates are structural + corpus-anchored; generic packers and
// crypters (the ConfuserEx .NET dropper stage of the same chain is handled
// by the repo's generic layer) are deliberately NOT this family's gate.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact and the chunk-container dump.
package main

import (
        "bytes"
        "encoding/binary"
        "fmt"
        "math"
        "os"
        "sort"

        "killstealers/toolsrc/grabberkit"
)

const (
        toolVersion = "1.0.0"
        familyLabel = "FormBookXLoader"
)

// Delphi RTL markers (byte-verified in the 2020 installer corpus sample).
var delphiMarkers = []string{
        "SOFTWARE\\Borland\\Delphi\\RTL",
        "Software\\Borland\\Delphi\\Locales",
        "This program must be run under Win32",
}

// The JPCERTCC MalConfScan config-location patterns for UNPACKED FormBook
// cores; their absence in an encrypted envelope is part of the boundary
// proof (see docs/families/FormBookXLoader.md §3).
var configPattern = []byte{0x83, 0xC4, 0x0C, 0x6A, 0x14, 0xE8}
var stringsPattern = []byte{0x6A, 0x00, 0x50, 0xC6, 0x85}

func main() {
        if len(os.Args) < 2 {
                fmt.Fprintln(os.Stderr, "[FormBook] usage: formbookxloaderextractor <sample-path>")
                os.Exit(2)
        }
        if err := run(os.Args[1]); err != nil {
                fmt.Fprintf(os.Stderr, "[FormBook] operational failure: %v\n", err)
                os.Exit(1)
        }
}

func run(path string) error {
        data, err := os.ReadFile(path)
        if err != nil {
                return err
        }
        rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
        fmt.Printf("[FormBook] analyzing %s (%d bytes)\n", path, len(data))

        if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
                fmt.Println("[FormBook] not a PE file; nothing to do")
                return rep.EmitChecked()
        }
        pe, err := grabberkit.NewPEFile(data)
        if err != nil {
                fmt.Printf("[FormBook] %v\n", err)
                return rep.EmitChecked()
        }

        fields := map[string]any{}

        // ---- gate 1: the native core envelope ---------------------------------
        env := envelopeScore(pe, data)
        // ---- gate 2: the Delphi installer bitmap-chunk container ---------------
        chunks := bitmapChunkInventory(pe)
        delphi := countMarkers(data, delphiMarkers)

        isEnvelope := env >= 5
        isInstaller := len(chunks) >= 20 && delphi >= 2

        if !isEnvelope && !isInstaller {
                fmt.Printf("[FormBook] no FormBook/XLoader markers (envelope-score=%d/6 chunks=%d delphi=%d); not this family\n",
                        env, len(chunks), delphi)
                return rep.EmitChecked()
        }
        rep.Identified = true

        switch {
        case isEnvelope:
                analyzeEnvelope(rep, pe, data, fields, env)
        case isInstaller:
                analyzeInstaller(rep, pe, data, fields, chunks, delphi)
        }

        rep.Config = fields
        return rep.EmitChecked()
}

// envelopeScore counts the byte-verified structural traits of the FormBook
// native core envelope (one section, whole-section encryption, zero imports,
// zero overlay).
func envelopeScore(pe *grabberkit.PEFile, data []byte) int {
        if pe.IsDotNet() || len(pe.Sections) != 1 {
                return 0
        }
        sc := 0
        s := pe.Sections[0]
        e := entropy(data[s.RawPtr : s.RawPtr+s.RawSize])
        if e >= 7.3 {
                sc++
        }
        if s.Name == ".text" {
                sc++
        }
        if pe.DataDirs[1].RVA == 0 {
                sc++
        }
        if pe.OverlaySize >= 128 && pe.OverlaySize <= 2048 {
                ov := data[pe.OverlayOff:]
                allZero := true
                for _, b := range ov {
                        if b != 0 {
                                allZero = false
                                break
                        }
                }
                if allZero {
                        sc++
                }
        }
        // uniformly encrypted: every 16 KB block of the section is high-entropy
        if e >= 7.3 && uniformHighEntropy(data[s.RawPtr:s.RawPtr+s.RawSize], 16384, 7.0) {
                sc++
        }
        // the unpacked-core config patterns must be ABSENT (encrypted envelope)
        if !bytes.Contains(data, configPattern) && !bytes.Contains(data, stringsPattern) {
                sc++
        }
        if sc < 5 {
                return 0 // partial matches are not this family
        }
        return sc
}

func analyzeEnvelope(rep *grabberkit.Report, pe *grabberkit.PEFile, data []byte,
        fields map[string]any, score int) {
        rep.Variant = "native core envelope (self-decrypting one-section payload)"
        s := pe.Sections[0]
        fields["envelope_score"] = fmt.Sprintf("%d/6", score)
        fields["section"] = fmt.Sprintf("%s v %#x r %#x", s.Name, s.VirtualSize, s.RawSize)
        fields["section_entropy"] = fmt.Sprintf("%.2f", entropy(data[s.RawPtr:s.RawPtr+s.RawSize]))
        fields["uniform_encryption"] = uniformHighEntropy(data[s.RawPtr:s.RawPtr+s.RawSize], 16384, 7.0)
        fields["import_directory"] = pe.DataDirs[1].RVA == 0
        fields["overlay_bytes"] = pe.OverlaySize
        if pe.OverlaySize > 0 && pe.OverlaySize < 4096 {
                fields["overlay_all_zero"] = bytes.Count(data[pe.OverlayOff:], []byte{0}) == int(pe.OverlaySize)
        }
        fields["config_patterns_present"] = bytes.Contains(data, configPattern)
        fields["sections"] = sectionCensus(pe)

        rep.ConfigNotes = "FormBook/XLoader native core envelope: the whole single " +
                "section is encrypted (uniform entropy across every block; the JPCERTCC " +
                "MalConfScan config-location patterns are absent from the bytes) and the " +
                "stub self-decrypts at runtime. The operator config (C2 URIs, campaign " +
                "serial, grabber strings) lives in the decrypted image behind the " +
                "stack-VM + double-SHA1-key RC4 chain (publicly documented by JPCERTCC " +
                "MalConfScan and tildedennis/malware); run this extractor against a " +
                "memory-dumped/unpacked core for that stage. The envelope boundary is " +
                "proven on the bytes here, not guessed."
        rep.Notes = "Material: the 2022-12 dropped core from the jstrosch corpus " +
                "(sha256 d0b843d438fa30a32980d2a153c93a99461476e07562a215fd8e44426f5f2f58, " +
                "delivered by a ConfuserEx .NET dropper — handled by the repo's generic " +
                "layer — and hash-matched to MalwareBazaar 1e76071f…)."
        fmt.Printf("[FormBook] envelope identified (score %d/6, entropy %s)\n",
                score, fields["section_entropy"])
}

func analyzeInstaller(rep *grabberkit.Report, pe *grabberkit.PEFile, data []byte,
        fields map[string]any, chunks []chunkRec, delphi int) {
        rep.Variant = "Delphi installer delivery form (bitmap-chunk payload container)"

        type chunkOut struct {
                ID    int    `json:"id"`
                Off   string `json:"file_offset"`
                Size  int    `json:"size"`
                Ent   string `json:"entropy"`
        }
        var out []chunkOut
        total := 0
        var cat []byte
        for _, c := range chunks {
                out = append(out, chunkOut{
                        ID: c.id, Off: fmt.Sprintf("%#x", c.off), Size: c.size,
                        Ent: fmt.Sprintf("%.2f", entropy(data[c.off:c.off+c.size])),
                })
                total += c.size
                cat = append(cat, data[c.off:c.off+c.size]...)
        }
        fields["bitmap_chunk_count"] = len(chunks)
        fields["bitmap_chunk_total_bytes"] = total
        fields["bitmap_chunk_size"] = chunks[0].size
        fields["bitmap_ids"] = fmt.Sprintf("%d..%d", chunks[0].id, chunks[len(chunks)-1].id)
        fields["delphi_markers"] = delphi
        fields["chunks"] = out
        fields["sections"] = sectionCensus(pe)

        if len(cat) > 0 {
                dump := "FormBookXLoader_payload_container.bin"
                if err := os.WriteFile(dump, cat, 0o644); err == nil {
                        rep.Artifacts = append(rep.Artifacts, grabberkit.Artifact{
                                Kind: "payload-container",
                                Path: dump,
                                Detail: fmt.Sprintf("concatenated encrypted chunk mass (%d bytes across %d fake RT_BITMAP resources; the FormBook core container)",
                                        len(cat), len(chunks)),
                        })
                        fmt.Printf("[FormBook] dumped payload container (%d bytes, %d chunks)\n", len(cat), len(chunks))
                }
        }

        rep.ConfigNotes = "FormBook/XLoader Delphi installer form: the native core " +
                "is split across a run of near-constant-size fake RT_BITMAP resources " +
                "(byte-verified chunk table above). The chunk mass is the encrypted " +
                "payload container; its decryption happens in the installer's runtime " +
                "and is not statically recoverable from these bytes — the container is " +
                "dumped as an artifact for follow-on analysis."
        rep.Notes = "Material: the 2020-03 jstrosch corpus installer " +
                "(sha256 b721bab0bd5320bc77d0ffc8a747f342cfe8ab1654a69816b3efd0fe021ffe99, " +
                "Cuckoo-documented Formbook activity)."
        fmt.Printf("[FormBook] installer identified: %d chunks x %d bytes\n", len(chunks), chunks[0].size)
}

// ------------------------------------------------------------ resource walk -

type chunkRec struct {
        id   int
        off  int
        size int
}

// bitmapChunkInventory walks the resource tree and returns leaf blobs that
// form a near-constant-size, ID-contiguous run of >= 20 entries (the fake
// resource chunk train of the installer form; observed as type-5 entries of
// 5660 bytes each, IDs 264-298, in the 2020 corpus build).
func bitmapChunkInventory(pe *grabberkit.PEFile) []chunkRec {
	var out []chunkRec
	rd := pe.ResourceDir
	if len(rd) == 0 {
		return nil
	}
	var walk func(dirOff, level, resid int)
	walk = func(dirOff, level, resid int) {
		if dirOff+16 > len(rd) {
			return
		}
		named := int(binary.LittleEndian.Uint16(rd[dirOff+12:]))
		ided := int(binary.LittleEndian.Uint16(rd[dirOff+14:]))
		for i := 0; i < named+ided; i++ {
			e := dirOff + 16 + i*8
			if e+8 > len(rd) {
				return
			}
			nameID := binary.LittleEndian.Uint32(rd[e:])
			dataOff := binary.LittleEndian.Uint32(rd[e+4:])
			if dataOff&0x80000000 != 0 {
				id := int(nameID & 0x7fffffff)
				if level == 0 {
					id = 0
				}
				walk(int(dataOff&0x7fffffff), level+1, id)
				continue
			}
			if level == 2 { // data entry leaf
				rva := binary.LittleEndian.Uint32(rd[dataOff:])
				sz := int(binary.LittleEndian.Uint32(rd[dataOff+4:]))
				if sz >= 512 {
					if off, ok := pe.RVAToOff(rva); ok && off+sz <= len(pe.Data) {
						out = append(out, chunkRec{id: resid, off: off, size: sz})
					}
				}
			}
		}
	}
	walk(0, 0, 0)
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	// keep only the near-constant-size run (the installer's chunk train):
	// group by size, keep the largest group with >= 20 members.
	groups := map[int][]chunkRec{}
	for _, c := range out {
		groups[c.size] = append(groups[c.size], c)
	}
	best := []chunkRec{}
	for _, g := range groups {
		if len(g) > len(best) {
			best = g
		}
	}
	if len(best) < 20 {
		return nil
	}
	// contiguous IDs expected (264..298 in the corpus build); tolerate gaps <= 4
	sort.Slice(best, func(i, j int) bool { return best[i].id < best[j].id })
	gaps := 0
	for i := 1; i < len(best); i++ {
		if best[i].id-best[i-1].id > 4 {
			gaps++
		}
	}
	if gaps > 0 {
		return nil
	}
	return best
}

// ---------------------------------------------------------------- helpers --

func entropy(b []byte) float64 {
        if len(b) == 0 {
                return 0
        }
        var counts [256]int
        for _, c := range b {
                counts[c]++
        }
        n := float64(len(b))
        e := 0.0
        for _, c := range counts {
                if c > 0 {
                        p := float64(c) / n
                        e -= p * math.Log2(p)
                }
        }
        return e
}

func uniformHighEntropy(b []byte, block int, threshold float64) bool {
        if len(b) < block {
                return entropy(b) >= threshold
        }
        for i := 0; i+block <= len(b); i += block {
                if entropy(b[i:i+block]) < threshold {
                        return false
                }
        }
        return true
}

func countMarkers(data []byte, markers []string) int {
        n := 0
        for _, m := range markers {
                if bytes.Contains(data, []byte(m)) {
                        n++
                }
        }
        return n
}

func sectionCensus(pe *grabberkit.PEFile) []string {
        var secs []string
        for _, s := range pe.Sections {
                secs = append(secs, fmt.Sprintf("%s(v %#x/r %#x)", s.Name, s.VirtualSize, s.RawSize))
        }
        return secs
}
