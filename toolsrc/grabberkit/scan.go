package grabberkit

// String-scanning helpers shared by extractors: ASCII/wide string runs and
// C-struct string slots.

import (
	"bytes"
	"unicode/utf16"
)

// ASCIIStrings extracts runs of >= minLen printable ASCII bytes.
func ASCIIStrings(data []byte, minLen int) []string {
	var out []string
	start := -1
	for i, b := range data {
		ok := b >= 0x20 && b < 0x7f
		if ok && start < 0 {
			start = i
		} else if !ok && start >= 0 {
			if i-start >= minLen {
				out = append(out, string(data[start:i]))
			}
			start = -1
		}
	}
	if start >= 0 && len(data)-start >= minLen {
		out = append(out, string(data[start:]))
	}
	return out
}

// WideStrings extracts UTF-16LE runs of >= minLen chars.
func WideStrings(data []byte, minLen int) []string {
	var out []string
	i := 0
	for i+1 < len(data) {
		// align to even offsets
		var start = -1
		j := i
		var runes []rune
		for j+1 < len(data) {
			r := rune(int16(data[j]) | int16(data[j+1])<<8)
			if r >= 0x20 && r < 0x7f || r > 0xa0 {
				if start < 0 {
					start = j
				}
				runes = append(runes, r)
				j += 2
			} else {
				break
			}
		}
		if start >= 0 && len(runes) >= minLen {
			out = append(out, string(runes))
			i = j
		} else {
			i += 2
		}
		if start >= 0 && len(runes) >= minLen {
			// already advanced
		}
	}
	return out
}

// FindWide returns file offsets of the UTF-16LE encoding of s.
func FindWide(data []byte, s string) []int {
	enc := utf16.Encode([]rune(s))
	needle := make([]byte, len(enc)*2)
	for i, r := range enc {
		needle[i*2] = byte(r)
		needle[i*2+1] = byte(r >> 8)
	}
	return findAll(data, needle)
}

// FindASCII returns file offsets of s.
func FindASCII(data []byte, s string) []int {
	return findAll(data, []byte(s))
}

func findAll(hay, needle []byte) []int {
	var out []int
	off := 0
	for {
		i := bytes.Index(hay[off:], needle)
		if i < 0 {
			break
		}
		out = append(out, off+i)
		off += i + 1
	}
	return out
}

// IsMostlyPrintable reports a printable-ASCII ratio >= 90%.
func IsMostlyPrintable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	n := 0
	for _, c := range b {
		if c >= 0x09 && c < 0x7f {
			n++
		}
	}
	return n*10 >= len(b)*9
}

// CStr reads a NUL-terminated string at off (bounded by max).
func CStr(data []byte, off, max int) string {
	if off < 0 || off >= len(data) {
		return ""
	}
	end := off + max
	if end > len(data) {
		end = len(data)
	}
	seg := data[off:end]
	if i := bytes.IndexByte(seg, 0); i >= 0 {
		seg = seg[:i]
	}
	if IsMostlyPrintable(seg) {
		return string(seg)
	}
	return ""
}
