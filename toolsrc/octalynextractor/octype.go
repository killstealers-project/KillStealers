// octype.go — Octalyn family format definitions, ported from the ZAI
// extractor kit's Octalyn_ResponseKit_v1.0_r1 source/extractor/octype.go
// (authored by an earlier GLM version, 2026-11-01; stdlib-only Go).
//
// Port notes (KillStealers family implementation agent, 2026-12-15):
//   - ParsePE resource walker: the kit used a package-global dirOffBase
//     variable captured by closure; re-parameterized as an explicit
//     argument (no global state) but the guarded 3-level walk, the
//     data-dir[2] offsets and every bounds check are kept as-is.
//   - Classify: same format-driven channel classification (telegram /
//     discord / smtp / panel / unknown), same regexes, same field names.
//   - Everything the KillStealers contract forbids (network liveness probe)
//     lives only in the kit's tg_extractor and is NOT ported.
//
// Octalyn stub builds carry their exfiltration-channel configuration as
// UTF-16LE strings in RT_RCDATA resources with decimal numeric IDs:
//
//	slot 101 .. slot 110 (observed corpus uses 101 and 102 only)
//
// Channel templates:
//
//	Panel/RAT build : 101 = host or address, 102 = port
//	Telegram build  : 101 = bot token (<id>:<secret>), 102 = chat id
//	Discord / SMTP templates are inferred (no builds in the corpus);
//	classification is therefore format-driven, not position-driven.
package main

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf16"
)

const rtRCDATA = 10 // resource type id for RT_RCDATA

// Resource is one extracted directory resource.
type Resource struct {
	Type uint32
	Name uint32 // integer resource id
	Data []byte
}

// PEInfo carries the subset of PE metadata the extractor needs.
type PEInfo struct {
	Valid     bool
	Machine   uint16
	Timestamp uint32
	Sections  []string
	Resources []Resource
}

var (
	reBotToken = regexp.MustCompile(`^[0-9]{6,12}:[A-Za-z0-9_-]{30,}$`)
	reChatID   = regexp.MustCompile(`^-?[0-9]{4,20}$`)
	reWebhook  = regexp.MustCompile(`^https://(discord\.com|discordapp\.com|discord\.gg)/api/webhooks/[0-9]{5,25}/[A-Za-z0-9_-]{30,}$`)
	reEmail    = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)
	reHost     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.\-]{0,253}[A-Za-z0-9])?$`)
	rePort     = regexp.MustCompile(`^[0-9]{1,5}$`)
	reBool     = regexp.MustCompile(`^(?i)(true|false|yes|no|on|off|0|1|ssl|tls|starttls|none)$`)
	reIP       = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}$`)

	// reNumDotted: KillStealers addition (not in the kit): catches
	// "157.273.835"-style placeholder hosts that the kit's strict 4-octet
	// reIP misses, so the sanitized-host note actually fires.
	reNumDotted = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){2,3}$`)
)

// ParsePE does a light structural parse: headers, section names, and the
// resource directory (type/name/lang tree), collecting every entry.
// Every read is guarded; a malformed file yields an error, never a panic.
func ParsePE(b []byte) (*PEInfo, error) {
	pi := &PEInfo{}
	if len(b) < 0x40 || b[0] != 'M' || b[1] != 'Z' {
		return nil, fmt.Errorf("not an MZ image")
	}
	peOff := int(binary.LittleEndian.Uint32(b[0x3c:]))
	if peOff <= 0 || peOff+4 > len(b) || string(b[peOff:peOff+4]) != "PE\x00\x00" {
		return nil, fmt.Errorf("PE signature not found")
	}
	coff := peOff + 4
	if coff+20 > len(b) {
		return nil, fmt.Errorf("truncated COFF header")
	}
	nSec := int(binary.LittleEndian.Uint16(b[coff+2 : coff+4]))
	optSize := int(binary.LittleEndian.Uint16(b[coff+16 : coff+18]))
	opt := coff + 20
	if opt+optSize > len(b) || optSize < 112 {
		return nil, fmt.Errorf("truncated optional header")
	}
	pi.Machine = binary.LittleEndian.Uint16(b[coff : coff+2])
	pi.Timestamp = binary.LittleEndian.Uint32(b[coff+4 : coff+8])
	magic := binary.LittleEndian.Uint16(b[opt : opt+2])
	var rsrcRVA uint32
	switch magic {
	case 0x20b: // PE32+
		pi.Valid = true
		rsrcRVA = binary.LittleEndian.Uint32(b[opt+112+2*8 : opt+112+2*8+4]) // data dir[2] = resource table
	case 0x10b: // PE32
		pi.Valid = true
		rsrcRVA = binary.LittleEndian.Uint32(b[opt+96+2*8 : opt+96+2*8+4])
	default:
		return nil, fmt.Errorf("unknown optional header magic %#x", magic)
	}
	secOff := opt + optSize
	if secOff+nSec*40 > len(b) {
		return nil, fmt.Errorf("truncated section table")
	}
	type sec struct {
		va, vsz, raw, rawsz uint32
		name                string
	}
	secs := make([]sec, 0, nSec)
	for i := 0; i < nSec; i++ {
		e := b[secOff+i*40 : secOff+(i+1)*40]
		nm := strings.TrimRight(string(e[0:8]), "\x00")
		vsz := binary.LittleEndian.Uint32(e[8:12])
		va := binary.LittleEndian.Uint32(e[12:16])
		rawsz := binary.LittleEndian.Uint32(e[16:20])
		raw := binary.LittleEndian.Uint32(e[20:24])
		secs = append(secs, sec{va, vsz, raw, rawsz, nm})
		pi.Sections = append(pi.Sections, nm)
	}
	rvaToOff := func(rva uint32) (int, bool) {
		for _, s := range secs {
			if rva >= s.va && rva < s.va+max32(s.vsz, s.rawsz) {
				if s.raw == 0 {
					return 0, false
				}
				d := rva - s.va
				if d >= s.rawsz {
					return 0, false
				}
				return int(s.raw + d), true
			}
		}
		return 0, false
	}
	if rsrcRVA == 0 {
		return pi, nil
	}
	// Walk the 3-level resource tree. Guard every read.
	readU32 := func(off int) (uint32, bool) {
		if off < 0 || off+4 > len(b) {
			return 0, false
		}
		return binary.LittleEndian.Uint32(b[off : off+4]), true
	}
	// walk recurses over the directory tree rooted at dirOff (a file offset
	// relative to the base of the whole resource directory, held in base).
	var walk func(base, dirOff, depth int, typ, name uint32)
	walk = func(base, dirOff, depth int, typ, name uint32) {
		if depth > 3 || dirOff < 0 || dirOff+16 > len(b) {
			return
		}
		nNames := int(binary.LittleEndian.Uint16(b[dirOff+12 : dirOff+14]))
		nIDs := int(binary.LittleEndian.Uint16(b[dirOff+14 : dirOff+16]))
		for i := 0; i < nNames+nIDs; i++ {
			e := dirOff + 16 + i*8
			if e+8 > len(b) {
				return
			}
			idName := binary.LittleEndian.Uint32(b[e : e+4])
			ofs := binary.LittleEndian.Uint32(b[e+4 : e+8])
			sub := base + int(ofs&0x7fffffff)
			switch depth {
			case 0:
				if idName&0x80000000 != 0 || ofs&0x80000000 == 0 {
					continue // named type or leaf where a dir is expected
				}
				walk(base, sub, 1, idName, 0)
			case 1:
				if idName&0x80000000 != 0 || ofs&0x80000000 == 0 {
					continue // string-named id or leaf where a dir is expected
				}
				walk(base, sub, 2, typ, idName)
			default:
				// language entry: offset points to DATA_ENTRY (no high bit)
				if ofs&0x80000000 != 0 {
					continue
				}
				de := base + int(ofs)
				rva, ok1 := readU32(de)
				sz, ok2 := readU32(de + 4)
				if !ok1 || !ok2 || sz == 0 || sz > uint32(len(b)) {
					continue
				}
				fo, ok3 := rvaToOff(rva)
				if !ok3 || fo+int(sz) > len(b) {
					continue
				}
				d := make([]byte, sz)
				copy(d, b[fo:fo+int(sz)])
				pi.Resources = append(pi.Resources, Resource{Type: typ, Name: name, Data: d})
			}
		}
	}
	base, ok := rvaToOff(rsrcRVA)
	if !ok {
		return pi, nil
	}
	walk(base, base, 0, 0, 0)
	return pi, nil
}

func max32(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}

// RCDataSlots returns the UTF-16LE string contents of RT_RCDATA resources
// with integer ids in [lo, hi], decoded best-effort.
func RCDataSlots(pi *PEInfo, lo, hi uint32) map[uint32]string {
	out := map[uint32]string{}
	for _, r := range pi.Resources {
		if r.Type != rtRCDATA || r.Name < lo || r.Name > hi {
			continue
		}
		out[r.Name] = DecodeUTF16LE(r.Data)
	}
	return out
}

// DecodeUTF16LE decodes UTF-16LE bytes, tolerating odd trailing byte and NULs.
func DecodeUTF16LE(b []byte) string {
	if len(b)%2 == 1 {
		b = b[:len(b)-1]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	s := strings.TrimRight(string(utf16.Decode(u)), "\x00")
	return strings.TrimSpace(s)
}

// Config is the classified interpretation of the RCDATA slots.
type Config struct {
	Channel   string            // telegram | discord | smtp | panel | unknown
	Fields    map[string]string // labelled values
	Slots     map[uint32]string // raw slot contents
	Confident bool              // format evidence strong (no guess marks)
	Notes     []string
}

type slotVal struct {
	id uint32
	v  string
}

// Classify maps slot contents to a channel schema. Detection is format
// driven: Telegram token -> chat id; webhook URL; SMTP needs >=1 email and
// >=1 host; host+port -> panel. Ported verbatim from the kit's octype.go
// (same regexes, same field names and inference notes).
func Classify(slots map[uint32]string) *Config {
	c := &Config{Fields: map[string]string{}, Slots: slots, Channel: "unknown"}

	tok, has101 := slots[101]
	two, has102 := slots[102]

	switch {
	case reBotToken.MatchString(tok):
		c.Channel = "telegram"
		c.Fields["bot_token"] = tok
		c.Fields["bot_user_id"] = tok[:strings.Index(tok, ":")]
		switch {
		case has102 && reChatID.MatchString(two):
			c.Fields["chat_id"] = two
		case has102:
			c.Fields["chat_id"] = two
			c.Notes = append(c.Notes, "slot 102 does not match expected chat-id format")
		default:
			c.Notes = append(c.Notes, "chat id slot (102) missing")
		}
		c.Confident = has102 && reChatID.MatchString(two)

	case reWebhook.MatchString(tok):
		c.Channel = "discord"
		c.Fields["webhook_url"] = tok
		rest := tok[strings.Index(tok, "/webhooks/")+len("/webhooks/"):]
		parts := strings.SplitN(rest, "/", 2)
		if len(parts) == 2 {
			c.Fields["webhook_id"] = parts[0]
			c.Fields["webhook_token"] = parts[1]
		}
		c.Confident = true

	default:
		// SMTP: collect emails / ports / hosts / booleans across slots 101..110
		var emails, ports, bools, hosts []slotVal
		for id := uint32(101); id <= 110; id++ {
			v, ok := slots[id]
			if !ok || v == "" {
				continue
			}
			switch {
			case reEmail.MatchString(v):
				emails = append(emails, slotVal{id, v})
			case rePort.MatchString(v) && portInRange(v):
				ports = append(ports, slotVal{id, v})
			case reBool.MatchString(v) && len(v) <= 8:
				bools = append(bools, slotVal{id, v})
			case reHost.MatchString(v):
				hosts = append(hosts, slotVal{id, v})
			}
		}
		if len(emails) >= 1 && len(hosts) >= 1 {
			c.Channel = "smtp"
			c.Confident = len(emails) >= 2
			c.Fields["smtp_host"] = hosts[0].v
			c.Fields["smtp_host_slot"] = fmt.Sprintf("%d", hosts[0].id)
			if len(ports) > 0 {
				c.Fields["smtp_port"] = ports[0].v
				c.Fields["smtp_port_slot"] = fmt.Sprintf("%d", ports[0].id)
			}
			c.Fields["sender_email"] = emails[0].v
			c.Fields["sender_email_slot"] = fmt.Sprintf("%d", emails[0].id)
			if len(emails) > 1 {
				c.Fields["receiver_email"] = emails[1].v
				c.Fields["receiver_email_slot"] = fmt.Sprintf("%d", emails[1].id)
			}
			// password: any slot not consumed yet with non-trivial content
			used := map[uint32]bool{}
			used[hosts[0].id] = true
			for _, e := range emails {
				used[e.id] = true
			}
			for _, p := range ports {
				used[p.id] = true
			}
			for _, p := range bools {
				used[p.id] = true
			}
			for id := uint32(101); id <= 110; id++ {
				if used[id] {
					continue
				}
				if v, ok := slots[id]; ok && v != "" {
					c.Fields["sender_password"] = v
					c.Fields["sender_password_slot"] = fmt.Sprintf("%d", id)
					break
				}
			}
			for _, b := range bools {
				c.Fields["ssl"] = b.v
				c.Fields["ssl_slot"] = fmt.Sprintf("%d", b.id)
			}
			if _, ok := c.Fields["ssl"]; !ok {
				c.Notes = append(c.Notes, "SSL toggle not present as a dedicated slot; check port (465/587/25) for implicit TLS")
			}
			if !c.Confident {
				c.Notes = append(c.Notes, "only one email slot found; sender/receiver roles inferred")
			}
			break
		}
		// Panel / direct C2: host + port
		if has101 && has102 && rePort.MatchString(two) && portInRange(two) && reHost.MatchString(tok) && !strings.ContainsAny(tok, " \t/") {
			c.Channel = "panel"
			c.Fields["host"] = tok
			c.Fields["port"] = two
			if reIP.MatchString(tok) && !validIP(tok) {
				c.Notes = append(c.Notes, "host looks like an IPv4 literal but octets out of range (placeholder/sanitized?)")
			}
			c.Confident = true
		} else if has101 && tok != "" {
			c.Channel = "unknown"
			c.Fields["slot101"] = tok
			if has102 {
				c.Fields["slot102"] = two
			}
			c.Notes = append(c.Notes, "slot content matches no known channel schema")
		}
	}
	return c
}

func portInRange(v string) bool {
	n := 0
	for _, r := range v {
		n = n*10 + int(r-'0')
		if n > 65535 {
			return false
		}
	}
	return n > 0
}

func validIP(v string) bool {
	for _, p := range strings.Split(v, ".") {
		n := 0
		for _, r := range p {
			n = n*10 + int(r-'0')
		}
		if n > 255 {
			return false
		}
	}
	return true
}

// dottedPlaceholder reports a dotted-numeric host that is NOT a valid IPv4
// literal (wrong component count or an octet > 255) - observed on sanitized
// builds like "157.273.835". KillStealers addition (see reNumDotted).
func dottedPlaceholder(v string) bool {
	return reNumDotted.MatchString(v) && (strings.Count(v, ".") != 3 || !validIP(v))
}
