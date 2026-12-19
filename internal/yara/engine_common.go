package yara

import (
	"regexp"
	"time"
)

// scanTimeout is the default per-file scan timeout for both engines.
// A single 20 MB sample against our rulesets scans in well under a second;
// 60 s only ever trips on pathological input or a wedged filesystem.
const scanTimeout = 60 * time.Second

// familyNameSanitizer allows only [A-Za-z0-9_-] in dispatch targets, so a
// malformed meta.family can never traverse paths.
var familyNameSanitizer = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

// SanitizeFamilyName reduces a family label to a safe dispatch token.
func SanitizeFamilyName(s string) string {
	out := familyNameSanitizer.ReplaceAllString(s, "_")
	out = regexp.MustCompile(`_+`).ReplaceAllString(out, "_")
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}
