package deps

import (
	"strings"
	"unicode"
)

// NormalizeSPDXLicense trims declared license metadata and rejects control
// characters or oversized strings. It returns "" when no valid declaration is present.
func NormalizeSPDXLicense(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 128 {
		return ""
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return ""
		}
	}
	return trimmed
}
