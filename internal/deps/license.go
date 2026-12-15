package deps

import (
	"regexp"
	"strings"
	"unicode"
)

// spdxLicenseAliases maps common declared-license spellings (lowercased,
// whitespace-collapsed) to canonical SPDX license identifiers.
var spdxLicenseAliases = map[string]string{
	"mit":                         "MIT",
	"mit license":                 "MIT",
	"the mit license (mit)":       "MIT",
	"apache 2.0":                  "Apache-2.0",
	"apache-2.0":                  "Apache-2.0",
	"apache 2":                    "Apache-2.0",
	"apache-2":                    "Apache-2.0",
	"apache license 2.0":          "Apache-2.0",
	"apache license, version 2.0": "Apache-2.0",
	"apache license version 2.0":  "Apache-2.0",
	"apache license, version 2.0 (apache-2.0)": "Apache-2.0",
	"bsd 3-clause": "BSD-3-Clause",
	"bsd-3-clause": "BSD-3-Clause",
	"bsd 3-clause \"new\" or \"revised\" license": "BSD-3-Clause",
	"bsd 2-clause":                    "BSD-2-Clause",
	"bsd-2-clause":                    "BSD-2-Clause",
	"bsd 2-clause simplified license": "BSD-2-Clause",
	"isc":                             "ISC",
	"isc license":                     "ISC",
	"gplv2":                           "GPL-2.0",
	"gpl-2.0":                         "GPL-2.0",
	"gplv3":                           "GPL-3.0",
	"gpl-3.0":                         "GPL-3.0",
	"lgplv2.1":                        "LGPL-2.1",
	"lgpl-2.1":                        "LGPL-2.1",
	"lgplv3":                          "LGPL-3.0",
	"lgpl-3.0":                        "LGPL-3.0",
	"agplv3":                          "AGPL-3.0",
	"agpl-3.0":                        "AGPL-3.0",
	"mpl 2.0":                         "MPL-2.0",
	"mpl-2.0":                         "MPL-2.0",
	"mozilla public license 2.0":      "MPL-2.0",
	"unlicense":                       "Unlicense",
	"the unlicense":                   "Unlicense",
	"cc0-1.0":                         "CC0-1.0",
	"cc0 1.0":                         "CC0-1.0",
	"epl-2.0":                         "EPL-2.0",
	"epl 2.0":                         "EPL-2.0",
	"wtfpl":                           "WTFPL",
	"0bsd":                            "0BSD",
	"bsd zero clause license":         "0BSD",
	"python-2.0":                      "Python-2.0",
	"psf license":                     "PSF-2.0",
	"psf-2.0":                         "PSF-2.0",
	"zlib":                            "Zlib",
	"zlib license":                    "Zlib",
	"boost-1.0":                       "BSL-1.0",
	"bsl 1.0":                         "BSL-1.0",
	"bsl-1.0":                         "BSL-1.0",
}

var spdxIDTokenRegex = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.\-]*(?:\+)?$`)

var licenseRefRegex = regexp.MustCompile(`^(?:LicenseRef|DocumentRef)-[A-Za-z0-9.\-]+(?::[A-Za-z0-9.\-]+)?\+?$`)

// NormalizeSPDXLicense canonicalizes a declared license string to an SPDX
// license identifier or expression. Common aliases ("MIT License",
// "Apache 2.0", "BSD 3-Clause", "ISC License") map to canonical IDs;
// well-formed expressions using AND/OR/WITH and parentheses are preserved
// with each simple identifier alias-normalized. It returns "" when no valid
// declaration is present (empty, oversized, control characters, or
// malformed expression syntax) so callers never fabricate a license.
func NormalizeSPDXLicense(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 256 {
		return ""
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return ""
		}
	}
	collapsed := strings.Join(strings.Fields(trimmed), " ")
	lower := strings.ToLower(collapsed)
	if canonical, ok := spdxLicenseAliases[lower]; ok {
		return canonical
	}
	if strings.EqualFold(collapsed, "NOASSERTION") || strings.EqualFold(collapsed, "NONE") {
		return ""
	}
	// Validate and normalize an SPDX expression token by token.
	tokens := strings.FieldsFunc(collapsed, func(r rune) bool { return r == ' ' || r == '\t' })
	out := make([]string, 0, len(tokens))
	needOperand := true
	for _, tok := range tokens {
		upper := strings.ToUpper(tok)
		if upper == "AND" || upper == "OR" || upper == "WITH" {
			if needOperand {
				return ""
			}
			out = append(out, upper)
			needOperand = true
			continue
		}
		if tok == "(" {
			out = append(out, tok)
			needOperand = true
			continue
		}
		if tok == ")" {
			if needOperand {
				return ""
			}
			out = append(out, tok)
			needOperand = false
			continue
		}
		// Strip and re-emit surrounding parentheses.
		prefix := ""
		suffix := ""
		t := tok
		for strings.HasPrefix(t, "(") {
			prefix += "("
			t = t[1:]
		}
		for strings.HasSuffix(t, ")") {
			suffix += ")"
			t = t[:len(t)-1]
		}
		if t == "" {
			return ""
		}
		operand := t
		if canonical, ok := spdxLicenseAliases[strings.ToLower(operand)]; ok {
			operand = canonical
		} else if !spdxIDTokenRegex.MatchString(operand) &&
			!licenseRefRegex.MatchString(operand) {
			return ""
		}
		out = append(out, prefix+operand+suffix)
		needOperand = false
	}
	if needOperand || len(out) == 0 {
		return ""
	}
	joined := strings.Join(out, " ")
	// Balance parentheses.
	depth := 0
	for _, r := range joined {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return ""
			}
		}
	}
	if depth != 0 {
		return ""
	}
	return joined
}
