// Package osvmirror keeps a local copy of the OSV database for the package
// ecosystems HEXU parses. A full refresh reads an ecosystem's all.zip export
// with HTTP range requests, so it needs no scratch disk; incremental syncs
// fetch only the records that modified_id.csv lists as newer than the last
// one applied.
package osvmirror

import (
	"fmt"
	"regexp"
	"strings"
)

// ecosystemNames maps the accepted spellings, OSV names and the PURL types
// HEXU's dependency parsers emit, to the OSV ecosystem name, which is also
// the directory of its export.
var ecosystemNames = map[string]string{
	"npm":            "npm",
	"pypi":           "PyPI",
	"go":             "Go",
	"golang":         "Go",
	"maven":          "Maven",
	"crates.io":      "crates.io",
	"cargo":          "crates.io",
	"rubygems":       "RubyGems",
	"gem":            "RubyGems",
	"packagist":      "Packagist",
	"composer":       "Packagist",
	"githubactions":  "GitHub Actions",
	"github actions": "GitHub Actions",
	"nuget":          "NuGet",
	"pub":            "Pub",
}

// Ecosystem returns the OSV ecosystem name for an accepted spelling.
func Ecosystem(name string) (string, bool) {
	eco, ok := ecosystemNames[strings.ToLower(strings.TrimSpace(name))]
	return eco, ok
}

// ParseEcosystems parses a comma-separated list into distinct OSV ecosystem
// names in the order given. An empty list is valid and disables the mirror.
func ParseEcosystems(raw string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eco, ok := Ecosystem(part)
		if !ok {
			return nil, fmt.Errorf("unsupported OSV mirror ecosystem %q (supported: npm, PyPI, Go, Maven, crates.io, RubyGems, Packagist, GitHub Actions, NuGet, Pub)", part)
		}
		if !seen[eco] {
			seen[eco] = true
			out = append(out, eco)
		}
	}
	return out, nil
}

var pep503Separators = regexp.MustCompile(`[-_.]+`)

// NormalizeName returns the form of a package name that the index stores and
// lookups use: lower case, as HEXU's OSV matching compares names; PEP 503
// normalisation for PyPI; group:artifact for Maven; and "-" for "_" in crate
// names, which crates.io treats as the same name.
func NormalizeName(ecosystem, name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	switch ecosystem {
	case "PyPI":
		return pep503Separators.ReplaceAllString(n, "-")
	case "Maven":
		return strings.ReplaceAll(n, "/", ":")
	case "crates.io":
		return strings.ReplaceAll(n, "_", "-")
	}
	return n
}
