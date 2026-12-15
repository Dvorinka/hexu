package deps

import (
	"fmt"
	"regexp"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
)

var (
	pubLockPackageRegex = regexp.MustCompile(`^  ([A-Za-z0-9_.\-]+):\s*$`)
	pubEntryRegex       = regexp.MustCompile(`^  ([A-Za-z0-9_.\-]+):\s*(.*?)\s*$`)
	pubChildRegex       = regexp.MustCompile(`^    ([A-Za-z0-9_.\-]+):\s*(.*?)\s*$`)
	pubVersionLineRegex = regexp.MustCompile(`^    version:\s*"?([^"\s]+)"?\s*$`)
	pubExactVersionRe   = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.\-]+)?$`)
)

func unquoteYAMLScalar(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
		return v[1 : len(v)-1]
	}
	// Drop trailing YAML comments on plain scalars.
	if idx := strings.Index(v, " #"); idx >= 0 {
		v = strings.TrimSpace(v[:idx])
	}
	return v
}

// parsePubspecLock parses pubspec.lock `packages:` entries with pinned
// versions. Path/git sourced entries are skipped with a warning.
func parsePubspecLock(content []byte) (Result, error) {
	result := Result{Supported: true}
	inPackages := false
	type pending struct {
		name, version, source string
	}
	var cur *pending
	flush := func() {
		if cur == nil {
			return
		}
		p := *cur
		cur = nil
		if p.name == "" || p.version == "" {
			return
		}
		if p.source != "" && !strings.EqualFold(p.source, "hosted") {
			addWarning(&result.Warnings, "skipped pubspec.lock package %q because it is not hosted-registry backed", p.name)
			return
		}
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypePub,
			Name:            p.name,
			Version:         p.version,
			ResolvedVersion: p.version,
			Relationship:    RelationshipUnknown,
			Scope:           ScopeUnknown,
			Locator:         p.name + "@" + p.version,
			Evidence:        stringMap("format", "pubspec-lock"),
		})
	}
	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSuffix(raw, "\r")
		if strings.HasPrefix(line, "packages:") {
			inPackages = true
			continue
		}
		if inPackages && line != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			inPackages = false
			flush()
			continue
		}
		if !inPackages {
			continue
		}
		if m := pubLockPackageRegex.FindStringSubmatch(line); len(m) == 2 {
			flush()
			cur = &pending{name: m[1]}
			continue
		}
		if cur == nil {
			continue
		}
		if m := pubVersionLineRegex.FindStringSubmatch(line); len(m) == 2 {
			cur.version = unquoteYAMLScalar(m[1])
			continue
		}
		if m := pubChildRegex.FindStringSubmatch(line); len(m) == 3 && strings.EqualFold(m[1], "source") {
			cur.source = unquoteYAMLScalar(m[2])
		}
	}
	flush()
	if len(result.Dependencies) == 0 {
		return result, fmt.Errorf("pubspec.lock contains no hosted packages with pinned versions")
	}
	return result, nil
}

// parsePubspecYAML is the manifest fallback used when pubspec.lock is absent.
// Constraint strings stay in Requirement; only exact versions become Version.
func parsePubspecYAML(content []byte) (Result, error) {
	result := Result{Supported: true}
	section := ""
	type pending struct {
		name, requirement, version string
		nonRegistry                bool
		scope                      string
	}
	var cur *pending
	flush := func() {
		if cur == nil {
			return
		}
		p := *cur
		cur = nil
		if p.name == "" {
			return
		}
		if p.nonRegistry {
			addWarning(&result.Warnings, "skipped pubspec dependency %q because it is path or git backed", p.name)
			return
		}
		version := ""
		if pubExactVersionRe.MatchString(p.version) {
			version = p.version
		} else if pubExactVersionRe.MatchString(p.requirement) {
			version = p.requirement
		}
		locator := "dependencies:" + p.name
		if p.scope == ScopeDevelopment {
			locator = "dev_dependencies:" + p.name
		}
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypePub,
			Name:            p.name,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    RelationshipDirect,
			Scope:           p.scope,
			Requirement:     firstNonEmpty(p.requirement, p.version),
			Locator:         locator,
			Depth:           intPointer(0),
			Evidence:        stringMap("format", "pubspec-yaml"),
		})
	}
	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSuffix(raw, "\r")
		if line == "dependencies:" || line == "dev_dependencies:" || line == "dependency_overrides:" {
			flush()
			section = strings.TrimSuffix(line, ":")
			continue
		}
		if section == "" {
			continue
		}
		if line != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			flush()
			section = ""
			continue
		}
		if m := pubEntryRegex.FindStringSubmatch(line); len(m) == 3 {
			flush()
			scope := ScopeRuntime
			if section == "dev_dependencies" {
				scope = ScopeDevelopment
			}
			if section == "dependency_overrides" {
				scope = ScopeOptional
			}
			cur = &pending{name: m[1], scope: scope, requirement: unquoteYAMLScalar(m[2])}
			continue
		}
		if cur != nil {
			if m := pubChildRegex.FindStringSubmatch(line); len(m) == 3 {
				key := strings.ToLower(m[1])
				val := unquoteYAMLScalar(m[2])
				switch key {
				case "version":
					cur.version = val
				case "git", "path":
					cur.nonRegistry = true
				}
			}
		}
	}
	flush()
	return result, nil
}
