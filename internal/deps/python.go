package deps

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
	"github.com/pelletier/go-toml/v2"
)

var pythonRequirementPrefix = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([^\]]+)\])?\s*(.*)$`)
var pythonDirectReference = regexp.MustCompile(`\s@\s*\S+`)

type parsedPythonRequirement struct {
	name        string
	extras      string
	constraint  string
	marker      string
	requirement string
	integrity   string
	version     string
	skipReason  string
}

func parseRequirements(fileName string, content []byte) (Result, error) {
	result := Result{Supported: true}
	scope := ScopeRuntime
	lowerName := strings.ToLower(fileName)
	if strings.Contains(lowerName, "test") {
		scope = ScopeTest
	} else if strings.Contains(lowerName, "dev") || strings.Contains(lowerName, "ci") {
		scope = ScopeDevelopment
	}
	lines, err := logicalRequirementLines(content)
	if err != nil {
		return result, err
	}
	seen := map[string]struct{}{}
	for index, line := range lines {
		parsed := parsePythonRequirementLine(line)
		if parsed.skipReason != "" {
			if strings.HasPrefix(parsed.skipReason, "unsupported option") {
				addWarning(&result.Warnings, "%s on line %d", parsed.skipReason, index+1)
			} else {
				addWarning(&result.Warnings, "skipped line %d: %s", index+1, parsed.skipReason)
			}
			continue
		}
		if parsed.name == "" {
			continue
		}
		normalizedName := normalizePythonName(parsed.name)
		locator := "requirement:" + normalizedName
		if _, exists := seen[locator]; exists {
			addWarning(&result.Warnings, "skipped duplicate requirement %q on line %d", parsed.name, index+1)
			continue
		}
		seen[locator] = struct{}{}
		evidence := stringMap("source", fileName)
		if parsed.extras != "" {
			evidence["extras"] = parsed.extras
		}
		if parsed.marker != "" {
			evidence["environment_marker"] = parsed.marker
		}
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypePyPi,
			Name:            normalizedName,
			Version:         parsed.version,
			ResolvedVersion: parsed.version,
			Relationship:    RelationshipDirect,
			Scope:           scope,
			Requirement:     parsed.requirement,
			Integrity:       parsed.integrity,
			Locator:         locator,
			Depth:           intPointer(0),
			Evidence:        evidence,
		})
	}
	return result, nil
}

func logicalRequirementLines(content []byte) ([]string, error) {
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	lines := []string{}
	var pending strings.Builder
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		continued := strings.HasSuffix(line, "\\")
		if continued {
			line = strings.TrimSpace(strings.TrimSuffix(line, "\\"))
		}
		if pending.Len() > 0 && line != "" {
			pending.WriteByte(' ')
		}
		pending.WriteString(line)
		if !continued {
			lines = append(lines, pending.String())
			pending.Reset()
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read requirements file: %w", err)
	}
	if pending.Len() > 0 {
		lines = append(lines, pending.String())
	}
	return lines, nil
}

func parsePythonRequirementLine(line string) parsedPythonRequirement {
	line = stripPythonComment(strings.TrimSpace(line))
	if line == "" {
		return parsedPythonRequirement{}
	}
	lower := strings.ToLower(line)
	for _, prefix := range []string{"-r ", "--requirement", "-c ", "--constraint", "-e ", "--editable", "--index-url", "--extra-index-url", "--find-links", "-f "} {
		if strings.HasPrefix(lower, prefix) {
			return parsedPythonRequirement{skipReason: "unsupported option " + strings.TrimSpace(strings.Split(line, " ")[0])}
		}
	}
	if strings.HasPrefix(lower, "git+") || strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "file:") || strings.HasPrefix(lower, ".") {
		return parsedPythonRequirement{skipReason: "direct non-registry requirement"}
	}
	parts := strings.Fields(line)
	cleaned := make([]string, 0, len(parts))
	integrity := ""
	for i := 0; i < len(parts); i++ {
		part := parts[i]
		if strings.HasPrefix(part, "--hash=") {
			if integrity == "" {
				integrity = strings.TrimPrefix(part, "--hash=")
			}
			continue
		}
		if part == "--hash" && i+1 < len(parts) {
			if integrity == "" {
				integrity = parts[i+1]
			}
			i++
			continue
		}
		cleaned = append(cleaned, part)
	}
	line = strings.Join(cleaned, " ")
	if line == "" {
		return parsedPythonRequirement{skipReason: "hash option without a requirement"}
	}
	if pythonDirectReference.MatchString(line) {
		return parsedPythonRequirement{skipReason: "PEP 508 direct reference is not registry evidence"}
	}
	requirementPart := line
	marker := ""
	if before, after, ok := strings.Cut(line, ";"); ok {
		requirementPart = strings.TrimSpace(before)
		marker = strings.TrimSpace(after)
	}
	matches := pythonRequirementPrefix.FindStringSubmatch(strings.TrimSpace(requirementPart))
	if matches == nil {
		return parsedPythonRequirement{skipReason: "requirement name is invalid or unsupported"}
	}
	name := matches[1]
	extras := matches[2]
	constraint := strings.TrimSpace(matches[3])
	if strings.Contains(constraint, "@") {
		return parsedPythonRequirement{skipReason: "direct reference is not registry evidence"}
	}
	version := exactPythonPin(constraint)
	requirement := name
	if extras != "" {
		requirement += "[" + extras + "]"
	}
	requirement += constraint
	if marker != "" {
		requirement += " ; " + marker
	}
	return parsedPythonRequirement{
		name:        name,
		extras:      extras,
		constraint:  constraint,
		marker:      marker,
		requirement: requirement,
		integrity:   integrity,
		version:     version,
	}
}

func stripPythonComment(line string) string {
	for i, r := range line {
		if r == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

func exactPythonPin(constraint string) string {
	parts := strings.Split(constraint, ",")
	if len(parts) != 1 {
		return ""
	}
	compact := strings.ReplaceAll(strings.TrimSpace(parts[0]), " ", "")
	if !strings.HasPrefix(compact, "==") {
		return ""
	}
	version := strings.TrimPrefix(compact, "==")
	if version == "" || strings.Contains(version, "*") {
		return ""
	}
	return version
}

func normalizePythonName(name string) string {
	replacer := strings.NewReplacer("_", "-", ".", "-")
	return strings.ToLower(replacer.Replace(name))
}

type pipfileLockPackage struct {
	Version  string   `json:"version"`
	Hashes   []string `json:"hashes"`
	Git      string   `json:"git"`
	File     string   `json:"file"`
	Path     string   `json:"path"`
	URL      string   `json:"url"`
	Editable bool     `json:"editable"`
}

type pipfileLock struct {
	Default map[string]pipfileLockPackage `json:"default"`
	Develop map[string]pipfileLockPackage `json:"develop"`
}

func parsePipfileLock(content []byte) (Result, error) {
	var lock pipfileLock
	if err := json.Unmarshal(content, &lock); err != nil {
		return Result{Supported: true}, fmt.Errorf("parse Pipfile.lock: %w", err)
	}
	result := Result{Supported: true}
	addPipfileSection := func(section, scope string, packages map[string]pipfileLockPackage) {
		for name, pkg := range packages {
			if pkg.Git != "" || pkg.File != "" || pkg.Path != "" || pkg.URL != "" || pkg.Editable {
				addWarning(&result.Warnings, "skipped Pipfile.lock entry %q because it is not registry-backed", name)
				continue
			}
			version := strings.TrimPrefix(strings.TrimSpace(pkg.Version), "==")
			if name == "" || version == "" {
				addWarning(&result.Warnings, "skipped Pipfile.lock entry without a pinned version")
				continue
			}
			integrity := ""
			if len(pkg.Hashes) > 0 {
				integrity = pkg.Hashes[0]
			}
			normalizedName := normalizePythonName(name)
			result.Dependencies = append(result.Dependencies, ParsedDependency{
				Ecosystem:       packageurl.TypePyPi,
				Name:            normalizedName,
				Version:         version,
				ResolvedVersion: version,
				Relationship:    RelationshipUnknown,
				Scope:           scope,
				Integrity:       integrity,
				Locator:         section + ":" + normalizedName,
				Evidence:        stringMap("source", "Pipfile.lock", "section", section),
			})
		}
	}
	addPipfileSection("default", ScopeRuntime, lock.Default)
	addPipfileSection("develop", ScopeDevelopment, lock.Develop)
	return result, nil
}

type tomlPackageLock struct {
	Package []struct {
		Name     string `toml:"name"`
		Version  string `toml:"version"`
		Category string `toml:"category"`
		Source   any    `toml:"source"`
	} `toml:"package"`
}

func parseTOMLPackageLock(fileName string, content []byte) (Result, error) {
	var lock tomlPackageLock
	if err := toml.Unmarshal(content, &lock); err != nil {
		return Result{Supported: true}, fmt.Errorf("parse %s: %w", fileName, err)
	}
	result := Result{Supported: true}
	if len(lock.Package) == 0 {
		return result, fmt.Errorf("%s has no [[package]] entries", fileName)
	}
	defaultRegistry := fileName != "uv.lock"
	seen := map[string]int{}
	for _, pkg := range lock.Package {
		name := normalizePythonName(strings.TrimSpace(pkg.Name))
		version := strings.TrimSpace(pkg.Version)
		if name == "" || version == "" {
			addWarning(&result.Warnings, "skipped %s package without a name or pinned version", fileName)
			continue
		}
		if !tomlSourceIsRegistry(pkg.Source, defaultRegistry) {
			addWarning(&result.Warnings, "skipped %s package %q because it is not registry-backed", fileName, name)
			continue
		}
		locator := "package:" + name + "@" + version
		seen[locator]++
		if seen[locator] > 1 {
			locator = fmt.Sprintf("%s#%d", locator, seen[locator])
		}
		scope := ScopeUnknown
		if strings.EqualFold(pkg.Category, "dev") {
			scope = ScopeDevelopment
		} else if strings.EqualFold(pkg.Category, "main") {
			scope = ScopeRuntime
		}
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypePyPi,
			Name:            name,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    RelationshipUnknown,
			Scope:           scope,
			Locator:         locator,
			Evidence:        stringMap("source", fileName),
		})
	}
	return result, nil
}

func tomlSourceIsRegistry(source any, defaultRegistry bool) bool {
	if source == nil {
		return defaultRegistry
	}
	switch value := source.(type) {
	case string:
		lower := strings.ToLower(value)
		return lower == "" || lower == "registry" || strings.HasPrefix(lower, "registry+") || strings.HasPrefix(lower, "https://pypi.org") || strings.HasPrefix(lower, "https://pypi.python.org")
	case map[string]any:
		_, registry := value["registry"]
		return registry
	default:
		return false
	}
}
