package deps

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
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

type pyProjectTOML struct {
	Project struct {
		Dependencies         []string            `toml:"dependencies"`
		OptionalDependencies map[string][]string `toml:"optional-dependencies"`
		License              any                 `toml:"license"`
		Classifiers          []string            `toml:"classifiers"`
	} `toml:"project"`
	DependencyGroups map[string][]any `toml:"dependency-groups"`
	Tool             struct {
		Poetry struct {
			Dependencies    map[string]any `toml:"dependencies"`
			DevDependencies map[string]any `toml:"dev-dependencies"`
			Group           map[string]struct {
				Dependencies map[string]any `toml:"dependencies"`
			} `toml:"group"`
		} `toml:"poetry"`
	} `toml:"tool"`
}

func pythonGroupScope(group string) string {
	g := strings.ToLower(strings.TrimSpace(group))
	if strings.Contains(g, "test") {
		return ScopeTest
	}
	if strings.Contains(g, "dev") || strings.Contains(g, "lint") || strings.Contains(g, "doc") || strings.Contains(g, "type") || strings.Contains(g, "ci") {
		return ScopeDevelopment
	}
	return ScopeOptional
}

func exactPoetryPin(spec string) string {
	s := strings.TrimSpace(spec)
	if s == "" || s == "*" {
		return ""
	}
	if v := exactPythonPin(s); v != "" {
		return v
	}
	if s[0] < '0' || s[0] > '9' || strings.ContainsAny(s, " \t,*^~<>!=|") {
		return ""
	}
	return s
}

func parsePyProjectTOML(content []byte) (Result, error) {
	var doc pyProjectTOML
	if err := toml.Unmarshal(content, &doc); err != nil {
		return Result{Supported: true}, fmt.Errorf("parse pyproject.toml: %w", err)
	}
	result := Result{Supported: true}
	seen := map[string]struct{}{}

	appendPEP508 := func(sectionLabel, scope string, lines []string) {
		for _, rawLine := range lines {
			line := strings.TrimSpace(rawLine)
			if line == "" {
				continue
			}
			parsed := parsePythonRequirementLine(line)
			if parsed.skipReason != "" {
				addWarning(&result.Warnings, "skipped %s entry: %s", sectionLabel, parsed.skipReason)
				continue
			}
			if parsed.name == "" {
				continue
			}
			normalizedName := normalizePythonName(parsed.name)
			locator := "pyproject:" + scope + ":" + normalizedName
			if _, exists := seen[locator]; exists {
				continue
			}
			seen[locator] = struct{}{}
			evidence := stringMap("source", "pyproject.toml", "section", sectionLabel)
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
	}

	appendPEP508("project.dependencies", ScopeRuntime, doc.Project.Dependencies)

	optKeys := make([]string, 0, len(doc.Project.OptionalDependencies))
	for k := range doc.Project.OptionalDependencies {
		optKeys = append(optKeys, k)
	}
	sort.Strings(optKeys)
	for _, k := range optKeys {
		appendPEP508("project.optional-dependencies."+k, pythonGroupScope(k), doc.Project.OptionalDependencies[k])
	}

	groupKeys := make([]string, 0, len(doc.DependencyGroups))
	for k := range doc.DependencyGroups {
		groupKeys = append(groupKeys, k)
	}
	sort.Strings(groupKeys)
	for _, k := range groupKeys {
		var stringEntries []string
		for _, item := range doc.DependencyGroups[k] {
			if s, ok := item.(string); ok {
				stringEntries = append(stringEntries, s)
			}
		}
		gLower := strings.ToLower(strings.TrimSpace(k))
		scope := ScopeDevelopment
		if strings.Contains(gLower, "test") {
			scope = ScopeTest
		}
		appendPEP508("dependency-groups."+k, scope, stringEntries)
	}

	appendPoetrySection := func(sectionLabel, scope string, entries map[string]any) {
		if len(entries) == 0 {
			return
		}
		names := make([]string, 0, len(entries))
		for k := range entries {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, rawName := range names {
			if strings.EqualFold(strings.TrimSpace(rawName), "python") {
				continue
			}
			normalizedName := normalizePythonName(strings.TrimSpace(rawName))
			if normalizedName == "" {
				continue
			}
			var constraint string
			switch val := entries[rawName].(type) {
			case string:
				constraint = strings.TrimSpace(val)
			case map[string]any:
				if _, isPath := val["path"]; isPath {
					addWarning(&result.Warnings, "skipped %s non-registry dependency %q", sectionLabel, rawName)
					continue
				}
				if _, isGit := val["git"]; isGit {
					addWarning(&result.Warnings, "skipped %s non-registry dependency %q", sectionLabel, rawName)
					continue
				}
				if _, isURL := val["url"]; isURL {
					addWarning(&result.Warnings, "skipped %s non-registry dependency %q", sectionLabel, rawName)
					continue
				}
				if ver, ok := val["version"].(string); ok {
					constraint = strings.TrimSpace(ver)
				}
			default:
				continue
			}
			locator := "pyproject:" + scope + ":" + normalizedName
			if _, exists := seen[locator]; exists {
				continue
			}
			seen[locator] = struct{}{}
			version := exactPoetryPin(constraint)
			req := normalizedName
			if constraint != "" {
				req += " " + constraint
			}
			result.Dependencies = append(result.Dependencies, ParsedDependency{
				Ecosystem:       packageurl.TypePyPi,
				Name:            normalizedName,
				Version:         version,
				ResolvedVersion: version,
				Relationship:    RelationshipDirect,
				Scope:           scope,
				Requirement:     req,
				Locator:         locator,
				Depth:           intPointer(0),
				Evidence:        stringMap("source", "pyproject.toml", "section", sectionLabel),
			})
		}
	}

	appendPoetrySection("tool.poetry.dependencies", ScopeRuntime, doc.Tool.Poetry.Dependencies)
	appendPoetrySection("tool.poetry.dev-dependencies", ScopeDevelopment, doc.Tool.Poetry.DevDependencies)
	poetryGroupKeys := make([]string, 0, len(doc.Tool.Poetry.Group))
	for k := range doc.Tool.Poetry.Group {
		poetryGroupKeys = append(poetryGroupKeys, k)
	}
	sort.Strings(poetryGroupKeys)
	for _, k := range poetryGroupKeys {
		gScope := ScopeDevelopment
		if strings.Contains(strings.ToLower(strings.TrimSpace(k)), "test") {
			gScope = ScopeTest
		}
		appendPoetrySection("tool.poetry.group."+k+".dependencies", gScope, doc.Tool.Poetry.Group[k].Dependencies)
	}

	if lic := pyProjectLicense(doc); lic != "" {
		for i := range result.Dependencies {
			if result.Dependencies[i].Evidence == nil {
				result.Dependencies[i].Evidence = map[string]string{}
			}
			if _, ok := result.Dependencies[i].Evidence["license"]; !ok {
				result.Dependencies[i].Evidence["license"] = lic
			}
		}
	}

	return result, nil
}

// pyProjectLicense extracts the declared license from PEP 621 metadata:
// `license = "MIT"`, `license = {text = "MIT"}`, or an OSI classifier.
func pyProjectLicense(doc pyProjectTOML) string {
	switch v := doc.Project.License.(type) {
	case string:
		if lic := NormalizeSPDXLicense(v); lic != "" {
			return lic
		}
	case map[string]any:
		if text, ok := v["text"].(string); ok {
			if lic := NormalizeSPDXLicense(text); lic != "" {
				return lic
			}
		}
	}
	for _, classifier := range doc.Project.Classifiers {
		if strings.HasPrefix(classifier, "License :: OSI Approved :: ") {
			name := strings.TrimSpace(strings.TrimPrefix(classifier, "License :: OSI Approved :: "))
			if lic := NormalizeSPDXLicense(name); lic != "" {
				return lic
			}
		}
	}
	return ""
}
