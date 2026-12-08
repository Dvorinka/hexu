package deps

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
	"golang.org/x/mod/modfile"
)

func parseGoMod(content []byte) (Result, error) {
	file, err := modfile.Parse("go.mod", content, nil)
	if err != nil {
		return Result{Supported: true}, fmt.Errorf("parse go.mod: %w", err)
	}
	result := Result{Supported: true}
	for _, requirement := range file.Require {
		modulePath := strings.TrimSpace(requirement.Mod.Path)
		version := strings.TrimSpace(requirement.Mod.Version)
		if modulePath == "" || version == "" {
			addWarning(&result.Warnings, "skipped incomplete go.mod requirement")
			continue
		}
		evidence := stringMap("source", "go.mod require")
		locator := "require:" + modulePath + "@" + version
		// The main module's replace directives decide which code is built.
		if replacement := goModReplacement(file, modulePath, version); replacement != nil {
			if replacement.New.Version == "" {
				addWarning(&result.Warnings, "%s@%s is replaced by local directory %s; that code is not a published module version, so advisories cannot be matched", modulePath, version, replacement.New.Path)
				continue
			}
			evidence["replaces"] = modulePath + "@" + version
			locator += "=>" + replacement.New.Path + "@" + replacement.New.Version
			modulePath, version = replacement.New.Path, replacement.New.Version
		}
		namespace, name := splitGoModulePath(modulePath)
		relationship := RelationshipDirect
		var depth *int
		if requirement.Indirect {
			relationship = RelationshipTransitive
		} else {
			depth = intPointer(0)
		}
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypeGolang,
			Namespace:       namespace,
			Name:            name,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    relationship,
			Scope:           ScopeRuntime,
			Requirement:     version,
			Locator:         locator,
			Depth:           depth,
			Evidence:        evidence,
		})
	}
	return result, nil
}

// goModReplacement returns the replace directive that applies to path at
// version: a version-specific directive wins over a path-wide one.
func goModReplacement(file *modfile.File, path, version string) *modfile.Replace {
	var pathWide *modfile.Replace
	for _, replacement := range file.Replace {
		if replacement.Old.Path != path {
			continue
		}
		if replacement.Old.Version == version {
			return replacement
		}
		if replacement.Old.Version == "" {
			pathWide = replacement
		}
	}
	return pathWide
}

// GoModToolchainMinimum returns the oldest Go release a go.mod allows to
// build it ("1.22.3"), from its toolchain line or else its go line, or ""
// when it declares neither. It is a floor, not the toolchain a build uses.
func GoModToolchainMinimum(content []byte) string {
	file, err := modfile.Parse("go.mod", content, nil)
	if err != nil {
		return ""
	}
	if file.Toolchain != nil {
		if version := GoReleaseVersion(file.Toolchain.Name); version != "" {
			return version
		}
	}
	if file.Go != nil {
		return GoReleaseVersion("go" + file.Go.Version)
	}
	return ""
}

// GoReleaseVersion converts a Go toolchain name such as "go1.22.3" or
// "go1.22" to the version OSV uses for the standard library ("1.22.3",
// "1.22.0"). Pre-releases and development builds return "".
func GoReleaseVersion(name string) string {
	fields := strings.Fields(name)
	if len(fields) == 0 || !strings.HasPrefix(fields[0], "go") {
		return ""
	}
	parts := strings.Split(strings.TrimPrefix(fields[0], "go"), ".")
	if len(parts) < 2 || len(parts) > 3 {
		return ""
	}
	for _, part := range parts {
		if part == "" || strings.Trim(part, "0123456789") != "" {
			return ""
		}
	}
	if len(parts) == 2 {
		parts = append(parts, "0")
	}
	return strings.Join(parts, ".")
}

func parseGoSum(content []byte) (Result, error) {
	result := Result{Supported: true}
	type sumEntry struct {
		dep       ParsedDependency
		moduleSum string
		goModSum  string
	}
	entries := map[string]*sumEntry{}
	order := []string{}
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			addWarning(&result.Warnings, "skipped malformed go.sum line %d", lineNumber)
			continue
		}
		modulePath, version, sum := fields[0], fields[1], fields[2]
		sumKind := "module"
		if strings.HasSuffix(version, "/go.mod") {
			version = strings.TrimSuffix(version, "/go.mod")
			sumKind = "go.mod"
		}
		key := modulePath + "@" + version
		entry, exists := entries[key]
		if !exists {
			namespace, name := splitGoModulePath(modulePath)
			entry = &sumEntry{dep: ParsedDependency{
				Ecosystem:       packageurl.TypeGolang,
				Namespace:       namespace,
				Name:            name,
				Version:         version,
				ResolvedVersion: version,
				Relationship:    RelationshipUnknown,
				Scope:           ScopeUnknown,
				Locator:         "sum:" + key,
				Evidence:        stringMap("source", "go.sum"),
			}}
			entries[key] = entry
			order = append(order, key)
		}
		if sumKind == "go.mod" {
			entry.goModSum = sum
		} else {
			entry.moduleSum = sum
			entry.dep.Integrity = sum
		}
	}
	if err := scanner.Err(); err != nil {
		return result, fmt.Errorf("read go.sum: %w", err)
	}
	for _, key := range order {
		entry := entries[key]
		if entry.moduleSum != "" {
			entry.dep.Evidence["module_sum"] = entry.moduleSum
		}
		if entry.goModSum != "" {
			entry.dep.Evidence["go_mod_sum"] = entry.goModSum
		}
		if entry.dep.Integrity == "" {
			entry.dep.Integrity = entry.goModSum
		}
		result.Dependencies = append(result.Dependencies, entry.dep)
	}
	if len(result.Dependencies) > 0 {
		result.Warnings = append([]string{"go.sum is not a dependency graph; it is cryptographic evidence, so relationship and scope are unknown"}, result.Warnings...)
	}
	return result, nil
}

func splitGoModulePath(modulePath string) (string, string) {
	index := strings.LastIndex(modulePath, "/")
	if index < 0 {
		return "", modulePath
	}
	return modulePath[:index], modulePath[index+1:]
}
