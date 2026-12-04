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
	if len(file.Replace) > 0 {
		addWarning(&result.Warnings, "go.mod contains %d replace directives; parsed requirements are pre-replacement evidence", len(file.Replace))
	}
	for _, requirement := range file.Require {
		modulePath := strings.TrimSpace(requirement.Mod.Path)
		version := strings.TrimSpace(requirement.Mod.Version)
		if modulePath == "" || version == "" {
			addWarning(&result.Warnings, "skipped incomplete go.mod requirement")
			continue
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
			Scope:           ScopeUnknown,
			Requirement:     version,
			Locator:         "require:" + modulePath + "@" + version,
			Depth:           depth,
			Evidence:        stringMap("source", "go.mod require"),
		})
	}
	return result, nil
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
