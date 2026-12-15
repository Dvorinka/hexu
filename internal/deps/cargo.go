package deps

import (
	"fmt"
	"sort"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
	"github.com/pelletier/go-toml/v2"
)

func parseCargoManifest(content []byte) (Result, error) {
	var document map[string]any
	if err := toml.Unmarshal(content, &document); err != nil {
		return Result{Supported: true}, fmt.Errorf("parse Cargo.toml: %w", err)
	}
	result := Result{Supported: true}
	sections := []struct {
		key   string
		scope string
	}{
		{"dependencies", ScopeRuntime},
		{"dev-dependencies", ScopeDevelopment},
		{"build-dependencies", ScopeBuild},
	}
	for _, section := range sections {
		dependencies, ok := document[section.key].(map[string]any)
		if !ok {
			continue
		}
		keys := make([]string, 0, len(dependencies))
		for key := range dependencies {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			dep, skip := cargoManifestDependency(key, dependencies[key], section.scope, section.key, &result.Warnings)
			if skip {
				continue
			}
			result.Dependencies = append(result.Dependencies, dep)
		}
	}
	if workspace, ok := document["workspace"].(map[string]any); ok {
		if wsDeps, ok := workspace["dependencies"].(map[string]any); ok {
			keys := make([]string, 0, len(wsDeps))
			for key := range wsDeps {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				dep, skip := cargoManifestDependency(key, wsDeps[key], ScopeRuntime, "workspace.dependencies", &result.Warnings)
				if skip {
					continue
				}
				result.Dependencies = append(result.Dependencies, dep)
			}
		}
	}
	if target, ok := document["target"].(map[string]any); ok && len(target) > 0 {
		addWarning(&result.Warnings, "Cargo.toml target-specific dependency sections are not normalized yet")
	}
	if lic := cargoManifestLicense(document); lic != "" {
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

// cargoManifestLicense extracts the declared SPDX license from the
// manifest's [package] table, when present.
func cargoManifestLicense(document map[string]any) string {
	pkg, ok := document["package"].(map[string]any)
	if !ok {
		return ""
	}
	if lic, ok := pkg["license"].(string); ok {
		return NormalizeSPDXLicense(lic)
	}
	return ""
}

func cargoManifestDependency(key string, raw any, scope, section string, warnings *[]string) (ParsedDependency, bool) {
	name := strings.TrimSpace(key)
	requirement := ""
	optional := false
	nonRegistry := false
	switch value := raw.(type) {
	case string:
		requirement = strings.TrimSpace(value)
	case map[string]any:
		if packageName, ok := value["package"].(string); ok && strings.TrimSpace(packageName) != "" {
			name = strings.TrimSpace(packageName)
		}
		if version, ok := value["version"].(string); ok {
			requirement = strings.TrimSpace(version)
		}
		if enabled, ok := value["optional"].(bool); ok {
			optional = enabled
		}
		_, hasGit := value["git"]
		_, hasPath := value["path"]
		_, workspace := value["workspace"]
		nonRegistry = hasGit || hasPath || workspace
	default:
		addWarning(warnings, "skipped Cargo dependency %q because its declaration shape is unsupported", key)
		return ParsedDependency{}, true
	}
	if !validCargoName(name) {
		addWarning(warnings, "skipped Cargo dependency %q with invalid package name", key)
		return ParsedDependency{}, true
	}
	if nonRegistry {
		addWarning(warnings, "skipped Cargo dependency %q because it is path, git, or workspace backed", key)
		return ParsedDependency{}, true
	}
	if optional && scope == ScopeRuntime {
		scope = ScopeOptional
	}
	version := ""
	if strings.HasPrefix(requirement, "=") {
		version = strings.TrimSpace(strings.TrimPrefix(requirement, "="))
	}
	evidence := stringMap("section", section)
	if key != name {
		evidence["alias"] = key
	}
	return ParsedDependency{
		Ecosystem:       packageurl.TypeCargo,
		Name:            name,
		Version:         version,
		ResolvedVersion: version,
		Relationship:    RelationshipDirect,
		Scope:           scope,
		Requirement:     requirement,
		Locator:         section + ":" + key,
		Depth:           intPointer(0),
		Evidence:        evidence,
	}, false
}

type cargoLockFile struct {
	Package []struct {
		Name     string `toml:"name"`
		Version  string `toml:"version"`
		Source   string `toml:"source"`
		Checksum string `toml:"checksum"`
	} `toml:"package"`
}

func parseCargoLock(content []byte) (Result, error) {
	var lock cargoLockFile
	if err := toml.Unmarshal(content, &lock); err != nil {
		return Result{Supported: true}, fmt.Errorf("parse Cargo.lock: %w", err)
	}
	result := Result{Supported: true}
	if len(lock.Package) == 0 {
		return result, fmt.Errorf("cargo lockfile has no [[package]] entries")
	}
	seen := map[string]int{}
	for _, pkg := range lock.Package {
		name := strings.TrimSpace(pkg.Name)
		version := strings.TrimSpace(pkg.Version)
		if !validCargoName(name) || version == "" {
			addWarning(&result.Warnings, "skipped Cargo.lock package with invalid name or missing version")
			continue
		}
		if !strings.HasPrefix(strings.ToLower(pkg.Source), "registry+") {
			continue
		}
		locator := "package:" + name + "@" + version
		if pkg.Checksum != "" {
			locator += "#" + pkg.Checksum
		}
		seen[locator]++
		if seen[locator] > 1 {
			locator = fmt.Sprintf("%s#%d", locator, seen[locator])
		}
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypeCargo,
			Name:            name,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    RelationshipUnknown,
			Scope:           ScopeUnknown,
			Integrity:       pkg.Checksum,
			Locator:         locator,
			Evidence:        stringMap("source", "Cargo.lock"),
		})
	}
	return result, nil
}

func validCargoName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}
