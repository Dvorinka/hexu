package deps

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
)

type npmLockFile struct {
	LockfileVersion int                       `json:"lockfileVersion"`
	Packages        map[string]npmLockPackage `json:"packages"`
	Dependencies    map[string]npmV1Package   `json:"dependencies"`
}

type npmLockPackage struct {
	Version              string            `json:"version"`
	Integrity            string            `json:"integrity"`
	Resolved             string            `json:"resolved"`
	License              string            `json:"license"`
	Link                 bool              `json:"link"`
	Dev                  bool              `json:"dev"`
	Optional             bool              `json:"optional"`
	DevOptional          bool              `json:"devOptional"`
	Peer                 bool              `json:"peer"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

type npmV1Package struct {
	Version      string                  `json:"version"`
	Integrity    string                  `json:"integrity"`
	Dev          bool                    `json:"dev"`
	Optional     bool                    `json:"optional"`
	Dependencies map[string]npmV1Package `json:"dependencies"`
}

func parseNPMLock(content []byte) (Result, error) {
	var lock npmLockFile
	if err := json.Unmarshal(content, &lock); err != nil {
		return Result{Supported: true}, fmt.Errorf("parse npm lockfile JSON: %w", err)
	}
	result := Result{Supported: true}
	if len(lock.Packages) > 0 {
		parseNPMLockPackages(&result, lock.Packages)
		return result, nil
	}
	if len(lock.Dependencies) > 0 {
		parseNPMV1Dependencies(&result, lock.Dependencies, "", 0)
		return result, nil
	}
	if lock.LockfileVersion == 0 {
		return Result{Supported: true}, fmt.Errorf("npm lockfile has no recognized packages or dependencies object")
	}
	return result, nil
}

func parseNPMLockPackages(result *Result, packages map[string]npmLockPackage) {
	directRequirements := map[string]string{}
	directScopes := map[string]string{}
	directContainers := map[string]bool{"": true}
	collectContainerReqs := func(entry npmLockPackage) {
		for _, pair := range []struct {
			scope string
			deps  map[string]string
		}{
			{ScopeRuntime, entry.Dependencies},
			{ScopeDevelopment, entry.DevDependencies},
			{ScopeOptional, entry.OptionalDependencies},
			{ScopePeer, entry.PeerDependencies},
		} {
			for name, requirement := range pair.deps {
				if _, exists := directRequirements[name]; !exists {
					directRequirements[name] = requirement
					directScopes[name] = pair.scope
				}
			}
		}
	}
	collectContainerReqs(packages[""])
	var workspaceLocators []string
	for locator, pkg := range packages {
		if locator != "" && !pkg.Link && !strings.Contains(locator, "node_modules/") {
			directContainers[locator] = true
			workspaceLocators = append(workspaceLocators, locator)
		}
	}
	sort.Strings(workspaceLocators)
	for _, locator := range workspaceLocators {
		collectContainerReqs(packages[locator])
	}
	for locator, pkg := range packages {
		if locator == "" || pkg.Link || !strings.Contains(locator, "node_modules/") {
			continue
		}
		name := npmNameFromLocator(locator)
		if !validNPMName(name) {
			addWarning(&result.Warnings, "skipped npm entry %q with invalid package name", locator)
			continue
		}
		if pkg.Version == "" {
			addWarning(&result.Warnings, "skipped npm entry %q because it has no resolved registry version", locator)
			continue
		}
		if npmNonRegistryResolved(pkg.Resolved) {
			addWarning(&result.Warnings, "skipped npm entry %q because it resolves outside the npm registry", locator)
			continue
		}
		namespace, packageName := splitScopedNPMName(name)
		parentLocator := npmParentLocator(locator)
		depth := npmLocatorDepth(locator)
		relationship := RelationshipTransitive
		requirement := ""
		scope := ScopeRuntime
		if directContainers[parentLocator] {
			if directRequirement, direct := directRequirements[name]; direct {
				relationship = RelationshipDirect
				requirement = directRequirement
				scope = directScopes[name]
			}
			if parentLocator != "" {
				parentLocator = ""
			}
		}
		if pkg.Peer {
			scope = ScopePeer
		} else if pkg.Optional || pkg.DevOptional {
			scope = ScopeOptional
		} else if pkg.Dev {
			scope = ScopeDevelopment
		}
		evidence := stringMap("format", "packages")
		if lic := NormalizeSPDXLicense(pkg.License); lic != "" {
			evidence["license"] = lic
		}
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypeNPM,
			Namespace:       namespace,
			Name:            packageName,
			Version:         pkg.Version,
			ResolvedVersion: pkg.Version,
			Relationship:    relationship,
			Scope:           scope,
			Requirement:     requirement,
			Integrity:       pkg.Integrity,
			Locator:         locator,
			ParentLocator:   parentLocator,
			Depth:           intPointer(depth),
			Evidence:        evidence,
		})
	}
}

func parseNPMV1Dependencies(result *Result, dependencies map[string]npmV1Package, parent string, depth int) {
	for name, pkg := range dependencies {
		locator := "node_modules/" + name
		if parent != "" {
			locator = parent + "/node_modules/" + name
		}
		if !validNPMName(name) || pkg.Version == "" {
			addWarning(&result.Warnings, "skipped npm v1 entry %q because the name or resolved version is invalid", locator)
			continue
		}
		namespace, packageName := splitScopedNPMName(name)
		scope := ScopeRuntime
		if pkg.Optional {
			scope = ScopeOptional
		} else if pkg.Dev {
			scope = ScopeDevelopment
		}
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypeNPM,
			Namespace:       namespace,
			Name:            packageName,
			Version:         pkg.Version,
			ResolvedVersion: pkg.Version,
			Relationship:    RelationshipUnknown,
			Scope:           scope,
			Integrity:       pkg.Integrity,
			Locator:         locator,
			ParentLocator:   parent,
			Depth:           intPointer(depth),
			Evidence:        stringMap("format", "dependencies-v1"),
		})
		parseNPMV1Dependencies(result, pkg.Dependencies, locator, depth+1)
	}
}

type packageJSON struct {
	PackageManager       string            `json:"packageManager"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	PeerDependenciesMeta map[string]struct {
		Optional bool `json:"optional"`
	} `json:"peerDependenciesMeta"`
}

// PreferredLockfileFromPackageJSON returns the canonical JS lockfile filename
// declared by package.json's "packageManager" field, or "" when undeclared/unknown.
func PreferredLockfileFromPackageJSON(content []byte) string {
	var meta struct {
		PackageManager string `json:"packageManager"`
	}
	if json.Unmarshal(content, &meta) != nil {
		return ""
	}
	pm := strings.ToLower(strings.TrimSpace(meta.PackageManager))
	if pm == "" {
		return ""
	}
	name, _, _ := strings.Cut(pm, "@")
	switch strings.TrimSpace(name) {
	case "pnpm":
		return "pnpm-lock.yaml"
	case "yarn":
		return "yarn.lock"
	case "bun":
		return "bun.lock"
	case "npm":
		return "package-lock.json"
	default:
		return ""
	}
}

var exactNPMVersionPattern = regexp.MustCompile(`^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$`)

func parsePackageJSON(content []byte) (Result, error) {
	var manifest packageJSON
	if err := json.Unmarshal(content, &manifest); err != nil {
		return Result{Supported: true}, fmt.Errorf("parse package.json: %w", err)
	}
	result := Result{Supported: true}
	sections := []struct {
		name         string
		scope        string
		dependencies map[string]string
	}{
		{"dependencies", ScopeRuntime, manifest.Dependencies},
		{"devDependencies", ScopeDevelopment, manifest.DevDependencies},
		{"optionalDependencies", ScopeOptional, manifest.OptionalDependencies},
		{"peerDependencies", ScopePeer, manifest.PeerDependencies},
	}
	for _, section := range sections {
		for name, requirement := range section.dependencies {
			if !validNPMName(name) {
				addWarning(&result.Warnings, "skipped package.json dependency %q with invalid package name", name)
				continue
			}
			requirement = strings.TrimSpace(requirement)
			if !npmRegistryRequirement(requirement) {
				addWarning(&result.Warnings, "skipped package.json dependency %q because its requirement is not registry-backed", name)
				continue
			}
			version := ""
			if exactNPMVersionPattern.MatchString(requirement) {
				version = requirement
			}
			namespace, packageName := splitScopedNPMName(name)
			evidence := stringMap("section", section.name)
			if section.scope == ScopePeer && manifest.PeerDependenciesMeta[name].Optional {
				evidence["optional"] = "true"
			}
			result.Dependencies = append(result.Dependencies, ParsedDependency{
				Ecosystem:       packageurl.TypeNPM,
				Namespace:       namespace,
				Name:            packageName,
				Version:         version,
				ResolvedVersion: version,
				Relationship:    RelationshipDirect,
				Scope:           section.scope,
				Requirement:     requirement,
				Locator:         section.name + ":" + name,
				Depth:           intPointer(0),
				Evidence:        evidence,
			})
		}
	}
	return result, nil
}

func npmNameFromLocator(locator string) string {
	index := strings.LastIndex(locator, "node_modules/")
	if index < 0 {
		return ""
	}
	return locator[index+len("node_modules/"):]
}

func npmParentLocator(locator string) string {
	index := strings.LastIndex(locator, "/node_modules/")
	if index < 0 {
		return ""
	}
	return locator[:index]
}

func npmLocatorDepth(locator string) int {
	count := strings.Count(locator, "node_modules/")
	if count <= 1 {
		return 0
	}
	return count - 1
}

func splitScopedNPMName(name string) (string, string) {
	if strings.HasPrefix(name, "@") {
		if scope, packageName, ok := strings.Cut(name, "/"); ok {
			return scope, packageName
		}
	}
	return "", name
}

func validNPMName(name string) bool {
	if name == "" || len(name) > 214 || strings.ContainsAny(name, " \t\r\n\x00\\") {
		return false
	}
	if strings.HasPrefix(name, "@") {
		scope, packageName, ok := strings.Cut(name, "/")
		return ok && len(scope) > 1 && packageName != "" && !strings.Contains(packageName, "/")
	}
	return !strings.Contains(name, "/")
}

func npmRegistryRequirement(requirement string) bool {
	requirement = strings.TrimSpace(requirement)
	if requirement == "" {
		return true
	}
	lower := strings.ToLower(requirement)
	if strings.Contains(lower, "://") {
		return false
	}
	for _, prefix := range []string{"git", "github:", "gitlab:", "bitbucket:", "file:", "link:", "workspace:", "portal:", "patch:", "npm:"} {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	return true
}

func npmNonRegistryResolved(resolved string) bool {
	lower := strings.ToLower(strings.TrimSpace(resolved))
	if lower == "" {
		return false
	}
	if strings.HasPrefix(lower, "git") || strings.HasPrefix(lower, "file:") || strings.HasPrefix(lower, "link:") ||
		strings.HasPrefix(lower, "workspace:") || strings.HasPrefix(lower, "ssh:") {
		return true
	}
	// Registry tarballs use the conventional /<name>/-/<artifact> path across
	// npmjs and compatible private registries. Other HTTP URLs are arbitrary
	// tarballs, not evidence of the registry package identity.
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return !strings.Contains(lower, "/-/")
	}
	return false
}

func stringMap(values ...string) map[string]string {
	out := make(map[string]string, len(values)/2)
	for i := 0; i+1 < len(values); i += 2 {
		out[values[i]] = values[i+1]
	}
	return out
}
