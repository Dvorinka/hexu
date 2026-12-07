package deps

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"
	packageurl "github.com/package-url/packageurl-go"
)

type pnpmLockFile struct {
	LockfileVersion      any                         `yaml:"lockfileVersion"`
	Dependencies         map[string]pnpmDirectDep    `yaml:"dependencies"`
	DevDependencies      map[string]pnpmDirectDep    `yaml:"devDependencies"`
	OptionalDependencies map[string]pnpmDirectDep    `yaml:"optionalDependencies"`
	Importers            map[string]pnpmImporter     `yaml:"importers"`
	Packages             map[string]pnpmPackageEntry `yaml:"packages"`
	Snapshots            map[string]yaml.RawMessage  `yaml:"snapshots"`
}

type pnpmImporter struct {
	Dependencies         map[string]pnpmDirectDep `yaml:"dependencies"`
	DevDependencies      map[string]pnpmDirectDep `yaml:"devDependencies"`
	OptionalDependencies map[string]pnpmDirectDep `yaml:"optionalDependencies"`
}

type pnpmDirectDep struct {
	Specifier string `yaml:"specifier"`
	Version   string `yaml:"version"`
}

type pnpmPackageEntry struct {
	Version    string            `yaml:"version"`
	Resolution pnpmResolution    `yaml:"resolution"`
	Dev        bool              `yaml:"dev"`
	Optional   bool              `yaml:"optional"`
	License    string            `yaml:"license"`
	Engines    map[string]string `yaml:"engines"`
}

type pnpmResolution struct {
	Integrity string `yaml:"integrity"`
	Tarball   string `yaml:"tarball"`
	Directory string `yaml:"directory"`
	Type      string `yaml:"type"`
}

type pnpmDirectMeta struct {
	Requirement string
	Scope       string
}

func mergePNPMDirectDeps(dst *map[string]pnpmDirectDep, src map[string]pnpmDirectDep) {
	if len(src) == 0 {
		return
	}
	if *dst == nil {
		*dst = make(map[string]pnpmDirectDep, len(src))
	}
	for k, v := range src {
		(*dst)[k] = v
	}
}

func parsePNPMLock(content []byte) (Result, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	var lock pnpmLockFile
	docCount := 0
	for {
		var doc pnpmLockFile
		err := decoder.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Result{Supported: true}, fmt.Errorf("parse pnpm-lock.yaml: %w", err)
		}
		if doc.LockfileVersion == nil && len(doc.Packages) == 0 && len(doc.Importers) == 0 &&
			len(doc.Dependencies) == 0 && len(doc.DevDependencies) == 0 && len(doc.OptionalDependencies) == 0 &&
			len(doc.Snapshots) == 0 {
			continue
		}
		docCount++
		if doc.LockfileVersion != nil {
			lock.LockfileVersion = doc.LockfileVersion
		}
		mergePNPMDirectDeps(&lock.Dependencies, doc.Dependencies)
		mergePNPMDirectDeps(&lock.DevDependencies, doc.DevDependencies)
		mergePNPMDirectDeps(&lock.OptionalDependencies, doc.OptionalDependencies)
		if len(doc.Importers) > 0 {
			if lock.Importers == nil {
				lock.Importers = make(map[string]pnpmImporter, len(doc.Importers))
			}
			for impKey, imp := range doc.Importers {
				existing := lock.Importers[impKey]
				mergePNPMDirectDeps(&existing.Dependencies, imp.Dependencies)
				mergePNPMDirectDeps(&existing.DevDependencies, imp.DevDependencies)
				mergePNPMDirectDeps(&existing.OptionalDependencies, imp.OptionalDependencies)
				lock.Importers[impKey] = existing
			}
		}
		if len(doc.Packages) > 0 {
			if lock.Packages == nil {
				lock.Packages = make(map[string]pnpmPackageEntry, len(doc.Packages))
			}
			for k, v := range doc.Packages {
				lock.Packages[k] = v
			}
		}
		if len(doc.Snapshots) > 0 {
			if lock.Snapshots == nil {
				lock.Snapshots = make(map[string]yaml.RawMessage, len(doc.Snapshots))
			}
			for k, v := range doc.Snapshots {
				lock.Snapshots[k] = v
			}
		}
	}
	if docCount == 0 || (lock.LockfileVersion == nil && len(lock.Packages) == 0 && len(lock.Importers) == 0 && len(lock.Dependencies) == 0) {
		return Result{Supported: true}, fmt.Errorf("pnpm-lock.yaml has no lockfileVersion, packages, or importers")
	}

	result := Result{Supported: true}
	directByPkgVersion := map[string]pnpmDirectMeta{}
	directByPkgName := map[string]pnpmDirectMeta{}

	recordImporter := func(imp pnpmImporter) {
		sections := []struct {
			scope string
			deps  map[string]pnpmDirectDep
		}{
			{ScopeRuntime, imp.Dependencies},
			{ScopeDevelopment, imp.DevDependencies},
			{ScopeOptional, imp.OptionalDependencies},
		}
		for _, sec := range sections {
			for name, entry := range sec.deps {
				cleanVer := cleanPNMPeerSuffix(entry.Version)
				meta := pnpmDirectMeta{Requirement: strings.TrimSpace(entry.Specifier), Scope: sec.scope}
				if cleanVer != "" && !strings.HasPrefix(cleanVer, "link:") && !strings.HasPrefix(cleanVer, "file:") && !strings.HasPrefix(cleanVer, "workspace:") {
					key := name + "@" + cleanVer
					if prev, ok := directByPkgVersion[key]; !ok || pnpmScopeRank(meta.Scope) > pnpmScopeRank(prev.Scope) {
						directByPkgVersion[key] = meta
					}
				}
				if prev, ok := directByPkgName[name]; !ok || pnpmScopeRank(meta.Scope) > pnpmScopeRank(prev.Scope) {
					directByPkgName[name] = meta
				}
			}
		}
	}

	recordImporter(pnpmImporter{
		Dependencies:         lock.Dependencies,
		DevDependencies:      lock.DevDependencies,
		OptionalDependencies: lock.OptionalDependencies,
	})
	for _, imp := range lock.Importers {
		recordImporter(imp)
	}

	keys := make([]string, 0, len(lock.Packages))
	for k := range lock.Packages {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	dedup := map[string]ParsedDependency{}
	for _, key := range keys {
		entry := lock.Packages[key]
		lowerType := strings.ToLower(strings.TrimSpace(entry.Resolution.Type))
		if lowerType == "directory" || lowerType == "git" || strings.TrimSpace(entry.Resolution.Directory) != "" {
			addWarning(&result.Warnings, "skipped non-registry pnpm package %q (%s)", key, lowerType)
			continue
		}
		if npmNonRegistryResolved(entry.Resolution.Tarball) {
			addWarning(&result.Warnings, "skipped non-registry pnpm tarball %q", key)
			continue
		}

		name, version, ok := parsePNPMPackageKey(key, entry.Version)
		if !ok || !validNPMName(name) || strings.TrimSpace(version) == "" {
			addWarning(&result.Warnings, "skipped pnpm entry %q with unrecognized package name or version", key)
			continue
		}

		namespace, packageName := splitScopedNPMName(name)
		scope := ScopeRuntime
		if entry.Optional {
			scope = ScopeOptional
		} else if entry.Dev {
			scope = ScopeDevelopment
		}

		relationship := RelationshipTransitive
		requirement := ""
		if meta, direct := directByPkgVersion[name+"@"+version]; direct {
			relationship = RelationshipDirect
			requirement = meta.Requirement
			scope = meta.Scope
		} else if meta, direct := directByPkgName[name]; direct && len(lock.Importers) <= 1 {
			relationship = RelationshipDirect
			requirement = meta.Requirement
			if entry.Dev {
				scope = ScopeDevelopment
			} else if meta.Scope != "" {
				scope = meta.Scope
			}
		}

		evidence := stringMap("format", fmt.Sprintf("pnpm-v%v", lock.LockfileVersion))
		if lic := NormalizeSPDXLicense(entry.License); lic != "" {
			evidence["license"] = lic
		}

		dep := ParsedDependency{
			Ecosystem:       packageurl.TypeNPM,
			Namespace:       namespace,
			Name:            packageName,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    relationship,
			Scope:           scope,
			Requirement:     requirement,
			Integrity:       entry.Resolution.Integrity,
			Locator:         key,
			Evidence:        evidence,
		}

		canonKey := name + "@" + version
		if existing, exists := dedup[canonKey]; exists {
			if existing.Relationship == RelationshipDirect {
				continue
			}
			if dep.Relationship != RelationshipDirect && pnpmScopeRank(existing.Scope) >= pnpmScopeRank(dep.Scope) {
				continue
			}
		}
		dedup[canonKey] = dep
	}

	out := make([]ParsedDependency, 0, len(dedup))
	for _, dep := range dedup {
		out = append(out, dep)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	result.Dependencies = out
	return result, nil
}

func parsePNPMPackageKey(key, fallbackVersion string) (string, string, bool) {
	cleaned := strings.TrimSpace(key)
	// Strip optional leading slash (pnpm v5/v6) and peer-dependency suffix (...).
	cleaned = strings.TrimPrefix(cleaned, "/")
	cleaned = cleanPNMPeerSuffix(cleaned)
	if cleaned == "" {
		return "", "", false
	}

	// Standard pnpm v6/v9 form: name@version or @scope/name@version
	if idx := strings.LastIndex(cleaned, "@"); idx > 0 {
		name := cleaned[:idx]
		ver := strings.TrimSpace(cleaned[idx+1:])
		if ver == "" {
			ver = cleanPNMPeerSuffix(fallbackVersion)
		}
		return name, ver, name != "" && ver != ""
	}

	// Legacy pnpm v5 form: name/version or @scope/name/version
	if idx := strings.LastIndex(cleaned, "/"); idx > 0 {
		name := cleaned[:idx]
		ver := strings.TrimSpace(cleaned[idx+1:])
		if validNPMName(name) && ver != "" {
			return name, ver, true
		}
	}

	if cleanVer := cleanPNMPeerSuffix(fallbackVersion); validNPMName(cleaned) && cleanVer != "" {
		return cleaned, cleanVer, true
	}
	return "", "", false
}

func cleanPNMPeerSuffix(raw string) string {
	s := strings.TrimSpace(raw)
	if before, _, ok := strings.Cut(s, "("); ok {
		s = strings.TrimSpace(before)
	}
	if before, _, ok := strings.Cut(s, "_"); ok {
		// Legacy pnpm v5 underscore peer suffix like 1.2.3_react@18.0.0
		if strings.Contains(s[len(before)+1:], "@") {
			s = strings.TrimSpace(before)
		}
	}
	return s
}

func pnpmScopeRank(scope string) int {
	switch scope {
	case ScopeRuntime:
		return 4
	case ScopePeer:
		return 3
	case ScopeOptional:
		return 2
	case ScopeDevelopment:
		return 1
	default:
		return 0
	}
}
