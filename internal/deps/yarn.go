package deps

import (
	"bufio"
	"bytes"
	"fmt"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"
	packageurl "github.com/package-url/packageurl-go"
)

type yarnBerryEntry struct {
	Version    string `yaml:"version"`
	Resolution string `yaml:"resolution"`
	Checksum   string `yaml:"checksum"`
}

func parseYarnLock(content []byte) (Result, error) {
	trimmed := strings.TrimSpace(string(content))
	if trimmed == "" {
		return Result{Supported: true}, fmt.Errorf("yarn.lock is empty")
	}
	if strings.Contains(trimmed, "__metadata:") {
		return parseYarnBerryLock(content)
	}
	return parseYarnClassicLock(content)
}

func parseYarnBerryLock(content []byte) (Result, error) {
	var rawMap map[string]yaml.RawMessage
	if err := yaml.Unmarshal(content, &rawMap); err != nil {
		return Result{Supported: true}, fmt.Errorf("parse yarn.lock (Berry YAML): %w", err)
	}
	result := Result{Supported: true}
	dedup := map[string]ParsedDependency{}

	keys := make([]string, 0, len(rawMap))
	for k := range rawMap {
		if k == "__metadata" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, key := range keys {
		var entry yarnBerryEntry
		if err := yaml.Unmarshal(rawMap[key], &entry); err != nil {
			addWarning(&result.Warnings, "skipped yarn Berry entry %q: %v", key, err)
			continue
		}
		resSpec := strings.TrimSpace(entry.Resolution)
		if resSpec == "" {
			resSpec = strings.TrimSpace(key)
		}
		name, protocol, ok := splitYarnDescriptor(resSpec)
		if !ok || !validNPMName(name) {
			addWarning(&result.Warnings, "skipped yarn Berry entry %q with invalid package identity", key)
			continue
		}
		if protocol != "" && protocol != "npm:" {
			addWarning(&result.Warnings, "skipped non-registry yarn Berry package %q (%s)", key, protocol)
			continue
		}
		version := strings.TrimSpace(entry.Version)
		if version == "" {
			addWarning(&result.Warnings, "skipped yarn Berry entry %q with missing version", key)
			continue
		}
		ns, pkgName := splitScopedNPMName(name)
		canonKey := name + "@" + version
		if _, exists := dedup[canonKey]; exists {
			continue
		}
		dedup[canonKey] = ParsedDependency{
			Ecosystem:       packageurl.TypeNPM,
			Namespace:       ns,
			Name:            pkgName,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    RelationshipUnknown,
			Scope:           ScopeRuntime,
			Integrity:       strings.TrimSpace(entry.Checksum),
			Locator:         key,
			Evidence:        stringMap("format", "yarn-berry"),
		}
	}

	result.Dependencies = sortYarnDeps(dedup)
	return result, nil
}

func splitYarnDescriptor(desc string) (name, protocol string, ok bool) {
	clean := strings.Trim(strings.TrimSpace(desc), `"'`)
	if clean == "" {
		return "", "", false
	}
	at := strings.LastIndex(clean, "@")
	if at <= 0 {
		return "", "", false
	}
	name = strings.TrimSpace(clean[:at])
	rest := strings.TrimSpace(clean[at+1:])
	for _, pfx := range []string{"npm:", "workspace:", "patch:", "portal:", "link:", "file:", "git:", "git+", "http://", "https://", "exec:"} {
		if strings.HasPrefix(strings.ToLower(rest), pfx) {
			return name, strings.ToLower(pfx), true
		}
	}
	return name, "", true
}

func parseYarnClassicLock(content []byte) (Result, error) {
	result := Result{Supported: true}
	dedup := map[string]ParsedDependency{}

	var (
		curHeader    string
		curName      string
		curVersion   string
		curResolved  string
		curIntegrity string
		seenStanza   bool
	)

	flush := func() {
		if curHeader == "" {
			return
		}
		defer func() {
			curHeader, curName, curVersion, curResolved, curIntegrity = "", "", "", "", ""
		}()
		if npmNonRegistryResolved(curResolved) {
			addWarning(&result.Warnings, "skipped non-registry yarn classic entry %q", curHeader)
			return
		}
		if !validNPMName(curName) || curVersion == "" {
			addWarning(&result.Warnings, "skipped incomplete yarn classic entry %q", curHeader)
			return
		}
		ns, pkgName := splitScopedNPMName(curName)
		canonKey := curName + "@" + curVersion
		if _, exists := dedup[canonKey]; exists {
			return
		}
		dedup[canonKey] = ParsedDependency{
			Ecosystem:       packageurl.TypeNPM,
			Namespace:       ns,
			Name:            pkgName,
			Version:         curVersion,
			ResolvedVersion: curVersion,
			Relationship:    RelationshipUnknown,
			Scope:           ScopeRuntime,
			Integrity:       curIntegrity,
			Locator:         curHeader,
			Evidence:        stringMap("format", "yarn-classic-v1"),
		}
	}

	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		raw := sc.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		isIndented := strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t")
		if !isIndented && strings.HasSuffix(trimmed, ":") {
			flush()
			seenStanza = true
			curHeader = strings.TrimSuffix(trimmed, ":")
			firstSelector := curHeader
			if comma := strings.Index(firstSelector, ","); comma >= 0 {
				firstSelector = firstSelector[:comma]
			}
			firstSelector = strings.Trim(strings.TrimSpace(firstSelector), `"'`)
			if at := strings.LastIndex(firstSelector, "@"); at > 0 {
				curName = strings.TrimSpace(firstSelector[:at])
			}
			continue
		}
		if !isIndented {
			continue
		}
		switch {
		case strings.HasPrefix(trimmed, "version "):
			curVersion = unquoteYarnValue(strings.TrimPrefix(trimmed, "version "))
		case strings.HasPrefix(trimmed, "resolved "):
			curResolved = unquoteYarnValue(strings.TrimPrefix(trimmed, "resolved "))
		case strings.HasPrefix(trimmed, "integrity "):
			curIntegrity = unquoteYarnValue(strings.TrimPrefix(trimmed, "integrity "))
		}
	}
	flush()

	if err := sc.Err(); err != nil {
		return Result{Supported: true}, fmt.Errorf("read yarn.lock: %w", err)
	}
	if !seenStanza {
		return Result{Supported: true}, fmt.Errorf("yarn.lock contains no recognized stanzas")
	}
	result.Dependencies = sortYarnDeps(dedup)
	return result, nil
}

func unquoteYarnValue(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, ":")
	s = strings.TrimSpace(s)
	return strings.Trim(s, `"'`)
}

func sortYarnDeps(dedup map[string]ParsedDependency) []ParsedDependency {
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
	return out
}
