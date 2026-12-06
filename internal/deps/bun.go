package deps

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
)

type bunLockFile struct {
	LockfileVersion int                        `json:"lockfileVersion"`
	Workspaces      map[string]bunWorkspace    `json:"workspaces"`
	Packages        map[string]json.RawMessage `json:"packages"`
}

type bunWorkspace struct {
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

// stripJSONC strips line comments (//...), block comments (/*...*/), and
// trailing commas cleanly while preserving string literals verbatim.
func stripJSONC(src []byte) []byte {
	noComments := make([]byte, 0, len(src))
	inString := false
	escaped := false

	for i := 0; i < len(src); i++ {
		c := src[i]
		if inString {
			noComments = append(noComments, c)
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			noComments = append(noComments, c)
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '/' {
			for i += 2; i < len(src) && src[i] != '\n'; i++ {
			}
			if i < len(src) && src[i] == '\n' {
				noComments = append(noComments, '\n')
			}
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '*' {
			i += 2
			for i+1 < len(src) && (src[i] != '*' || src[i+1] != '/') {
				i++
			}
			i++
			continue
		}
		noComments = append(noComments, c)
	}

	out := make([]byte, 0, len(noComments))
	inString = false
	escaped = false
	for i := 0; i < len(noComments); i++ {
		c := noComments[i]
		if inString {
			out = append(out, c)
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(noComments) && (noComments[j] == ' ' || noComments[j] == '\t' || noComments[j] == '\n' || noComments[j] == '\r') {
				j++
			}
			if j < len(noComments) && (noComments[j] == '}' || noComments[j] == ']') {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

func parseBunLock(content []byte) (Result, error) {
	cleaned := stripJSONC(content)
	var lock bunLockFile
	if err := json.Unmarshal(cleaned, &lock); err != nil {
		return Result{Supported: true}, fmt.Errorf("parse bun.lock JSONC: %w", err)
	}
	if len(lock.Packages) == 0 && len(lock.Workspaces) == 0 {
		return Result{Supported: true}, fmt.Errorf("bun.lock contains no packages or workspaces")
	}

	result := Result{Supported: true}
	directMeta := map[string]pnpmDirectMeta{}
	for _, ws := range lock.Workspaces {
		for _, sec := range []struct {
			scope string
			deps  map[string]string
		}{
			{ScopeRuntime, ws.Dependencies},
			{ScopeDevelopment, ws.DevDependencies},
			{ScopeOptional, ws.OptionalDependencies},
			{ScopePeer, ws.PeerDependencies},
		} {
			for pkgName, req := range sec.deps {
				meta := pnpmDirectMeta{Requirement: strings.TrimSpace(req), Scope: sec.scope}
				if prev, exists := directMeta[pkgName]; !exists || pnpmScopeRank(meta.Scope) > pnpmScopeRank(prev.Scope) {
					directMeta[pkgName] = meta
				}
			}
		}
	}

	keys := make([]string, 0, len(lock.Packages))
	for k := range lock.Packages {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	dedup := map[string]ParsedDependency{}
	for _, key := range keys {
		var tuple []json.RawMessage
		if err := json.Unmarshal(lock.Packages[key], &tuple); err != nil || len(tuple) == 0 {
			addWarning(&result.Warnings, "skipped malformed bun package tuple %q", key)
			continue
		}
		var spec string
		if err := json.Unmarshal(tuple[0], &spec); err != nil {
			addWarning(&result.Warnings, "skipped bun package %q with non-string spec", key)
			continue
		}
		spec = strings.TrimSpace(spec)
		at := strings.LastIndex(spec, "@")
		if at <= 0 {
			addWarning(&result.Warnings, "skipped bun package %q without resolved @version (%q)", key, spec)
			continue
		}
		pkgName := strings.TrimSpace(spec[:at])
		version := strings.TrimSpace(spec[at+1:])
		if !validNPMName(pkgName) || version == "" || !npmRegistryRequirement(version) {
			addWarning(&result.Warnings, "skipped non-registry or invalid bun entry %q (%q)", key, spec)
			continue
		}
		var integrity string
		if len(tuple) > 3 {
			_ = json.Unmarshal(tuple[3], &integrity)
		}

		ns, shortName := splitScopedNPMName(pkgName)
		rel := RelationshipTransitive
		scope := ScopeRuntime
		req := ""
		if meta, direct := directMeta[pkgName]; direct {
			rel = RelationshipDirect
			scope = meta.Scope
			req = meta.Requirement
		}
		canonKey := pkgName + "@" + version
		if _, exists := dedup[canonKey]; exists {
			continue
		}
		dedup[canonKey] = ParsedDependency{
			Ecosystem:       packageurl.TypeNPM,
			Namespace:       ns,
			Name:            shortName,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    rel,
			Scope:           scope,
			Requirement:     req,
			Integrity:       strings.TrimSpace(integrity),
			Locator:         key,
			Evidence:        stringMap("format", fmt.Sprintf("bun-v%d", lock.LockfileVersion)),
		}
	}

	result.Dependencies = sortYarnDeps(dedup)
	return result, nil
}
