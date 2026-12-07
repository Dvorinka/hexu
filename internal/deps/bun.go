package deps

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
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
	Name                 string            `json:"name"`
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

	scopes := bunGraphScopes(lock)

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
		scope := scopes[pkgName+"@"+version]
		req := ""
		if meta, direct := directMeta[pkgName]; direct {
			rel = RelationshipDirect
			req = meta.Requirement
			if scope == "" {
				scope = meta.Scope
			}
		}
		if scope == "" {
			scope = ScopeUnknown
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

// bunGraphScopes derives each package's scope from the bun.lock graph: a
// package takes the strongest scope of any workspace path that reaches it,
// and optional peers are not followed. Keys of lock.Packages are
// node_modules paths ("send/ms" is the ms nested under send), so a
// dependency resolves as Node resolves it, from the dependent's directory up
// to the top level. Keys of the result are name@version.
func bunGraphScopes(lock bunLockFile) map[string]string {
	type packageInfo struct {
		Dependencies         map[string]string `json:"dependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
		PeerDependencies     map[string]string `json:"peerDependencies"`
		OptionalPeers        []string          `json:"optionalPeers"`
	}
	edges := map[string][]scopeEdge{}
	specs := map[string]string{}
	for path, raw := range lock.Packages {
		var tuple []json.RawMessage
		var spec string
		if json.Unmarshal(raw, &tuple) != nil || len(tuple) == 0 || json.Unmarshal(tuple[0], &spec) != nil {
			continue
		}
		at := strings.LastIndex(spec, "@")
		if at <= 0 {
			continue
		}
		specs[path] = strings.TrimSpace(spec[:at]) + "@" + strings.TrimSpace(spec[at+1:])
		var info packageInfo
		for _, field := range tuple[1:] {
			if trimmed := bytes.TrimSpace(field); len(trimmed) > 0 && trimmed[0] == '{' {
				_ = json.Unmarshal(trimmed, &info)
				break
			}
		}
		for _, sec := range []struct {
			deps     map[string]string
			optional bool
			peers    bool
		}{{info.Dependencies, false, false}, {info.PeerDependencies, false, true}, {info.OptionalDependencies, true, false}} {
			for name := range sec.deps {
				if sec.peers && slices.Contains(info.OptionalPeers, name) {
					continue
				}
				if to, ok := bunResolve(lock.Packages, path, name); ok {
					edges[path] = append(edges[path], scopeEdge{to: to, optional: sec.optional})
				}
			}
		}
	}
	var roots []scopeRoot
	for wsPath, ws := range lock.Workspaces {
		// Dependencies nested under a workspace package sit under its name.
		from := ws.Name
		if wsPath == "" {
			from = ""
		}
		for _, sec := range []struct {
			scope string
			deps  map[string]string
		}{
			{ScopeRuntime, ws.Dependencies},
			{ScopeDevelopment, ws.DevDependencies},
			{ScopeOptional, ws.OptionalDependencies},
			{ScopePeer, ws.PeerDependencies},
		} {
			for name := range sec.deps {
				if node, ok := bunResolve(lock.Packages, from, name); ok {
					roots = append(roots, scopeRoot{node: node, scope: sec.scope})
				}
			}
		}
	}
	scopes := map[string]string{}
	for path, scope := range propagateScopes(roots, edges) {
		if pkg := specs[path]; pkg != "" && pnpmScopeRank(scope) > pnpmScopeRank(scopes[pkg]) {
			scopes[pkg] = scope
		}
	}
	return scopes
}

// bunResolve finds the bun.lock package a dependency of the package at
// node_modules path from resolves to: "a/b" + "c" tries "a/b/c", "a/c",
// then "c".
func bunResolve(packages map[string]json.RawMessage, from, dep string) (string, bool) {
	var segs []string
	if from != "" {
		parts := strings.Split(from, "/")
		for i := 0; i < len(parts); i++ {
			if strings.HasPrefix(parts[i], "@") && i+1 < len(parts) {
				segs = append(segs, parts[i]+"/"+parts[i+1])
				i++
				continue
			}
			segs = append(segs, parts[i])
		}
	}
	for i := len(segs); i >= 0; i-- {
		key := strings.Join(append(segs[:i:i], dep), "/")
		if _, ok := packages[key]; ok {
			return key, true
		}
	}
	return "", false
}
