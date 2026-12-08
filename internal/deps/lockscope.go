package deps

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/pelletier/go-toml/v2"
)

// Neither yarn.lock nor Cargo.lock records whether a package is a development
// dependency. The manifests that declare the lockfile's roots do, for direct
// dependencies, and the lockfile's own dependency graph carries that to every
// transitive package. A package reachable from both a runtime and a
// development root is runtime.

// IsGraphScopedLockfile reports whether LockfileScopes can refine a lockfile.
func IsGraphScopedLockfile(rawPath string) bool {
	switch strings.ToLower(path.Base(cleanRepoPath(rawPath))) {
	case "yarn.lock", "cargo.lock":
		return true
	default:
		return false
	}
}

// IsGraphScopeInput reports whether a file can be an input to GraphScopes: a
// graph-scoped lockfile or a manifest that declares one's roots.
func IsGraphScopeInput(rawPath string) bool {
	if inNodeModules(cleanRepoPath(rawPath)) {
		return false
	}
	switch path.Base(cleanRepoPath(rawPath)) {
	case "package.json", "Cargo.toml":
		return true
	default:
		return IsGraphScopedLockfile(rawPath)
	}
}

// LockfileManifestName returns the manifest basename that declares a
// graph-scoped lockfile's roots, or "" for other files.
func LockfileManifestName(lockPath string) string {
	switch strings.ToLower(path.Base(cleanRepoPath(lockPath))) {
	case "yarn.lock":
		return "package.json"
	case "cargo.lock":
		return "Cargo.toml"
	default:
		return ""
	}
}

// ManifestsForLockfile selects, from candidate manifest paths, the ones that
// belong to lockPath: manifests of the right kind in the lockfile's directory
// or below it, excluding node_modules and any directory that has its own
// lockfile of the same family (a separate project). otherLockfiles lists every
// dependency file path in the same tree.
func ManifestsForLockfile(lockPath string, manifestPaths, otherLockfiles []string) []string {
	want := LockfileManifestName(lockPath)
	if want == "" {
		return nil
	}
	lockDir := CleanSourceDir(lockPath)
	sameFamily := func(p string) bool {
		if want == "package.json" {
			return IsJSLockfile(p)
		}
		return strings.EqualFold(path.Base(p), "Cargo.lock")
	}
	var nestedProjects []string
	for _, other := range otherLockfiles {
		dir := CleanSourceDir(other)
		if dir != lockDir && sameFamily(other) && underDir(dir, lockDir) {
			nestedProjects = append(nestedProjects, dir)
		}
	}
	var out []string
	for _, raw := range manifestPaths {
		p := cleanRepoPath(raw)
		if path.Base(p) != want || !underDir(CleanSourceDir(p), lockDir) || inNodeModules(p) {
			continue
		}
		dir := CleanSourceDir(p)
		owned := true
		for _, nested := range nestedProjects {
			if underDir(dir, nested) {
				owned = false
				break
			}
		}
		if owned {
			out = append(out, raw)
		}
	}
	sort.Strings(out)
	return out
}

// GraphScopeInputs lists the files GraphScopes reads for a tree whose
// dependency files are paths: each graph-scoped lockfile and the manifests
// that declare its roots.
func GraphScopeInputs(paths []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range paths {
		if IsGraphScopedLockfile(p) {
			add(p)
			for _, m := range ManifestsForLockfile(p, paths, paths) {
				add(m)
			}
		}
	}
	sort.Strings(out)
	return out
}

// GraphScopes derives scopes for every graph-scoped lockfile among paths,
// keyed by lockfile path and then "name@version". files holds the contents of
// GraphScopeInputs(paths). A lockfile that cannot be refined is absent, as is
// any package no declared root reaches; callers keep the parser's scope for
// both.
func GraphScopes(paths []string, files map[string][]byte) map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, p := range paths {
		if !IsGraphScopedLockfile(p) {
			continue
		}
		lock, ok := files[p]
		if !ok {
			continue
		}
		manifests := map[string][]byte{}
		for _, m := range ManifestsForLockfile(p, paths, paths) {
			if content, ok := files[m]; ok {
				manifests[m] = content
			}
		}
		if scopes, err := LockfileScopes(p, lock, manifests); err == nil && len(scopes) > 0 {
			out[p] = scopes
		}
	}
	return out
}

// LockfileScopes derives scopes for the packages of a yarn.lock or Cargo.lock.
// manifests maps the paths ManifestsForLockfile selected to their contents.
// The result maps "name@version" to a scope. Packages no declared root
// reaches are absent, so callers keep the parser's scope for them. A nil map
// means the lockfile could not be refined (no root manifest, unsupported
// file); callers then keep every parser scope.
func LockfileScopes(lockPath string, lock []byte, manifests map[string][]byte) (map[string]string, error) {
	switch strings.ToLower(path.Base(cleanRepoPath(lockPath))) {
	case "yarn.lock":
		return yarnLockScopes(lockPath, lock, manifests)
	case "cargo.lock":
		return cargoLockScopes(lock, manifests)
	default:
		return nil, nil
	}
}

// scopeGraph is a lockfile's resolved package graph.
type scopeGraph struct {
	names    []string
	versions []string
	edges    [][]int
	byKey    map[string]int   // name@version -> node
	byName   map[string][]int // name -> nodes
	byDesc   map[string]int   // lockfile descriptor -> node (yarn)
	isLocal  []bool           // workspace or path package: seeded, not traversed
	seedRank map[int]int      // node -> strongest root rank that reaches it directly
}

func newScopeGraph() *scopeGraph {
	return &scopeGraph{byKey: map[string]int{}, byName: map[string][]int{}, byDesc: map[string]int{}, seedRank: map[int]int{}}
}

func (g *scopeGraph) node(name, version string) int {
	key := name + "@" + version
	if idx, ok := g.byKey[key]; ok {
		return idx
	}
	idx := len(g.names)
	g.names = append(g.names, name)
	g.versions = append(g.versions, version)
	g.edges = append(g.edges, nil)
	g.isLocal = append(g.isLocal, false)
	g.byKey[key] = idx
	g.byName[name] = append(g.byName[name], idx)
	return idx
}

// uniqueByName resolves a dependency the lockfile names without a usable
// descriptor, but only when exactly one version of it is locked.
func (g *scopeGraph) uniqueByName(name string) (int, bool) {
	if nodes := g.byName[name]; len(nodes) == 1 {
		return nodes[0], true
	}
	return 0, false
}

// seed records that a root of the given rank (lower is stronger) reaches node.
func (g *scopeGraph) seed(node, rank int) {
	if cur, ok := g.seedRank[node]; !ok || rank < cur {
		g.seedRank[node] = rank
	}
}

// propagate assigns every reachable node the strongest rank of any seed that
// reaches it. Ranks are processed strongest first, so a node is visited at
// most once per assignment and never downgraded.
func (g *scopeGraph) propagate(ranks int) []int {
	class := make([]int, len(g.names))
	for i := range class {
		class[i] = -1
	}
	for rank := 0; rank < ranks; rank++ {
		var queue []int
		for node, r := range g.seedRank {
			if r == rank && class[node] == -1 {
				class[node] = rank
				queue = append(queue, node)
			}
		}
		sort.Ints(queue)
		for len(queue) > 0 {
			v := queue[0]
			queue = queue[1:]
			if g.isLocal[v] {
				continue
			}
			for _, w := range g.edges[v] {
				if class[w] == -1 {
					class[w] = rank
					queue = append(queue, w)
				}
			}
		}
	}
	return class
}

func (g *scopeGraph) scopes(class []int, rankScope []string) map[string]string {
	out := map[string]string{}
	for node, rank := range class {
		if rank < 0 || g.isLocal[node] || rankScope[rank] == "" {
			continue
		}
		out[g.names[node]+"@"+g.versions[node]] = rankScope[rank]
	}
	return out
}

// Yarn ranks, strongest first. optional and peer install alongside runtime
// code; development is the only class that never ships.
var yarnRankScope = []string{ScopeRuntime, ScopeOptional, ScopePeer, ScopeDevelopment}

type packageJSONRoots struct {
	Name                 string            `json:"name"`
	Dependencies         map[string]string `json:"dependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	Workspaces           json.RawMessage   `json:"workspaces"`
}

func yarnLockScopes(lockPath string, lock []byte, manifests map[string][]byte) (map[string]string, error) {
	lockDir := CleanSourceDir(lockPath)
	rootPath := path.Join(lockDir, "package.json")
	if lockDir == "." {
		rootPath = "package.json"
	}
	rootRaw, ok := lookupManifest(manifests, rootPath)
	if !ok {
		return nil, nil
	}
	var root packageJSONRoots
	if err := json.Unmarshal(rootRaw, &root); err != nil {
		return nil, fmt.Errorf("parse %s: %w", rootPath, err)
	}
	g := newScopeGraph()
	var err error
	if bytes.Contains(lock, []byte("__metadata:")) {
		err = parseYarnBerryGraph(g, lock)
	} else {
		err = parseYarnClassicGraph(g, lock)
	}
	if err != nil {
		return nil, err
	}

	// The root package.json always declares roots. Nested ones count only
	// when the root's workspaces patterns include them.
	patterns := yarnWorkspacePatterns(root.Workspaces)
	paths := make([]string, 0, len(manifests))
	for p := range manifests {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		dir := CleanSourceDir(cleanRepoPath(p))
		if cleanRepoPath(p) != cleanRepoPath(rootPath) {
			rel := strings.TrimPrefix(strings.TrimPrefix(dir, lockDir), "/")
			if lockDir == "." {
				rel = dir
			}
			if !matchesWorkspace(rel, patterns) {
				continue
			}
		}
		var pkg packageJSONRoots
		if err := json.Unmarshal(manifests[p], &pkg); err != nil {
			continue
		}
		for rank, deps := range []map[string]string{pkg.Dependencies, pkg.OptionalDependencies, pkg.PeerDependencies, pkg.DevDependencies} {
			for name, rng := range deps {
				if node, ok := g.resolveYarn(name, rng); ok {
					g.seed(node, rank)
				}
			}
		}
	}
	if len(g.seedRank) == 0 {
		return nil, nil
	}
	return g.scopes(g.propagate(len(yarnRankScope)), yarnRankScope), nil
}

// resolveYarn finds the locked package a "name": "range" dependency resolves
// to. Classic lockfiles key it as name@range, Berry as name@npm:range.
func (g *scopeGraph) resolveYarn(name, rng string) (int, bool) {
	rng = strings.TrimSpace(rng)
	if strings.HasPrefix(rng, "workspace:") || strings.HasPrefix(rng, "link:") || strings.HasPrefix(rng, "portal:") || strings.HasPrefix(rng, "file:") {
		return 0, false
	}
	for _, desc := range []string{name + "@" + rng, name + "@npm:" + rng, name + "@npm:" + strings.TrimPrefix(rng, "npm:")} {
		if node, ok := g.byDesc[desc]; ok {
			return node, true
		}
	}
	return g.uniqueByName(name)
}

func parseYarnClassicGraph(g *scopeGraph, lock []byte) error {
	type stanza struct {
		descs   []string
		name    string
		version string
		deps    [][2]string
	}
	var stanzas []stanza
	var cur *stanza
	inDeps := false
	sectionIndent := -1
	sc := bufio.NewScanner(bytes.NewReader(lock))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		raw := sc.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " \t"))
		if indent == 0 {
			inDeps, sectionIndent = false, -1
			cur = nil
			if !strings.HasSuffix(trimmed, ":") {
				continue
			}
			s := stanza{}
			for _, part := range strings.Split(strings.TrimSuffix(trimmed, ":"), ",") {
				desc := strings.Trim(strings.TrimSpace(part), `"'`)
				if desc == "" {
					continue
				}
				s.descs = append(s.descs, desc)
				if s.name == "" {
					if at := strings.LastIndex(desc, "@"); at > 0 {
						s.name = desc[:at]
					}
				}
			}
			stanzas = append(stanzas, s)
			cur = &stanzas[len(stanzas)-1]
			continue
		}
		if cur == nil {
			continue
		}
		if sectionIndent < 0 || indent <= sectionIndent {
			sectionIndent = indent
			inDeps = trimmed == "dependencies:" || trimmed == "optionalDependencies:"
			if strings.HasPrefix(trimmed, "version ") {
				cur.version = unquoteYarnValue(strings.TrimPrefix(trimmed, "version "))
			}
			continue
		}
		if inDeps {
			name, rng := splitYarnDependencyLine(trimmed)
			if name != "" {
				cur.deps = append(cur.deps, [2]string{name, rng})
			}
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read yarn.lock: %w", err)
	}
	nodes := make([]int, len(stanzas))
	for i, s := range stanzas {
		nodes[i] = -1
		if s.name == "" || s.version == "" {
			continue
		}
		nodes[i] = g.node(s.name, s.version)
		for _, d := range s.descs {
			g.byDesc[d] = nodes[i]
		}
	}
	for i, s := range stanzas {
		if nodes[i] < 0 {
			continue
		}
		for _, d := range s.deps {
			if to, ok := g.resolveYarn(d[0], d[1]); ok {
				g.edges[nodes[i]] = append(g.edges[nodes[i]], to)
			}
		}
	}
	return nil
}

// splitYarnDependencyLine splits `"@scope/name" "^1.2.3"` or `name ^1.2.3`.
func splitYarnDependencyLine(line string) (string, string) {
	line = strings.TrimSpace(line)
	var name, rest string
	if strings.HasPrefix(line, `"`) {
		end := strings.Index(line[1:], `"`)
		if end < 0 {
			return "", ""
		}
		name, rest = line[1:end+1], line[end+2:]
	} else {
		sp := strings.IndexAny(line, " \t")
		if sp < 0 {
			return "", ""
		}
		name, rest = line[:sp], line[sp+1:]
	}
	return strings.TrimSuffix(name, ":"), strings.Trim(strings.TrimSpace(rest), `"'`)
}

type yarnBerryGraphEntry struct {
	Version              string            `yaml:"version"`
	Resolution           string            `yaml:"resolution"`
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
}

func parseYarnBerryGraph(g *scopeGraph, lock []byte) error {
	var raw map[string]yaml.RawMessage
	if err := yaml.Unmarshal(lock, &raw); err != nil {
		return fmt.Errorf("parse yarn.lock (Berry YAML): %w", err)
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		if k != "__metadata" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	entries := map[string]yarnBerryGraphEntry{}
	nodeOf := map[string]int{}
	for _, key := range keys {
		var e yarnBerryGraphEntry
		if err := yaml.Unmarshal(raw[key], &e); err != nil {
			continue
		}
		resolution := strings.TrimSpace(e.Resolution)
		if resolution == "" {
			resolution = key
		}
		name, protocol, ok := splitYarnDescriptor(resolution)
		if !ok || strings.TrimSpace(e.Version) == "" {
			continue
		}
		node := g.node(name, strings.TrimSpace(e.Version))
		if protocol != "" && protocol != "npm:" {
			g.isLocal[node] = true
		}
		for _, part := range strings.Split(key, ",") {
			if desc := strings.Trim(strings.TrimSpace(part), `"'`); desc != "" {
				g.byDesc[desc] = node
			}
		}
		entries[key] = e
		nodeOf[key] = node
	}
	for _, key := range keys {
		e, ok := entries[key]
		if !ok {
			continue
		}
		from := nodeOf[key]
		for _, deps := range []map[string]string{e.Dependencies, e.OptionalDependencies} {
			for name, rng := range deps {
				if to, ok := g.resolveYarn(name, rng); ok {
					g.edges[from] = append(g.edges[from], to)
				}
			}
		}
	}
	return nil
}

// yarnWorkspacePatterns reads package.json "workspaces" as an array or as
// {"packages": [...]}.
func yarnWorkspacePatterns(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	var obj struct {
		Packages []string `json:"packages"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return obj.Packages
	}
	return nil
}

// matchesWorkspace matches a directory relative to the lockfile against
// workspace globs. "*" matches one segment; a trailing "/**" matches any depth.
func matchesWorkspace(rel string, patterns []string) bool {
	for _, pattern := range patterns {
		pattern = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(pattern), "./"), "/")
		if pattern == "" || strings.HasPrefix(pattern, "!") {
			continue
		}
		if prefix, ok := strings.CutSuffix(pattern, "/**"); ok {
			if rel == prefix || strings.HasPrefix(rel, prefix+"/") {
				return true
			}
			continue
		}
		if ok, _ := path.Match(pattern, rel); ok {
			return true
		}
	}
	return false
}

// Cargo ranks, strongest first. unknown sits above development so a package
// reached from a crate whose manifest is missing is never called dev-only.
var cargoRankScope = []string{ScopeRuntime, ScopeBuild, "", ScopeDevelopment}

const (
	cargoRankRuntime = iota
	cargoRankBuild
	cargoRankUnknown
	cargoRankDevelopment
)

type cargoGraphLock struct {
	Package []struct {
		Name         string   `toml:"name"`
		Version      string   `toml:"version"`
		Source       string   `toml:"source"`
		Dependencies []string `toml:"dependencies"`
	} `toml:"package"`
}

func cargoLockScopes(lock []byte, manifests map[string][]byte) (map[string]string, error) {
	var parsed cargoGraphLock
	if err := toml.Unmarshal(lock, &parsed); err != nil {
		return nil, fmt.Errorf("parse Cargo.lock: %w", err)
	}
	kinds := map[string]map[string]int{} // local crate name -> dependency name -> rank
	paths := make([]string, 0, len(manifests))
	for p := range manifests {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		name, deps, ok := cargoManifestKinds(manifests[p])
		if ok && kinds[name] == nil {
			kinds[name] = deps
		}
	}
	if len(kinds) == 0 {
		return nil, nil
	}
	g := newScopeGraph()
	nodes := make([]int, len(parsed.Package))
	for i, pkg := range parsed.Package {
		nodes[i] = g.node(strings.TrimSpace(pkg.Name), strings.TrimSpace(pkg.Version))
		if strings.TrimSpace(pkg.Source) == "" {
			g.isLocal[nodes[i]] = true
		}
	}
	for i, pkg := range parsed.Package {
		from := nodes[i]
		for _, spec := range pkg.Dependencies {
			fields := strings.Fields(spec)
			if len(fields) == 0 {
				continue
			}
			var to int
			var ok bool
			if len(fields) > 1 {
				to, ok = g.byKey[fields[0]+"@"+fields[1]]
			} else {
				to, ok = g.uniqueByName(fields[0])
			}
			if !ok {
				continue
			}
			g.edges[from] = append(g.edges[from], to)
			if !g.isLocal[from] {
				continue
			}
			declared, known := kinds[g.names[from]]
			switch {
			case !known:
				g.seed(to, cargoRankUnknown)
			default:
				rank, listed := declared[fields[0]]
				if !listed {
					rank = cargoRankRuntime
				}
				g.seed(to, rank)
			}
		}
	}
	return g.scopes(g.propagate(len(cargoRankScope)), cargoRankScope), nil
}

// cargoManifestKinds returns a Cargo.toml's package name and the strongest
// kind each dependency is declared with, across plain and target-specific
// dependency tables. Renamed dependencies are keyed by their real crate name.
func cargoManifestKinds(content []byte) (string, map[string]int, bool) {
	var doc map[string]any
	if toml.Unmarshal(content, &doc) != nil {
		return "", nil, false
	}
	pkg, _ := doc["package"].(map[string]any)
	name, _ := pkg["name"].(string)
	name = strings.TrimSpace(name)
	if name == "" {
		return "", nil, false
	}
	out := map[string]int{}
	collect := func(table map[string]any) {
		for section, rank := range map[string]int{"dependencies": cargoRankRuntime, "build-dependencies": cargoRankBuild, "dev-dependencies": cargoRankDevelopment} {
			deps, _ := table[section].(map[string]any)
			for key, raw := range deps {
				crate := key
				if spec, ok := raw.(map[string]any); ok {
					if renamed, ok := spec["package"].(string); ok && strings.TrimSpace(renamed) != "" {
						crate = strings.TrimSpace(renamed)
					}
				}
				if cur, ok := out[crate]; !ok || rank < cur {
					out[crate] = rank
				}
			}
		}
	}
	collect(doc)
	if targets, ok := doc["target"].(map[string]any); ok {
		for _, raw := range targets {
			if table, ok := raw.(map[string]any); ok {
				collect(table)
			}
		}
	}
	return name, out, true
}

func cleanRepoPath(raw string) string {
	cleaned := path.Clean(strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/"))
	if cleaned == "" {
		return "."
	}
	return cleaned
}

func underDir(dir, parent string) bool {
	return parent == "." || dir == parent || strings.HasPrefix(dir, parent+"/")
}

func inNodeModules(p string) bool {
	return strings.HasPrefix(p, "node_modules/") || strings.Contains(p, "/node_modules/")
}

func lookupManifest(manifests map[string][]byte, want string) ([]byte, bool) {
	for p, content := range manifests {
		if cleanRepoPath(p) == cleanRepoPath(want) {
			return content, true
		}
	}
	return nil, false
}
