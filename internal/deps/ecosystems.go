package deps

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
)

var (
	gemSpecLineRegex = regexp.MustCompile(`^ {4}([A-Za-z0-9_.-]+)\s+\(([^)]+)\)$`)
	gemDepLineRegex  = regexp.MustCompile(`^ {2}([A-Za-z0-9_.-]+)(?:\s+\(([^)]+)\))?!?$`)
	pomPropRegex     = regexp.MustCompile(`\$\{([^}]+)\}`)
)

func parseGemfileLock(content []byte) (Result, error) {
	result := Result{Supported: true}
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)

	section := ""
	inSpecs := false
	directReqs := map[string]string{}
	type gemSpec struct {
		name    string
		version string
	}
	var specs []gemSpec

	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			inSpecs = false
			continue
		}
		isTopLevel := !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t")
		if isTopLevel {
			section = trimmed
			inSpecs = false
			continue
		}
		switch section {
		case "GEM":
			if trimmed == "specs:" {
				inSpecs = true
				continue
			}
			if inSpecs {
				if m := gemSpecLineRegex.FindStringSubmatch(line); len(m) == 3 {
					name := strings.TrimSpace(m[1])
					ver := stripGemPlatform(strings.TrimSpace(m[2]))
					if name != "" && ver != "" {
						specs = append(specs, gemSpec{name: name, version: ver})
					}
				}
			}
		case "DEPENDENCIES":
			if m := gemDepLineRegex.FindStringSubmatch(line); len(m) >= 2 {
				name := strings.TrimSpace(m[1])
				req := ""
				if len(m) == 3 {
					req = strings.TrimSpace(m[2])
				}
				directReqs[name] = req
			}
		}
	}
	if err := sc.Err(); err != nil {
		return Result{Supported: true}, fmt.Errorf("read Gemfile.lock: %w", err)
	}
	if len(specs) == 0 && len(directReqs) == 0 {
		return Result{Supported: true}, fmt.Errorf("gemfile lockfile contains no GEM specs")
	}

	dedup := map[string]ParsedDependency{}
	for _, sp := range specs {
		canon := sp.name + "@" + sp.version
		if _, exists := dedup[canon]; exists {
			continue
		}
		rel := RelationshipTransitive
		req, isDirect := directReqs[sp.name]
		if isDirect {
			rel = RelationshipDirect
		}
		dedup[canon] = ParsedDependency{
			Ecosystem:       packageurl.TypeGem,
			Name:            sp.name,
			Version:         sp.version,
			ResolvedVersion: sp.version,
			Relationship:    rel,
			Scope:           ScopeRuntime,
			Requirement:     req,
			Locator:         sp.name,
			Evidence:        stringMap("format", "gemfile-lock"),
		}
	}
	result.Dependencies = sortYarnDeps(dedup)
	return result, nil
}

func stripGemPlatform(raw string) string {
	// e.g. "1.16.2-x86_64-linux" -> "1.16.2", "1.16.2-arm64-darwin" -> "1.16.2"
	for _, plat := range []string{"-x86_64-", "-aarch64-", "-arm64-", "-x86-", "-universal-", "-java", "-mswin", "-mingw"} {
		if idx := strings.Index(raw, plat); idx > 0 {
			return raw[:idx]
		}
	}
	return raw
}

type composerLockFile struct {
	Packages    []composerPackage `json:"packages"`
	PackagesDev []composerPackage `json:"packages-dev"`
}

type composerPackage struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	License []string `json:"license"`
	Dist    struct {
		Shasum string `json:"shasum"`
		Type   string `json:"type"`
	} `json:"dist"`
}

func parseComposerLock(content []byte) (Result, error) {
	var lock composerLockFile
	if err := json.Unmarshal(content, &lock); err != nil {
		return Result{Supported: true}, fmt.Errorf("parse composer.lock: %w", err)
	}
	if len(lock.Packages) == 0 && len(lock.PackagesDev) == 0 {
		return Result{Supported: true}, fmt.Errorf("composer.lock contains no packages")
	}
	result := Result{Supported: true}
	dedup := map[string]ParsedDependency{}

	appendGroup := func(pkgs []composerPackage, scope string) {
		for _, pkg := range pkgs {
			fullName := strings.TrimSpace(pkg.Name)
			ns, name, ok := strings.Cut(fullName, "/")
			if !ok || ns == "" || name == "" {
				addWarning(&result.Warnings, "skipped composer package %q without vendor/name identity", fullName)
				continue
			}
			ver := strings.TrimSpace(pkg.Version)
			if ver == "" || strings.HasPrefix(strings.ToLower(ver), "dev-") {
				addWarning(&result.Warnings, "skipped non-pinned composer package %s@%q", fullName, ver)
				continue
			}
			canon := fullName + "@" + ver
			if _, exists := dedup[canon]; exists {
				continue
			}
			ev := stringMap("format", "composer-lock")
			for _, lic := range pkg.License {
				if norm := NormalizeSPDXLicense(lic); norm != "" {
					ev["license"] = norm
					break
				}
			}
			dedup[canon] = ParsedDependency{
				Ecosystem:       packageurl.TypeComposer,
				Namespace:       strings.ToLower(ns),
				Name:            strings.ToLower(name),
				Version:         ver,
				ResolvedVersion: ver,
				Relationship:    RelationshipUnknown,
				Scope:           scope,
				Integrity:       strings.TrimSpace(pkg.Dist.Shasum),
				Locator:         fullName,
				Evidence:        ev,
			}
		}
	}

	appendGroup(lock.Packages, ScopeRuntime)
	appendGroup(lock.PackagesDev, ScopeDevelopment)

	result.Dependencies = sortYarnDeps(dedup)
	return result, nil
}

type pomDependency struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
	Optional   string `xml:"optional"`
}

func parsePomXML(content []byte) (Result, error) {
	dec := xml.NewDecoder(bytes.NewReader(content))
	props := map[string]string{}
	var deps []pomDependency
	var sawProject bool
	var projectLicenses []string

	depth := 0
	var stack []string

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Result{Supported: true}, fmt.Errorf("parse pom.xml: %w", err)
		}
		switch el := tok.(type) {
		case xml.StartElement:
			name := el.Name.Local
			if depth == 0 && name == "project" {
				sawProject = true
			}
			if depth == 1 && name == "version" {
				var projectVer string
				if err := dec.DecodeElement(&projectVer, &el); err == nil && strings.TrimSpace(projectVer) != "" {
					props["project.version"] = strings.TrimSpace(projectVer)
				}
				continue
			}
			if depth == 1 && name == "groupId" {
				var projectGrp string
				if err := dec.DecodeElement(&projectGrp, &el); err == nil && strings.TrimSpace(projectGrp) != "" {
					props["project.groupId"] = strings.TrimSpace(projectGrp)
				}
				continue
			}
			if depth == 1 && name == "licenses" {
				var lic struct {
					License []struct {
						Name string `xml:"name"`
					} `xml:"license"`
				}
				if err := dec.DecodeElement(&lic, &el); err == nil {
					for _, l := range lic.License {
						if n := NormalizeSPDXLicense(l.Name); n != "" {
							projectLicenses = append(projectLicenses, n)
						}
					}
				}
				continue
			}
			if depth == 1 && name == "properties" {
				if err := decodePOMProperties(dec, props); err != nil {
					return Result{Supported: true}, fmt.Errorf("parse pom.xml properties: %w", err)
				}
				continue
			}
			// Only read direct project <dependencies><dependency>, avoiding <dependencyManagement>/<build>.
			if depth == 2 && stack[1] == "dependencies" && name == "dependency" {
				var dep pomDependency
				if err := dec.DecodeElement(&dep, &el); err != nil {
					return Result{Supported: true}, fmt.Errorf("parse pom.xml dependency: %w", err)
				}
				deps = append(deps, dep)
				continue
			}
			stack = append(stack, name)
			depth++
		case xml.EndElement:
			if depth > 0 {
				stack = stack[:depth-1]
				depth--
			}
		}
	}

	if !sawProject {
		return Result{Supported: true}, fmt.Errorf("pom.xml missing <project> root element")
	}

	result := Result{Supported: true}
	dedup := map[string]ParsedDependency{}
	for _, dep := range deps {
		gid := resolvePOMText(strings.TrimSpace(dep.GroupID), props)
		aid := resolvePOMText(strings.TrimSpace(dep.ArtifactID), props)
		ver := resolvePOMText(strings.TrimSpace(dep.Version), props)
		if gid == "" || aid == "" || strings.Contains(gid, "${") || strings.Contains(aid, "${") {
			addWarning(&result.Warnings, "skipped pom.xml dependency with missing or unresolved coordinates")
			continue
		}
		if ver == "" || strings.Contains(ver, "${") {
			addWarning(&result.Warnings, "skipped pom.xml dependency %s:%s with missing or unresolved version %q", gid, aid, dep.Version)
			continue
		}

		scope := ScopeRuntime
		switch strings.ToLower(strings.TrimSpace(dep.Scope)) {
		case "test":
			scope = ScopeDevelopment
		case "provided", "system":
			scope = ScopeOptional
		}
		if strings.EqualFold(strings.TrimSpace(dep.Optional), "true") {
			scope = ScopeOptional
		}

		canon := gid + ":" + aid + "@" + ver
		if _, exists := dedup[canon]; exists {
			continue
		}
		ev := stringMap("format", "pom-xml")
		if len(projectLicenses) > 0 {
			ev["license"] = projectLicenses[0]
		}
		dedup[canon] = ParsedDependency{
			Ecosystem:       packageurl.TypeMaven,
			Namespace:       gid,
			Name:            aid,
			Version:         ver,
			ResolvedVersion: ver,
			Relationship:    RelationshipDirect,
			Scope:           scope,
			Requirement:     strings.TrimSpace(dep.Version),
			Locator:         gid + ":" + aid,
			Evidence:        ev,
		}
	}

	out := make([]ParsedDependency, 0, len(dedup))
	for _, d := range dedup {
		out = append(out, d)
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

func decodePOMProperties(dec *xml.Decoder, props map[string]string) error {
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch el := tok.(type) {
		case xml.StartElement:
			var val string
			if err := dec.DecodeElement(&val, &el); err != nil {
				return err
			}
			props[el.Name.Local] = strings.TrimSpace(val)
		case xml.EndElement:
			if el.Name.Local == "properties" {
				return nil
			}
		}
	}
}

var (
	gemfileGemRegex      = regexp.MustCompile(`^\s*gem\s+["']([^"']+)["']\s*(?:,\s*["']([^"']+)["'])?`)
	gemfileGroupRegex    = regexp.MustCompile(`^\s*group\s+(.+?)\s+do\b`)
	gemExactVersionRegex = regexp.MustCompile(`^[0-9]+\.[0-9]+(?:\.[0-9]+)*(?:[-.]?[A-Za-z0-9]+)?$`)
)

// parseGemfile is the manifest fallback used when Gemfile.lock is absent.
// Requirements stay constraints unless a bare exact version is declared;
// FilterAuthoritativeBySourcePath drops this file when a lockfile exists.
func parseGemfile(content []byte) (Result, error) {
	result := Result{Supported: true}
	scope := ScopeRuntime
	groupDepth := 0
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := gemfileGroupRegex.FindStringSubmatch(line); len(m) == 2 {
			groupDepth++
			g := strings.ToLower(m[1])
			switch {
			case strings.Contains(g, "test"):
				scope = ScopeTest
			case strings.Contains(g, "development") || strings.Contains(g, "dev"):
				scope = ScopeDevelopment
			default:
				scope = ScopeRuntime
			}
			continue
		}
		if trimmed == "end" && groupDepth > 0 {
			groupDepth--
			if groupDepth == 0 {
				scope = ScopeRuntime
			}
			continue
		}
		m := gemfileGemRegex.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		name := strings.TrimSpace(m[1])
		req := strings.TrimSpace(m[2])
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		version := ""
		if req != "" && gemExactVersionRegex.MatchString(req) {
			version = req
		}
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypeGem,
			Name:            name,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    RelationshipDirect,
			Scope:           scope,
			Requirement:     req,
			Locator:         name,
			Depth:           intPointer(0),
			Evidence:        stringMap("format", "gemfile"),
		})
	}
	if err := sc.Err(); err != nil {
		return Result{Supported: true}, fmt.Errorf("read Gemfile: %w", err)
	}
	return result, nil
}

type composerManifest struct {
	Require    map[string]string `json:"require"`
	RequireDev map[string]string `json:"require-dev"`
	License    json.RawMessage   `json:"license"`
}

var composerExactVersionRegex = regexp.MustCompile(`^[vV]?[0-9]+\.[0-9]+(?:\.[0-9]+)*(?:[-+][0-9A-Za-z.\-]+)?$`)

// parseComposerJSON is the manifest fallback used when composer.lock is
// absent. Platform packages (php, ext-*, lib-*) are skipped; lockfiles win
// through FilterAuthoritativeBySourcePath precedence.
func parseComposerJSON(content []byte) (Result, error) {
	var manifest composerManifest
	if err := json.Unmarshal(content, &manifest); err != nil {
		return Result{Supported: true}, fmt.Errorf("parse composer.json: %w", err)
	}
	result := Result{Supported: true}
	appendSection := func(section map[string]string, scope string) {
		names := make([]string, 0, len(section))
		for n := range section {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, fullName := range names {
			constraint := strings.TrimSpace(section[fullName])
			lower := strings.ToLower(fullName)
			if lower == "php" || strings.HasPrefix(lower, "ext-") || strings.HasPrefix(lower, "lib-") || strings.HasPrefix(lower, "hhvm") {
				continue
			}
			ns, name, ok := strings.Cut(fullName, "/")
			if !ok || ns == "" || name == "" {
				addWarning(&result.Warnings, "skipped composer.json requirement %q without vendor/name identity", fullName)
				continue
			}
			version := ""
			if composerExactVersionRegex.MatchString(constraint) {
				version = constraint
			}
			ev := stringMap("format", "composer-json")
			result.Dependencies = append(result.Dependencies, ParsedDependency{
				Ecosystem:       packageurl.TypeComposer,
				Namespace:       strings.ToLower(ns),
				Name:            strings.ToLower(name),
				Version:         version,
				ResolvedVersion: version,
				Relationship:    RelationshipDirect,
				Scope:           scope,
				Requirement:     constraint,
				Locator:         fullName,
				Depth:           intPointer(0),
				Evidence:        ev,
			})
		}
	}
	appendSection(manifest.Require, ScopeRuntime)
	appendSection(manifest.RequireDev, ScopeDevelopment)
	return result, nil
}

func resolvePOMText(raw string, props map[string]string) string {
	resolved := raw
	for attempt := 0; attempt < 4; attempt++ {
		next := pomPropRegex.ReplaceAllStringFunc(resolved, func(expr string) string {
			key := strings.TrimSuffix(strings.TrimPrefix(expr, "${"), "}")
			if val, ok := props[key]; ok {
				return val
			}
			return expr
		})
		if next == resolved {
			break
		}
		resolved = next
	}
	return resolved
}
