package deps

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
	"github.com/pelletier/go-toml/v2"
)

var (
	gradleBuildDepRegex = regexp.MustCompile(
		`\b(implementation|api|compileOnly|compileOnlyApi|runtimeOnly|coreLibraryDesugaring|ksp|kapt|annotationProcessor|testImplementation|androidTestImplementation|testFixturesImplementation|debugImplementation|releaseImplementation|classpath)\s*(?:\(\s*(?:(?:enforced)?[Pp]latform\s*\(\s*)?)?["']([A-Za-z0-9._-]+):([A-Za-z0-9._-]+):([^"'\s)]+)["']`,
	)
	gradlePlatformRegex = regexp.MustCompile(
		`\b(platform|enforcedPlatform)\s*\(\s*["']([A-Za-z0-9._-]+):([A-Za-z0-9._-]+):([^"'\s)]+)["']`,
	)
)

func parseGradleVersionCatalog(content []byte) (Result, error) {
	var doc struct {
		Versions  map[string]any `toml:"versions"`
		Libraries map[string]any `toml:"libraries"`
	}
	if err := toml.Unmarshal(content, &doc); err != nil {
		return Result{Supported: true}, fmt.Errorf("parse libs.versions.toml: %w", err)
	}
	result := Result{Supported: true}
	versions := make(map[string]string, len(doc.Versions))
	for alias, raw := range doc.Versions {
		if ver := extractTOMLVersionString(raw); ver != "" {
			versions[strings.TrimSpace(alias)] = ver
		}
	}

	aliases := make([]string, 0, len(doc.Libraries))
	for alias := range doc.Libraries {
		aliases = append(aliases, alias)
	}
	sort.Strings(aliases)

	for _, alias := range aliases {
		raw := doc.Libraries[alias]
		group, artifact, req, ok := parseCatalogLibraryEntry(alias, raw, versions, &result.Warnings)
		if !ok {
			continue
		}
		exact := exactMavenVersion(req)
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypeMaven,
			Namespace:       group,
			Name:            artifact,
			Version:         exact,
			ResolvedVersion: exact,
			Relationship:    RelationshipDirect,
			Scope:           ScopeRuntime,
			Requirement:     req,
			Locator:         "libraries:" + alias,
			Depth:           intPointer(0),
			Evidence:        stringMap("format", "gradle-version-catalog"),
		})
	}
	return result, nil
}

func parseCatalogLibraryEntry(alias string, raw any, versions map[string]string, warnings *[]string) (string, string, string, bool) {
	var group, artifact, req string
	switch val := raw.(type) {
	case string:
		parts := strings.Split(strings.TrimSpace(val), ":")
		if len(parts) < 2 || len(parts) > 3 {
			addWarning(warnings, "skipped version catalog library %q with unsupported coordinate %q", alias, val)
			return "", "", "", false
		}
		group = strings.TrimSpace(parts[0])
		artifact = strings.TrimSpace(parts[1])
		if len(parts) == 3 {
			req = strings.TrimSpace(parts[2])
		}
	case map[string]any:
		if mod, ok := val["module"].(string); ok && strings.TrimSpace(mod) != "" {
			g, a, cutOK := strings.Cut(strings.TrimSpace(mod), ":")
			if !cutOK {
				addWarning(warnings, "skipped version catalog library %q with invalid module %q", alias, mod)
				return "", "", "", false
			}
			group = strings.TrimSpace(g)
			artifact = strings.TrimSpace(a)
		} else {
			if g, ok := val["group"].(string); ok {
				group = strings.TrimSpace(g)
			}
			if a, ok := val["name"].(string); ok {
				artifact = strings.TrimSpace(a)
			} else if a, ok := val["artifact"].(string); ok {
				artifact = strings.TrimSpace(a)
			}
		}
		if rawVer, hasVer := val["version"]; hasVer {
			if vm, ok := rawVer.(map[string]any); ok {
				if ref, ok := vm["ref"].(string); ok && strings.TrimSpace(ref) != "" {
					refName := strings.TrimSpace(ref)
					resolved, found := versions[refName]
					if !found || resolved == "" {
						addWarning(warnings, "skipped version catalog library %q referencing unknown version %q", alias, refName)
						return "", "", "", false
					}
					req = resolved
				} else {
					req = extractTOMLVersionString(vm)
				}
			} else {
				req = extractTOMLVersionString(rawVer)
			}
		}
	default:
		addWarning(warnings, "skipped version catalog library %q with unsupported value type", alias)
		return "", "", "", false
	}

	if !validMavenCoord(group) || !validMavenCoord(artifact) {
		addWarning(warnings, "skipped version catalog library %q with missing or invalid Maven coordinates", alias)
		return "", "", "", false
	}
	return group, artifact, req, true
}

func extractTOMLVersionString(raw any) string {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v)
	case map[string]any:
		for _, key := range []string{"strictly", "require", "prefer"} {
			if s, ok := v[key].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func validMavenCoord(s string) bool {
	if s == "" || len(s) > 200 {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n\x00:$") {
		return false
	}
	return true
}

func exactMavenVersion(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" || strings.ContainsAny(v, "$,[]()* \t\r\n") || strings.HasSuffix(v, "+") {
		return ""
	}
	return v
}

func parseGradleBuild(content []byte) (Result, error) {
	result := Result{Supported: true}
	dedup := map[string]ParsedDependency{}
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)

	inBlockComment := false
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.Index(line, "/*"); idx >= 0 && !inBlockComment {
			end := strings.Index(line[idx+2:], "*/")
			if end >= 0 {
				line = line[:idx] + " " + line[idx+2+end+2:]
			} else {
				line = line[:idx]
				inBlockComment = true
			}
		} else if inBlockComment {
			if end := strings.Index(line, "*/"); end >= 0 {
				line = line[end+2:]
				inBlockComment = false
			} else {
				continue
			}
		}
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		outerLocs := gradleBuildDepRegex.FindAllStringSubmatchIndex(line, -1)
		for _, loc := range outerLocs {
			appendGradleBuildMatch(dedup, line[loc[2]:loc[3]], line[loc[4]:loc[5]], line[loc[6]:loc[7]], line[loc[8]:loc[9]])
		}
		for _, loc := range gradlePlatformRegex.FindAllStringSubmatchIndex(line, -1) {
			overlaps := false
			for _, o := range outerLocs {
				if loc[0] >= o[0] && loc[1] <= o[1] {
					overlaps = true
					break
				}
			}
			if overlaps {
				continue
			}
			appendGradleBuildMatch(dedup, line[loc[2]:loc[3]], line[loc[4]:loc[5]], line[loc[6]:loc[7]], line[loc[8]:loc[9]])
		}
	}
	if err := sc.Err(); err != nil {
		return Result{Supported: true}, fmt.Errorf("read gradle build script: %w", err)
	}
	result.Dependencies = sortGradleDeps(dedup)
	return result, nil
}

func appendGradleBuildMatch(dedup map[string]ParsedDependency, rawCfg, rawGrp, rawArt, rawVer string) {
	config := strings.TrimSpace(rawCfg)
	group := strings.TrimSpace(rawGrp)
	artifact := strings.TrimSpace(rawArt)
	verRaw := strings.TrimSpace(rawVer)
	if !validMavenCoord(group) || !validMavenCoord(artifact) || strings.Contains(verRaw, "$") {
		return
	}
	exact := exactMavenVersion(verRaw)
	if exact == "" {
		return
	}
	locator := config + ":" + group + ":" + artifact
	if _, exists := dedup[locator]; exists {
		return
	}
	dedup[locator] = ParsedDependency{
		Ecosystem:       packageurl.TypeMaven,
		Namespace:       group,
		Name:            artifact,
		Version:         exact,
		ResolvedVersion: exact,
		Relationship:    RelationshipDirect,
		Scope:           gradleConfigScope(config),
		Requirement:     verRaw,
		Locator:         locator,
		Depth:           intPointer(0),
		Evidence:        stringMap("format", "gradle-build", "configuration", config),
	}
}

func gradleConfigScope(config string) string {
	lower := strings.ToLower(config)
	switch {
	case strings.Contains(lower, "test"):
		return ScopeTest
	case lower == "compileonly" || lower == "compileonlyapi" || lower == "ksp" || lower == "kapt" || lower == "annotationprocessor" || lower == "classpath":
		return ScopeBuild
	default:
		return ScopeRuntime
	}
}

func parseGradleLockfile(content []byte) (Result, error) {
	result := Result{Supported: true}
	dedup := map[string]ParsedDependency{}
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)

	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "empty=") {
			continue
		}
		coords, configs, ok := strings.Cut(line, "=")
		if !ok {
			addWarning(&result.Warnings, "skipped gradle.lockfile line %d without configuration mapping", lineNo)
			continue
		}
		parts := strings.Split(strings.TrimSpace(coords), ":")
		if len(parts) != 3 {
			addWarning(&result.Warnings, "skipped gradle.lockfile line %d with invalid coordinate %q", lineNo, coords)
			continue
		}
		group := strings.TrimSpace(parts[0])
		artifact := strings.TrimSpace(parts[1])
		version := exactMavenVersion(parts[2])
		if !validMavenCoord(group) || !validMavenCoord(artifact) || version == "" {
			addWarning(&result.Warnings, "skipped gradle.lockfile line %d with invalid group, artifact, or version", lineNo)
			continue
		}
		scope := ScopeRuntime
		if allTestConfigs(configs) {
			scope = ScopeTest
		}
		locator := "lock:" + group + ":" + artifact + "@" + version
		if existing, exists := dedup[locator]; exists {
			if existing.Scope == ScopeTest && scope == ScopeRuntime {
				existing.Scope = ScopeRuntime
				dedup[locator] = existing
			}
			continue
		}
		dedup[locator] = ParsedDependency{
			Ecosystem:       packageurl.TypeMaven,
			Namespace:       group,
			Name:            artifact,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    RelationshipUnknown,
			Scope:           scope,
			Locator:         locator,
			Evidence:        stringMap("format", "gradle-lockfile"),
		}
	}
	if err := sc.Err(); err != nil {
		return Result{Supported: true}, fmt.Errorf("read gradle.lockfile: %w", err)
	}
	result.Dependencies = sortGradleDeps(dedup)
	return result, nil
}

func allTestConfigs(raw string) bool {
	parts := strings.Split(strings.TrimSpace(raw), ",")
	seen := false
	for _, p := range parts {
		trimmed := strings.ToLower(strings.TrimSpace(p))
		if trimmed == "" {
			continue
		}
		seen = true
		if !strings.Contains(trimmed, "test") {
			return false
		}
	}
	return seen
}

func sortGradleDeps(dedup map[string]ParsedDependency) []ParsedDependency {
	keys := make([]string, 0, len(dedup))
	for k := range dedup {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]ParsedDependency, 0, len(keys))
	for _, k := range keys {
		out = append(out, dedup[k])
	}
	return out
}
