// Package deps parses dependency manifests and lockfiles into normalized,
// Package URL-backed dependency evidence. Parsers are pure file-format readers:
// they never execute package-manager code or resolve anything against a network.
package deps

import (
	"fmt"
	"path"
	"strings"
	"unicode/utf8"

	packageurl "github.com/package-url/packageurl-go"
)

// ParserVersion is recorded on every occurrence so future parser corrections
// can be distinguished from the evidence produced by this foundation.
const ParserVersion = "hexu-dependency-parser/5"

const (
	RelationshipDirect     = "direct"
	RelationshipTransitive = "transitive"
	RelationshipUnknown    = "unknown"

	ScopeRuntime     = "runtime"
	ScopeDevelopment = "development"
	ScopeTest        = "test"
	ScopeBuild       = "build"
	ScopeOptional    = "optional"
	ScopePeer        = "peer"
	ScopeUnknown     = "unknown"
)

// ParsedDependency is one dependency occurrence observed in one file. Version
// is the canonical Package URL version: exact resolved versions only. A manifest
// constraint remains in Requirement and deliberately leaves Version empty.
type ParsedDependency struct {
	Ecosystem       string
	Namespace       string
	Name            string
	Version         string
	PURL            string
	Relationship    string
	Scope           string
	Requirement     string
	ResolvedVersion string
	Integrity       string
	Locator         string
	ParentLocator   string
	Depth           *int
	Evidence        map[string]string
}

// Result is the parser outcome for one manifest or lockfile blob.
type Result struct {
	Supported    bool
	Parser       string
	Dependencies []ParsedDependency
	Warnings     []string
}

// Parse selects a conservative parser for a dependency file. Unknown or known-
// but-unimplemented formats return Supported=false rather than a synthetic empty
// inventory; callers can then mark the handoff as unsupported honestly.
func Parse(filePath string, content []byte) (Result, error) {
	name := strings.ToLower(path.Base(filePath))
	var result Result
	var err error
	switch {
	case name == "package-lock.json" || name == "npm-shrinkwrap.json":
		result, err = parseNPMLock(content)
	case name == "pnpm-lock.yaml":
		result, err = parsePNPMLock(content)
	case name == "yarn.lock":
		result, err = parseYarnLock(content)
	case name == "bun.lock":
		result, err = parseBunLock(content)
	case name == "gemfile.lock":
		result, err = parseGemfileLock(content)
	case name == "composer.lock":
		result, err = parseComposerLock(content)
	case name == "pom.xml":
		result, err = parsePomXML(content)
	case name == "libs.versions.toml":
		result, err = parseGradleVersionCatalog(content)
	case name == "build.gradle" || name == "build.gradle.kts":
		result, err = parseGradleBuild(content)
	case name == "gradle.lockfile":
		result, err = parseGradleLockfile(content)
	case name == "package.json":
		result, err = parsePackageJSON(content)
	case name == "go.mod":
		result, err = parseGoMod(content)
	case name == "go.sum":
		result, err = parseGoSum(content)
	case name == "requirements.in" || (strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt")):
		result, err = parseRequirements(name, content)
	case name == "pyproject.toml":
		result, err = parsePyProjectTOML(content)
	case name == "pipfile.lock":
		result, err = parsePipfileLock(content)
	case name == "poetry.lock" || name == "uv.lock" || name == "pdm.lock":
		result, err = parseTOMLPackageLock(name, content)
	case name == "cargo.toml":
		result, err = parseCargoManifest(content)
	case name == "cargo.lock":
		result, err = parseCargoLock(content)
	case name == "gemfile":
		result, err = parseGemfile(content)
	case name == "composer.json":
		result, err = parseComposerJSON(content)
	case name == "packages.lock.json":
		result, err = parseNuGetLockJSON(content)
	case name == "packages.config":
		result, err = parseNuGetXML(content, "nuget-packages-config")
	case name == "directory.packages.props":
		result, err = parseNuGetXML(content, "nuget-directory-packages-props")
	case strings.HasSuffix(name, ".csproj") || strings.HasSuffix(name, ".fsproj") ||
		strings.HasSuffix(name, ".vbproj") || strings.HasSuffix(name, ".nuspec"):
		result, err = parseNuGetXML(content, "nuget-project")
	case name == "pubspec.lock":
		result, err = parsePubspecLock(content)
	case name == "pubspec.yaml":
		result, err = parsePubspecYAML(content)
	case name == ".terraform.lock.hcl":
		result, err = parseTerraformLock(content)
	case IsGitHubActionsFile(filePath):
		result, err = parseGitHubActions(content)
	case IsDockerfileFile(filePath):
		result, err = parseDockerfile(content)
	case IsDockerComposeFile(filePath):
		result, err = parseDockerCompose(content)
	default:
		result = Result{Supported: false, Parser: ParserVersion}
	}
	if err != nil {
		result.Parser = ParserVersion
		return result, err
	}
	result.Parser = ParserVersion
	if !result.Supported {
		result.Warnings = append(result.Warnings, fmt.Sprintf("%s does not have a high-confidence parser yet", name))
		return result, nil
	}
	dependencies, err := normalizeDependencies(result.Dependencies)
	if err != nil {
		return result, err
	}
	result.Dependencies = dependencies
	return result, nil
}

func normalizeDependencies(input []ParsedDependency) ([]ParsedDependency, error) {
	out := make([]ParsedDependency, 0, len(input))
	seen := make(map[string]struct{}, len(input))
	for i, dep := range input {
		dep.Ecosystem = strings.TrimSpace(dep.Ecosystem)
		dep.Namespace = strings.TrimSpace(dep.Namespace)
		dep.Name = strings.TrimSpace(dep.Name)
		dep.Version = strings.TrimSpace(dep.Version)
		dep.Relationship = defaultString(dep.Relationship, RelationshipUnknown)
		dep.Scope = defaultString(dep.Scope, ScopeUnknown)
		dep.Requirement = capEvidenceString(strings.TrimSpace(dep.Requirement), 1024)
		dep.ResolvedVersion = capEvidenceString(strings.TrimSpace(dep.ResolvedVersion), 256)
		dep.Integrity = capEvidenceString(strings.TrimSpace(dep.Integrity), 512)
		dep.Locator = capEvidenceString(strings.TrimSpace(dep.Locator), 1024)
		dep.ParentLocator = capEvidenceString(strings.TrimSpace(dep.ParentLocator), 1024)
		if dep.Version == "" {
			dep.Version = dep.ResolvedVersion
		} else {
			dep.Version = capEvidenceString(dep.Version, 256)
		}
		if dep.ResolvedVersion == "" {
			dep.ResolvedVersion = dep.Version
		}
		if err := validateDependencyCore(i, dep); err != nil {
			return nil, err
		}
		purl, err := MakePURL(dep.Ecosystem, dep.Namespace, dep.Name, dep.Version)
		if err != nil {
			return nil, fmt.Errorf("dependency %d %s: %w", i, dep.Name, err)
		}
		dep.PURL = purl
		if dep.Locator == "" {
			return nil, fmt.Errorf("dependency %d %s has no source locator", i, dep.Name)
		}
		if _, exists := seen[dep.Locator]; exists {
			return nil, fmt.Errorf("dependency %d %s repeats source locator %q", i, dep.Name, dep.Locator)
		}
		seen[dep.Locator] = struct{}{}
		if dep.Evidence == nil {
			dep.Evidence = map[string]string{}
		}
		out = append(out, dep)
	}
	return out, nil
}

func validateDependencyCore(index int, dep ParsedDependency) error {
	switch dep.Ecosystem {
	case packageurl.TypeNPM, packageurl.TypeGolang, packageurl.TypePyPi, packageurl.TypeCargo, packageurl.TypeGem, packageurl.TypeComposer, packageurl.TypeMaven,
		packageurl.TypeNuget, packageurl.TypePub, packageurl.TypeDocker, packageurl.TypeOCI,
		EcosystemGitHubActions, EcosystemTerraform:
	default:
		return fmt.Errorf("dependency %d has unsupported ecosystem %q", index, dep.Ecosystem)
	}
	switch dep.Relationship {
	case RelationshipDirect, RelationshipTransitive, RelationshipUnknown:
	default:
		return fmt.Errorf("dependency %d has invalid relationship %q", index, dep.Relationship)
	}
	switch dep.Scope {
	case ScopeRuntime, ScopeDevelopment, ScopeTest, ScopeBuild, ScopeOptional, ScopePeer, ScopeUnknown:
	default:
		return fmt.Errorf("dependency %d has invalid scope %q", index, dep.Scope)
	}
	if dep.Name == "" || len(dep.Name) > 300 || !utf8.ValidString(dep.Name) || strings.ContainsAny(dep.Name, " \t\r\n\x00") {
		return fmt.Errorf("dependency %d has invalid package name", index)
	}
	if len(dep.Namespace) > 512 || !utf8.ValidString(dep.Namespace) || strings.ContainsAny(dep.Namespace, " \t\r\n\x00") {
		return fmt.Errorf("dependency %d has invalid package namespace", index)
	}
	if len(dep.Version) > 256 || !utf8.ValidString(dep.Version) || strings.ContainsAny(dep.Version, " \t\r\n\x00") {
		return fmt.Errorf("dependency %d has invalid package version", index)
	}
	return nil
}

// MakePURL constructs and validates a canonical Package URL. The packageurl
// library performs both type-specific normalization and canonical encoding.
func MakePURL(ecosystem, namespace, name, version string) (string, error) {
	purl := packageurl.NewPackageURL(ecosystem, namespace, name, version, nil, "")
	if err := purl.Normalize(); err != nil {
		return "", err
	}
	encoded := purl.ToString()
	if _, err := packageurl.FromString(encoded); err != nil {
		return "", fmt.Errorf("validate canonical package url: %w", err)
	}
	return encoded, nil
}

func defaultString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}

func capEvidenceString(value string, max int) string {
	if len(value) <= max {
		return value
	}
	end := max
	for end > 0 && !utf8.ValidString(value[:end]) {
		end--
	}
	return value[:end]
}

func addWarning(warnings *[]string, format string, args ...any) {
	if len(*warnings) >= 12 {
		if len(*warnings) == 12 {
			*warnings = append(*warnings, "additional parser warnings suppressed")
		}
		return
	}
	*warnings = append(*warnings, fmt.Sprintf(format, args...))
}

func intPointer(v int) *int {
	return &v
}

// IsJSLockfile reports whether base (case-insensitive filename or path) is a JS lockfile.
func IsJSLockfile(rawPath string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(strings.TrimSpace(rawPath), "\\", "/")))
	switch base {
	case "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb":
		return true
	default:
		return false
	}
}

// CleanSourceDir returns the normalized directory for a repository source path ("." for root).
func CleanSourceDir(rawPath string) string {
	cleaned := path.Clean(strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(rawPath), "\\", "/"), "/"))
	if cleaned == "." || cleaned == "" {
		return "."
	}
	return path.Dir(cleaned)
}

// FilterAuthoritativeBySourcePath drops redundant go.sum and manifest entries
// when an authoritative sibling go.mod or lockfile in the same directory
// already produced parsed packages, and keeps one canonical lockfile per
// directory & ecosystem.
func FilterAuthoritativeBySourcePath[T any](items []T, sourcePath func(T) string) []T {
	return FilterAuthoritativeBySourcePathWithPreferences(items, sourcePath, nil)
}

var (
	jsLockfilePriority = []string{
		"pnpm-lock.yaml",
		"bun.lock",
		"yarn.lock",
		"package-lock.json",
		"npm-shrinkwrap.json",
		"bun.lockb",
	}
	pyLockfilePriority = []string{
		"uv.lock",
		"poetry.lock",
		"pdm.lock",
		"pipfile.lock",
	}
)

// FilterAuthoritativeBySourcePathWithPreferences drops redundant go.sum/manifest
// files when sibling authoritative lockfiles exist, and selects one canonical
// lockfile per directory when multiple JS or Python lockfiles coexist.
func FilterAuthoritativeBySourcePathWithPreferences[T any](items []T, sourcePath func(T) string, preferredByDir map[string]string) []T {
	if len(items) <= 1 {
		return items
	}
	hasGoMod := map[string]bool{}
	jsLocks := map[string]map[string]bool{}
	hasCargoLock := map[string]bool{}
	pyLocks := map[string]map[string]bool{}
	hasGemfileLock := map[string]bool{}
	hasComposerLock := map[string]bool{}
	hasPubspecLock := map[string]bool{}
	hasNuGetLock := map[string]bool{}

	normalizeDirAndBase := func(raw string) (string, string) {
		cleaned := path.Clean(strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/"))
		return path.Dir(cleaned), strings.ToLower(path.Base(cleaned))
	}
	normPrefs := make(map[string]string, len(preferredByDir))
	for dir, pref := range preferredByDir {
		d := path.Clean(strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(dir), "\\", "/"), "/"))
		if d == "" {
			d = "."
		}
		if p := strings.ToLower(strings.TrimSpace(pref)); p != "" {
			normPrefs[d] = p
		}
	}

	for _, item := range items {
		dir, base := normalizeDirAndBase(sourcePath(item))
		switch base {
		case "go.mod":
			hasGoMod[dir] = true
		case "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb":
			if jsLocks[dir] == nil {
				jsLocks[dir] = map[string]bool{}
			}
			jsLocks[dir][base] = true
		case "cargo.lock":
			hasCargoLock[dir] = true
		case "poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock":
			if pyLocks[dir] == nil {
				pyLocks[dir] = map[string]bool{}
			}
			pyLocks[dir][base] = true
		case "gemfile.lock":
			hasGemfileLock[dir] = true
		case "composer.lock":
			hasComposerLock[dir] = true
		case "pubspec.lock":
			hasPubspecLock[dir] = true
		case "packages.lock.json":
			hasNuGetLock[dir] = true
		}
	}

	chosenJSLock := map[string]string{}
	for dir, locks := range jsLocks {
		if len(locks) <= 1 {
			continue
		}
		if pref := normPrefs[dir]; pref != "" && locks[pref] {
			chosenJSLock[dir] = pref
			continue
		}
		for _, cand := range jsLockfilePriority {
			if locks[cand] {
				chosenJSLock[dir] = cand
				break
			}
		}
	}
	chosenPyLock := map[string]string{}
	for dir, locks := range pyLocks {
		if len(locks) <= 1 {
			continue
		}
		for _, cand := range pyLockfilePriority {
			if locks[cand] {
				chosenPyLock[dir] = cand
				break
			}
		}
	}

	out := make([]T, 0, len(items))
	for _, item := range items {
		dir, base := normalizeDirAndBase(sourcePath(item))
		switch base {
		case "go.sum":
			if hasGoMod[dir] {
				continue
			}
		case "package.json":
			if len(jsLocks[dir]) > 0 {
				continue
			}
		case "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb":
			if chosen, multi := chosenJSLock[dir]; multi && base != chosen {
				continue
			}
		case "cargo.toml":
			if hasCargoLock[dir] {
				continue
			}
		case "pyproject.toml":
			if len(pyLocks[dir]) > 0 {
				continue
			}
		case "poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock":
			if chosen, multi := chosenPyLock[dir]; multi && base != chosen {
				continue
			}
		case "gemfile":
			if hasGemfileLock[dir] {
				continue
			}
		case "composer.json":
			if hasComposerLock[dir] {
				continue
			}
		case "pubspec.yaml":
			if hasPubspecLock[dir] {
				continue
			}
		case "packages.config", "directory.packages.props":
			if hasNuGetLock[dir] {
				continue
			}
		default:
			if hasNuGetLock[dir] && (strings.HasSuffix(base, ".csproj") || strings.HasSuffix(base, ".fsproj") ||
				strings.HasSuffix(base, ".vbproj") || strings.HasSuffix(base, ".nuspec")) {
				continue
			}
		}
		out = append(out, item)
	}
	return out
}
