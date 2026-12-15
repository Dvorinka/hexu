// Package inventory classifies dependency files and normalizes repository tree metadata.
package inventory

import (
	"fmt"
	"path"
	"strings"

	"github.com/dvorinka/hexu/internal/github"
	"github.com/dvorinka/hexu/internal/store"
)

// Classification describes whether a path is a dependency manifest, lockfile,
// both, a security-relevant configuration file, or a configuration candidate
// that must be confirmed from immutable content. Ecosystem uses the package
// ecosystem name where one exists. ConfigType is the confirmed configuration
// vocabulary used for scan-input evidence.
type Classification struct {
	Ecosystem       string
	Manifest        bool
	Lockfile        bool
	Config          bool
	ConfigCandidate bool
	ConfigType      string
	// SourceType is the finer-grained source vocabulary (for example
	// "github-actions", "terraform-lock", or "docker-compose") when it
	// differs from the manifest/lockfile/config kind.
	SourceType string
}

const (
	ConfigTypeDockerfile     = "dockerfile"
	ConfigTypeTerraform      = "terraform"
	ConfigTypeKubernetes     = "kubernetes"
	ConfigTypeCloudFormation = "cloudformation"
	ConfigTypeDockerCompose  = "docker-compose"
)

// Source types for classified dependency files whose inputs carry their own
// ecosystem vocabulary rather than a plain manifest or lockfile.
const (
	SourceTypeGitHubActions = "github-actions"
	SourceTypeTerraformLock = "terraform-lock"
	SourceTypeDockerCompose = "docker-compose"
	SourceTypeDockerfile    = "dockerfile"
	EcosystemGitHubActions  = "githubactions"
	EcosystemTerraform      = "terraform"
	EcosystemDocker         = "docker"
)

// Kind collapses the classification into the persisted inventory vocabulary.
func (c Classification) Kind() string {
	switch {
	case c.Manifest && c.Lockfile:
		return "both"
	case c.Manifest:
		return "manifest"
	case c.Lockfile:
		return "lockfile"
	case c.Config:
		return "config"
	case c.ConfigCandidate:
		return "config-candidate"
	default:
		return "other"
	}
}

var exactClassifications = map[string]Classification{
	// JavaScript package managers share the npm package ecosystem.
	"package.json":        {Ecosystem: "npm", Manifest: true},
	"package-lock.json":   {Ecosystem: "npm", Lockfile: true},
	"npm-shrinkwrap.json": {Ecosystem: "npm", Lockfile: true},
	"pnpm-lock.yaml":      {Ecosystem: "npm", Lockfile: true},
	"yarn.lock":           {Ecosystem: "npm", Lockfile: true},
	"bun.lock":            {Ecosystem: "npm", Lockfile: true},
	"bun.lockb":           {Ecosystem: "npm", Lockfile: true},

	"go.mod":      {Ecosystem: "go", Manifest: true},
	"go.sum":      {Ecosystem: "go", Lockfile: true},
	"go.work":     {Ecosystem: "go", Manifest: true},
	"go.work.sum": {Ecosystem: "go", Lockfile: true},

	"cargo.toml": {Ecosystem: "cargo", Manifest: true},
	"cargo.lock": {Ecosystem: "cargo", Lockfile: true},

	"requirements.txt": {Ecosystem: "pypi", Manifest: true},
	"requirements.in":  {Ecosystem: "pypi", Manifest: true},
	"pipfile":          {Ecosystem: "pypi", Manifest: true},
	"pipfile.lock":     {Ecosystem: "pypi", Lockfile: true},
	"pyproject.toml":   {Ecosystem: "pypi", Manifest: true},
	"poetry.lock":      {Ecosystem: "pypi", Lockfile: true},
	"pdm.lock":         {Ecosystem: "pypi", Lockfile: true},
	"uv.lock":          {Ecosystem: "pypi", Lockfile: true},
	"setup.py":         {Ecosystem: "pypi", Manifest: true},
	"setup.cfg":        {Ecosystem: "pypi", Manifest: true},

	"pubspec.yaml": {Ecosystem: "pub", Manifest: true},
	"pubspec.lock": {Ecosystem: "pub", Lockfile: true},

	"pom.xml":            {Ecosystem: "maven", Manifest: true},
	"build.gradle":       {Ecosystem: "maven", Manifest: true},
	"build.gradle.kts":   {Ecosystem: "maven", Manifest: true},
	"build.sbt":          {Ecosystem: "maven", Manifest: true},
	"libs.versions.toml": {Ecosystem: "maven", Manifest: true},
	"gradle.lockfile":    {Ecosystem: "maven", Lockfile: true},

	"gemfile":      {Ecosystem: "rubygems", Manifest: true},
	"gemfile.lock": {Ecosystem: "rubygems", Lockfile: true},

	"composer.json": {Ecosystem: "composer", Manifest: true},
	"composer.lock": {Ecosystem: "composer", Lockfile: true},

	"packages.config":          {Ecosystem: "nuget", Manifest: true},
	"directory.packages.props": {Ecosystem: "nuget", Manifest: true},
	"paket.dependencies":       {Ecosystem: "nuget", Manifest: true},
	"paket.lock":               {Ecosystem: "nuget", Lockfile: true},
	"packages.lock.json":       {Ecosystem: "nuget", Lockfile: true},
	"project.json":             {Ecosystem: "nuget", Manifest: true},
}

var ignoredInventorySegments = map[string]bool{
	"node_modules": true,
	"vendor":       true,
	".git":         true,
	".hg":          true,
	".svn":         true,
	".venv":        true,
	"venv":         true,
	"target":       true,
	"dist":         true,
	"build":        true,
	".next":        true,
	".nuxt":        true,
	".svelte-kit":  true,
	".turbo":       true,
	"__pycache__":  true,
	"testdata":     true,
	"fixtures":     true,
	"__fixtures__": true,
}

func isIgnoredInventoryPath(filePath string) bool {
	for _, segment := range strings.Split(strings.ToLower(filePath), "/") {
		if ignoredInventorySegments[segment] {
			return true
		}
	}
	return false
}

// ClassifyPath classifies dependency files by final filename. IaC detection
// also uses narrow directory/name heuristics, but only as candidates until
// Kubernetes or CloudFormation identity is confirmed from immutable content.
func ClassifyPath(filePath string) Classification {
	if isIgnoredInventoryPath(filePath) {
		return Classification{}
	}
	name := strings.ToLower(path.Base(filePath))
	if c, ok := exactClassifications[name]; ok {
		return c
	}
	if strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt") {
		return Classification{Ecosystem: "pypi", Manifest: true}
	}
	if strings.HasSuffix(name, ".gemspec") {
		return Classification{Ecosystem: "rubygems", Manifest: true}
	}
	if strings.HasSuffix(name, ".csproj") || strings.HasSuffix(name, ".fsproj") || strings.HasSuffix(name, ".vbproj") || strings.HasSuffix(name, ".nuspec") {
		return Classification{Ecosystem: "nuget", Manifest: true}
	}
	if IsGitHubActionsPath(filePath) {
		return Classification{Ecosystem: EcosystemGitHubActions, Manifest: true, SourceType: SourceTypeGitHubActions}
	}
	if name == ".terraform.lock.hcl" {
		return Classification{Ecosystem: EcosystemTerraform, Lockfile: true, SourceType: SourceTypeTerraformLock}
	}
	if IsDockerComposePath(filePath) {
		return Classification{Ecosystem: EcosystemDocker, Manifest: true, Config: true, ConfigType: ConfigTypeDockerCompose, SourceType: SourceTypeDockerCompose}
	}
	if name == "dockerfile" || strings.HasPrefix(name, "dockerfile.") || strings.HasSuffix(name, ".dockerfile") ||
		name == "containerfile" || strings.HasPrefix(name, "containerfile.") || strings.HasSuffix(name, ".containerfile") {
		return Classification{Config: true, ConfigType: ConfigTypeDockerfile, SourceType: SourceTypeDockerfile}
	}
	if strings.HasSuffix(name, ".tf") || strings.HasSuffix(name, ".tf.json") {
		return Classification{Config: true, ConfigType: ConfigTypeTerraform}
	}
	if isIaCCandidatePath(filePath) {
		return Classification{ConfigCandidate: true}
	}
	return Classification{}
}

// IsGitHubActionsPath reports whether a repository path is a GitHub Actions
// workflow or a composite/Docker action definition.
func IsGitHubActionsPath(filePath string) bool {
	lower := strings.ToLower(strings.ReplaceAll(filePath, "\\", "/"))
	base := path.Base(lower)
	if (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")) &&
		strings.Contains(lower, "/.github/workflows/") {
		return true
	}
	return strings.HasPrefix(lower, ".github/workflows/") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")) ||
		base == "action.yml" || base == "action.yaml"
}

// IsDockerComposePath reports whether a repository path names a Docker
// Compose document.
func IsDockerComposePath(filePath string) bool {
	name := strings.ToLower(path.Base(strings.ReplaceAll(filePath, "\\", "/")))
	return name == "compose.yml" || name == "compose.yaml" ||
		(strings.HasPrefix(name, "docker-compose") &&
			(strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml")))
}

// isIaCCandidatePath selects a deliberately narrow set of YAML/JSON paths that
// are plausible Kubernetes or CloudFormation inputs. These are candidates, not
// confirmed inventory: only immutable blob content can prove the document type.
func isIaCCandidatePath(filePath string) bool {
	lower := strings.ToLower(filePath)
	name := path.Base(lower)
	ext := path.Ext(name)
	if ext != ".yaml" && ext != ".yml" && ext != ".json" && ext != ".template" {
		return false
	}
	segments := strings.Split(lower, "/")
	for _, segment := range segments[:len(segments)-1] {
		switch segment {
		case "k8s", "kubernetes", "manifests", "cloudformation", "cfn", "infra", "infrastructure", "deploy", "deployment", "deployments":
			return true
		}
	}
	stem := strings.TrimSuffix(name, ext)
	if stem == "template" || strings.Contains(stem, "cloudformation") || strings.HasPrefix(stem, "cfn-") || strings.HasPrefix(stem, "cfn_") {
		return true
	}
	for _, resource := range kubernetesResourceStems {
		if stem == resource || strings.HasSuffix(stem, "-"+resource) || strings.HasSuffix(stem, "_"+resource) {
			return true
		}
	}
	return false
}

var kubernetesResourceStems = []string{
	"pod", "deployment", "service", "statefulset", "daemonset", "replicaset", "replicationcontroller",
	"ingress", "job", "cronjob", "configmap", "secret", "namespace", "serviceaccount",
	"role", "clusterrole", "rolebinding", "clusterrolebinding", "networkpolicy", "horizontalpodautoscaler",
	"poddisruptionbudget", "persistentvolumeclaim", "persistentvolume",
}

// NormalizeTreeEntries validates GitHub tree metadata and converts it to the
// persisted inventory shape. Only blobs receive blob SHAs or dependency-file
// classifications; trees and submodule commits remain metadata-only entries.
func NormalizeTreeEntries(entries []github.GitTreeEntry) ([]store.RepositoryFileEntry, error) {
	out := make([]store.RepositoryFileEntry, 0, len(entries))
	for i, entry := range entries {
		if err := ValidateRepositoryPath(entry.Path); err != nil {
			return nil, fmt.Errorf("tree entry %d: %w", i, err)
		}
		if entry.Type != "blob" && entry.Type != "tree" && entry.Type != "commit" {
			return nil, fmt.Errorf("tree entry %d path %q has unsupported type %q", i, entry.Path, entry.Type)
		}
		normalized := store.RepositoryFileEntry{
			Path:      entry.Path,
			EntryType: entry.Type,
			Mode:      entry.Mode,
			SizeBytes: entry.Size,
		}
		if entry.Type == "blob" {
			normalized.BlobSHA = entry.SHA
			classification := ClassifyPath(entry.Path)
			normalized.Ecosystem = classification.Ecosystem
			normalized.FileKind = classification.Kind()
			normalized.ConfigType = classification.ConfigType
		} else {
			normalized.FileKind = "other"
		}
		out = append(out, normalized)
	}
	return out, nil
}

// ValidateRepositoryPath rejects absolute, empty, NUL-bearing, and dot-segment repository paths.
func ValidateRepositoryPath(filePath string) error {
	if filePath == "" {
		return fmt.Errorf("repository path is empty")
	}
	if strings.ContainsRune(filePath, '\x00') {
		return fmt.Errorf("repository path %q contains NUL", filePath)
	}
	if strings.HasPrefix(filePath, "/") {
		return fmt.Errorf("repository path %q is absolute", filePath)
	}
	for _, segment := range strings.Split(filePath, "/") {
		if segment == "." || segment == ".." {
			return fmt.Errorf("repository path %q contains unsafe segment %q", filePath, segment)
		}
	}
	return nil
}
