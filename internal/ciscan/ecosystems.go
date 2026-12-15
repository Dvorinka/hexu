package ciscan

import (
	"path"
	"strings"
)

// EcosystemFromPURL extracts the Package URL type from a canonical PURL.
// It returns "" for malformed or non-PURL input.
func EcosystemFromPURL(purl string) string {
	s := strings.TrimSpace(purl)
	if !strings.HasPrefix(strings.ToLower(s), "pkg:") {
		return ""
	}
	rest := s[4:]
	idx := strings.Index(rest, "/")
	if idx <= 0 {
		return ""
	}
	return strings.ToLower(rest[:idx])
}

// NormalizeEcosystemName canonicalizes an ecosystem name (or PURL) to the
// internal Package URL type vocabulary used across HEXU evidence.
func NormalizeEcosystemName(ecosystemOrPURL string) string {
	s := strings.TrimSpace(ecosystemOrPURL)
	if strings.HasPrefix(strings.ToLower(s), "pkg:") {
		if fromPURL := EcosystemFromPURL(s); fromPURL != "" {
			s = fromPURL
		}
	}
	switch strings.ToLower(s) {
	case "go", "golang":
		return "golang"
	case "crates.io", "cargo", "rust":
		return "cargo"
	case "rubygems", "gem", "ruby":
		return "gem"
	case "packagist", "composer", "php":
		return "composer"
	case "nuget", ".net", "dotnet":
		return "nuget"
	case "pub", "pub.dev", "dart", "flutter":
		return "pub"
	case "githubactions", "github actions", "github-actions", "gha":
		return "githubactions"
	case "terraform", "tf":
		return "terraform"
	case "docker", "oci", "container":
		return "docker"
	case "pypi", "python":
		return "pypi"
	case "maven", "java":
		return "maven"
	case "npm", "javascript", "js":
		return "npm"
	default:
		return strings.ToLower(s)
	}
}

// OSVEcosystemName maps an internal ecosystem (or PURL) to the ecosystem
// name used by OSV records. Ecosystems OSV does not index still map to a
// display name so query construction stays honest and deterministic.
func OSVEcosystemName(ecosystemOrPURL string) string {
	switch NormalizeEcosystemName(ecosystemOrPURL) {
	case "githubactions":
		return "GitHub Actions"
	case "nuget":
		return "NuGet"
	case "pub":
		return "Pub"
	case "terraform":
		return "Terraform"
	case "docker":
		return "Docker"
	case "golang":
		return "Go"
	case "cargo":
		return "crates.io"
	case "gem":
		return "RubyGems"
	case "composer":
		return "Packagist"
	case "pypi":
		return "PyPI"
	case "maven":
		return "Maven"
	case "npm":
		return "npm"
	default:
		s := strings.TrimSpace(ecosystemOrPURL)
		if eco := EcosystemFromPURL(s); eco != "" {
			s = eco
		}
		return s
	}
}

// EcosystemDisplayName is the human-readable ecosystem label.
func EcosystemDisplayName(ecosystemOrPURL string) string {
	return OSVEcosystemName(ecosystemOrPURL)
}

// OSVEcosystemSupported reports whether OSV indexes advisories for the
// ecosystem. Container images, Terraform providers, and Pub packages are
// discovered and emitted in SBOMs but are not queried as OSV ecosystems.
func OSVEcosystemSupported(ecosystemOrPURL string) bool {
	switch NormalizeEcosystemName(ecosystemOrPURL) {
	case "terraform", "docker", "pub":
		return false
	default:
		return true
	}
}

// classifyDependencyPath classifies a repository-relative path as a
// dependency input for the CLI scanner, returning its source type.
// Path-aware rules (workflows, Dockerfiles, Compose, project files) live
// here so the single directory walk stays free of filename switches.
func classifyDependencyPath(rel string) (string, bool) {
	lower := strings.ToLower(strings.ReplaceAll(rel, "\\", "/"))
	base := path.Base(lower)
	if sourceType, ok := supportedDependencyFile(base); ok {
		return sourceType, true
	}
	switch {
	case base == ".terraform.lock.hcl":
		return "terraform-lock", true
	case isGitHubActionsRelPath(lower):
		return "github-actions", true
	case isDockerComposeRelPath(base):
		return "docker-compose", true
	case isDockerfileRelPath(base):
		return "dockerfile", true
	case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
		return "manifest", true
	case strings.HasSuffix(base, ".csproj") || strings.HasSuffix(base, ".fsproj") ||
		strings.HasSuffix(base, ".vbproj") || strings.HasSuffix(base, ".nuspec"):
		return "manifest", true
	}
	return "", false
}

func isGitHubActionsRelPath(lower string) bool {
	base := path.Base(lower)
	if base == "action.yml" || base == "action.yaml" {
		return true
	}
	if strings.Contains(lower, "/.github/workflows/") || strings.HasPrefix(lower, ".github/workflows/") {
		return strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")
	}
	return false
}

func isDockerComposeRelPath(base string) bool {
	return base == "compose.yml" || base == "compose.yaml" ||
		(strings.HasPrefix(base, "docker-compose") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")))
}

func isDockerfileRelPath(base string) bool {
	return base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile") ||
		base == "containerfile" || strings.HasPrefix(base, "containerfile.") || strings.HasSuffix(base, ".containerfile")
}
