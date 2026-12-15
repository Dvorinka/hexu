package deps

import (
	"fmt"
	"regexp"
	"strings"
)

// GitHub Actions ecosystem name used in Package URLs.
const EcosystemGitHubActions = "githubactions"

var (
	ghaUsesRegex  = regexp.MustCompile(`^\s*-?\s*uses:\s*["']?([^\s"'#]+)["']?`)
	ghaSHA40Regex = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

// IsGitHubActionsFile reports whether a path is a workflow or action file.
func IsGitHubActionsFile(filePath string) bool {
	lower := strings.ToLower(strings.ReplaceAll(filePath, "\\", "/"))
	base := lower
	if idx := strings.LastIndex(lower, "/"); idx >= 0 {
		base = lower[idx+1:]
	}
	if base == "action.yml" || base == "action.yaml" {
		return true
	}
	if strings.Contains(lower, "/.github/workflows/") || strings.HasPrefix(lower, ".github/workflows/") {
		return strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")
	}
	return false
}

// parseGitHubActions extracts `uses:` action references from workflow and
// composite-action YAML. It never executes workflows; non-SHA refs are
// recorded honestly with a warning because tags and branches are mutable.
func parseGitHubActions(content []byte) (Result, error) {
	result := Result{Supported: true}
	seen := map[string]int{}
	for i, rawLine := range strings.Split(string(content), "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		m := ghaUsesRegex.FindStringSubmatch(line)
		if len(m) != 2 {
			continue
		}
		target := strings.TrimSpace(m[1])
		if target == "" || strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../") ||
			strings.HasPrefix(strings.ToLower(target), "docker://") || strings.Contains(target, "${{") {
			continue
		}
		refPath, ref, ok := strings.Cut(target, "@")
		if !ok || strings.TrimSpace(ref) == "" {
			addWarning(&result.Warnings, "skipped GitHub Actions reference %q without a ref on line %d", target, i+1)
			continue
		}
		segments := strings.Split(strings.Trim(refPath, "/"), "/")
		if len(segments) < 2 || segments[0] == "" || segments[1] == "" {
			addWarning(&result.Warnings, "skipped GitHub Actions reference %q without owner/repo identity on line %d", target, i+1)
			continue
		}
		owner := strings.ToLower(segments[0])
		repo := strings.ToLower(segments[1])
		namespaceParts := []string{owner, repo}
		namespaceParts = append(namespaceParts, segments[2:]...)
		name := namespaceParts[len(namespaceParts)-1]
		namespace := strings.Join(namespaceParts[:len(namespaceParts)-1], "/")
		ref = strings.TrimSpace(ref)
		if !ghaSHA40Regex.MatchString(ref) {
			addWarning(&result.Warnings, "GitHub Actions reference %s@%s on line %d is not pinned to a 40-character commit SHA", owner+"/"+repo, ref, i+1)
		}
		locator := fmt.Sprintf("uses:%s@%s:%d", strings.Join(namespaceParts, "/"), ref, i+1)
		seen[locator]++
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       EcosystemGitHubActions,
			Namespace:       namespace,
			Name:            name,
			Version:         ref,
			ResolvedVersion: ref,
			Requirement:     ref,
			Relationship:    RelationshipDirect,
			Scope:           ScopeRuntime,
			Locator:         locator,
			Depth:           intPointer(0),
			Evidence:        stringMap("format", "github-actions", "action", strings.Join(namespaceParts, "/"), "ref", ref),
		})
	}
	if len(result.Dependencies) == 0 {
		// An empty workflow is still a supported parse; callers keep the
		// manifest evidence without inventing packages.
		addWarning(&result.Warnings, "GitHub Actions file contains no external uses: references")
	}
	return result, nil
}
