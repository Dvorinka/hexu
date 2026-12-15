package deps

import (
	"fmt"
	"regexp"
	"strings"
)

// EcosystemDocker is the Package URL type for container images.
const EcosystemDocker = "docker"

var (
	dockerFromRegex = regexp.MustCompile(`(?i)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?`)
	composeImageRe  = regexp.MustCompile(`^\s*image:\s*["']?([^\s"'#]+)["']?\s*(?:#.*)?$`)
	dockerDigestRe  = regexp.MustCompile(`^sha256:[0-9a-fA-F]{64}$`)
	dockerTagRe     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}$`)
	dockerNameSegRe = regexp.MustCompile(`^[a-z0-9]+(?:[._\-][a-z0-9]+)*$`)
)

// IsDockerfileFile reports whether a path names a Dockerfile/Containerfile.
func IsDockerfileFile(filePath string) bool {
	base := strings.ToLower(filePath)
	if idx := strings.LastIndex(base, "/"); idx >= 0 {
		base = base[idx+1:]
	}
	return base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile") ||
		base == "containerfile" || strings.HasPrefix(base, "containerfile.") || strings.HasSuffix(base, ".containerfile")
}

// IsDockerComposeFile reports whether a path names a Compose document.
func IsDockerComposeFile(filePath string) bool {
	base := strings.ToLower(filePath)
	if idx := strings.LastIndex(base, "/"); idx >= 0 {
		base = base[idx+1:]
	}
	return base == "compose.yml" || base == "compose.yaml" ||
		(strings.HasPrefix(base, "docker-compose") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")))
}

type containerImageRef struct {
	namespace string
	name      string
	tag       string
	digest    string
	raw       string
}

// parseContainerImage splits an OCI/Docker image reference into namespace,
// name, tag, and digest without contacting a registry.
func parseContainerImage(raw string) (containerImageRef, bool) {
	raw = strings.TrimSpace(strings.Trim(raw, `"'`))
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") || strings.Contains(raw, "$") {
		return containerImageRef{}, false
	}
	ref := containerImageRef{raw: raw}
	rest := raw
	if namePart, digest, ok := strings.Cut(rest, "@"); ok {
		if !dockerDigestRe.MatchString(digest) {
			return containerImageRef{}, false
		}
		ref.digest = digest
		rest = namePart
	}
	// A tag is a colon in the final path segment (before any digest).
	if lastSlash := strings.LastIndex(rest, "/"); lastSlash >= 0 {
		if colon := strings.Index(rest[lastSlash:], ":"); colon >= 0 {
			tag := rest[lastSlash+colon+1:]
			if !dockerTagRe.MatchString(tag) {
				return containerImageRef{}, false
			}
			ref.tag = tag
			rest = rest[:lastSlash+colon]
		}
	} else if colon := strings.Index(rest, ":"); colon >= 0 {
		tag := rest[colon+1:]
		if !dockerTagRe.MatchString(tag) {
			return containerImageRef{}, false
		}
		ref.tag = tag
		rest = rest[:colon]
	}
	segments := strings.Split(strings.Trim(rest, "/"), "/")
	if len(segments) == 0 || segments[len(segments)-1] == "" {
		return containerImageRef{}, false
	}
	for _, seg := range segments {
		if !dockerNameSegRe.MatchString(seg) && !strings.Contains(seg, ".") {
			return containerImageRef{}, false
		}
	}
	ref.name = segments[len(segments)-1]
	if len(segments) > 1 {
		ref.namespace = strings.Join(segments[:len(segments)-1], "/")
	}
	return ref, true
}

func containerDependency(ref containerImageRef, locator string, warnings *[]string, evidence map[string]string) ParsedDependency {
	version := ref.tag
	if ref.digest != "" {
		version = ref.digest
	}
	if ref.digest == "" && ref.tag == "" {
		addWarning(warnings, "container image %q has no tag or digest pin", ref.raw)
	} else if ref.digest == "" && strings.EqualFold(ref.tag, "latest") {
		addWarning(warnings, "container image %q uses the floating latest tag", ref.raw)
	}
	if evidence == nil {
		evidence = stringMap("format", "container-image")
	}
	if ref.tag != "" {
		evidence["tag"] = ref.tag
	}
	if ref.digest != "" {
		evidence["digest"] = ref.digest
	}
	integrity := ref.digest
	return ParsedDependency{
		Ecosystem:       EcosystemDocker,
		Namespace:       ref.namespace,
		Name:            ref.name,
		Version:         version,
		ResolvedVersion: version,
		Requirement:     ref.tag,
		Relationship:    RelationshipDirect,
		Scope:           ScopeRuntime,
		Integrity:       integrity,
		Locator:         locator,
		Depth:           intPointer(0),
		Evidence:        evidence,
	}
}

// parseDockerfile extracts FROM image references, skipping scratch and
// earlier build-stage aliases.
func parseDockerfile(content []byte) (Result, error) {
	result := Result{Supported: true}
	stages := map[string]bool{}
	seenLocators := map[string]int{}
	for i, rawLine := range strings.Split(string(content), "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		m := dockerFromRegex.FindStringSubmatch(line)
		if len(m) == 0 {
			continue
		}
		image := m[1]
		alias := ""
		if len(m) > 2 {
			alias = m[2]
		}
		lower := strings.ToLower(image)
		if lower == "scratch" || stages[lower] {
			if alias != "" {
				stages[strings.ToLower(alias)] = true
			}
			continue
		}
		if strings.Contains(image, "$") {
			addWarning(&result.Warnings, "skipped Dockerfile base image %q because it uses a build argument on line %d", image, i+1)
			if alias != "" {
				stages[strings.ToLower(alias)] = true
			}
			continue
		}
		ref, ok := parseContainerImage(image)
		if !ok {
			addWarning(&result.Warnings, "skipped unparsable Dockerfile base image %q on line %d", image, i+1)
			if alias != "" {
				stages[strings.ToLower(alias)] = true
			}
			continue
		}
		locator := fmt.Sprintf("from:%s:%d", ref.raw, i+1)
		seenLocators[locator]++
		result.Dependencies = append(result.Dependencies, containerDependency(ref, locator, &result.Warnings, stringMap("format", "dockerfile", "line", fmt.Sprint(i+1))))
		if alias != "" {
			stages[strings.ToLower(alias)] = true
		}
	}
	return result, nil
}

// parseDockerCompose extracts `image:` values from Compose YAML documents.
func parseDockerCompose(content []byte) (Result, error) {
	result := Result{Supported: true}
	for i, rawLine := range strings.Split(string(content), "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		m := composeImageRe.FindStringSubmatch(line)
		if len(m) != 2 {
			continue
		}
		image := m[1]
		if strings.Contains(image, "$") {
			addWarning(&result.Warnings, "skipped compose image %q because it uses variable interpolation on line %d", image, i+1)
			continue
		}
		ref, ok := parseContainerImage(image)
		if !ok {
			addWarning(&result.Warnings, "skipped unparsable compose image %q on line %d", image, i+1)
			continue
		}
		locator := fmt.Sprintf("image:%s:%d", ref.raw, i+1)
		result.Dependencies = append(result.Dependencies, containerDependency(ref, locator, &result.Warnings, stringMap("format", "docker-compose", "line", fmt.Sprint(i+1))))
	}
	return result, nil
}
