package ciscan

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	ghaUsesPattern       = regexp.MustCompile(`^\s*-?\s*uses:\s*([^\s#]+)`)
	ghaSHA40Pattern      = regexp.MustCompile(`@[0-9a-fA-F]{40}$`)
	ghaDangerousExpr     = regexp.MustCompile(`\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|head_commit)\.(?:title|body|head\.ref|head\.label|message)`)
	dockerPipeShellRegex = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|]*\|\s*(?:sh|bash|zsh)\b`)
	dockerSecretEnvRegex = regexp.MustCompile(`(?i)^(?:ENV|ARG)\s+([A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|PRIVATE_KEY|API_KEY)[A-Z0-9_]*)\s*(?:=|\s+)\s*(\S+)`)
	k8sPrivilegedRegex   = regexp.MustCompile(`^\s*privileged:\s*true\b`)
	k8sHostNetRegex      = regexp.MustCompile(`^\s*(?:hostNetwork|hostPID|hostIPC):\s*true\b`)
	k8sAllowPrivEscRegex = regexp.MustCompile(`^\s*allowPrivilegeEscalation:\s*true\b`)
	k8sRunAsRootRegex    = regexp.MustCompile(`^\s*(?:runAsNonRoot:\s*false|runAsUser:\s*0)\b`)
)

// ScanMisconfigs inspects Dockerfiles, GitHub Actions workflows, and Kubernetes
// YAML manifests for common high-impact misconfigurations.
func ScanMisconfigs(root string, cfg Config) ([]Observation, []string, error) {
	var obs []Observation
	var warnings []string

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			warnings = append(warnings, walkErr.Error())
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			if isIgnoredPath(rel, cfg.IgnorePaths) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || isIgnoredPath(rel, cfg.IgnorePaths) {
			return nil
		}

		info, err := d.Info()
		if err != nil || info.Size() <= 0 || info.Size() > maxSecretFileBytes {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil || bytes.IndexByte(raw, 0) >= 0 {
			return nil
		}

		base := d.Name()
		lowerBase := strings.ToLower(base)
		content := string(raw)

		switch {
		case base == "Dockerfile" || strings.HasPrefix(lowerBase, "dockerfile.") || strings.HasSuffix(lowerBase, ".dockerfile"):
			obs = append(obs, scanDockerfile(rel, content, cfg)...)
		case strings.HasPrefix(rel, ".github/workflows/") && (strings.HasSuffix(lowerBase, ".yml") || strings.HasSuffix(lowerBase, ".yaml")):
			obs = append(obs, scanGitHubWorkflow(rel, content, cfg)...)
		case (strings.HasSuffix(lowerBase, ".yml") || strings.HasSuffix(lowerBase, ".yaml")) && isKubernetesYAML(content):
			obs = append(obs, scanKubernetesYAML(rel, content, cfg)...)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	sortObservations(obs)
	return obs, warnings, nil
}

func appendMisconfig(obs *[]Observation, cfg Config, ruleID, cat, title, sev, rel string, lineNo int) {
	if containsRule(cfg.IgnoreRules, ruleID) {
		return
	}
	*obs = append(*obs, Observation{
		ObservationID: ruleID,
		Kind:          "misconfiguration",
		Category:      cat,
		Title:         title,
		Severity:      sev,
		SourcePath:    rel,
		StartLine:     lineNo,
		EndLine:       lineNo,
		RedactedMatch: "[redacted]",
	})
}

func scanDockerfile(rel, content string, cfg Config) []Observation {
	var obs []Observation
	lines := strings.Split(content, "\n")
	stages := map[string]bool{}
	hasNonRootUser := false
	explicitRootLine := 0
	fromLine := 0

	for idx, rawLine := range lines {
		lineNo := idx + 1
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.Contains(line, "hexu:ignore") {
			continue
		}
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "FROM "):
			fromLine = lineNo
			hasNonRootUser = false
			explicitRootLine = 0
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				imgIdx := 1
				if strings.HasPrefix(fields[1], "--") && len(fields) >= 3 {
					imgIdx = 2
				}
				img := fields[imgIdx]
				for i := imgIdx + 1; i+1 < len(fields); i++ {
					if strings.EqualFold(fields[i], "AS") {
						stages[strings.ToLower(fields[i+1])] = true
					}
				}
				lowerImg := strings.ToLower(img)
				if lowerImg != "scratch" && !stages[lowerImg] && !strings.HasPrefix(img, "$") {
					if strings.HasSuffix(lowerImg, ":nonroot") || strings.Contains(lowerImg, "-nonroot") || strings.HasSuffix(lowerImg, "/nonroot") {
						hasNonRootUser = true
					}
					if strings.HasSuffix(lowerImg, ":latest") || (!strings.Contains(img, ":") && !strings.Contains(img, "@sha256:")) {
						appendMisconfig(&obs, cfg, "HEXU-DOCK-001", "dockerfile", fmt.Sprintf("Dockerfile base image %s lacks an immutable tag or digest pin", img), "MEDIUM", rel, lineNo)
					}
				}
			}
		case strings.HasPrefix(upper, "USER "):
			userVal := strings.ToLower(strings.TrimSpace(line[5:]))
			if userVal == "root" || userVal == "0" || strings.HasPrefix(userVal, "0:") {
				hasNonRootUser = false
				explicitRootLine = lineNo
			} else {
				hasNonRootUser = true
				explicitRootLine = 0
			}
		case strings.HasPrefix(upper, "RUN ") && dockerPipeShellRegex.MatchString(line):
			appendMisconfig(&obs, cfg, "HEXU-DOCK-003", "dockerfile", "Dockerfile pipes remote download directly into a shell", "HIGH", rel, lineNo)
		case strings.HasPrefix(upper, "ADD ") && (strings.Contains(strings.ToLower(line), "http://") || strings.Contains(strings.ToLower(line), "https://")):
			appendMisconfig(&obs, cfg, "HEXU-DOCK-004", "dockerfile", "Dockerfile ADD fetches remote URL instead of verified COPY", "MEDIUM", rel, lineNo)
		case dockerSecretEnvRegex.MatchString(line):
			appendMisconfig(&obs, cfg, "HEXU-DOCK-005", "dockerfile", "Dockerfile defines hardcoded credential-like ENV/ARG default", "HIGH", rel, lineNo)
		}
	}

	if explicitRootLine > 0 {
		appendMisconfig(&obs, cfg, "HEXU-DOCK-002", "dockerfile", "Dockerfile final stage runs container as root user", "MEDIUM", rel, explicitRootLine)
	} else if fromLine > 0 && !hasNonRootUser {
		appendMisconfig(&obs, cfg, "HEXU-DOCK-002", "dockerfile", "Dockerfile final stage omits non-root USER instruction", "MEDIUM", rel, fromLine)
	}
	return obs
}

func scanGitHubWorkflow(rel, content string, cfg Config) []Observation {
	var obs []Observation
	lines := strings.Split(content, "\n")
	hasPullRequestTarget := strings.Contains(content, "pull_request_target")

	for idx, rawLine := range lines {
		lineNo := idx + 1
		if strings.Contains(rawLine, "hexu:ignore") {
			continue
		}
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(trimmed, "permissions:") && strings.Contains(trimmed, "write-all") {
			appendMisconfig(&obs, cfg, "HEXU-GHA-001", "github-actions", "GitHub Actions workflow requests write-all permissions", "HIGH", rel, lineNo)
		}
		if m := ghaUsesPattern.FindStringSubmatch(rawLine); len(m) == 2 {
			target := strings.Trim(m[1], `"'`)
			if strings.Contains(target, "@") && !strings.HasPrefix(target, "./") && !strings.HasPrefix(target, "docker://") {
				if !ghaSHA40Pattern.MatchString(target) {
					lowerTarget := strings.ToLower(target)
					if strings.HasPrefix(lowerTarget, "actions/") || strings.HasPrefix(lowerTarget, "github/") {
						appendMisconfig(&obs, cfg, "HEXU-GHA-005", "github-actions", fmt.Sprintf("Official GitHub Action %s is not pinned to a 40-char commit SHA", target), "LOW", rel, lineNo)
					} else {
						appendMisconfig(&obs, cfg, "HEXU-GHA-002", "github-actions", fmt.Sprintf("Third-party GitHub Action %s is not pinned to a 40-char commit SHA", target), "MEDIUM", rel, lineNo)
					}
				}
			}
		}
		if hasPullRequestTarget && strings.Contains(trimmed, "github.event.pull_request.head") {
			appendMisconfig(&obs, cfg, "HEXU-GHA-003", "github-actions", "pull_request_target workflow references untrusted PR head ref", "CRITICAL", rel, lineNo)
		}
		if ghaDangerousExpr.MatchString(rawLine) {
			appendMisconfig(&obs, cfg, "HEXU-GHA-004", "github-actions", "Workflow interpolates untrusted github.event input in shell script", "HIGH", rel, lineNo)
		}
	}
	return obs
}

func isKubernetesYAML(content string) bool {
	return strings.Contains(content, "apiVersion:") && strings.Contains(content, "kind:")
}

func scanKubernetesYAML(rel, content string, cfg Config) []Observation {
	var obs []Observation
	lines := strings.Split(content, "\n")
	for idx, rawLine := range lines {
		lineNo := idx + 1
		if strings.Contains(rawLine, "hexu:ignore") {
			continue
		}
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		switch {
		case k8sPrivilegedRegex.MatchString(rawLine):
			appendMisconfig(&obs, cfg, "HEXU-K8S-001", "kubernetes", "Kubernetes container runs in privileged mode", "CRITICAL", rel, lineNo)
		case k8sHostNetRegex.MatchString(rawLine):
			appendMisconfig(&obs, cfg, "HEXU-K8S-002", "kubernetes", "Kubernetes workload shares host network, PID, or IPC namespace", "HIGH", rel, lineNo)
		case k8sAllowPrivEscRegex.MatchString(rawLine):
			appendMisconfig(&obs, cfg, "HEXU-K8S-003", "kubernetes", "Kubernetes container allows privilege escalation", "HIGH", rel, lineNo)
		case k8sRunAsRootRegex.MatchString(rawLine):
			appendMisconfig(&obs, cfg, "HEXU-K8S-004", "kubernetes", "Kubernetes container permits running as UID 0 / root", "MEDIUM", rel, lineNo)
		}
	}
	return obs
}
