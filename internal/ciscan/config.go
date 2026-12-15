// Package ciscan implements HEXU's self-contained, dependency-free CI/CD
// scanner engine covering lockfile/manifest inventory, live or offline OSV
// vulnerability matching, redacted secret detection, Dockerfile/GitHub Actions/
// Kubernetes misconfiguration rules, OpenVEX filtering, baseline diffs, SARIF
// 2.1.0, CycloneDX/SPDX SBOM rendering, and Markdown step summaries.
package ciscan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/goccy/go-yaml"

	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

// Config declares policy and analyzer settings loaded from .hexu.yml and CLI flags.
type Config struct {
	FailOn      string   `yaml:"fail_on" json:"fail_on,omitempty"`
	ScanTypes   []string `yaml:"scan_types" json:"scan_types,omitempty"`
	IgnorePaths []string `yaml:"ignore_paths" json:"ignore_paths,omitempty"`
	IgnoreRules []string `yaml:"ignore_rules" json:"ignore_rules,omitempty"`
	IgnoreVulns []string `yaml:"ignore_vulns" json:"ignore_vulns,omitempty"`
	OSVURL      string   `yaml:"osv_url" json:"osv_url,omitempty"`
	Offline     bool     `yaml:"offline" json:"offline,omitempty"`
	VEX         string   `yaml:"vex" json:"vex,omitempty"`
	Baseline    string   `yaml:"baseline" json:"baseline,omitempty"`
	Upload      bool     `yaml:"upload" json:"upload,omitempty"`
	Repo        string   `yaml:"repo" json:"repo,omitempty"`
}

// Package captures one discovered dependency ready for SBOM export, OSV lookup,
// and optional HEXU CI ingest.
type Package struct {
	Ecosystem        string   `json:"ecosystem"`
	Name             string   `json:"name"`
	Version          string   `json:"version"`
	PURL             string   `json:"purl"`
	SourcePath       string   `json:"source_path"`
	SourceType       string   `json:"source_type"`
	DependencyGroups []string `json:"dependency_groups,omitempty"`
}

// Finding captures one vulnerability match against a discovered package.
type Finding struct {
	VulnerabilityID string   `json:"vulnerability_id"`
	Aliases         []string `json:"aliases,omitempty"`
	Summary         string   `json:"summary"`
	Severity        string   `json:"severity"`
	SeveritySource  string   `json:"severity_source,omitempty"`
	FixedVersions   []string `json:"fixed_versions,omitempty"`
	// AffectedRanges preserves the OSV range evidence behind RangeEvaluation.
	AffectedRanges     []evidence.AffectedRange `json:"affected_ranges,omitempty"`
	RangeEvaluation    string                   `json:"range_evaluation"`
	PackagePURL        string                   `json:"package_purl"`
	PackageName        string                   `json:"package_name"`
	PackageVersion     string                   `json:"package_version"`
	Ecosystem          string                   `json:"ecosystem"`
	SourcePath         string                   `json:"source_path"`
	Called             *bool                    `json:"called,omitempty"`
	Reachability       string                   `json:"reachability,omitempty"`
	ReachabilitySource string                   `json:"reachability_source,omitempty"`
	Suppressed         bool                     `json:"suppressed,omitempty"`
	SuppressedBy       string                   `json:"suppressed_by,omitempty"`
	Baselined          bool                     `json:"baselined,omitempty"`
}

// Observation captures one non-package finding (secret or misconfiguration).
// RedactedMatch MUST always be "[redacted]" — raw matched values are never stored or returned.
type Observation struct {
	ObservationID string `json:"observation_id"`
	Kind          string `json:"kind"`
	Category      string `json:"category,omitempty"`
	Title         string `json:"title"`
	Severity      string `json:"severity"`
	SourcePath    string `json:"source_path"`
	StartLine     int    `json:"start_line"`
	EndLine       int    `json:"end_line"`
	MatchOffset   int64  `json:"match_offset"`
	RedactedMatch string `json:"redacted_match"`
	Baselined     bool   `json:"baselined,omitempty"`
}

var defaultSkippedDirs = map[string]bool{
	".git":          true,
	".hg":           true,
	".svn":          true,
	".cache":        true,
	"node_modules":  true,
	"vendor":        true,
	"testdata":      true,
	"fixtures":      true,
	"__fixtures__":  true,
	"dist":          true,
	"build":         true,
	"target":        true,
	".next":         true,
	".nuxt":         true,
	".svelte-kit":   true,
	".turbo":        true,
	".venv":         true,
	"venv":          true,
	"__pycache__":   true,
	".pytest_cache": true,
	".ruff_cache":   true,
	".mypy_cache":   true,
	"coverage":      true,
}

// LoadConfig reads .hexu.yml (or explicit configPath) and validates fields fail-closed.
func LoadConfig(root, configPath string) (Config, error) {
	var target string
	explicit := strings.TrimSpace(configPath)
	if explicit != "" {
		if filepath.IsAbs(explicit) {
			target = explicit
		} else {
			target = filepath.Join(root, explicit)
		}
	} else {
		for _, candidate := range []string{".hexu.yml", ".hexu.yaml"} {
			p := filepath.Join(root, candidate)
			if _, err := os.Stat(p); err == nil {
				target = p
				break
			}
		}
	}
	if target == "" {
		return Config{}, nil
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		return Config{}, fmt.Errorf("read config %s: %w", target, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %s: %w", target, err)
	}
	cfg.FailOn = strings.ToLower(strings.TrimSpace(cfg.FailOn))
	if _, ok := ValidFailOn(cfg.FailOn); !ok {
		return Config{}, fmt.Errorf("invalid config fail_on %q (want critical, high, medium, or low)", cfg.FailOn)
	}
	return cfg, nil
}

// ValidFailOn maps fail_on string to numeric rank (0 = disabled).
func ValidFailOn(raw string) (int, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return 0, true
	case "critical":
		return 4, true
	case "high":
		return 3, true
	case "medium":
		return 2, true
	case "low":
		return 1, true
	default:
		return 0, false
	}
}

// SeverityRank converts normalized severity strings to monotonic severity ordering.
func SeverityRank(raw string) int {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM", "MODERATE":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

// NormalizeSeverity canonicalizes severity strings into CRITICAL, HIGH, MEDIUM, LOW, or UNKNOWN.
func NormalizeSeverity(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MEDIUM", "MODERATE":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

func isIgnoredPath(rel string, ignorePatterns []string) bool {
	rel = filepath.ToSlash(strings.TrimPrefix(rel, "./"))
	if rel == "" || rel == "." {
		return false
	}
	parts := strings.Split(rel, "/")
	for _, seg := range parts {
		if defaultSkippedDirs[seg] {
			return true
		}
	}
	for _, rawPat := range ignorePatterns {
		pat := filepath.ToSlash(strings.TrimSpace(strings.TrimPrefix(rawPat, "./")))
		if pat == "" {
			continue
		}
		trimmedDoubleStar := strings.TrimPrefix(pat, "**/")
		patClean := strings.TrimSuffix(trimmedDoubleStar, "/**")
		patClean = strings.TrimSuffix(patClean, "/")
		if rel == patClean || strings.HasPrefix(rel, patClean+"/") || strings.Contains("/"+rel+"/", "/"+patClean+"/") {
			return true
		}
		if matched, err := filepath.Match(pat, rel); err == nil && matched {
			return true
		}
		if matched, err := filepath.Match(trimmedDoubleStar, filepath.Base(rel)); err == nil && matched {
			return true
		}
		if matched, err := filepath.Match(trimmedDoubleStar, rel); err == nil && matched {
			return true
		}
	}
	return false
}

func containsRule(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), target) {
			return true
		}
	}
	return false
}
