// Package osvscanner implements the worker-side OSV-Scanner adapter boundary.
// It plans commands and normalizes output; it does not execute scanner binaries.
package osvscanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strings"

	"github.com/dvorinka/torq/internal/scancontract"
)

const NormalizedSchema = "torq.scan.normalized.v1"

// DefaultConfigSHA256 is the explicit initial engine-configuration contract:
// sha256 of canonical `{}`, meaning no explicit OSV config file for the exact
// verified engine version. Arbitrary config content is not yet materialized.
// PinnedVersion is the only OSV-Scanner version the worker accepts. It must
// match scripts/ensure-osv-scanner.
const PinnedVersion = "2.3.1"

const DefaultConfigSHA256 = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"

// SourceCommand plans an OSV-Scanner v2 source scan. The caller owns sandboxed
// execution and must treat sourceDir as disposable scanner input.
func SourceCommand(work scancontract.WorkEnvelope, sourceDir, rawOutputPath string) ([]string, error) {
	if err := work.Validate(); err != nil {
		return nil, fmt.Errorf("invalid work envelope: %w", err)
	}
	if work.ScanType != scancontract.ScanDependencyVulnerabilities {
		return nil, fmt.Errorf("osv-scanner adapter does not implement scan type %q", work.ScanType)
	}
	if work.Engine.Name != "osv-scanner" {
		return nil, fmt.Errorf("engine %q is not osv-scanner", work.Engine.Name)
	}
	if work.Target.Kind != scancontract.TargetRepositorySnapshot {
		return nil, fmt.Errorf("osv-scanner source adapter requires repository-snapshot target")
	}
	if work.Isolation.NetworkPolicy != "controlled-egress" || !contains(work.Isolation.AllowedEgress, "api.osv.dev") {
		return nil, fmt.Errorf("osv-scanner dependency scans require controlled egress to api.osv.dev")
	}
	if strings.TrimSpace(sourceDir) == "" || strings.Contains(sourceDir, "\x00") || strings.TrimSpace(rawOutputPath) == "" || strings.Contains(rawOutputPath, "\x00") {
		return nil, fmt.Errorf("source and output paths must be non-empty NUL-free paths")
	}
	return []string{"osv-scanner", "scan", "source", "--format", "json", "--output", rawOutputPath, "--no-ignore", "--no-resolve", "--all-packages", "-r", sourceDir}, nil
}

type rawOutput struct {
	Results []struct {
		Source struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"source"`
		Packages []struct {
			Package struct {
				Name      string `json:"name"`
				Version   string `json:"version"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			DepGroups       []string `json:"dependency_groups"`
			Vulnerabilities []struct {
				ID               string   `json:"id"`
				Aliases          []string `json:"aliases"`
				Summary          string   `json:"summary"`
				Modified         string   `json:"modified"`
				Published        string   `json:"published"`
				DatabaseSpecific struct {
					Severity string `json:"severity"`
				} `json:"database_specific"`
				Severity []struct {
					Type  string `json:"type"`
					Score string `json:"score"`
				} `json:"severity"`
				Affected []struct {
					Package struct {
						Name      string `json:"name"`
						Ecosystem string `json:"ecosystem"`
					} `json:"package"`
					Ranges []struct {
						Events []struct {
							Fixed string `json:"fixed"`
						} `json:"events"`
					} `json:"ranges"`
				} `json:"affected"`
			} `json:"vulnerabilities"`
			Groups []struct {
				IDs                  []string `json:"ids"`
				ExperimentalAnalysis map[string]struct {
					Called bool `json:"called"`
				} `json:"experimentalAnalysis"`
			} `json:"groups"`
		} `json:"packages"`
	} `json:"results"`
}

// NormalizedOutput is the adapter-owned stable schema consumed by TORQ. It is
// deliberately smaller than raw OSV output; raw output remains immutable evidence.
type NormalizedOutput struct {
	Schema    string              `json:"schema"`
	ScanType  string              `json:"scan_type"`
	Packages  []NormalizedPackage `json:"packages"`
	Findings  []NormalizedFinding `json:"findings"`
	Warnings  []string            `json:"warnings,omitempty"`
	Truncated bool                `json:"truncated"`
}

type NormalizedPackage struct {
	Ecosystem        string   `json:"ecosystem"`
	Name             string   `json:"name"`
	Version          string   `json:"version"`
	PURL             string   `json:"purl"`
	SourcePath       string   `json:"source_path"`
	SourceType       string   `json:"source_type"`
	DependencyGroups []string `json:"dependency_groups,omitempty"`
}

type NormalizedFinding struct {
	ID             string   `json:"id"`
	Aliases        []string `json:"aliases,omitempty"`
	Summary        string   `json:"summary"`
	Severity       string   `json:"severity,omitempty"`
	Published      string   `json:"published,omitempty"`
	Modified       string   `json:"modified,omitempty"`
	FixedVersions  []string `json:"fixed_versions,omitempty"`
	GroupIDs       []string `json:"group_ids,omitempty"`
	Called         *bool    `json:"called,omitempty"`
	PackagePURL    string   `json:"package_purl"`
	PackageName    string   `json:"package_name"`
	PackageVersion string   `json:"package_version"`
	Ecosystem      string   `json:"ecosystem"`
	SourcePath     string   `json:"source_path"`
}

// Normalize converts OSV-Scanner JSON into deterministic TORQ evidence. It
// deduplicates repeated package/vulnerability rows and never invents fields absent
// from scanner output.
func Normalize(raw []byte) (NormalizedOutput, scancontract.ScanSummary, error) {
	return NormalizeWithSourceRoot(raw, "")
}

// NormalizeWithSourceRoot converts workspace-local scanner paths into stable
// repository-relative normalized evidence. Raw output remains untouched and
// immutable; only normalized indexing paths are rewritten.
func NormalizeWithSourceRoot(raw []byte, sourceRoot string) (NormalizedOutput, scancontract.ScanSummary, error) {
	var decoded rawOutput
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&decoded); err != nil {
		return NormalizedOutput{}, scancontract.ScanSummary{}, fmt.Errorf("decode osv-scanner json: %w", err)
	}
	out := NormalizedOutput{
		Schema: NormalizedSchema, ScanType: string(scancontract.ScanDependencyVulnerabilities),
		Packages: []NormalizedPackage{}, Findings: []NormalizedFinding{}, Warnings: []string{},
	}
	packageSeen := map[string]NormalizedPackage{}
	findingSeen := map[string]NormalizedFinding{}
	for _, source := range decoded.Results {
		stablePath := stableSourcePath(source.Source.Path, sourceRoot)
		for _, pkg := range source.Packages {
			if pkg.Package.Name == "" || pkg.Package.Version == "" || pkg.Package.Ecosystem == "" {
				out.Warnings = append(out.Warnings, "osv-scanner row omitted package identity")
				continue
			}
			purl := packageURL(pkg.Package.Ecosystem, pkg.Package.Name, pkg.Package.Version)
			np := NormalizedPackage{
				Ecosystem: pkg.Package.Ecosystem, Name: pkg.Package.Name, Version: pkg.Package.Version,
				PURL: purl, SourcePath: stablePath, SourceType: source.Source.Type,
				DependencyGroups: append([]string(nil), pkg.DepGroups...),
			}
			packageSeen[purl+"|"+stablePath] = np
			for _, vulnerability := range pkg.Vulnerabilities {
				if vulnerability.ID == "" {
					out.Warnings = append(out.Warnings, "osv-scanner row omitted vulnerability id")
					continue
				}
				finding := NormalizedFinding{
					ID: vulnerability.ID, Aliases: cleanStrings(vulnerability.Aliases), Summary: vulnerability.Summary,
					Published: vulnerability.Published, Modified: vulnerability.Modified,
					PackagePURL: purl, PackageName: pkg.Package.Name, PackageVersion: pkg.Package.Version,
					Ecosystem: pkg.Package.Ecosystem, SourcePath: stablePath,
				}
				if vulnerability.DatabaseSpecific.Severity != "" {
					finding.Severity = vulnerability.DatabaseSpecific.Severity
				} else if len(vulnerability.Severity) > 0 {
					finding.Severity = vulnerability.Severity[0].Type + ":" + vulnerability.Severity[0].Score
				}
				fixed := map[string]bool{}
				for _, affected := range vulnerability.Affected {
					if affected.Package.Name != pkg.Package.Name || !strings.EqualFold(affected.Package.Ecosystem, pkg.Package.Ecosystem) {
						continue
					}
					for _, r := range affected.Ranges {
						for _, event := range r.Events {
							if event.Fixed != "" {
								fixed[event.Fixed] = true
							}
						}
					}
				}
				for version := range fixed {
					finding.FixedVersions = append(finding.FixedVersions, version)
				}
				sort.Strings(finding.FixedVersions)
				for _, group := range pkg.Groups {
					if contains(group.IDs, vulnerability.ID) {
						finding.GroupIDs = append([]string(nil), group.IDs...)
						for _, id := range group.IDs {
							if analysis, ok := group.ExperimentalAnalysis[id]; ok && id == vulnerability.ID {
								called := analysis.Called
								finding.Called = &called
							}
						}
						break
					}
				}
				// The key includes the source path so the same vulnerable package@version
				// in two manifests keeps one finding per source instead of losing evidence.
				key := purl + "|" + vulnerability.ID + "|" + stablePath
				if existing, ok := findingSeen[key]; ok {
					finding = mergeFinding(existing, finding)
				}
				findingSeen[key] = finding
			}
		}
	}
	for _, pkg := range packageSeen {
		out.Packages = append(out.Packages, pkg)
	}
	for _, finding := range findingSeen {
		out.Findings = append(out.Findings, finding)
	}
	sort.Slice(out.Packages, func(i, j int) bool {
		return out.Packages[i].PURL+out.Packages[i].SourcePath < out.Packages[j].PURL+out.Packages[j].SourcePath
	})
	sort.Slice(out.Findings, func(i, j int) bool {
		return out.Findings[i].PackagePURL+"|"+out.Findings[i].ID+"|"+out.Findings[i].SourcePath < out.Findings[j].PackagePURL+"|"+out.Findings[j].ID+"|"+out.Findings[j].SourcePath
	})
	out.Warnings = cleanStrings(out.Warnings)
	summaryWarnings := append([]string(nil), out.Warnings...)
	truncated := false
	if len(summaryWarnings) > 32 {
		summaryWarnings = summaryWarnings[:32]
		truncated = true
	}
	summary := scancontract.ScanSummary{PackageCount: len(out.Packages), FindingCount: len(out.Findings), WarningCount: len(out.Warnings), Truncated: truncated, Warnings: summaryWarnings}
	return out, summary, nil
}

func stableSourcePath(path, sourceRoot string) string {
	if sourceRoot == "" || path == "" {
		return path
	}
	if !filepath.IsAbs(sourceRoot) {
		if absolute, err := filepath.Abs(sourceRoot); err == nil {
			sourceRoot = absolute
		}
	}
	relative, err := filepath.Rel(filepath.Clean(sourceRoot), filepath.Clean(path))
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return path
	}
	return filepath.ToSlash(relative)
}

// mergeFinding combines duplicate scanner rows without discarding whichever row
// carries richer evidence. Scalar fields prefer non-empty values; lists are
// unioned and sorted deterministically.
func mergeFinding(a, b NormalizedFinding) NormalizedFinding {
	out := a
	if out.Summary == "" {
		out.Summary = b.Summary
	}
	if out.Severity == "" {
		out.Severity = b.Severity
	}
	if out.Published == "" {
		out.Published = b.Published
	}
	if out.Modified == "" {
		out.Modified = b.Modified
	}
	if out.Called == nil {
		out.Called = b.Called
	}
	out.Aliases = cleanStrings(append(out.Aliases, b.Aliases...))
	out.FixedVersions = cleanStrings(append(out.FixedVersions, b.FixedVersions...))
	out.GroupIDs = cleanStrings(append(out.GroupIDs, b.GroupIDs...))
	return out
}

func packageURL(ecosystem, name, version string) string {
	eco := strings.ToLower(ecosystem)
	typeMap := map[string]string{"go": "golang", "npm": "npm", "pypi": "pypi", "crates.io": "cargo", "maven": "maven", "nuget": "nuget", "rubygems": "gem", "packagist": "composer", "hex": "hex", "pub": "pub"}
	purlType := typeMap[eco]
	if purlType == "" {
		purlType = strings.NewReplacer(".", "", " ", "-", "_", "-").Replace(eco)
	}
	if purlType == "pypi" {
		name = strings.ToLower(name)
	}
	if purlType == "npm" && strings.HasPrefix(name, "@") {
		parts := strings.SplitN(name[1:], "/", 2)
		if len(parts) == 2 {
			return "pkg:npm/%40" + url.PathEscape(parts[0]) + "/" + url.PathEscape(parts[1]) + "@" + url.PathEscape(version)
		}
	}
	return "pkg:" + purlType + "/" + name + "@" + url.PathEscape(version)
}

func cleanStrings(values []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// DefaultIsolation is the policy TORQ requests for manifest-only OSV scans:
// controlled egress to api.osv.dev only, no credentials, bounded resources.
func DefaultIsolation() scancontract.IsolationPolicy {
	return scancontract.IsolationPolicy{
		DisposableWorkspace: true, NetworkPolicy: "controlled-egress", CredentialMode: "none",
		AllowedEgress: []string{"api.osv.dev"}, ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
		MaxOutputBytes: 32 << 20, MaxArtifactBytes: 32 << 20, MaxMemoryMiB: 512, MaxPIDs: 128,
	}
}
