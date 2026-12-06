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

	"golang.org/x/mod/semver"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

const NormalizedSchema = evidence.NormalizedSchema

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

type rawAffectedPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type rawRangeEvent struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
	Limit        string `json:"limit"`
}

type rawAffectedRange struct {
	Type   string          `json:"type"`
	Events []rawRangeEvent `json:"events"`
}

type rawAffected struct {
	Package  rawAffectedPackage `json:"package"`
	Versions []string           `json:"versions"`
	Ranges   []rawAffectedRange `json:"ranges"`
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
				Affected []rawAffected `json:"affected"`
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

// NormalizedOutput is the adapter-owned stable schema consumed by HEXU. It is
// deliberately smaller than raw OSV output; raw output remains immutable evidence.
type NormalizedOutput = evidence.NormalizedOutput

type NormalizedPackage = evidence.NormalizedPackage

type NormalizedFinding = evidence.NormalizedFinding

// Normalize converts OSV-Scanner JSON into deterministic HEXU evidence. It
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
				finding.AffectedRanges, finding.RangeEvaluation = evaluateAffected(vulnerability.Affected, pkg.Package.Name, pkg.Package.Version, pkg.Package.Ecosystem)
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

// evaluateAffected preserves matching range evidence and independently applies
// the OSV evaluation pseudocode where the range type and version syntax are
// SEMVER. Unsupported evidence is explicitly unaudited, never treated as either
// confirmation or absence.
func evaluateAffected(affected []rawAffected, name, version, ecosystem string) ([]evidence.AffectedRange, string) {
	ranges := []evidence.AffectedRange{}
	declared := false
	sawRange := false
	sawSemver := false
	sawFalseSemver := false
	sawUnsupported := false
	sawInvalidVersion := false
	confirmedSemver := false
	for _, item := range affected {
		if item.Package.Name != name || !strings.EqualFold(item.Package.Ecosystem, ecosystem) {
			continue
		}
		for _, affectedVersion := range item.Versions {
			if affectedVersion == version {
				declared = true
				break
			}
		}
		for _, r := range item.Ranges {
			preserved := evidence.AffectedRange{Type: r.Type, Events: []evidence.RangeEvent{}}
			for _, event := range r.Events {
				preserved.Events = append(preserved.Events, evidence.RangeEvent{
					Introduced: event.Introduced, Fixed: event.Fixed, LastAffected: event.LastAffected, Limit: event.Limit,
				})
			}
			ranges = append(ranges, preserved)
			if len(r.Events) == 0 {
				continue
			}
			sawRange = true
			if r.Type != "SEMVER" {
				sawUnsupported = true
				continue
			}
			affected, invalid := evaluateSemverRange(version, r.Events)
			if invalid {
				sawInvalidVersion = true
				continue
			}
			sawSemver = true
			if affected {
				confirmedSemver = true
			} else {
				sawFalseSemver = true
			}
		}
	}
	if len(ranges) == 0 {
		return ranges, evidence.RangeUnauditedNoEvidence
	}
	if declared {
		return ranges, evidence.RangeConfirmedDeclaredVersion
	}
	if confirmedSemver {
		return ranges, evidence.RangeConfirmedSemver
	}
	if sawInvalidVersion {
		return ranges, evidence.RangeUnauditedVersion
	}
	if sawUnsupported {
		return ranges, evidence.RangeUnauditedUnsupported
	}
	if sawSemver && sawFalseSemver {
		return ranges, evidence.RangeNotAffectedSemver
	}
	if !sawRange {
		return ranges, evidence.RangeUnauditedNoEvidence
	}
	return ranges, evidence.RangeUnauditedNoEvidence
}

func evaluateSemverRange(version string, events []rawRangeEvent) (affected bool, invalid bool) {
	v, ok := normalizedSemver(version)
	if !ok {
		return false, true
	}
	type orderedEvent struct {
		event   rawRangeEvent
		version string
		index   int
	}
	ordered := make([]orderedEvent, 0, len(events))
	limit := false
	withinLimit := false
	for i, event := range events {
		value, field := rangeEventVersion(event)
		if field == "" {
			return false, true
		}
		parsed, ok := normalizedSemver(value)
		if !ok {
			return false, true
		}
		if field == "limit" {
			limit = true
			if semver.Compare(v, parsed) < 0 {
				withinLimit = true
			}
		}
		ordered = append(ordered, orderedEvent{event: event, version: parsed, index: i})
	}
	if limit && !withinLimit {
		return false, false
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		cmp := semver.Compare(ordered[i].version, ordered[j].version)
		if cmp != 0 {
			return cmp < 0
		}
		return ordered[i].index < ordered[j].index
	})
	vulnerable := false
	for _, item := range ordered {
		event := item.event
		if event.Introduced != "" && semver.Compare(v, item.version) >= 0 {
			vulnerable = true
		} else if event.Fixed != "" && semver.Compare(v, item.version) >= 0 {
			vulnerable = false
		} else if event.LastAffected != "" && semver.Compare(v, item.version) > 0 {
			vulnerable = false
		}
	}
	return vulnerable, false
}

func rangeEventVersion(event rawRangeEvent) (value, field string) {
	switch {
	case event.Introduced != "":
		return event.Introduced, "introduced"
	case event.Fixed != "":
		return event.Fixed, "fixed"
	case event.LastAffected != "":
		return event.LastAffected, "last_affected"
	case event.Limit != "":
		return event.Limit, "limit"
	default:
		return "", ""
	}
}

// normalizedSemver accepts the leading-v and missing minor/patch forms common
// in package ecosystems, then uses x/mod's strict SemVer 2.0 precedence. It is
// deliberately not a PEP 440 or Maven comparator; those stay unaudited unless
// the upstream range is SEMVER.
func normalizedSemver(value string) (string, bool) {
	value = strings.TrimSpace(strings.TrimPrefix(value, "v"))
	if value == "" || strings.ContainsAny(value, " \t\r\n\x00") {
		return "", false
	}
	end := len(value)
	for i, r := range value {
		if r == '-' || r == '+' {
			end = i
			break
		}
	}
	core, suffix := value[:end], value[end:]
	parts := strings.Split(core, ".")
	if len(parts) > 3 {
		return "", false
	}
	for _, part := range parts {
		if part == "" {
			return "", false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return "", false
			}
		}
	}
	for len(parts) < 3 {
		parts = append(parts, "0")
	}
	candidate := "v" + strings.Join(parts, ".") + suffix
	return candidate, semver.IsValid(candidate)
}

func mergeRangeEvidence(a, b []evidence.AffectedRange) []evidence.AffectedRange {
	out := append([]evidence.AffectedRange(nil), a...)
	for _, candidate := range b {
		duplicate := false
		for _, existing := range out {
			if affectedRangesEqual(existing, candidate) {
				duplicate = true
				break
			}
		}
		if !duplicate {
			out = append(out, candidate)
		}
	}
	return out
}

func affectedRangesEqual(a, b evidence.AffectedRange) bool {
	if a.Type != b.Type || len(a.Events) != len(b.Events) {
		return false
	}
	for i := range a.Events {
		if a.Events[i] != b.Events[i] {
			return false
		}
	}
	return true
}

func mergeRangeEvaluation(a, b string) string {
	rank := func(value string) int {
		switch value {
		case evidence.RangeConfirmedDeclaredVersion:
			return 5
		case evidence.RangeConfirmedSemver:
			return 4
		case evidence.RangeNotAffectedSemver:
			return 3
		case evidence.RangeUnauditedVersion, evidence.RangeUnauditedUnsupported:
			return 2
		case evidence.RangeUnauditedNoEvidence:
			return 1
		default:
			return 0
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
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
	out.AffectedRanges = mergeRangeEvidence(out.AffectedRanges, b.AffectedRanges)
	out.RangeEvaluation = mergeRangeEvaluation(out.RangeEvaluation, b.RangeEvaluation)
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

// DefaultIsolation is the policy HEXU requests for manifest-only OSV scans:
// controlled egress to api.osv.dev only, no credentials, bounded resources.
func DefaultIsolation() scancontract.IsolationPolicy {
	return scancontract.IsolationPolicy{
		DisposableWorkspace: true, NetworkPolicy: "controlled-egress", CredentialMode: "none",
		AllowedEgress: []string{"api.osv.dev"}, ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
		MaxOutputBytes: 32 << 20, MaxArtifactBytes: 32 << 20, MaxMemoryMiB: 512, MaxPIDs: 128, MaxCPUMillicores: 1000, MaxDiskMiB: 256,
	}
}
