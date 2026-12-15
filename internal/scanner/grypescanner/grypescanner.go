// Package grypescanner implements the worker-side Grype adapter boundary.
// It plans commands and normalizes output; it does not execute scanner binaries.
package grypescanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

// PinnedVersion is the only Grype version the worker accepts. It must match
// scripts/ensure-grype. DefaultConfigSHA256 is sha256 of canonical `{}` because
// arbitrary Grype configuration materialization is intentionally absent. The
// adapter's fixed environment (offline database cache, no update checks) is part
// of the pinned command plan, not user configuration.
const PinnedVersion = "0.122.1"

const DefaultConfigSHA256 = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"

// DataMountPath is the fixed read-only in-sandbox location of the provisioned
// Grype vulnerability database cache. Provisioning happens outside the sandbox
// as engine data (scripts/ensure-grype-db); scanner execution itself is fully
// offline.
const DataMountPath = "/engine-data"

// SourceCommand plans an offline Grype filesystem scan of HEXU's manifest-only
// repository snapshot materialization. The vulnerability database is provisioned
// engine data mounted read-only; no network access is required or permitted.
func SourceCommand(work scancontract.WorkEnvelope, sourceDir, rawOutputPath string) ([]string, error) {
	if err := work.Validate(); err != nil {
		return nil, fmt.Errorf("invalid work envelope: %w", err)
	}
	if work.ScanType != scancontract.ScanDependencyVulnerabilities {
		return nil, fmt.Errorf("grype adapter does not implement scan type %q", work.ScanType)
	}
	if work.Engine.Name != "grype" {
		return nil, fmt.Errorf("engine %q is not grype", work.Engine.Name)
	}
	if work.Target.Kind != scancontract.TargetRepositorySnapshot {
		return nil, fmt.Errorf("grype manifest-evidence adapter requires repository-snapshot target")
	}
	if work.Isolation.NetworkPolicy != "artifact-only" && work.Isolation.NetworkPolicy != "none" {
		return nil, fmt.Errorf("grype dependency scans require artifact-only or none network policy; the vulnerability database is provisioned read-only engine data")
	}
	if strings.TrimSpace(sourceDir) == "" || strings.Contains(sourceDir, "\x00") || strings.TrimSpace(rawOutputPath) == "" || strings.Contains(rawOutputPath, "\x00") {
		return nil, fmt.Errorf("source and output paths must be non-empty NUL-free paths")
	}
	return []string{"grype", "dir:" + sourceDir, "--output", "json", "--file", rawOutputPath}, nil
}

// ImageIsolation returns the isolation for a digest-pinned remote image pull
// from egressHost (bare hostname, no port). Empty host keeps offline policy.
func ImageIsolation(egressHost string) scancontract.IsolationPolicy {
	policy := DefaultIsolation()
	policy.MaxArtifactBytes = 128 << 20
	policy.MaxDiskMiB = 1024
	if egressHost != "" {
		policy.NetworkPolicy = "controlled-egress"
		policy.AllowedEgress = []string{egressHost}
	}
	return policy
}

// ImageCommand plans a Grype image scan for ScanContainerVulnerabilities
// against a TargetContainerImage: "oci-archive:<tar>" for an offline tarball
// (artifact-only/none) or "<image_name>@sha256:<digest>" for a remote pull
// (controlled-egress, image host in AllowedEgress). Floating tags and
// mismatched digests are rejected fail-closed.
func ImageCommand(work scancontract.WorkEnvelope, imageOrTarPath, rawOutputPath string) ([]string, error) {
	if err := work.Validate(); err != nil {
		return nil, fmt.Errorf("invalid work envelope: %w", err)
	}
	if work.ScanType != scancontract.ScanContainerVulnerabilities {
		return nil, fmt.Errorf("grype image adapter does not implement scan type %q", work.ScanType)
	}
	if work.Engine.Name != "grype" {
		return nil, fmt.Errorf("engine %q is not grype", work.Engine.Name)
	}
	if work.Target.Kind != scancontract.TargetContainerImage {
		return nil, fmt.Errorf("grype image adapter requires container-image target")
	}
	if !strings.HasPrefix(work.Target.Reference, "sha256:") {
		return nil, fmt.Errorf("container image reference must be a sha256 content digest")
	}
	if strings.TrimSpace(imageOrTarPath) == "" || strings.Contains(imageOrTarPath, "\x00") || strings.TrimSpace(rawOutputPath) == "" || strings.Contains(rawOutputPath, "\x00") {
		return nil, fmt.Errorf("image and output paths must be non-empty NUL-free paths")
	}
	if strings.HasSuffix(imageOrTarPath, ".tar") {
		if work.Isolation.NetworkPolicy != "artifact-only" && work.Isolation.NetworkPolicy != "none" {
			return nil, fmt.Errorf("grype offline image scans require artifact-only or none network policy")
		}
		return []string{"grype", "oci-archive:" + imageOrTarPath, "--output", "json", "--file", rawOutputPath}, nil
	}
	if work.Target.ImageName == "" {
		return nil, fmt.Errorf("remote grype image scan requires target image_name")
	}
	want := work.Target.ImageName + "@" + work.Target.Reference
	if imageOrTarPath != want {
		return nil, fmt.Errorf("remote image %q does not match digest-pinned target %q", imageOrTarPath, want)
	}
	if work.Isolation.NetworkPolicy != "controlled-egress" {
		return nil, fmt.Errorf("remote grype image scans require controlled-egress network policy")
	}
	host := work.Target.ImageHost()
	allowed := false
	for _, h := range work.Isolation.AllowedEgress {
		if h == host {
			allowed = true
		}
	}
	if !allowed {
		return nil, fmt.Errorf("image registry host %q is not in allowed egress", host)
	}
	return []string{"grype", want, "--output", "json", "--file", rawOutputPath}, nil
}

// ScannerEnvironment returns the pinned adapter environment. dataDir is the
// vulnerability database cache location: the fixed read-only mount path inside
// the sandbox, or the host provisioning path under the development backend.
// Update checks are disabled because database acquisition is host provisioning,
// never in-scan network activity.
func ScannerEnvironment(dataDir string) []string {
	return []string{
		"GRYPE_DB_CACHE_DIR=" + dataDir,
		"GRYPE_DB_AUTO_UPDATE=false",
		"GRYPE_CHECK_FOR_APP_UPDATE=false",
	}
}

// DefaultIsolation is the server-owned offline scan policy: the scan consumes
// materialized manifest bytes plus provisioned read-only engine data, with no
// egress at all. The database hash validation Grype performs on startup is
// memory-bound, so the memory floor is higher than OSV-Scanner's.
func DefaultIsolation() scancontract.IsolationPolicy {
	return scancontract.IsolationPolicy{
		DisposableWorkspace: true, NetworkPolicy: "artifact-only", CredentialMode: "none",
		ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
		MaxOutputBytes: 32 << 20, MaxArtifactBytes: 32 << 20, MaxMemoryMiB: 1024, MaxPIDs: 128, MaxCPUMillicores: 1000, MaxDiskMiB: 256,
	}
}

type rawArtifact struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Type      string `json:"type"`
	PURL      string `json:"purl"`
	Locations []struct {
		Path        string `json:"path"`
		Annotations struct {
			Evidence string `json:"evidence"`
		} `json:"annotations"`
	} `json:"locations"`
}

type rawMatch struct {
	Artifact      rawArtifact `json:"artifact"`
	Vulnerability struct {
		ID          string   `json:"id"`
		Severity    string   `json:"severity"`
		Description string   `json:"description"`
		DataSource  string   `json:"dataSource"`
		URLs        []string `json:"urls"`
		Fix         struct {
			Versions []string `json:"versions"`
			State    string   `json:"state"`
		} `json:"fix"`
	} `json:"vulnerability"`
	RelatedVulnerabilities []struct {
		ID string `json:"id"`
	} `json:"relatedVulnerabilities"`
}

type rawOutput struct {
	Matches []rawMatch `json:"matches"`
}

// Normalize converts Grype JSON into deterministic HEXU evidence. Grype's JSON
// output carries only matched (vulnerable) packages, so normalized package rows
// honestly cover vulnerable packages only; the full dependency inventory remains
// HEXU's manifest-parsed evidence, not something this adapter invents. Grype
// performs its own constraint matching, so HEXU records no independent range
// evaluation for these findings.
func Normalize(raw []byte) (evidence.NormalizedOutput, scancontract.ScanSummary, error) {
	return NormalizeWithSourceRoot(raw, "")
}

// NormalizeWithSourceRoot converts workspace-local scanner paths into stable
// repository-relative normalized evidence. Grype already reports paths relative
// to the scan root with a leading slash; they are validated, never trusted blindly.
// NormalizeImageWithSourceRoot converts Grype image output into the same
// normalized evidence, tagged container-vulnerabilities. Container package
// locations are absolute layer paths (leading "/" trimmed safely); packages
// without a usable location fall back to "container-image" instead of being
// dropped, since an image layer path has no repository-relative meaning.
func NormalizeImageWithSourceRoot(raw []byte, sourceRoot string) (evidence.NormalizedOutput, scancontract.ScanSummary, error) {
	return normalizeWithSourceRoot(raw, sourceRoot, string(scancontract.ScanContainerVulnerabilities), true)
}

func NormalizeWithSourceRoot(raw []byte, sourceRoot string) (evidence.NormalizedOutput, scancontract.ScanSummary, error) {
	return normalizeWithSourceRoot(raw, sourceRoot, string(scancontract.ScanDependencyVulnerabilities), false)
}

func normalizeWithSourceRoot(raw []byte, sourceRoot, scanType string, image bool) (evidence.NormalizedOutput, scancontract.ScanSummary, error) {
	var decoded rawOutput
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&decoded); err != nil {
		return evidence.NormalizedOutput{}, scancontract.ScanSummary{}, fmt.Errorf("decode grype json: %w", err)
	}
	out := evidence.NormalizedOutput{
		Schema: evidence.NormalizedSchema, ScanType: scanType,
		Packages: []evidence.NormalizedPackage{}, Findings: []evidence.NormalizedFinding{}, Warnings: []string{},
	}
	packageSeen := map[string]evidence.NormalizedPackage{}
	findingSeen := map[string]evidence.NormalizedFinding{}
	for _, match := range decoded.Matches {
		artifact := match.Artifact
		if artifact.Name == "" || artifact.Version == "" || artifact.PURL == "" {
			out.Warnings = append(out.Warnings, "grype match omitted package identity")
			continue
		}
		stablePath, ok := stableLocationPath(artifact)
		if !ok && image {
			stablePath, ok = "container-image", true
		}
		if !ok {
			out.Warnings = append(out.Warnings, "grype match for "+artifact.PURL+" had no usable file location")
			continue
		}
		ecosystem := packageURLEcosystem(artifact.PURL)
		if ecosystem == "" {
			out.Warnings = append(out.Warnings, "grype artifact purl is malformed: "+artifact.PURL)
			continue
		}
		packageSeen[artifact.PURL+"|"+stablePath] = evidence.NormalizedPackage{
			Ecosystem: ecosystem, Name: artifact.Name, Version: artifact.Version,
			PURL: artifact.PURL, SourcePath: stablePath,
		}
		vulnerability := match.Vulnerability
		if vulnerability.ID == "" {
			out.Warnings = append(out.Warnings, "grype match omitted vulnerability id")
			continue
		}
		aliases := []string{}
		for _, related := range match.RelatedVulnerabilities {
			if related.ID != vulnerability.ID {
				aliases = append(aliases, related.ID)
			}
		}
		fixed := []string{}
		if vulnerability.Fix.State == "fixed" {
			fixed = append(fixed, vulnerability.Fix.Versions...)
		}
		finding := evidence.NormalizedFinding{
			ID: vulnerability.ID, Aliases: cleanStrings(aliases), Summary: vulnerability.Description,
			Severity: vulnerability.Severity, FixedVersions: cleanStrings(fixed),
			PackagePURL: artifact.PURL, PackageName: artifact.Name, PackageVersion: artifact.Version,
			Ecosystem: ecosystem, SourcePath: stablePath,
		}
		key := artifact.PURL + "|" + vulnerability.ID + "|" + stablePath
		if existing, ok := findingSeen[key]; ok {
			finding = mergeFinding(existing, finding)
		}
		findingSeen[key] = finding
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

// stableLocationPath picks the primary-evidence file location and converts
// Grype's scan-root-anchored "/path/file" form into a repository-relative
// slash path. Paths that escape the scan root are rejected, never rewritten.
func stableLocationPath(artifact rawArtifact) (string, bool) {
	if len(artifact.Locations) == 0 {
		return "", false
	}
	selected := artifact.Locations[0].Path
	for _, location := range artifact.Locations {
		if location.Annotations.Evidence == "primary" {
			selected = location.Path
			break
		}
	}
	selected = strings.TrimPrefix(selected, "/")
	if selected == "" || selected == "." || strings.ContainsAny(selected, "\x00") {
		return "", false
	}
	for _, segment := range strings.Split(selected, "/") {
		if segment == ".." {
			return "", false
		}
	}
	return selected, true
}

func packageURLEcosystem(purl string) string {
	if !strings.HasPrefix(purl, "pkg:") {
		return ""
	}
	rest := strings.TrimPrefix(purl, "pkg:")
	end := strings.IndexByte(rest, '/')
	if end <= 0 {
		return ""
	}
	return strings.ToLower(rest[:end])
}

func mergeFinding(a, b evidence.NormalizedFinding) evidence.NormalizedFinding {
	out := a
	if out.Summary == "" {
		out.Summary = b.Summary
	}
	if out.Severity == "" {
		out.Severity = b.Severity
	}
	out.Aliases = cleanStrings(append(out.Aliases, b.Aliases...))
	out.FixedVersions = cleanStrings(append(out.FixedVersions, b.FixedVersions...))
	return out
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
