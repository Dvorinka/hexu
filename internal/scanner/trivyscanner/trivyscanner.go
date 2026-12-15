// Package trivyscanner implements the worker-side Trivy adapter boundary.
// It plans commands and normalizes output; it does not execute scanner binaries.
package trivyscanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

// PinnedVersion is the only Trivy version the worker accepts. It must match
// scripts/ensure-trivy. DefaultConfigSHA256 is sha256 of canonical `{}` because
// arbitrary Trivy configuration materialization is intentionally absent. The
// adapter's fixed flags and environment (offline scan, provisioned database
// cache, no update checks) are part of the pinned command plan, not user
// configuration.
const PinnedVersion = "0.76.2"

const DefaultConfigSHA256 = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"

// DataMountPath is the fixed read-only in-sandbox location of the provisioned
// Trivy database cache. Provisioning happens outside the sandbox as engine data
// (scripts/ensure-trivy-db); scanner execution itself is fully offline.
const DataMountPath = "/engine-data"

// SourceCommand plans an offline Trivy filesystem scan of HEXU's manifest-only
// repository snapshot materialization. The vulnerability database is provisioned
// engine data mounted read-only; no network access is required or permitted.
// The Java index database is deliberately not provisioned: it exists only to
// identify compiled jar artifacts by hash, and HEXU's manifest-only
// materialization never contains jars. Manifest scanning of pom.xml needs only
// the main vulnerability database and is fully covered, as the runtime proof
// asserts with the permanent log4shell advisory. Skipping the index also keeps
// host provisioning small and scans free of useless update traffic.
func SourceCommand(work scancontract.WorkEnvelope, sourceDir, rawOutputPath string) ([]string, error) {
	if err := work.Validate(); err != nil {
		return nil, fmt.Errorf("invalid work envelope: %w", err)
	}
	if work.ScanType != scancontract.ScanDependencyVulnerabilities {
		return nil, fmt.Errorf("trivy adapter does not implement scan type %q", work.ScanType)
	}
	if work.Engine.Name != "trivy" {
		return nil, fmt.Errorf("engine %q is not trivy", work.Engine.Name)
	}
	if work.Target.Kind != scancontract.TargetRepositorySnapshot {
		return nil, fmt.Errorf("trivy manifest-evidence adapter requires repository-snapshot target")
	}
	if work.Isolation.NetworkPolicy != "artifact-only" && work.Isolation.NetworkPolicy != "none" {
		return nil, fmt.Errorf("trivy dependency scans require artifact-only or none network policy; the vulnerability database is provisioned read-only engine data")
	}
	if strings.TrimSpace(sourceDir) == "" || strings.Contains(sourceDir, "\x00") || strings.TrimSpace(rawOutputPath) == "" || strings.Contains(rawOutputPath, "\x00") {
		return nil, fmt.Errorf("source and output paths must be non-empty NUL-free paths")
	}
	return []string{
		"trivy", "fs",
		"--scanners", "vuln",
		"--offline-scan",
		"--skip-db-update",
		"--skip-java-db-update",
		"--skip-check-update",
		"--format", "json",
		"--output", rawOutputPath,
		"--quiet",
		sourceDir,
	}, nil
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

// ImageCommand plans a Trivy image scan for ScanContainerVulnerabilities
// against a TargetContainerImage. imageOrTarPath is either an offline OCI
// tarball path ("--input <tar>", artifact-only/none) or the exact remote
// "<image_name>@sha256:<digest>" string (controlled-egress, image host in
// AllowedEgress). Database, Java-db, and check updates are always skipped:
// data is provisioned read-only engine data.
func ImageCommand(work scancontract.WorkEnvelope, imageOrTarPath, rawOutputPath string) ([]string, error) {
	if err := work.Validate(); err != nil {
		return nil, fmt.Errorf("invalid work envelope: %w", err)
	}
	if work.ScanType != scancontract.ScanContainerVulnerabilities {
		return nil, fmt.Errorf("trivy image adapter does not implement scan type %q", work.ScanType)
	}
	if work.Engine.Name != "trivy" {
		return nil, fmt.Errorf("engine %q is not trivy", work.Engine.Name)
	}
	if work.Target.Kind != scancontract.TargetContainerImage {
		return nil, fmt.Errorf("trivy image adapter requires container-image target")
	}
	if !strings.HasPrefix(work.Target.Reference, "sha256:") {
		return nil, fmt.Errorf("container image reference must be a sha256 content digest")
	}
	if strings.TrimSpace(imageOrTarPath) == "" || strings.Contains(imageOrTarPath, "\x00") || strings.TrimSpace(rawOutputPath) == "" || strings.Contains(rawOutputPath, "\x00") {
		return nil, fmt.Errorf("image and output paths must be non-empty NUL-free paths")
	}
	isTar := strings.HasSuffix(imageOrTarPath, ".tar")
	if isTar {
		if work.Isolation.NetworkPolicy != "artifact-only" && work.Isolation.NetworkPolicy != "none" {
			return nil, fmt.Errorf("trivy offline image scans require artifact-only or none network policy")
		}
		return []string{
			"trivy", "image", "--input", imageOrTarPath,
			"--scanners", "vuln",
			"--skip-db-update", "--skip-java-db-update", "--skip-check-update",
			"--format", "json", "--output", rawOutputPath, "--quiet",
		}, nil
	}
	// Remote pull: caller must pass exactly ImageName@Reference; floating
	// tags or mismatched digests are rejected fail-closed.
	if work.Target.ImageName == "" {
		return nil, fmt.Errorf("remote trivy image scan requires target image_name")
	}
	want := work.Target.ImageName + "@" + work.Target.Reference
	if imageOrTarPath != want {
		return nil, fmt.Errorf("remote image %q does not match digest-pinned target %q", imageOrTarPath, want)
	}
	if work.Isolation.NetworkPolicy != "controlled-egress" {
		return nil, fmt.Errorf("remote trivy image scans require controlled-egress network policy")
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
	return []string{
		"trivy", "image",
		"--scanners", "vuln",
		"--skip-db-update", "--skip-java-db-update", "--skip-check-update",
		"--format", "json", "--output", rawOutputPath, "--quiet",
		want,
	}, nil
}

// ScannerEnvironment returns the pinned adapter environment. dataDir is the
// database cache location: the fixed read-only mount path inside the sandbox,
// or the host provisioning path under the development backend. Offline scanning
// is additionally enforced through the environment so the scanner never
// resolves dependencies or databases over the network even if argv is
// malformed.
func ScannerEnvironment(dataDir string) []string {
	return []string{
		"TRIVY_CACHE_DIR=" + dataDir,
		"TRIVY_OFFLINE_SCAN=true",
	}
}

// DefaultIsolation is the server-owned offline scan policy: the scan consumes
// materialized manifest bytes plus provisioned read-only engine data, with no
// egress at all.
func DefaultIsolation() scancontract.IsolationPolicy {
	return scancontract.IsolationPolicy{
		DisposableWorkspace: true, NetworkPolicy: "artifact-only", CredentialMode: "none",
		ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
		MaxOutputBytes: 32 << 20, MaxArtifactBytes: 32 << 20, MaxMemoryMiB: 1024, MaxPIDs: 128, MaxCPUMillicores: 1000, MaxDiskMiB: 256,
	}
}

// FullRepositoryIsolation bounds offline scans over sanitized full-repository
// archives with larger artifact, memory, and tmpfs quotas.
func FullRepositoryIsolation() scancontract.IsolationPolicy {
	return scancontract.IsolationPolicy{
		DisposableWorkspace: true, NetworkPolicy: "artifact-only", CredentialMode: "none",
		ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
		MaxOutputBytes: 32 << 20, MaxArtifactBytes: 128 << 20, MaxMemoryMiB: 1536, MaxPIDs: 128, MaxCPUMillicores: 1000, MaxDiskMiB: 512,
	}
}

type rawPackage struct {
	Name       string `json:"Name"`
	Version    string `json:"Version"`
	FilePath   string `json:"FilePath,omitempty"`
	Identifier struct {
		PURL string `json:"PURL"`
	} `json:"Identifier"`
}

type rawVulnerability struct {
	VulnerabilityID string `json:"VulnerabilityID"`
	PkgName         string `json:"PkgName"`
	PkgIdentifier   struct {
		PURL string `json:"PURL"`
	} `json:"PkgIdentifier"`
	InstalledVersion string   `json:"InstalledVersion"`
	FixedVersion     string   `json:"FixedVersion"`
	Status           string   `json:"Status"`
	Severity         string   `json:"Severity"`
	Title            string   `json:"Title"`
	Description      string   `json:"Description"`
	References       []string `json:"References"`
	CweIDs           []string `json:"CweIDs"`
	PublishedDate    string   `json:"PublishedDate"`
	LastModifiedDate string   `json:"LastModifiedDate"`
}

type rawResult struct {
	Target          string             `json:"Target"`
	Class           string             `json:"Class"`
	Type            string             `json:"Type"`
	Packages        []rawPackage       `json:"Packages"`
	Vulnerabilities []rawVulnerability `json:"Vulnerabilities"`
}

type rawOutput struct {
	SchemaVersion int         `json:"SchemaVersion"`
	Results       []rawResult `json:"Results"`
}

// Normalize converts Trivy JSON into deterministic HEXU evidence. Trivy's
// per-target package inventory covers all detected packages (not only
// vulnerable ones), so normalized package rows reflect Trivy's real inventory.
// Trivy performs its own constraint matching, so HEXU records no independent
// range evaluation for these findings.
func Normalize(raw []byte) (evidence.NormalizedOutput, scancontract.ScanSummary, error) {
	return NormalizeWithSourceRoot(raw, "")
}

// NormalizeWithSourceRoot converts workspace-local scanner paths into stable
// repository-relative normalized evidence. Trivy reports target paths relative
// to the scan root; they are validated, never trusted blindly.
// NormalizeImageWithSourceRoot converts Trivy image output into the same
// normalized vulnerability evidence, tagged container-vulnerabilities.
// Container targets name the image (or a layer file path with a leading "/");
// both are sanitized to a stable, traversal-free source path.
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
		return evidence.NormalizedOutput{}, scancontract.ScanSummary{}, fmt.Errorf("decode trivy json: %w", err)
	}
	if decoded.SchemaVersion != 2 {
		return evidence.NormalizedOutput{}, scancontract.ScanSummary{}, fmt.Errorf("trivy json schema version %d is not the pinned adapter's supported version 2", decoded.SchemaVersion)
	}
	out := evidence.NormalizedOutput{
		Schema: evidence.NormalizedSchema, ScanType: scanType,
		Packages: []evidence.NormalizedPackage{}, Findings: []evidence.NormalizedFinding{}, Warnings: []string{},
	}
	packageSeen := map[string]evidence.NormalizedPackage{}
	findingSeen := map[string]evidence.NormalizedFinding{}
	for _, result := range decoded.Results {
		var stablePath string
		var ok bool
		if image {
			stablePath, ok = stableImageTargetPath(result)
		} else {
			stablePath, ok = stableTargetPath(result.Target)
		}
		if !ok {
			if len(result.Packages) > 0 || len(result.Vulnerabilities) > 0 {
				out.Warnings = append(out.Warnings, "trivy result target is not a usable file location: "+result.Target)
			}
			continue
		}
		purlByKey := map[string]string{}
		for _, pkg := range result.Packages {
			if pkg.Name == "" || pkg.Version == "" || pkg.Identifier.PURL == "" {
				out.Warnings = append(out.Warnings, "trivy package row omitted package identity")
				continue
			}
			ecosystem := packageURLEcosystem(pkg.Identifier.PURL)
			if ecosystem == "" {
				out.Warnings = append(out.Warnings, "trivy package purl is malformed: "+pkg.Identifier.PURL)
				continue
			}
			purlByKey[pkg.Name+"@"+pkg.Version] = pkg.Identifier.PURL
			packageSeen[pkg.Identifier.PURL+"|"+stablePath] = evidence.NormalizedPackage{
				Ecosystem: ecosystem, Name: pkg.Name, Version: pkg.Version,
				PURL: pkg.Identifier.PURL, SourcePath: stablePath,
			}
		}
		for _, vuln := range result.Vulnerabilities {
			if vuln.VulnerabilityID == "" || vuln.PkgName == "" || vuln.InstalledVersion == "" {
				out.Warnings = append(out.Warnings, "trivy vulnerability row omitted identity")
				continue
			}
			purl := vuln.PkgIdentifier.PURL
			if purl == "" {
				purl = purlByKey[vuln.PkgName+"@"+vuln.InstalledVersion]
			}
			ecosystem := packageURLEcosystem(purl)
			if purl == "" || ecosystem == "" {
				out.Warnings = append(out.Warnings, "trivy vulnerability "+vuln.VulnerabilityID+" for "+vuln.PkgName+" has no usable package url")
				continue
			}
			if _, ok := packageSeen[purl+"|"+stablePath]; !ok {
				packageSeen[purl+"|"+stablePath] = evidence.NormalizedPackage{
					Ecosystem: ecosystem, Name: vuln.PkgName, Version: vuln.InstalledVersion,
					PURL: purl, SourcePath: stablePath,
				}
			}
			fixed := []string{}
			if vuln.FixedVersion != "" {
				for _, version := range strings.Split(vuln.FixedVersion, ",") {
					fixed = append(fixed, strings.TrimSpace(version))
				}
			}
			summary := vuln.Title
			if summary == "" {
				summary = vuln.Description
			}
			finding := evidence.NormalizedFinding{
				ID: vuln.VulnerabilityID, Summary: summary,
				Severity: vuln.Severity, FixedVersions: cleanStrings(fixed),
				Published: vuln.PublishedDate, Modified: vuln.LastModifiedDate,
				PackagePURL: purl, PackageName: vuln.PkgName, PackageVersion: vuln.InstalledVersion,
				Ecosystem: ecosystem, SourcePath: stablePath,
			}
			key := purl + "|" + vuln.VulnerabilityID + "|" + stablePath
			if existing, ok := findingSeen[key]; ok {
				finding = mergeFinding(existing, finding)
			}
			findingSeen[key] = finding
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

// stableImageTargetPath sanitizes a container-image result target into a
// stable source path: a usable package FilePath (layer path, leading "/"
// trimmed) wins; otherwise the image reference is reduced to its
// registry/repository form (tag/digest/parenthetical suffix stripped).
// Traversal segments are rejected, never rewritten.
func stableImageTargetPath(result rawResult) (string, bool) {
	for _, pkg := range result.Packages {
		if pkg.FilePath != "" {
			if path, ok := stableTargetPath(pkg.FilePath); ok {
				return path, true
			}
		}
	}
	target := strings.TrimSpace(result.Target)
	if idx := strings.Index(target, " ("); idx >= 0 {
		target = target[:idx]
	}
	if idx := strings.Index(target, "@"); idx >= 0 {
		target = target[:idx]
	}
	if idx := strings.LastIndex(target, "/"); idx >= 0 {
		if colon := strings.Index(target[idx:], ":"); colon >= 0 {
			target = target[:idx+colon]
		}
	} else if colon := strings.Index(target, ":"); colon >= 0 {
		target = target[:colon]
	}
	target = strings.TrimPrefix(target, "/")
	if target == "" || target == "." || strings.ContainsAny(target, "\x00 ") {
		return "container-image", true
	}
	for _, segment := range strings.Split(target, "/") {
		if segment == ".." {
			return "", false
		}
	}
	return target, true
}

// stableTargetPath converts Trivy's scan-root-relative target into a validated
// repository-relative slash path. Paths that escape the scan root are rejected,
// never rewritten.
func stableTargetPath(target string) (string, bool) {
	selected := strings.TrimPrefix(strings.TrimSpace(target), "/")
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
	if out.Published == "" {
		out.Published = b.Published
	}
	if out.Modified == "" {
		out.Modified = b.Modified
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
