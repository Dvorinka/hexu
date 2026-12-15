// Package syftscanner implements the worker-side Syft SBOM-generation adapter
// boundary. It plans commands and normalizes output; it does not execute Syft.
package syftscanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	pathpkg "path"
	"sort"
	"strconv"
	"strings"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

// PinnedVersion is the only Syft version the worker accepts. It must match
// scripts/ensure-syft. DefaultConfigSHA256 is sha256 of canonical `{}` because
// arbitrary Syft configuration materialization is intentionally absent.
const PinnedVersion = "1.57.2"

const DefaultConfigSHA256 = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
const CycloneDXSchema = "cyclonedx-json/v1.7"

// SourceCommand plans an offline Syft filesystem scan of HEXU's manifest-only
// repository snapshot materialization. It is not a full repository or image scan.
func SourceCommand(work scancontract.WorkEnvelope, sourceDir, rawOutputPath string) ([]string, error) {
	if err := work.Validate(); err != nil {
		return nil, fmt.Errorf("invalid work envelope: %w", err)
	}
	if work.ScanType != scancontract.ScanSBOM {
		return nil, fmt.Errorf("syft adapter does not implement scan type %q", work.ScanType)
	}
	if work.Engine.Name != "syft" {
		return nil, fmt.Errorf("engine %q is not syft", work.Engine.Name)
	}
	if work.Target.Kind != scancontract.TargetRepositorySnapshot {
		return nil, fmt.Errorf("syft manifest-evidence adapter requires repository-snapshot target")
	}
	if work.Isolation.NetworkPolicy != "artifact-only" && work.Isolation.NetworkPolicy != "none" {
		return nil, fmt.Errorf("syft manifest-evidence generation requires artifact-only or none network policy")
	}
	if strings.TrimSpace(sourceDir) == "" || strings.Contains(sourceDir, "\x00") || strings.TrimSpace(rawOutputPath) == "" || strings.Contains(rawOutputPath, "\x00") {
		return nil, fmt.Errorf("source and output paths must be non-empty NUL-free paths")
	}
	sourceName := "repository-snapshot"
	if work.Target.SnapshotID != nil {
		sourceName = "repository-snapshot-" + work.Target.SnapshotID.String()
	}
	return []string{
		"syft", "scan", "dir:" + sourceDir,
		"--base-path", sourceDir,
		"--output", "cyclonedx-json=" + rawOutputPath,
		"--source-name", sourceName,
		"--source-version", work.Target.Reference,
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

// ImageCommand plans a Syft image SBOM for ScanSBOM against a
// TargetContainerImage: "oci-archive:<tar>" for an offline tarball
// (artifact-only/none) or a remote "syft scan <image>@sha256:<digest>"
// (controlled-egress, image host in AllowedEgress). Floating tags and
// mismatched digests are rejected fail-closed.
func ImageCommand(work scancontract.WorkEnvelope, imageOrTarPath, rawOutputPath string) ([]string, error) {
	if err := work.Validate(); err != nil {
		return nil, fmt.Errorf("invalid work envelope: %w", err)
	}
	if work.ScanType != scancontract.ScanSBOM {
		return nil, fmt.Errorf("syft image adapter does not implement scan type %q", work.ScanType)
	}
	if work.Engine.Name != "syft" {
		return nil, fmt.Errorf("engine %q is not syft", work.Engine.Name)
	}
	if work.Target.Kind != scancontract.TargetContainerImage {
		return nil, fmt.Errorf("syft image adapter requires container-image target")
	}
	if !strings.HasPrefix(work.Target.Reference, "sha256:") {
		return nil, fmt.Errorf("container image reference must be a sha256 content digest")
	}
	if strings.TrimSpace(imageOrTarPath) == "" || strings.Contains(imageOrTarPath, "\x00") || strings.TrimSpace(rawOutputPath) == "" || strings.Contains(rawOutputPath, "\x00") {
		return nil, fmt.Errorf("image and output paths must be non-empty NUL-free paths")
	}
	sourceName := "container-image"
	if work.Target.ImageName != "" {
		sourceName = work.Target.ImageName
	}
	if strings.HasSuffix(imageOrTarPath, ".tar") {
		if work.Isolation.NetworkPolicy != "artifact-only" && work.Isolation.NetworkPolicy != "none" {
			return nil, fmt.Errorf("syft offline image scans require artifact-only or none network policy")
		}
		return []string{
			"syft", "scan", "oci-archive:" + imageOrTarPath,
			"--output", "cyclonedx-json=" + rawOutputPath,
			"--source-name", sourceName,
			"--source-version", work.Target.Reference,
		}, nil
	}
	if work.Target.ImageName == "" {
		return nil, fmt.Errorf("remote syft image scan requires target image_name")
	}
	want := work.Target.ImageName + "@" + work.Target.Reference
	if imageOrTarPath != want {
		return nil, fmt.Errorf("remote image %q does not match digest-pinned target %q", imageOrTarPath, want)
	}
	if work.Isolation.NetworkPolicy != "controlled-egress" {
		return nil, fmt.Errorf("remote syft image scans require controlled-egress network policy")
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
		"syft", "scan", want,
		"--output", "cyclonedx-json=" + rawOutputPath,
		"--source-name", sourceName,
		"--source-version", work.Target.Reference,
	}, nil
}

// NormalizeImageWithSourceRoot is Syft image SBOM normalization: identical to
// NormalizeWithSourceRoot (SBOM scan type), accepting absolute layer paths.
func NormalizeImageWithSourceRoot(raw []byte, sourceRoot string) (evidence.NormalizedOutput, scancontract.ScanSummary, error) {
	return NormalizeWithSourceRoot(raw, sourceRoot)
}

// DefaultIsolation is the server-owned offline generation policy. artifact-only
// means the scanner consumes only materialized artifact bytes in its workspace;
// no egress host is fabricated.
func DefaultIsolation() scancontract.IsolationPolicy {
	return scancontract.IsolationPolicy{
		DisposableWorkspace: true, NetworkPolicy: "artifact-only", CredentialMode: "none",
		ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
		MaxOutputBytes: 32 * 1024 * 1024, MaxArtifactBytes: 32 * 1024 * 1024, MaxMemoryMiB: 512, MaxPIDs: 128, MaxCPUMillicores: 1000, MaxDiskMiB: 256,
	}
}

type cycloneDXOutput struct {
	BOMFormat   string `json:"bomFormat"`
	SpecVersion string `json:"specVersion"`
	Components  []struct {
		Type       string `json:"type"`
		BOMRef     string `json:"bom-ref"`
		Name       string `json:"name"`
		Version    string `json:"version"`
		PURL       string `json:"purl"`
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	} `json:"components"`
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

func packageComponentType(componentType string) bool {
	switch componentType {
	case "library", "framework", "application":
		return true
	default:
		return false
	}
}

func firstProperty(properties []struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}, name string) string {
	for _, property := range properties {
		if property.Name == name {
			return property.Value
		}
	}
	return ""
}

func locationPaths(properties []struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}) []string {
	type indexedPath struct {
		index int
		path  string
	}
	var indexed []indexedPath
	for _, property := range properties {
		if !strings.HasPrefix(property.Name, "syft:location:") || !strings.HasSuffix(property.Name, ":path") {
			continue
		}
		indexText := strings.TrimSuffix(strings.TrimPrefix(property.Name, "syft:location:"), ":path")
		index, err := strconv.Atoi(indexText)
		if err != nil {
			continue
		}
		indexed = append(indexed, indexedPath{index: index, path: property.Value})
	}
	sort.SliceStable(indexed, func(i, j int) bool { return indexed[i].index < indexed[j].index })
	seen := map[string]bool{}
	out := []string{}
	for _, item := range indexed {
		if !seen[item.path] {
			seen[item.path] = true
			out = append(out, item.path)
		}
	}
	return out
}

func stableSourcePath(rawPath, sourceRoot string) (string, bool) {
	value := strings.TrimSpace(strings.ReplaceAll(rawPath, "\\", "/"))
	root := strings.TrimSuffix(strings.ReplaceAll(sourceRoot, "\\", "/"), "/")
	if root != "" {
		value = strings.TrimPrefix(value, root)
	}
	value = strings.TrimPrefix(value, "/")
	if value == "" {
		return "", false
	}
	clean := pathpkg.Clean(value)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || pathpkg.IsAbs(clean) || strings.Contains(clean, "\x00") {
		return "", false
	}
	return clean, true
}

// Normalize converts Syft CycloneDX JSON into deterministic package evidence.
// SBOM generation does not assess vulnerabilities, so findings are always an
// empty array rather than invented data.
func Normalize(raw []byte) (evidence.NormalizedOutput, scancontract.ScanSummary, error) {
	return NormalizeWithSourceRoot(raw, "")
}

// NormalizeWithSourceRoot converts scanner locations into stable
// repository-relative normalized evidence. Raw output remains untouched.
func NormalizeWithSourceRoot(raw []byte, sourceRoot string) (evidence.NormalizedOutput, scancontract.ScanSummary, error) {
	var decoded cycloneDXOutput
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&decoded); err != nil {
		return evidence.NormalizedOutput{}, scancontract.ScanSummary{}, fmt.Errorf("decode syft cyclonedx json: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return evidence.NormalizedOutput{}, scancontract.ScanSummary{}, fmt.Errorf("decode syft cyclonedx json: trailing data after document")
	}
	if decoded.BOMFormat != "CycloneDX" {
		return evidence.NormalizedOutput{}, scancontract.ScanSummary{}, fmt.Errorf("syft output bomFormat %q is not CycloneDX", decoded.BOMFormat)
	}
	if decoded.SpecVersion != "1.7" {
		return evidence.NormalizedOutput{}, scancontract.ScanSummary{}, fmt.Errorf("syft cyclonedx spec version %q is not the verified 1.7 output", decoded.SpecVersion)
	}
	out := evidence.NormalizedOutput{
		Schema: evidence.NormalizedSchema, ScanType: string(scancontract.ScanSBOM),
		Packages: []evidence.NormalizedPackage{}, Findings: []evidence.NormalizedFinding{}, Warnings: []string{},
	}
	packageSeen := map[string]int{}
	for _, component := range decoded.Components {
		if component.PURL == "" && !packageComponentType(component.Type) {
			continue // CycloneDX file components are input evidence, not packages.
		}
		if !packageComponentType(component.Type) {
			out.Warnings = append(out.Warnings, "syft component omitted unsupported package type")
			continue
		}
		if component.Name == "" || component.Version == "" || component.PURL == "" {
			out.Warnings = append(out.Warnings, "syft component omitted package identity")
			continue
		}
		ecosystem := packageURLEcosystem(component.PURL)
		if ecosystem == "" {
			out.Warnings = append(out.Warnings, "syft component omitted package-url ecosystem")
			continue
		}
		locations := locationPaths(component.Properties)
		if len(locations) == 0 {
			out.Warnings = append(out.Warnings, "syft component omitted source location")
			continue
		}
		sourceType := firstProperty(component.Properties, "syft:package:type")
		for _, location := range locations {
			stablePath, ok := stableSourcePath(location, sourceRoot)
			if !ok {
				out.Warnings = append(out.Warnings, "syft component source location is not repository-relative")
				continue
			}
			pkg := evidence.NormalizedPackage{
				Ecosystem: ecosystem, Name: component.Name, Version: component.Version,
				PURL: component.PURL, SourcePath: stablePath, SourceType: sourceType,
			}
			key := pkg.PURL + "\x00" + pkg.SourcePath
			if index, exists := packageSeen[key]; exists {
				if out.Packages[index].SourceType == "" && pkg.SourceType != "" {
					out.Packages[index].SourceType = pkg.SourceType
				}
				continue
			}
			packageSeen[key] = len(out.Packages)
			out.Packages = append(out.Packages, pkg)
		}
	}
	summary := scancontract.ScanSummary{
		PackageCount: len(out.Packages), FindingCount: 0, WarningCount: len(out.Warnings), Truncated: false,
		Warnings: append([]string(nil), out.Warnings...),
	}
	return out, summary, nil
}
