package scanworker

import (
	"context"
	"fmt"
	"strings"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
	"github.com/dvorinka/hexu/internal/scanner/grypescanner"
	"github.com/dvorinka/hexu/internal/scanner/osvscanner"
	"github.com/dvorinka/hexu/internal/scanner/syftscanner"
	"github.com/dvorinka/hexu/internal/scanner/trivyscanner"
)

// scanAdapter is the worker's minimal executable-adapter boundary. Adapters
// plan argv and normalize bytes; execution remains in the worker backend and
// never goes through a shell.
type scanAdapter interface {
	ConfigSHA256() string
	EnginePath(Config) string
	VerifyVersion(context.Context, string, string) error
	Command(scancontract.WorkEnvelope, string, string) ([]string, error)
	Normalize(scancontract.WorkEnvelope, []byte, string) (any, scancontract.ScanSummary, error)
	NormalizedSchema() string
	SuccessfulExit(int) bool
	ExitError(int, string) scancontract.ScanError
	RawFilename() string
	RawMediaType() string
	RawSchema() string
	NormalizedFilename() string
	// EngineDataDir is the host path of provisioned read-only engine data the
	// sandbox mounts at the fixed data mount path, or empty when the engine
	// needs none. ScannerEnv maps that provisioning into the scanner's pinned
	// environment; dataPath is the in-sandbox mount or host path.
	EngineDataDir(Config) string
	ScannerEnv(dataPath string) []string
}

func adapterFor(work scancontract.WorkEnvelope) (scanAdapter, error) {
	switch {
	case work.ScanType == scancontract.ScanDependencyVulnerabilities && work.Engine.Name == "osv-scanner":
		return osvAdapter{}, nil
	case work.ScanType == scancontract.ScanContainerVulnerabilities && work.Engine.Name == "trivy":
		return trivyImageAdapter{}, nil
	case work.ScanType == scancontract.ScanContainerVulnerabilities && work.Engine.Name == "grype":
		return grypeImageAdapter{}, nil
	case work.ScanType == scancontract.ScanSBOM && work.Engine.Name == "syft" && work.Target.Kind == scancontract.TargetContainerImage:
		return syftImageAdapter{}, nil
	case work.ScanType == scancontract.ScanSBOM && work.Engine.Name == "syft":
		return syftAdapter{}, nil
	case work.ScanType == scancontract.ScanDependencyVulnerabilities && work.Engine.Name == "grype":
		return grypeAdapter{}, nil
	case work.ScanType == scancontract.ScanDependencyVulnerabilities && work.Engine.Name == "trivy":
		return trivyAdapter{}, nil
	case work.ScanType == scancontract.ScanSecretDetection && work.Engine.Name == "trivy":
		return trivySecretAdapter{}, nil
	case work.ScanType == scancontract.ScanMisconfiguration && work.Engine.Name == "trivy":
		return trivyMisconfigAdapter{}, nil
	default:
		return nil, fmt.Errorf("no implemented worker adapter for scan type %q with engine %q", work.ScanType, work.Engine.Name)
	}
}

type osvAdapter struct{}

func (osvAdapter) ConfigSHA256() string { return osvscanner.DefaultConfigSHA256 }
func (osvAdapter) EnginePath(cfg Config) string {
	return cfg.EnginePath
}
func (osvAdapter) VerifyVersion(ctx context.Context, path, want string) error {
	return verifyOSVVersion(ctx, path, want)
}
func (osvAdapter) Command(work scancontract.WorkEnvelope, sourceDir, rawPath string) ([]string, error) {
	return osvscanner.SourceCommand(work, sourceDir, rawPath)
}
func (osvAdapter) Normalize(_ scancontract.WorkEnvelope, raw []byte, sourceRoot string) (any, scancontract.ScanSummary, error) {
	return osvscanner.NormalizeWithSourceRoot(raw, sourceRoot)
}
func (osvAdapter) NormalizedSchema() string     { return evidence.NormalizedSchema }
func (osvAdapter) SuccessfulExit(code int) bool { return code == 0 || code == 1 }
func (osvAdapter) ExitError(code int, stderr string) scancontract.ScanError {
	return scannerExitScanError(code, stderr)
}
func (osvAdapter) EngineDataDir(Config) string { return "" }
func (osvAdapter) ScannerEnv(string) []string  { return nil }
func (osvAdapter) RawFilename() string         { return "osv-raw.json" }
func (osvAdapter) RawMediaType() string        { return "application/json" }
func (osvAdapter) RawSchema() string           { return "osv-scanner-json/v2" }
func (osvAdapter) NormalizedFilename() string  { return "osv-normalized.json" }

type syftAdapter struct{}

func (syftAdapter) ConfigSHA256() string { return syftscanner.DefaultConfigSHA256 }
func (syftAdapter) EnginePath(cfg Config) string {
	return cfg.SyftPath
}
func (syftAdapter) VerifyVersion(ctx context.Context, path, want string) error {
	return verifySyftVersion(ctx, path, want)
}
func (syftAdapter) Command(work scancontract.WorkEnvelope, sourceDir, rawPath string) ([]string, error) {
	return syftscanner.SourceCommand(work, sourceDir, rawPath)
}
func (syftAdapter) Normalize(_ scancontract.WorkEnvelope, raw []byte, sourceRoot string) (any, scancontract.ScanSummary, error) {
	return syftscanner.NormalizeWithSourceRoot(raw, sourceRoot)
}
func (syftAdapter) NormalizedSchema() string     { return evidence.NormalizedSchema }
func (syftAdapter) SuccessfulExit(code int) bool { return code == 0 }
func (syftAdapter) ExitError(code int, stderr string) scancontract.ScanError {
	return scanError("scanner_exit", fmt.Errorf("syft exited %d: %s", code, tail(strings.TrimSpace(stderr), 700)))
}
func (syftAdapter) EngineDataDir(Config) string { return "" }
func (syftAdapter) ScannerEnv(string) []string  { return nil }
func (syftAdapter) RawFilename() string         { return "syft-sbom.cdx.json" }
func (syftAdapter) RawMediaType() string        { return "application/vnd.cyclonedx+json" }
func (syftAdapter) RawSchema() string           { return syftscanner.CycloneDXSchema }
func (syftAdapter) NormalizedFilename() string  { return "syft-normalized.json" }

type grypeAdapter struct{}

func (grypeAdapter) ConfigSHA256() string { return grypescanner.DefaultConfigSHA256 }
func (grypeAdapter) EnginePath(cfg Config) string {
	return cfg.GrypePath
}
func (grypeAdapter) VerifyVersion(ctx context.Context, path, want string) error {
	return verifyGrypeVersion(ctx, path, want)
}
func (grypeAdapter) Command(work scancontract.WorkEnvelope, sourceDir, rawPath string) ([]string, error) {
	return grypescanner.SourceCommand(work, sourceDir, rawPath)
}
func (grypeAdapter) Normalize(_ scancontract.WorkEnvelope, raw []byte, sourceRoot string) (any, scancontract.ScanSummary, error) {
	return grypescanner.NormalizeWithSourceRoot(raw, sourceRoot)
}
func (grypeAdapter) NormalizedSchema() string     { return evidence.NormalizedSchema }
func (grypeAdapter) SuccessfulExit(code int) bool { return code == 0 }
func (grypeAdapter) ExitError(code int, stderr string) scancontract.ScanError {
	return scanError("scanner_exit", fmt.Errorf("grype exited %d: %s", code, tail(strings.TrimSpace(stderr), 700)))
}
func (grypeAdapter) EngineDataDir(cfg Config) string { return cfg.GrypeDBDir }
func (grypeAdapter) ScannerEnv(dataPath string) []string {
	return grypescanner.ScannerEnvironment(dataPath)
}
func (grypeAdapter) RawFilename() string        { return "grype-raw.json" }
func (grypeAdapter) RawMediaType() string       { return "application/json" }
func (grypeAdapter) RawSchema() string          { return "grype-json/v0" }
func (grypeAdapter) NormalizedFilename() string { return "grype-normalized.json" }

type trivyAdapter struct{}

func (trivyAdapter) ConfigSHA256() string { return trivyscanner.DefaultConfigSHA256 }
func (trivyAdapter) EnginePath(cfg Config) string {
	return cfg.TrivyPath
}
func (trivyAdapter) VerifyVersion(ctx context.Context, path, want string) error {
	return verifyTrivyVersion(ctx, path, want)
}
func (trivyAdapter) Command(work scancontract.WorkEnvelope, sourceDir, rawPath string) ([]string, error) {
	return trivyscanner.SourceCommand(work, sourceDir, rawPath)
}
func (trivyAdapter) Normalize(_ scancontract.WorkEnvelope, raw []byte, sourceRoot string) (any, scancontract.ScanSummary, error) {
	return trivyscanner.NormalizeWithSourceRoot(raw, sourceRoot)
}
func (trivyAdapter) NormalizedSchema() string     { return evidence.NormalizedSchema }
func (trivyAdapter) SuccessfulExit(code int) bool { return code == 0 }
func (trivyAdapter) ExitError(code int, stderr string) scancontract.ScanError {
	return scanError("scanner_exit", fmt.Errorf("trivy exited %d: %s", code, tail(strings.TrimSpace(stderr), 700)))
}
func (trivyAdapter) EngineDataDir(cfg Config) string { return cfg.TrivyDBDir }
func (trivyAdapter) ScannerEnv(dataPath string) []string {
	return trivyscanner.ScannerEnvironment(dataPath)
}
func (trivyAdapter) RawFilename() string        { return "trivy-raw.json" }
func (trivyAdapter) RawMediaType() string       { return "application/json" }
func (trivyAdapter) RawSchema() string          { return "trivy-json/v2" }
func (trivyAdapter) NormalizedFilename() string { return "trivy-normalized.json" }

// trivySecretAdapter reuses Trivy provenance and offline execution while
// selecting the secret scanner and its observation evidence schema. Secret
// detection needs no vulnerability database and therefore mounts no engine
// data. Raw scanner bytes are transformed before persistence because Trivy
// context lines can contain adjacent unmasked secrets.
type trivySecretAdapter struct{ trivyAdapter }

func (trivySecretAdapter) Command(work scancontract.WorkEnvelope, sourceDir, rawPath string) ([]string, error) {
	return trivyscanner.SecretSourceCommand(work, sourceDir, rawPath)
}
func (trivySecretAdapter) Normalize(work scancontract.WorkEnvelope, raw []byte, _ string) (any, scancontract.ScanSummary, error) {
	scope := evidence.InputScopeDependencyAndRecognizedConfig
	if work.Target.Kind == scancontract.TargetFilesystemArchive {
		scope = evidence.InputScopeFullRepository
	}
	return trivyscanner.NormalizeSecretsWithScope(raw, scope)
}
func (trivySecretAdapter) EngineDataDir(Config) string { return "" }
func (trivySecretAdapter) ScannerEnv(string) []string {
	return trivyscanner.SecretScannerEnvironment()
}
func (trivySecretAdapter) RawSchema() string          { return trivyscanner.RedactedSecretRawSchema }
func (trivySecretAdapter) NormalizedSchema() string   { return evidence.ObservationsSchema }
func (trivySecretAdapter) NormalizedFilename() string { return "trivy-secret-normalized.json" }
func (trivySecretAdapter) TransformRaw(raw []byte) ([]byte, error) {
	return trivyscanner.RedactSecretOutput(raw)
}

// trivyMisconfigAdapter uses Trivy built-in policies over the immutable
// Dockerfile input boundary. Cause text is transformed before persistence for
// the same credential-containment reason as secret evidence.
type trivyMisconfigAdapter struct{ trivyAdapter }

func (trivyMisconfigAdapter) Command(work scancontract.WorkEnvelope, sourceDir, rawPath string) ([]string, error) {
	return trivyscanner.MisconfigSourceCommand(work, sourceDir, rawPath)
}
func (trivyMisconfigAdapter) Normalize(work scancontract.WorkEnvelope, raw []byte, _ string) (any, scancontract.ScanSummary, error) {
	scope := evidence.InputScopeIaCConfiguration
	if work.Target.Kind == scancontract.TargetFilesystemArchive {
		scope = evidence.InputScopeFullRepository
	}
	return trivyscanner.NormalizeMisconfigurationsWithScope(raw, scope)
}
func (trivyMisconfigAdapter) EngineDataDir(Config) string { return "" }
func (trivyMisconfigAdapter) ScannerEnv(string) []string {
	return trivyscanner.MisconfigScannerEnvironment()
}
func (trivyMisconfigAdapter) RawSchema() string          { return trivyscanner.RedactedMisconfigRawSchema }
func (trivyMisconfigAdapter) NormalizedSchema() string   { return evidence.ObservationsSchema }
func (trivyMisconfigAdapter) NormalizedFilename() string { return "trivy-misconfig-normalized.json" }
func (trivyMisconfigAdapter) TransformRaw(raw []byte) ([]byte, error) {
	return trivyscanner.RedactMisconfigOutput(raw)
}

// trivyImageAdapter scans a digest-pinned container image (offline OCI
// tarball or remote controlled-egress pull) with provisioned Trivy data.
type trivyImageAdapter struct{ trivyAdapter }

func (trivyImageAdapter) Command(work scancontract.WorkEnvelope, imageOrTarPath, rawPath string) ([]string, error) {
	return trivyscanner.ImageCommand(work, imageOrTarPath, rawPath)
}
func (trivyImageAdapter) Normalize(_ scancontract.WorkEnvelope, raw []byte, sourceRoot string) (any, scancontract.ScanSummary, error) {
	return trivyscanner.NormalizeImageWithSourceRoot(raw, sourceRoot)
}
func (trivyImageAdapter) RawFilename() string        { return "trivy-image-raw.json" }
func (trivyImageAdapter) NormalizedFilename() string { return "trivy-image-normalized.json" }

// grypeImageAdapter scans a digest-pinned container image with the
// provisioned Grype vulnerability database.
type grypeImageAdapter struct{ grypeAdapter }

func (grypeImageAdapter) Command(work scancontract.WorkEnvelope, imageOrTarPath, rawPath string) ([]string, error) {
	return grypescanner.ImageCommand(work, imageOrTarPath, rawPath)
}
func (grypeImageAdapter) Normalize(_ scancontract.WorkEnvelope, raw []byte, sourceRoot string) (any, scancontract.ScanSummary, error) {
	return grypescanner.NormalizeImageWithSourceRoot(raw, sourceRoot)
}
func (grypeImageAdapter) RawFilename() string        { return "grype-image-raw.json" }
func (grypeImageAdapter) NormalizedFilename() string { return "grype-image-normalized.json" }

// syftImageAdapter generates a CycloneDX SBOM from a digest-pinned container
// image (offline OCI tarball or remote controlled-egress pull).
type syftImageAdapter struct{ syftAdapter }

func (syftImageAdapter) Command(work scancontract.WorkEnvelope, imageOrTarPath, rawPath string) ([]string, error) {
	return syftscanner.ImageCommand(work, imageOrTarPath, rawPath)
}
func (syftImageAdapter) Normalize(_ scancontract.WorkEnvelope, raw []byte, sourceRoot string) (any, scancontract.ScanSummary, error) {
	return syftscanner.NormalizeImageWithSourceRoot(raw, sourceRoot)
}
func (syftImageAdapter) RawFilename() string        { return "syft-image-sbom.cdx.json" }
func (syftImageAdapter) NormalizedFilename() string { return "syft-image-normalized.json" }
