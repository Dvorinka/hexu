package scanworker

import (
	"context"
	"fmt"
	"strings"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
	"github.com/dvorinka/hexu/internal/scanner/osvscanner"
	"github.com/dvorinka/hexu/internal/scanner/syftscanner"
)

// scanAdapter is the worker's minimal executable-adapter boundary. Adapters
// plan argv and normalize bytes; execution remains in the worker backend and
// never goes through a shell.
type scanAdapter interface {
	ConfigSHA256() string
	EnginePath(Config) string
	VerifyVersion(context.Context, string, string) error
	Command(scancontract.WorkEnvelope, string, string) ([]string, error)
	Normalize([]byte, string) (evidence.NormalizedOutput, scancontract.ScanSummary, error)
	SuccessfulExit(int) bool
	ExitError(int, string) scancontract.ScanError
	RawFilename() string
	RawMediaType() string
	RawSchema() string
	NormalizedFilename() string
}

func adapterFor(work scancontract.WorkEnvelope) (scanAdapter, error) {
	switch {
	case work.ScanType == scancontract.ScanDependencyVulnerabilities && work.Engine.Name == "osv-scanner":
		return osvAdapter{}, nil
	case work.ScanType == scancontract.ScanSBOM && work.Engine.Name == "syft":
		return syftAdapter{}, nil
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
func (osvAdapter) Normalize(raw []byte, sourceRoot string) (evidence.NormalizedOutput, scancontract.ScanSummary, error) {
	return osvscanner.NormalizeWithSourceRoot(raw, sourceRoot)
}
func (osvAdapter) SuccessfulExit(code int) bool { return code == 0 || code == 1 }
func (osvAdapter) ExitError(code int, stderr string) scancontract.ScanError {
	return scannerExitScanError(code, stderr)
}
func (osvAdapter) RawFilename() string        { return "osv-raw.json" }
func (osvAdapter) RawMediaType() string       { return "application/json" }
func (osvAdapter) RawSchema() string          { return "osv-scanner-json/v2" }
func (osvAdapter) NormalizedFilename() string { return "osv-normalized.json" }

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
func (syftAdapter) Normalize(raw []byte, sourceRoot string) (evidence.NormalizedOutput, scancontract.ScanSummary, error) {
	return syftscanner.NormalizeWithSourceRoot(raw, sourceRoot)
}
func (syftAdapter) SuccessfulExit(code int) bool { return code == 0 }
func (syftAdapter) ExitError(code int, stderr string) scancontract.ScanError {
	return scanError("scanner_exit", fmt.Errorf("syft exited %d: %s", code, tail(strings.TrimSpace(stderr), 700)))
}
func (syftAdapter) RawFilename() string        { return "syft-sbom.cdx.json" }
func (syftAdapter) RawMediaType() string       { return "application/vnd.cyclonedx+json" }
func (syftAdapter) RawSchema() string          { return syftscanner.CycloneDXSchema }
func (syftAdapter) NormalizedFilename() string { return "syft-normalized.json" }
