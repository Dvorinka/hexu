package scanworker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

var osvVersionPattern = regexp.MustCompile(`(?m)^osv-scanner version:\s*v?([^\s]+)\s*$`)

// verifyOSVVersion executes only the engine's version endpoint and requires an
// exact version match. Compatible-version policy is deliberately absent in the
// initial worker because provenance must be exact.
func verifyOSVVersion(ctx context.Context, enginePath, want string) error {
	cmd := exec.CommandContext(ctx, enginePath, "--version")
	var stdout, stderr cappedBuffer
	stdout.limit = 64 * 1024
	stderr.limit = 64 * 1024
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("osv-scanner version check failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	matches := osvVersionPattern.FindStringSubmatch(stdout.String())
	if len(matches) != 2 {
		return fmt.Errorf("osv-scanner version output did not identify osv-scanner version")
	}
	if matches[1] != want {
		return fmt.Errorf("osv-scanner version %s does not exactly match required version %s", matches[1], want)
	}
	return nil
}

type cappedBuffer struct {
	bytes.Buffer
	limit    int64
	exceeded bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 || int64(b.Len()) < b.limit {
		remaining := b.limit - int64(b.Len())
		if int64(len(p)) <= remaining {
			_, _ = b.Buffer.Write(p)
		} else {
			_, _ = b.Buffer.Write(p[:remaining])
			b.exceeded = true
		}
	} else {
		b.exceeded = true
	}
	return len(p), nil
}

type processResult struct {
	ExitCode     int
	OutputCapped bool
	// OOMKilled is set only by the cgroup-backed sandbox when the kernel
	// OOM-killed the scan scope; OSV exit codes alone cannot distinguish it.
	OOMKilled  bool
	Err        error
	ContextErr error
	Stdout     string
	Stderr     string
}

func executeProcess(ctx context.Context, argv []string, dir string, outputCap int64, scannerEnv []string) processResult {
	if len(argv) == 0 {
		return processResult{ExitCode: -1, Err: errors.New("empty process argv")}
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = dir
	if len(scannerEnv) > 0 {
		cmd.Env = append(os.Environ(), scannerEnv...)
	}
	var stdout, stderr cappedBuffer
	stdout.limit = outputCap
	stderr.limit = outputCap
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	result := processResult{
		ExitCode:     0,
		OutputCapped: stdout.exceeded || stderr.exceeded,
		Err:          err,
		ContextErr:   ctx.Err(),
		Stdout:       stdout.String(),
		Stderr:       stderr.String(),
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			result.ExitCode = exitErr.ExitCode()
		} else {
			result.ExitCode = -1
		}
	}
	return result
}

var syftVersionPattern = regexp.MustCompile(`(?m)^syft\s+v?([^\s]+)\s*$`)

// verifySyftVersion executes only Syft's version endpoint and requires an
// exact version match for the same provenance reason as OSV-Scanner.
func verifySyftVersion(ctx context.Context, enginePath, want string) error {
	cmd := exec.CommandContext(ctx, enginePath, "--version")
	var stdout, stderr cappedBuffer
	stdout.limit = 64 * 1024
	stderr.limit = 64 * 1024
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("syft version check failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	matches := syftVersionPattern.FindStringSubmatch(stdout.String())
	if len(matches) != 2 {
		return fmt.Errorf("syft version output did not identify syft version")
	}
	if matches[1] != want {
		return fmt.Errorf("syft version %s does not exactly match required version %s", matches[1], want)
	}
	return nil
}

// verifyTrivyVersion executes only Trivy's version endpoint and requires an
// exact version match for the same provenance reason as OSV-Scanner.
func verifyTrivyVersion(ctx context.Context, enginePath, want string) error {
	cmd := exec.CommandContext(ctx, enginePath, "version", "--format", "json")
	var stdout, stderr cappedBuffer
	stdout.limit = 64 * 1024
	stderr.limit = 64 * 1024
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("trivy version check failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	var report struct {
		Version string `json:"Version"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil || report.Version == "" {
		return fmt.Errorf("trivy version output did not identify trivy version")
	}
	if report.Version != want {
		return fmt.Errorf("trivy version %s does not exactly match required version %s", report.Version, want)
	}
	return nil
}

var grypeVersionPattern = regexp.MustCompile(`(?m)^Version:\s+v?([^\s]+)\s*$`)

// verifyGrypeVersion executes only Grype's version endpoint and requires an
// exact version match for the same provenance reason as OSV-Scanner.
func verifyGrypeVersion(ctx context.Context, enginePath, want string) error {
	cmd := exec.CommandContext(ctx, enginePath, "version")
	var stdout, stderr cappedBuffer
	stdout.limit = 64 * 1024
	stderr.limit = 64 * 1024
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("grype version check failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	matches := grypeVersionPattern.FindStringSubmatch(stdout.String())
	if len(matches) != 2 {
		return fmt.Errorf("grype version output did not identify grype version")
	}
	if matches[1] != want {
		return fmt.Errorf("grype version %s does not exactly match required version %s", matches[1], want)
	}
	return nil
}
