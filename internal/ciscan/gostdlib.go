package ciscan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	packageurl "github.com/package-url/packageurl-go"
	"golang.org/x/mod/semver"

	"github.com/dvorinka/hexu/internal/deps"
)

// goModule is a parsed go.mod whose standard library the scan assesses.
type goModule struct {
	rel        string
	dir        string
	sourceType string
	minimum    string
}

// goStdlibPackages reports the Go standard library each module builds
// against. Only the build toolchain is evidence of that: go.mod's go and
// toolchain lines are minimums, and builds often use a newer patch release,
// so a module without a usable toolchain gets a warning instead of a guess.
func goStdlibPackages(ctx context.Context, lookup func(context.Context, string, bool) (string, error), offline bool, modules []goModule, warnings *[]string) []Package {
	var out []Package
	for _, m := range modules {
		name, err := lookup(ctx, m.dir, offline)
		version := deps.GoReleaseVersion(name)
		switch {
		case errors.Is(err, exec.ErrNotFound):
			*warnings = append(*warnings, fmt.Sprintf("Go standard library not assessed for %s: no Go toolchain on PATH", m.rel))
			continue
		case err != nil:
			*warnings = append(*warnings, fmt.Sprintf("Go standard library not assessed for %s: go env GOVERSION: %v", m.rel, err))
			continue
		case version == "":
			*warnings = append(*warnings, fmt.Sprintf("Go standard library not assessed for %s: %q is not a Go release", m.rel, strings.TrimSpace(name)))
			continue
		}
		// The go command switches up to the module's minimum toolchain, so a
		// local toolchain older than that minimum never builds the module.
		if m.minimum != "" && semver.Compare("v"+m.minimum, "v"+version) > 0 {
			version = m.minimum
		}
		out = append(out, Package{
			Ecosystem:        packageurl.TypeGolang,
			Name:             "stdlib",
			Version:          version,
			PURL:             "pkg:golang/stdlib@" + version,
			SourcePath:       m.rel,
			SourceType:       m.sourceType,
			DependencyGroups: []string{deps.ScopeRuntime},
		})
	}
	return out
}

// goToolchainVersion asks the go command which toolchain builds the module in
// dir, honouring GOTOOLCHAIN the way the build does. Offline scans pin
// GOTOOLCHAIN=local so the go command never downloads a toolchain.
func goToolchainVersion(ctx context.Context, dir string, offline bool) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "env", "GOVERSION")
	cmd.Dir = dir
	cmd.Env = os.Environ()
	if offline {
		cmd.Env = append(cmd.Env, "GOTOOLCHAIN=local")
	}
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && len(exitErr.Stderr) > 0 {
			return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(exitErr.Stderr)))
		}
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}
