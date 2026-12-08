package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dvorinka/hexu/internal/ciscan"
	"github.com/dvorinka/hexu/internal/remediation"
	"github.com/dvorinka/hexu/internal/store"
)

// fixTargetOSVRounds bounds how often a target that OSV still reports as
// affected is raised to a version fixing those advisories too.
const fixTargetOSVRounds = 3

// fixTargetBlock explains why a dependency bump stays in the tracking issue
// instead of becoming a pull request.
type fixTargetBlock struct {
	status int
	code   string
	reason string
}

func (b *fixTargetBlock) Error() string { return b.reason }

// vetFixTarget decides whether a manifest bump of the dependency behind
// sample to target can be proposed as a pull request. It refuses bumps whose
// lockfile HEXU cannot regenerate, then re-checks the target against OSV and
// raises it to a version that also fixes any advisory affecting the target.
// For Go modules the bump is allowed only when go.sum already records the
// verified version. loadFile reads a repository file at the base branch.
func (s *Server) vetFixTarget(ctx context.Context, sample store.PortfolioFinding, sourcePath, target string, loadFile func(string) (string, error)) (string, *fixTargetBlock) {
	goSource := remediation.IsGoModuleSource(sourcePath)
	if goSource && sample.PackageName == "stdlib" {
		return "", &fixTargetBlock{http.StatusConflict, "toolchain_upgrade_required",
			fmt.Sprintf("the Go standard library is fixed by building with Go %s or later: raise the toolchain line in %s and the Go version of the CI and build images", target, sourcePath)}
	}
	lockfile, regenerate, stale := remediation.LockfileGate(sourcePath)
	if stale && !goSource {
		return "", &fixTargetBlock{http.StatusConflict, "lockfile_regeneration_required",
			fmt.Sprintf("%s must be regenerated (`%s`) for the bump to take effect, and HEXU cannot run package managers yet", lockfile, regenerate)}
	}
	verified, block := s.verifyFixTarget(ctx, sample, target)
	if block != nil {
		return "", block
	}
	if stale {
		goSum, err := loadFile(lockfile)
		if err != nil || !remediation.GoSumHasVersion(goSum, sample.PackageName, verified) {
			module := sample.PackageName + "@" + goModuleVersion(verified)
			return "", &fixTargetBlock{http.StatusConflict, "lockfile_regeneration_required",
				fmt.Sprintf("%s has no checksums for %s; run `go get %s && go mod tidy`", lockfile, module, module)}
		}
	}
	return verified, nil
}

// verifyFixTarget re-queries OSV for target and, when the target is itself
// affected, climbs to the safest version fixing those advisories too. It
// fails closed: an unverifiable or still-affected target is never proposed.
func (s *Server) verifyFixTarget(ctx context.Context, sample store.PortfolioFinding, target string) (string, *fixTargetBlock) {
	if strings.TrimSpace(sample.PackagePURL) == "" {
		return "", &fixTargetBlock{http.StatusConflict, "fix_target_unverified",
			fmt.Sprintf("cannot verify %s@%s against OSV without a package URL", sample.PackageName, target)}
	}
	client := &http.Client{Timeout: 30 * time.Second}
	for range fixTargetOSVRounds {
		var warnings []string
		hits, err := ciscan.QueryOSVBatch(ctx, client, s.Cfg.OSVBaseURL, []ciscan.Package{{
			Ecosystem: sample.Ecosystem, Name: sample.PackageName, Version: target,
			PURL: remediation.PURLWithVersion(sample.PackagePURL, target),
		}}, &warnings)
		if err != nil {
			return "", &fixTargetBlock{http.StatusBadGateway, "osv_unavailable",
				fmt.Sprintf("could not verify %s@%s against OSV: %v", sample.PackageName, target, err)}
		}
		if len(hits) == 0 {
			return target, nil
		}
		ids := make([]string, 0, len(hits))
		fixed := make([][]string, 0, len(hits))
		for _, h := range hits {
			ids = append(ids, h.VulnerabilityID)
			fixed = append(fixed, h.FixedVersions)
		}
		next := remediation.SelectSafeFixedVersionForGroup(target, fixed)
		if !remediation.VersionGreater(next, target) {
			return "", &fixTargetBlock{http.StatusConflict, "fix_target_affected",
				fmt.Sprintf("%s@%s is itself affected by %s with no later fix", sample.PackageName, target, strings.Join(ids, ", "))}
		}
		target = next
	}
	return "", &fixTargetBlock{http.StatusConflict, "fix_target_affected",
		fmt.Sprintf("OSV still reports advisories for %s after %d upgrade rounds", sample.PackageName, fixTargetOSVRounds)}
}

func goModuleVersion(version string) string {
	if strings.HasPrefix(version, "v") {
		return version
	}
	return "v" + version
}
