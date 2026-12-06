package updateworker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/dvorinka/hexu/internal/updatecontract"
)

type renovateReport struct {
	Repositories map[string]renovateRepositoryReport `json:"repositories"`
	Warnings     []string                            `json:"warnings"`
	PullRequest  *renovatePullRequest                `json:"pullRequest"`
}

type renovateRepositoryReport struct {
	Branches     []renovateBranch                 `json:"branches"`
	PackageFiles map[string][]renovatePackageFile `json:"packageFiles"`
}

type renovateBranch struct {
	BranchName string               `json:"branchName"`
	Branch     string               `json:"branch"`
	GroupName  string               `json:"groupName"`
	PRNo       int                  `json:"prNo"`
	PRNumber   int                  `json:"prNumber"`
	PRURL      string               `json:"prUrl"`
	PRURLAlt   string               `json:"prURL"`
	HeadSHA    string               `json:"headSha"`
	HeadSHAAlt string               `json:"headSHA"`
	PR         *renovatePullRequest `json:"pr"`
	Upgrades   []renovateUpgrade    `json:"upgrades"`
}

type renovatePullRequest struct {
	Number     int    `json:"number"`
	URL        string `json:"url"`
	HeadSHA    string `json:"headSha"`
	HeadSHAAlt string `json:"headSHA"`
	Branch     string `json:"branch"`
}

type renovateUpgrade struct {
	DepName        string `json:"depName"`
	PackageName    string `json:"packageName"`
	Datasource     string `json:"datasource"`
	Manager        string `json:"manager"`
	CurrentValue   string `json:"currentValue"`
	CurrentVersion string `json:"currentVersion"`
	NewValue       string `json:"newValue"`
	NewVersion     string `json:"newVersion"`
	UpdateType     string `json:"updateType"`
	PackageFile    string `json:"packageFile"`
	SourcePath     string `json:"sourcePath"`
	BranchName     string `json:"branchName"`
	GroupName      string `json:"groupName"`
	RiskNotes      string `json:"riskNotes"`
	Warning        string `json:"warning"`
}

type renovatePackageFile struct {
	PackageFile string               `json:"packageFile"`
	Deps        []renovatePackageDep `json:"deps"`
}

type renovatePackageDep struct {
	DepName        string            `json:"depName"`
	PackageName    string            `json:"packageName"`
	Manager        string            `json:"manager"`
	Datasource     string            `json:"datasource"`
	CurrentValue   string            `json:"currentValue"`
	CurrentVersion string            `json:"currentVersion"`
	Updates        []renovateUpgrade `json:"updates"`
}

// ParseRenovatePlanReport parses a Renovate file report JSON document into a validated
// HEXU plan artifact and deterministic SHA-256 plan digest.
func ParseRenovatePlanReport(raw []byte, grouping updatecontract.GroupingPolicy, extraWarnings []string) (updatecontract.PlanArtifact, string, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return updatecontract.PlanArtifact{}, "", fmt.Errorf("renovate plan report is empty")
	}
	normalizedGrouping, err := updatecontract.NormalizeGroupingPolicy(string(grouping))
	if err != nil {
		return updatecontract.PlanArtifact{}, "", err
	}

	var report renovateReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return updatecontract.PlanArtifact{}, "", fmt.Errorf("decode renovate report: %w", err)
	}
	if report.Repositories == nil {
		return updatecontract.PlanArtifact{}, "", fmt.Errorf("renovate report missing repositories object")
	}

	candidates := make([]updatecontract.PlanCandidate, 0)
	repoKeys := make([]string, 0, len(report.Repositories))
	for key := range report.Repositories {
		repoKeys = append(repoKeys, key)
	}
	sort.Strings(repoKeys)

	for _, key := range repoKeys {
		repo := report.Repositories[key]
		fromBranches := extractBranchCandidates(repo.Branches)
		if len(fromBranches) > 0 {
			candidates = append(candidates, fromBranches...)
			continue
		}
		candidates = append(candidates, extractPackageFileCandidates(repo.PackageFiles, normalizedGrouping)...)
	}

	warnings := mergeReportWarnings(extraWarnings, report.Warnings)
	plan := updatecontract.PlanArtifact{
		Schema:     updatecontract.PlanArtifactSchema,
		Candidates: candidates,
		Warnings:   warnings,
	}
	if err := plan.Validate(); err != nil {
		return updatecontract.PlanArtifact{}, "", fmt.Errorf("validate plan artifact: %w", err)
	}
	if err := updatecontract.ValidatePlanGrouping(normalizedGrouping, plan); err != nil {
		return updatecontract.PlanArtifact{}, "", fmt.Errorf("plan grouping policy violation: %w", err)
	}
	digest, err := plan.ComputePlanDigest()
	if err != nil {
		return updatecontract.PlanArtifact{}, "", err
	}
	return plan, digest, nil
}

func extractBranchCandidates(branches []renovateBranch) []updatecontract.PlanCandidate {
	out := make([]updatecontract.PlanCandidate, 0)
	for _, branch := range branches {
		branchName := firstNonEmpty(branch.BranchName, branch.Branch)
		for _, upg := range branch.Upgrades {
			pkg := firstNonEmpty(upg.PackageName, upg.DepName)
			eco := normalizeEcosystem(firstNonEmpty(upg.Manager, upg.Datasource))
			candBranch := firstNonEmpty(upg.BranchName, branchName, defaultBranchSlug(eco, pkg))
			srcPath := strings.TrimPrefix(strings.TrimSpace(firstNonEmpty(upg.PackageFile, upg.SourcePath)), "./")
			out = append(out, updatecontract.PlanCandidate{
				PackageName: pkg,
				Ecosystem:   eco,
				FromVersion: firstNonEmpty(upg.CurrentVersion, upg.CurrentValue, "unknown"),
				ToVersion:   firstNonEmpty(upg.NewVersion, upg.NewValue),
				UpdateType:  normalizeUpdateType(upg.UpdateType),
				Branch:      candBranch,
				SourcePath:  srcPath,
				RiskNotes:   firstNonEmpty(upg.RiskNotes, upg.Warning),
				GroupName:   firstNonEmpty(upg.GroupName, branch.GroupName),
			})
		}
	}
	return out
}

func extractPackageFileCandidates(packageFiles map[string][]renovatePackageFile, grouping updatecontract.GroupingPolicy) []updatecontract.PlanCandidate {
	managers := make([]string, 0, len(packageFiles))
	for manager := range packageFiles {
		managers = append(managers, manager)
	}
	sort.Strings(managers)

	out := make([]updatecontract.PlanCandidate, 0)
	for _, manager := range managers {
		for _, pf := range packageFiles[manager] {
			for _, dep := range pf.Deps {
				for _, upg := range dep.Updates {
					pkg := firstNonEmpty(upg.PackageName, upg.DepName, dep.PackageName, dep.DepName)
					eco := normalizeEcosystem(firstNonEmpty(upg.Manager, dep.Manager, manager, upg.Datasource, dep.Datasource))
					srcPath := strings.TrimPrefix(strings.TrimSpace(firstNonEmpty(upg.PackageFile, upg.SourcePath, pf.PackageFile)), "./")
					groupName := upg.GroupName
					if groupName == "" {
						switch grouping {
						case updatecontract.GroupingEcosystem:
							groupName = eco + "-dependencies"
						case updatecontract.GroupingAll:
							groupName = "all-dependencies"
						}
					}
					branch := firstNonEmpty(upg.BranchName, defaultGroupedBranch(groupName, eco, pkg))
					out = append(out, updatecontract.PlanCandidate{
						PackageName: pkg,
						Ecosystem:   eco,
						FromVersion: firstNonEmpty(upg.CurrentVersion, dep.CurrentVersion, upg.CurrentValue, dep.CurrentValue, "unknown"),
						ToVersion:   firstNonEmpty(upg.NewVersion, upg.NewValue),
						UpdateType:  normalizeUpdateType(upg.UpdateType),
						Branch:      branch,
						SourcePath:  srcPath,
						RiskNotes:   firstNonEmpty(upg.RiskNotes, upg.Warning),
						GroupName:   groupName,
					})
				}
			}
		}
	}
	return out
}

// ExtractPullRequestEvidence extracts and strictly validates PR metadata from a
// Renovate apply report. It fails closed when any immutable field is missing.
func ExtractPullRequestEvidence(raw []byte, expectedBranch string) (updatecontract.PullRequestEvidence, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return updatecontract.PullRequestEvidence{}, fmt.Errorf("renovate apply report is empty")
	}
	var report renovateReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return updatecontract.PullRequestEvidence{}, fmt.Errorf("decode renovate apply report: %w", err)
	}

	var candidates []updatecontract.PullRequestEvidence
	if report.PullRequest != nil {
		candidates = append(candidates, buildPRFromNested(report.PullRequest, ""))
	}

	repoKeys := make([]string, 0, len(report.Repositories))
	for key := range report.Repositories {
		repoKeys = append(repoKeys, key)
	}
	sort.Strings(repoKeys)

	for _, key := range repoKeys {
		for _, branch := range report.Repositories[key].Branches {
			branchName := firstNonEmpty(branch.BranchName, branch.Branch)
			var nested updatecontract.PullRequestEvidence
			if branch.PR != nil {
				nested = buildPRFromNested(branch.PR, branchName)
			}
			ev := updatecontract.PullRequestEvidence{
				Number:  firstPositive(branch.PRNo, branch.PRNumber, nested.Number),
				URL:     firstNonEmpty(branch.PRURL, branch.PRURLAlt, nested.URL),
				HeadSHA: strings.ToLower(firstNonEmpty(branch.HeadSHA, branch.HeadSHAAlt, nested.HeadSHA)),
				Branch:  firstNonEmpty(nested.Branch, branchName),
			}
			if ev.Number > 0 || ev.URL != "" || ev.HeadSHA != "" {
				candidates = append(candidates, ev)
			}
		}
	}

	trimmedExpected := strings.TrimSpace(expectedBranch)
	for _, ev := range candidates {
		if trimmedExpected != "" && ev.Branch != trimmedExpected {
			continue
		}
		if err := ev.Validate(); err == nil {
			return ev, nil
		}
	}
	for _, ev := range candidates {
		if trimmedExpected == "" {
			if err := ev.Validate(); err != nil {
				return updatecontract.PullRequestEvidence{}, fmt.Errorf("invalid pull request evidence in renovate report: %w", err)
			}
		}
	}
	return updatecontract.PullRequestEvidence{}, fmt.Errorf("no valid pull request evidence found in renovate report")
}

func buildPRFromNested(pr *renovatePullRequest, fallbackBranch string) updatecontract.PullRequestEvidence {
	return updatecontract.PullRequestEvidence{
		Number:  pr.Number,
		URL:     strings.TrimSpace(pr.URL),
		HeadSHA: strings.ToLower(strings.TrimSpace(firstNonEmpty(pr.HeadSHA, pr.HeadSHAAlt))),
		Branch:  firstNonEmpty(pr.Branch, fallbackBranch),
	}
}

func mergeReportWarnings(extra, fromReport []string) []string {
	seen := map[string]bool{}
	merged := make([]string, 0, len(extra)+len(fromReport))
	for _, list := range [][]string{extra, fromReport} {
		for _, item := range list {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" || len(trimmed) > 512 || strings.ContainsRune(trimmed, 0) || seen[trimmed] {
				continue
			}
			seen[trimmed] = true
			merged = append(merged, trimmed)
			if len(merged) >= 64 {
				return merged
			}
		}
	}
	return merged
}

func normalizeEcosystem(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "unknown":
		return "unknown"
	case "gomod", "go", "golang":
		return "golang"
	case "pip_requirements", "pipenv", "poetry", "pep621", "pip_setup", "pypi":
		return "pypi"
	case "cargo", "crates":
		return "cargo"
	case "npm":
		return "npm"
	case "dockerfile", "docker-compose", "docker":
		return "docker"
	case "bundler", "rubygems":
		return "rubygems"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func normalizeUpdateType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "patch", "minor", "major", "digest", "pin":
		return strings.ToLower(strings.TrimSpace(raw))
	case "pindigest", "pin-digest":
		return "pin"
	default:
		return "unknown"
	}
}

func defaultBranchSlug(eco, pkg string) string {
	safePkg := strings.NewReplacer("/", "-", "@", "", " ", "-", ":", "-").Replace(strings.TrimSpace(pkg))
	if safePkg == "" {
		safePkg = "update"
	}
	if eco != "" {
		return "renovate/" + eco + "-" + safePkg
	}
	return "renovate/" + safePkg
}

func defaultGroupedBranch(groupName, eco, pkg string) string {
	if strings.TrimSpace(groupName) != "" {
		return "renovate/" + strings.NewReplacer(" ", "-").Replace(strings.TrimSpace(groupName))
	}
	return defaultBranchSlug(eco, pkg)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func firstPositive(values ...int) int {
	for _, value := range values {
		if value > 0 {
			return value
		}
	}
	return 0
}
