package updateworker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"strings"

	"github.com/dvorinka/hexu/internal/updatecontract"
)

type ecosystemGroupRule struct {
	Managers  []string
	GroupName string
}

var defaultEcosystemGroupRules = []ecosystemGroupRule{
	{Managers: []string{"npm"}, GroupName: "npm-dependencies"},
	{Managers: []string{"gomod"}, GroupName: "golang-dependencies"},
	{Managers: []string{"cargo"}, GroupName: "cargo-dependencies"},
	{Managers: []string{"pip_requirements", "pipenv", "poetry", "pep621", "pip_setup"}, GroupName: "pypi-dependencies"},
	{Managers: []string{"bundler"}, GroupName: "rubygems-dependencies"},
	{Managers: []string{"composer"}, GroupName: "composer-dependencies"},
	{Managers: []string{"nuget"}, GroupName: "nuget-dependencies"},
	{Managers: []string{"maven", "gradle"}, GroupName: "maven-dependencies"},
	{Managers: []string{"dockerfile", "docker-compose"}, GroupName: "docker-dependencies"},
	{Managers: []string{"github-actions"}, GroupName: "github-actions-dependencies"},
}

// BuildRenovateConfig builds a hardened Renovate JSON config from a leased WorkEnvelope.
// Policy fields are sanitized via updatecontract.SanitizeRepoConfig, and ADR 0002 invariants
// (automerge disabled, hooks/scripts disabled, phase isolation, grouping) are forced last.
func BuildRenovateConfig(work updatecontract.WorkEnvelope, repoDir, reportPath, repository string) ([]byte, []string, error) {
	if err := work.Validate(); err != nil {
		return nil, nil, fmt.Errorf("invalid work envelope: %w", err)
	}
	if !work.Isolation.AutomergeForbidden || !work.Isolation.HooksDisabled {
		return nil, nil, fmt.Errorf("isolation policy forbids automerge-enabled or hooks-enabled execution")
	}
	if strings.TrimSpace(reportPath) == "" || strings.ContainsRune(reportPath, 0) {
		return nil, nil, fmt.Errorf("renovate report path is invalid")
	}

	root := map[string]any{}
	var warnings []string
	if len(bytes.TrimSpace(work.Policy)) > 0 {
		sanitized, warn, err := updatecontract.SanitizeRepoConfig(work.Policy)
		if err != nil {
			return nil, nil, fmt.Errorf("sanitize work policy: %w", err)
		}
		warnings = warn
		if err := json.Unmarshal(sanitized, &root); err != nil {
			return nil, nil, fmt.Errorf("decode sanitized policy: %w", err)
		}
	}

	// Strip case-variants of control-plane-owned keys so policy cannot shadow enforced settings.
	deleteCaseInsensitive(root,
		"automerge",
		"platformautomerge",
		"onboarding",
		"requireconfig",
		"allowpostupgradecommandtemplating",
		"allowscripts",
		"reporttype",
		"reportpath",
		"platform",
		"dryrun",
		"repositories",
		"includepaths",
	)

	targetPaths, err := updatecontract.NormalizeTargetPaths(work.TargetPaths)
	if err != nil {
		return nil, nil, err
	}
	if len(targetPaths) > 0 {
		includePaths := make([]string, 0, len(targetPaths))
		for _, t := range targetPaths {
			if t == "." {
				includePaths = append(includePaths, "*")
			} else {
				includePaths = append(includePaths, t+"/**")
			}
		}
		root["includePaths"] = includePaths
	}

	grouping, err := updatecontract.NormalizeGroupingPolicy(string(work.Grouping))
	if err != nil {
		return nil, nil, err
	}
	if grouping != updatecontract.GroupingNone {
		rules, err := existingPackageRules(root)
		if err != nil {
			return nil, nil, err
		}
		switch grouping {
		case updatecontract.GroupingEcosystem:
			for _, spec := range defaultEcosystemGroupRules {
				rules = append(rules, map[string]any{
					"matchManagers": spec.Managers,
					"groupName":     spec.GroupName,
				})
			}
		case updatecontract.GroupingAll:
			rules = append(rules, map[string]any{
				"matchPackagePatterns": []string{".*"},
				"groupName":            "all-dependencies",
			})
		}
		root["packageRules"] = rules
	}

	root["automerge"] = false
	root["platformAutomerge"] = false
	// Renovate 39 defaults minimumReleaseAge to 3 days, which makes it
	// POST a renovate/stability-days commit status per branch. Brokered
	// installation tokens are not granted statuses:write, the 403 is
	// caught as repository-changed, and the whole repo run aborts after
	// the first branches. Pin it off; HEXU's own approval gate is the
	// stability control, not Renovate's.
	root["minimumReleaseAge"] = 0
	root["onboarding"] = false
	root["requireConfig"] = "ignored"
	root["allowPostUpgradeCommandTemplating"] = false
	root["allowScripts"] = false
	root["reportType"] = "file"
	root["reportPath"] = reportPath

	switch work.Phase {
	case updatecontract.PhasePlan:
		if strings.TrimSpace(repoDir) == "" || strings.ContainsRune(repoDir, 0) {
			return nil, nil, fmt.Errorf("plan phase requires materialized repo directory")
		}
		dryRun := "lookup"
		if work.Isolation.NetworkPolicy == "none" {
			dryRun = "extract"
		}
		root["platform"] = "local"
		root["dryRun"] = dryRun
		// No "repositories" key: Renovate rejects a repositories list
		// when platform=local ("repositories list not supported when
		// platform=local"); local mode operates on the process working
		// directory, which the runner sets to the materialized repo.
	case updatecontract.PhaseApply:
		trimmedRepo := strings.TrimSpace(repository)
		if trimmedRepo == "" || strings.ContainsAny(trimmedRepo, " \t\r\n\x00") {
			return nil, nil, fmt.Errorf("apply phase requires valid brokered repository slug")
		}
		root["platform"] = "github"
		root["repositories"] = []string{trimmedRepo}
	default:
		return nil, nil, fmt.Errorf("unsupported update phase %q", work.Phase)
	}

	encoded, err := json.Marshal(root)
	if err != nil {
		return nil, nil, fmt.Errorf("encode renovate config: %w", err)
	}
	return encoded, warnings, nil
}

func existingPackageRules(root map[string]any) ([]any, error) {
	var existingKey string
	var raw any
	for k, v := range root {
		if strings.EqualFold(strings.TrimSpace(k), "packageRules") {
			existingKey = k
			raw = v
			break
		}
	}
	if existingKey == "" {
		return []any{}, nil
	}
	if existingKey != "packageRules" {
		delete(root, existingKey)
	}
	rules, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("renovate policy packageRules must be an array")
	}
	return rules, nil
}

func deleteCaseInsensitive(m map[string]any, targets ...string) {
	drop := make(map[string]bool, len(targets))
	for _, t := range targets {
		drop[strings.ToLower(t)] = true
	}
	maps.DeleteFunc(m, func(k string, _ any) bool {
		return drop[strings.ToLower(strings.TrimSpace(k))]
	})
}
