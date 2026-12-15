package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

const (
	maxListLimit     = 200
	maxPageLimit     = 500
	maxPageOffset    = 1_000_000
	defaultListLimit = 100
	defaultSBOMLimit = 50
	defaultPageLimit = 200
)

type argumentKind int

const (
	stringArgument argumentKind = iota
	integerArgument
)

type argumentSpec struct {
	name         string
	description  string
	kind         argumentKind
	required     bool
	uuid         bool
	minimum      int64
	maximum      int64
	defaultValue int64
	hasDefault   bool
}

type toolDefinition struct {
	name        string
	title       string
	description string
	write       bool
	arguments   []argumentSpec
	validate    func(map[string]any) error
	endpoint    func(map[string]any) (string, url.Values)
	postBody    func(map[string]any) (string, map[string]any)
	transform   func(map[string]any) (map[string]any, error)
	summarize   func(map[string]any) string
}

func uuidArgument(name, description string) argumentSpec {
	return argumentSpec{name: name, description: description, kind: stringArgument, required: true, uuid: true}
}

func optionalUUIDArgument(name, description string) argumentSpec {
	return argumentSpec{name: name, description: description, kind: stringArgument, uuid: true}
}

func limitArgument(maximum, defaultValue int64) argumentSpec {
	return argumentSpec{
		name: "limit", description: "Maximum rows to return.", kind: integerArgument,
		minimum: 1, maximum: maximum, defaultValue: defaultValue, hasDefault: true,
	}
}

func offsetArgument() argumentSpec {
	return argumentSpec{
		name: "offset", description: "Zero-based row offset.", kind: integerArgument,
		minimum: 0, maximum: maxPageOffset, defaultValue: 0, hasDefault: true,
	}
}

func pageArguments() []argumentSpec {
	return []argumentSpec{limitArgument(maxPageLimit, defaultPageLimit), offsetArgument()}
}

func idAndPageArguments(idName, idDescription string) []argumentSpec {
	return append([]argumentSpec{uuidArgument(idName, idDescription)}, pageArguments()...)
}

func noTransform(object map[string]any) (map[string]any, error) { return object, nil }

func endpointOnly(path string) func(map[string]any) (string, url.Values) {
	return func(map[string]any) (string, url.Values) { return path, nil }
}

func uuidEndpoint(template, argument string) func(map[string]any) (string, url.Values) {
	return func(args map[string]any) (string, url.Values) {
		return fmt.Sprintf(template, args[argument].(string)), nil
	}
}

func limitEndpoint(path string) func(map[string]any) (string, url.Values) {
	return func(args map[string]any) (string, url.Values) {
		return path, url.Values{"limit": []string{integerString(args, "limit")}}
	}
}

func pagedEndpoint(template, argument string) func(map[string]any) (string, url.Values) {
	return func(args map[string]any) (string, url.Values) {
		return fmt.Sprintf(template, args[argument].(string)), url.Values{
			"limit":  []string{integerString(args, "limit")},
			"offset": []string{integerString(args, "offset")},
		}
	}
}

func intelligenceMatchesEndpoint(args map[string]any) (string, url.Values) {
	query := url.Values{
		"limit":  []string{integerString(args, "limit")},
		"offset": []string{integerString(args, "offset")},
	}
	if projectID, ok := args["project_id"].(string); ok && projectID != "" {
		query.Set("project_id", projectID)
	}
	for _, key := range []string{"signal", "source", "ecosystem", "sort", "q"} {
		if value, ok := args[key].(string); ok && strings.TrimSpace(value) != "" {
			query.Set(key, strings.TrimSpace(value))
		}
	}
	return "/api/v1/intelligence/matches", query
}

func intelligenceItemsEndpoint(args map[string]any) (string, url.Values) {
	query := url.Values{
		"limit":  []string{integerString(args, "limit")},
		"offset": []string{integerString(args, "offset")},
	}
	for _, key := range []string{"source", "kind", "matched_only", "q", "sort"} {
		if value, ok := args[key].(string); ok && strings.TrimSpace(value) != "" {
			query.Set(key, strings.TrimSpace(value))
		}
	}
	return "/api/v1/intelligence/items", query
}

func sbomsEndpoint(args map[string]any) (string, url.Values) {
	query := url.Values{
		"limit":  []string{integerString(args, "limit")},
		"offset": []string{integerString(args, "offset")},
	}
	if projectID, ok := args["project_id"].(string); ok && projectID != "" {
		query.Set("project_id", projectID)
	}
	return "/api/v1/sboms", query
}

func projectReportEndpoint(args map[string]any) (string, url.Values) {
	return fmt.Sprintf("/api/v1/projects/%s/report", args["project_id"].(string)), url.Values{
		"format": []string{"json"},
	}
}

func projectFilteredListEndpoint(path string, extraKeys ...string) func(map[string]any) (string, url.Values) {
	return func(args map[string]any) (string, url.Values) {
		query := url.Values{"limit": []string{integerString(args, "limit")}}
		if projectID, ok := args["project_id"].(string); ok && projectID != "" {
			query.Set("project_id", projectID)
		}
		for _, key := range extraKeys {
			if key == "offset" {
				if _, exists := args["offset"]; exists {
					query.Set("offset", integerString(args, "offset"))
				}
				continue
			}
			if value, ok := args[key].(string); ok && strings.TrimSpace(value) != "" {
				query.Set(key, strings.TrimSpace(value))
			}
		}
		return path, query
	}
}

func dependencyGraphEndpoint(args map[string]any) (string, url.Values) {
	query := url.Values{}
	if snapshotID, ok := args["snapshot_id"].(string); ok && snapshotID != "" {
		query.Set("snapshot_id", snapshotID)
	}
	return fmt.Sprintf("/api/v1/projects/%s/dependency-graph", args["project_id"].(string)), query
}

func artifactMetadata(object map[string]any) (map[string]any, error) {
	request, ok := object["scan_request"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("HEXU API response did not contain scan request metadata")
	}
	artifacts, ok := object["artifacts"].([]any)
	if !ok {
		return nil, fmt.Errorf("HEXU API response did not contain scan artifact metadata")
	}
	return map[string]any{
		"scan_request_id": request["id"],
		"artifacts":       artifacts,
		"count":           len(artifacts),
	}, nil
}

func tools() []toolDefinition {
	return []toolDefinition{
		{
			name: "hexu_overview", title: "HEXU overview",
			description: "Read organization overview counts from HEXU.",
			endpoint:    endpointOnly("/api/v1/overview"), transform: noTransform,
			summarize: fixedSummary("HEXU overview returned."),
		},
		{
			name: "hexu_list_projects", title: "List HEXU projects",
			description: "List projects visible to the configured HEXU API token.",
			endpoint:    endpointOnly("/api/v1/projects"), transform: noTransform,
			summarize: listSummary("projects", "project"),
		},
		{
			name: "hexu_get_project_inventory", title: "Get project inventory",
			description: "Read a project's latest repository inventory, manifest ingestion evidence, and one bounded page of normalized dependencies.",
			arguments:   idAndPageArguments("project_id", "Project UUID."), endpoint: pagedEndpoint("/api/v1/projects/%s/inventory", "project_id"), transform: noTransform,
			summarize: inventorySummary,
		},
		{
			name: "hexu_list_jobs", title: "List HEXU jobs",
			description: "List recent control-plane jobs with a bounded limit.",
			arguments:   []argumentSpec{limitArgument(maxListLimit, defaultListLimit)}, endpoint: limitEndpoint("/api/v1/jobs"), transform: noTransform,
			summarize: listSummary("jobs", "job"),
		},
		{
			name: "hexu_get_job", title: "Get HEXU job",
			description: "Read one control-plane job by UUID.",
			arguments:   []argumentSpec{uuidArgument("job_id", "Job UUID.")}, endpoint: uuidEndpoint("/api/v1/jobs/%s", "job_id"), transform: noTransform,
			summarize: fixedSummary("HEXU job returned."),
		},
		{
			name: "hexu_list_scan_requests", title: "List scan requests",
			description: "List recent scan requests with a bounded limit.",
			arguments:   []argumentSpec{limitArgument(maxListLimit, defaultListLimit)}, endpoint: limitEndpoint("/api/v1/scan-requests"), transform: noTransform,
			summarize: listSummary("scan_requests", "scan request"),
		},
		{
			name: "hexu_get_scan_request", title: "Get scan request",
			description: "Read one scan request with artifact metadata and run attempts.",
			arguments:   []argumentSpec{uuidArgument("scan_request_id", "Scan request UUID.")}, endpoint: uuidEndpoint("/api/v1/scan-requests/%s", "scan_request_id"), transform: noTransform,
			summarize: fixedSummary("HEXU scan request returned."),
		},
		{
			name: "hexu_list_scan_findings", title: "List scan findings",
			description: "Read one bounded page of persisted vulnerability findings for a scan request.",
			arguments:   idAndPageArguments("scan_request_id", "Scan request UUID."), endpoint: pagedEndpoint("/api/v1/scan-requests/%s/findings", "scan_request_id"), transform: noTransform,
			summarize: pageSummary("findings", "finding"),
		},
		{
			name: "hexu_list_scan_packages", title: "List scan packages",
			description: "Read one bounded page of persisted package evidence for a scan request.",
			arguments:   idAndPageArguments("scan_request_id", "Scan request UUID."), endpoint: pagedEndpoint("/api/v1/scan-requests/%s/packages", "scan_request_id"), transform: noTransform,
			summarize: pageSummary("packages", "package"),
		},
		{
			name: "hexu_list_project_findings", title: "List project findings",
			description: "Read one bounded page of findings from the project's latest successful dependency-vulnerability scan.",
			arguments:   idAndPageArguments("project_id", "Project UUID."), endpoint: pagedEndpoint("/api/v1/projects/%s/findings", "project_id"), transform: noTransform,
			summarize: pageSummary("findings", "finding"),
		},
		{
			name: "hexu_list_portfolio_findings", title: "List portfolio findings",
			description: "Read organization-wide latest-scan dependency findings across repositories with optional project, severity, ecosystem, source, exposure, PR, and search filters. Each finding reports its exposure: runtime, development, or unknown.",
			arguments: append([]argumentSpec{
				optionalUUIDArgument("project_id", "Optional project UUID filter."),
				{name: "severity", description: "Optional comma-separated severity filter (CRITICAL, HIGH, MEDIUM, LOW).", kind: stringArgument},
				{name: "ecosystem", description: "Optional ecosystem filter (npm, golang, cargo, pypi, maven, etc.).", kind: stringArgument},
				{name: "source", description: "Optional intelligence mirror key filter (cisa-kev, first-epss, ghsa, nvd, etc.).", kind: stringArgument},
				{name: "exposure", description: "Optional dependency exposure filter: runtime (shipped, including optional and peer), development (dev, test, or build only), or unknown.", kind: stringArgument},
				{name: "reachability", description: "Optional reachability filter: reachable, imported, unreachable, or unknown.", kind: stringArgument},
				{name: "q", description: "Optional search query matching advisory, CVE, package, or repository.", kind: stringArgument},
			}, pageArguments()...),
			endpoint:  projectFilteredListEndpoint("/api/v1/findings", "offset", "severity", "ecosystem", "source", "exposure", "reachability", "q"),
			transform: noTransform,
			summarize: pageSummary("findings", "finding"),
		},
		{
			name: "hexu_list_portfolio_advisories", title: "List portfolio advisories",
			description: "Read organization-wide dependency findings grouped by advisory across repositories with blast radius and open PR/issue counts.",
			arguments: []argumentSpec{
				optionalUUIDArgument("project_id", "Optional project UUID filter."),
				{name: "severity", description: "Optional comma-separated severity filter (CRITICAL, HIGH, MEDIUM, LOW).", kind: stringArgument},
				{name: "ecosystem", description: "Optional ecosystem filter (npm, golang, cargo, pypi, maven, etc.).", kind: stringArgument},
				{name: "source", description: "Optional intelligence mirror key filter (cisa-kev, ghsa, nvd, etc.).", kind: stringArgument},
				{name: "exposure", description: "Optional dependency exposure filter: runtime (shipped, including optional and peer), development (dev, test, or build only), or unknown.", kind: stringArgument},
				{name: "reachability", description: "Optional reachability filter: reachable, imported, unreachable, or unknown.", kind: stringArgument},
				{name: "sort", description: "Optional sort order (risk, repos, packages, epss, advisory).", kind: stringArgument},
				{name: "q", description: "Optional search query matching advisory, CVE, package, or repository.", kind: stringArgument},
				limitArgument(maxListLimit, defaultSBOMLimit),
				offsetArgument(),
			},
			endpoint:  projectFilteredListEndpoint("/api/v1/findings/advisories", "offset", "severity", "ecosystem", "source", "exposure", "reachability", "sort", "q"),
			transform: noTransform,
			summarize: pageSummary("advisories", "advisory"),
		},
		{
			name: "hexu_list_automation_items", title: "List GitHub automation PRs and issues",
			description: "Read HEXU-managed GitHub security pull requests and advisory tracking issues.",
			arguments: []argumentSpec{
				optionalUUIDArgument("project_id", "Optional project UUID filter."),
				{name: "kind", description: "Optional kind filter (pull_request or issue).", kind: stringArgument},
				{name: "status", description: "Optional status filter (open, merged, closed, or failed).", kind: stringArgument},
				limitArgument(maxListLimit, defaultListLimit),
			},
			endpoint:  projectFilteredListEndpoint("/api/v1/automation/items", "kind", "status"),
			transform: noTransform,
			summarize: listSummary("items", "automation item"),
		},
		{
			name: "hexu_get_scan_diff", title: "Get scan diff",
			description: "Read the persisted finding diff between a scan and the previous successful scan of the same project.",
			arguments:   []argumentSpec{uuidArgument("scan_request_id", "Scan request UUID.")}, endpoint: uuidEndpoint("/api/v1/scan-requests/%s/diff", "scan_request_id"), transform: noTransform,
			summarize: diffSummary,
		},
		{
			name: "hexu_list_scan_artifacts", title: "List scan artifacts",
			description: "Read metadata for artifacts belonging to a scan request. Artifact bytes are not exposed through MCP.",
			arguments:   []argumentSpec{uuidArgument("scan_request_id", "Scan request UUID.")}, endpoint: uuidEndpoint("/api/v1/scan-requests/%s", "scan_request_id"), transform: artifactMetadata,
			summarize: listSummary("artifacts", "artifact"),
		},
		{
			name: "hexu_list_intelligence_sources", title: "List intelligence sources",
			description: "Read license, provenance, synchronization state, and redistribution posture for customer-local intelligence mirrors.",
			endpoint:    endpointOnly("/api/v1/intelligence/sources"), transform: noTransform,
			summarize: listSummary("sources", "intelligence source"),
		},
		{
			name: "hexu_list_intelligence_items", title: "List intelligence feed items",
			description: "Browse mirrored upstream vulnerability advisories, KEV entries, malware alerts, and EPSS records with source provenance and repository impact.",
			arguments: []argumentSpec{
				{name: "source", description: "Optional intelligence mirror key (cisa-kev, ghsa, nvd, rustsec, govulndb, openssf-malicious, pypa, first-epss, osv, community-research).", kind: stringArgument},
				{name: "kind", description: "Optional slice (advisories, all, kev, malware, scores).", kind: stringArgument},
				{name: "matched_only", description: "Optional 'true' to return only items matching active repositories.", kind: stringArgument},
				{name: "sort", description: "Optional sort order (recent, impact, due_date, epss, id).", kind: stringArgument},
				{name: "q", description: "Optional search query matching ID, alias, product, vendor, or summary.", kind: stringArgument},
				limitArgument(maxListLimit, defaultSBOMLimit),
				offsetArgument(),
			},
			endpoint:  intelligenceItemsEndpoint,
			transform: noTransform,
			summarize: pageSummary("items", "intelligence item"),
		},
		{
			name: "hexu_list_intelligence_matches", title: "List intelligence matches",
			description: "Read one bounded page of deterministic latest-scan KEV/EPSS matches with optional project, signal, mirror source, ecosystem, and sort filters.",
			arguments: append([]argumentSpec{
				optionalUUIDArgument("project_id", "Optional project UUID filter."),
				{name: "signal", description: "Optional risk signal filter (all, kev, high_epss, crit_high).", kind: stringArgument},
				{name: "source", description: "Optional intelligence mirror key filter.", kind: stringArgument},
				{name: "ecosystem", description: "Optional ecosystem filter (npm, golang, cargo, pypi, maven, etc.).", kind: stringArgument},
				{name: "sort", description: "Optional sort order (priority, epss, severity, recent).", kind: stringArgument},
				{name: "q", description: "Optional search query matching CVE, package, or repository.", kind: stringArgument},
			}, pageArguments()...),
			endpoint:  intelligenceMatchesEndpoint,
			transform: noTransform,
			summarize: pageSummary("matches", "intelligence match"),
		},
		{
			name: "hexu_list_finding_assessments", title: "List finding assessments",
			description: "Read governed VEX finding assessments for a project.",
			arguments:   []argumentSpec{uuidArgument("project_id", "Project UUID.")}, endpoint: uuidEndpoint("/api/v1/projects/%s/finding-assessments", "project_id"), transform: noTransform,
			summarize: listSummary("assessments", "assessment"),
		},
		{
			name: "hexu_list_sboms", title: "List SBOM exports",
			description: "Read one bounded page of persisted SBOM-exportable scan evidence records, optionally filtered by project.",
			arguments:   []argumentSpec{optionalUUIDArgument("project_id", "Optional project UUID filter."), limitArgument(maxListLimit, defaultSBOMLimit), offsetArgument()}, endpoint: sbomsEndpoint, transform: noTransform,
			summarize: pageSummary("sboms", "SBOM"),
		},
		{
			name: "hexu_get_portfolio_report", title: "Get portfolio compliance report",
			description: "Read organization-wide scan, SBOM, severity, CISA KEV, and active OpenVEX coverage across active projects.",
			endpoint:    endpointOnly("/api/v1/reports/portfolio"), transform: noTransform,
			summarize: portfolioSummary,
		},
		{
			name: "hexu_get_project_report", title: "Get project compliance report",
			description: "Read the compliance and evidence bundle for one project, including active OpenVEX assessments and matched intelligence.",
			arguments:   []argumentSpec{uuidArgument("project_id", "Project UUID.")}, endpoint: projectReportEndpoint, transform: noTransform,
			summarize: projectReportSummary,
		},
		{
			name: "hexu_list_project_workspaces", title: "List project monorepo workspaces",
			description: "Read normalized monorepo workspace directories from a project's latest repository snapshot along with manifest change status since the last completed update plan.",
			arguments:   []argumentSpec{uuidArgument("project_id", "Project UUID.")}, endpoint: uuidEndpoint("/api/v1/projects/%s/workspaces", "project_id"), transform: noTransform,
			summarize: listSummary("workspaces", "workspace"),
		},
		{
			name: "hexu_list_portfolio_campaigns", title: "List portfolio update campaigns",
			description: "Read recent portfolio-scale incremental update planning campaigns and rolled-up request status counts.",
			arguments:   []argumentSpec{limitArgument(100, 25)}, endpoint: limitEndpoint("/api/v1/updates/portfolio/campaigns"), transform: noTransform,
			summarize: listSummary("campaigns", "portfolio campaign"),
		},
		{
			name: "hexu_list_update_requests", title: "List update requests",
			description: "Read recent Renovate update plans, approval states, and opened pull requests with an optional project filter.",
			arguments:   []argumentSpec{optionalUUIDArgument("project_id", "Optional project UUID filter."), limitArgument(maxListLimit, defaultListLimit)}, endpoint: projectFilteredListEndpoint("/api/v1/update-requests"), transform: noTransform,
			summarize: listSummary("update_requests", "update request"),
		},
		{
			name: "hexu_get_update_schedule", title: "Get update schedule",
			description: "Read a project's recurring Renovate update schedule, grouping policy, and sanitized policy defaults.",
			arguments:   []argumentSpec{uuidArgument("project_id", "Project UUID.")}, endpoint: uuidEndpoint("/api/v1/projects/%s/update-schedule", "project_id"), transform: noTransform,
			summarize: updateScheduleSummary,
		},
		{
			name: "hexu_list_credential_grants", title: "List brokered credential grants",
			description: "Read secret-free audit records of short-lived brokered repository credential grants issued to isolated workers.",
			arguments:   []argumentSpec{optionalUUIDArgument("project_id", "Optional project UUID filter."), limitArgument(maxListLimit, defaultListLimit)}, endpoint: projectFilteredListEndpoint("/api/v1/credential-grants"), transform: noTransform,
			summarize: listSummary("credential_grants", "credential grant"),
		},
		{
			name: "hexu_get_dependency_graph", title: "Get project dependency graph",
			description: "Read verified direct and transitive dependency graph nodes, edges, and declared SPDX license totals for a repository snapshot.",
			arguments:   []argumentSpec{uuidArgument("project_id", "Project UUID."), optionalUUIDArgument("snapshot_id", "Optional snapshot UUID; defaults to latest snapshot.")}, endpoint: dependencyGraphEndpoint, transform: noTransform,
			summarize: dependencyGraphSummary,
		},
		{
			name: "hexu_list_remediation_plans", title: "List remediation plans",
			description: "Read organization remediation plans and verification status, optionally filtered by project or lifecycle status.",
			arguments: []argumentSpec{
				optionalUUIDArgument("project_id", "Optional project UUID filter."),
				{name: "status", description: "Optional status filter (draft, in_progress, verifying, verified, failed, cancelled).", kind: stringArgument},
				limitArgument(maxListLimit, 50),
			},
			endpoint:  projectFilteredListEndpoint("/api/v1/remediation-plans", "status"),
			transform: noTransform,
			summarize: listSummary("remediation_plans", "remediation plan"),
		},
		{
			name: "hexu_get_remediation_plan", title: "Get remediation plan",
			description: "Read one remediation plan together with all targeted baseline findings and verification outcomes.",
			arguments:   []argumentSpec{uuidArgument("remediation_plan_id", "Remediation plan UUID.")}, endpoint: uuidEndpoint("/api/v1/remediation-plans/%s", "remediation_plan_id"), transform: noTransform,
			summarize: remediationPlanSummary,
		},
		{
			name: "hexu_get_severity_policy", title: "Get severity scoring policy",
			description: "Read the organization's active EPSS thresholds, severity escalation floors, and additive scoring weights.",
			endpoint:    endpointOnly("/api/v1/intelligence/policy"), transform: noTransform,
			summarize: severityPolicySummary,
		},
		{
			name: "hexu_list_risk_acceptances", title: "List risk acceptances",
			description: "Read organization bulk risk-acceptance, false-positive suppression, and triage workflow requests, optionally filtered by project or status.",
			arguments: []argumentSpec{
				optionalUUIDArgument("project_id", "Optional project UUID filter."),
				{name: "status", description: "Optional status filter (pending, approved, rejected, cancelled, revoked).", kind: stringArgument},
				limitArgument(maxListLimit, 50),
			},
			endpoint:  projectFilteredListEndpoint("/api/v1/risk-acceptances", "status"),
			transform: noTransform,
			summarize: listSummary("risk_acceptances", "risk acceptance request"),
		},
		{
			name: "hexu_get_risk_acceptance", title: "Get risk acceptance request",
			description: "Read one risk-acceptance workflow request together with its targeted baseline finding items.",
			arguments:   []argumentSpec{uuidArgument("risk_acceptance_id", "Risk acceptance request UUID.")},
			endpoint:    uuidEndpoint("/api/v1/risk-acceptances/%s", "risk_acceptance_id"),
			transform:   noTransform,
			summarize:   riskAcceptanceSummary,
		},
		{
			name: "hexu_list_org_members", title: "List organization members",
			description: "Read members belonging to the authenticated organization together with their organization role.",
			endpoint:    endpointOnly("/api/v1/org/members"),
			transform:   noTransform,
			summarize:   listSummary("members", "organization member"),
		},
		{
			name: "hexu_list_teams", title: "List teams",
			description: "Read access-control teams in the organization with live member and repository grant counts.",
			endpoint:    endpointOnly("/api/v1/teams"),
			transform:   noTransform,
			summarize:   listSummary("teams", "team"),
		},
		{
			name: "hexu_get_team", title: "Get team",
			description: "Read one access-control team together with its assigned members and repository ACL grants.",
			arguments:   []argumentSpec{uuidArgument("team_id", "Team UUID.")},
			endpoint:    uuidEndpoint("/api/v1/teams/%s", "team_id"),
			transform:   noTransform,
			summarize:   teamDetailSummary,
		},
		{
			name: "hexu_get_observability_status", title: "Get observability status",
			description: "Read secret-free OpenTelemetry OTLP/HTTP trace export health, Prometheus scrape auth mode, and live queue/worker counts.",
			endpoint:    endpointOnly("/api/v1/observability/status"),
			transform:   noTransform,
			summarize:   observabilityStatusSummary,
		},
		{
			name: "hexu_get_fleet_status", title: "Get HA fleet status",
			description: "Read active control-plane scheduler leadership, worker pool slot capacity/demand, and scan worker liveness/drain status.",
			endpoint:    endpointOnly("/api/v1/fleet/status"),
			transform:   noTransform,
			summarize:   fleetStatusSummary,
		},
		{
			name: "hexu_list_agent_workers", title: "List remediation agent workers",
			description: "Read registered isolated remediation agent workers with phase and provider capabilities.",
			endpoint:    endpointOnly("/api/v1/agent-workers"),
			transform:   noTransform,
			summarize:   listSummary("workers", "agent worker"),
		},
		{
			name: "hexu_list_agent_tasks", title: "List remediation agent tasks",
			description: "Read organization remediation agent tasks, optionally filtered by project or lifecycle status.",
			arguments: []argumentSpec{
				optionalUUIDArgument("project_id", "Optional project UUID filter."),
				{name: "status", description: "Optional status filter (queued, running, proposed, approved, rejected, pr_opened, failed, cancelled).", kind: stringArgument},
				limitArgument(maxListLimit, 50),
			},
			endpoint:  projectFilteredListEndpoint("/api/v1/agent-tasks", "status"),
			transform: noTransform,
			summarize: listSummary("agent_tasks", "agent task"),
		},
		{
			name: "hexu_get_agent_task", title: "Get remediation agent task",
			description: "Read one remediation agent task together with its proposal, execution runs, and task-scoped credential grants.",
			arguments:   []argumentSpec{uuidArgument("agent_task_id", "Remediation agent task UUID.")},
			endpoint:    uuidEndpoint("/api/v1/agent-tasks/%s", "agent_task_id"),
			transform:   noTransform,
			summarize:   agentTaskSummary,
		},
		{
			name: "hexu_get_github_app_status", title: "Get GitHub App status",
			description: "Read registered GitHub Apps, installation/webhook URLs, and GitHub connection status.",
			endpoint:    endpointOnly("/api/v1/github-app/status"),
			transform:   noTransform,
			summarize:   githubAppStatusSummary,
		},
		{
			name: "hexu_list_connections", title: "List provider connections",
			description: "Read connected GitHub, GitLab, Gitea, and Forgejo integration connections without exposing secrets.",
			endpoint:    endpointOnly("/api/v1/connections"),
			transform:   noTransform,
			summarize:   listSummary("connections", "connection"),
		},
		{
			name: "hexu_list_audit_events", title: "List audit events",
			description: "Read governed audit events for the organization with optional action and text filters. Requires an admin/owner API token.",
			arguments: []argumentSpec{
				{name: "action", description: "Optional exact audit action filter.", kind: stringArgument},
				{name: "q", description: "Optional text search matching action, subject, or actor.", kind: stringArgument},
				limitArgument(maxListLimit, 50),
				offsetArgument(),
			},
			endpoint:  projectFilteredListEndpoint("/api/v1/audit-events", "offset", "action", "q"),
			transform: noTransform,
			summarize: pageSummary("events", "audit event"),
		},
		{
			name: "hexu_list_webhook_deliveries", title: "List webhook deliveries",
			description: "Read recent verified webhook deliveries across GitHub, GitLab, Gitea, and Forgejo.",
			arguments:   []argumentSpec{limitArgument(maxListLimit, defaultListLimit)},
			endpoint:    limitEndpoint("/api/v1/webhook-deliveries"),
			transform:   noTransform,
			summarize:   listSummary("deliveries", "webhook delivery"),
		},
		{
			name:        "hexu_reconcile_github_app",
			title:       "Reconcile GitHub App installations",
			description: "Refresh GitHub App metadata from GitHub API, adopt or update installations, and queue repository sync (requires HEXU_MCP_ENABLE_WRITE=true and admin write access).",
			write:       true,
			arguments:   []argumentSpec{optionalUUIDArgument("app_id", "Optional registered GitHub App UUID filter.")},
			postBody: func(args map[string]any) (string, map[string]any) {
				payload := map[string]any{"sync": true}
				if appID, ok := args["app_id"].(string); ok && strings.TrimSpace(appID) != "" {
					payload["app_id"] = strings.TrimSpace(appID)
				}
				return "/api/v1/github-app/reconcile", payload
			},
			transform: noTransform,
			summarize: githubAppReconcileSummary,
		},
		{
			name:        "hexu_sync_connection",
			title:       "Sync provider connection",
			description: "Enqueue repository synchronization for a GitHub, GitLab, Gitea, or Forgejo connection (requires HEXU_MCP_ENABLE_WRITE=true).",
			write:       true,
			arguments:   []argumentSpec{uuidArgument("connection_id", "Connection UUID.")},
			postBody: func(args map[string]any) (string, map[string]any) {
				return fmt.Sprintf("/api/v1/connections/%s/sync", args["connection_id"].(string)), map[string]any{}
			},
			transform: noTransform,
			summarize: connectionSyncSummary,
		},
		{
			name:        "hexu_queue_agent_task",
			title:       "Queue propose-only remediation agent task",
			description: "Enqueue an isolated propose-phase remediation agent task for human review (requires HEXU_MCP_ENABLE_WRITE=true and agent:write API scope).",
			write:       true,
			arguments: []argumentSpec{
				uuidArgument("project_id", "Target project UUID."),
				{name: "title", description: "Short remediation task title (3-140 chars).", kind: stringArgument, required: true},
				{name: "objective", description: "Remediation objective prompt (10-4000 chars).", kind: stringArgument, required: true},
				{name: "provider", description: "Optional provider adapter (command, claude-code, or codex; defaults to command).", kind: stringArgument},
				optionalUUIDArgument("remediation_plan_id", "Optional linked remediation plan UUID."),
				{name: "target_paths", description: "Optional comma-separated repository file paths to scope changes.", kind: stringArgument},
			},
			postBody: func(args map[string]any) (string, map[string]any) {
				payload := map[string]any{
					"title":     strings.TrimSpace(args["title"].(string)),
					"objective": strings.TrimSpace(args["objective"].(string)),
				}
				if p, ok := args["provider"].(string); ok && strings.TrimSpace(p) != "" {
					payload["provider"] = strings.TrimSpace(p)
				}
				if rp, ok := args["remediation_plan_id"].(string); ok && rp != "" {
					payload["remediation_plan_id"] = rp
				}
				if rawPaths, ok := args["target_paths"].(string); ok && strings.TrimSpace(rawPaths) != "" {
					var paths []string
					for _, part := range strings.Split(rawPaths, ",") {
						if trimmed := strings.TrimSpace(part); trimmed != "" {
							paths = append(paths, trimmed)
						}
					}
					if len(paths) > 0 {
						payload["target_paths"] = paths
					}
				}
				return fmt.Sprintf("/api/v1/projects/%s/agent-tasks", args["project_id"].(string)), payload
			},
			transform: noTransform,
			summarize: agentTaskSummary,
		},
		{
			name:        "hexu_cancel_agent_task",
			title:       "Cancel remediation agent task",
			description: "Cancel a non-terminal remediation agent task and revoke active run credentials (requires HEXU_MCP_ENABLE_WRITE=true and agent:write API scope).",
			write:       true,
			arguments: []argumentSpec{
				uuidArgument("agent_task_id", "Remediation agent task UUID."),
				{name: "reason", description: "Optional cancellation reason.", kind: stringArgument},
			},
			postBody: func(args map[string]any) (string, map[string]any) {
				payload := map[string]any{}
				if reason, ok := args["reason"].(string); ok && strings.TrimSpace(reason) != "" {
					payload["reason"] = strings.TrimSpace(reason)
				}
				return fmt.Sprintf("/api/v1/agent-tasks/%s/cancel", args["agent_task_id"].(string)), payload
			},
			transform: noTransform,
			summarize: agentTaskSummary,
		},
		{
			name:        "hexu_quick_scan_project",
			title:       "Quick OSV scan project",
			description: "Enqueue a built-in server-side OSV quick scan on a project's latest persisted snapshot dependencies (requires HEXU_MCP_ENABLE_WRITE=true).",
			write:       true,
			arguments:   []argumentSpec{uuidArgument("project_id", "Target project UUID.")},
			postBody: func(args map[string]any) (string, map[string]any) {
				return fmt.Sprintf("/api/v1/projects/%s/scans/quick", args["project_id"].(string)), map[string]any{}
			},
			transform: noTransform,
			summarize: quickScanSummary,
		},
		{
			name:        "hexu_open_security_pr",
			title:       "Open GitHub security fix PR",
			description: "Create or update an idempotent GitHub security fix PR patching one package or grouping all active packages in an ecosystem (requires HEXU_MCP_ENABLE_WRITE=true).",
			write:       true,
			arguments: []argumentSpec{
				uuidArgument("project_id", "Target project UUID."),
				{name: "group_ecosystem", description: "Optional ecosystem to group all active fixable packages into one PR (npm, golang, cargo, pypi, maven, gem, composer, all).", kind: stringArgument},
				{name: "package_name", description: "Vulnerable dependency package name (required unless group_ecosystem is set).", kind: stringArgument},
				{name: "source_path", description: "Manifest or lockfile source path (required unless group_ecosystem is set).", kind: stringArgument},
				{name: "ecosystem", description: "Optional package ecosystem (golang, npm, cargo, pypi, maven).", kind: stringArgument},
				{name: "target_version", description: "Optional explicit patched target version.", kind: stringArgument},
			},
			validate: func(args map[string]any) error {
				if ge, _ := args["group_ecosystem"].(string); strings.TrimSpace(ge) != "" {
					return nil
				}
				pkg, _ := args["package_name"].(string)
				src, _ := args["source_path"].(string)
				if strings.TrimSpace(pkg) == "" || strings.TrimSpace(src) == "" {
					return fmt.Errorf("provide group_ecosystem or both package_name and source_path")
				}
				return nil
			},
			postBody: func(args map[string]any) (string, map[string]any) {
				payload := map[string]any{}
				for _, k := range []string{"group_ecosystem", "package_name", "source_path", "ecosystem", "target_version"} {
					if v, ok := args[k].(string); ok && strings.TrimSpace(v) != "" {
						payload[k] = strings.TrimSpace(v)
					}
				}
				return fmt.Sprintf("/api/v1/projects/%s/automation/open-pr", args["project_id"].(string)), payload
			},
			transform: noTransform,
			summarize: automationItemActionSummary("pull request"),
		},
		{
			name:        "hexu_open_security_issue",
			title:       "Open GitHub security tracking issue",
			description: "Create or idempotently update a deduplicated GitHub tracking issue for a vulnerable package or severity digest (requires HEXU_MCP_ENABLE_WRITE=true). Refused with disclosure_confidential when the project keeps vulnerability detail out of GitHub, which is the default for public repositories.",
			write:       true,
			arguments: []argumentSpec{
				uuidArgument("project_id", "Target project UUID."),
				{name: "mode", description: "Optional mode (package or digest).", kind: stringArgument},
				{name: "package_name", description: "Package name when mode is package.", kind: stringArgument},
				{name: "ecosystem", description: "Optional package ecosystem.", kind: stringArgument},
				{name: "source_path", description: "Optional manifest/lockfile source path.", kind: stringArgument},
				{name: "min_severity", description: "Optional minimum severity threshold for digest mode (critical, high, medium, low, all).", kind: stringArgument},
			},
			postBody: func(args map[string]any) (string, map[string]any) {
				payload := map[string]any{}
				for _, k := range []string{"mode", "package_name", "ecosystem", "source_path", "min_severity"} {
					if v, ok := args[k].(string); ok && strings.TrimSpace(v) != "" {
						payload[k] = strings.TrimSpace(v)
					}
				}
				return fmt.Sprintf("/api/v1/projects/%s/automation/open-issue", args["project_id"].(string)), payload
			},
			transform: noTransform,
			summarize: automationItemActionSummary("tracking issue"),
		},
	}
}

func validateArguments(definition toolDefinition, arguments map[string]any) (map[string]any, error) {
	known := make(map[string]argumentSpec, len(definition.arguments))
	for _, spec := range definition.arguments {
		known[spec.name] = spec
	}
	for name := range arguments {
		if _, ok := known[name]; !ok {
			return nil, fmt.Errorf("unknown argument %q", name)
		}
	}
	validated := make(map[string]any, len(definition.arguments))
	for _, spec := range definition.arguments {
		value, present := arguments[spec.name]
		if !present {
			if spec.required {
				return nil, fmt.Errorf("missing required argument %q", spec.name)
			}
			if spec.hasDefault {
				validated[spec.name] = spec.defaultValue
			}
			continue
		}
		switch spec.kind {
		case stringArgument:
			text, ok := value.(string)
			if !ok || strings.TrimSpace(text) == "" || strings.ContainsRune(text, '\x00') {
				return nil, fmt.Errorf("argument %q must be a non-empty string", spec.name)
			}
			if spec.uuid {
				parsed, err := uuid.Parse(text)
				if err != nil {
					return nil, fmt.Errorf("argument %q must be a UUID", spec.name)
				}
				text = parsed.String()
			}
			validated[spec.name] = text
		case integerArgument:
			integer, ok := integerValue(value)
			if !ok {
				return nil, fmt.Errorf("argument %q must be an integer", spec.name)
			}
			if integer < spec.minimum || integer > spec.maximum {
				return nil, fmt.Errorf("argument %q must be between %d and %d", spec.name, spec.minimum, spec.maximum)
			}
			validated[spec.name] = integer
		}
	}
	if definition.validate != nil {
		if err := definition.validate(validated); err != nil {
			return nil, err
		}
	}
	return validated, nil
}

func integerValue(value any) (int64, bool) {
	switch number := value.(type) {
	case int:
		return int64(number), true
	case int64:
		return number, true
	case float64:
		if math.Trunc(number) == number && number >= float64(math.MinInt64) && number <= float64(math.MaxInt64) {
			return int64(number), true
		}
	case json.Number:
		parsed, err := strconv.ParseInt(number.String(), 10, 64)
		if err == nil {
			return parsed, true
		}
	}
	return 0, false
}

func integerString(arguments map[string]any, name string) string {
	value, _ := integerValue(arguments[name])
	return strconv.FormatInt(value, 10)
}

func inputSchema(arguments []argumentSpec) map[string]any {
	properties := make(map[string]any, len(arguments))
	required := make([]string, 0, len(arguments))
	for _, spec := range arguments {
		var schema map[string]any
		if spec.kind == stringArgument {
			schema = map[string]any{"type": "string", "description": spec.description}
			if spec.uuid {
				schema["format"] = "uuid"
				schema["minLength"] = 36
				schema["maxLength"] = 36
			}
		} else {
			schema = map[string]any{
				"type": "integer", "description": spec.description,
				"minimum": spec.minimum, "maximum": spec.maximum,
			}
			if spec.hasDefault {
				schema["default"] = spec.defaultValue
			}
		}
		properties[spec.name] = schema
		if spec.required {
			required = append(required, spec.name)
		}
	}
	out := map[string]any{
		"$schema":              "https://json-schema.org/draft/2020-12/schema",
		"type":                 "object",
		"properties":           properties,
		"additionalProperties": false,
	}
	if len(required) > 0 {
		out["required"] = required
	}
	return out
}

func toolListForMode(enableWrite bool) []map[string]any {
	definitions := tools()
	out := make([]map[string]any, 0, len(definitions))
	for _, definition := range definitions {
		if definition.write && !enableWrite {
			continue
		}
		annotations := map[string]any{
			"readOnlyHint": !definition.write, "destructiveHint": false, "idempotentHint": !definition.write, "openWorldHint": false,
		}
		out = append(out, map[string]any{
			"name":        definition.name,
			"title":       definition.title,
			"description": definition.description,
			"inputSchema": inputSchema(definition.arguments),
			"annotations": annotations,
		})
	}
	return out
}

func callToolForMode(ctx context.Context, client *Client, name string, arguments map[string]any, enableWrite bool) (map[string]any, string, error) {
	for _, definition := range tools() {
		if definition.name != name || (definition.write && !enableWrite) {
			continue
		}
		validated, err := validateArguments(definition, arguments)
		if err != nil {
			return nil, "", err
		}
		var object map[string]any
		if definition.write {
			path, body := definition.postBody(validated)
			object, err = client.post(ctx, path, body)
		} else {
			path, query := definition.endpoint(validated)
			object, err = client.get(ctx, path, query)
		}
		if err != nil {
			return nil, "", err
		}
		object, err = definition.transform(object)
		if err != nil {
			return nil, "", err
		}
		return object, definition.summarize(object), nil
	}
	return nil, "", fmt.Errorf("unknown tool")
}

func fixedSummary(text string) func(map[string]any) string {
	return func(map[string]any) string { return text }
}

func listSummary(key, singular string) func(map[string]any) string {
	return func(object map[string]any) string {
		count, ok := arrayLen(object, key)
		if !ok {
			return "HEXU response returned."
		}
		return fmt.Sprintf("%d %s returned.", count, pluralize(count, singular))
	}
}

func pageSummary(key, singular string) func(map[string]any) string {
	return func(object map[string]any) string {
		count, ok := arrayLen(object, key)
		if !ok {
			return "HEXU evidence page returned."
		}
		if page, ok := object["page"].(map[string]any); ok {
			if total, ok := integerValue(page["total"]); ok {
				return fmt.Sprintf("%d of %d %s returned.", count, total, pluralize(int(total), singular))
			}
		}
		return fmt.Sprintf("%d %s returned.", count, pluralize(count, singular))
	}
}

func inventorySummary(object map[string]any) string {
	if object["snapshot"] == nil {
		return "Project inventory returned: no repository snapshot."
	}
	entries, _ := arrayLen(object, "entries")
	dependencies, _ := arrayLen(object, "dependencies")
	return fmt.Sprintf("Project inventory returned: %d entries and %d dependency rows in this page.", entries, dependencies)
}

func diffSummary(object map[string]any) string {
	added, addedOK := integerValue(object["added_total"])
	resolved, resolvedOK := integerValue(object["resolved_total"])
	unchanged, unchangedOK := integerValue(object["unchanged_total"])
	if addedOK && resolvedOK && unchangedOK {
		return fmt.Sprintf("Scan diff returned: %d added, %d resolved, %d unchanged.", added, resolved, unchanged)
	}
	return "Scan diff returned."
}

func portfolioSummary(object map[string]any) string {
	summary, ok := object["summary"].(map[string]any)
	if !ok {
		return "Portfolio compliance report returned."
	}
	active, _ := integerValue(summary["active_projects"])
	scanned, _ := integerValue(summary["scanned_projects"])
	findings, _ := integerValue(summary["total_findings"])
	kev, _ := integerValue(summary["kev_exploited_findings"])
	return fmt.Sprintf("Portfolio compliance report returned: %d of %d active projects scanned, %d findings (%d KEV-exploited).",
		scanned, active, findings, kev)
}

func projectReportSummary(object map[string]any) string {
	summary, ok := object["summary"].(map[string]any)
	if !ok {
		return "Project compliance report returned."
	}
	scanned, _ := summary["scanned"].(bool)
	total, _ := integerValue(summary["total_findings"])
	assessed, _ := integerValue(summary["assessed_findings"])
	if !scanned {
		return "Project compliance report returned: repository is unscanned."
	}
	return fmt.Sprintf("Project compliance report returned: scanned with %d findings (%d assessed).", total, assessed)
}

func dependencyGraphSummary(object map[string]any) string {
	if object["snapshot"] == nil {
		return "Dependency graph returned: no repository snapshot."
	}
	total, _ := integerValue(object["total_nodes"])
	direct, _ := integerValue(object["direct_count"])
	transitive, _ := integerValue(object["transitive_count"])
	edges, _ := arrayLen(object, "edges")
	return fmt.Sprintf("Dependency graph returned: %d nodes (%d direct, %d transitive) and %d edges.",
		total, direct, transitive, edges)
}

func updateScheduleSummary(object map[string]any) string {
	raw, ok := object["update_schedule"].(map[string]any)
	if !ok {
		return "Update schedule returned: none configured."
	}
	enabled, _ := raw["enabled"].(bool)
	grouping, _ := raw["grouping"].(string)
	if grouping == "" {
		grouping = "none"
	}
	interval, _ := integerValue(raw["interval_seconds"])
	state := "disabled"
	if enabled {
		state = "enabled"
	}
	return fmt.Sprintf("Update schedule returned: %s, grouping=%s, interval=%ds.", state, grouping, interval)
}

func remediationPlanSummary(object map[string]any) string {
	plan, ok := object["remediation_plan"].(map[string]any)
	if !ok {
		return "Remediation plan returned."
	}
	status, _ := plan["status"].(string)
	vStatus, _ := plan["verification_status"].(string)
	resolved, _ := integerValue(plan["resolved_count"])
	total, _ := integerValue(plan["item_count"])
	return fmt.Sprintf("Remediation plan returned: status=%s, verification=%s (%d/%d resolved).", status, vStatus, resolved, total)
}

func severityPolicySummary(object map[string]any) string {
	policy, ok := object["policy"].(map[string]any)
	if !ok {
		return "Severity policy returned."
	}
	mode := "default"
	if customized, _ := policy["customized"].(bool); customized {
		mode = "customized"
	}
	high, _ := policy["epss_high_threshold"].(float64)
	elev, _ := policy["epss_elevated_threshold"].(float64)
	kevFloor, _ := policy["kev_min_severity"].(string)
	return fmt.Sprintf("Severity policy returned (%s): epss_high=%.2f, epss_elevated=%.2f, kev_min_severity=%s.",
		mode, high, elev, kevFloor)
}

func riskAcceptanceSummary(object map[string]any) string {
	req, ok := object["risk_acceptance"].(map[string]any)
	if !ok {
		return "Risk acceptance request returned."
	}
	status, _ := req["status"].(string)
	kind, _ := req["kind"].(string)
	state, _ := req["state"].(string)
	count, _ := integerValue(req["item_count"])
	unit := "findings"
	if count == 1 {
		unit = "finding"
	}
	return fmt.Sprintf("Risk acceptance returned: status=%s, kind=%s, state=%s (%d %s).",
		status, kind, state, count, unit)
}

func teamDetailSummary(object map[string]any) string {
	team, ok := object["team"].(map[string]any)
	if !ok {
		return "Team returned."
	}
	slug, _ := team["slug"].(string)
	members, _ := arrayLen(object, "members")
	grants, _ := arrayLen(object, "project_grants")
	return fmt.Sprintf("Team %s returned: %d %s, %d %s.",
		slug, members, pluralize(members, "member"), grants, pluralize(grants, "repository grant"))
}

func observabilityStatusSummary(object map[string]any) string {
	obs, ok := object["observability"].(map[string]any)
	if !ok {
		return "Observability status returned."
	}
	enabled, _ := obs["otlp_enabled"].(bool)
	proto, _ := obs["otlp_protocol"].(string)
	recorded, _ := integerValue(obs["spans_recorded"])
	exported, _ := integerValue(obs["spans_exported"])
	state := "disabled"
	if enabled {
		state = "enabled"
	}
	return fmt.Sprintf("Observability status returned: OTLP %s (%s), recorded=%d exported=%d.",
		state, proto, recorded, exported)
}

func fleetStatusSummary(object map[string]any) string {
	fleet, ok := object["fleet"].(map[string]any)
	if !ok {
		return "Fleet status returned."
	}
	leader, _ := fleet["scheduler_leader"].(map[string]any)
	holder, _ := leader["holder_id"].(string)
	if holder == "" {
		holder = "unclaimed"
	}
	pools, _ := arrayLen(fleet, "pools")
	workers, _ := arrayLen(fleet, "workers")
	return fmt.Sprintf("Fleet status returned: leader=%s, %d %s, %d %s.",
		holder, pools, pluralize(pools, "pool"), workers, pluralize(workers, "worker"))
}

func agentTaskSummary(object map[string]any) string {
	task, ok := object["agent_task"].(map[string]any)
	if !ok {
		return "Agent task returned."
	}
	phase, _ := task["phase"].(string)
	status, _ := task["status"].(string)
	provider, _ := task["provider"].(string)
	return fmt.Sprintf("Agent task returned: provider=%s phase=%s status=%s.", provider, phase, status)
}

func githubAppStatusSummary(object map[string]any) string {
	apps, _ := arrayLen(object, "apps")
	conns, _ := arrayLen(object, "connections")
	return fmt.Sprintf("GitHub App status returned: %d %s, %d %s.",
		apps, pluralize(apps, "app"), conns, pluralize(conns, "connection"))
}

func githubAppReconcileSummary(object map[string]any) string {
	discovered, _ := integerValue(object["installations_discovered"])
	jobs, _ := arrayLen(object, "jobs")
	return fmt.Sprintf("GitHub App reconciled: %d %s discovered, %d %s queued.",
		discovered, pluralize(int(discovered), "installation"), jobs, pluralize(jobs, "sync job"))
}

func connectionSyncSummary(object map[string]any) string {
	job, ok := object["job"].(map[string]any)
	if !ok {
		return "Connection sync queued."
	}
	id, _ := job["id"].(string)
	status, _ := job["status"].(string)
	return fmt.Sprintf("Connection sync queued: job=%s status=%s.", id, status)
}

func quickScanSummary(object map[string]any) string {
	job, ok := object["job"].(map[string]any)
	if !ok {
		return "Quick OSV scan queued."
	}
	id, _ := job["id"].(string)
	status, _ := job["status"].(string)
	return fmt.Sprintf("Quick OSV scan queued: job=%s status=%s.", id, status)
}

func automationItemActionSummary(kind string) func(map[string]any) string {
	return func(object map[string]any) string {
		item, ok := object["item"].(map[string]any)
		if !ok {
			return fmt.Sprintf("GitHub security %s saved.", kind)
		}
		num, _ := integerValue(item["external_number"])
		urlStr, _ := item["external_url"].(string)
		return fmt.Sprintf("GitHub security %s #%d synced (%s).", kind, num, urlStr)
	}
}

func arrayLen(object map[string]any, key string) (int, bool) {
	array, ok := object[key].([]any)
	if !ok {
		return 0, false
	}
	return len(array), true
}

func pluralize(count int, singular string) string {
	if count == 1 {
		return singular
	}
	return singular + "s"
}
