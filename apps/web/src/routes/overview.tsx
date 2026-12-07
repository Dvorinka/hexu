import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { ExternalLink, GitPullRequest } from "lucide-react";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { shortSHA } from "../lib/format";
import {
	groupPortfolioFindings,
	type PackageFindingGroup,
	type PortfolioFindingsResponse,
} from "../lib/remediation";
import { Severity } from "../components/findings";
import {
	ActivityMosaic,
	FleetCapacityMeter,
	PostureRing,
	RiskSpectrumBar,
} from "../components/telemetry";
import {
	Button,
	ButtonLink,
	Card,
	EmptyState,
	Notice,
	PageHeader,
	PageLoading,
	Stat,
	Stats,
	StatusTag,
	Tag,
	Time,
	type Tone,
} from "../components/ui";

type Overview = ResponseOf<"/overview", "get">;
type Connections = ResponseOf<"/connections", "get">;
type Jobs = ResponseOf<"/jobs", "get">;
type Scans = ResponseOf<"/scan-requests", "get">;
type Projects = ResponseOf<"/projects", "get">;
type IntelSources = ResponseOf<"/intelligence/sources", "get">;
type PortfolioReport = ResponseOf<"/reports/portfolio", "get">;
type FleetStatus = ResponseOf<"/fleet/status", "get">;
type IntelMatches = ResponseOf<"/intelligence/matches", "get">;
type AutomationItemsResponse = ResponseOf<"/automation/items", "get">;
type OpenPRResponse = ResponseOf<"/projects/{id}/automation/open-pr", "post">;

/** Capability ledger. Every state here matches docs/development/execution-state.json. */
const LEDGER: { name: string; detail: string; state: string; tone?: Tone }[] = [
	{
		name: "Provider state",
		detail:
			"GitHub App installations plus native GitLab, Gitea, and Forgejo token/OAuth2 adapters, signature-verified webhooks, repository sync, and commit-scoped push targets.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Repository inventory",
		detail: "Immutable tree snapshots, digest-verified manifest blobs and snapshot comparison.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Dependency parsing & index",
		detail:
			"Package URL identities for npm (package-lock, pnpm-lock v6/v9/v12, yarn.lock v1/v4, bun.lock JSONC), Go, Python, Cargo, RubyGems (Gemfile.lock), PHP Composer (composer.lock), and Gradle/Maven (libs.versions.toml, build.gradle/.kts, pom.xml) plus cross-repository blast radius.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Hardened isolated scanning",
		detail:
			"Default Linux bubblewrap sandbox (seccomp, zero capabilities, bounded tmpfs, cgroup CPU/RAM/PIDs) with digest-verified control-plane and S3-compatible object-store artifacts for OSV-Scanner 2.3.1, Grype 0.122.1, Trivy 0.76.2 (dependency, manifest/full-repository secret, and confirmed/arbitrary-IaC misconfiguration scans), and Syft 1.57.2.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Dual-mode CI/CD CLI & device auth",
		detail:
			"Serverless standalone `hexu ci scan` (OSV batch/offline, [redacted] secrets, Dockerfile/Actions/K8s rules, SARIF 2.1.0, CycloneDX/SPDX, OpenVEX & baseline diff) plus session-gated `/cli-auth` device flow and fail-closed `POST /api/v1/ci/ingest`.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Findings, VEX & reports",
		detail:
			"Persisted scan findings, independent range verification, bulk risk-acceptance workflows, remediation plans with verification scans, OpenVEX 0.2.0 export, compliance JSON/CSV/portfolio bundles, and recurring/push scans.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "SBOM import, export & generation",
		detail:
			"Syft 1.57.2 generation, external CycloneDX 1.4-1.7 & SPDX 2.2-2.3 import, deterministic CycloneDX 1.6 & SPDX 2.3 export, SBOM catalog and cross-scan comparison.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Vulnerability intelligence",
		detail:
			"Customer-local CISA KEV, FIRST EPSS, OSV, GHSA, NVD, RustSec, Go Vulnerability DB, OpenSSF Malicious Packages, PyPA Advisory Database, and opt-in community feeds with exact/alias matching, original evidence links, and user-tunable scoring policies.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Notifications & MCP server",
		detail:
			"Signed webhook, Slack, and SMTP/TLS email notification rules with at-least-once delivery and official hexu-mcp server (42 read-only tools by default + 7 opt-in scoped write actions).",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Controlled remediation",
		detail:
			"Two-phase hexu.update.v1 approval plane, policy sanitizer (automerge: false), grouping policies, recurring & portfolio-scale incremental monorepo update planning, short-lived GitHub credential broker, and isolated hexu-update-worker runtime.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Organization & team ACLs",
		detail:
			"Organization member roles (owner/admin/member), teams, and repository-level read/triage/maintain permission grants enforced across REST routes and portfolio rollups.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Observability & telemetry",
		detail:
			"OpenTelemetry OTLP/HTTP trace export (http/protobuf and http/json), W3C traceparent context propagation, Prometheus /metrics with live PostgreSQL gauges, and secret-free runtime status.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Isolated remediation agents",
		detail:
			"Two-phase hexu.agent.v1 propose -> human digest approval -> apply workflow with command, claude-code, and codex adapters, mode-0700 isolated workspaces, task-scoped brokered PR credentials, and /agents console.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "HA fleet & multi-worker scheduling",
		detail:
			"Lease-fenced control-plane scheduler leadership, multi-slot pool-aware fair worker scheduling, online drain/enable operator controls, and per-pool Prometheus metrics.",
		state: "implemented",
		tone: "ok",
	},
];

function severityTone(sev: string): Tone {
	switch (sev.toUpperCase()) {
		case "CRITICAL":
		case "HIGH":
			return "err";
		case "MEDIUM":
		case "MODERATE":
			return "warn";
		case "LOW":
			return "live";
		default:
			return "outline";
	}
}

export function OverviewPage() {
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const qc = useQueryClient();
	const [openingKey, setOpeningKey] = useState<string | null>(null);
	const [remediationNotice, setRemediationNotice] = useState<{
		tone: "ok" | "err";
		message: string;
		url?: string;
	} | null>(null);

	const overview = useQuery({
		queryKey: ["overview"],
		queryFn: () => api.get<Overview>("/overview"),
		refetchInterval: 20000,
	});
	const portfolio = useQuery({
		queryKey: ["portfolio-report"],
		queryFn: () => api.get<PortfolioReport>("/reports/portfolio"),
		refetchInterval: 20000,
	});
	const fleet = useQuery({
		queryKey: ["fleet-status"],
		queryFn: () => api.get<FleetStatus>("/fleet/status"),
		refetchInterval: 20000,
	});
	const connections = useQuery({
		queryKey: ["connections"],
		queryFn: () => api.get<Connections>("/connections"),
	});
	const jobs = useQuery({
		queryKey: ["jobs", "recent"],
		queryFn: () => api.get<Jobs>("/jobs?limit=6"),
		refetchInterval: 15000,
	});
	const scans = useQuery({
		queryKey: ["scans", "overview-mosaic"],
		queryFn: () => api.get<Scans>("/scan-requests?limit=100"),
		refetchInterval: 20000,
	});
	const projects = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
	});
	const intelSources = useQuery({
		queryKey: ["intelligence-sources"],
		queryFn: () => api.get<IntelSources>("/intelligence/sources"),
	});
	const intelMatches = useQuery({
		queryKey: ["intelligence-matches", "overview"],
		queryFn: () => api.get<IntelMatches>("/intelligence/matches?limit=6"),
		refetchInterval: 20000,
	});
	const fixableFindings = useQuery({
		queryKey: ["portfolio-findings", "overview-fixable"],
		queryFn: () => api.get<PortfolioFindingsResponse>("/findings?fixable=true&limit=500"),
		refetchInterval: 30000,
	});
	const openAutomation = useQuery({
		queryKey: ["automation-items", "overview-open"],
		queryFn: () => api.get<AutomationItemsResponse>("/automation/items?status=open&limit=50"),
		refetchInterval: 30000,
	});

	const openPR = useMutation({
		mutationFn: async (g: PackageFindingGroup) => {
			setOpeningKey(g.key);
			return api.post<OpenPRResponse>(
				`/projects/${encodeURIComponent(g.projectId)}/automation/open-pr`,
				{
					package_name: g.packageName,
					ecosystem: g.ecosystem,
					source_path: g.sourcePath,
					target_version: g.suggestedVersion || undefined,
					vulnerability_ids: g.vulnerabilityIds,
				},
			);
		},
		onSuccess: (res, g) => {
			setOpeningKey(null);
			setRemediationNotice({
				tone: "ok",
				message: `${res.updated ? "Updated" : "Opened"} PR #${res.item.external_number} for ${g.packageName} in ${g.projectName}.`,
				url: res.item.external_url,
			});
			void qc.invalidateQueries({ queryKey: ["portfolio-findings"] });
			void qc.invalidateQueries({ queryKey: ["automation-items"] });
		},
		onError: (err, g) => {
			setOpeningKey(null);
			const msg = err instanceof APIError ? err.message : "Could not open PR.";
			setRemediationNotice({ tone: "err", message: `${g.projectName} (${g.packageName}): ${msg}` });
		},
	});

	if (overview.isLoading) return <PageLoading />;

	const o = overview.data?.overview ?? {};
	const queued = o.jobs_queued ?? 0;
	const running = o.jobs_running ?? 0;
	const failed = o.jobs_failed ?? 0;
	const webhookFailures = o.webhook_failed_24h ?? 0;
	const connectionErrors = o.connections_error ?? 0;
	const names = new Map((projects.data?.projects ?? []).map((p) => [p.id, p.repo_full_name]));
	const conns = connections.data?.connections ?? [];
	const jobRows = jobs.data?.jobs ?? [];
	const scanRows = scans.data?.scan_requests ?? [];
	const recentScans = scanRows.slice(0, 6);
	const sources = intelSources.data?.sources ?? [];
	const syncedSources = sources.filter((s) => s.status === "succeeded").length;
	const activeScans = scanRows.filter((s) =>
		["queued", "running", "cancelling"].includes(s.status),
	).length;
	const summary = portfolio.data?.summary;
	const matrixRows = [...(portfolio.data?.projects ?? [])].sort((a, b) => {
		if (a.kev_exploited !== b.kev_exploited) return b.kev_exploited - a.kev_exploited;
		if (a.critical !== b.critical) return b.critical - a.critical;
		if (a.high !== b.high) return b.high - a.high;
		return b.finding_count - a.finding_count;
	});
	const matches = intelMatches.data?.matches ?? [];
	const opportunities = groupPortfolioFindings(fixableFindings.data?.findings ?? [])
		.filter((g) => g.suggestedVersion !== "")
		.slice(0, 6);
	const openAutomationItems = openAutomation.data?.items ?? [];
	const openPRCount = openAutomationItems.filter((i) => i.kind === "pull_request").length;
	const openIssueCount = openAutomationItems.filter((i) => i.kind === "issue").length;

	const pipeline = [
		{
			idx: "01",
			title: "Connect",
			count: String(o.connections ?? 0),
			desc: "GitHub, GitLab, Gitea, Forgejo & CLI",
			to: "/integrations",
		},
		{
			idx: "02",
			title: "Inventory",
			count: String(o.projects ?? 0),
			desc: "Trees, manifests & index",
			to: "/projects",
		},
		{
			idx: "03",
			title: "Scan",
			count:
				activeScans > 0
					? `${activeScans} active`
					: `${summary?.scanned_projects ?? 0}/${summary?.active_projects ?? o.projects ?? 0}`,
			desc: "Quick OSV, Grype, Trivy, Syft & CI",
			to: "/scans",
		},
		{
			idx: "04",
			title: "Correlate",
			count: `${syncedSources}/${sources.length}`,
			desc: `${sources.length || 9} mirrors, KEV, EPSS & policy`,
			to: "/intelligence",
		},
		{
			idx: "05",
			title: "Govern",
			count: `${summary?.assessed_findings ?? 0} VEX`,
			desc: "Plans, OpenVEX & agents",
			to: "/vulnerabilities",
		},
	];

	return (
		<>
			<PageHeader
				title="Overview"
				desc="Optical telemetry of live repository posture, scan throughput, HA fleet capacity, and prioritized threat intelligence."
				actions={
					<>
						<ButtonLink to="/integrations" size="sm">
							CI/CD Connect
						</ButtonLink>
						<ButtonLink to="/scans" variant="primary" size="sm">
							Scans
						</ButtonLink>
					</>
				}
			/>

			<div className="telemetry-hero">
				<Card
					title="Portfolio risk posture"
					sub={
						summary
							? `${summary.scanned_projects}/${summary.active_projects} repositories scanned`
							: "Live evidence summary"
					}
					actions={
						<Link className="link text-[13px]" to="/vulnerabilities">
							Triage findings
						</Link>
					}
				>
					<div className="pad stack-sm">
						<PostureRing summary={summary} />
						<div className="posture-divider" />
						<div className="flex flex-col gap-1.5">
							<span className="text-[12px] font-medium text-(--text-2)">Severity distribution</span>
							<RiskSpectrumBar
								critical={summary?.critical_findings ?? 0}
								high={summary?.high_findings ?? 0}
								medium={summary?.medium_findings ?? 0}
								low={summary?.low_findings ?? 0}
								unknown={summary?.unknown_findings ?? 0}
								scanned={(summary?.scanned_projects ?? 0) > 0}
							/>
						</div>
					</div>
				</Card>

				<Card
					title="14-day scan cadence & fleet"
					sub="UTC scan throughput and HA worker pools"
					actions={
						<Link className="link text-[13px]" to="/jobs">
							Fleet & jobs
						</Link>
					}
				>
					<div className="pad stack-sm">
						<ActivityMosaic scans={scanRows} />
						<div className="posture-divider" />
						<FleetCapacityMeter fleet={fleet.data?.fleet} />
					</div>
				</Card>
			</div>

			<div className="pipeline" role="group" aria-label="Evidence pipeline">
				{pipeline.map((step) => (
					<Link className="pipeline-step" key={step.idx} to={step.to}>
						<div className="pipeline-head">
							<span className="pipeline-idx">{step.idx}</span>
							<span className="pipeline-count">{step.count}</span>
						</div>
						<div className="pipeline-title">{step.title}</div>
						<div className="pipeline-desc">{step.desc}</div>
					</Link>
				))}
			</div>

			<Stats label="Operations summary">
				<Stat label="Projects" value={o.projects ?? 0} to="/projects" />
				<Stat
					label="Connections"
					value={o.connections ?? 0}
					hint={connectionErrors > 0 ? `${connectionErrors} in error` : undefined}
					tone={connectionErrors > 0 ? "err" : undefined}
					to="/integrations"
				/>
				<Stat
					label="Active jobs"
					value={queued + running}
					hint={`${queued} queued · ${running} running`}
					tone={running > 0 ? "live" : undefined}
					to="/jobs"
				/>
				<Stat
					label="Failed jobs"
					value={failed}
					hint="unresolved · 24h"
					tone={failed > 0 ? "err" : undefined}
					to="/jobs"
				/>
				<Stat
					label="Webhook faults"
					value={webhookFailures}
					hint="last 24 hours"
					tone={webhookFailures > 0 ? "err" : undefined}
					to="/integrations"
				/>
				<Stat
					label="Security PRs & issues"
					value={openPRCount + openIssueCount}
					hint={`${openPRCount} PRs · ${openIssueCount} issues`}
					tone={openPRCount + openIssueCount > 0 ? "live" : undefined}
					to="/updates"
				/>
			</Stats>

			<div className="grid-main">
				<div className="stack-sm">
					<Card
						title="Repository security matrix"
						sub={
							matrixRows.length > 0
								? `Live posture across ${matrixRows.length} tracked repositories`
								: "Awaiting repositories"
						}
						actions={
							<Link className="link text-[13px]" to="/projects">
								All projects
							</Link>
						}
					>
						{matrixRows.length === 0 ? (
							<EmptyState
								title="No repositories tracked yet"
								hint="Connect GitHub, GitLab, Gitea, Forgejo, or run `hexu ci scan --upload` from any CI pipeline."
								action={
									<ButtonLink to="/integrations" variant="primary" size="sm">
										Connect repository
									</ButtonLink>
								}
							/>
						) : (
							<ul className="list">
								{matrixRows.slice(0, 8).map((row) => (
									<li className="matrix-row" key={row.project_id}>
										<div className="matrix-main">
											<Link className="link matrix-repo" to={`/projects/${row.project_id}`}>
												{row.repo_full_name}
											</Link>
											<div className="matrix-meta">
												<code>{row.default_branch}</code>
												{row.latest_commit_sha && (
													<code className="muted">@{shortSHA(row.latest_commit_sha, 7)}</code>
												)}
												{row.has_sbom && <Tag tone="live">SBOM</Tag>}
												{row.kev_exploited > 0 && <Tag tone="err">{row.kev_exploited} KEV</Tag>}
												{row.assessed > 0 && <Tag tone="ok">{row.assessed} VEX</Tag>}
											</div>
										</div>
										<div className="matrix-bar">
											<RiskSpectrumBar
												critical={row.critical}
												high={row.high}
												medium={row.medium}
												low={row.low}
												unknown={row.unknown}
												scanned={row.scanned}
												compact
											/>
										</div>
									</li>
								))}
							</ul>
						)}
					</Card>

					<Card
						title="Top remediation opportunities"
						sub="Highest-impact fixable upgrades across active repositories"
						actions={
							<Link className="link text-[13px]" to="/vulnerabilities">
								All findings
							</Link>
						}
					>
						{remediationNotice && (
							<div className="pad">
								<Notice tone={remediationNotice.tone}>
									<div className="row-actions">
										<span>{remediationNotice.message}</span>
										{remediationNotice.url && (
											<a
												className="link inline-flex items-center gap-1"
												href={remediationNotice.url}
												target="_blank"
												rel="noreferrer"
											>
												Open on GitHub
												<ExternalLink size={12} strokeWidth={1.8} aria-hidden="true" />
											</a>
										)}
									</div>
								</Notice>
							</div>
						)}
						{opportunities.length === 0 ? (
							<div className="list-empty">
								No fixable dependency vulnerabilities reported on the latest scans.
							</div>
						) : (
							<ul className="list">
								{opportunities.map((g) => (
									<li className="list-row" key={g.key}>
										<div className="list-main">
											<div className="list-title row-actions">
												<Link className="link" to={`/vulnerabilities?project=${g.projectId}`}>
													{g.projectName}
												</Link>
												<code>
													{g.packageName}@{g.packageVersion}
												</code>
												<Tag tone="ok">→ {g.suggestedVersion}</Tag>
											</div>
											<div className="list-sub">
												<code className="path">{g.sourcePath}</code> · {g.findings.length}{" "}
												{g.findings.length === 1 ? "advisory" : "advisories"}
											</div>
										</div>
										<div className="list-end">
											{g.kevExploited && <Tag tone="err">KEV</Tag>}
											<Severity value={g.maxSeverity} />
											{g.openPrUrl ? (
												<a
													className="tag"
													data-tone="ok"
													href={g.openPrUrl}
													target="_blank"
													rel="noreferrer"
												>
													PR #{g.openPrNumber}
												</a>
											) : canAdmin ? (
												<Button
													size="sm"
													variant="primary"
													disabled={openPR.isPending}
													onClick={() => openPR.mutate(g)}
												>
													<GitPullRequest size={12} strokeWidth={1.8} aria-hidden="true" />
													{openingKey === g.key ? "Opening…" : "Open PR"}
												</Button>
											) : null}
										</div>
									</li>
								))}
							</ul>
						)}
					</Card>

					<Card title="Capability ledger" sub="What this build proves cleanly">
						<details className="ledger-details">
							<summary>
								<span>{LEDGER.length} verified control-plane capabilities</span>
								<span className="muted text-[12px]">Toggle details</span>
							</summary>
							<div>
								{LEDGER.map((row, i) => (
									<div className="capability" key={row.name}>
										<span className="capability-index">{String(i + 1).padStart(2, "0")}</span>
										<div>
											<b>{row.name}</b>
											<span>{row.detail}</span>
										</div>
										<Tag tone={row.tone ?? "outline"}>{row.state}</Tag>
									</div>
								))}
							</div>
						</details>
					</Card>
				</div>

				<div className="stack-sm">
					<Card
						title="Prioritized threat intelligence"
						sub="Policy-scored KEV & EPSS matches"
						actions={
							<Link className="link text-[13px]" to="/intelligence">
								All matches
							</Link>
						}
					>
						<ul className="list">
							{matches.map((m) => (
								<li className="list-row" key={`${m.scan_finding_id}-${m.scan_run_id}`}>
									<div className="list-main">
										<div className="list-title">
											<Link className="link mono" to={`/projects/${m.project_id}`}>
												{m.vulnerability_id}
											</Link>
										</div>
										<div className="list-sub">
											{m.project_name} ·{" "}
											<code>
												{m.package_name}@{m.package_version}
											</code>
										</div>
									</div>
									<div className="list-end">
										{m.kev_exploited && <Tag tone="err">KEV</Tag>}
										{m.max_epss !== null && (
											<span className="mono text-[11.5px] text-(--text-3) num">
												EPSS {(m.max_epss * 100).toFixed(1)}%
											</span>
										)}
										<Tag tone={severityTone(m.effective_severity)}>
											{m.effective_severity} · <span className="num">{m.priority_score}</span>
										</Tag>
									</div>
								</li>
							))}
						</ul>
						{matches.length === 0 && (
							<div className="list-empty">
								No KEV/EPSS intelligence correlations observed on current scans.
							</div>
						)}
					</Card>

					<Card
						title="Recent scans"
						actions={
							<Link className="link text-[13px]" to="/scans">
								All scans
							</Link>
						}
					>
						<ul className="list">
							{recentScans.map((s) => (
								<li key={s.id}>
									<Link className="list-row" to={`/scans/${s.id}`}>
										<div className="list-main">
											<div className="list-title">
												{names.get(s.project_id) ?? shortSHA(s.project_id, 8)}
											</div>
											<div className="list-sub mono">
												{s.scan_type} ·{" "}
												{shortSHA(
													typeof s.target.reference === "string" ? s.target.reference : "",
													10,
												)}
											</div>
										</div>
										<div className="list-end">
											<Time value={s.updated_at} />
											<StatusTag status={s.status} />
										</div>
									</Link>
								</li>
							))}
						</ul>
						{recentScans.length === 0 && (
							<div className="list-empty">No scans yet. Start one from a project page.</div>
						)}
					</Card>

					<Card
						title="Recent jobs"
						actions={
							<Link className="link text-[13px]" to="/jobs">
								Queue
							</Link>
						}
					>
						<ul className="list">
							{jobRows.map((j) => (
								<li className="list-row" key={j.id}>
									<div className="list-main">
										<div className="list-title mono">{j.type}</div>
									</div>
									<div className="list-end">
										<Time value={j.created_at} />
										<StatusTag status={j.status} />
									</div>
								</li>
							))}
						</ul>
						{jobRows.length === 0 && <div className="list-empty">No jobs have run yet.</div>}
					</Card>

					<Card
						title="Provider connections"
						actions={
							<Link className="link text-[13px]" to="/integrations">
								Manage
							</Link>
						}
					>
						<ul className="list">
							{conns.map((c) => (
								<li className="list-row" key={c.id}>
									<div className="list-main">
										<div className="list-title">{c.account_login || "Installation pending"}</div>
										<div className="list-sub">
											{c.base_url ? `${c.provider} · ${c.base_url}` : c.provider}
										</div>
									</div>
									<div className="list-end">
										<StatusTag status={c.status} />
									</div>
								</li>
							))}
						</ul>
						{conns.length === 0 && <div className="list-empty">No provider is connected yet.</div>}
					</Card>
				</div>
			</div>
		</>
	);
}
