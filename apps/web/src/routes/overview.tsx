import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { ExternalLink, GitPullRequest } from "lucide-react";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { compactVersion, scanTypeLabel, shortSHA } from "../lib/format";
import { Severity } from "../components/findings";
import {
	ActivityMosaic,
	EPSSMeter,
	EcosystemSpectrum,
	FleetCapacityMeter,
	LeverageMeter,
	PostureRing,
	RiskSpectrumBar,
} from "../components/telemetry";
import {
	Button,
	ButtonLink,
	Card,
	EmptyState,
	Input,
	Notice,
	PageHeader,
	PageLoading,
	Segmented,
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
type PackageGroupsResponse = ResponseOf<"/findings/packages", "get">;
type PackageGroup = PackageGroupsResponse["packages"][number];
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
	const [matrixFilter, setMatrixFilter] = useState<"risk" | "all" | "clean">("risk");
	const [matrixSearch, setMatrixSearch] = useState("");
	const [showAllMatrix, setShowAllMatrix] = useState(false);
	const [activityTab, setActivityTab] = useState<"scans" | "jobs">("scans");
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
		queryFn: () => api.get<Jobs>("/jobs?limit=8"),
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
	const fixablePackages = useQuery({
		queryKey: ["portfolio-packages", "overview-fixable"],
		queryFn: () => api.get<PackageGroupsResponse>("/findings/packages?fixable=true&limit=12"),
		refetchInterval: 30000,
	});
	const openAutomation = useQuery({
		queryKey: ["automation-items", "overview-open"],
		queryFn: () => api.get<AutomationItemsResponse>("/automation/items?status=open&limit=50"),
		refetchInterval: 30000,
	});

	const openPR = useMutation({
		mutationFn: async (g: PackageGroup) => {
			setOpeningKey(g.key);
			return api.post<OpenPRResponse>(
				`/projects/${encodeURIComponent(g.project_id)}/automation/open-pr`,
				{
					package_name: g.package_name,
					ecosystem: g.ecosystem,
					source_path: g.source_path,
					target_version: g.suggested_version || undefined,
					vulnerability_ids: g.vulnerability_ids,
				},
			);
		},
		onSuccess: (res, g) => {
			setOpeningKey(null);
			setRemediationNotice({
				tone: "ok",
				message: `${res.updated ? "Updated" : "Opened"} PR #${res.item.external_number} for ${g.package_name} in ${g.project_name}.`,
				url: res.item.external_url,
			});
			void qc.invalidateQueries({ queryKey: ["portfolio-packages"] });
			void qc.invalidateQueries({ queryKey: ["portfolio-findings"] });
			void qc.invalidateQueries({ queryKey: ["automation-items"] });
		},
		onError: (err, g) => {
			setOpeningKey(null);
			const msg = err instanceof APIError ? err.message : "Could not open PR.";
			setRemediationNotice({
				tone: "err",
				message: `${g.project_name} (${g.package_name}): ${msg}`,
			});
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
	const liveConns = conns.filter((c) => c.status !== "disconnected");
	const visibleConns = liveConns.length > 0 ? liveConns : conns;
	const disconnectedConns = liveConns.length > 0 ? conns.length - liveConns.length : 0;
	const jobRows = jobs.data?.jobs ?? [];
	const scanRows = scans.data?.scan_requests ?? [];
	const recentScans = scanRows.slice(0, 7);
	const sources = intelSources.data?.sources ?? [];
	const syncedSources = sources.filter((s) => s.status === "succeeded").length;
	const summary = portfolio.data?.summary;
	const fixableTotal = portfolio.data?.fixable_findings ?? 0;
	const ecoItems = (portfolio.data?.ecosystems ?? []).map((e) => ({
		ecosystem: e.ecosystem,
		count: e.findings,
		critical: e.critical,
		high: e.high,
	}));

	const sortedProjects = [...(portfolio.data?.projects ?? [])].sort((a, b) => {
		if (a.kev_exploited !== b.kev_exploited) return b.kev_exploited - a.kev_exploited;
		if (a.critical !== b.critical) return b.critical - a.critical;
		if (a.high !== b.high) return b.high - a.high;
		return b.finding_count - a.finding_count;
	});
	const needle = matrixSearch.trim().toLowerCase();
	const filteredProjects = sortedProjects.filter((row) => {
		if (needle && !row.repo_full_name.toLowerCase().includes(needle)) return false;
		if (matrixFilter === "risk") return row.finding_count > 0 || !row.scanned;
		if (matrixFilter === "clean") return row.scanned && row.finding_count === 0;
		return true;
	});
	const matrixDisplayLimit = showAllMatrix || needle !== "" ? filteredProjects.length : 10;
	const visibleProjects = filteredProjects.slice(0, matrixDisplayLimit);

	const matches = intelMatches.data?.matches ?? [];
	const matchTotal = intelMatches.data?.summary?.total ?? matches.length;
	const opportunities = (fixablePackages.data?.packages ?? [])
		.filter((g) => g.suggested_version !== "")
		.slice(0, 6);
	const openAutomationItems = openAutomation.data?.items ?? [];
	const openPRCount = openAutomationItems.filter((i) => i.kind === "pull_request").length;
	const openIssueCount = openAutomationItems.filter((i) => i.kind === "issue").length;
	const activeFaults = failed + connectionErrors + webhookFailures;

	return (
		<>
			<PageHeader
				title="Overview"
				desc="Live portfolio risk posture, ecosystem exposure, and prioritized remediation queues."
				actions={
					<>
						<ButtonLink to="/vulnerabilities" size="sm">
							Triage findings
						</ButtonLink>
						<ButtonLink to="/scans" variant="primary" size="sm">
							Scans
						</ButtonLink>
					</>
				}
			/>

			<section className="instrument-hero" aria-label="Portfolio telemetry instrument">
				<div className="instrument-cell">
					<div className="instrument-kicker-row">
						<span className="instrument-kicker">Portfolio posture</span>
						<Link className="link text-[12px]" to="/vulnerabilities">
							All findings
						</Link>
					</div>
					<PostureRing summary={summary} />
				</div>

				<div className="instrument-cell">
					<LeverageMeter
						fixable={fixableTotal}
						total={summary?.total_findings ?? 0}
						assessed={summary?.assessed_findings ?? 0}
						openPRs={openPRCount}
						openIssues={openIssueCount}
					/>
					<div className="instrument-divider" />
					<div className="flex flex-col gap-2">
						<div className="instrument-kicker-row">
							<span className="instrument-kicker">Ecosystem exposure</span>
							<Link className="link text-[12px]" to="/dependencies">
								Package index
							</Link>
						</div>
						<EcosystemSpectrum items={ecoItems} linkBase="/vulnerabilities" />
					</div>
				</div>

				<div className="instrument-cell">
					<div className="instrument-kicker-row">
						<span className="instrument-kicker">14-day scan cadence</span>
						<Link className="link text-[12px]" to="/jobs">
							Jobs
						</Link>
					</div>
					<ActivityMosaic scans={scanRows} />
					<div className="instrument-divider" />
					<div className="health-strip" role="group" aria-label="Control-plane health">
						<Link className="health-chip" to="/projects">
							<span className="muted">Scanned</span>{" "}
							<strong className="num">
								{summary?.scanned_projects ?? 0}/{summary?.active_projects ?? o.projects ?? 0}
							</strong>
						</Link>
						<Link className="health-chip" to="/intelligence">
							<span className="muted">Mirrors</span>{" "}
							<strong className="num">
								{syncedSources}/{sources.length || 9}
							</strong>
						</Link>
						<Link className={`health-chip ${activeFaults > 0 ? "is-err" : ""}`} to="/jobs">
							<span className="muted">Queue</span>{" "}
							<strong className="num">
								{queued + running} active{activeFaults > 0 ? ` · ${activeFaults} faults` : ""}
							</strong>
						</Link>
					</div>
				</div>
			</section>

			<div className="grid-main">
				<div className="stack-sm">
					<Card
						title="Priority fix queue"
						sub="Highest-leverage package upgrades computed across latest repository scans"
						actions={
							<Link className="link text-[13px]" to="/vulnerabilities?fixable=true">
								All fixable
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
								No directly patchable vulnerabilities reported on the latest scans.
							</div>
						) : (
							<ul className="list">
								{opportunities.map((g) => (
									<li className="list-row" key={g.key}>
										<div className="list-main">
											<div className="list-title row-actions">
												<Link
													className="link"
													to={`/vulnerabilities?project=${g.project_id}&q=${encodeURIComponent(g.package_name)}`}
												>
													{g.package_name}
												</Link>
												<code className="muted" title={g.package_version}>
													{compactVersion(g.package_version)}
												</code>
												<Tag tone="outline" title={g.suggested_version}>
													→ {compactVersion(g.suggested_version)}
												</Tag>
											</div>
											<div className="list-sub">
												<Link className="link" to={`/projects/${g.project_id}`}>
													{g.project_name}
												</Link>{" "}
												· <code className="path">{g.source_path}</code> ·{" "}
												<span className="num">{g.finding_count}</span>{" "}
												{g.finding_count === 1 ? "advisory" : "advisories"}
											</div>
										</div>
										<div className="list-end">
											{g.kev_exploited && <Tag tone="err">KEV</Tag>}
											<Severity value={g.max_severity} />
											{g.open_pr_url ? (
												<a
													className="tag"
													data-tone="ok"
													href={g.open_pr_url}
													target="_blank"
													rel="noreferrer"
												>
													PR #{g.open_pr_number}
												</a>
											) : canAdmin ? (
												<Button
													size="sm"
													variant="primary"
													disabled={openPR.isPending}
													onClick={() => openPR.mutate(g)}
												>
													<GitPullRequest size={12} strokeWidth={1.8} aria-hidden="true" />
													{openingKey === g.key ? "Opening…" : "Fix PR"}
												</Button>
											) : null}
										</div>
									</li>
								))}
							</ul>
						)}
					</Card>

					<Card
						title="Repository risk matrix"
						sub={
							sortedProjects.length > 0
								? `${filteredProjects.length} of ${sortedProjects.length} tracked repositories`
								: "Awaiting repositories"
						}
						actions={
							<Link className="link text-[13px]" to="/projects">
								All projects
							</Link>
						}
						foot={
							filteredProjects.length > matrixDisplayLimit || showAllMatrix ? (
								<div className="flex items-center justify-between gap-2">
									<span>
										Showing {visibleProjects.length} of {filteredProjects.length} repositories
									</span>
									<Button
										size="sm"
										variant="ghost"
										onClick={() => setShowAllMatrix((open) => !open)}
									>
										{showAllMatrix ? "Show top 10" : `Show all ${filteredProjects.length}`}
									</Button>
								</div>
							) : undefined
						}
					>
						{sortedProjects.length > 0 && (
							<div className="card-toolbar">
								<div className="inline-controls">
									<Segmented<"risk" | "all" | "clean">
										label="Filter matrix repositories"
										value={matrixFilter}
										onChange={(v) => {
											setMatrixFilter(v);
											setShowAllMatrix(false);
										}}
										options={[
											{
												id: "risk",
												label: "At risk",
												count: sortedProjects.filter((p) => p.finding_count > 0 || !p.scanned)
													.length,
											},
											{ id: "all", label: "All", count: sortedProjects.length },
											{
												id: "clean",
												label: "Clean",
												count: sortedProjects.filter((p) => p.scanned && p.finding_count === 0)
													.length,
											},
										]}
									/>
									<Input
										type="search"
										className="w-48 max-w-full"
										placeholder="Filter repos…"
										aria-label="Filter risk matrix repositories"
										value={matrixSearch}
										onChange={(e) => setMatrixSearch(e.target.value)}
									/>
								</div>
							</div>
						)}
						{sortedProjects.length === 0 ? (
							<EmptyState
								title="No repositories tracked yet"
								hint="Connect GitHub, GitLab, Gitea, Forgejo, or run `hexu ci scan --upload` from any CI pipeline."
								action={
									<ButtonLink to="/integrations" variant="primary" size="sm">
										Connect repository
									</ButtonLink>
								}
							/>
						) : visibleProjects.length === 0 ? (
							<div className="list-empty">No repositories match the current matrix filter.</div>
						) : (
							<ul className="list">
								{visibleProjects.map((row) => (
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
												{row.fixable > 0 && <Tag tone="ok">{row.fixable} fixable</Tag>}
											</div>
										</div>
										<div className="matrix-bar">
											<Link to={`/vulnerabilities?project=${row.project_id}`}>
												<RiskSpectrumBar
													critical={row.critical}
													high={row.high}
													medium={row.medium}
													low={row.low}
													unknown={row.unknown}
													scanned={row.scanned}
													compact
												/>
											</Link>
										</div>
									</li>
								))}
							</ul>
						)}
					</Card>
				</div>

				<div className="stack-sm">
					<Card
						title="Prioritized threat signal"
						sub={
							matchTotal > 0
								? `${matchTotal} KEV & EPSS matched findings`
								: "Policy-scored threat intelligence"
						}
						actions={
							<Link className="link text-[13px]" to="/intelligence">
								All {matchTotal > 0 ? matchTotal : "matches"}
							</Link>
						}
					>
						<ul className="list">
							{matches.map((m) => (
								<li className="list-row" key={`${m.scan_finding_id}-${m.scan_run_id}`}>
									<div className="list-main">
										<div className="list-title row-actions">
											<Link
												className="link mono"
												to={`/vulnerabilities?q=${encodeURIComponent(m.vulnerability_id)}`}
											>
												{m.vulnerability_id}
											</Link>
											{m.kev_exploited && <Tag tone="err">KEV</Tag>}
										</div>
										<div className="list-sub">
											{m.project_name} ·{" "}
											<code>
												{m.package_name}@{m.package_version}
											</code>
										</div>
									</div>
									<div className="list-end">
										<EPSSMeter score={m.max_epss} compact />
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
						title="Recent activity"
						actions={
							<Segmented<"scans" | "jobs">
								label="Activity feed mode"
								value={activityTab}
								onChange={setActivityTab}
								options={[
									{ id: "scans", label: "Scans", count: recentScans.length },
									{ id: "jobs", label: "Jobs", count: jobRows.length },
								]}
							/>
						}
						foot={
							<Link className="link" to={activityTab === "scans" ? "/scans" : "/jobs"}>
								{activityTab === "scans" ? "View full scan history" : "Open control-plane queue"}
							</Link>
						}
					>
						{activityTab === "scans" ? (
							recentScans.length === 0 ? (
								<div className="list-empty">No scans yet. Start one from a project page.</div>
							) : (
								<ul className="list">
									{recentScans.map((s) => (
										<li key={s.id}>
											<Link className="list-row" to={`/scans/${s.id}`}>
												<div className="list-main">
													<div className="list-title">
														{names.get(s.project_id) ?? shortSHA(s.project_id, 8)}
													</div>
													<div className="list-sub mono">
														{scanTypeLabel(s.scan_type)} ·{" "}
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
							)
						) : jobRows.length === 0 ? (
							<div className="list-empty">No jobs have run yet.</div>
						) : (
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
						)}
					</Card>
				</div>
			</div>

			<Card
				title="Control plane & fleet"
				sub="Connected providers, scheduler health, and capabilities"
			>
				<div className="system-footer-card">
					<div className="grid-2">
						<div className="stack-xs">
							<div className="instrument-kicker-row">
								<span className="instrument-kicker">Provider connections</span>
								<Link className="link text-[12px]" to="/integrations">
									Manage
								</Link>
							</div>
							{conns.length === 0 ? (
								<span className="note">No provider connected yet.</span>
							) : (
								<div className="flex flex-wrap items-center gap-2">
									{visibleConns.map((c) => (
										<Link className="health-chip" key={c.id} to="/integrations">
											<span className="font-medium">{c.account_login || "Pending"}</span>
											<span className="muted">({c.provider})</span>
											<StatusTag status={c.status} />
										</Link>
									))}
									{disconnectedConns > 0 && (
										<Link className="muted text-[12px] link" to="/integrations">
											+{disconnectedConns} historical disconnected
										</Link>
									)}
								</div>
							)}
						</div>
						<div className="stack-xs">
							<span className="instrument-kicker">HA scheduler & worker pools</span>
							<FleetCapacityMeter fleet={fleet.data?.fleet} />
						</div>
					</div>
				</div>
				<details className="ledger-details">
					<summary>
						<span>{LEDGER.length} verified control-plane capabilities</span>
						<span className="muted text-[12px]">Inspect ledger</span>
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
		</>
	);
}
