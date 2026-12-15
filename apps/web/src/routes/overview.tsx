import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { ExternalLink, GitPullRequest, ShieldAlert, Wrench } from "lucide-react";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { compactVersion, scanTypeLabel, shortSHA } from "../lib/format";
import { Severity } from "../components/findings";
import {
	EPSSMeter,
	EcosystemSpectrum,
	PostureTrendChart,
	RiskSpectrumBar,
	ScanCadenceChart,
	ecosystemColor,
	ecosystemLabel,
} from "../components/telemetry";
import {
	Button,
	ButtonLink,
	Card,
	EmptyState,
	Notice,
	PageHeader,
	PageLoading,
	Segmented,
	StatusTag,
	Tag,
	Time,
} from "../components/ui";

type Overview = ResponseOf<"/overview", "get">;
type Connections = ResponseOf<"/connections", "get">;
type Jobs = ResponseOf<"/jobs", "get">;
type Scans = ResponseOf<"/scan-requests", "get">;
type IntelSources = ResponseOf<"/intelligence/sources", "get">;
type PortfolioReport = ResponseOf<"/reports/portfolio", "get">;
type PostureTrends = ResponseOf<"/reports/trends", "get">;
type FleetStatus = ResponseOf<"/fleet/status", "get">;
type IntelMatches = ResponseOf<"/intelligence/matches", "get">;
type PackageGroupsResponse = ResponseOf<"/findings/packages", "get">;
type PackageGroup = PackageGroupsResponse["packages"][number];
type OpenPRResponse = ResponseOf<"/projects/{id}/automation/open-pr", "post">;
type OpenIssueResponse = ResponseOf<"/projects/{id}/automation/open-issue", "post">;

export function OverviewPage() {
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const qc = useQueryClient();
	const [openingKey, setOpeningKey] = useState<string | null>(null);
	const [matrixFilter, setMatrixFilter] = useState<"risk" | "all" | "clean">("risk");
	const [activityTab, setActivityTab] = useState<"scans" | "jobs">("scans");
	const [trendDays, setTrendDays] = useState<"30" | "90">("30");
	const [remediationNotice, setRemediationNotice] = useState<{
		tone: "ok" | "err";
		message: string;
		url?: string;
	} | null>(null);
	const [onboardingDismissed, setOnboardingDismissed] = useState<boolean>(() => {
		try {
			return localStorage.getItem("hexu-onboarding-dismissed") === "1";
		} catch {
			return false;
		}
	});
	const dismissOnboarding = () => {
		setOnboardingDismissed(true);
		try {
			localStorage.setItem("hexu-onboarding-dismissed", "1");
		} catch {
			// storage unavailable — dismissal still applies this session
		}
	};

	const overview = useQuery({
		queryKey: ["overview"],
		queryFn: () => api.get<Overview>("/overview"),
		refetchInterval: (q) => {
			const o = q.state.data?.overview;
			return (o?.jobs_running ?? 0) > 0 || (o?.jobs_queued ?? 0) > 0 ? 15000 : 60000;
		},
	});
	const scans = useQuery({
		queryKey: ["scans", "overview"],
		queryFn: () => api.get<Scans>("/scan-requests?limit=25"),
		refetchInterval: (q) => {
			const o = qc.getQueryData<Overview>(["overview"])?.overview;
			const hasActiveScan = (q.state.data?.scan_requests ?? []).some((s) =>
				["queued", "running", "cancelling"].includes(s.status),
			);
			const hasActiveJob = (o?.jobs_running ?? 0) > 0 || (o?.jobs_queued ?? 0) > 0;
			return hasActiveScan || hasActiveJob ? 15000 : 60000;
		},
	});
	const getActivePoll = () => {
		const o = qc.getQueryData<Overview>(["overview"])?.overview;
		const s = qc.getQueryData<Scans>(["scans", "overview"])?.scan_requests;
		const jobActive = (o?.jobs_running ?? 0) > 0 || (o?.jobs_queued ?? 0) > 0;
		const scanActive = (s ?? []).some((row) =>
			["queued", "running", "cancelling"].includes(row.status),
		);
		return jobActive || scanActive ? 15000 : 60000;
	};
	const portfolio = useQuery({
		queryKey: ["portfolio-report"],
		queryFn: () => api.get<PortfolioReport>("/reports/portfolio"),
		refetchInterval: getActivePoll,
	});
	const trends = useQuery({
		queryKey: ["posture-trends", trendDays],
		queryFn: () => api.get<PostureTrends>(`/reports/trends?days=${trendDays}`),
		refetchInterval: getActivePoll,
	});
	const fleet = useQuery({
		queryKey: ["fleet-status"],
		queryFn: () => api.get<FleetStatus>("/fleet/status"),
		refetchInterval: getActivePoll,
	});
	const connections = useQuery({
		queryKey: ["connections"],
		queryFn: () => api.get<Connections>("/connections"),
	});
	const jobs = useQuery({
		queryKey: ["jobs", "recent"],
		queryFn: () => api.get<Jobs>("/jobs?limit=5"),
		refetchInterval: getActivePoll,
		enabled: activityTab === "jobs",
	});
	const intelSources = useQuery({
		queryKey: ["intelligence-sources"],
		queryFn: () => api.get<IntelSources>("/intelligence/sources"),
	});
	const intelMatches = useQuery({
		queryKey: ["intelligence-matches", "overview"],
		queryFn: () => api.get<IntelMatches>("/intelligence/matches?limit=5"),
		refetchInterval: getActivePoll,
	});
	const fixablePackages = useQuery({
		queryKey: ["portfolio-packages", "overview-fixable"],
		queryFn: () => api.get<PackageGroupsResponse>("/findings/packages?fixable=true&limit=10"),
		refetchInterval: getActivePoll,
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

	const openIssue = useMutation({
		mutationFn: async (g: PackageGroup) => {
			setOpeningKey(g.key);
			return api.post<OpenIssueResponse>(
				`/projects/${encodeURIComponent(g.project_id)}/automation/open-issue`,
				{
					mode: "package",
					package_name: g.package_name,
					ecosystem: g.ecosystem,
					source_path: g.source_path,
					vulnerability_ids: g.vulnerability_ids,
				},
			);
		},
		onSuccess: (res, g) => {
			setOpeningKey(null);
			setRemediationNotice({
				tone: "ok",
				message: `${res.updated ? "Updated" : "Opened"} tracking issue #${res.item.external_number} for ${g.package_name} in ${g.project_name}.`,
				url: res.item.external_url,
			});
			void qc.invalidateQueries({ queryKey: ["portfolio-packages"] });
			void qc.invalidateQueries({ queryKey: ["portfolio-findings"] });
			void qc.invalidateQueries({ queryKey: ["automation-items"] });
		},
		onError: (err, g) => {
			setOpeningKey(null);
			const msg = err instanceof APIError ? err.message : "Could not open issue.";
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
	const names = new Map(
		(portfolio.data?.projects ?? []).map((p) => [p.project_id, p.repo_full_name]),
	);
	const conns = connections.data?.connections ?? [];
	const liveConns = conns.filter((c) => c.status !== "disconnected");
	const visibleConns = liveConns.length > 0 ? liveConns : conns.slice(0, 2);
	const jobRows = (jobs.data?.jobs ?? []).slice(0, 5);
	const recentScans = (scans.data?.scan_requests ?? []).slice(0, 5);
	const sources = intelSources.data?.sources ?? [];
	const syncedSources = sources.filter((s) => s.status === "succeeded").length;

	const summary = portfolio.data?.summary;
	const totalFindings = summary?.total_findings ?? 0;
	const critical = summary?.critical_findings ?? 0;
	const high = summary?.high_findings ?? 0;
	const medium = summary?.medium_findings ?? 0;
	const low = summary?.low_findings ?? 0;
	const unknown = summary?.unknown_findings ?? 0;
	const scannedProjects = summary?.scanned_projects ?? 0;
	const activeProjects = summary?.active_projects ?? o.projects ?? 0;
	const fixableTotal = portfolio.data?.fixable_findings ?? 0;
	const fixablePct = totalFindings > 0 ? Math.round((fixableTotal / totalFindings) * 100) : 0;
	const prReadyTotal = portfolio.data?.pr_ready_findings ?? 0;
	const kevCount = summary?.kev_exploited_findings ?? 0;
	const unscanned = scannedProjects === 0;

	const ecoItems = (portfolio.data?.ecosystems ?? []).filter((e) => e.findings > 0);
	const sortedProjects = [...(portfolio.data?.projects ?? [])].sort((a, b) => {
		if (a.kev_exploited !== b.kev_exploited) return b.kev_exploited - a.kev_exploited;
		if (a.critical !== b.critical) return b.critical - a.critical;
		if (a.high !== b.high) return b.high - a.high;
		return b.finding_count - a.finding_count;
	});
	const atRiskCount = sortedProjects.filter((p) => p.finding_count > 0 || !p.scanned).length;
	const cleanCount = sortedProjects.filter((p) => p.scanned && p.finding_count === 0).length;
	const filteredProjects = sortedProjects.filter((row) => {
		if (matrixFilter === "risk") return row.finding_count > 0 || !row.scanned;
		if (matrixFilter === "clean") return row.scanned && row.finding_count === 0;
		return true;
	});
	const visibleProjects = filteredProjects.slice(0, 8);

	const matches = (intelMatches.data?.matches ?? []).slice(0, 5);
	const matchTotal = intelMatches.data?.summary?.total ?? matches.length;
	const opportunities = (fixablePackages.data?.packages ?? [])
		.filter((g) => g.suggested_version !== "")
		.slice(0, 5);

	const sevSegments = [
		{ key: "CRITICAL", label: "Critical", count: critical, color: "var(--sev-critical)" },
		{ key: "HIGH", label: "High", count: high, color: "var(--sev-high)" },
		{ key: "MEDIUM", label: "Medium", count: medium, color: "var(--sev-medium)" },
		{ key: "LOW", label: "Low", count: low, color: "var(--sev-low)" },
		{ key: "UNKNOWN", label: "Unknown", count: unknown, color: "var(--sev-unknown)" },
	];

	const fleetPools = fleet.data?.fleet.pools ?? [];
	const totalWorkersOnline = fleetPools.reduce((sum, p) => sum + p.workers_online, 0);

	return (
		<>
			<PageHeader
				title="Overview"
				desc={`${activeProjects} repositories${sources.length > 0 ? ` · ${syncedSources}/${sources.length} threat feeds synced` : ""}`}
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

			{!onboardingDismissed &&
				(liveConns.length === 0 || totalWorkersOnline === 0 || scannedProjects === 0) && (
					<Card
						title="Get HEXU running"
						sub="First-run checklist — dismiss anytime; this card returns until setup is complete."
						actions={
							<Button size="sm" variant="ghost" onClick={dismissOnboarding}>
								Dismiss
							</Button>
						}
					>
						<div className="pad onboarding">
							<div className="onboarding-steps">
								<Link className="onboarding-step" to="/integrations">
									<span className="step-n">1</span>
									<span>
										<strong>Connect a provider</strong>
										<span className="cell-sub block">
											GitHub, GitLab, Gitea, or Forgejo — {liveConns.length} live connection
											{liveConns.length === 1 ? "" : "s"} right now.
										</span>
									</span>
								</Link>
								<Link className="onboarding-step" to="/jobs">
									<span className="step-n">2</span>
									<span>
										<strong>Register a worker</strong>
										<span className="cell-sub block">
											{totalWorkersOnline} worker{totalWorkersOnline === 1 ? "" : "s"} online —
											scans run on isolated workers.
										</span>
									</span>
								</Link>
								<Link className="onboarding-step" to="/scans">
									<span className="step-n">3</span>
									<span>
										<strong>Run a first scan</strong>
										<span className="cell-sub block">
											{scannedProjects} scanned repositories so far.
										</span>
									</span>
								</Link>
								<Link className="onboarding-step" to="/intelligence">
									<span className="step-n">4</span>
									<span>
										<strong>Sync threat intelligence</strong>
										<span className="cell-sub block">
											KEV, EPSS, and OSV mirrors enrich findings once synced.
										</span>
									</span>
								</Link>
							</div>
						</div>
					</Card>
				)}

			<section className="posture-hero" aria-label="Security posture summary">
				<div className="posture-kpis">
					<Link className="posture-kpi" to="/vulnerabilities">
						<span className="posture-kpi-label">Open findings</span>
						<span className="posture-kpi-value">
							{unscanned ? "—" : totalFindings.toLocaleString()}
						</span>
						<span className="posture-kpi-sub">
							{unscanned
								? "No scans run yet"
								: `${critical.toLocaleString()} critical · ${high.toLocaleString()} high`}
						</span>
					</Link>

					<Link
						className={`posture-kpi ${fixableTotal > 0 ? "is-ok" : ""}`}
						to="/vulnerabilities?fixable=true"
					>
						<span className="posture-kpi-label">Fix available</span>
						<span className="posture-kpi-value">{totalFindings > 0 ? `${fixablePct}%` : "—"}</span>
						<span className="posture-kpi-sub">
							{fixableTotal.toLocaleString()} of {totalFindings.toLocaleString()} ·{" "}
							{prReadyTotal.toLocaleString()} PR-ready
						</span>
					</Link>

					<Link
						className={`posture-kpi ${kevCount > 0 ? "is-alert" : ""}`}
						to={kevCount > 0 ? "/intelligence" : "/vulnerabilities"}
					>
						<span className="posture-kpi-label">Exploited (KEV)</span>
						<span className="posture-kpi-value">{kevCount.toLocaleString()}</span>
						<span className="posture-kpi-sub">
							{matchTotal.toLocaleString()} threat intelligence matches
						</span>
					</Link>

					<Link className="posture-kpi" to="/projects">
						<span className="posture-kpi-label">Repositories</span>
						<span className="posture-kpi-value">
							{scannedProjects}/{activeProjects}
						</span>
						<span className="posture-kpi-sub">
							{atRiskCount} at risk · {cleanCount} clean
						</span>
					</Link>
				</div>

				<div className="posture-bar-strip">
					<div className="posture-sev-bar" role="img" aria-label="Findings by severity">
						{!unscanned && totalFindings === 0 ? (
							<span
								className="posture-sev-seg"
								style={{ width: "100%", background: "var(--ok)" }}
							/>
						) : (
							sevSegments
								.filter((s) => s.count > 0)
								.map((s) => (
									<span
										key={s.key}
										className="posture-sev-seg"
										title={`${s.label}: ${s.count.toLocaleString()}`}
										style={{
											width: `${Math.max(2, (s.count / Math.max(1, totalFindings)) * 100)}%`,
											background: s.color,
										}}
									/>
								))
						)}
					</div>
					<div className="posture-bar-row">
						<div className="posture-sev-legend">
							{sevSegments.map((s) => (
								<Link
									key={s.key}
									to={`/vulnerabilities?severity=${s.key}`}
									className={`posture-sev-item ${!unscanned && s.count === 0 ? "is-zero" : ""}`}
								>
									<span className="sev-dot" style={{ background: s.color }} aria-hidden="true" />
									<span>{s.label}</span>
									<strong>{unscanned ? "—" : s.count.toLocaleString()}</strong>
								</Link>
							))}
						</div>
						{ecoItems.length > 0 && (
							<div className="posture-eco-links">
								{ecoItems.map((eco) => (
									<Link
										key={eco.ecosystem}
										className="posture-eco-link"
										to={`/vulnerabilities?ecosystem=${encodeURIComponent(eco.ecosystem)}`}
									>
										<span
											className="eco-dot"
											style={{ background: ecosystemColor(eco.ecosystem) }}
											aria-hidden="true"
										/>
										<span>{ecosystemLabel(eco.ecosystem)}</span>
										<strong className="num text-(--text)">{eco.findings.toLocaleString()}</strong>
									</Link>
								))}
							</div>
						)}
					</div>
				</div>
			</section>

			<div className="grid-2">
				<Card
					title="Ecosystem distribution"
					sub="Findings by ecosystem — select a segment to triage"
				>
					<div className="pad">
						<EcosystemSpectrum
							items={ecoItems.map((e) => ({
								ecosystem: e.ecosystem,
								count: e.findings,
								critical: e.critical,
								high: e.high,
							}))}
							linkBase="/vulnerabilities"
							unitLabel="findings"
						/>
					</div>
				</Card>
				<Card title="Scan cadence" sub="Last 14 days from recent scan requests">
					<div className="pad">
						<ScanCadenceChart scans={scans.data?.scan_requests ?? []} />
					</div>
				</Card>
			</div>

			<Card
				title="Historical posture trends"
				sub="Severity, KEV and reachable counts from daily snapshots of latest scans"
				actions={
					<Segmented<"30" | "90">
						label="Posture trend window"
						value={trendDays}
						onChange={setTrendDays}
						options={[
							{ id: "30", label: "30d" },
							{ id: "90", label: "90d" },
						]}
					/>
				}
			>
				<div className="pad">
					{trends.isLoading ? (
						<p className="note">Loading posture history…</p>
					) : trends.isError ? (
						<Notice tone="err">Could not load posture trends.</Notice>
					) : (
						<>
							<PostureTrendChart snapshots={trends.data?.snapshots ?? []} />
							{trends.data?.summary && (
								<p className="cell-sub" style={{ marginTop: 8 }}>
									<span className="num">
										Δ {trendDays}d: findings{" "}
										{trends.data.summary.delta_total_findings >= 0 ? "+" : ""}
										{trends.data.summary.delta_total_findings} · critical{" "}
										{trends.data.summary.delta_critical >= 0 ? "+" : ""}
										{trends.data.summary.delta_critical} · high{" "}
										{trends.data.summary.delta_high >= 0 ? "+" : ""}
										{trends.data.summary.delta_high} · KEV{" "}
										{trends.data.summary.delta_kev >= 0 ? "+" : ""}
										{trends.data.summary.delta_kev}
										{trends.data.summary.policy_compliance_pct != null &&
											` · policy compliance ${trends.data.summary.policy_compliance_pct.toFixed(1)}%`}
									</span>
								</p>
							)}
						</>
					)}
				</div>
			</Card>

			<div className="grid-main">
				<div className="stack-sm">
					<Card
						title="Priority fixes"
						actions={
							<Link
								className="link text-[12.5px] text-(--text-2)"
								to="/vulnerabilities?fixable=true"
							>
								View all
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
												Open PR
												<ExternalLink size={12} strokeWidth={1.8} aria-hidden="true" />
											</a>
										)}
									</div>
								</Notice>
							</div>
						)}
						{opportunities.length === 0 ? (
							<div className="list-empty">
								No patchable vulnerabilities reported on the latest scans.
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
												<span
													className="mono text-[12px] font-medium"
													style={{ color: "var(--ok)" }}
													title={g.suggested_version}
												>
													→ {compactVersion(g.suggested_version)}
												</span>
											</div>
											<div className="list-sub">
												<Link className="link text-(--text-2)" to={`/projects/${g.project_id}`}>
													{g.project_name}
												</Link>{" "}
												· <span className="num">{g.finding_count}</span>{" "}
												{g.finding_count === 1 ? "advisory" : "advisories"}
											</div>
											{!g.can_try_pr && g.pr_blocker && (
												<div className="list-sub" title={g.pr_blocker}>
													No direct PR: {g.pr_blocker}
												</div>
											)}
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
											) : (
												<>
													{g.open_issue_url && (
														<a
															className="tag"
															data-tone="live"
															href={g.open_issue_url}
															target="_blank"
															rel="noreferrer"
														>
															Issue #{g.open_issue_number}
														</a>
													)}
													{canAdmin && (
														<>
															{g.can_try_pr && (
																<Button
																	size="sm"
																	variant="accent"
																	disabled={openPR.isPending || openIssue.isPending}
																	onClick={() => openPR.mutate(g)}
																>
																	<GitPullRequest size={12} strokeWidth={1.8} aria-hidden="true" />
																	{openingKey === g.key ? "Opening…" : "Fix PR"}
																</Button>
															)}
															{g.can_plan_update && (
																<ButtonLink
																	to={`/updates?project=${g.project_id}`}
																	size="sm"
																	variant="ghost"
																>
																	<Wrench size={12} strokeWidth={1.8} aria-hidden="true" />
																	Plan update
																</ButtonLink>
															)}
															{!g.open_issue_url && !g.can_try_pr && g.can_track_issue && (
																<Button
																	size="sm"
																	variant="ghost"
																	title={g.pr_blocker}
																	disabled={openPR.isPending || openIssue.isPending}
																	onClick={() => openIssue.mutate(g)}
																>
																	<ShieldAlert size={12} strokeWidth={1.8} aria-hidden="true" />
																	{openingKey === g.key ? "Opening…" : "Track fix"}
																</Button>
															)}
														</>
													)}
												</>
											)}
										</div>
									</li>
								))}
							</ul>
						)}
					</Card>

					<Card
						title="Repositories"
						actions={
							<div className="projects-toolbar">
								<Segmented<"risk" | "all" | "clean">
									label="Filter overview repositories"
									value={matrixFilter}
									onChange={setMatrixFilter}
									options={[
										{ id: "risk", label: "At risk", count: atRiskCount },
										{ id: "all", label: "All", count: sortedProjects.length },
										{ id: "clean", label: "Clean", count: cleanCount },
									]}
								/>
								<Link className="link text-[12.5px] text-(--text-2)" to="/projects">
									View all
								</Link>
							</div>
						}
					>
						{sortedProjects.length === 0 ? (
							<EmptyState
								title="No repositories tracked yet"
								hint="Connect GitHub, GitLab, Gitea, Forgejo, or upload CI scan results."
								action={
									<ButtonLink to="/integrations" variant="primary" size="sm">
										Connect repository
									</ButtonLink>
								}
							/>
						) : visibleProjects.length === 0 ? (
							<div className="list-empty">No repositories match this filter.</div>
						) : (
							<ul className="list">
								{visibleProjects.map((row) => (
									<li className="matrix-row" key={row.project_id}>
										<div className="matrix-main">
											<Link className="link matrix-repo" to={`/projects/${row.project_id}`}>
												{row.repo_full_name}
											</Link>
											<div className="matrix-meta">
												<span>{row.default_branch}</span>
												{row.fixable > 0 && <span>· {row.fixable} fixable</span>}
												{row.kev_exploited > 0 && (
													<span className="errtext font-medium">· {row.kev_exploited} KEV</span>
												)}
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
						title="Active threats"
						actions={
							<Link className="link text-[12.5px] text-(--text-2)" to="/intelligence">
								All {matchTotal > 0 ? matchTotal.toLocaleString() : ""}
							</Link>
						}
						foot={
							<div className="row-actions">
								<Link className="link text-(--text-2)" to="/intelligence?tab=feed">
									Advisory feed
								</Link>
								<span className="muted">·</span>
								<Link className="link text-(--text-2)" to="/intelligence?tab=mirrors">
									Sources &amp; mirrors
								</Link>
							</div>
						}
					>
						{matches.length === 0 ? (
							<div className="list-empty">No KEV/EPSS matches observed on current scans.</div>
						) : (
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
													{m.package_name}@{compactVersion(m.package_version)}
												</code>
											</div>
										</div>
										<div className="list-end">
											<EPSSMeter score={m.max_epss} compact />
											<Severity value={m.effective_severity} />
										</div>
									</li>
								))}
							</ul>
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
									{ id: "scans", label: "Scans" },
									{ id: "jobs", label: "Jobs" },
								]}
							/>
						}
						foot={
							<Link
								className="link text-(--text-2)"
								to={activityTab === "scans" ? "/scans" : "/jobs"}
							>
								{activityTab === "scans" ? "View scan history" : "View job queue"}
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
													<div className="list-sub">
														{scanTypeLabel(s.scan_type)} ·{" "}
														<code className="mono">
															{shortSHA(
																typeof s.target.reference === "string" ? s.target.reference : "",
																8,
															)}
														</code>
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

			<footer className="status-footer" aria-label="Control plane status">
				<div className="status-footer-items">
					{visibleConns.length === 0 ? (
						<span>No providers connected</span>
					) : (
						visibleConns.map((c) => (
							<StatusTag
								key={c.id}
								status={c.status}
								label={`${c.provider} · ${c.account_login || "pending"}`}
							/>
						))
					)}
					{fleet.data?.fleet && (
						<StatusTag
							status={fleet.data.fleet.instance.is_scheduler_leader ? "succeeded" : "online"}
							label={
								fleet.data.fleet.instance.is_scheduler_leader
									? `Scheduler leader${totalWorkersOnline > 0 ? ` · ${totalWorkersOnline} workers` : ""}`
									: "Standby replica"
							}
						/>
					)}
					<span className="num muted">
						{queued + running} queue active{failed > 0 ? ` · ${failed} failed` : ""}
					</span>
				</div>
				<div className="status-footer-links">
					<Link className="link text-(--text-2)" to="/integrations">
						Integrations
					</Link>
					<Link className="link text-(--text-2)" to="/jobs">
						Fleet &amp; Jobs
					</Link>
					<Link className="link text-(--text-2)" to="/settings">
						Settings
					</Link>
				</div>
			</footer>
		</>
	);
}
