import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { FolderGit2, Zap } from "lucide-react";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { shortSHA } from "../lib/format";
import { EcosystemSpectrum, RiskSpectrumBar } from "../components/telemetry";
import {
	Button,
	ButtonLink,
	Card,
	EmptyState,
	Input,
	Notice,
	PageHeader,
	PageLoading,
	Pager,
	Stat,
	Stats,
	StatusTag,
	Table,
	Tag,
	Time,
} from "../components/ui";

type Projects = ResponseOf<"/projects", "get">;
type Project = Projects["projects"][number];
type PortfolioReport = ResponseOf<"/reports/portfolio", "get">;

type ProjectFilterMode = "all" | "scanned" | "unscanned" | "findings" | "archived";
type ProjectSort = "risk" | "findings" | "recent" | "name";
const PAGE_OPTIONS = [25, 50, 100];

export function ProjectsPage() {
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const qc = useQueryClient();
	const [filter, setFilter] = useState("");
	const [provider, setProvider] = useState("all");
	const [mode, setMode] = useState<ProjectFilterMode>("all");
	const [sortBy, setSortBy] = useState<ProjectSort>("risk");
	const [pageSize, setPageSize] = useState(25);
	const [offset, setOffset] = useState(0);
	const [scanningId, setScanningId] = useState<string | null>(null);
	const [scanFeedback, setScanFeedback] = useState<{
		tone: "ok" | "warn" | "err";
		message: string;
	} | null>(null);

	const { data, isLoading } = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
		refetchInterval: 20000,
	});
	const portfolio = useQuery({
		queryKey: ["portfolio-report"],
		queryFn: () => api.get<PortfolioReport>("/reports/portfolio"),
		refetchInterval: 20000,
	});

	const quickScanOne = useMutation({
		mutationFn: async (p: Project) => {
			setScanningId(p.id);
			return api.post<ResponseOf<"/projects/{id}/scans/quick", "post">>(
				`/projects/${encodeURIComponent(p.id)}/scans/quick`,
			);
		},
		onSuccess: (res, p) => {
			setScanningId(null);
			setScanFeedback({
				tone: "ok",
				message: `Queued Quick OSV Scan for ${p.repo_full_name} (job ${shortSHA(res.job.id, 8)}).`,
			});
			void qc.invalidateQueries({ queryKey: ["jobs"] });
			void qc.invalidateQueries({ queryKey: ["portfolio-report"] });
			void qc.invalidateQueries({ queryKey: ["portfolio-findings"] });
		},
		onError: (err, p) => {
			setScanningId(null);
			const msg = err instanceof APIError ? err.message : "Could not queue quick scan.";
			setScanFeedback({ tone: "err", message: `${p.repo_full_name}: ${msg}` });
		},
	});

	const quickScanAll = useMutation({
		mutationFn: () => api.post<ResponseOf<"/scans/quick-all", "post">>("/scans/quick-all", {}),
		onSuccess: (res) => {
			setScanFeedback({
				tone: res.queued === 0 && res.skipped > 0 ? "warn" : "ok",
				message: `Queued Quick OSV Scan for ${res.queued} active repositories${res.skipped > 0 ? ` (${res.skipped} skipped awaiting snapshot or already queued)` : ""}.`,
			});
			void qc.invalidateQueries({ queryKey: ["jobs"] });
			void qc.invalidateQueries({ queryKey: ["portfolio-report"] });
			void qc.invalidateQueries({ queryKey: ["portfolio-findings"] });
		},
		onError: (err) => {
			const msg = err instanceof APIError ? err.message : "Could not queue portfolio quick scans.";
			setScanFeedback({ tone: "err", message: msg });
		},
	});

	if (isLoading) return <PageLoading />;

	const projects = data?.projects ?? [];
	const portfolioById = new Map(
		(portfolio.data?.projects ?? []).map((row) => [row.project_id, row]),
	);

	const archived = projects.filter((p) => p.archived).length;
	const removed = projects.filter((p) => p.status === "removed").length;
	const scannedCount = projects.filter((p) => portfolioById.get(p.id)?.scanned).length;
	const unscannedCount = projects.length - scannedCount;
	const withFindingsCount = projects.filter(
		(p) => (portfolioById.get(p.id)?.finding_count ?? 0) > 0,
	).length;

	const providers = [...new Set(projects.map((p) => p.provider).filter(Boolean))].sort();
	const needle = filter.trim().toLowerCase();
	const visible = projects
		.filter((p) => {
			if (provider !== "all" && p.provider !== provider) return false;
			if (needle && !p.repo_full_name.toLowerCase().includes(needle)) {
				return false;
			}
			const pr = portfolioById.get(p.id);
			switch (mode) {
				case "scanned":
					return !!pr?.scanned && (pr?.finding_count ?? 0) === 0;
				case "unscanned":
					return !pr?.scanned;
				case "findings":
					return (pr?.finding_count ?? 0) > 0;
				case "archived":
					return p.archived;
				default:
					return true;
			}
		})
		.sort((a, b) => {
			if (sortBy === "risk") {
				const ra = portfolioById.get(a.id);
				const rb = portfolioById.get(b.id);
				const kevDiff = (rb?.kev_exploited ?? 0) - (ra?.kev_exploited ?? 0);
				if (kevDiff !== 0) return kevDiff;
				const critDiff = (rb?.critical ?? 0) - (ra?.critical ?? 0);
				if (critDiff !== 0) return critDiff;
				const highDiff = (rb?.high ?? 0) - (ra?.high ?? 0);
				if (highDiff !== 0) return highDiff;
				const totalDiff = (rb?.finding_count ?? 0) - (ra?.finding_count ?? 0);
				if (totalDiff !== 0) return totalDiff;
			} else if (sortBy === "findings") {
				const ra = portfolioById.get(a.id);
				const rb = portfolioById.get(b.id);
				const totalDiff = (rb?.finding_count ?? 0) - (ra?.finding_count ?? 0);
				if (totalDiff !== 0) return totalDiff;
			} else if (sortBy === "recent") {
				const diff = Date.parse(b.last_seen_at) - Date.parse(a.last_seen_at);
				if (diff !== 0) return diff;
			}
			return a.repo_full_name.localeCompare(b.repo_full_name);
		});
	const safeOffset = offset >= visible.length ? 0 : offset;
	const pagedVisible = visible.slice(safeOffset, safeOffset + pageSize);

	return (
		<>
			<PageHeader
				title="Projects"
				desc="Tracked repositories and latest security posture."
				actions={
					<>
						{canAdmin && projects.length > 0 && (
							<Button
								size="sm"
								disabled={quickScanAll.isPending}
								onClick={() => quickScanAll.mutate()}
							>
								<Zap size={13} strokeWidth={2} aria-hidden="true" />
								{quickScanAll.isPending ? "Queuing scans…" : "Quick scan all"}
							</Button>
						)}
						<ButtonLink to="/integrations" variant="primary" size="sm">
							Connect provider
						</ButtonLink>
					</>
				}
			/>
			{scanFeedback && <Notice tone={scanFeedback.tone}>{scanFeedback.message}</Notice>}
			<Stats label="Repository summary">
				<Stat label="Repositories" value={projects.length} />
				<Stat label="Scanned" value={scannedCount} tone={scannedCount > 0 ? "ok" : undefined} />
				<Stat
					label="With findings"
					value={withFindingsCount}
					tone={withFindingsCount > 0 ? "warn" : undefined}
				/>
				<Stat label="Archived / removed" value={archived + removed} />
			</Stats>
			{(portfolio.data?.ecosystems ?? []).some((e) => e.findings > 0) && (
				<Card title="Ecosystem distribution" sub="Findings across tracked repositories">
					<div className="pad">
						<EcosystemSpectrum
							items={(portfolio.data?.ecosystems ?? []).map((e) => ({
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
			)}
			<Card
				title="Repositories"
				sub={
					needle || mode !== "all" || provider !== "all"
						? `${visible.length} of ${projects.length} matching`
						: `${projects.length} tracked`
				}
				actions={
					<div className="actions-row">
						<Link className="link text-[12.5px] text-(--text-2)" to="/vulnerabilities">
							All findings
						</Link>
						<Pager
							offset={safeOffset}
							total={visible.length}
							page={pageSize}
							onChange={setOffset}
							pageSizeOptions={PAGE_OPTIONS}
							onPageSizeChange={(n) => {
								setOffset(0);
								setPageSize(n);
							}}
						/>
					</div>
				}
			>
				{projects.length > 0 && (
					<div className="card-toolbar">
						<div className="toolbar-row">
							<div className="tab-strip" role="group" aria-label="Filter repositories by posture">
								{(
									[
										{ id: "all", label: "All", count: projects.length },
										{ id: "findings", label: "With findings", count: withFindingsCount },
										{
											id: "scanned",
											label: "Clean",
											count: Math.max(0, scannedCount - withFindingsCount),
										},
										...(unscannedCount > 0
											? [{ id: "unscanned" as const, label: "Unscanned", count: unscannedCount }]
											: []),
										...(archived > 0
											? [{ id: "archived" as const, label: "Archived", count: archived }]
											: []),
									] satisfies { id: ProjectFilterMode; label: string; count: number }[]
								).map((opt) => (
									<button
										key={opt.id}
										type="button"
										className="tab-btn"
										aria-pressed={mode === opt.id}
										onClick={() => {
											setOffset(0);
											setMode(opt.id);
										}}
									>
										<span>{opt.label}</span>
										<span className="tab-count">{opt.count}</span>
									</button>
								))}
							</div>
							<Input
								type="search"
								className="toolbar-search"
								placeholder="Filter repositories…"
								aria-label="Filter repositories"
								spellCheck={false}
								value={filter}
								onChange={(e) => {
									setOffset(0);
									setFilter(e.target.value);
								}}
							/>
							{providers.length > 0 && (
								<select
									className="input"
									aria-label="Filter repositories by provider"
									value={provider}
									onChange={(e) => {
										setOffset(0);
										setProvider(e.target.value);
									}}
								>
									<option value="all">All providers</option>
									{providers.map((p) => (
										<option key={p} value={p}>
											{p}
										</option>
									))}
								</select>
							)}
							<select
								className="input"
								aria-label="Sort repositories"
								value={sortBy}
								onChange={(e) => {
									setOffset(0);
									setSortBy(e.target.value as ProjectSort);
								}}
							>
								<option value="risk">Sort: Risk priority</option>
								<option value="findings">Sort: Most findings</option>
								<option value="recent">Sort: Recently updated</option>
								<option value="name">Sort: Name A-Z</option>
							</select>
						</div>
					</div>
				)}
				{projects.length === 0 && (
					<EmptyState
						icon={<FolderGit2 size={18} strokeWidth={1.6} />}
						title="No repositories imported"
						hint="Connect a GitHub App installation or run `hexu ci scan --upload` from any repository."
						action={
							<ButtonLink to="/integrations" variant="primary">
								Open integrations
							</ButtonLink>
						}
					/>
				)}
				{projects.length > 0 && visible.length === 0 && (
					<EmptyState
						title="No repository matches"
						hint="Adjust the posture tab filter or clear the repository search input."
					/>
				)}
				{visible.length > 0 && (
					<Table<Project>
						rows={pagedVisible}
						rowKey={(p) => p.id}
						minWidth={0}
						columns={[
							{
								key: "repo",
								label: "Repository",
								primary: true,
								render: (p) => {
									const pr = portfolioById.get(p.id);
									return (
										<>
											<Link className="link" to={`/projects/${p.id}`}>
												{p.repo_full_name}
											</Link>
											<div className="cell-sub">
												{p.provider} · {p.private ? "private" : "public"}
												{pr?.has_sbom ? " · SBOM" : ""}
												{pr && pr.finding_count > 0 && (
													<>
														{" · "}
														<Link className="link" to={`/vulnerabilities?project=${p.id}`}>
															{pr.finding_count} findings
														</Link>
													</>
												)}
												{pr && pr.fixable > 0 && ` · ${pr.fixable} fixable`}
												{pr?.kev_exploited ? ` · ${pr.kev_exploited} KEV` : ""}
											</div>
										</>
									);
								},
							},
							{
								key: "posture",
								label: "Security posture",
								render: (p) => {
									const pr = portfolioById.get(p.id);
									return pr ? (
										<Link to={`/vulnerabilities?project=${p.id}`}>
											<RiskSpectrumBar
												critical={pr.critical}
												high={pr.high}
												medium={pr.medium}
												low={pr.low}
												unknown={pr.unknown}
												scanned={pr.scanned}
												compact
											/>
										</Link>
									) : (
										<Tag tone="outline">loading</Tag>
									);
								},
							},
							{
								key: "branch",
								label: "Branch / Commit",
								render: (p) => {
									const pr = portfolioById.get(p.id);
									return (
										<span className="mono text-[12.5px]">
											<code>{p.default_branch}</code>
											{pr?.latest_commit_sha ? ` @${shortSHA(pr.latest_commit_sha, 7)}` : ""}
										</span>
									);
								},
							},
							{
								key: "status",
								label: "Status",
								nowrap: true,
								render: (p) => (
									<span className="inline-flex gap-1.5">
										<StatusTag status={p.status} />
										{p.archived && <Tag tone="outline">archived</Tag>}
									</span>
								),
							},
							{
								key: "seen",
								label: "Last seen",
								nowrap: true,
								render: (p) => <Time value={p.last_seen_at} />,
							},
							...(canAdmin
								? [
										{
											key: "actions",
											label: "Scan",
											align: "right" as const,
											render: (p: Project) =>
												!p.archived && p.status === "active" ? (
													<Button
														size="sm"
														variant="ghost"
														disabled={quickScanOne.isPending || quickScanAll.isPending}
														onClick={() => quickScanOne.mutate(p)}
													>
														<Zap size={12} strokeWidth={1.8} aria-hidden="true" />
														{scanningId === p.id ? "Queuing…" : "Scan"}
													</Button>
												) : null,
										},
									]
								: []),
						]}
					/>
				)}
			</Card>
		</>
	);
}
