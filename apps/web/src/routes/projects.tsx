import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { FolderGit2 } from "lucide-react";
import { api, type ResponseOf } from "../lib/api";
import { shortSHA } from "../lib/format";
import { RiskSpectrumBar } from "../components/telemetry";
import {
	ButtonLink,
	Card,
	EmptyState,
	Input,
	PageHeader,
	PageLoading,
	Segmented,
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

export function ProjectsPage() {
	const [filter, setFilter] = useState("");
	const [mode, setMode] = useState<ProjectFilterMode>("all");
	const { data, isLoading } = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
		refetchInterval: 15000,
	});
	const portfolio = useQuery({
		queryKey: ["portfolio-report"],
		queryFn: () => api.get<PortfolioReport>("/reports/portfolio"),
		refetchInterval: 20000,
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

	const needle = filter.trim().toLowerCase();
	const visible = projects.filter((p) => {
		if (needle && !p.repo_full_name.toLowerCase().includes(needle)) {
			return false;
		}
		const pr = portfolioById.get(p.id);
		switch (mode) {
			case "scanned":
				return !!pr?.scanned;
			case "unscanned":
				return !pr?.scanned;
			case "findings":
				return (pr?.finding_count ?? 0) > 0;
			case "archived":
				return p.archived;
			default:
				return true;
		}
	});

	return (
		<>
			<PageHeader
				title="Projects"
				desc="Repositories synchronized from GitHub Apps or ingested from standalone CI/CD workflows."
				actions={
					<>
						<ButtonLink to="/integrations" size="sm">
							CI/CD CLI
						</ButtonLink>
						<ButtonLink to="/integrations" variant="primary" size="sm">
							Connect provider
						</ButtonLink>
					</>
				}
			/>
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
			<Card
				title="Repositories"
				sub={
					needle || mode !== "all"
						? `${visible.length} of ${projects.length} matching`
						: `${projects.length} tracked`
				}
				actions={
					projects.length > 0 && (
						<div className="projects-toolbar">
							<Segmented<ProjectFilterMode>
								label="Filter repositories by posture"
								value={mode}
								onChange={setMode}
								options={[
									{ id: "all", label: "All", count: projects.length },
									{ id: "scanned", label: "Scanned", count: scannedCount },
									{ id: "unscanned", label: "Unscanned", count: unscannedCount },
									{ id: "findings", label: "Findings", count: withFindingsCount },
									{ id: "archived", label: "Archived", count: archived },
								]}
							/>
							<Input
								type="search"
								className="w-52"
								placeholder="Filter by name…"
								aria-label="Filter repositories"
								spellCheck={false}
								value={filter}
								onChange={(e) => setFilter(e.target.value)}
							/>
						</div>
					)
				}
			>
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
						rows={visible}
						rowKey={(p) => p.id}
						minWidth={760}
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
										<RiskSpectrumBar
											critical={pr.critical}
											high={pr.high}
											medium={pr.medium}
											low={pr.low}
											unknown={pr.unknown}
											scanned={pr.scanned}
											compact
										/>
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
						]}
					/>
				)}
			</Card>
		</>
	);
}
