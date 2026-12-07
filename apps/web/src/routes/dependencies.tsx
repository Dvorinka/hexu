import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Boxes } from "lucide-react";
import { api, type ResponseOf } from "../lib/api";
import {
	Button,
	Card,
	EmptyState,
	Input,
	PageHeader,
	PageLoading,
	Pager,
	Stat,
	Stats,
	Table,
	Tag,
	Time,
} from "../components/ui";

type IndexResponse = ResponseOf<"/dependency-index", "get">;
type IndexEntry = IndexResponse["entries"][number];
type ProjectsResponse = ResponseOf<"/projects", "get">;
const PAGE = 100;

export function DependenciesPage() {
	const [q, setQ] = useState("");
	const [search, setSearch] = useState("");
	const [ecosystem, setEcosystem] = useState("");
	const [offset, setOffset] = useState(0);
	const params = new URLSearchParams({ limit: String(PAGE), offset: String(offset) });
	if (search) params.set("q", search);
	if (ecosystem) params.set("ecosystem", ecosystem);
	const query = useQuery({
		queryKey: ["dependency-index", search, ecosystem, offset],
		queryFn: () => api.get<IndexResponse>(`/dependency-index?${params}`),
	});
	const projectsQuery = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<ProjectsResponse>("/projects"),
	});
	const projectIdByName = new Map(
		(projectsQuery.data?.projects ?? []).map((p) => [p.repo_full_name, p.id]),
	);
	if (query.isLoading && !query.data) return <PageLoading />;
	const entries = query.data?.entries ?? [];
	const total = query.data?.page.total ?? 0;
	return (
		<>
			<PageHeader
				title="Dependencies"
				desc="Cross-repository package index derived from the latest inventory snapshot of each active project."
				meta={<Tag tone="outline">cross-repository blast radius</Tag>}
			/>
			<Stats label="Portfolio dependency summary">
				<Stat label="Indexed packages" value={total} />
				<Stat label="Shown" value={entries.length} />
				<Stat label="Ecosystem filter" value={ecosystem || "all"} />
			</Stats>
			<Card
				title="Package index"
				sub="Exact package versions across active repositories"
				actions={<Pager offset={offset} total={total} page={PAGE} onChange={setOffset} />}
			>
				<div className="pad stack-sm">
					<form
						className="inline-form"
						onSubmit={(event) => {
							event.preventDefault();
							setOffset(0);
							setSearch(q.trim());
						}}
					>
						<Input
							value={q}
							onChange={(event) => setQ(event.target.value)}
							placeholder="Search package, namespace, or PURL…"
							aria-label="Dependency search"
							spellCheck={false}
						/>
						<select
							className="input w-44 max-w-full"
							value={ecosystem}
							onChange={(event) => {
								setOffset(0);
								setEcosystem(event.target.value);
							}}
							aria-label="Ecosystem"
						>
							<option value="">All ecosystems</option>
							<option value="npm">npm</option>
							<option value="golang">Go</option>
							<option value="pypi">PyPI</option>
							<option value="cargo">Cargo</option>
							<option value="maven">Maven / Gradle</option>
							<option value="gem">RubyGems</option>
							<option value="composer">Composer</option>
						</select>
						<Button type="submit" variant="primary">
							Search
						</Button>
					</form>
				</div>
				{query.isError ? (
					<EmptyState
						title="Package index unavailable"
						hint="The control plane could not read the cross-repository dependency index."
					/>
				) : entries.length === 0 ? (
					<EmptyState
						icon={<Boxes size={18} strokeWidth={1.6} aria-hidden="true" />}
						title="No indexed dependencies"
						hint="Inventory parsing must complete on at least one active project before blast radius can be calculated."
					/>
				) : (
					<Table<IndexEntry>
						rows={entries}
						rowKey={(entry) => entry.package.id}
						minWidth={780}
						columns={[
							{
								key: "package",
								label: "Package",
								primary: true,
								render: (entry) => (
									<>
										<div className="cell-main">
											{entry.package.namespace ? `${entry.package.namespace}/` : ""}
											{entry.package.name} <code>{entry.package.version}</code>
										</div>
										<div className="cell-sub">
											<Tag tone="outline">{entry.package.ecosystem}</Tag>{" "}
											<code className="mono">{entry.package.purl}</code>
										</div>
									</>
								),
							},
							{
								key: "projects",
								label: "Projects",
								nowrap: true,
								render: (entry) => <span className="num font-semibold">{entry.project_count}</span>,
							},
							{
								key: "occurrences",
								label: "Occurrences",
								nowrap: true,
								render: (entry) => <span className="num">{entry.occurrences}</span>,
							},
							{
								key: "blast",
								label: "Blast radius",
								render: (entry) => (
									<div className="stack-sm">
										{entry.project_names.slice(0, 4).map((name) => {
											const pid = projectIdByName.get(name);
											return (
												<div key={name}>
													<Link className="link" to={pid ? `/projects/${pid}` : "/projects"}>
														{name}
													</Link>
												</div>
											);
										})}
										{entry.project_names.length > 4 && (
											<span className="muted">+{entry.project_names.length - 4} more</span>
										)}
									</div>
								),
							},
							{
								key: "updated",
								label: "Updated",
								nowrap: true,
								render: (entry) => <Time value={entry.last_updated_at} />,
							},
						]}
					/>
				)}
			</Card>
		</>
	);
}
