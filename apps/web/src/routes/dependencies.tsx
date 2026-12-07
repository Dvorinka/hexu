import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Boxes } from "lucide-react";
import { api, type ResponseOf } from "../lib/api";
import { compactVersion } from "../lib/format";
import { useDebouncedValue } from "../lib/hooks";
import { Severity } from "../components/findings";
import { BlastRadiusBar, ecosystemLabel } from "../components/telemetry";
import {
	Button,
	Card,
	EmptyState,
	Input,
	PageHeader,
	PageLoading,
	Pager,
	Table,
	Tag,
	Time,
} from "../components/ui";

type Projects = ResponseOf<"/projects", "get">;
type IndexResponse = ResponseOf<"/dependency-index", "get">;
type IndexEntry = IndexResponse["entries"][number];
const PAGE_OPTIONS = [25, 50, 100];

function formatRelationshipParts(entry: IndexEntry): string {
	const parts: string[] = [];
	if (entry.direct_count > 0) parts.push(`${entry.direct_count} direct`);
	if (entry.transitive_count > 0) parts.push(`${entry.transitive_count} transitive`);
	if (entry.unknown_count > 0) parts.push(`${entry.unknown_count} lockfile`);
	if (parts.length === 0) {
		return `${entry.occurrences} ${entry.occurrences === 1 ? "occurrence" : "occurrences"}`;
	}
	return parts.join(" · ");
}

export function DependenciesPage() {
	const [q, setQ] = useState("");
	const debouncedQ = useDebouncedValue(q.trim(), 220);
	const [ecosystem, setEcosystem] = useState("");
	const [projectId, setProjectId] = useState("");
	const [relationship, setRelationship] = useState<"" | "direct" | "transitive" | "unknown">("");
	const [vulnerableOnly, setVulnerableOnly] = useState(false);
	const [kevOnly, setKevOnly] = useState(false);
	const [sortBy, setSortBy] = useState<"projects" | "vulns" | "occurrences" | "name">("projects");
	const [pageSize, setPageSize] = useState(25);
	const [offset, setOffset] = useState(0);

	const projectsQuery = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
	});
	const projectList = projectsQuery.data?.projects ?? [];

	const params = new URLSearchParams({
		limit: String(pageSize),
		offset: String(offset),
		sort: sortBy,
	});
	if (debouncedQ) params.set("q", debouncedQ);
	if (ecosystem) params.set("ecosystem", ecosystem);
	if (projectId) params.set("project_id", projectId);
	if (relationship) params.set("relationship", relationship);
	if (vulnerableOnly) params.set("vulnerable_only", "true");
	if (kevOnly) params.set("kev_only", "true");

	const query = useQuery({
		queryKey: [
			"dependency-index",
			debouncedQ,
			ecosystem,
			projectId,
			relationship,
			vulnerableOnly,
			kevOnly,
			sortBy,
			pageSize,
			offset,
		],
		queryFn: () => api.get<IndexResponse>(`/dependency-index?${params}`),
		placeholderData: (prev) => prev,
	});

	if (query.isLoading && !query.data) return <PageLoading />;

	const entries = query.data?.entries ?? [];
	const total = query.data?.page.total ?? 0;
	const summary = query.data?.summary;
	const ecoItems = (summary?.ecosystems ?? []).map((e) => ({
		ecosystem: e.ecosystem,
		count: e.packages,
		vulnerable: e.vulnerable,
	}));
	const maxProjects = Math.max(1, ...entries.map((e) => e.project_count));
	const anyFilter =
		ecosystem !== "" ||
		projectId !== "" ||
		relationship !== "" ||
		debouncedQ !== "" ||
		vulnerableOnly ||
		kevOnly;

	return (
		<>
			<PageHeader
				title="Dependencies"
				desc="Package usage and vulnerability blast radius across repositories."
				meta={
					summary && (
						<span className="muted text-[13px] num">
							{summary.total_packages.toLocaleString()} unique versions
							{summary.vulnerable_packages > 0
								? ` · ${summary.vulnerable_packages.toLocaleString()} vulnerable`
								: ""}
						</span>
					)
				}
			/>

			<Card
				title="Package index"
				sub={
					ecosystem
						? `${ecosystemLabel(ecosystem)} · ${total.toLocaleString()} packages`
						: `${total.toLocaleString()} matching packages`
				}
				actions={
					<Pager
						offset={offset}
						total={total}
						page={pageSize}
						onChange={setOffset}
						pageSizeOptions={PAGE_OPTIONS}
						onPageSizeChange={(n) => {
							setOffset(0);
							setPageSize(n);
						}}
					/>
				}
			>
				<div className="card-toolbar">
					<div className="toolbar-row">
						<Input
							type="search"
							className="toolbar-search"
							value={q}
							onChange={(event) => {
								setOffset(0);
								setQ(event.target.value);
							}}
							placeholder="Search package, namespace, or PURL…"
							aria-label="Dependency search"
							spellCheck={false}
						/>
						{ecoItems.length > 0 && (
							<select
								className="input"
								value={ecosystem}
								onChange={(event) => {
									setOffset(0);
									setEcosystem(event.target.value);
								}}
								aria-label="Filter by ecosystem"
							>
								<option value="">All ecosystems</option>
								{ecoItems.map((eco) => (
									<option key={eco.ecosystem} value={eco.ecosystem}>
										{ecosystemLabel(eco.ecosystem)} ({eco.count.toLocaleString()})
									</option>
								))}
							</select>
						)}
						{projectList.length > 0 && (
							<select
								className="input"
								value={projectId}
								onChange={(event) => {
									setOffset(0);
									setProjectId(event.target.value);
								}}
								aria-label="Filter by repository"
							>
								<option value="">All repositories ({projectList.length})</option>
								{projectList.map((p) => (
									<option key={p.id} value={p.id}>
										{p.repo_full_name}
									</option>
								))}
							</select>
						)}
						<select
							className="input"
							value={relationship}
							onChange={(event) => {
								setOffset(0);
								setRelationship(event.target.value as "" | "direct" | "transitive" | "unknown");
							}}
							aria-label="Filter by dependency relationship"
						>
							<option value="">Direct + transitive</option>
							<option value="direct">Direct only</option>
							<option value="transitive">Transitive only</option>
							<option value="unknown">Unspecified</option>
						</select>
						<select
							className="input"
							value={sortBy}
							onChange={(event) => {
								setOffset(0);
								setSortBy(event.target.value as "projects" | "vulns" | "occurrences" | "name");
							}}
							aria-label="Sort dependencies"
						>
							<option value="projects">Sort: Blast radius</option>
							<option value="vulns">Sort: Vulnerabilities</option>
							<option value="occurrences">Sort: Occurrences</option>
							<option value="name">Sort: Package A-Z</option>
						</select>
					</div>
					<div className="toolbar-facets">
						<button
							type="button"
							className="facet-chip"
							aria-pressed={vulnerableOnly}
							data-testid="deps-vulnerable-toggle"
							onClick={() => {
								setOffset(0);
								setVulnerableOnly((prev) => !prev);
							}}
						>
							<span>Vulnerable only</span>
							{summary && (
								<span className="facet-count">{summary.vulnerable_packages.toLocaleString()}</span>
							)}
						</button>
						<button
							type="button"
							className="facet-chip"
							aria-pressed={kevOnly}
							data-testid="deps-kev-toggle"
							onClick={() => {
								setOffset(0);
								setKevOnly((prev) => !prev);
							}}
						>
							<span>KEV only</span>
						</button>
						{anyFilter && (
							<Button
								size="sm"
								variant="ghost"
								onClick={() => {
									setOffset(0);
									setQ("");
									setEcosystem("");
									setProjectId("");
									setRelationship("");
									setVulnerableOnly(false);
									setKevOnly(false);
								}}
							>
								Clear
							</Button>
						)}
					</div>
				</div>

				{query.isError ? (
					<EmptyState
						title="Package index unavailable"
						hint="The control plane could not read the cross-repository dependency index."
					/>
				) : entries.length === 0 ? (
					<EmptyState
						icon={<Boxes size={18} strokeWidth={1.6} aria-hidden="true" />}
						title="No matching indexed dependencies"
						hint="Adjust filters or ensure inventory parsing has completed for active repositories."
					/>
				) : (
					<Table<IndexEntry>
						rows={entries}
						rowKey={(entry) => entry.package.id}
						minWidth={0}
						columns={[
							{
								key: "package",
								label: "Package",
								primary: true,
								render: (entry) => (
									<>
										<div className="cell-main wrap-break-word">
											{entry.package.namespace ? `${entry.package.namespace}/` : ""}
											{entry.package.name}{" "}
											{entry.package.version ? (
												<code title={entry.package.version}>
													{compactVersion(entry.package.version)}
												</code>
											) : (
												<span className="muted text-[12px]">manifest range</span>
											)}
										</div>
										<div className="cell-sub max-w-[44ch]">
											<span>{ecosystemLabel(entry.package.ecosystem)}</span> ·{" "}
											<code className="mono" title={entry.package.purl}>
												{entry.package.purl}
											</code>
										</div>
									</>
								),
							},
							{
								key: "security",
								label: "Security",
								nowrap: true,
								render: (entry) => {
									const fullPkgName = entry.package.namespace
										? `${entry.package.namespace}/${entry.package.name}`
										: entry.package.name;
									return entry.vuln_count > 0 ? (
										<Link
											className="row-actions"
											to={`/vulnerabilities?q=${encodeURIComponent(fullPkgName)}&ecosystem=${encodeURIComponent(entry.package.ecosystem)}`}
										>
											<Severity value={entry.max_severity} />
											<span className="muted text-[12px] num">
												{entry.vuln_count} {entry.vuln_count === 1 ? "advisory" : "advisories"}
											</span>
											{entry.kev_exploited && <Tag tone="err">KEV</Tag>}
										</Link>
									) : (
										<span className="muted text-[12px]">clean</span>
									);
								},
							},
							{
								key: "blast",
								label: "Blast radius",
								render: (entry) => (
									<div className="stack-xs">
										<BlastRadiusBar
											count={entry.project_count}
											max={maxProjects}
											occurrences={entry.occurrences}
										/>
										<div className="cell-sub num">{formatRelationshipParts(entry)}</div>
										<div className="row-actions text-[12.5px]">
											{entry.project_names.slice(0, 3).map((name, idx) => {
												const pid = entry.project_ids[idx];
												return (
													<Link
														key={pid ?? name}
														className="link"
														to={pid ? `/projects/${pid}` : "/projects"}
													>
														{name}
													</Link>
												);
											})}
											{entry.project_names.length > 3 && (
												<span className="muted">+{entry.project_names.length - 3} more</span>
											)}
										</div>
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
