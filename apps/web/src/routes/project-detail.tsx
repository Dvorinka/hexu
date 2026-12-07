import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import { ExternalLink } from "lucide-react";
import { api, type ResponseOf } from "../lib/api";
import { compactVersion, fileSize, shortSHA } from "../lib/format";
import {
	ButtonLink,
	Card,
	EmptyState,
	Input,
	KV,
	PageHeader,
	PageLoading,
	Pager,
	Segmented,
	Stat,
	Stats,
	StatusTag,
	Table,
	Tag,
	Time,
} from "../components/ui";
import { DependencyDiffPanel } from "../components/dependency-diff";
import { ProjectScanPanel } from "../components/project-scan";
import { ProjectAutomationPanel } from "../components/automation-panel";

type Projects = ResponseOf<"/projects", "get">;
type Inventory = ResponseOf<"/projects/{id}/inventory", "get">;
type Dependency = Inventory["dependencies"][number];
type Entry = Inventory["entries"][number];
type ProjectTab = "overview" | "dependencies" | "files" | "automation";

const DEP_PAGE = 25;

function kindLabel(kind: "manifest" | "lockfile" | "both" | "config" | "config-candidate") {
	return kind === "both" ? "manifest + lockfile" : kind;
}

function parserLabel(status?: string) {
	if (!status || status === "not_requested") return "not requested";
	return status;
}

export function ProjectDetailPage() {
	const projectID = useParams().id ?? "";
	const [searchParams, setSearchParams] = useSearchParams();
	const rawTab = searchParams.get("tab");
	const activeTab: ProjectTab =
		rawTab === "dependencies" || rawTab === "files" || rawTab === "automation"
			? rawTab
			: "overview";
	const setActiveTab = (tab: ProjectTab) => {
		const next = new URLSearchParams(searchParams);
		if (tab === "overview") next.delete("tab");
		else next.set("tab", tab);
		setSearchParams(next, { replace: true });
	};
	const projectsQuery = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
	});
	const [dependencyOffset, setDependencyOffset] = useState(0);
	const [fileSearch, setFileSearch] = useState("");
	useEffect(() => {
		setDependencyOffset(0);
		setFileSearch("");
	}, [projectID]);
	const inventoryQuery = useQuery({
		queryKey: ["project-inventory", projectID, dependencyOffset],
		queryFn: () =>
			api.get<Inventory>(
				`/projects/${encodeURIComponent(projectID)}/inventory?limit=${DEP_PAGE}&offset=${dependencyOffset}`,
			),
		enabled: projectID.length > 0,
		refetchInterval: 20000,
	});
	if (projectsQuery.isLoading || inventoryQuery.isLoading) return <PageLoading />;
	const project = projectsQuery.data?.projects.find((p) => p.id === projectID);
	if (!project) {
		return (
			<>
				<PageHeader title="Project not found" crumbs={[{ to: "/projects", label: "Projects" }]} />
				<Card>
					<EmptyState
						title="Project not found"
						hint="The repository is not imported in this organization, or the provider removed it."
						action={
							<ButtonLink to="/projects" variant="primary">
								Back to projects
							</ButtonLink>
						}
					/>
				</Card>
			</>
		);
	}
	const inventory = inventoryQuery.data;
	const snapshot = inventory?.snapshot ?? null;
	const entries = inventory?.entries ?? [];
	const ingestionByEntry = new Map((inventory?.ingestions ?? []).map((i) => [i.file_entry_id, i]));
	const entryByID = new Map(entries.map((e) => [e.id, e]));
	const ingestionCounts = inventory?.ingestion_counts;
	const dependencies = inventory?.dependencies ?? [];
	const dependencyCounts = inventory?.dependency_counts;
	const dependencyFileCounts = inventory?.dependency_file_counts ?? {};
	const dependencyTotal = inventory?.dependency_page?.total ?? 0;
	const inventoryError = inventoryQuery.error instanceof Error ? inventoryQuery.error.message : "";
	const faults = ingestionCounts ? ingestionCounts.skipped + ingestionCounts.errors : 0;
	const fileNeedle = fileSearch.trim().toLowerCase();
	const visibleEntries = entries.filter((e) => {
		if (!fileNeedle) return true;
		return (
			e.path.toLowerCase().includes(fileNeedle) ||
			(e.ecosystem ?? "").toLowerCase().includes(fileNeedle) ||
			(e.config_type ?? "").toLowerCase().includes(fileNeedle) ||
			e.file_kind.toLowerCase().includes(fileNeedle)
		);
	});
	const na = <span className="muted">—</span>;
	return (
		<>
			<PageHeader
				crumbs={[{ to: "/projects", label: "Projects" }]}
				title={project.repo_full_name}
				meta={
					<>
						<StatusTag status={project.status} />
						{project.archived && <Tag tone="warn">archived</Tag>}
						<span>
							{project.provider} · <code>{project.default_branch}</code> ·{" "}
							{project.private ? "private" : "public"}
						</span>
					</>
				}
				actions={
					<div className="projects-toolbar">
						<Segmented<ProjectTab>
							label="Project workspace sections"
							value={activeTab}
							onChange={setActiveTab}
							options={[
								{ id: "overview", label: "Overview" },
								{ id: "dependencies", label: "Dependencies", count: dependencyCounts?.total },
								{ id: "files", label: "Input files", count: entries.length },
								{ id: "automation", label: "Automation" },
							]}
						/>
						<a className="btn btn-sm" href={project.repo_url} target="_blank" rel="noreferrer">
							<ExternalLink size={14} strokeWidth={1.8} />
							Repository
						</a>
					</div>
				}
			/>
			<Stats label="Inventory summary">
				<Stat label="Tree entries" value={snapshot ? snapshot.entry_count : na} />
				<Stat label="Manifests" value={snapshot ? snapshot.manifest_count : na} />
				<Stat label="Lockfiles" value={snapshot ? snapshot.lockfile_count : na} />
				<Stat
					label="Blobs fetched"
					value={ingestionCounts ? ingestionCounts.fetched : na}
					hint={
						ingestionCounts && faults > 0
							? `${ingestionCounts.skipped} skipped · ${ingestionCounts.errors} errors`
							: undefined
					}
					tone={faults > 0 ? "warn" : undefined}
				/>
				<Stat
					label="Dependencies"
					value={dependencyCounts ? dependencyCounts.total : na}
					hint="normalized rows"
				/>
			</Stats>
			{activeTab === "overview" && (
				<>
					<DependencyDiffPanel projectId={projectID} />
					<ProjectScanPanel
						projectId={projectID}
						snapshotReady={
							!!snapshot &&
							!snapshot.truncated &&
							!snapshot.error &&
							snapshot.manifest_count + snapshot.lockfile_count > 0
						}
					/>
					<div className="grid-2">
						<Card
							title="Latest inventory snapshot"
							sub={snapshot ? "Observed repository tree" : "Not ingested yet"}
						>
							{snapshot ? (
								<div className="pad">
									<KV
										rows={[
											["Observed", <Time value={snapshot.updated_at} />],
											[
												"Commit",
												<code title={snapshot.commit_sha}>{shortSHA(snapshot.commit_sha)}</code>,
											],
											[
												"Tree",
												<code title={snapshot.tree_sha}>{shortSHA(snapshot.tree_sha)}</code>,
											],
											["Branch", <code>{snapshot.default_branch}</code>],
											[
												"Evidence",
												snapshot.error ? (
													<span className="errtext">{snapshot.error}</span>
												) : snapshot.truncated ? (
													<span className="errtext">GitHub truncated the recursive tree</span>
												) : (
													"Complete tree response"
												),
											],
										]}
									/>
								</div>
							) : (
								<EmptyState
									title="No inventory snapshot yet"
									hint="HEXU creates one after repository synchronization. Inventory reads repository metadata only; no package-manager or repository code runs in the API."
									action={<ButtonLink to="/integrations">Open integrations</ButtonLink>}
								/>
							)}
						</Card>
						<Card title="Synchronization" sub="Provider metadata">
							<div className="pad">
								<KV
									rows={[
										["Repository", <code>{project.repo_full_name}</code>],
										["Default branch", <code>{project.default_branch}</code>],
										["Status", project.status],
										["Last seen", <Time value={project.last_seen_at} />],
										["Connection", <code>{project.connection_id ?? "not recorded"}</code>],
									]}
								/>
							</div>
						</Card>
					</div>
				</>
			)}
			{activeTab === "automation" && (
				<ProjectAutomationPanel
					projectId={projectID}
					repoFullName={project.repo_full_name}
					archived={project.archived}
				/>
			)}
			{activeTab === "dependencies" && (
				<Card
					title="Normalized dependencies"
					sub={
						inventory?.dependency_page
							? `${dependencyTotal.toLocaleString()} rows in the latest snapshot`
							: "Waiting for parser evidence"
					}
					actions={
						<Pager
							offset={dependencyOffset}
							total={dependencyTotal}
							page={DEP_PAGE}
							onChange={setDependencyOffset}
						/>
					}
				>
					{inventoryError && <EmptyState title="Dependencies unavailable" hint={inventoryError} />}
					{!inventoryError && dependencies.length > 0 && (
						<Table<Dependency>
							testId="normalized-dependencies"
							rows={dependencies}
							rowKey={(d) => d.id}
							minWidth={0}
							columns={[
								{
									key: "pkg",
									label: "Package",
									primary: true,
									render: (d) => (
										<>
											<div className="cell-main row-actions">
												<span>
													{d.package.namespace
														? `${d.package.namespace}/${d.package.name}`
														: d.package.name}
												</span>
												{typeof d.evidence?.license === "string" && d.evidence.license && (
													<span className="muted text-[12px]">{d.evidence.license}</span>
												)}
											</div>
											<div className="cell-sub mono max-w-[42ch]" title={d.package.purl}>
												{d.package.purl}
											</div>
										</>
									),
								},
								{
									key: "version",
									label: "Version",
									render: (d) => {
										const ver = d.resolved_version || d.package.version;
										return (
											<>
												{ver ? (
													<code title={ver}>{compactVersion(ver)}</code>
												) : (
													<span className="muted">unresolved</span>
												)}
												{d.integrity && (
													<div className="cell-sub mono" title={d.integrity}>
														{d.integrity.slice(0, 22)}…
													</div>
												)}
											</>
										);
									},
								},
								{
									key: "rel",
									label: "Relationship",
									nowrap: true,
									render: (d) => (
										<span className={d.relationship === "direct" ? "font-medium" : "muted"}>
											{d.relationship}
										</span>
									),
								},
								{ key: "scope", label: "Scope", render: (d) => d.scope },
								{
									key: "source",
									label: "Source",
									render: (d) => (
										<>
											<code className="path">
												{entryByID.get(d.file_entry_id)?.path ?? "unknown file"}
											</code>
											{d.requirement && (
												<div className="cell-sub max-w-[24ch]" title={d.requirement}>
													requires {d.requirement}
												</div>
											)}
										</>
									),
								},
							]}
						/>
					)}
					{!inventoryError && dependencies.length === 0 && snapshot && (
						<EmptyState
							title="No normalized dependencies yet"
							hint={
								ingestionCounts && ingestionCounts.parse_queued > 0
									? "Parser jobs are queued. Rows appear after the immutable manifest blobs are parsed."
									: "No supported manifest or lockfile produced normalized rows in this snapshot. Unsupported formats are marked in the dependency-file table."
							}
						/>
					)}
					{!inventoryError && !snapshot && (
						<EmptyState
							title="Dependency parsing pending"
							hint="Rows appear after inventory, blob ingestion and parsing complete."
						/>
					)}
				</Card>
			)}
			{activeTab === "files" && (
				<Card
					title="Scan input files"
					sub={
						snapshot
							? `${visibleEntries.length} of ${entries.length} scan input paths`
							: "Waiting for first snapshot"
					}
					actions={
						entries.length > 0 && (
							<Input
								type="search"
								className="w-56 max-w-full"
								placeholder="Filter paths or ecosystem…"
								aria-label="Filter scan input files"
								value={fileSearch}
								onChange={(e) => setFileSearch(e.target.value)}
							/>
						)
					}
				>
					{inventoryError && <EmptyState title="Inventory unavailable" hint={inventoryError} />}
					{!inventoryError && visibleEntries.length > 0 && (
						<Table<Entry>
							testId="dependency-files"
							rows={visibleEntries}
							rowKey={(e) => e.id}
							minWidth={0}
							columns={[
								{
									key: "path",
									label: "Path",
									primary: true,
									render: (e) => (
										<>
											<code className="path">{e.path}</code>
											<div className="cell-sub">
												{e.ecosystem || e.config_type || "unclassified"} · {kindLabel(e.file_kind)}
											</div>
										</>
									),
								},
								{ key: "size", label: "Size", nowrap: true, render: (e) => fileSize(e.size_bytes) },
								{
									key: "blob",
									label: "Blob",
									render: (e) => {
										const sha256 = ingestionByEntry.get(e.id)?.blob?.content_sha256;
										return (
											<>
												<code title={e.blob_sha}>{shortSHA(e.blob_sha)}</code>
												{sha256 && (
													<div className="cell-sub mono" title={sha256}>
														sha256 {shortSHA(sha256)}
													</div>
												)}
											</>
										);
									},
								},
								{
									key: "ingest",
									label: "Ingestion",
									render: (e) => {
										const ing = ingestionByEntry.get(e.id);
										return (
											<>
												<StatusTag status={ing?.status ?? "pending"} />
												{ing?.error ? (
													<div className="cell-sub wrap errtext">{ing.error}</div>
												) : ing ? (
													<div className="cell-sub">limit {fileSize(ing.max_bytes)}</div>
												) : (
													<div className="cell-sub">waiting for ingestion pass</div>
												)}
											</>
										);
									},
								},
								{
									key: "parse",
									label: "Parser",
									render: (e) => {
										const ing = ingestionByEntry.get(e.id);
										const status = ing?.parser_status ?? "not_requested";
										return (
											<>
												<StatusTag status={status} label={parserLabel(status)} />
												{ing?.parser_error && (
													<div className="cell-sub wrap errtext">{ing.parser_error}</div>
												)}
												{ing?.parser_status === "parsed" && (
													<div className="cell-sub">
														{dependencyFileCounts[ing.id] ?? 0} normalized rows
													</div>
												)}
												{!ing?.parser_error && ing?.parser_detail && (
													<div className="cell-sub" title={ing.parser_detail}>
														{ing.parser_detail}
													</div>
												)}
											</>
										);
									},
								},
							]}
						/>
					)}
					{!inventoryError && entries.length > 0 && visibleEntries.length === 0 && (
						<EmptyState
							title="No matching input paths"
							hint="Clear the filter input to view all discovered files."
						/>
					)}
					{!inventoryError && entries.length === 0 && snapshot && (
						<EmptyState
							title="No scan input files detected"
							hint="The latest tree snapshot is real, but contains no known dependency or supported configuration inputs. Unsupported files are not invented."
						/>
					)}
					{!inventoryError && !snapshot && (
						<EmptyState
							title="Dependency discovery pending"
							hint="Manifest and lockfile paths appear after the first inventory snapshot completes."
						/>
					)}
				</Card>
			)}
		</>
	);
}
