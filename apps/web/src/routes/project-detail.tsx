import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import { ExternalLink, RefreshCw, ShieldCheck } from "lucide-react";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { compactVersion, fileSize, shortSHA } from "../lib/format";
import { useDebouncedValue } from "../lib/hooks";
import { ecosystemLabel } from "../components/telemetry";
import {
	Button,
	ButtonLink,
	Card,
	Disclosure,
	EmptyState,
	Input,
	KV,
	Notice,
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
import { DependencyGraphPanel } from "../components/dependency-graph";
import { ProjectScanPanel } from "../components/project-scan";
import { ProjectAutomationPanel } from "../components/automation-panel";

type Projects = ResponseOf<"/projects", "get">;
type PolicyEvaluations = ResponseOf<"/projects/{id}/policy/evaluations", "get">;
type SupplyChainResponse = ResponseOf<"/projects/{id}/supply-chain-signals", "get">;
type SupplyChainSignal = SupplyChainResponse["signals"][number];
type Inventory = ResponseOf<"/projects/{id}/inventory", "get">;
type Dependency = Inventory["dependencies"][number];
type Entry = Inventory["entries"][number];
type ProjectTab = "overview" | "dependencies" | "files" | "automation";

const DEP_PAGE_OPTIONS = [25, 50, 100];

function kindLabel(kind: "manifest" | "lockfile" | "both" | "config" | "config-candidate") {
	return kind === "both" ? "manifest + lockfile" : kind;
}

function parserLabel(status?: string) {
	if (!status || status === "not_requested") return "not requested";
	return status;
}

export function ProjectDetailPage() {
	const projectID = useParams().id ?? "";
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const qc = useQueryClient();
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
	const [depView, setDepView] = useState<"list" | "graph">("list");
	const policyQuery = useQuery({
		queryKey: ["project-policy-evaluations", projectID],
		queryFn: () =>
			api.get<PolicyEvaluations>(
				`/projects/${encodeURIComponent(projectID)}/policy/evaluations?limit=5`,
			),
		enabled: projectID.length > 0 && activeTab === "overview",
	});
	const signalsQuery = useQuery({
		queryKey: ["project-supply-chain", projectID],
		queryFn: () =>
			api.get<SupplyChainResponse>(
				`/projects/${encodeURIComponent(projectID)}/supply-chain-signals`,
			),
		enabled: projectID.length > 0 && activeTab === "overview",
	});
	const [includeScorecard, setIncludeScorecard] = useState(false);
	const [signalFeedback, setSignalFeedback] = useState<string | null>(null);
	const refreshSignals = useMutation({
		mutationFn: () =>
			api.post<ResponseOf<"/projects/{id}/supply-chain-signals/refresh", "post">>(
				`/projects/${encodeURIComponent(projectID)}/supply-chain-signals/refresh`,
				{ include_scorecard: includeScorecard },
			),
		onSuccess: (res) => {
			setSignalFeedback(`Refreshed ${res.summary.total.toLocaleString()} supply-chain signals.`);
			void qc.invalidateQueries({ queryKey: ["project-supply-chain", projectID] });
			void qc.invalidateQueries({ queryKey: ["project-policy-evaluations", projectID] });
			void qc.invalidateQueries({ queryKey: ["project-policy", projectID] });
		},
	});
	const [dependencyOffset, setDependencyOffset] = useState(0);
	const [depPageSize, setDepPageSize] = useState(50);
	const [depSearch, setDepSearch] = useState("");
	const debouncedDepSearch = useDebouncedValue(depSearch.trim(), 220);
	const [depEcosystem, setDepEcosystem] = useState("");
	const [depRelationship, setDepRelationship] = useState<"" | "direct" | "transitive" | "unknown">(
		"",
	);
	const [depFileEntryId, setDepFileEntryId] = useState("");
	const [fileSearch, setFileSearch] = useState("");
	useEffect(() => {
		setDependencyOffset(0);
		setDepSearch("");
		setDepEcosystem("");
		setDepRelationship("");
		setDepFileEntryId("");
		setFileSearch("");
		setSignalFeedback(null);
	}, [projectID]);
	useEffect(() => {
		setDependencyOffset(0);
	}, [debouncedDepSearch, depEcosystem, depRelationship, depFileEntryId, depPageSize]);
	const inventoryQuery = useQuery({
		queryKey: [
			"project-inventory",
			projectID,
			debouncedDepSearch,
			depEcosystem,
			depRelationship,
			depFileEntryId,
			depPageSize,
			dependencyOffset,
		],
		queryFn: () => {
			const q = new URLSearchParams({
				limit: String(depPageSize),
				offset: String(dependencyOffset),
			});
			if (debouncedDepSearch) q.set("q", debouncedDepSearch);
			if (depEcosystem) q.set("ecosystem", depEcosystem);
			if (depRelationship) q.set("relationship", depRelationship);
			if (depFileEntryId) q.set("file_entry_id", depFileEntryId);
			return api.get<Inventory>(
				`/projects/${encodeURIComponent(projectID)}/inventory?${q.toString()}`,
			);
		},
		enabled: projectID.length > 0,
		refetchInterval: 20000,
		placeholderData: (prev) => prev,
	});
	if (
		(projectsQuery.isLoading && !projectsQuery.data) ||
		(inventoryQuery.isLoading && !inventoryQuery.data)
	) {
		return <PageLoading />;
	}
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
	const depEcosystems = Array.from(
		new Set(entries.map((e) => e.ecosystem).filter((eco): eco is string => Boolean(eco))),
	).sort();
	const depFiltersActive =
		depSearch.trim() !== "" ||
		depEcosystem !== "" ||
		depRelationship !== "" ||
		depFileEntryId !== "";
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
					{(policyQuery.data?.evaluations ?? []).length > 0 &&
						(() => {
							const ev = policyQuery.data!.evaluations[0];
							if (!ev) return null;
							return (
								<Card
									title="Org Policy verdict"
									sub={`Policy revision ${ev.policy_revision} · evaluated ${new Date(ev.evaluated_at).toLocaleString()}`}
									actions={<StatusTag status={ev.verdict} label={ev.verdict} />}
								>
									<div className="pad stack-sm">
										<div className="figures">
											<div
												className="figure"
												data-tone={
													ev.verdict === "fail" ? "err" : ev.verdict === "pass" ? "ok" : undefined
												}
											>
												<span>Verdict</span>
												<strong className="figure-text">{ev.verdict}</strong>
											</div>
											<div className="figure">
												<span>Violations</span>
												<strong>{ev.violation_count}</strong>
											</div>
											<div className="figure">
												<span>Warnings</span>
												<strong>{ev.warning_count}</strong>
											</div>
											<div className="figure">
												<span>Revision</span>
												<strong>{ev.policy_revision}</strong>
											</div>
										</div>
										{ev.commit_sha && (
											<p className="note">
												Commit <code>{shortSHA(ev.commit_sha)}</code>
											</p>
										)}
										{ev.violations.length > 0 && (
											<details className="surface-well disclosure">
												<summary className="disclosure-summary disclosure-head">
													<span className="disclosure-title">
														Violations &amp; warnings ({ev.violations.length})
													</span>
													<span className="disclosure-chev" aria-hidden="true">
														▾
													</span>
												</summary>
												<div className="disclosure-body">
													{ev.violations.map((v, i) => {
														const rec = v as Record<string, unknown>;
														const text =
															(rec.message as string) ||
															(rec.detail as string) ||
															(rec.rule as string) ||
															(rec.code as string) ||
															JSON.stringify(v);
														return (
															<div className="policy-violation" key={i}>
																<span className="mono">
																	{String(rec.kind ?? rec.type ?? rec.severity ?? "violation")}
																</span>{" "}
																{text.length > 300 ? `${text.slice(0, 297)}…` : text}
															</div>
														);
													})}
												</div>
											</details>
										)}
									</div>
								</Card>
							);
						})()}
					<DependencyDiffPanel projectId={projectID} />
					<Card
						title="Supply-chain signals"
						sub={
							signalsQuery.data?.summary.latest_observed_at
								? `Observed ${new Date(signalsQuery.data.summary.latest_observed_at).toLocaleString()}`
								: "Runtime EOL, lifecycle install scripts, typosquat suspects, and opt-in OpenSSF Scorecard"
						}
						actions={
							canAdmin && (
								<div className="row-actions">
									<label className="check">
										<input
											type="checkbox"
											checked={includeScorecard}
											onChange={(e) => setIncludeScorecard(e.target.checked)}
										/>
										Include OpenSSF Scorecard
									</label>
									<Button
										size="sm"
										disabled={refreshSignals.isPending}
										onClick={() => {
											setSignalFeedback(null);
											refreshSignals.mutate();
										}}
									>
										<RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
										{refreshSignals.isPending ? "Refreshing…" : "Refresh signals"}
									</Button>
								</div>
							)
						}
					>
						<div className="pad stack-sm">
							{refreshSignals.isError && (
								<Notice tone="err">
									{refreshSignals.error instanceof APIError
										? refreshSignals.error.message
										: "Could not refresh supply-chain signals."}
								</Notice>
							)}
							{signalFeedback && <Notice tone="ok">{signalFeedback}</Notice>}
							{signalsQuery.isError ? (
								<Notice tone="err">Could not load supply-chain signals.</Notice>
							) : signalsQuery.isLoading && !signalsQuery.data ? (
								<PageLoading />
							) : (
								(() => {
									const summary = signalsQuery.data?.summary;
									const signals = signalsQuery.data?.signals ?? [];
									const scorecardVal =
										summary?.scorecard_score !== undefined
											? summary.scorecard_score.toFixed(1)
											: (summary?.scorecard ?? 0);
									return (
										<>
											<div className="figures">
												<div
													className="figure"
													data-tone={(summary?.eol_runtime ?? 0) > 0 ? "warn" : undefined}
												>
													<span>EOL runtimes</span>
													<strong>{(summary?.eol_runtime ?? 0).toLocaleString()}</strong>
												</div>
												<div
													className="figure"
													data-tone={(summary?.install_script ?? 0) > 0 ? "warn" : undefined}
												>
													<span>Install scripts</span>
													<strong>{(summary?.install_script ?? 0).toLocaleString()}</strong>
												</div>
												<div
													className="figure"
													data-tone={(summary?.typosquat_suspect ?? 0) > 0 ? "err" : undefined}
												>
													<span>Typosquat suspects</span>
													<strong>{(summary?.typosquat_suspect ?? 0).toLocaleString()}</strong>
												</div>
												<div className="figure">
													<span>OpenSSF Scorecard</span>
													<strong>{scorecardVal}</strong>
												</div>
											</div>
											{signals.length === 0 ? (
												<EmptyState
													icon={<ShieldCheck size={18} strokeWidth={1.6} />}
													title="No supply-chain signals recorded yet"
													hint="Run Refresh signals to check runtime EOL status, npm/PyPI lifecycle scripts, typosquat suspects, or opt-in OpenSSF Scorecard."
												/>
											) : (
												<Table<SupplyChainSignal>
													rows={signals}
													rowKey={(s) => s.id}
													columns={[
														{
															key: "kind",
															label: "Signal",
															render: (s) => (
																<div className="row-actions">
																	<Tag tone="outline">{s.signal_kind.replaceAll("_", " ")}</Tag>
																	<Tag
																		tone={
																			s.severity === "critical" || s.severity === "high"
																				? "err"
																				: s.severity === "medium" || s.severity === "low"
																					? "warn"
																					: "outline"
																		}
																	>
																		{s.severity}
																	</Tag>
																</div>
															),
														},
														{
															key: "title",
															label: "Detail",
															primary: true,
															render: (s) => (
																<>
																	<div className="cell-main">{s.title}</div>
																	{(s.package_name || s.ecosystem) && (
																		<div className="cell-sub mono">
																			{s.package_name}
																			{s.ecosystem ? ` · ${ecosystemLabel(s.ecosystem)}` : ""}
																		</div>
																	)}
																	{Object.keys(s.detail ?? {}).length > 0 && (
																		<Disclosure title="Metadata" className="mt-1">
																			<pre className="pre">{JSON.stringify(s.detail, null, 2)}</pre>
																		</Disclosure>
																	)}
																</>
															),
														},
														{
															key: "source",
															label: "Source",
															render: (s) => (s.source ? <code>{s.source}</code> : na),
														},
														{
															key: "observed",
															label: "Observed",
															render: (s) => <Time value={s.observed_at} />,
														},
													]}
												/>
											)}
										</>
									);
								})()
							)}
						</div>
					</Card>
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
				<div className="row-actions">
					<Segmented<"list" | "graph">
						label="Dependency view"
						value={depView}
						onChange={setDepView}
						options={[
							{ id: "list", label: "List" },
							{ id: "graph", label: "Graph" },
						]}
					/>
				</div>
			)}
			{activeTab === "dependencies" && depView === "graph" && (
				<DependencyGraphPanel projectId={projectID} />
			)}
			{activeTab === "dependencies" && depView === "list" && (
				<Card
					title="Normalized dependencies"
					sub={
						inventory?.dependency_page
							? depFiltersActive && dependencyCounts
								? `${dependencyTotal.toLocaleString()} matching of ${dependencyCounts.total.toLocaleString()} rows`
								: `${dependencyTotal.toLocaleString()} rows in the latest snapshot`
							: "Waiting for parser evidence"
					}
					actions={
						<Pager
							offset={dependencyOffset}
							total={dependencyTotal}
							page={depPageSize}
							onChange={setDependencyOffset}
							pageSizeOptions={DEP_PAGE_OPTIONS}
							onPageSizeChange={(n) => {
								setDependencyOffset(0);
								setDepPageSize(n);
							}}
						/>
					}
				>
					{!inventoryError && (snapshot || depFiltersActive) && (
						<div className="card-toolbar">
							<div className="toolbar-row">
								<Input
									type="search"
									className="toolbar-search"
									aria-label="Search repository dependencies"
									placeholder="Search package, namespace, PURL, or version…"
									spellCheck={false}
									value={depSearch}
									onChange={(e) => setDepSearch(e.target.value)}
								/>
								{depEcosystems.length > 0 && (
									<select
										className="input"
										aria-label="Filter dependencies by ecosystem"
										value={depEcosystem}
										onChange={(e) => setDepEcosystem(e.target.value)}
									>
										<option value="">All ecosystems</option>
										{depEcosystems.map((eco) => (
											<option key={eco} value={eco}>
												{ecosystemLabel(eco)}
											</option>
										))}
									</select>
								)}
								<select
									className="input"
									aria-label="Filter dependencies by relationship"
									value={depRelationship}
									onChange={(e) =>
										setDepRelationship(e.target.value as "" | "direct" | "transitive" | "unknown")
									}
								>
									<option value="">Direct + transitive</option>
									<option value="direct">Direct only</option>
									<option value="transitive">Transitive only</option>
									<option value="unknown">Unspecified</option>
								</select>
								{entries.length > 1 && (
									<select
										className="input"
										aria-label="Filter dependencies by manifest file"
										value={depFileEntryId}
										onChange={(e) => setDepFileEntryId(e.target.value)}
									>
										<option value="">All manifest files ({entries.length})</option>
										{entries.map((entry) => (
											<option key={entry.id} value={entry.id}>
												{entry.path}
											</option>
										))}
									</select>
								)}
								{depFiltersActive && (
									<Button
										size="sm"
										variant="ghost"
										onClick={() => {
											setDepSearch("");
											setDepEcosystem("");
											setDepRelationship("");
											setDepFileEntryId("");
										}}
									>
										Reset
									</Button>
								)}
							</div>
						</div>
					)}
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
									render: (d) => {
										const relLabel =
											d.relationship === "direct"
												? "Direct"
												: d.relationship === "transitive"
													? "Transitive"
													: d.relationship === "unknown"
														? "Lockfile"
														: d.relationship;
										return (
											<span className={d.relationship === "direct" ? "font-medium" : "muted"}>
												{relLabel}
											</span>
										);
									},
								},
								{
									key: "scope",
									label: "Scope",
									nowrap: true,
									render: (d) => {
										switch (d.scope) {
											case "runtime":
												return "Runtime";
											case "development":
												return "Dev";
											case "optional":
												return "Optional";
											case "peer":
												return "Peer";
											case "test":
												return "Test";
											case "build":
												return "Build";
											case "unknown":
												return <span className="muted">—</span>;
											default:
												return d.scope;
										}
									},
								},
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
							title={
								depFiltersActive ? "No dependencies match filter" : "No normalized dependencies yet"
							}
							hint={
								depFiltersActive
									? "Clear search or manifest filters above to view all parsed repository dependencies."
									: ingestionCounts && ingestionCounts.parse_queued > 0
										? "Parser jobs are queued. Rows appear after the immutable manifest blobs are parsed."
										: "No supported manifest or lockfile produced normalized rows in this snapshot. Unsupported formats are marked in the dependency-file table."
							}
							action={
								depFiltersActive ? (
									<Button
										size="sm"
										onClick={() => {
											setDepSearch("");
											setDepEcosystem("");
											setDepRelationship("");
											setDepFileEntryId("");
										}}
									>
										Reset filters
									</Button>
								) : undefined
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
														{(dependencyFileCounts[ing.id] ?? 0) > 0 ? (
															<button
																type="button"
																className="link text-left text-(--text-2) bg-transparent border-0 p-0 cursor-pointer"
																onClick={() => {
																	setDepFileEntryId(e.id);
																	setDependencyOffset(0);
																	setActiveTab("dependencies");
																}}
															>
																{dependencyFileCounts[ing.id]} normalized rows
															</button>
														) : (
															<span>0 normalized rows</span>
														)}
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
