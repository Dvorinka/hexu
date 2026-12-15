import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { Download, ScanSearch } from "lucide-react";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { fileSize, scanTypeLabel, shortSHA, targetRef } from "../lib/format";
import { useDebouncedValue } from "../lib/hooks";
import {
	Button,
	ButtonLink,
	Card,
	EmptyState,
	Input,
	KV,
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
import { ScanEvidencePanel, ScanObservationsPanel } from "../components/findings";

type Scans = ResponseOf<"/scan-requests", "get">;
type Scan = Scans["scan_requests"][number];
type ScanDetail = ResponseOf<"/scan-requests/{id}", "get">;
type Run = ScanDetail["runs"][number];
type Artifact = ScanDetail["artifacts"][number];
type Projects = ResponseOf<"/projects", "get">;
type Workers = ResponseOf<"/scan-workers", "get">;

const ACTIVE = new Set(["queued", "running", "cancelling"]);

function str(value: unknown, fallback = "unknown") {
	return typeof value === "string" && value ? value : fallback;
}

/** Container-image targets render as image@digest (digest-pinned, never a tag). */
function containerTargetLabel(target: Scan["target"]): string | null {
	if (str(target.kind, "") !== "container-image") return null;
	const ref = str(target.reference, "");
	const digest = ref.replace(/^sha256:/, "");
	const name =
		typeof target.image_name === "string" && target.image_name ? target.image_name : "image";
	return `${name}@sha256:${shortSHA(digest, 12)}…`;
}

function scanTypeText(scanType: string): string {
	return scanType === "container-vulnerabilities" ? "Container images" : scanTypeLabel(scanType);
}

function WorkerNotice() {
	const { data } = useQuery({
		queryKey: ["scan-workers"],
		queryFn: () => api.get<Workers>("/scan-workers"),
		refetchInterval: 15000,
	});
	if (!data) return null;
	const workers = data.workers.filter((w) => w.status !== "disabled");
	if (workers.length === 0) return null;
	const onlineWorkers = workers.filter((w) => w.status === "online");
	const draining = workers.filter((w) => w.status === "draining").length;
	const totalSlots = onlineWorkers.reduce((sum, w) => sum + w.max_concurrency, 0);
	return (
		<Notice tone={onlineWorkers.length > 0 ? "ok" : "warn"}>
			<b>
				{onlineWorkers.length} of {workers.length} worker{workers.length === 1 ? "" : "s"} online (
				{totalSlots} active slot{totalSlots === 1 ? "" : "s"}
				{draining > 0 ? `, ${draining} draining` : ""}).
			</b>{" "}
			{onlineWorkers.length === 0
				? "Queued scans wait for a worker heartbeat."
				: "Workers match target worker pools and claim queued scans fairly across active projects."}{" "}
			Isolation depends on each worker backend; the control plane does not verify it.
		</Notice>
	);
}

type Filter = "all" | "active" | "succeeded" | "failed" | "cancelled";
const PAGE_OPTIONS = [25, 50, 100];

export function ScansPage() {
	const [filter, setFilter] = useState<Filter>("all");
	const [projectFilter, setProjectFilter] = useState("");
	const [scanType, setScanType] = useState("");
	const [search, setSearch] = useState("");
	const debouncedSearch = useDebouncedValue(search.trim(), 220);
	const [pageSize, setPageSize] = useState(25);
	const [offset, setOffset] = useState(0);
	const { data, isLoading } = useQuery({
		queryKey: ["scans", filter, projectFilter, scanType, debouncedSearch, pageSize, offset],
		queryFn: () => {
			const q = new URLSearchParams({
				limit: String(pageSize),
				offset: String(offset),
			});
			if (filter !== "all") q.set("status", filter);
			if (projectFilter) q.set("project_id", projectFilter);
			if (scanType) q.set("scan_type", scanType);
			if (debouncedSearch) q.set("q", debouncedSearch);
			return api.get<Scans>(`/scan-requests?${q.toString()}`);
		},
		refetchInterval: (q) => ((q.state.data?.summary.active ?? 0) > 0 ? 4000 : 15000),
		placeholderData: (prev) => prev,
	});
	const projects = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
	});
	if (isLoading && !data) return <PageLoading />;
	const scans = data?.scan_requests ?? [];
	const summary = data?.summary;
	const total = data?.page.total ?? scans.length;
	const totalAll = summary?.total ?? total;
	const active = summary?.active ?? 0;
	const queuedCount = summary?.queued ?? 0;
	const succeededCount = summary?.succeeded ?? 0;
	const failedCount = summary?.failed ?? 0;
	const cancelledCount = summary?.cancelled ?? 0;
	const projectList = projects.data?.projects ?? [];
	const names = new Map(projectList.map((p) => [p.id, p.repo_full_name]));
	const anyFilter =
		filter !== "all" || projectFilter !== "" || scanType !== "" || search.trim() !== "";
	return (
		<>
			<PageHeader
				title="Scans"
				desc="Dependency, SBOM, secret, configuration, and container image scan history."
				actions={
					<ButtonLink to="/projects" variant="primary" size="sm">
						Choose project
					</ButtonLink>
				}
			/>
			<WorkerNotice />
			<Stats label="Scan summary">
				<Stat
					label="Active"
					value={active}
					hint={`${queuedCount} queued`}
					tone={active > 0 ? "live" : undefined}
				/>
				<Stat label="Succeeded" value={succeededCount} />
				<Stat label="Failed" value={failedCount} tone={failedCount > 0 ? "err" : undefined} />
				<Stat label="Cancelled" value={cancelledCount} />
			</Stats>
			<Card
				title="Scan requests"
				sub={
					total === totalAll
						? `${totalAll.toLocaleString()} total`
						: `${total.toLocaleString()} matching of ${totalAll.toLocaleString()}`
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
				{(totalAll > 0 || anyFilter) && (
					<div className="card-toolbar">
						<div className="toolbar-row">
							<div className="tab-strip" role="group" aria-label="Filter scans">
								{(
									[
										{ id: "all", label: "All", count: totalAll },
										{ id: "active", label: "Active", count: active },
										{ id: "succeeded", label: "Succeeded", count: succeededCount },
										{ id: "failed", label: "Failed", count: failedCount },
										{ id: "cancelled", label: "Cancelled", count: cancelledCount },
									] satisfies { id: Filter; label: string; count: number }[]
								).map((opt) => (
									<button
										key={opt.id}
										type="button"
										className="tab-btn"
										aria-pressed={filter === opt.id}
										onClick={() => {
											setOffset(0);
											setFilter(opt.id);
										}}
									>
										<span>{opt.label}</span>
										<span className="tab-count">{opt.count.toLocaleString()}</span>
									</button>
								))}
							</div>
							<Input
								type="search"
								className="toolbar-search"
								placeholder="Filter repo, ref, or scan ID…"
								aria-label="Search scans"
								value={search}
								onChange={(e) => {
									setOffset(0);
									setSearch(e.target.value);
								}}
							/>
							{projectList.length > 0 && (
								<select
									className="input"
									aria-label="Filter scans by repository"
									value={projectFilter}
									onChange={(e) => {
										setOffset(0);
										setProjectFilter(e.target.value);
									}}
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
								aria-label="Filter scans by type"
								value={scanType}
								onChange={(e) => {
									setOffset(0);
									setScanType(e.target.value);
								}}
							>
								<option value="">All scan types</option>
								<option value="dependency-vulnerabilities">Dependencies</option>
								<option value="sbom-analysis">SBOM</option>
								<option value="secret-detection">Secrets</option>
								<option value="misconfiguration-detection">Misconfig</option>
								<option value="container-vulnerabilities">Container images</option>
							</select>
							{anyFilter && (
								<Button
									size="sm"
									variant="ghost"
									onClick={() => {
										setOffset(0);
										setFilter("all");
										setProjectFilter("");
										setScanType("");
										setSearch("");
									}}
								>
									Reset
								</Button>
							)}
						</div>
					</div>
				)}
				{totalAll === 0 && !anyFilter && (
					<EmptyState
						icon={<ScanSearch size={18} strokeWidth={1.6} />}
						title="No scans yet"
						hint="Open a project with detected manifests or lockfiles and start a dependency, SBOM, or secret scan, or enable push/recurring scan automation."
						action={
							<ButtonLink to="/projects" variant="primary">
								Open projects
							</ButtonLink>
						}
					/>
				)}
				{(totalAll > 0 || anyFilter) && scans.length === 0 && (
					<EmptyState title="No scans match the active filter" />
				)}
				{scans.length > 0 && (
					<Table<Scan>
						rows={scans}
						rowKey={(s) => s.id}
						minWidth={0}
						columns={[
							{
								key: "project",
								label: "Project",
								primary: true,
								render: (s) => (
									<>
										<Link className="link" to={`/scans/${s.id}`}>
											{names.get(s.project_id) ?? shortSHA(s.project_id, 8)}
										</Link>
										<div className="cell-sub mono">scan {shortSHA(s.id, 8)}</div>
									</>
								),
							},
							{
								key: "type",
								label: "Type",
								nowrap: true,
								render: (s) => <span>{scanTypeText(s.scan_type)}</span>,
							},
							{
								key: "status",
								label: "Status",
								nowrap: true,
								render: (s) => <StatusTag status={s.status} />,
							},
							{
								key: "target",
								label: "Target",
								render: (s) => (
									<code title={str(s.target.reference)}>
										{containerTargetLabel(s.target) ?? targetRef(s.target)}
									</code>
								),
							},
							{
								key: "engine",
								label: "Engine",
								render: (s) => (
									<code>
										{str(s.engine.name)} {str(s.engine.version)}
									</code>
								),
							},
							{
								key: "pool",
								label: "Pool",
								nowrap: true,
								render: (s) => <span className="muted mono">{s.worker_pool}</span>,
							},
							{
								key: "updated",
								label: "Updated",
								nowrap: true,
								render: (s) => <Time value={s.updated_at} />,
							},
						]}
					/>
				)}
			</Card>
		</>
	);
}

export function ScanDetailPage() {
	const id = useParams().id ?? "";
	const { user } = useAuth();
	const qc = useQueryClient();
	const query = useQuery({
		queryKey: ["scan", id],
		queryFn: () => api.get<ScanDetail>(`/scan-requests/${id}`),
		refetchInterval: (q) =>
			q.state.data && ACTIVE.has(q.state.data.scan_request.status) ? 3000 : false,
	});
	const projects = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
	});
	const cancel = useMutation({
		mutationFn: () =>
			api.post(`/scan-requests/${id}/cancel`, {
				reason: "cancelled by operator from the scan page",
			}),
		onSuccess: () => {
			void qc.invalidateQueries({ queryKey: ["scan", id] });
			void qc.invalidateQueries({ queryKey: ["scans"] });
		},
	});
	if (query.isLoading) return <PageLoading />;
	if (query.isError || !query.data) {
		const notFound = query.error instanceof APIError && query.error.status === 404;
		return (
			<>
				<PageHeader title="Scan" crumbs={[{ to: "/scans", label: "Scans" }]} />
				<Card>
					<EmptyState
						title={notFound ? "Scan not found" : "Scan unavailable"}
						hint={
							notFound
								? "It does not exist in this organization."
								: "The control plane could not load this scan."
						}
						action={<ButtonLink to="/scans">Back to scans</ButtonLink>}
					/>
				</Card>
			</>
		);
	}
	const { scan_request: scan, artifacts, runs } = query.data;
	const project = projects.data?.projects.find((p) => p.id === scan.project_id);
	const active = ACTIVE.has(scan.status);
	const iso = scan.isolation;
	const egress =
		iso.allowed_egress && iso.allowed_egress.length > 0 ? iso.allowed_egress.join(", ") : "none";
	const cpuLimit =
		typeof iso.max_cpu_millicores === "number"
			? `${iso.max_cpu_millicores} mcores (${(iso.max_cpu_millicores / 1000).toFixed(iso.max_cpu_millicores % 1000 === 0 ? 0 : 1)} vCPU)`
			: "unspecified";
	const diskLimit =
		typeof iso.max_disk_mib === "number" ? `${iso.max_disk_mib} MiB tmpfs` : "unspecified";
	// Quick scans and CI uploads never ran under the worker sandbox contract.
	const execution =
		iso.network_policy === "control-plane-in-process"
			? {
					sub: "Not sandboxed",
					egress,
					foot: "Quick scans run inside the HEXU control plane and query the OSV API. No worker sandbox applies.",
				}
			: iso.network_policy === "client-attested"
				? {
						sub: "Client-attested",
						// HEXU never sees the CI runner's network access.
						egress: "not recorded",
						foot: "The uploading CI runner executed this scan. HEXU stored its results; it did not run or isolate the scan.",
					}
				: null;
	const lastRun = runs[runs.length - 1];
	return (
		<>
			<PageHeader
				crumbs={[{ to: "/scans", label: "Scans" }]}
				title={
					<>
						Scan <span className="mono text-[0.8em] font-medium">{shortSHA(scan.id, 8)}</span>
					</>
				}
				meta={
					<>
						<StatusTag status={scan.status} />
						{project ? (
							<Link className="link" to={`/projects/${project.id}`}>
								{project.repo_full_name}
							</Link>
						) : (
							<span>unknown project</span>
						)}
						<span>·</span>
						<code title={str(scan.target.reference)}>
							{containerTargetLabel(scan.target) ?? targetRef(scan.target)}
						</code>
					</>
				}
				actions={
					<div className="actions-row">
						{scan.status === "succeeded" && scan.scan_type !== "secret-detection" && (
							<>
								<a className="btn" href={`/api/v1/scan-requests/${scan.id}/sbom`} download>
									<Download size={13} strokeWidth={1.8} aria-hidden="true" />
									CycloneDX 1.6
								</a>
								<a
									className="btn"
									href={`/api/v1/scan-requests/${scan.id}/sbom?format=spdx`}
									download
								>
									<Download size={13} strokeWidth={1.8} aria-hidden="true" />
									SPDX 2.3
								</a>
							</>
						)}
						{(user?.role === "admin" || user?.role === "owner") && active && (
							<Button
								variant="danger"
								disabled={cancel.isPending || scan.status === "cancelling"}
								onClick={() => {
									if (window.confirm("Cancel this scan?")) cancel.mutate();
								}}
							>
								{scan.status === "cancelling" ? "Cancelling…" : "Cancel scan"}
							</Button>
						)}
					</div>
				}
			/>
			{cancel.isError && <Notice tone="err">{(cancel.error as Error).message}</Notice>}
			{scan.status === "failed" && (
				<Notice tone="err">
					<b>Scan failed.</b>{" "}
					{lastRun && lastRun.errors.length > 0
						? lastRun.errors.map((e) => (
								<span key={e.code} className="block mt-1">
									<code>{e.code}</code> · {e.retryable ? "retryable" : "not retryable"} —{" "}
									{e.message}
								</span>
							))
						: lastRun?.cancellation_reason ||
							"The run ended without a structured worker error (for example its lease expired)."}
				</Notice>
			)}
			{scan.status === "cancelled" && (
				<Notice tone="warn">
					<b>Cancelled.</b> {scan.cancellation_reason || "No reason recorded."} Cancelled scans
					persist no evidence.
				</Notice>
			)}
			{scan.status === "queued" && (
				<Notice tone="warn">Waiting for a worker to claim this scan.</Notice>
			)}
			{scan.status === "succeeded" &&
				(scan.scan_type === "secret-detection" ||
				scan.scan_type === "misconfiguration-detection" ? (
					<ScanObservationsPanel scanId={scan.id} scanType={scan.scan_type} />
				) : (
					<ScanEvidencePanel scanId={scan.id} />
				))}
			<div className="grid-2">
				<Card title="Request" sub={str(scan.scan_type)}>
					<div className="pad">
						<KV
							rows={[
								...(str(scan.target.kind, "") === "container-image"
									? ([
											["Target kind", <code key="target-kind">container-image</code>],
											["Image", <code key="image-name">{str(scan.target.image_name)}</code>],
											[
												"Digest",
												<code key="image-digest" title={str(scan.target.reference)}>
													{str(scan.target.reference)}
												</code>,
											],
										] as [string, string | import("react").ReactNode][])
									: str(scan.target.kind) === "filesystem-archive"
										? ([
												["Target kind", <code key="target-kind">filesystem-archive</code>],
												[
													"Archive SHA-256",
													<code key="archive-sha" title={str(scan.target.reference)}>
														{shortSHA(str(scan.target.reference), 16)}
													</code>,
												],
											] as [string, string | import("react").ReactNode][])
										: ([
												[
													"Commit",
													<code key="commit" title={str(scan.target.reference)}>
														{shortSHA(str(scan.target.reference), 16)}
													</code>,
												],
												["Snapshot", <code key="snapshot">{str(scan.target.snapshot_id)}</code>],
											] as [string, string | import("react").ReactNode][])),
								[
									"Engine",
									<code>
										{str(scan.engine.name)} {str(scan.engine.version)}
									</code>,
								],
								["Worker pool", <code>{scan.worker_pool}</code>],
								[
									"Config digest",
									<code title={str(scan.engine.config_sha256)}>
										{shortSHA(str(scan.engine.config_sha256), 16)}
									</code>,
								],
								[
									"Input digest",
									<code title={scan.input_digest}>{shortSHA(scan.input_digest, 16)}</code>,
								],
								["Timeout", `${scan.timeout_seconds} s`],
								["Requested", <Time value={scan.created_at} />],
								["Updated", <Time value={scan.updated_at} />],
							]}
						/>
					</div>
				</Card>
				{execution ? (
					<Card title="Execution" sub={execution.sub} foot={execution.foot}>
						<div className="pad">
							<KV
								rows={[
									["Mode", str(iso.network_policy)],
									["Egress", <code>{execution.egress}</code>],
									["Credentials", str(iso.credential_mode)],
								]}
							/>
						</div>
					</Card>
				) : (
					<Card
						title="Requested isolation policy"
						sub="Contract, not proof"
						foot={
							<>
								Enforcement is the worker backend&apos;s job: <code>bubblewrap</code> is the default
								worker backend on supported Linux hosts, while explicit opt-in{" "}
								<code>development</code> enforces none of the contract. The execution log artifact
								records which backend ran.
							</>
						}
					>
						<div className="pad">
							<KV
								rows={[
									["Network", str(iso.network_policy)],
									["Egress", <code>{egress}</code>],
									["Credentials", str(iso.credential_mode)],
									["Memory", `${String(iso.max_memory_mib ?? "unknown")} MiB`],
									["Processes", String(iso.max_pids ?? "unknown")],
									["CPU", cpuLimit],
									["Workspace disk", diskLimit],
									[
										"Output cap",
										fileSize(
											typeof iso.max_output_bytes === "number" ? iso.max_output_bytes : null,
										),
									],
								]}
							/>
						</div>
					</Card>
				)}
			</div>
			<Card title="Attempts" sub={`${runs.length} recorded`}>
				{runs.length === 0 ? (
					<EmptyState
						title="No attempt yet"
						hint="A run is recorded when a worker claims this request."
					/>
				) : (
					<Table<Run>
						rows={runs}
						rowKey={(r) => r.id}
						minWidth={640}
						columns={[
							{
								key: "attempt",
								label: "Attempt",
								primary: true,
								render: (r) => <span className="cell-main mono">#{r.attempt}</span>,
							},
							{
								key: "status",
								label: "Status",
								nowrap: true,
								render: (r) => <StatusTag status={r.status} />,
							},
							{
								key: "started",
								label: "Started",
								nowrap: true,
								render: (r) => <Time value={r.started_at} />,
							},
							{
								key: "finished",
								label: "Finished",
								nowrap: true,
								render: (r) => <Time value={r.finished_at} />,
							},
							{
								key: "result",
								label: "Result",
								render: (r) => (
									<>
										{r.summary ? (
											`${r.summary.package_count} packages, ${r.summary.finding_count} ${
												scan.scan_type === "secret-detection" ? "observations" : "findings"
											}`
										) : (
											<span className="muted">no result envelope</span>
										)}
										{r.errors.length > 0 && (
											<div className="cell-sub errtext">
												{r.errors.map((e) => e.code).join(", ")}
											</div>
										)}
									</>
								),
							},
						]}
					/>
				)}
			</Card>
			<Card
				title="Artifacts"
				sub="Immutable, digest-verified evidence"
				foot="Downloads are re-verified against the recorded size and SHA-256 before the first byte is sent; the digest is returned in the X-HEXU-Artifact-SHA256 header."
			>
				{artifacts.length === 0 ? (
					<EmptyState
						title="No artifacts yet"
						hint="Input and output artifacts appear as the worker uploads them."
					/>
				) : (
					<Table<Artifact>
						rows={artifacts}
						rowKey={(a) => a.id}
						minWidth={720}
						columns={[
							{
								key: "kind",
								label: "Kind",
								primary: true,
								render: (a) => (
									<>
										<div className="cell-main">{a.kind}</div>
										<div className="cell-sub mono">{a.schema || a.media_type}</div>
									</>
								),
							},
							{ key: "size", label: "Size", nowrap: true, render: (a) => fileSize(a.size_bytes) },
							{
								key: "sha",
								label: "SHA-256",
								render: (a) => <code title={a.sha256}>{shortSHA(a.sha256, 16)}</code>,
							},
							{
								key: "storage",
								label: "Storage",
								render: (a) => (
									<Tag tone={a.storage === "object-store" ? "ok" : "outline"}>{a.storage}</Tag>
								),
							},
							{
								key: "dl",
								label: "Download",
								hideLabel: true,
								align: "right",
								render: (a) =>
									a.storage === "control-plane" || a.storage === "object-store" ? (
										<a
											className="btn btn-sm"
											href={`/api/v1/scan-requests/${scan.id}/artifacts/${a.id}/content`}
											download
										>
											<Download size={13} strokeWidth={1.8} />
											Download
										</a>
									) : (
										<span className="muted">unavailable</span>
									),
							},
						]}
					/>
				)}
			</Card>
		</>
	);
}
