import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { APIError, api, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { shortSHA } from "../lib/format";
import { useDebouncedValue } from "../lib/hooks";
import { FleetCapacityMeter } from "../components/telemetry";
import {
	Button,
	Card,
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

type Jobs = ResponseOf<"/jobs", "get">;
type Job = Jobs["jobs"][number];
type CleanupQueueResponse = ResponseOf<"/jobs/cleanup", "post">;
type ObservabilityResponse = ResponseOf<"/observability/status", "get">;
type FleetResponse = ResponseOf<"/fleet/status", "get">;
type PoolSummary = FleetResponse["fleet"]["pools"][number];
type FleetWorker = FleetResponse["fleet"]["workers"][number];
type UpdateWorkerRow = NonNullable<FleetResponse["fleet"]["update_workers"]>[number];
type AgentWorkerRow = NonNullable<FleetResponse["fleet"]["agent_workers"]>[number];

const PAGE_OPTIONS = [25, 50, 100];

export function JobsPage() {
	const { user } = useAuth();
	const qc = useQueryClient();
	const isAdmin = user?.role === "owner" || user?.role === "admin";
	const [workerError, setWorkerError] = useState<string | null>(null);
	const [cleanupNotice, setCleanupNotice] = useState<{
		tone: "ok" | "err";
		message: string;
	} | null>(null);
	const [tab, setTab] = useState<"queue" | "telemetry">("queue");
	const [statusFilter, setStatusFilter] = useState<"all" | "active" | "succeeded" | "failed">(
		"all",
	);
	const [jobType, setJobType] = useState("");
	const [jobSearch, setJobSearch] = useState("");
	const debouncedJobSearch = useDebouncedValue(jobSearch.trim(), 220);
	const [pageSize, setPageSize] = useState(25);
	const [offset, setOffset] = useState(0);

	const { data, isLoading } = useQuery({
		queryKey: ["jobs", statusFilter, jobType, debouncedJobSearch, pageSize, offset],
		queryFn: () => {
			const q = new URLSearchParams({
				limit: String(pageSize),
				offset: String(offset),
			});
			if (statusFilter !== "all") q.set("status", statusFilter);
			if (jobType) q.set("type", jobType);
			if (debouncedJobSearch) q.set("q", debouncedJobSearch);
			return api.get<Jobs>(`/jobs?${q.toString()}`);
		},
		refetchInterval: (q) => ((q.state.data?.summary?.active ?? 0) > 0 ? 4000 : 30000),
		placeholderData: (prev) => prev,
	});
	const obsQuery = useQuery({
		queryKey: ["observability-status"],
		queryFn: () => api.get<ObservabilityResponse>("/observability/status"),
		refetchInterval: tab === "telemetry" ? 45000 : false,
		enabled: tab === "telemetry",
	});
	const fleetQuery = useQuery({
		queryKey: ["fleet-status"],
		queryFn: () => api.get<FleetResponse>("/fleet/status"),
		refetchInterval: tab === "telemetry" ? 45000 : false,
		enabled: tab === "telemetry",
	});
	const workerAction = useMutation({
		mutationFn: ({ id, action }: { id: string; action: "drain" | "enable" }) =>
			api.post<ResponseOf<"/scan-workers/{id}/drain", "post">>(`/scan-workers/${id}/${action}`),
		onSuccess: () => {
			setWorkerError(null);
			void qc.invalidateQueries({ queryKey: ["fleet-status"] });
			void qc.invalidateQueries({ queryKey: ["scan-workers"] });
			void qc.invalidateQueries({ queryKey: ["observability-status"] });
		},
		onError: (err) => {
			setWorkerError(
				err instanceof APIError ? err.message : "Could not update worker scheduling status.",
			);
		},
	});
	const cleanupQueue = useMutation({
		mutationFn: () =>
			api.post<CleanupQueueResponse>("/jobs/cleanup", { include_recent_completed: true }),
		onSuccess: (res) => {
			setCleanupNotice({
				tone: "ok",
				message: `Removed ${res.jobs_deleted} completed job(s), ${res.webhook_deliveries_deleted} ignored webhook delivery(ies), and ${res.automation_items_deleted} archived automation record(s).`,
			});
			setOffset(0);
			void qc.invalidateQueries({ queryKey: ["jobs"] });
			void qc.invalidateQueries({ queryKey: ["deliveries"] });
			void qc.invalidateQueries({ queryKey: ["automation-items"] });
		},
		onError: (err) => {
			setCleanupNotice({
				tone: "err",
				message:
					err instanceof APIError ? err.message : "Could not prune completed background jobs.",
			});
		},
	});

	if (isLoading && !data) return <PageLoading />;
	const jobs = data?.jobs ?? [];
	const summary = data?.summary;
	const total = data?.page.total ?? jobs.length;
	const totalAll = summary?.total ?? total;
	const queuedCount = summary?.queued ?? 0;
	const runningCount = summary?.running ?? 0;
	const failedCount = summary?.failed ?? 0;
	const succeededCount = summary?.succeeded ?? 0;
	const activeJobs = summary?.active ?? queuedCount + runningCount;
	const jobTypes = summary?.types ?? [];
	const anyFilter = statusFilter !== "all" || jobType !== "" || jobSearch.trim() !== "";
	const obs = obsQuery.data?.observability;
	const fleet = fleetQuery.data?.fleet;
	return (
		<>
			<PageHeader
				title="Jobs"
				desc="Control-plane background queue and worker fleet status."
				actions={
					<Segmented<"queue" | "telemetry">
						label="Jobs view sections"
						value={tab}
						onChange={setTab}
						options={[
							{ id: "queue", label: "Queue & history", count: totalAll },
							{ id: "telemetry", label: "Telemetry & fleet" },
						]}
					/>
				}
			/>
			<Stats label="Queue summary">
				<Stat label="Queued" value={queuedCount} tone={queuedCount > 0 ? "live" : undefined} />
				<Stat label="Running" value={runningCount} tone={runningCount > 0 ? "live" : undefined} />
				<Stat label="Failed" value={failedCount} tone={failedCount > 0 ? "err" : undefined} />
				<Stat label="Succeeded" value={succeededCount} />
			</Stats>

			{tab === "telemetry" && obs && (
				<Card
					title="Telemetry & runtime metrics"
					sub={`Service ${obs.service_name} · Instance ${obs.instance_id} · Prometheus /metrics`}
					testId="observability-card"
					actions={
						<div className="actions-row">
							<Tag tone={obs.is_scheduler_leader ? "ok" : "outline"}>
								{obs.is_scheduler_leader ? "Scheduler leader" : "Scheduler standby"}
							</Tag>
							<Tag tone={obs.otlp_enabled ? (obs.export_errors > 0 ? "warn" : "ok") : "outline"}>
								{obs.otlp_enabled ? "OTLP enabled" : "OTLP disabled"}
							</Tag>
						</div>
					}
				>
					<div className="pad grid-2">
						<KV
							rows={[
								["Replica instance", <code>{obs.instance_id}</code>],
								[
									"Region & job slots",
									`${obs.region || "unspecified"} · ${obs.job_concurrency} concurrent jobs`,
								],
								[
									"Scheduler leader",
									obs.scheduler_leader_holder ? (
										<code>{obs.scheduler_leader_holder}</code>
									) : (
										<span className="muted">unclaimed</span>
									),
								],
								["OTLP protocol", <code>{obs.otlp_protocol}</code>],
								[
									"OTLP endpoint",
									obs.otlp_endpoint ? (
										<code>{obs.otlp_endpoint}</code>
									) : (
										<span className="muted">not configured</span>
									),
								],
								["Sample ratio", `${Math.round(obs.sample_ratio * 100)}%`],
								["/metrics auth", <code>{obs.metrics_auth_mode}</code>],
								["Last OTLP export", <Time key="exp" value={obs.last_export_at} />],
							]}
						/>
						<KV
							rows={[
								[
									"Trace spans",
									`${obs.spans_recorded} recorded · ${obs.spans_exported} exported · ${obs.spans_dropped} dropped`,
								],
								[
									"OTLP export errors",
									obs.export_errors > 0 ? (
										<span className="errtext">
											{obs.export_errors}
											{obs.last_export_error ? ` (${obs.last_export_error})` : ""}
										</span>
									) : (
										"0"
									),
								],
								[
									"Artifact storage",
									obs.artifact_storage_backend ? (
										<>
											<code>{obs.artifact_storage_backend}</code>
											{obs.artifact_object_store_enabled && obs.artifact_object_store_bucket
												? ` (${obs.artifact_object_store_bucket})`
												: ""}
										</>
									) : (
										<span className="muted">unconfigured</span>
									),
								],
								[
									"Workers online",
									`${obs.scan_workers_online} scan · ${obs.update_workers_online} update · ${obs.agent_workers_online} agent`,
								],
								[
									"Active runtime",
									`${obs.scans_active} scans · ${obs.updates_active} updates · ${obs.agent_tasks_active} agents · ${obs.active_credential_grants} brokered grants`,
								],
								["Uptime", `${Math.floor(obs.uptime_seconds)}s`],
							]}
						/>
					</div>
				</Card>
			)}

			{tab === "telemetry" && fleet && (
				<Card
					title="Worker fleet & pools"
					sub={`${fleet.pools.length} pool${fleet.pools.length === 1 ? "" : "s"} · ${fleet.workers.length} scan worker${fleet.workers.length === 1 ? "" : "s"}`}
					testId="fleet-status-card"
					actions={
						<Tag tone={fleet.scheduler_leader.is_current_replica ? "ok" : "outline"}>
							leader: {fleet.scheduler_leader.holder_id || "unclaimed"}
						</Tag>
					}
				>
					<div className="pad stack-sm">
						{workerError && <Notice tone="err">{workerError}</Notice>}
						<FleetCapacityMeter fleet={fleet} />
						{(fleet.update_workers ?? []).length > 0 && (
							<div className="section-label">Update workers</div>
						)}
						{(fleet.update_workers ?? []).length > 0 && (
							<Table<UpdateWorkerRow>
								rows={fleet.update_workers ?? []}
								rowKey={(w) => w.id}
								minWidth={560}
								columns={[
									{
										key: "name",
										label: "Update worker",
										primary: true,
										render: (w) => <span className="cell-main">{w.name}</span>,
									},
									{ key: "pool", label: "Pool", render: (w) => <code>{w.pool}</code> },
									{
										key: "region",
										label: "Region",
										render: (w) =>
											w.region ? <code>{w.region}</code> : <span className="muted">—</span>,
									},
									{
										key: "slots",
										label: "Concurrency",
										nowrap: true,
										render: (w) => <span className="num">{w.max_concurrency}</span>,
									},
									{
										key: "status",
										label: "Status",
										nowrap: true,
										render: (w) => <StatusTag status={w.status} />,
									},
									{
										key: "seen",
										label: "Seen",
										nowrap: true,
										render: (w) => <Time value={w.last_seen_at} />,
									},
								]}
							/>
						)}
						{(fleet.agent_workers ?? []).length > 0 && (
							<div className="section-label">Agent workers</div>
						)}
						{(fleet.agent_workers ?? []).length > 0 && (
							<Table<AgentWorkerRow>
								rows={fleet.agent_workers ?? []}
								rowKey={(w) => w.id}
								minWidth={560}
								columns={[
									{
										key: "name",
										label: "Agent worker",
										primary: true,
										render: (w) => <span className="cell-main">{w.name}</span>,
									},
									{ key: "pool", label: "Pool", render: (w) => <code>{w.pool}</code> },
									{
										key: "region",
										label: "Region",
										render: (w) =>
											w.region ? <code>{w.region}</code> : <span className="muted">—</span>,
									},
									{
										key: "slots",
										label: "Concurrency",
										nowrap: true,
										render: (w) => <span className="num">{w.max_concurrency}</span>,
									},
									{
										key: "status",
										label: "Status",
										nowrap: true,
										render: (w) => <StatusTag status={w.status} />,
									},
									{
										key: "seen",
										label: "Seen",
										nowrap: true,
										render: (w) => <Time value={w.last_seen_at} />,
									},
								]}
							/>
						)}
						{fleet.pools.length === 0 ? (
							<EmptyState
								title="No active worker pools"
								hint="Register a scan worker or queue a scan to observe pool slot capacity and queued demand."
							/>
						) : (
							<Table<PoolSummary>
								rows={fleet.pools}
								rowKey={(p) => p.pool}
								minWidth={560}
								columns={[
									{
										key: "pool",
										label: "Pool",
										primary: true,
										render: (p) => <code>{p.pool}</code>,
									},
									{
										key: "regions",
										label: "Regions",
										render: (p) =>
											p.regions.length > 0 ? (
												<code>{p.regions.join(", ")}</code>
											) : (
												<span className="muted">unspecified</span>
											),
									},
									{
										key: "workers",
										label: "Workers",
										nowrap: true,
										render: (p) => (
											<span className="num">
												{p.workers_online}/{p.workers_total} online
												{p.workers_draining > 0 ? ` · ${p.workers_draining} draining` : ""}
											</span>
										),
									},
									{
										key: "capacity",
										label: "Active / Capacity",
										nowrap: true,
										render: (p) => (
											<span className="num">
												{p.active_runs} / {p.total_capacity} slots
											</span>
										),
									},
									{
										key: "queued",
										label: "Queued",
										nowrap: true,
										render: (p) => <span className="num">{p.queued_scans}</span>,
									},
								]}
							/>
						)}
						{fleet.workers.length > 0 && <div className="section-label">Scan workers</div>}
						{fleet.workers.length > 0 && (
							<Table<FleetWorker>
								rows={fleet.workers}
								rowKey={(w) => w.id}
								minWidth={720}
								columns={[
									{
										key: "name",
										label: "Worker",
										primary: true,
										render: (w) => (
											<>
												<span className="cell-main">{w.name}</span>
												<div className="cell-sub mono">{shortSHA(w.id, 8)}</div>
											</>
										),
									},
									{
										key: "pool",
										label: "Pool",
										render: (w) => <code>{w.pool}</code>,
									},
									{
										key: "region",
										label: "Region",
										render: (w) =>
											w.region ? <code>{w.region}</code> : <span className="muted">—</span>,
									},
									{
										key: "slots",
										label: "Slots",
										nowrap: true,
										render: (w) => (
											<span className="num">
												{w.active_runs} / {w.max_concurrency}
											</span>
										),
									},
									{
										key: "status",
										label: "Status",
										nowrap: true,
										render: (w) => <StatusTag status={w.status} />,
									},
									{
										key: "seen",
										label: "Seen",
										nowrap: true,
										render: (w) => <Time value={w.last_seen_at} />,
									},
									...(isAdmin
										? [
												{
													key: "actions",
													label: "Actions",
													align: "right" as const,
													render: (w: FleetWorker) =>
														w.status === "draining" || w.status === "disabled" ? (
															<Button
																size="sm"
																data-testid={`enable-worker-${w.id}`}
																disabled={workerAction.isPending}
																onClick={() => workerAction.mutate({ id: w.id, action: "enable" })}
															>
																Enable
															</Button>
														) : (
															<Button
																size="sm"
																data-testid={`drain-worker-${w.id}`}
																disabled={workerAction.isPending}
																onClick={() => workerAction.mutate({ id: w.id, action: "drain" })}
															>
																Drain
															</Button>
														),
												},
											]
										: []),
								]}
							/>
						)}
					</div>
				</Card>
			)}

			{tab === "queue" && (
				<Card
					title="Latest jobs"
					sub={
						total === totalAll
							? `${totalAll.toLocaleString()} rows`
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
								<div className="tab-strip" role="group" aria-label="Filter jobs by status">
									{(
										[
											{ id: "all", label: "All", count: totalAll },
											{ id: "active", label: "Active", count: activeJobs },
											{ id: "succeeded", label: "Succeeded", count: succeededCount },
											{ id: "failed", label: "Failed", count: failedCount },
										] as const
									).map((opt) => (
										<button
											key={opt.id}
											type="button"
											className="tab-btn"
											aria-pressed={statusFilter === opt.id}
											onClick={() => {
												setOffset(0);
												setStatusFilter(opt.id);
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
									placeholder="Filter job type, ID, or error…"
									aria-label="Filter jobs"
									value={jobSearch}
									onChange={(e) => {
										setOffset(0);
										setJobSearch(e.target.value);
									}}
								/>
								{jobTypes.length > 0 && (
									<select
										className="input"
										aria-label="Filter jobs by type"
										value={jobType}
										onChange={(e) => {
											setOffset(0);
											setJobType(e.target.value);
										}}
									>
										<option value="">All job types</option>
										{jobTypes.map((t) => (
											<option key={t} value={t}>
												{t}
											</option>
										))}
									</select>
								)}
								{anyFilter && (
									<Button
										size="sm"
										variant="ghost"
										onClick={() => {
											setOffset(0);
											setStatusFilter("all");
											setJobType("");
											setJobSearch("");
										}}
									>
										Reset
									</Button>
								)}
								{isAdmin && (
									<Button
										size="sm"
										data-testid="jobs-cleanup-button"
										disabled={cleanupQueue.isPending || succeededCount === 0}
										onClick={() => cleanupQueue.mutate()}
									>
										{cleanupQueue.isPending ? "Cleaning…" : "Clean completed"}
									</Button>
								)}
							</div>
						</div>
					)}
					{cleanupNotice && (
						<div className="pad">
							<Notice tone={cleanupNotice.tone}>{cleanupNotice.message}</Notice>
						</div>
					)}
					{totalAll === 0 && !anyFilter ? (
						<EmptyState
							title="No jobs yet"
							hint="Repository synchronization, parsing and scan orchestration jobs appear here."
						/>
					) : jobs.length === 0 ? (
						<EmptyState title="No jobs match the current filter" />
					) : (
						<Table<Job>
							rows={jobs}
							rowKey={(j) => j.id}
							minWidth={0}
							columns={[
								{
									key: "type",
									label: "Type",
									primary: true,
									render: (j) => (
										<>
											<code>{j.type}</code>
											<div className="cell-sub mono">{shortSHA(j.id, 12)}</div>
										</>
									),
								},
								{
									key: "status",
									label: "Status",
									nowrap: true,
									render: (j) => <StatusTag status={j.status} />,
								},
								{
									key: "attempts",
									label: "Attempts",
									nowrap: true,
									render: (j) => (
										<span className="num">
											{j.attempts}/{j.max_attempts}
										</span>
									),
								},
								{
									key: "created",
									label: "Created",
									nowrap: true,
									render: (j) => <Time value={j.created_at} />,
								},
								{
									key: "finished",
									label: "Finished",
									nowrap: true,
									render: (j) => <Time value={j.completed_at} />,
								},
								{
									key: "error",
									label: "Error",
									render: (j) =>
										j.error ? (
											<span className="errtext">{j.error}</span>
										) : (
											<span className="muted">—</span>
										),
								},
							]}
						/>
					)}
				</Card>
			)}
		</>
	);
}
