import { useQuery } from "@tanstack/react-query";
import { api, type ResponseOf } from "../lib/api";
import {
	Card,
	EmptyState,
	KV,
	PageHeader,
	PageLoading,
	Stat,
	Stats,
	StatusTag,
	Table,
	Tag,
	Time,
} from "../components/ui";

type Jobs = ResponseOf<"/jobs", "get">;
type Job = Jobs["jobs"][number];
type ObservabilityResponse = ResponseOf<"/observability/status", "get">;

export function JobsPage() {
	const { data, isLoading } = useQuery({
		queryKey: ["jobs"],
		queryFn: () => api.get<Jobs>("/jobs?limit=100"),
		refetchInterval: 4000,
	});
	const obsQuery = useQuery({
		queryKey: ["observability-status"],
		queryFn: () => api.get<ObservabilityResponse>("/observability/status"),
		refetchInterval: 10000,
	});
	if (isLoading) return <PageLoading />;
	const jobs = data?.jobs ?? [];
	const obs = obsQuery.data?.observability;
	const count = (status: string) => jobs.filter((j) => j.status === status).length;
	return (
		<>
			<PageHeader
				title="Jobs"
				desc="PostgreSQL-backed control-plane queue. Claims use SKIP LOCKED; failures retry with bounded attempts. Metrics reflect the latest 100 rows."
			/>
			<Stats label="Queue summary">
				<Stat
					label="Queued"
					value={count("queued")}
					tone={count("queued") > 0 ? "live" : undefined}
				/>
				<Stat
					label="Running"
					value={count("running")}
					tone={count("running") > 0 ? "live" : undefined}
				/>
				<Stat
					label="Failed"
					value={count("failed")}
					tone={count("failed") > 0 ? "err" : undefined}
				/>
				<Stat label="Succeeded" value={count("succeeded")} />
			</Stats>

			{obs && (
				<Card
					title="Telemetry & runtime metrics"
					sub={`Service ${obs.service_name} · Prometheus /metrics`}
					testId="observability-card"
					actions={
						<Tag tone={obs.otlp_enabled ? (obs.export_errors > 0 ? "warn" : "ok") : "outline"}>
							{obs.otlp_enabled ? "OTLP enabled" : "OTLP disabled"}
						</Tag>
					}
				>
					<div className="pad grid-2">
						<KV
							rows={[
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

			<Card title="Latest jobs" sub={`${jobs.length} rows`}>
				{jobs.length === 0 ? (
					<EmptyState
						title="No jobs yet"
						hint="Repository synchronization, parsing and scan orchestration jobs appear here."
					/>
				) : (
					<Table<Job>
						rows={jobs}
						rowKey={(j) => j.id}
						minWidth={760}
						columns={[
							{
								key: "type",
								label: "Type",
								primary: true,
								render: (j) => (
									<>
										<code>{j.type}</code>
										<div className="cell-sub mono">{j.id}</div>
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
		</>
	);
}
