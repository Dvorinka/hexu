import { useQuery } from "@tanstack/react-query";
import { api, type ResponseOf } from "../lib/api";
import {
	Card,
	EmptyState,
	PageHeader,
	PageLoading,
	Stat,
	Stats,
	StatusTag,
	Table,
	Time,
} from "../components/ui";

type Jobs = ResponseOf<"/jobs", "get">;
type Job = Jobs["jobs"][number];

export function JobsPage() {
	const { data, isLoading } = useQuery({
		queryKey: ["jobs"],
		queryFn: () => api.get<Jobs>("/jobs?limit=100"),
		refetchInterval: 4000,
	});
	if (isLoading) return <PageLoading />;
	const jobs = data?.jobs ?? [];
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
