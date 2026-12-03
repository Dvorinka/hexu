import { useQuery } from "@tanstack/react-query";
import { api, type ResponseOf } from "../lib/api";
import { Loading, PageHeader, Panel, StatusTag, Time } from "../components/ui";

type Jobs = ResponseOf<"/jobs", "get">;

export function JobsPage() {
	const { data, isLoading } = useQuery({ queryKey: ["jobs"], queryFn: () => api.get<Jobs>("/jobs?limit=100"), refetchInterval: 4000 });
	if (isLoading) return <Loading><div className="h-64" /></Loading>;
	const jobs = data?.jobs ?? [];
	return (
		<div className="stack">
			<PageHeader title="Jobs" sub="PostgreSQL-backed control-plane queue. Claims use SKIP LOCKED; failures retry with bounded attempts." />
			<Panel><table><thead><tr><th>Type</th><th>Status</th><th>Attempts</th><th>Created</th><th>Finished</th><th>Error</th></tr></thead><tbody>
				{jobs.map((j) => <tr key={j.id}><td className="mono">{j.type}</td><td><StatusTag status={j.status} /></td><td>{j.attempts}/{j.max_attempts}</td><td><Time value={j.created_at} /></td><td><Time value={j.completed_at} /></td><td className="errtext">{j.error}</td></tr>)}
				{jobs.length === 0 && <tr><td colSpan={6} className="muted">No jobs yet.</td></tr>}
			</tbody></table></Panel>
		</div>
	);
}
