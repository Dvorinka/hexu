import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, type ResponseOf } from "../lib/api";
import { Loading, PageHeader, Panel, StatusTag } from "../components/ui";

type Overview = ResponseOf<"/overview", "get">;
type Connections = ResponseOf<"/connections", "get">;
type Jobs = ResponseOf<"/jobs", "get">;

export function OverviewPage() {
	const overview = useQuery({ queryKey: ["overview"], queryFn: () => api.get<Overview>("/overview"), refetchInterval: 15000 });
	const connections = useQuery({ queryKey: ["connections"], queryFn: () => api.get<Connections>("/connections") });
	const jobs = useQuery({ queryKey: ["jobs"], queryFn: () => api.get<Jobs>("/jobs?limit=8"), refetchInterval: 5000 });
	if (overview.isLoading) return <Loading><div className="h-64" /></Loading>;
	const o = overview.data?.overview ?? {};
	const cards = [
		["Projects", o.projects ?? 0, "/projects"],
		["Connections", o.connections ?? 0, "/integrations"],
		["Queued jobs", o.jobs_queued ?? 0, "/jobs"],
		["Running", o.jobs_running ?? 0, "/jobs"],
		["Failed jobs", o.jobs_failed ?? 0, "/jobs"],
		["Webhook failures 24h", o.webhook_failed_24h ?? 0, "/integrations"],
	] as const;
	return (
		<div className="stack">
			<PageHeader title="Overview" sub="Live control-plane state. No scanner or intelligence results are fabricated before those subsystems exist." />
			<div className="kpis">{cards.map(([label, value, to]) => <Link key={label} to={to} className="kpi"><span>{label}</span><b>{value}</b></Link>)}</div>
			<div className="grid2">
				<Panel title="Provider connections" sub={`${connections.data?.connections.length ?? 0} configured`}>
					<div className="rows">{(connections.data?.connections ?? []).map((c) => <div className="row" key={c.id}><span><b>{c.provider}</b> {c.account_login || "installation pending"}</span><StatusTag status={c.status} /></div>)}
						{(connections.data?.connections.length ?? 0) === 0 && <div className="row muted">No provider is connected yet.</div>}
					</div>
				</Panel>
				<Panel title="Recent background jobs" sub="database-backed queue">
					<div className="rows">{(jobs.data?.jobs ?? []).map((j) => <Link className="row" to="/jobs" key={j.id}><span className="mono">{j.type}</span><StatusTag status={j.status} /></Link>)}
						{(jobs.data?.jobs.length ?? 0) === 0 && <div className="row muted">No jobs have run yet.</div>}
					</div>
				</Panel>
			</div>
		</div>
	);
}
