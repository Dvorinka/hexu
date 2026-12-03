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
	const queued = o.jobs_queued ?? 0;
	const running = o.jobs_running ?? 0;
	const failed = o.jobs_failed ?? 0;
	const webhookFailures = o.webhook_failed_24h ?? 0;
	const connectionErrors = o.connections_error ?? 0;
	const activeWork = queued + running;
	const attention = failed + webhookFailures + connectionErrors;
	const jobTotal = queued + running + failed;
	const queuedDeg = jobTotal ? (queued / jobTotal) * 360 : 0;
	const runningDeg = jobTotal ? (running / jobTotal) * 360 : 0;
	const rotorBackground = jobTotal
		? `conic-gradient(var(--current) 0 ${queuedDeg}deg, var(--torque) ${queuedDeg}deg ${queuedDeg + runningDeg}deg, var(--fault) ${queuedDeg + runningDeg}deg 360deg)`
		: "conic-gradient(var(--seam) 0 360deg)";
	const counts = [
		["Projects", o.projects ?? 0, "/projects", false],
		["Connections", o.connections ?? 0, "/integrations", false],
		["Queued", queued, "/jobs", false],
		["Running", running, "/jobs", false],
		["Failed jobs", failed, "/jobs", failed > 0],
		["Webhook faults", webhookFailures, "/integrations", webhookFailures > 0],
	] as const;
	return (
		<div className="stack">
			<PageHeader title="Overview" sub="Live control-plane state. No scanner or intelligence results are fabricated before those subsystems exist." />
			<section className="command-deck" aria-label="Control-plane posture">
				<div className="command-copy">
					<span className="deck-kicker">Control plane</span>
					<h2>Dependency intelligence, held to evidence.</h2>
					<p>TORQ is connecting real provider state and building the inventory chain first. Vulnerability, intelligence and remediation surfaces stay empty until verified data exists.</p>
				</div>
				<div className="rotor-wrap" aria-label={`${activeWork} active jobs`}>
					<div className="rotor-shell" style={{ background: rotorBackground }}>
						<div className="rotor-core"><div><strong>{activeWork}</strong><span>active jobs</span></div></div>
					</div>
					<div className="rotor-legend" aria-label="Job mix">
						<span><i className="tone-current" />queued</span>
						<span><i className="tone-torque" />running</span>
						<span><i className="tone-fault" />failed</span>
					</div>
				</div>
				<div className="readouts" aria-label="Attention readouts">
					<div className="readout" data-alert={attention > 0}><span>attention</span><strong>{attention}</strong></div>
					<div className="readout" data-alert={connectionErrors > 0}><span>connection errors</span><strong>{connectionErrors}</strong></div>
					<div className="readout"><span>projects tracked</span><strong>{o.projects ?? 0}</strong></div>
				</div>
			</section>
			<div className="count-rail">{counts.map(([label, value, to, alert]) => <Link key={label} to={to} className="count-cell" data-alert={alert}><span>{label}</span><strong>{value}</strong></Link>)}</div>
			<div className="overview-grid">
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
