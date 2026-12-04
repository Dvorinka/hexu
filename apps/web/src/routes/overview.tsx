import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, type ResponseOf } from "../lib/api";
import { Loading, PageHeader, Panel, StatusTag } from "../components/ui";

type Overview = ResponseOf<"/overview", "get">;
type Connections = ResponseOf<"/connections", "get">;
type Jobs = ResponseOf<"/jobs", "get">;

const PIPELINE = [
	["Provider state", "implemented", "GitHub installation and webhook evidence"],
	["Repository inventory", "implemented", "immutable tree snapshots and dependency files"],
	["Dependency parsing", "implemented", "Package URL-backed npm, Go, Python and Cargo rows"],
	["Isolated scanning", "contracted", "worker envelope defined; execution absent"],
	["Vulnerability intelligence", "planned", "source mirrors and deterministic matching pending"],
	["Controlled remediation", "planned", "approval-gated update orchestration pending"],
] as const;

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
			<PageHeader title="Overview" sub="Verified control-plane state. Scanner and intelligence surfaces remain explicit until their evidence exists." />
			<section className="system-board" aria-label="Dependency evidence pipeline">
				<div className="board-copy">
					<span className="board-kicker">Evidence pipeline</span>
					<h2>Inventory first. Findings only when an engine proves them.</h2>
					<p>TORQ is building the supply-chain record in order: provider state, immutable inventory, normalized dependencies, isolated scanning, intelligence, then controlled remediation.</p>
				</div>
				<div className="pipeline" aria-label="Implementation state">
					{PIPELINE.map(([name, state, detail], index) => (
						<div className="pipeline-step" data-state={state} key={name}>
							<i>{index + 1}</i>
							<div><b>{name}</b><span>{detail}</span></div>
							<em>{state}</em>
						</div>
					))}
				</div>
				<div className="board-metrics" aria-label="Operations summary">
					<div data-alert={attention > 0}><span>attention</span><strong>{attention}</strong></div>
					<div><span>active jobs</span><strong>{activeWork}</strong></div>
					<div data-alert={connectionErrors > 0}><span>connection errors</span><strong>{connectionErrors}</strong></div>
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
