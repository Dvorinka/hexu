import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, type ResponseOf } from "../lib/api";
import { shortSHA } from "../lib/format";
import {
	Card,
	PageHeader,
	PageLoading,
	Stat,
	Stats,
	StatusTag,
	Tag,
	Time,
	type Tone,
} from "../components/ui";

type Overview = ResponseOf<"/overview", "get">;
type Connections = ResponseOf<"/connections", "get">;
type Jobs = ResponseOf<"/jobs", "get">;
type Scans = ResponseOf<"/scan-requests", "get">;
type Projects = ResponseOf<"/projects", "get">;

/** Capability ledger. Every state here must match docs/development/execution-state.json. */
const LEDGER: { name: string; detail: string; state: string; tone?: Tone }[] = [
	{
		name: "Provider state",
		detail: "GitHub App installations, signature-verified webhooks, repository sync.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Repository inventory",
		detail: "Immutable tree snapshots and digest-verified manifest blobs.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Dependency parsing",
		detail: "Package URL identities for npm, Go, Python and Cargo manifests.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Isolated scanning",
		detail:
			"OSV-Scanner 2.3.1 worker. Bubblewrap isolation is opt-in; the default backend enforces none.",
		state: "partial",
		tone: "warn",
	},
	{
		name: "Findings",
		detail: "Persisted per scan with provenance, scan-to-scan diff and artifact download.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Vulnerability intelligence",
		detail: "OSV, GHSA, NVD, KEV and EPSS mirrors with license-aware storage.",
		state: "planned",
	},
	{
		name: "Controlled remediation",
		detail: "Approval-gated Renovate orchestration.",
		state: "planned",
	},
];

export function OverviewPage() {
	const overview = useQuery({
		queryKey: ["overview"],
		queryFn: () => api.get<Overview>("/overview"),
		refetchInterval: 15000,
	});
	const connections = useQuery({
		queryKey: ["connections"],
		queryFn: () => api.get<Connections>("/connections"),
	});
	const jobs = useQuery({
		queryKey: ["jobs", "recent"],
		queryFn: () => api.get<Jobs>("/jobs?limit=6"),
		refetchInterval: 5000,
	});
	const scans = useQuery({
		queryKey: ["scans", "recent"],
		queryFn: () => api.get<Scans>("/scan-requests?limit=6"),
		refetchInterval: 10000,
	});
	const projects = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
	});
	if (overview.isLoading) return <PageLoading />;
	const o = overview.data?.overview ?? {};
	const queued = o.jobs_queued ?? 0;
	const running = o.jobs_running ?? 0;
	const failed = o.jobs_failed ?? 0;
	const webhookFailures = o.webhook_failed_24h ?? 0;
	const connectionErrors = o.connections_error ?? 0;
	const names = new Map((projects.data?.projects ?? []).map((p) => [p.id, p.repo_full_name]));
	const conns = connections.data?.connections ?? [];
	const jobRows = jobs.data?.jobs ?? [];
	const scanRows = scans.data?.scan_requests ?? [];
	return (
		<>
			<PageHeader
				title="Overview"
				desc="Live control-plane state. Capabilities without evidence are labelled as such, never filled in."
			/>
			<Stats label="Operations summary">
				<Stat label="Projects" value={o.projects ?? 0} to="/projects" />
				<Stat
					label="Connections"
					value={o.connections ?? 0}
					hint={connectionErrors > 0 ? `${connectionErrors} in error` : undefined}
					tone={connectionErrors > 0 ? "err" : undefined}
					to="/integrations"
				/>
				<Stat
					label="Active jobs"
					value={queued + running}
					hint={`${queued} queued · ${running} running`}
					tone={running > 0 ? "live" : undefined}
					to="/jobs"
				/>
				<Stat label="Failed jobs" value={failed} tone={failed > 0 ? "err" : undefined} to="/jobs" />
				<Stat
					label="Webhook faults"
					value={webhookFailures}
					hint="last 24 hours"
					tone={webhookFailures > 0 ? "err" : undefined}
					to="/integrations"
				/>
			</Stats>
			<div className="grid-main">
				<Card title="Capability ledger" sub="What this build can prove today">
					<div>
						{LEDGER.map((row, i) => (
							<div className="capability" key={row.name}>
								<span className="capability-index">{String(i + 1).padStart(2, "0")}</span>
								<div>
									<b>{row.name}</b>
									<span>{row.detail}</span>
								</div>
								<Tag tone={row.tone ?? "outline"}>{row.state}</Tag>
							</div>
						))}
					</div>
				</Card>
				<div className="stack-sm">
					<Card
						title="Recent scans"
						actions={
							<Link className="link text-[13px]" to="/scans">
								All scans
							</Link>
						}
					>
						<ul className="list">
							{scanRows.map((s) => (
								<li key={s.id}>
									<Link className="list-row" to={`/scans/${s.id}`}>
										<div className="list-main">
											<div className="list-title">
												{names.get(s.project_id) ?? shortSHA(s.project_id, 8)}
											</div>
											<div className="list-sub mono">
												{shortSHA(
													typeof s.target.reference === "string" ? s.target.reference : "",
													10,
												)}
											</div>
										</div>
										<div className="list-end">
											<Time value={s.updated_at} />
											<StatusTag status={s.status} />
										</div>
									</Link>
								</li>
							))}
						</ul>
						{scanRows.length === 0 && (
							<div className="list-empty">No scans yet. Start one from a project page.</div>
						)}
					</Card>
					<Card
						title="Provider connections"
						actions={
							<Link className="link text-[13px]" to="/integrations">
								Manage
							</Link>
						}
					>
						<ul className="list">
							{conns.map((c) => (
								<li className="list-row" key={c.id}>
									<div className="list-main">
										<div className="list-title">{c.account_login || "Installation pending"}</div>
										<div className="list-sub">{c.provider}</div>
									</div>
									<div className="list-end">
										<StatusTag status={c.status} />
									</div>
								</li>
							))}
						</ul>
						{conns.length === 0 && <div className="list-empty">No provider is connected yet.</div>}
					</Card>
					<Card
						title="Recent jobs"
						actions={
							<Link className="link text-[13px]" to="/jobs">
								Queue
							</Link>
						}
					>
						<ul className="list">
							{jobRows.map((j) => (
								<li className="list-row" key={j.id}>
									<div className="list-main">
										<div className="list-title mono">{j.type}</div>
									</div>
									<div className="list-end">
										<Time value={j.created_at} />
										<StatusTag status={j.status} />
									</div>
								</li>
							))}
						</ul>
						{jobRows.length === 0 && <div className="list-empty">No jobs have run yet.</div>}
					</Card>
				</div>
			</div>
		</>
	);
}
