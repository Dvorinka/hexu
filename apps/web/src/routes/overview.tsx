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
type IntelSources = ResponseOf<"/intelligence/sources", "get">;

/** Capability ledger. Every state here matches docs/development/execution-state.json. */
const LEDGER: { name: string; detail: string; state: string; tone?: Tone }[] = [
	{
		name: "Provider state",
		detail:
			"GitHub App installations, signature-verified webhooks, repository sync and commit-scoped push targets.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Repository inventory",
		detail: "Immutable tree snapshots, digest-verified manifest blobs and snapshot comparison.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Dependency parsing & index",
		detail:
			"Package URL identities for npm, Go, Python and Cargo plus cross-repository blast radius.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Hardened isolated scanning",
		detail:
			"Default Linux bubblewrap sandbox (seccomp, zero capabilities, bounded tmpfs, cgroup CPU/RAM/PIDs) with digest-verified control-plane and S3-compatible object-store artifacts for OSV-Scanner 2.3.1, Grype 0.122.1, Trivy 0.76.2 (dependency, manifest/full-repository secret, and confirmed/arbitrary-IaC misconfiguration scans), and Syft 1.57.2.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Findings, VEX & reports",
		detail:
			"Persisted scan findings, independent range verification, bulk risk-acceptance workflows, remediation plans with verification scans, OpenVEX 0.2.0 export, compliance JSON/CSV/portfolio bundles, and recurring/push scans.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "SBOM import, export & generation",
		detail:
			"Syft 1.57.2 generation, external CycloneDX 1.4-1.7 & SPDX 2.2-2.3 import, deterministic CycloneDX 1.6 & SPDX 2.3 export, SBOM catalog and cross-scan comparison.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Vulnerability intelligence",
		detail:
			"Customer-local CISA KEV, FIRST EPSS, OSV, GHSA, NVD, RustSec, Go Vulnerability DB, OpenSSF Malicious Packages, and opt-in community feeds with exact/alias matching, original evidence links, and user-tunable scoring policies.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Notifications & MCP server",
		detail:
			"Signed webhook/Slack rules with at-least-once delivery and official hexu-mcp server (34 read-only tools by default + opt-in scoped agent proposal actions).",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Controlled remediation",
		detail:
			"Two-phase hexu.update.v1 approval plane, policy sanitizer (automerge: false), grouping policies, recurring update schedules, short-lived GitHub credential broker, and isolated hexu-update-worker runtime with opt-in hardened Renovate container.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Organization & team ACLs",
		detail:
			"Organization member roles (owner/admin/member), teams, and repository-level read/triage/maintain permission grants enforced across REST routes and portfolio rollups.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Observability & telemetry",
		detail:
			"OpenTelemetry OTLP/HTTP trace export (http/protobuf and http/json), W3C traceparent context propagation, Prometheus /metrics with live PostgreSQL gauges, and secret-free runtime status.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "Isolated remediation agents",
		detail:
			"Two-phase hexu.agent.v1 propose -> human digest approval -> apply workflow with command, claude-code, and codex adapters, mode-0700 isolated workspaces, task-scoped brokered PR credentials, and /agents console.",
		state: "implemented",
		tone: "ok",
	},
	{
		name: "HA fleet & multi-worker scheduling",
		detail:
			"Lease-fenced control-plane scheduler leadership, multi-slot pool-aware fair worker scheduling, online drain/enable operator controls, and per-pool Prometheus metrics.",
		state: "implemented",
		tone: "ok",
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
	const intelSources = useQuery({
		queryKey: ["intelligence-sources"],
		queryFn: () => api.get<IntelSources>("/intelligence/sources"),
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
	const sources = intelSources.data?.sources ?? [];
	const syncedSources = sources.filter((s) => s.status === "succeeded").length;
	const activeScans = scanRows.filter((s) =>
		["queued", "running", "cancelling"].includes(s.status),
	).length;
	const pipeline = [
		{
			idx: "01",
			title: "Connect",
			count: String(o.connections ?? 0),
			desc: "GitHub App & webhooks",
			to: "/integrations",
		},
		{
			idx: "02",
			title: "Inventory",
			count: String(o.projects ?? 0),
			desc: "Trees, manifests & index",
			to: "/projects",
		},
		{
			idx: "03",
			title: "Scan",
			count: activeScans > 0 ? `${activeScans} active` : String(scanRows.length),
			desc: "Bubblewrap OSV & Syft",
			to: "/scans",
		},
		{
			idx: "04",
			title: "Correlate",
			count: `${syncedSources}/${sources.length}`,
			desc: "KEV, EPSS, OSV, GHSA & NVD",
			to: "/intelligence",
		},
		{
			idx: "05",
			title: "Govern",
			count: "VEX & reports",
			desc: "Assessments, exports & alerts",
			to: "/vulnerabilities",
		},
	];
	return (
		<>
			<PageHeader
				title="Overview"
				desc="Live control-plane state. Capabilities without evidence are labelled as such, never filled in."
			/>
			<div className="pipeline" role="group" aria-label="Evidence pipeline">
				{pipeline.map((step) => (
					<Link className="pipeline-step" key={step.idx} to={step.to}>
						<div className="pipeline-head">
							<span className="pipeline-idx">{step.idx}</span>
							<span className="pipeline-count">{step.count}</span>
						</div>
						<div className="pipeline-title">{step.title}</div>
						<div className="pipeline-desc">{step.desc}</div>
					</Link>
				))}
			</div>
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
