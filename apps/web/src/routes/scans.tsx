import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { fileSize, shortSHA } from "../lib/format";
import { Button, EmptyState, Loading, PageHeader, Panel, StatusTag, Time } from "../components/ui";
import { ScanEvidencePanel } from "../components/findings";

type Scans = ResponseOf<"/scan-requests", "get">;
type ScanDetail = ResponseOf<"/scan-requests/{id}", "get">;
type Projects = ResponseOf<"/projects", "get">;
type Workers = ResponseOf<"/scan-workers", "get">;

const ACTIVE = new Set(["queued", "running", "cancelling"]);

function str(value: unknown, fallback = "unknown") {
	return typeof value === "string" && value ? value : fallback;
}

function WorkerStrip() {
	const { data } = useQuery({ queryKey: ["scan-workers"], queryFn: () => api.get<Workers>("/scan-workers"), refetchInterval: 15000 });
	const workers = (data?.workers ?? []).filter((w) => w.status !== "disabled");
	const online = workers.filter((w) => w.status === "online").length;
	if (!data) return null;
	if (workers.length === 0) {
		return <div className="notice" data-tone="warn"><b>No scan worker is registered.</b> Queued scans stay queued until a worker with the dependency-vulnerabilities capability claims them. Register one with the API and run <code className="mono">torq-scan-worker</code>.</div>;
	}
	return <div className="notice" data-tone={online > 0 ? "ok" : "warn"}><b>{online} of {workers.length} worker{workers.length === 1 ? "" : "s"} online.</b> {online === 0 ? "Queued scans wait for a worker heartbeat." : "Workers are single-slot and claim the highest-priority queued scan."} Isolation depends on each worker backend; the control plane does not verify it.</div>;
}

export function ScansPage() {
	const { data, isLoading } = useQuery({
		queryKey: ["scans"],
		queryFn: () => api.get<Scans>("/scan-requests?limit=200"),
		refetchInterval: (q) => (q.state.data?.scan_requests.some((s) => ACTIVE.has(s.status)) ? 4000 : 15000),
	});
	const projects = useQuery({ queryKey: ["projects"], queryFn: () => api.get<Projects>("/projects") });
	if (isLoading) return <Loading><div className="h-64" /></Loading>;
	const scans = data?.scan_requests ?? [];
	const names = new Map((projects.data?.projects ?? []).map((p) => [p.id, p.repo_full_name]));
	const count = (status: string) => scans.filter((s) => s.status === status).length;
	return (
		<div className="stack">
			<PageHeader title="Scans" sub="Dependency vulnerability scans run by isolated workers against immutable repository snapshots." actions={<Link to="/projects"><Button variant="primary">Choose project</Button></Link>} />
			<WorkerStrip />
			<div className="count-rail rail-5" aria-label="Scan summary">
				<div className="count-cell"><span>queued</span><strong>{count("queued")}</strong></div>
				<div className="count-cell"><span>running</span><strong>{count("running") + count("cancelling")}</strong></div>
				<div className="count-cell"><span>succeeded</span><strong>{count("succeeded")}</strong></div>
				<div className="count-cell" data-alert={count("failed") > 0}><span>failed</span><strong>{count("failed")}</strong></div>
				<div className="count-cell"><span>cancelled</span><strong>{count("cancelled")}</strong></div>
			</div>
			<Panel title="Scan requests" sub={`${scans.length} most recent`}>
				{scans.length === 0 ? (
					<EmptyState title="No scans yet" hint="Open a project with detected manifests or lockfiles and start a dependency scan. Nothing is scanned automatically." action={<Link to="/projects"><Button variant="primary">Open projects</Button></Link>} />
				) : (
					<div className="tablewrap">
						<table>
							<thead><tr><th>Status</th><th>Project</th><th>Commit</th><th>Engine</th><th>Requested</th><th>Updated</th></tr></thead>
							<tbody>
								{scans.map((s) => (
									<tr key={s.id}>
										<td><StatusTag status={s.status} /></td>
										<td><Link className="repolink" to={`/scans/${s.id}`}>{names.get(s.project_id) ?? shortSHA(s.project_id, 8)}</Link><div className="cellnote mono">{shortSHA(s.id, 8)}</div></td>
										<td className="mono">{shortSHA(str(s.target.reference), 10)}</td>
										<td className="mono">{str(s.engine.name)} {str(s.engine.version)}</td>
										<td><Time value={s.created_at} /></td>
										<td><Time value={s.updated_at} /></td>
									</tr>
								))}
							</tbody>
						</table>
					</div>
				)}
			</Panel>
		</div>
	);
}

export function ScanDetailPage() {
	const id = useParams().id ?? "";
	const { user } = useAuth();
	const qc = useQueryClient();
	const query = useQuery({
		queryKey: ["scan", id],
		queryFn: () => api.get<ScanDetail>(`/scan-requests/${id}`),
		refetchInterval: (q) => (q.state.data && ACTIVE.has(q.state.data.scan_request.status) ? 3000 : false),
	});
	const projects = useQuery({ queryKey: ["projects"], queryFn: () => api.get<Projects>("/projects") });
	const cancel = useMutation({
		mutationFn: () => api.post(`/scan-requests/${id}/cancel`, { reason: "cancelled by operator from the scan page" }),
		onSuccess: () => { void qc.invalidateQueries({ queryKey: ["scan", id] }); void qc.invalidateQueries({ queryKey: ["scans"] }); },
	});
	if (query.isLoading) return <Loading><div className="h-64" /></Loading>;
	if (query.isError || !query.data) {
		const notFound = query.error instanceof APIError && query.error.status === 404;
		return <div className="stack"><PageHeader title="Scan" /><Panel><EmptyState title={notFound ? "Scan not found" : "Scan unavailable"} hint={notFound ? "It does not exist in this organization." : "The control plane could not load this scan."} action={<Link to="/scans"><Button>Back to scans</Button></Link>} /></Panel></div>;
	}
	const { scan_request: scan, artifacts, runs } = query.data;
	const project = projects.data?.projects.find((p) => p.id === scan.project_id);
	const active = ACTIVE.has(scan.status);
	const iso = scan.isolation as Record<string, unknown>;
	const egress = Array.isArray(iso.allowed_egress) ? (iso.allowed_egress as string[]).join(", ") : "none";
	const lastRun = runs[runs.length - 1];
	return (
		<div className="stack">
			<PageHeader
				title={`Scan ${shortSHA(scan.id, 8)}`}
				sub={<span>{project ? <Link className="repolink" to={`/projects/${project.id}`}>{project.repo_full_name}</Link> : "unknown project"} · <StatusTag status={scan.status} /></span>}
				actions={user?.role === "admin" && active ? <Button variant="danger" disabled={cancel.isPending || scan.status === "cancelling"} onClick={() => { if (window.confirm("Cancel this scan?")) cancel.mutate(); }}>{scan.status === "cancelling" ? "Cancelling" : "Cancel scan"}</Button> : undefined}
			/>
			{cancel.isError && <div className="notice" data-tone="err">{(cancel.error as Error).message}</div>}
			{scan.status === "failed" && (
				<Panel title="Failure" sub="reported by the worker or the lease supervisor">
					<div className="pad stack-sm">
						{lastRun && lastRun.errors.length > 0
							? lastRun.errors.map((e) => <div key={e.code}><code className="mono">{e.code}</code>{e.retryable ? " · retryable" : " · not retryable"}<div className="errtext">{e.message}</div></div>)
							: <div className="errtext">{lastRun?.cancellation_reason || "The run ended without a structured worker error (for example its lease expired)."}</div>}
					</div>
				</Panel>
			)}
			{scan.status === "cancelled" && <div className="notice" data-tone="warn"><b>Cancelled.</b> {scan.cancellation_reason || "No reason recorded."} Cancelled scans persist no findings.</div>}
			{scan.status === "queued" && <div className="notice" data-tone="warn">Waiting for a worker to claim this scan.</div>}
			<div className="grid2">
				<Panel title="Request" sub={str(scan.scan_type)}>
					<div className="pad kv">
						<span>Commit</span><code title={str(scan.target.reference)}>{shortSHA(str(scan.target.reference), 16)}</code>
						<span>Snapshot</span><code>{str(scan.target.snapshot_id)}</code>
						<span>Engine</span><code>{str(scan.engine.name)} {str(scan.engine.version)}</code>
						<span>Config digest</span><code title={str(scan.engine.config_sha256)}>{shortSHA(str(scan.engine.config_sha256), 16)}</code>
						<span>Input digest</span><code title={scan.input_digest}>{shortSHA(scan.input_digest, 16)}</code>
						<span>Timeout</span><b>{scan.timeout_seconds} s</b>
						<span>Requested</span><b><Time value={scan.created_at} /></b>
						<span>Updated</span><b><Time value={scan.updated_at} /></b>
					</div>
				</Panel>
				<Panel title="Requested isolation policy" sub="contract, not proof">
					<div className="pad kv">
						<span>Network</span><b>{str(iso.network_policy)}</b>
						<span>Egress</span><code>{egress}</code>
						<span>Credentials</span><b>{str(iso.credential_mode)}</b>
						<span>Memory</span><b>{String(iso.max_memory_mib ?? "unknown")} MiB</b>
						<span>Processes</span><b>{String(iso.max_pids ?? "unknown")}</b>
						<span>Output cap</span><b>{fileSize(typeof iso.max_output_bytes === "number" ? iso.max_output_bytes : null)}</b>
					</div>
					<p className="pad note muted">This is the policy requested for the run. Enforcement is the worker backend&apos;s job (<code className="mono">development</code> enforces none of it; <code className="mono">bubblewrap</code> enforces it on supported Linux hosts). The execution log artifact records which backend actually ran.</p>
				</Panel>
			</div>
			<Panel title="Attempts" sub={`${runs.length} recorded`}>
				{runs.length === 0 ? <EmptyState title="No attempt yet" hint="A run is recorded when a worker claims this request." /> : (
					<div className="tablewrap"><table>
						<thead><tr><th>Attempt</th><th>Status</th><th>Started</th><th>Finished</th><th>Result</th></tr></thead>
						<tbody>{runs.map((r) => (
							<tr key={r.id}>
								<td className="mono">#{r.attempt}</td>
								<td><StatusTag status={r.status} /></td>
								<td><Time value={r.started_at} /></td>
								<td><Time value={r.finished_at} /></td>
								<td>{r.summary ? `${r.summary.package_count} packages, ${r.summary.finding_count} findings` : <span className="muted">no result envelope</span>}{r.errors.length > 0 && <div className="cellnote">{r.errors.map((e) => e.code).join(", ")}</div>}</td>
							</tr>
						))}</tbody>
					</table></div>
				)}
			</Panel>
			<Panel title="Artifacts" sub="immutable, digest-verified evidence">
				{artifacts.length === 0 ? <EmptyState title="No artifacts yet" hint="Input and output artifacts appear as the worker uploads them." /> : (
					<div className="tablewrap"><table>
						<thead><tr><th>Kind</th><th>Size</th><th>SHA-256</th><th>Schema</th><th>Storage</th><th><span className="sr-only">Download</span></th></tr></thead>
						<tbody>{artifacts.map((a) => (
							<tr key={a.id}>
								<td>{a.kind}</td><td>{fileSize(a.size_bytes)}</td>
								<td className="mono" title={a.sha256}>{shortSHA(a.sha256, 16)}</td>
								<td className="mono">{a.schema || a.media_type}</td><td>{a.storage}</td>
								<td>{a.storage === "control-plane" ? <a className="btn" href={`/api/v1/scan-requests/${scan.id}/artifacts/${a.id}/content`} download>Download</a> : <span className="muted">unavailable</span>}</td>
							</tr>
						))}</tbody>
					</table></div>
				)}
				<p className="pad note muted">Downloads are re-verified against the recorded size and SHA-256 before the first byte is sent, and the digest is returned in the X-TORQ-Artifact-SHA256 header.</p>
			</Panel>
			{scan.status === "succeeded" && <ScanEvidencePanel scanId={scan.id} />}
		</div>
	);
}
