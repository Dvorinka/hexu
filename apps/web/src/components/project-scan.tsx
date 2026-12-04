import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { shortSHA } from "../lib/format";
import { Button, Panel, StatusTag, Time } from "./ui";

type ProjectFindings = ResponseOf<"/projects/{id}/findings", "get">;
type Scans = ResponseOf<"/scan-requests", "get">;

/** Latest scan evidence and the single honest scan action for a project. */
export function ProjectScanPanel({ projectId, snapshotReady }: { projectId: string; snapshotReady: boolean }) {
	const { user } = useAuth();
	const nav = useNavigate();
	const qc = useQueryClient();
	const findings = useQuery({ queryKey: ["project-findings", projectId, 0, "summary"], queryFn: () => api.get<ProjectFindings>(`/projects/${projectId}/findings?limit=1`) });
	const scans = useQuery({ queryKey: ["scans"], queryFn: () => api.get<Scans>("/scan-requests?limit=200"), refetchInterval: 8000 });
	const active = scans.data?.scan_requests.find((s) => s.project_id === projectId && ["queued", "running", "cancelling"].includes(s.status));
	const start = useMutation({
		mutationFn: () => api.post<ResponseOf<"/projects/{id}/scans", "post">>(`/projects/${projectId}/scans`),
		onSuccess: (res) => { void qc.invalidateQueries({ queryKey: ["scans"] }); nav(`/scans/${res.scan_request.id}`); },
	});
	const history = (scans.data?.scan_requests ?? []).filter((r) => r.project_id === projectId).slice(0, 5);
	const evidence = findings.data?.evidence ?? null;
	const error = start.error instanceof APIError ? start.error.message : start.error ? "Could not start the scan." : "";
	return (
		<Panel title="Dependency scan" sub="OSV-Scanner · manifest-only snapshot">
			<div className="pad stack-sm">
				{evidence ? (
					<div className="kv">
						<span>Latest evidence</span><b><Link className="repolink" to={`/scans/${evidence.scan_request_id}`}>scan {shortSHA(evidence.scan_request_id, 8)}</Link> · <Time value={evidence.finished_at} /></b>
						<span>Findings</span><b>{evidence.finding_count} across {evidence.package_count} packages</b>
					</div>
				) : <p className="muted note">No succeeded scan yet. A repository without scan evidence is unscanned, not clean.</p>}
				<div className="rowactions">
					{user?.role === "admin" && (
						<Button variant="primary" disabled={!snapshotReady || !!active || start.isPending} onClick={() => start.mutate()}>{start.isPending ? "Queuing" : active ? `Scan ${active.status}` : "Start dependency scan"}</Button>
					)}
					{active && <Link to={`/scans/${active.id}`}><Button>View active scan</Button></Link>}
					{evidence && <Link to={`/vulnerabilities?project=${projectId}`}><Button>View findings</Button></Link>}
				</div>
				{!snapshotReady && <p className="muted note">Waiting for a complete inventory snapshot with detected manifests.</p>}
				{error && <div className="notice" data-tone="err">{error}</div>}
				{history.length > 0 && (
					<div className="scan-history" data-testid="scan-history">
						<span className="muted note">Recent scans</span>
						{history.map((r) => (
							<Link key={r.id} className="scan-history-row" to={`/scans/${r.id}`}>
								<StatusTag status={r.status} />
								<code className="mono">{shortSHA(typeof r.target.reference === "string" ? r.target.reference : "", 10)}</code>
								<span className="muted"><Time value={r.updated_at} /></span>
							</Link>
						))}
					</div>
				)}
			</div>
		</Panel>
	);
}
