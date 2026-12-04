import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import { Play } from "lucide-react";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { shortSHA } from "../lib/format";
import { Button, ButtonLink, Card, Notice, StatusTag, Time } from "./ui";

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
	const actions = (
		<>
			{evidence && <ButtonLink to={`/vulnerabilities?project=${projectId}`}>View findings</ButtonLink>}
			{active && <ButtonLink to={`/scans/${active.id}`}>View active scan</ButtonLink>}
			{user?.role === "admin" && (
				<Button variant="primary" disabled={!snapshotReady || !!active || start.isPending} onClick={() => start.mutate()}>
					<Play size={13} strokeWidth={2} />{start.isPending ? "Queuing" : active ? `Scan ${active.status}` : "Start dependency scan"}
				</Button>
			)}
		</>
	);
	return (
		<Card title="Dependency scan" sub="OSV-Scanner 2.3.1 on the manifest-only snapshot" actions={actions}>
			<div className="pad stack-sm">
				{evidence ? (
					<div className="figures">
						<div className="figure" data-tone={evidence.finding_count > 0 ? "err" : "ok"}><span>Findings</span><strong>{evidence.finding_count}</strong></div>
						<div className="figure"><span>Packages scanned</span><strong>{evidence.package_count}</strong></div>
						<div className="figure"><span>Latest evidence</span><strong className="figure-text"><Link className="link" to={`/scans/${evidence.scan_request_id}`}><Time value={evidence.finished_at} /></Link></strong></div>
					</div>
				) : <p className="note">No succeeded scan yet. A repository without scan evidence is <b>unscanned</b>, not clean.</p>}
				{!snapshotReady && <p className="note">Scanning needs a complete inventory snapshot with at least one detected manifest or lockfile.</p>}
				{error && <Notice tone="err">{error}</Notice>}
			</div>
			{history.length > 0 && (
				<div data-testid="scan-history">
					<div className="section-label">Recent scans</div>
					<ul className="list">
						{history.map((r) => (
							<li key={r.id}>
								<Link className="list-row" to={`/scans/${r.id}`}>
									<StatusTag status={r.status} />
									<div className="list-main"><code>{shortSHA(typeof r.target.reference === "string" ? r.target.reference : "", 10)}</code></div>
									<div className="list-end"><Time value={r.updated_at} /></div>
								</Link>
							</li>
						))}
					</ul>
				</div>
			)}
		</Card>
	);
}
