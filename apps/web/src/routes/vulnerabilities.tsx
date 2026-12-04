import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { ShieldQuestion } from "lucide-react";
import { api, type ResponseOf } from "../lib/api";
import { EvidenceSummary, FindingsTable } from "../components/findings";
import { ButtonLink, Card, EmptyState, PageHeader, PageLoading, Pager, Stat, Stats } from "../components/ui";

type Projects = ResponseOf<"/projects", "get">;
type ProjectFindings = ResponseOf<"/projects/{id}/findings", "get">;
const PAGE = 100;

export function VulnerabilitiesPage() {
	const [params, setParams] = useSearchParams();
	const [offset, setOffset] = useState(0);
	const projects = useQuery({ queryKey: ["projects"], queryFn: () => api.get<Projects>("/projects") });
	const list = projects.data?.projects ?? [];
	const projectId = params.get("project") || list[0]?.id || "";
	const query = useQuery({
		queryKey: ["project-findings", projectId, offset],
		queryFn: () => api.get<ProjectFindings>(`/projects/${projectId}/findings?limit=${PAGE}&offset=${offset}`),
		enabled: projectId !== "",
	});
	if (projects.isLoading) return <PageLoading />;
	const header = (actions?: React.ReactNode) => <PageHeader title="Vulnerabilities" desc="Findings of the latest succeeded OSV-Scanner dependency scan per repository. Evidence is never merged across scans or manifests." actions={actions} />;
	if (list.length === 0) {
		return <>{header()}<Card><EmptyState title="No repositories imported" hint="Findings belong to scans of imported repositories." action={<ButtonLink to="/integrations" variant="primary">Open integrations</ButtonLink>} /></Card></>;
	}
	const data = query.data;
	const evidence = data?.evidence ?? null;
	const total = data?.page.total ?? 0;
	const picker = (
		<select className="input w-72 max-w-full" aria-label="Repository" value={projectId} onChange={(e) => { setOffset(0); setParams({ project: e.target.value }); }}>
			{list.map((p) => <option key={p.id} value={p.id}>{p.repo_full_name}</option>)}
		</select>
	);
	return (
		<>
			{header(picker)}
			{query.isLoading && <PageLoading />}
			{query.isError && <Card><EmptyState title="Findings unavailable" hint="The control plane could not load findings for this repository." /></Card>}
			{data && !evidence && (
				<Card>
					<EmptyState icon={<ShieldQuestion size={18} strokeWidth={1.6} />} title="Unscanned" hint="No succeeded scan has produced evidence for this repository yet. That does not mean it is clean." action={<ButtonLink to={`/projects/${projectId}`} variant="primary">Open project</ButtonLink>} />
				</Card>
			)}
			{data && evidence && (
				<>
					<Stats label="Scan evidence summary">
						<Stat label="Findings" value={evidence.finding_count} tone={evidence.finding_count > 0 ? "err" : "ok"} />
						<Stat label="Packages scanned" value={evidence.package_count} />
						<Stat label="Warnings" value={evidence.warnings.length} tone={evidence.warnings.length > 0 ? "warn" : undefined} />
						<Stat label="Output" value={evidence.truncated ? "Truncated" : "Complete"} tone={evidence.truncated ? "err" : undefined} />
					</Stats>
					<div className="grid-main">
						<Card title="Findings" sub={`${total} rows`} actions={<Pager offset={offset} total={total} page={PAGE} onChange={setOffset} />}>
							<FindingsTable findings={data.findings} empty="OSV-Scanner reported no vulnerabilities for the scanned manifests at that commit. Transitive dependencies absent from lockfiles and vulnerabilities published after the scan are not covered." />
						</Card>
						<Card title="Evidence provenance" sub="Latest succeeded scan"><EvidenceSummary evidence={evidence} /></Card>
					</div>
				</>
			)}
		</>
	);
}
