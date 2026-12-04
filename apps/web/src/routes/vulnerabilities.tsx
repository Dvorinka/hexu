import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { api, type ResponseOf } from "../lib/api";
import { EvidenceSummary, FindingsTable } from "../components/findings";
import { Button, EmptyState, Loading, PageHeader, Panel } from "../components/ui";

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
	if (projects.isLoading) return <Loading><div className="h-64" /></Loading>;
	if (list.length === 0) {
		return (
			<div className="stack">
				<PageHeader title="Vulnerabilities" sub="Scanner findings persisted from digest-verified scan evidence." />
				<Panel><EmptyState title="No repositories imported" hint="Findings belong to scans of imported repositories." action={<Link to="/integrations"><Button variant="primary">Open integrations</Button></Link>} /></Panel>
			</div>
		);
	}
	const data = query.data;
	const evidence = data?.evidence ?? null;
	const total = data?.page.total ?? 0;
	return (
		<div className="stack">
			<PageHeader
				title="Vulnerabilities"
				sub="Findings of the latest succeeded OSV-Scanner dependency scan per repository. Evidence is never merged across scans or manifests."
				actions={<select className="input" aria-label="Repository" value={projectId} onChange={(e) => { setOffset(0); setParams({ project: e.target.value }); }}>{list.map((p) => <option key={p.id} value={p.id}>{p.repo_full_name}</option>)}</select>}
			/>
			{query.isLoading && <Loading><div className="h-64" /></Loading>}
			{query.isError && <Panel><EmptyState title="Findings unavailable" hint="The control plane could not load findings for this repository." /></Panel>}
			{data && !evidence && (
				<Panel title="Unscanned">
					<EmptyState title="No succeeded scan for this repository" hint="This does not mean the repository is clean: no scan has produced evidence yet. Start a dependency scan from the project page." action={<Link to={`/projects/${projectId}`}><Button variant="primary">Open project</Button></Link>} />
				</Panel>
			)}
			{data && evidence && (
				<>
					<div className="count-rail rail-4" aria-label="Scan evidence summary">
						<div className="count-cell" data-alert={evidence.finding_count > 0}><span>findings</span><strong>{evidence.finding_count}</strong></div>
						<div className="count-cell"><span>packages scanned</span><strong>{evidence.package_count}</strong></div>
						<div className="count-cell"><span>warnings</span><strong>{evidence.warnings.length}</strong></div>
						<div className="count-cell" data-alert={evidence.truncated}><span>output truncated</span><strong>{evidence.truncated ? "yes" : "no"}</strong></div>
					</div>
					<Panel title="Evidence provenance" sub="latest succeeded scan"><EvidenceSummary evidence={evidence} /></Panel>
					<Panel
						title="Findings"
						sub={`${total} rows`}
						actions={total > PAGE ? <span className="pager">{offset + 1}-{Math.min(offset + PAGE, total)} of {total}<Button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Prev</Button><Button disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>Next</Button></span> : undefined}
					>
						<FindingsTable findings={data.findings} empty="OSV-Scanner reported no vulnerabilities for the scanned manifests at that commit. Transitive dependencies absent from lockfiles and vulnerabilities published after the scan are not covered." />
					</Panel>
				</>
			)}
		</div>
	);
}
