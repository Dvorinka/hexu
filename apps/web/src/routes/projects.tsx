import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, type ResponseOf } from "../lib/api";
import { Button, EmptyState, Loading, PageHeader, Panel, Time } from "../components/ui";

type Projects = ResponseOf<"/projects", "get">;

export function ProjectsPage() {
	const { data, isLoading } = useQuery({ queryKey: ["projects"], queryFn: () => api.get<Projects>("/projects"), refetchInterval: 15000 });
	if (isLoading) return <Loading><div className="h-64" /></Loading>;
	const projects = data?.projects ?? [];
	const archived = projects.filter((p) => p.archived).length;
	const privateCount = projects.filter((p) => p.private).length;
	const removed = projects.filter((p) => p.status === "removed").length;
	return (
		<div className="stack">
			<PageHeader title="Projects" sub="Repositories imported from real provider installations." actions={<Link to="/integrations"><Button variant="primary">Connect provider</Button></Link>} />
			<div className="count-rail rail-4" aria-label="Repository summary"><div className="count-cell"><span>repositories</span><strong>{projects.length}</strong></div><div className="count-cell"><span>private</span><strong>{privateCount}</strong></div><div className="count-cell"><span>archived</span><strong>{archived}</strong></div><div className="count-cell" data-alert={removed > 0}><span>removed upstream</span><strong>{removed}</strong></div></div>
			<Panel>
				{projects.length === 0 ? <EmptyState title="No repositories imported" hint="Connect GitHub and choose repositories. TORQ will import only what the installation can see." action={<Link to="/integrations"><Button variant="primary">Open integrations</Button></Link>} /> : (
					<table><thead><tr><th>Repository</th><th>Branch</th><th>Visibility</th><th>Last seen</th></tr></thead><tbody>
						{projects.map((p) => <tr key={p.id}><td><Link className="repolink" to={`/projects/${p.id}`}>{p.repo_full_name}</Link>{p.archived && <span className="chip">archived</span>}</td><td className="mono">{p.default_branch}</td><td>{p.private ? "private" : "public"}</td><td><Time value={p.last_seen_at} /></td></tr>)}
					</tbody></table>
				)}
			</Panel>
		</div>
	);
}
