import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, type ResponseOf } from "../lib/api";
import { Button, EmptyState, Loading, PageHeader, Panel, Time } from "../components/ui";

type Projects = ResponseOf<"/projects", "get">;

export function ProjectsPage() {
	const { data, isLoading } = useQuery({ queryKey: ["projects"], queryFn: () => api.get<Projects>("/projects"), refetchInterval: 15000 });
	if (isLoading) return <Loading><div className="h-64" /></Loading>;
	const projects = data?.projects ?? [];
	return (
		<div className="stack">
			<PageHeader title="Projects" sub="Repositories imported from real provider installations." actions={<Link to="/integrations"><Button variant="primary">Connect provider</Button></Link>} />
			<Panel>
				{projects.length === 0 ? <EmptyState title="No repositories imported" hint="Connect GitHub and choose repositories. TORQ will import only what the installation can see." action={<Link to="/integrations"><Button variant="primary">Open integrations</Button></Link>} /> : (
					<table><thead><tr><th>Repository</th><th>Branch</th><th>Visibility</th><th>Last seen</th></tr></thead><tbody>
						{projects.map((p) => <tr key={p.id}><td><a className="repolink" href={p.repo_url} target="_blank" rel="noreferrer">{p.repo_full_name}</a>{p.archived && <span className="chip">archived</span>}</td><td className="mono">{p.default_branch}</td><td>{p.private ? "private" : "public"}</td><td><Time value={p.last_seen_at} /></td></tr>)}
					</tbody></table>
				)}
			</Panel>
		</div>
	);
}
