import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { FolderGit2 } from "lucide-react";
import { api, type ResponseOf } from "../lib/api";
import {
	ButtonLink,
	Card,
	EmptyState,
	Input,
	PageHeader,
	PageLoading,
	Stat,
	Stats,
	StatusTag,
	Table,
	Tag,
	Time,
} from "../components/ui";

type Projects = ResponseOf<"/projects", "get">;
type Project = Projects["projects"][number];

export function ProjectsPage() {
	const [filter, setFilter] = useState("");
	const { data, isLoading } = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
		refetchInterval: 15000,
	});
	if (isLoading) return <PageLoading />;
	const projects = data?.projects ?? [];
	const archived = projects.filter((p) => p.archived).length;
	const privateCount = projects.filter((p) => p.private).length;
	const removed = projects.filter((p) => p.status === "removed").length;
	const needle = filter.trim().toLowerCase();
	const visible = needle
		? projects.filter((p) => p.repo_full_name.toLowerCase().includes(needle))
		: projects;
	return (
		<>
			<PageHeader
				title="Projects"
				desc="Repositories imported from real provider installations."
				actions={
					<ButtonLink to="/integrations" variant="primary">
						Connect provider
					</ButtonLink>
				}
			/>
			<Stats label="Repository summary">
				<Stat label="Repositories" value={projects.length} />
				<Stat label="Private" value={privateCount} />
				<Stat label="Archived" value={archived} />
				<Stat label="Removed upstream" value={removed} tone={removed > 0 ? "warn" : undefined} />
			</Stats>
			<Card
				title="Repositories"
				sub={
					needle ? `${visible.length} of ${projects.length} match` : `${projects.length} imported`
				}
				actions={
					projects.length > 0 && (
						<Input
							type="search"
							className="w-56"
							placeholder="Filter by name…"
							aria-label="Filter repositories"
							spellCheck={false}
							value={filter}
							onChange={(e) => setFilter(e.target.value)}
						/>
					)
				}
			>
				{projects.length === 0 && (
					<EmptyState
						icon={<FolderGit2 size={18} strokeWidth={1.6} />}
						title="No repositories imported"
						hint="Connect GitHub and choose repositories. HEXU imports only what the installation can see."
						action={
							<ButtonLink to="/integrations" variant="primary">
								Open integrations
							</ButtonLink>
						}
					/>
				)}
				{projects.length > 0 && visible.length === 0 && (
					<EmptyState title="No repository matches" hint={`Nothing contains “${filter.trim()}”.`} />
				)}
				{visible.length > 0 && (
					<Table<Project>
						rows={visible}
						rowKey={(p) => p.id}
						minWidth={640}
						columns={[
							{
								key: "repo",
								label: "Repository",
								primary: true,
								render: (p) => (
									<>
										<Link className="link" to={`/projects/${p.id}`}>
											{p.repo_full_name}
										</Link>
										<div className="cell-sub">
											{p.provider} · {p.private ? "private" : "public"}
										</div>
									</>
								),
							},
							{ key: "branch", label: "Branch", render: (p) => <code>{p.default_branch}</code> },
							{
								key: "status",
								label: "Status",
								nowrap: true,
								render: (p) => (
									<span className="inline-flex gap-1.5">
										<StatusTag status={p.status} />
										{p.archived && <Tag tone="outline">archived</Tag>}
									</span>
								),
							},
							{
								key: "seen",
								label: "Last seen",
								nowrap: true,
								render: (p) => <Time value={p.last_seen_at} />,
							},
						]}
					/>
				)}
			</Card>
		</>
	);
}
