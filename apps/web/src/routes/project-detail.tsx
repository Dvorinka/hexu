import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { api, type ResponseOf } from "../lib/api";
import { EmptyState, Loading, PageHeader, Panel, Time } from "../components/ui";

type Projects = ResponseOf<"/projects", "get">;
type Inventory = ResponseOf<"/projects/{id}/inventory", "get">;

function shortSHA(value: string) {
	return value ? value.slice(0, 12) : "unknown";
}

function fileSize(bytes: number | null) {
	if (bytes === null) return "unknown";
	if (bytes < 1024) return `${bytes} B`;
	if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
	return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

function kindLabel(kind: "manifest" | "lockfile" | "both") {
	if (kind === "both") return "manifest + lockfile";
	return kind;
}

function ingestionLabel(status?: string) {
	if (!status) return "pending";
	return status;
}

function parserLabel(status?: string) {
	if (!status || status === "not_requested") return "not requested";
	if (status === "deferred") return "deferred";
	return status;
}

export function ProjectDetailPage() {
	const projectID = useParams().id ?? "";
	const projectsQuery = useQuery({ queryKey: ["projects"], queryFn: () => api.get<Projects>("/projects") });
	const inventoryQuery = useQuery({
		queryKey: ["project-inventory", projectID],
		queryFn: () => api.get<Inventory>(`/projects/${encodeURIComponent(projectID)}/inventory`),
		enabled: projectID.length > 0,
		refetchInterval: 10000,
	});
	if (projectsQuery.isLoading || inventoryQuery.isLoading) return <Loading><div className="h-64" /></Loading>;
	const project = projectsQuery.data?.projects.find((p) => p.id === projectID);
	if (!project) {
		return (
			<div className="stack" data-testid="project-detail">
				<PageHeader title="Project" sub="Repository detail" />
				<Panel><EmptyState title="Project not found" hint="The repository is not imported in this organization, or it may have been removed by the provider." action={<Link className="btn btn-primary" to="/projects">Back to projects</Link>} /></Panel>
			</div>
		);
	}
	const inventory = inventoryQuery.data;
	const snapshot = inventory?.snapshot ?? null;
	const entries = inventory?.entries ?? [];
	const ingestions = inventory?.ingestions ?? [];
	const ingestionByEntry = new Map(ingestions.map((ingestion) => [ingestion.file_entry_id, ingestion]));
	const ingestionCounts = inventory?.ingestion_counts;
	const inventoryError = inventoryQuery.error instanceof Error ? inventoryQuery.error.message : "";
	return (
		<div className="stack" data-testid="project-detail">
			<PageHeader
				title={project.repo_full_name}
				sub={<span className="detail-meta"><span>{project.provider}</span><span className="chip">{project.status}</span>{project.archived && <span className="chip">archived</span>}<span>{project.private ? "private" : "public"}</span></span>}
				actions={<a className="btn" href={project.repo_url} target="_blank" rel="noreferrer">Open repository</a>}
			/>
			<div className="count-rail" aria-label="Inventory summary">
				<div className="count-cell"><span>tree entries</span><strong>{snapshot ? snapshot.entry_count : "n/a"}</strong></div>
				<div className="count-cell"><span>manifests</span><strong>{snapshot ? snapshot.manifest_count : "n/a"}</strong></div>
				<div className="count-cell"><span>lockfiles</span><strong>{snapshot ? snapshot.lockfile_count : "n/a"}</strong></div>
				<div className="count-cell"><span>blobs fetched</span><strong>{ingestionCounts ? ingestionCounts.fetched : "n/a"}</strong></div>
				<div className="count-cell" data-alert={Boolean(ingestionCounts && ingestionCounts.skipped + ingestionCounts.errors > 0)}><span>skipped/errors</span><strong>{ingestionCounts ? `${ingestionCounts.skipped}/${ingestionCounts.errors}` : "n/a"}</strong></div>
				<div className="count-cell"><span>parse handoff</span><strong>{ingestionCounts ? `${ingestionCounts.parse_queued + ingestionCounts.parse_deferred}/${ingestionCounts.fetched}` : "n/a"}</strong></div>
			</div>
			<div className="grid2">
				<Panel title="Synchronization" sub="provider metadata">
					<div className="pad kv">
						<span>Repository</span><code>{project.repo_full_name}</code>
						<span>Default branch</span><code>{project.default_branch}</code>
						<span>Status</span><b>{project.status}</b>
						<span>Last seen</span><b><Time value={project.last_seen_at} /></b>
						<span>Connection</span><code>{project.connection_id ?? "not recorded"}</code>
					</div>
				</Panel>
				<Panel title="Latest inventory snapshot" sub={snapshot ? "observed repository tree" : "not ingested yet"}>
					{snapshot ? (
						<div className="pad kv">
							<span>Observed</span><b><Time value={snapshot.updated_at} /></b>
							<span>Commit</span><code title={snapshot.commit_sha}>{shortSHA(snapshot.commit_sha)}</code>
							<span>Tree</span><code title={snapshot.tree_sha}>{shortSHA(snapshot.tree_sha)}</code>
							<span>Branch</span><code>{snapshot.default_branch}</code>
							<span>Evidence</span><b>{snapshot.error || (snapshot.truncated ? "GitHub truncated the recursive tree" : "complete tree response")}</b>
						</div>
					) : (
						<EmptyState title="No inventory snapshot yet" hint="TORQ creates one after repository synchronization. Inventory jobs read repository metadata only; no package-manager or repository code executes in the API." action={<Link className="btn" to="/integrations">Open integrations</Link>} />
					)}
				</Panel>
			</div>
			<Panel title="Dependency files" sub={snapshot ? `${entries.length} manifest or lockfile paths` : "waiting for first snapshot"}>
				{inventoryError && <EmptyState title="Inventory unavailable" hint={inventoryError} />}
				{!inventoryError && entries.length > 0 && (
					<div className="tablewrap dependency-table" data-testid="dependency-files">
						<table><thead><tr><th>Path</th><th>Ecosystem</th><th>Kind</th><th>Size</th><th>Blob</th><th>Ingestion</th><th>Parser handoff</th></tr></thead><tbody>
							{entries.map((entry) => {
								const ingestion = ingestionByEntry.get(entry.id);
								const blobSHA256 = ingestion?.blob?.content_sha256;
								return (
									<tr key={entry.id}>
										<td className="mono filepath">{entry.path}</td>
										<td>{entry.ecosystem || "unclassified"}</td>
										<td><span className={`kindchip kind-${entry.file_kind}`}>{kindLabel(entry.file_kind)}</span></td>
										<td>{fileSize(entry.size_bytes)}</td>
										<td className="mono" title={entry.blob_sha}>{shortSHA(entry.blob_sha)}</td>
										<td>
											<span className={`statechip state-${ingestion?.status ?? "pending"}`}>{ingestionLabel(ingestion?.status)}</span>
											{ingestion?.error && <div className="cellnote errtext">{ingestion.error}</div>}
											{ingestion && !ingestion.error && <div className="cellnote">limit {fileSize(ingestion.max_bytes)}</div>}
										</td>
										<td>
											<span className={`statechip parse-${ingestion?.parser_status ?? "none"}`}>{parserLabel(ingestion?.parser_status)}</span>
											{ingestion?.parser_error && <div className="cellnote errtext">{ingestion.parser_error}</div>}
											{!ingestion?.parser_error && blobSHA256 && <div className="cellnote mono" title={blobSHA256}>sha256 {shortSHA(blobSHA256)}</div>}
											{!ingestion && <div className="cellnote">waiting for ingestion pass</div>}
										</td>
									</tr>
								);
							})}
						</tbody></table>
					</div>
				)}
				{!inventoryError && entries.length === 0 && snapshot && <EmptyState title="No dependency files detected" hint="The latest tree snapshot is real, but no known manifest or lockfile filenames were present. Unsupported ecosystems are not invented here." />}
				{!inventoryError && !snapshot && <EmptyState title="Dependency discovery pending" hint="Manifest and lockfile paths appear here after the first inventory snapshot completes." />}
			</Panel>
		</div>
	);
}
