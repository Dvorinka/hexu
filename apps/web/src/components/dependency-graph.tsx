import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type ResponseOf } from "../lib/api";
import { ecosystemLabel, LicenseBreakdownBar } from "./telemetry";
import { Button, Card, EmptyState, Input, Notice, Tag } from "./ui";

type Graph = ResponseOf<"/projects/{id}/dependency-graph", "get">;
type Node = Graph["nodes"][number];

function nodeName(n: Node): string {
	return n.namespace ? `${n.namespace}/${n.name}` : n.name;
}

export function DependencyGraphPanel({ projectId }: { projectId: string }) {
	const [search, setSearch] = useState("");
	const [expanded, setExpanded] = useState<Set<string>>(new Set());
	const graph = useQuery({
		queryKey: ["dependency-graph", projectId],
		queryFn: () => api.get<Graph>(`/projects/${encodeURIComponent(projectId)}/dependency-graph`),
		enabled: projectId.length > 0,
		refetchInterval: 30000,
	});

	const data = graph.data;
	const nodes = useMemo(() => data?.nodes ?? [], [data]);
	const edgesBySource = useMemo(() => {
		const m = new Map<string, string[]>();
		for (const e of data?.edges ?? []) {
			const list = m.get(e.source_id) ?? [];
			list.push(e.target_id);
			m.set(e.source_id, list);
		}
		return m;
	}, [data]);
	const nodeById = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
	const needle = search.trim().toLowerCase();
	const directNodes = nodes.filter(
		(n) =>
			n.relationship === "direct" &&
			(!needle ||
				nodeName(n).toLowerCase().includes(needle) ||
				n.purl.toLowerCase().includes(needle) ||
				(n.license ?? "").toLowerCase().includes(needle)),
	);
	const transitiveNodes = nodes.filter(
		(n) =>
			n.relationship !== "direct" &&
			(!needle ||
				nodeName(n).toLowerCase().includes(needle) ||
				n.purl.toLowerCase().includes(needle)),
	);

	const toggle = (id: string) =>
		setExpanded((prev) => {
			const next = new Set(prev);
			if (next.has(id)) next.delete(id);
			else next.add(id);
			return next;
		});

	const renderNode = (n: Node, depth: number, seen: Set<string>) => {
		const children = (edgesBySource.get(n.id) ?? [])
			.map((id) => nodeById.get(id))
			.filter((c): c is Node => !!c);
		const isOpen = expanded.has(n.id);
		return (
			<div key={`${n.id}-${depth}`} className={depth > 0 ? "dep-graph-edge" : ""}>
				<div className={`dep-graph-node ${n.relationship === "direct" ? "is-direct" : ""}`}>
					<div className="row-actions" style={{ justifyContent: "space-between" }}>
						<span className="cell-main">
							{children.length > 0 && (
								<Button
									size="sm"
									variant="ghost"
									onClick={() => toggle(n.id)}
									aria-expanded={isOpen}
								>
									{isOpen ? "▾" : "▸"}
								</Button>
							)}{" "}
							{nodeName(n)} <code className="muted">{n.resolved_version || n.version || ""}</code>
						</span>
						<span className="row-actions">
							<Tag tone={n.relationship === "direct" ? "live" : "outline"}>{n.relationship}</Tag>
							<Tag tone="outline">{ecosystemLabel(n.ecosystem)}</Tag>
							<Tag tone="outline">{n.scope}</Tag>
							{n.license ? (
								<Tag tone="outline">{n.license}</Tag>
							) : (
								<Tag tone="warn">license unknown</Tag>
							)}
						</span>
					</div>
					<div className="cell-sub mono" title={n.purl}>
						{n.purl}
					</div>
					{children.length > 0 && (
						<div className="cell-sub">
							{children.length} {children.length === 1 ? "child" : "children"}
							{isOpen ? "" : " — expand to inspect edges"}
						</div>
					)}
				</div>
				{isOpen &&
					children.map((c) =>
						seen.has(c.id) ? (
							<div key={c.id} className="dep-graph-edge">
								<span className="muted">↳ {nodeName(c)} (already shown above)</span>
							</div>
						) : (
							renderNode(c, depth + 1, new Set([...seen, c.id]))
						),
					)}
			</div>
		);
	};

	if (graph.isLoading) return <p className="note pad">Loading dependency graph…</p>;
	if (graph.isError)
		return (
			<Notice tone="err">
				Dependency graph unavailable:{" "}
				{graph.error instanceof Error ? graph.error.message : "request failed"}
			</Notice>
		);
	if (!data || nodes.length === 0)
		return (
			<EmptyState
				title="No dependency graph yet"
				hint="Graph edges appear after a snapshot with verified parent-child relationships is parsed."
			/>
		);

	return (
		<Card
			title="Direct → transitive dependency graph"
			sub={`${data.direct_count} direct · ${data.transitive_count} transitive · ${data.total_nodes} total nodes${data.truncated ? " (truncated by API bound)" : ""}`}
			actions={
				<Input
					type="search"
					className="w-64 max-w-full"
					placeholder="Search packages, PURL, license…"
					aria-label="Search dependency graph"
					value={search}
					onChange={(e) => setSearch(e.target.value)}
				/>
			}
		>
			<div className="pad stack-sm">
				<LicenseBreakdownBar licenseCounts={data.license_counts ?? {}} />
				{data.truncated && (
					<Notice tone="warn">
						Graph truncated by the API bound — counts above are exact for returned nodes only where
						stated.
					</Notice>
				)}
				<div>
					<div className="section-label">Direct dependencies ({directNodes.length})</div>
					<div className="stack-xs">
						{directNodes.length === 0 ? (
							<p className="note">No direct dependencies match.</p>
						) : (
							directNodes.slice(0, 100).map((n) => renderNode(n, 0, new Set([n.id])))
						)}
					</div>
				</div>
				{needle && transitiveNodes.length > 0 && (
					<div>
						<div className="section-label">
							Transitive / other matches ({transitiveNodes.length})
						</div>
						<div className="stack-xs">
							{transitiveNodes.slice(0, 50).map((n) => renderNode(n, 0, new Set([n.id])))}
						</div>
					</div>
				)}
			</div>
		</Card>
	);
}
