import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api, type ResponseOf } from "../lib/api";
import { shortSHA } from "../lib/format";
import { Card, EmptyState, Stat, Stats, Table, Tag, Time } from "./ui";

type Snapshots = ResponseOf<"/projects/{id}/inventory/snapshots", "get">;
type DiffResponse = ResponseOf<"/projects/{id}/dependency-diff", "get">;
type SnapshotPackage = DiffResponse["diff"]["added"][number];
type ChangedPackage = DiffResponse["diff"]["changed"][number];

function snapshotLabel(snapshot: Snapshots["snapshots"][number]) {
	return `${shortSHA(snapshot.commit_sha)} · ${new Date(snapshot.updated_at).toLocaleString()}`;
}

function PackageRows({ rows, empty }: { rows: SnapshotPackage[]; empty: string }) {
	if (rows.length === 0) return <EmptyState title={empty} />;
	return (
		<Table<SnapshotPackage>
			rows={rows.slice(0, 10)}
			rowKey={(row) => `${row.ecosystem}:${row.namespace}:${row.name}:${row.source_path}`}
			minWidth={620}
			columns={[
				{
					key: "package",
					label: "Package",
					primary: true,
					render: (row) => (
						<>
							<strong>{row.namespace ? `${row.namespace}/${row.name}` : row.name}</strong>
							<span className="muted">{row.source_path}</span>
						</>
					),
				},
				{
					key: "eco",
					label: "Ecosystem",
					render: (row) => <Tag tone="outline">{row.ecosystem}</Tag>,
				},
				{ key: "versions", label: "Versions", render: (row) => row.versions.join(", ") },
				{ key: "occ", label: "Rows", render: (row) => row.occurrences },
			]}
		/>
	);
}

function ChangedRows({ rows }: { rows: ChangedPackage[] }) {
	if (rows.length === 0) return <EmptyState title="No changed packages" />;
	return (
		<Table<ChangedPackage>
			rows={rows.slice(0, 10)}
			rowKey={(row) => `${row.ecosystem}:${row.namespace}:${row.name}:${row.source_path}`}
			minWidth={760}
			columns={[
				{
					key: "package",
					label: "Package",
					primary: true,
					render: (row) => (
						<>
							<strong>{row.namespace ? `${row.namespace}/${row.name}` : row.name}</strong>
							<span className="muted">{row.source_path}</span>
						</>
					),
				},
				{ key: "base", label: "Base", render: (row) => row.base_versions.join(", ") },
				{ key: "head", label: "Head", render: (row) => row.head_versions.join(", ") },
				{
					key: "rows",
					label: "Rows",
					render: (row) => `${row.base_occurrences} → ${row.head_occurrences}`,
				},
			]}
		/>
	);
}

export function DependencyDiffPanel({ projectId }: { projectId: string }) {
	const snapshotsQuery = useQuery({
		queryKey: ["inventory-snapshots", projectId],
		queryFn: () =>
			api.get<Snapshots>(`/projects/${encodeURIComponent(projectId)}/inventory/snapshots?limit=50`),
	});
	const [baseID, setBaseID] = useState("");
	const [headID, setHeadID] = useState("");
	const [initialized, setInitialized] = useState(false);
	const snapshots = snapshotsQuery.data?.snapshots ?? [];
	useEffect(() => {
		if (!initialized && snapshots.length > 0) {
			const first = snapshots[0];
			if (!first) return;
			setHeadID(first.id);
			setBaseID(snapshots[1]?.id ?? "");
			setInitialized(true);
		}
	}, [initialized, snapshots]);
	const diffQuery = useQuery({
		queryKey: ["dependency-diff", projectId, baseID, headID],
		queryFn: () =>
			api.get<DiffResponse>(
				`/projects/${encodeURIComponent(projectId)}/dependency-diff?base=${encodeURIComponent(baseID)}&head=${encodeURIComponent(headID)}`,
			),
		enabled: baseID.length > 0 && headID.length > 0,
	});
	if (snapshotsQuery.isLoading) return null;
	if (snapshots.length === 0) {
		return (
			<Card title="Dependency comparison" sub="Inventory history">
				<EmptyState
					title="No snapshots to compare"
					hint="Dependency comparisons appear after repository inventory records at least one snapshot."
				/>
			</Card>
		);
	}
	if (snapshots.length === 1) {
		return (
			<Card title="Dependency comparison" sub="Inventory history">
				<EmptyState
					title="Only one snapshot exists"
					hint="A later repository synchronization creates the second immutable snapshot needed for comparison."
				/>
			</Card>
		);
	}
	const diff = diffQuery.data?.diff;
	const base = diffQuery.data?.base;
	const head = diffQuery.data?.head;
	return (
		<Card
			title="Dependency comparison"
			sub="Immutable inventory snapshots"
			actions={
				<div className="inline-controls">
					<select
						className="input"
						value={baseID}
						onChange={(event) => setBaseID(event.target.value)}
						aria-label="Base snapshot"
					>
						{snapshots.map((snapshot) => (
							<option key={snapshot.id} value={snapshot.id}>
								Base {snapshotLabel(snapshot)}
							</option>
						))}
					</select>
					<select
						className="input"
						value={headID}
						onChange={(event) => setHeadID(event.target.value)}
						aria-label="Head snapshot"
					>
						{snapshots.map((snapshot) => (
							<option key={snapshot.id} value={snapshot.id}>
								Head {snapshotLabel(snapshot)}
							</option>
						))}
					</select>
				</div>
			}
		>
			{base && head && (
				<div className="pad comparison-meta">
					<span>
						Base <code title={base.commit_sha}>{shortSHA(base.commit_sha)}</code> ·{" "}
						<Time value={base.updated_at} />
					</span>
					<span>
						Head <code title={head.commit_sha}>{shortSHA(head.commit_sha)}</code> ·{" "}
						<Time value={head.updated_at} />
					</span>
					{baseID === headID && <Tag tone="warn">same snapshot</Tag>}
				</div>
			)}
			{diffQuery.isLoading && <EmptyState title="Comparing snapshots" />}
			{diffQuery.error instanceof Error && (
				<EmptyState title="Comparison unavailable" hint={diffQuery.error.message} />
			)}
			{diff && (
				<>
					<Stats label="Dependency delta">
						<Stat
							label="Added"
							value={diff.added_total}
							tone={diff.added_total > 0 ? "ok" : undefined}
						/>
						<Stat
							label="Removed"
							value={diff.removed_total}
							tone={diff.removed_total > 0 ? "warn" : undefined}
						/>
						<Stat
							label="Changed"
							value={diff.changed_total}
							tone={diff.changed_total > 0 ? "warn" : undefined}
						/>
						<Stat label="Unchanged" value={diff.unchanged_total} />
					</Stats>
					<div className="diff-grid">
						<section>
							<h3>Changed</h3>
							<ChangedRows rows={diff.changed} />
						</section>
						<section>
							<h3>Added</h3>
							<PackageRows rows={diff.added} empty="No added packages" />
						</section>
						<section>
							<h3>Removed</h3>
							<PackageRows rows={diff.removed} empty="No removed packages" />
						</section>
					</div>
					{(diff.added_total > diff.added.length ||
						diff.removed_total > diff.removed.length ||
						diff.changed_total > diff.changed.length) && (
						<p className="muted pad-top">
							Showing the first {diff.list_limit} rows per category. Totals are exact.
						</p>
					)}
				</>
			)}
		</Card>
	);
}
