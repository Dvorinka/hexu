import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api, type ResponseOf } from "../lib/api";
import { shortSHA } from "../lib/format";
import { Card, EmptyState, Table, Tag, Time } from "./ui";

type Snapshots = ResponseOf<"/projects/{id}/inventory/snapshots", "get">;
type DiffResponse = ResponseOf<"/projects/{id}/dependency-diff", "get">;
type SnapshotPackage = DiffResponse["diff"]["added"][number];
type ChangedPackage = DiffResponse["diff"]["changed"][number];

function snapshotLabel(snapshot: Snapshots["snapshots"][number]) {
	return `${shortSHA(snapshot.commit_sha)} · ${new Date(snapshot.updated_at).toLocaleString()}`;
}

function PackageRows({ rows, empty }: { rows: SnapshotPackage[]; empty: string }) {
	if (rows.length === 0) return <p className="note">{empty}</p>;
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
							<div className="cell-main">
								{row.namespace ? `${row.namespace}/${row.name}` : row.name}
							</div>
							<div className="cell-sub mono">{row.source_path}</div>
						</>
					),
				},
				{
					key: "eco",
					label: "Ecosystem",
					nowrap: true,
					render: (row) => <Tag tone="outline">{row.ecosystem}</Tag>,
				},
				{
					key: "versions",
					label: "Versions",
					render: (row) => <code>{row.versions.join(", ")}</code>,
				},
				{
					key: "occ",
					label: "Rows",
					nowrap: true,
					render: (row) => <span className="num">{row.occurrences}</span>,
				},
			]}
		/>
	);
}

function ChangedRows({ rows }: { rows: ChangedPackage[] }) {
	if (rows.length === 0) return <p className="note">No changed packages.</p>;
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
							<div className="cell-main">
								{row.namespace ? `${row.namespace}/${row.name}` : row.name}
							</div>
							<div className="cell-sub mono">{row.source_path}</div>
						</>
					),
				},
				{
					key: "base",
					label: "Base",
					render: (row) => <code>{row.base_versions.join(", ")}</code>,
				},
				{
					key: "head",
					label: "Head",
					render: (row) => <code>{row.head_versions.join(", ")}</code>,
				},
				{
					key: "rows",
					label: "Rows",
					nowrap: true,
					render: (row) => (
						<span className="num">
							{row.base_occurrences} → {row.head_occurrences}
						</span>
					),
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
		setBaseID("");
		setHeadID("");
		setInitialized(false);
	}, [projectId]);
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
			{diffQuery.isLoading && <p className="pad note">Comparing snapshots…</p>}
			{diffQuery.error instanceof Error && (
				<EmptyState title="Comparison unavailable" hint={diffQuery.error.message} />
			)}
			{diff && (
				<>
					<div className="pad">
						<div className="figures" role="group" aria-label="Dependency delta">
							<div className="figure" data-tone={diff.added_total > 0 ? "ok" : undefined}>
								<span>Added</span>
								<strong>{diff.added_total}</strong>
							</div>
							<div className="figure" data-tone={diff.removed_total > 0 ? "warn" : undefined}>
								<span>Removed</span>
								<strong>{diff.removed_total}</strong>
							</div>
							<div className="figure" data-tone={diff.changed_total > 0 ? "warn" : undefined}>
								<span>Changed</span>
								<strong>{diff.changed_total}</strong>
							</div>
							<div className="figure">
								<span>Unchanged</span>
								<strong>{diff.unchanged_total}</strong>
							</div>
						</div>
					</div>
					<div className="diff-grid">
						<section className="diff-section">
							<div className="diff-section-head">
								<h3>Changed</h3>
								<Tag tone="outline">{diff.changed_total}</Tag>
							</div>
							<ChangedRows rows={diff.changed} />
						</section>
						<section className="diff-section">
							<div className="diff-section-head">
								<h3>Added</h3>
								<Tag tone="outline">{diff.added_total}</Tag>
							</div>
							<PackageRows rows={diff.added} empty="No added packages." />
						</section>
						<section className="diff-section">
							<div className="diff-section-head">
								<h3>Removed</h3>
								<Tag tone="outline">{diff.removed_total}</Tag>
							</div>
							<PackageRows rows={diff.removed} empty="No removed packages." />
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
