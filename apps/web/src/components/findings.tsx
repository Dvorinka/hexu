import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, type ResponseOf } from "../lib/api";
import { severityClass, shortSHA } from "../lib/format";
import { Button, EmptyState, Loading, Panel, Time } from "./ui";

export type Findings = ResponseOf<"/scan-requests/{id}/findings", "get">;
export type Packages = ResponseOf<"/scan-requests/{id}/packages", "get">;
export type Diff = ResponseOf<"/scan-requests/{id}/diff", "get">;
type Evidence = Findings["evidence"];

const PAGE = 100;

export function EvidenceSummary({ evidence }: { evidence: Evidence }) {
	return (
		<div className="pad kv">
			<span>Scan</span><Link className="repolink" to={`/scans/${evidence.scan_request_id}`}>{shortSHA(evidence.scan_request_id, 8)}</Link>
			<span>Finished</span><b><Time value={evidence.finished_at} /></b>
			<span>Packages</span><b>{evidence.package_count}</b>
			<span>Findings</span><b>{evidence.finding_count}</b>
			<span>Normalized digest</span><code title={evidence.normalized_sha256}>{shortSHA(evidence.normalized_sha256, 16)}</code>
			<span>Completeness</span><b>{evidence.truncated ? "scanner output flagged truncated" : "complete normalized output"}</b>
			{evidence.warnings.length > 0 && <><span>Warnings</span><div className="warnlist">{evidence.warnings.map((w) => <div key={w}>{w}</div>)}</div></>}
		</div>
	);
}

function Pager({ offset, total, onChange }: { offset: number; total: number; onChange: (offset: number) => void }) {
	if (total <= PAGE) return null;
	return (
		<span className="pager">
			{offset + 1}-{Math.min(offset + PAGE, total)} of {total}
			<Button disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - PAGE))}>Prev</Button>
			<Button disabled={offset + PAGE >= total} onClick={() => onChange(offset + PAGE)}>Next</Button>
		</span>
	);
}

export function FindingsTable({ findings, empty }: { findings: Findings["findings"]; empty: string }) {
	if (findings.length === 0) return <EmptyState title="No findings in this scan" hint={empty} />;
	return (
		<div className="tablewrap normalized-table findings-table" data-testid="findings">
			<table>
				<thead><tr><th>Vulnerability</th><th>Severity</th><th>Package</th><th>Fixed in</th><th>Source</th></tr></thead>
				<tbody>
					{findings.map((f) => (
						<tr key={`${f.package_purl}|${f.vulnerability_id}|${f.source_path}`}>
							<td>
								<b className="mono">{f.vulnerability_id}</b>
								{f.summary && <div className="cellnote" title={f.summary}>{f.summary}</div>}
								{f.aliases.length > 0 && <div className="cellnote mono">{f.aliases.slice(0, 3).join(" · ")}</div>}
							</td>
							<td>{f.severity ? <span className={`sev ${severityClass(f.severity)}`} title={f.severity}>{f.severity.length > 18 ? f.severity.slice(0, 18) + "…" : f.severity}</span> : <span className="muted">not reported</span>}</td>
							<td className="packagecell"><b>{f.package_name}</b><div className="cellnote mono">{f.package_version} · {f.ecosystem}</div>{f.called === true && <div className="cellnote">call analysis: called</div>}{f.called === false && <div className="cellnote">call analysis: not called</div>}</td>
							<td className="mono">{f.fixed_versions.length > 0 ? f.fixed_versions.join(", ") : <span className="muted">none reported</span>}</td>
							<td className="mono filepath">{f.source_path}</td>
						</tr>
					))}
				</tbody>
			</table>
		</div>
	);
}

export function PackagesTable({ packages }: { packages: Packages["packages"] }) {
	return (
		<div className="tablewrap normalized-table findings-table" data-testid="scan-packages">
			<table>
				<thead><tr><th>Package</th><th>Version</th><th>Ecosystem</th><th>Scope</th><th>Source</th></tr></thead>
				<tbody>
					{packages.map((p) => (
						<tr key={`${p.purl}|${p.source_path}`}>
							<td className="packagecell"><b>{p.name}</b><div className="cellnote mono purl" title={p.purl}>{p.purl}</div></td>
							<td className="mono">{p.version}</td>
							<td>{p.ecosystem}</td>
							<td>{p.dependency_groups.length > 0 ? p.dependency_groups.join(", ") : <span className="muted">unspecified</span>}</td>
							<td className="mono filepath">{p.source_path}</td>
						</tr>
					))}
				</tbody>
			</table>
		</div>
	);
}

/** Rail + note describing how this scan differs from the previous succeeded scan. */
function DiffSummary({ diff }: { diff: Diff }) {
	if (!diff.base) {
		return <div className="notice">This is the first persisted scan for this repository, so there is nothing to compare against.</div>;
	}
	return (
		<>
			<div className="count-rail rail-3" aria-label="Changes since previous scan">
				<div className="count-cell" data-alert={diff.added_total > 0}><span>new findings</span><strong>{diff.added_total}</strong></div>
				<div className="count-cell"><span>resolved</span><strong>{diff.resolved_total}</strong></div>
				<div className="count-cell"><span>unchanged</span><strong>{diff.unchanged_total}</strong></div>
			</div>
			<p className="note muted">Compared with <Link className="repolink" to={`/scans/${diff.base.scan_request_id}`}>scan {shortSHA(diff.base.scan_request_id, 8)}</Link> finished <Time value={diff.base.finished_at} />. New and resolved describe differences between two evidence sets; they can come from changed manifests or from an updated vulnerability database.</p>
		</>
	);
}

type View = "findings" | "added" | "resolved" | "packages";

/** Findings/packages/diff of one scan request, paged from persisted evidence. */
export function ScanEvidencePanel({ scanId }: { scanId: string }) {
	const [view, setView] = useState<View>("findings");
	const [offset, setOffset] = useState(0);
	const paged = view === "findings" || view === "packages";
	const query = useQuery({
		queryKey: ["scan-evidence", scanId, view === "packages" ? "packages" : "findings", offset],
		queryFn: () => api.get<Findings & Packages>(`/scan-requests/${scanId}/${view === "packages" ? "packages" : "findings"}?limit=${PAGE}&offset=${offset}`),
		retry: false,
	});
	const diffQuery = useQuery({ queryKey: ["scan-diff", scanId], queryFn: () => api.get<Diff>(`/scan-requests/${scanId}/diff`), retry: false });
	const switchView = (next: View) => { setView(next); setOffset(0); };
	if (query.isLoading) return <Loading><div className="h-64" /></Loading>;
	if (query.isError) {
		return <Panel title="Scan evidence"><EmptyState title="No persisted evidence" hint="Evidence exists only for scans that succeeded. Failed, cancelled, queued, and running scans have no findings." /></Panel>;
	}
	const data = query.data!;
	const diff = diffQuery.data;
	const total = data.page.total;
	const diffRows = view === "added" ? diff?.added : view === "resolved" ? diff?.resolved : undefined;
	const diffTotal = view === "added" ? diff?.added_total ?? 0 : diff?.resolved_total ?? 0;
	const tab = (id: View, label: string) => <button key={id} className="btn" data-active={view === id} onClick={() => switchView(id)}>{label}</button>;
	return (
		<>
			<Panel title="Evidence provenance" sub="persisted from the normalized artifact"><EvidenceSummary evidence={data.evidence} /></Panel>
			{diff && <DiffSummary diff={diff} />}
			<Panel
				title={{ findings: "Findings", added: "New findings", resolved: "Resolved findings", packages: "Packages" }[view]}
				sub={paged ? `${total} rows` : `${diffTotal} rows${diffTotal > (diffRows?.length ?? 0) ? `, first ${diffRows?.length} shown` : ""}`}
				actions={<span className="seg">
					{tab("findings", "Findings")}
					{diff?.base && tab("added", "New")}
					{diff?.base && tab("resolved", "Resolved")}
					{tab("packages", "Packages")}
					{paged && <Pager offset={offset} total={total} onChange={setOffset} />}
				</span>}
			>
				{view === "findings" && <FindingsTable findings={data.findings} empty="OSV-Scanner reported no vulnerabilities for the scanned manifests. This is evidence about those manifests at that commit only." />}
				{view === "packages" && <PackagesTable packages={data.packages} />}
				{diffRows && <FindingsTable findings={diffRows} empty={view === "added" ? "No findings are new compared with the previous scan." : "No findings from the previous scan are absent from this one."} />}
			</Panel>
		</>
	);
}
