import { useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { ShieldCheck } from "lucide-react";
import { api, type ResponseOf } from "../lib/api";
import { severityClass, shortSHA } from "../lib/format";
import {
	Card,
	CopyButton,
	EmptyState,
	KV,
	PageLoading,
	Pager,
	Segmented,
	Table,
	Tag,
	Time,
} from "./ui";

export type Findings = ResponseOf<"/scan-requests/{id}/findings", "get">;
export type Packages = ResponseOf<"/scan-requests/{id}/packages", "get">;
export type Observations = ResponseOf<"/scan-requests/{id}/observations", "get">;
export type Diff = ResponseOf<"/scan-requests/{id}/diff", "get">;
type Evidence = Findings["evidence"];
type Finding = Findings["findings"][number];
type Pkg = Packages["packages"][number];
type Observation = Observations["observations"][number];

const PAGE = 100;

export function EvidenceSummary({ evidence }: { evidence: Evidence }) {
	const observationEvidence = evidence.schema === "hexu.scan.observations.v1";
	const scopeValue = evidence.input_scope || evidence.schema;
	const rows: [string, ReactNode][] = [
		[
			"Scan",
			<Link className="link" to={`/scans/${evidence.scan_request_id}`}>
				{shortSHA(evidence.scan_request_id, 8)}
			</Link>,
		],
		[
			"Normalized digest",
			<span className="row-actions" key="digest">
				<code title={evidence.normalized_sha256}>{shortSHA(evidence.normalized_sha256, 16)}</code>
				<CopyButton value={evidence.normalized_sha256} label="Copy digest" />
			</span>,
		],
		[
			"Completeness",
			evidence.truncated ? (
				<span className="errtext">Scanner output flagged truncated</span>
			) : (
				"Complete normalized output"
			),
		],
	];
	if (evidence.warnings.length > 0)
		rows.push([
			"Warnings",
			<div className="warnlist">
				{evidence.warnings.map((w) => (
					<div key={w}>{w}</div>
				))}
			</div>,
		]);
	return (
		<div className="pad stack-sm">
			<div className="figures">
				<div className="figure">
					<span>Packages</span>
					<strong>{evidence.package_count.toLocaleString()}</strong>
				</div>
				<div className="figure" data-tone={evidence.finding_count > 0 ? "warn" : undefined}>
					<span>{observationEvidence ? "Observations" : "Findings"}</span>
					<strong>{evidence.finding_count.toLocaleString()}</strong>
				</div>
				<div className="figure">
					<span>{evidence.input_scope ? "Input scope" : "Schema"}</span>
					<strong className="figure-text min-w-0">
						<code className="text-[12px] block truncate" title={scopeValue}>
							{scopeValue}
						</code>
					</strong>
				</div>
				<div className="figure">
					<span>Finished</span>
					<strong className="figure-text">
						<Time value={evidence.finished_at} />
					</strong>
				</div>
			</div>
			<KV rows={rows} />
		</div>
	);
}

function formatSeverityLabel(value: string): string {
	const upper = value.trim().toUpperCase();
	switch (upper) {
		case "CRITICAL":
			return "Critical";
		case "HIGH":
			return "High";
		case "MEDIUM":
			return "Medium";
		case "MODERATE":
			return "Moderate";
		case "LOW":
			return "Low";
		case "UNKNOWN":
			return "Unscored";
		default: {
			const clean = value.trim().toLowerCase();
			return clean.length > 0 ? clean.charAt(0).toUpperCase() + clean.slice(1) : value;
		}
	}
}

const ESTIMATED_SEVERITY_TITLE =
	"Estimated by HEXU from the RustSec advisory category: no CVSS score or rating exists upstream";

export function Severity({
	value,
	baseSeverity,
	source,
}: {
	value?: string | null;
	baseSeverity?: string | null;
	source?: string | null;
}) {
	if (!value) return <span className="muted">Not reported</span>;
	const normalized = value.trim().toUpperCase();
	const baseNorm = baseSeverity?.trim().toUpperCase() ?? "";
	const escalated = baseNorm !== "" && baseNorm !== normalized;
	const estimated = source === "estimated_category";
	const tooltip =
		normalized === "UNKNOWN"
			? "UNKNOWN: no advisory source rates this vulnerability"
			: escalated
				? `${value} (escalated from ${baseSeverity} by organization severity policy)`
				: estimated
					? ESTIMATED_SEVERITY_TITLE
					: value;
	const badge = (
		<span className={`sev ${severityClass(value)}`} title={tooltip}>
			<i aria-hidden="true" />
			<span>{formatSeverityLabel(value)}</span>
		</span>
	);
	const estimate = estimated ? (
		<span className="sev-escalated" title={ESTIMATED_SEVERITY_TITLE}>
			est.
		</span>
	) : null;
	if (!escalated && !estimate) return badge;
	return (
		<span className="inline-flex items-center gap-1.5 flex-wrap">
			{badge}
			{estimate}
			{escalated ? (
				<span
					className="sev-escalated"
					title={`Escalated from ${formatSeverityLabel(baseSeverity!)} by organization severity policy`}
				>
					↑ {formatSeverityLabel(baseSeverity!)}
				</span>
			) : null}
		</span>
	);
}

const REACHABILITY_META: Record<
	string,
	{ label: string; tone: "err" | "live" | "ok" | "outline"; dot?: boolean }
> = {
	reachable: { label: "Reachable", tone: "err", dot: true },
	imported: { label: "Imported", tone: "live", dot: true },
	unreachable: { label: "Unreachable", tone: "ok" },
};

export function ReachabilityBadge({
	value,
	source,
}: {
	value?: string | null;
	source?: string | null;
}) {
	const key = (value ?? "").trim().toLowerCase();
	const meta = REACHABILITY_META[key];
	const tip = source ? `${key || "unknown"} (${source})` : key || undefined;
	if (!meta) {
		return (
			<span className="muted" title={tip}>
				—
			</span>
		);
	}
	return (
		<Tag tone={meta.tone} dot={meta.dot} title={tip}>
			{meta.label}
		</Tag>
	);
}

const RANGE_EVALUATION_LABELS: Record<string, string> = {
	confirmed_declared_version: "confirmed by declared affected version",
	confirmed_semver_range: "confirmed by HEXU semver range evaluation",
	not_affected_semver_range: "outside the semver ranges in scanner evidence",
	confirmed_ecosystem_range: "confirmed by HEXU ecosystem range evaluation",
	not_affected_ecosystem_range: "outside the ecosystem ranges in scanner evidence",
	unaudited_no_range_evidence: "no affected-range evidence",
	unaudited_unsupported_range: "range type not independently auditable",
	unaudited_unsupported_version: "version syntax not independently auditable",
};

function RangeEvaluation({ finding }: { finding: Finding }) {
	if (!finding.range_evaluation) return null;
	const label = RANGE_EVALUATION_LABELS[finding.range_evaluation] ?? finding.range_evaluation;
	const count = finding.affected_ranges.length;
	return (
		<div
			className="cell-sub"
			title={`${finding.range_evaluation}; ${count} affected range${count === 1 ? "" : "s"} preserved`}
		>
			range evidence: {label}
		</div>
	);
}

export function FindingsTable({
	findings,
	empty,
	action,
}: {
	findings: Finding[];
	empty: string;
	action?: (finding: Finding) => ReactNode;
}) {
	if (findings.length === 0)
		return (
			<EmptyState
				icon={<ShieldCheck size={18} strokeWidth={1.6} />}
				title="No findings"
				hint={empty}
			/>
		);
	return (
		<Table<Finding>
			testId="findings"
			rows={findings}
			rowKey={(f) => `${f.package_purl}|${f.vulnerability_id}|${f.source_path}`}
			minWidth={900}
			columns={[
				{
					key: "vuln",
					label: "Vulnerability",
					primary: true,
					render: (f) => (
						<>
							<a
								className="link mono"
								href={`https://osv.dev/vulnerability/${encodeURIComponent(f.vulnerability_id)}`}
								target="_blank"
								rel="noreferrer"
							>
								{f.vulnerability_id}
							</a>
							{f.summary && (
								<div className="cell-sub" title={f.summary}>
									{f.summary}
								</div>
							)}
							{f.aliases.length > 0 && (
								<div className="cell-sub mono">{f.aliases.slice(0, 3).join(" · ")}</div>
							)}
							<RangeEvaluation finding={f} />
						</>
					),
				},
				{
					key: "sev",
					label: "Severity",
					render: (f) => <Severity value={f.severity} source={f.severity_source} />,
				},
				{
					key: "pkg",
					label: "Package",
					render: (f) => (
						<>
							<div className="cell-main">{f.package_name}</div>
							<div className="cell-sub mono">
								{f.package_version} · {f.ecosystem}
							</div>
							{f.reachability && f.reachability !== "unknown" ? (
								<div className="row-actions mt-1">
									<ReachabilityBadge value={f.reachability} source={f.reachability_source} />
								</div>
							) : (
								f.called !== null &&
								f.called !== undefined && (
									<div className="cell-sub">
										call analysis: {f.called ? "called" : "not called"}
									</div>
								)
							)}
						</>
					),
				},
				{
					key: "fixed",
					label: "Fixed in",
					render: (f) =>
						f.fixed_versions.length > 0 ? (
							<code>{f.fixed_versions.join(", ")}</code>
						) : (
							<span className="muted">none reported</span>
						),
				},
				{
					key: "src",
					label: "Source",
					render: (f) => <code className="path">{f.source_path}</code>,
				},
				...(action ? [{ key: "vex", label: "VEX / triage", render: action }] : []),
			]}
		/>
	);
}

export function PackagesTable({ packages }: { packages: Pkg[] }) {
	return (
		<Table<Pkg>
			testId="scan-packages"
			rows={packages}
			rowKey={(p) => `${p.purl}|${p.source_path}`}
			minWidth={760}
			columns={[
				{
					key: "pkg",
					label: "Package",
					primary: true,
					render: (p) => (
						<>
							<div className="cell-main">{p.name}</div>
							<div className="cell-sub mono" title={p.purl}>
								{p.purl}
							</div>
						</>
					),
				},
				{ key: "version", label: "Version", render: (p) => <code>{p.version}</code> },
				{ key: "eco", label: "Ecosystem", render: (p) => p.ecosystem },
				{
					key: "scope",
					label: "Scope",
					render: (p) =>
						p.dependency_groups.length > 0 ? (
							p.dependency_groups.join(", ")
						) : (
							<span className="muted">unspecified</span>
						),
				},
				{
					key: "src",
					label: "Source",
					render: (p) => <code className="path">{p.source_path}</code>,
				},
			]}
		/>
	);
}

function ObservationsTable({
	observations,
	scanType,
}: {
	observations: Observation[];
	scanType: string;
}) {
	if (observations.length === 0)
		return (
			<EmptyState
				icon={<ShieldCheck size={18} strokeWidth={1.6} />}
				title={
					scanType === "misconfiguration-detection"
						? "No misconfigurations"
						: "No secret detections"
				}
				hint={
					scanType === "misconfiguration-detection"
						? "Trivy reported no failing policy rows in materialized IaC configuration inputs. This is not full-IaC coverage."
						: "Trivy reported no secrets in materialized dependency files and recognized configuration inputs. This is not whole-repository coverage."
				}
			/>
		);
	return (
		<Table<Observation>
			testId="scan-observations"
			rows={observations}
			rowKey={(o) => `${o.observation_id}|${o.source_path}|${o.start_line}|${o.match_offset}`}
			minWidth={900}
			columns={[
				{
					key: "rule",
					label: "Detection",
					primary: true,
					render: (o) => (
						<>
							<div className="cell-main">{o.title}</div>
							<div className="cell-sub mono">
								{o.observation_id}
								{o.category ? ` · ${o.category}` : ""}
							</div>
						</>
					),
				},
				{ key: "sev", label: "Severity", render: (o) => <Severity value={o.severity} /> },
				{
					key: "location",
					label: "Location",
					render: (o) => (
						<>
							<code className="path">{o.source_path}</code>
							<div className="cell-sub mono">
								{o.start_line === 0 ? (
									"file-level"
								) : (
									<>
										line{o.start_line === o.end_line ? "" : "s"} {o.start_line}
										{o.end_line !== o.start_line ? `-${o.end_line}` : ""}
									</>
								)}
							</div>
						</>
					),
				},
				{
					key: "match",
					label: "Redacted match",
					render: (o) => <code className="path">{o.redacted_match}</code>,
				},
			]}
		/>
	);
}

/** Secret observations of one scan request, paged from persisted evidence. */
export function ScanObservationsPanel({ scanId, scanType }: { scanId: string; scanType: string }) {
	const [offset, setOffset] = useState(0);
	const query = useQuery({
		queryKey: ["scan-observations", scanId, offset],
		queryFn: () =>
			api.get<Observations>(`/scan-requests/${scanId}/observations?limit=${PAGE}&offset=${offset}`),
		retry: false,
	});
	if (query.isLoading) return <PageLoading />;
	if (query.isError || !query.data) {
		return (
			<Card title="Secret scan evidence">
				<EmptyState
					title="No persisted evidence"
					hint="Evidence exists only for scans that succeeded. Failed, cancelled, queued and running scans have no observations."
				/>
			</Card>
		);
	}
	const data = query.data;
	const scopeLabel =
		data.evidence.input_scope === "full-repository"
			? "full-repository scope"
			: scanType === "misconfiguration-detection"
				? "recognized IaC scope"
				: "dependency/recognized config scope";
	return (
		<>
			<Card
				title="Evidence provenance"
				sub="Persisted from the redacted normalized observation artifact"
			>
				<EvidenceSummary evidence={data.evidence} />
			</Card>
			<Card
				title={
					scanType === "misconfiguration-detection" ? "Misconfigurations" : "Secret detections"
				}
				sub={`${data.page.total} rows · ${scopeLabel}`}
				actions={<Pager offset={offset} total={data.page.total} page={PAGE} onChange={setOffset} />}
				foot="Matches are redacted before upload. HEXU indexes rule, severity, file, line, and redacted match evidence only; raw secret bytes are not persisted."
			>
				<ObservationsTable observations={data.observations} scanType={scanType} />
			</Card>
		</>
	);
}

/** How this scan differs from the previous persisted scan of the same project. */
function DiffSummary({ diff }: { diff: Diff }) {
	if (!diff.base) {
		return (
			<Card title="Changes since previous scan">
				<p className="pad note">
					This is the first persisted scan for this repository, so there is nothing to compare
					against.
				</p>
			</Card>
		);
	}
	return (
		<Card
			title="Changes since previous scan"
			sub={
				<>
					Compared with{" "}
					<Link className="link" to={`/scans/${diff.base.scan_request_id}`}>
						scan {shortSHA(diff.base.scan_request_id, 8)}
					</Link>
					, finished <Time value={diff.base.finished_at} />
				</>
			}
		>
			<div className="pad stack-sm">
				<div className="figures">
					<div className="figure" data-tone={diff.added_total > 0 ? "err" : undefined}>
						<span>New findings</span>
						<strong>{diff.added_total}</strong>
					</div>
					<div className="figure" data-tone={diff.resolved_total > 0 ? "ok" : undefined}>
						<span>Resolved</span>
						<strong>{diff.resolved_total}</strong>
					</div>
					<div className="figure">
						<span>Unchanged</span>
						<strong>{diff.unchanged_total}</strong>
					</div>
				</div>
				<p className="note">
					New and resolved describe differences between two evidence sets. They can come from
					changed manifests or from an updated vulnerability database.
				</p>
			</div>
		</Card>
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
		queryFn: () =>
			api.get<Findings & Packages>(
				`/scan-requests/${scanId}/${view === "packages" ? "packages" : "findings"}?limit=${PAGE}&offset=${offset}`,
			),
		retry: false,
	});
	const diffQuery = useQuery({
		queryKey: ["scan-diff", scanId],
		queryFn: () => api.get<Diff>(`/scan-requests/${scanId}/diff`),
		retry: false,
	});
	if (query.isLoading) return <PageLoading />;
	if (query.isError || !query.data) {
		return (
			<Card title="Scan evidence">
				<EmptyState
					title="No persisted evidence"
					hint="Evidence exists only for scans that succeeded. Failed, cancelled, queued and running scans have no findings."
				/>
			</Card>
		);
	}
	const data = query.data;
	const diff = diffQuery.data;
	const total = data.page.total;
	const diffRows =
		view === "added" ? diff?.added : view === "resolved" ? diff?.resolved : undefined;
	const diffTotal = view === "added" ? (diff?.added_total ?? 0) : (diff?.resolved_total ?? 0);
	const options: { id: View; label: string; count?: number }[] = [
		{ id: "findings", label: "Findings", count: data.evidence.finding_count },
	];
	if (diff?.base)
		options.push(
			{ id: "added", label: "New", count: diff.added_total },
			{ id: "resolved", label: "Resolved", count: diff.resolved_total },
		);
	options.push({ id: "packages", label: "Packages", count: data.evidence.package_count });
	return (
		<>
			<div className="grid-2">
				<Card title="Evidence provenance" sub="Persisted from the normalized artifact">
					<EvidenceSummary evidence={data.evidence} />
				</Card>
				{diff && <DiffSummary diff={diff} />}
			</div>
			<Card
				title={
					{
						findings: "Findings",
						added: "New findings",
						resolved: "Resolved findings",
						packages: "Packages",
					}[view]
				}
				sub={
					paged
						? `${total} rows`
						: `${diffTotal} rows${diffTotal > (diffRows?.length ?? 0) ? `, first ${diffRows?.length} shown` : ""}`
				}
				actions={
					<>
						<Segmented
							label="Evidence view"
							value={view}
							options={options}
							onChange={(v) => {
								setView(v);
								setOffset(0);
							}}
						/>
						{paged && <Pager offset={offset} total={total} page={PAGE} onChange={setOffset} />}
					</>
				}
			>
				{view === "findings" && (
					<FindingsTable
						findings={data.findings}
						empty="OSV-Scanner reported no vulnerabilities for the scanned manifests. This is evidence about those manifests at that commit only."
					/>
				)}
				{view === "packages" && <PackagesTable packages={data.packages} />}
				{diffRows && (
					<FindingsTable
						findings={diffRows}
						empty={
							view === "added"
								? "No findings are new compared with the previous scan."
								: "No findings from the previous scan are absent from this one."
						}
					/>
				)}
			</Card>
		</>
	);
}
