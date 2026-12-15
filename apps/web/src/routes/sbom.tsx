import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Download, FileText, Upload } from "lucide-react";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { scanTypeLabel, shortSHA } from "../lib/format";
import { useDebouncedValue } from "../lib/hooks";
import {
	Button,
	ButtonLink,
	Card,
	EmptyState,
	Input,
	Notice,
	PageHeader,
	PageLoading,
	Pager,
	Segmented,
	Stat,
	Stats,
	StatusTag,
	Table,
	Tag,
	Time,
} from "../components/ui";

type SBOMCatalog = ResponseOf<"/sboms", "get">;
type SBOMEntry = SBOMCatalog["sboms"][number];
type SBOMDiff = ResponseOf<"/scan-requests/{id}/sbom/diff", "get">;
type DiffPackage = SBOMDiff["added"][number];
type Projects = ResponseOf<"/projects", "get">;
type SBOMImportResponse = ResponseOf<"/projects/{id}/sboms/import", "post">;
type ComplianceReport = ResponseOf<"/reports/compliance", "get">;
type ExecutiveReport = ResponseOf<"/reports/executive", "get">;
type ComplianceProfile = ComplianceReport["profile"];
const COMPLIANCE_PROFILES: { id: ComplianceProfile; label: string }[] = [
	{ id: "cra", label: "Cyber Resilience Act (CRA)" },
	{ id: "nis2", label: "NIS2" },
	{ id: "soc2", label: "SOC 2" },
	{ id: "iso27001", label: "ISO 27001" },
	{ id: "ntia", label: "NTIA minimum elements" },
];

const PAGE_OPTIONS = [25, 50, 100];

function optionLabel(entry: SBOMEntry): string {
	return `${entry.project_name} · ${entry.engine_name} ${entry.engine_version} · ${shortSHA(entry.commit_sha)} (${entry.package_count} pkgs)`;
}

function SBOMDiffRows({ rows, empty }: { rows: DiffPackage[]; empty: string }) {
	if (rows.length === 0) return <p className="note">{empty}</p>;
	return (
		<Table<DiffPackage>
			rows={rows}
			rowKey={(row) => `${row.purl}:${row.source_path}`}
			minWidth={0}
			columns={[
				{
					key: "pkg",
					label: "Package",
					primary: true,
					render: (row) => (
						<>
							<div className="cell-main">
								{row.name} <code className="muted">{row.version}</code>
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
					key: "purl",
					label: "Package URL",
					render: (row) => <code className="cell-sub">{row.purl}</code>,
				},
			]}
		/>
	);
}

export function SBOMPage() {
	const { user } = useAuth();
	const qc = useQueryClient();
	const [projectID, setProjectID] = useState("");
	const [scanType, setScanType] = useState("");
	const [search, setSearch] = useState("");
	const debouncedSearch = useDebouncedValue(search.trim(), 220);
	const [latestOnly, setLatestOnly] = useState(true);
	const [pageSize, setPageSize] = useState(25);
	const [offset, setOffset] = useState(0);
	const [selectedHead, setSelectedHead] = useState("");
	const [selectedBase, setSelectedBase] = useState("");
	const [importProjectID, setImportProjectID] = useState("");
	const [importFile, setImportFile] = useState<File | null>(null);
	const [fileInputKey, setFileInputKey] = useState(0);
	const [showImport, setShowImport] = useState(false);
	const [complianceProfile, setComplianceProfile] = useState<ComplianceProfile>("cra");
	const executive = useQuery({
		queryKey: ["executive-report"],
		queryFn: () => api.get<ExecutiveReport>("/reports/executive"),
		refetchInterval: 60000,
	});
	const compliance = useQuery({
		queryKey: ["compliance-report", complianceProfile],
		queryFn: () =>
			api.get<ComplianceReport>(
				`/reports/compliance?profile=${encodeURIComponent(complianceProfile)}`,
			),
		refetchInterval: 60000,
	});

	const params = new URLSearchParams({ limit: String(pageSize), offset: String(offset) });
	if (projectID) params.set("project_id", projectID);
	if (scanType) params.set("scan_type", scanType);
	if (debouncedSearch) params.set("q", debouncedSearch);
	if (latestOnly) params.set("latest_only", "true");

	const catalog = useQuery({
		queryKey: ["sboms", projectID, scanType, debouncedSearch, latestOnly, pageSize, offset],
		queryFn: () => api.get<SBOMCatalog>(`/sboms?${params}`),
		placeholderData: (prev) => prev,
	});
	const projects = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
	});
	const projectList = projects.data?.projects ?? [];
	const effectiveImportProjectID = importProjectID || projectList[0]?.id || "";
	const canOperate = user?.role === "admin" || user?.role === "owner";

	const importMutation = useMutation({
		mutationFn: async () => {
			if (!effectiveImportProjectID) throw new Error("Select a target project first.");
			if (!importFile) throw new Error("Choose a CycloneDX or SPDX JSON file to upload.");
			const text = await importFile.text();
			return api.postRaw<SBOMImportResponse>(
				`/projects/${encodeURIComponent(effectiveImportProjectID)}/sboms/import`,
				text,
			);
		},
		onSuccess: () => {
			setImportFile(null);
			setFileInputKey((k) => k + 1);
			void qc.invalidateQueries({ queryKey: ["sboms"] });
		},
	});

	const rows = catalog.data?.sboms ?? [];
	const total = catalog.data?.page.total ?? 0;
	const summary = catalog.data?.summary;

	const headID = rows.some((r) => r.scan_request_id === selectedHead)
		? selectedHead
		: (rows[0]?.scan_request_id ?? "");
	const baseID = rows.some(
		(r) => r.scan_request_id === selectedBase && r.scan_request_id !== headID,
	)
		? selectedBase
		: (rows.find((r) => r.scan_request_id !== headID)?.scan_request_id ?? "");

	const diff = useQuery({
		queryKey: ["sbom-diff", headID, baseID],
		queryFn: () =>
			api.get<SBOMDiff>(
				`/scan-requests/${encodeURIComponent(headID)}/sbom/diff?base=${encodeURIComponent(baseID)}`,
			),
		enabled: headID.length > 0 && baseID.length > 0 && headID !== baseID,
	});

	if (catalog.isLoading && !catalog.data) return <PageLoading />;

	const syftCount = summary?.syft_count ?? 0;
	const osvCount = summary?.dependency_scan_count ?? 0;
	const projectsCovered = summary?.projects_covered ?? 0;
	const anyFilter = projectID !== "" || scanType !== "" || debouncedSearch !== "" || !latestOnly;

	return (
		<>
			<PageHeader
				title="SBOM"
				desc="CycloneDX 1.6 and SPDX 2.3 software bills of materials."
				actions={
					<div className="actions-row">
						{canOperate && (
							<Button
								size="sm"
								variant={showImport ? "default" : "primary"}
								onClick={() => setShowImport((prev) => !prev)}
							>
								<Upload size={13} strokeWidth={1.8} aria-hidden="true" />
								{showImport ? "Hide import" : "Import SBOM"}
							</Button>
						)}
						<ButtonLink to="/projects" size="sm">
							Open projects
						</ButtonLink>
						<ButtonLink to="/scans" size="sm">
							Browse scans
						</ButtonLink>
					</div>
				}
			/>
			<Stats label="SBOM catalog summary">
				<Stat
					label="Exportable SBOMs"
					value={summary?.total ?? total}
					hint={latestOnly ? "Latest per repository" : "All persisted scans"}
				/>
				<Stat label="Syft SBOMs" value={syftCount} tone={syftCount > 0 ? "ok" : undefined} />
				<Stat label="OSV dependency scans" value={osvCount} />
				<Stat label="Projects covered" value={projectsCovered} />
			</Stats>

			{canOperate && showImport && (
				<Card
					title="Import external SBOM"
					sub="Upload CycloneDX 1.4-1.7 or SPDX 2.2-2.3 JSON without inventing findings"
				>
					<form
						className="pad stack-sm"
						onSubmit={(event) => {
							event.preventDefault();
							importMutation.mutate();
						}}
					>
						<div className="inline-controls">
							<select
								className="input w-64 max-w-full"
								aria-label="Import target project"
								value={effectiveImportProjectID}
								onChange={(event) => setImportProjectID(event.target.value)}
							>
								{projectList.length === 0 && <option value="">No active projects</option>}
								{projectList.map((p) => (
									<option key={p.id} value={p.id}>
										{p.repo_full_name}
									</option>
								))}
							</select>
							<input
								key={fileInputKey}
								className="input"
								type="file"
								accept=".json,application/json"
								aria-label="SBOM JSON file"
								onChange={(event) => setImportFile(event.target.files?.[0] ?? null)}
							/>
							<Button
								type="submit"
								variant="primary"
								size="sm"
								disabled={!effectiveImportProjectID || !importFile || importMutation.isPending}
							>
								<Upload size={13} strokeWidth={1.8} aria-hidden="true" />
								{importMutation.isPending ? "Importing…" : "Import SBOM"}
							</Button>
						</div>
						{importMutation.isError && (
							<Notice tone="err">
								{importMutation.error instanceof APIError
									? importMutation.error.message
									: importMutation.error instanceof Error
										? importMutation.error.message
										: "Could not import SBOM."}
							</Notice>
						)}
						{importMutation.isSuccess && (
							<Notice tone="ok">
								Imported {importMutation.data.evidence.package_count} packages into{" "}
								<Link className="link" to={`/scans/${importMutation.data.scan_request.id}`}>
									scan {shortSHA(importMutation.data.scan_request.id, 8)}
								</Link>
								.
							</Notice>
						)}
					</form>
				</Card>
			)}

			<Card
				title="Persisted SBOM inventory"
				sub="Generated strictly from verified scan evidence"
				actions={
					<Pager
						offset={offset}
						total={total}
						page={pageSize}
						onChange={setOffset}
						pageSizeOptions={PAGE_OPTIONS}
						onPageSizeChange={(n) => {
							setOffset(0);
							setPageSize(n);
						}}
					/>
				}
			>
				<div className="card-toolbar">
					<div className="toolbar-row">
						<Input
							type="search"
							className="toolbar-search"
							placeholder="Search repository, scanner, or commit…"
							aria-label="Search persisted SBOMs"
							spellCheck={false}
							value={search}
							onChange={(event) => {
								setOffset(0);
								setSearch(event.target.value);
							}}
						/>
						<select
							className="input"
							value={projectID}
							onChange={(event) => {
								setOffset(0);
								setProjectID(event.target.value);
							}}
							aria-label="Filter by project"
						>
							<option value="">All projects</option>
							{(projects.data?.projects ?? []).map((p) => (
								<option key={p.id} value={p.id}>
									{p.repo_full_name}
								</option>
							))}
						</select>
						<select
							className="input"
							value={scanType}
							onChange={(event) => {
								setOffset(0);
								setScanType(event.target.value);
							}}
							aria-label="Filter by scan type"
						>
							<option value="">All scan types</option>
							<option value="sbom-analysis">Syft SBOM</option>
							<option value="dependency-vulnerabilities">OSV dependency scan</option>
						</select>
					</div>
					<div className="toolbar-facets">
						<button
							type="button"
							className="facet-chip"
							aria-pressed={latestOnly}
							data-testid="sbom-latest-toggle"
							onClick={() => {
								setOffset(0);
								setLatestOnly((prev) => !prev);
							}}
						>
							<span>Latest per repo</span>
						</button>
						{anyFilter && (
							<Button
								size="sm"
								variant="ghost"
								onClick={() => {
									setOffset(0);
									setProjectID("");
									setScanType("");
									setSearch("");
									setLatestOnly(true);
								}}
							>
								Reset
							</Button>
						)}
					</div>
				</div>

				{rows.length === 0 ? (
					<EmptyState
						icon={<FileText size={20} strokeWidth={1.6} aria-hidden="true" />}
						title="No persisted SBOM evidence yet"
						hint="Run a dependency-vulnerability or Syft sbom-analysis scan on an inventoried project to unlock deterministic CycloneDX and SPDX exports."
					/>
				) : (
					<Table<SBOMEntry>
						rows={rows}
						rowKey={(row) => row.scan_request_id}
						minWidth={0}
						columns={[
							{
								key: "project",
								label: "Repository",
								primary: true,
								render: (row) => (
									<>
										<Link className="link cell-main" to={`/projects/${row.project_id}`}>
											{row.project_name}
										</Link>
										<div className="cell-sub">
											<Link className="link mono" to={`/scans/${row.scan_request_id}`}>
												{shortSHA(row.scan_request_id, 8)}
											</Link>{" "}
											· commit <code>{shortSHA(row.commit_sha, 10)}</code>
										</div>
									</>
								),
							},
							{
								key: "engine",
								label: "Source",
								render: (row) => (
									<>
										<div className="cell-main">{scanTypeLabel(row.scan_type)}</div>
										<div className="cell-sub mono">
											{row.engine_name} {row.engine_version}
										</div>
									</>
								),
							},
							{
								key: "pkgs",
								label: "Packages",
								nowrap: true,
								render: (row) => (
									<>
										<span className="num">{row.package_count.toLocaleString()}</span>
										{row.truncated && (
											<div className="cell-sub">
												<Tag tone="warn">truncated</Tag>
											</div>
										)}
									</>
								),
							},
							{
								key: "finished",
								label: "Finished",
								nowrap: true,
								render: (row) => <Time value={row.finished_at} />,
							},
							{
								key: "export",
								label: "Export",
								align: "right" as const,
								nowrap: true,
								render: (row) =>
									row.truncated ? (
										<span className="muted">Export blocked (truncated evidence)</span>
									) : (
										<div className="actions-row">
											<a
												className="btn btn-sm btn-ghost"
												href={`/api/v1/scan-requests/${row.scan_request_id}/sbom?format=cyclonedx`}
												download
											>
												<Download size={13} strokeWidth={1.8} aria-hidden="true" />
												CycloneDX 1.6
											</a>
											<a
												className="btn btn-sm btn-ghost"
												href={`/api/v1/scan-requests/${row.scan_request_id}/sbom?format=spdx`}
												download
											>
												<Download size={13} strokeWidth={1.8} aria-hidden="true" />
												SPDX 2.3
											</a>
										</div>
									),
							},
						]}
					/>
				)}
			</Card>

			<Card
				title="Executive security report"
				sub="Posture KPIs and 30-day deltas from today's snapshot of latest scans"
				actions={
					<div className="actions-row">
						<a className="btn btn-sm" href="/api/v1/reports/executive" download>
							<Download size={13} strokeWidth={1.8} aria-hidden="true" />
							Download JSON
						</a>
						<a
							className="btn btn-sm btn-ghost"
							href="/api/v1/reports/executive?format=html"
							target="_blank"
							rel="noreferrer"
						>
							<FileText size={13} strokeWidth={1.8} aria-hidden="true" />
							Printable HTML report
						</a>
					</div>
				}
			>
				{executive.isLoading ? (
					<p className="pad note">Building executive report…</p>
				) : executive.isError ? (
					<div className="pad">
						<Notice tone="err">
							{executive.error instanceof APIError
								? executive.error.message
								: "Could not load executive report."}
						</Notice>
					</div>
				) : executive.data ? (
					<div className="pad">
						<div className="figures" role="group" aria-label="Executive posture summary">
							<div className="figure">
								<span>Findings</span>
								<strong>{executive.data.snapshot.total_findings.toLocaleString()}</strong>
							</div>
							<div
								className="figure"
								data-tone={executive.data.snapshot.critical > 0 ? "err" : undefined}
							>
								<span>Critical</span>
								<strong>{executive.data.snapshot.critical.toLocaleString()}</strong>
							</div>
							<div
								className="figure"
								data-tone={executive.data.snapshot.kev_count > 0 ? "err" : undefined}
							>
								<span>KEV</span>
								<strong>{executive.data.snapshot.kev_count.toLocaleString()}</strong>
							</div>
							<div className="figure">
								<span>Scanned</span>
								<strong>
									{executive.data.snapshot.scanned_projects}/
									{executive.data.snapshot.total_projects}
								</strong>
							</div>
							<div className="figure">
								<span>Policy compliance</span>
								<strong>
									{executive.data.policy_compliance_pct != null
										? `${executive.data.policy_compliance_pct.toFixed(1)}%`
										: "—"}
								</strong>
							</div>
							<div className="figure">
								<span>Remediated (7d)</span>
								<strong>{executive.data.snapshot.remediated_7d.toLocaleString()}</strong>
							</div>
							<div className="figure">
								<span>Avg remediation</span>
								<strong>
									{executive.data.snapshot.avg_remediation_hours != null
										? `${executive.data.snapshot.avg_remediation_hours.toFixed(1)}h`
										: "—"}
								</strong>
							</div>
						</div>
						<p className="cell-sub" style={{ marginTop: 8 }}>
							<span className="num">
								30d Δ: findings {executive.data.summary.delta_total_findings >= 0 ? "+" : ""}
								{executive.data.summary.delta_total_findings} · critical{" "}
								{executive.data.summary.delta_critical >= 0 ? "+" : ""}
								{executive.data.summary.delta_critical} · high{" "}
								{executive.data.summary.delta_high >= 0 ? "+" : ""}
								{executive.data.summary.delta_high} · KEV{" "}
								{executive.data.summary.delta_kev >= 0 ? "+" : ""}
								{executive.data.summary.delta_kev}
							</span>{" "}
							· generated {executive.data.generated_at.slice(0, 10)}
						</p>
						{executive.data.top_projects.length > 0 && (
							<p className="cell-sub">
								Most affected:{" "}
								{executive.data.top_projects
									.slice(0, 3)
									.map((p) => p.repo_full_name)
									.join(", ")}
							</p>
						)}
					</div>
				) : null}
			</Card>

			<Card
				title="Compliance Evidence Profiles"
				sub="Evidence-backed checks — missing evidence is reported, never passed"
				actions={
					<div className="actions-row">
						<Segmented<ComplianceProfile>
							label="Compliance framework profile"
							value={complianceProfile}
							onChange={setComplianceProfile}
							options={COMPLIANCE_PROFILES.map((p) => ({ id: p.id, label: p.label }))}
						/>
						<a
							className="btn btn-sm"
							href={`/api/v1/reports/compliance?profile=${encodeURIComponent(complianceProfile)}`}
							download
						>
							<Download size={13} strokeWidth={1.8} aria-hidden="true" />
							Download JSON
						</a>
					</div>
				}
			>
				{compliance.isLoading ? (
					<p className="pad note">Evaluating compliance profile…</p>
				) : compliance.isError ? (
					<div className="pad">
						<Notice tone="err">
							{compliance.error instanceof APIError
								? compliance.error.message
								: "Could not load compliance report."}
						</Notice>
					</div>
				) : compliance.data ? (
					<>
						<div className="pad">
							<div className="figures" role="group" aria-label="Compliance check summary">
								<div className="figure" data-tone="ok">
									<span>Pass</span>
									<strong>{compliance.data.counts.pass ?? 0}</strong>
								</div>
								<div className="figure" data-tone="warn">
									<span>Partial</span>
									<strong>{compliance.data.counts.partial ?? 0}</strong>
								</div>
								<div className="figure" data-tone="err">
									<span>Fail</span>
									<strong>{compliance.data.counts.fail ?? 0}</strong>
								</div>
								<div className="figure">
									<span>Missing evidence</span>
									<strong>{compliance.data.counts.missing_evidence ?? 0}</strong>
								</div>
							</div>
							<p className="cell-sub" style={{ marginTop: 8 }}>
								{COMPLIANCE_PROFILES.find((p) => p.id === compliance.data!.profile)?.label ??
									compliance.data.profile}{" "}
								· generated <Time value={compliance.data.generated_at} /> ·{" "}
								{compliance.data.checks.length} checks
							</p>
						</div>
						{compliance.data.checks.length === 0 ? (
							<EmptyState
								title="No checks in this profile"
								hint="The API returned no checks for the selected profile."
							/>
						) : (
							<div className="pad-top" style={{ paddingLeft: 20, paddingRight: 20 }}>
								{compliance.data.checks.map((check) => (
									<div className="compliance-check" key={check.id}>
										<details
											className="disclosure"
											style={{ border: 0, background: "transparent" }}
										>
											<summary
												className="disclosure-summary disclosure-head"
												style={{ paddingLeft: 0, paddingRight: 0 }}
											>
												<span className="row-actions">
													<StatusTag status={check.status} />
													<span className="disclosure-title">{check.title}</span>
												</span>
												<span className="muted text-[12px]">{check.id}</span>
											</summary>
											<div className="disclosure-body" style={{ paddingLeft: 0, paddingRight: 0 }}>
												<p className="note">{check.detail}</p>
												{check.frameworks.length > 0 && (
													<div className="row-actions">
														{check.frameworks.map((f) => (
															<Tag key={f} tone="outline">
																{f}
															</Tag>
														))}
													</div>
												)}
												<pre className="pre">{JSON.stringify(check.evidence, null, 2)}</pre>
											</div>
										</details>
									</div>
								))}
							</div>
						)}
					</>
				) : null}
			</Card>

			<Card
				title="Compare SBOMs"
				sub="Cross-scan persisted package delta keyed by PURL and manifest path"
				actions={
					rows.length >= 2 && (
						<div className="inline-controls">
							<select
								className="input"
								value={baseID}
								onChange={(event) => setSelectedBase(event.target.value)}
								aria-label="Base SBOM"
							>
								{rows.map((entry) => (
									<option key={entry.scan_request_id} value={entry.scan_request_id}>
										Base: {optionLabel(entry)}
									</option>
								))}
							</select>
							<select
								className="input"
								value={headID}
								onChange={(event) => setSelectedHead(event.target.value)}
								aria-label="Head SBOM"
							>
								{rows.map((entry) => (
									<option key={entry.scan_request_id} value={entry.scan_request_id}>
										Head: {optionLabel(entry)}
									</option>
								))}
							</select>
						</div>
					)
				}
			>
				{rows.length < 2 ? (
					<EmptyState
						title="Two SBOM exports required"
						hint="Run at least two scans across your repositories to compare package deltas."
					/>
				) : baseID === headID ? (
					<EmptyState
						title="Select two distinct SBOMs"
						hint="Choose different base and head scan runs to compute package differences."
					/>
				) : diff.isLoading ? (
					<p className="pad note">Comparing SBOM package evidence…</p>
				) : diff.error instanceof Error ? (
					<EmptyState title="Comparison unavailable" hint={diff.error.message} />
				) : diff.data ? (
					<>
						<div className="pad">
							<div className="figures" role="group" aria-label="SBOM package delta">
								<div className="figure" data-tone={diff.data.added_total > 0 ? "ok" : undefined}>
									<span>Added</span>
									<strong>{diff.data.added_total}</strong>
								</div>
								<div
									className="figure"
									data-tone={diff.data.removed_total > 0 ? "warn" : undefined}
								>
									<span>Removed</span>
									<strong>{diff.data.removed_total}</strong>
								</div>
								<div className="figure">
									<span>Unchanged</span>
									<strong>{diff.data.unchanged_total}</strong>
								</div>
							</div>
						</div>
						<div className="diff-grid">
							<section className="diff-section">
								<div className="diff-section-head">
									<h3>Added packages</h3>
									<Tag tone="outline">{diff.data.added_total}</Tag>
								</div>
								<SBOMDiffRows rows={diff.data.added} empty="No added packages in head SBOM." />
							</section>
							<section className="diff-section">
								<div className="diff-section-head">
									<h3>Removed packages</h3>
									<Tag tone="outline">{diff.data.removed_total}</Tag>
								</div>
								<SBOMDiffRows
									rows={diff.data.removed}
									empty="No removed packages from base SBOM."
								/>
							</section>
						</div>
						{(diff.data.added_total > diff.data.added.length ||
							diff.data.removed_total > diff.data.removed.length) && (
							<p className="muted pad-top">
								Showing the first {diff.data.list_limit} packages per category. Totals are exact.
							</p>
						)}
					</>
				) : null}
			</Card>
		</>
	);
}
