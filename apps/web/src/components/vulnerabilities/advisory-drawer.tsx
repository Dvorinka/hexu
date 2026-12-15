import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { ExternalLink, Eye } from "lucide-react";
import { api } from "../../lib/api";
import { compactVersion, shortSHA } from "../../lib/format";
import { ReachabilityBadge, Severity } from "../findings";
import { EPSSMeter, ecosystemLabel } from "../telemetry";
import { Button, Notice, PageLoading, SlideDrawer, Table, Tag } from "../ui";
import {
	ExposureTag,
	PortfolioAssessmentControl,
	type PortfolioFinding,
	type PortfolioFindingsResponse,
} from "./package-drawer";
import type { ResponseOf } from "../../lib/api";

export type PortfolioAdvisoriesResponse = ResponseOf<"/findings/advisories", "get">;
export type AdvisoryGroup = PortfolioAdvisoriesResponse["advisories"][number];

export function AdvisoryInspectorDrawer({
	advisory,
	onSaved,
	onFilterToAdvisory,
	onClose,
}: {
	advisory: AdvisoryGroup | null;
	onSaved: () => void;
	onFilterToAdvisory: (vulnID: string) => void;
	onClose: () => void;
}) {
	const findingsQuery = useQuery({
		queryKey: ["portfolio-findings", "advisory-inspector", advisory?.vulnerability_id ?? ""],
		queryFn: () => {
			if (!advisory) return Promise.resolve<PortfolioFindingsResponse | null>(null);
			const q = new URLSearchParams({
				q: advisory.vulnerability_id,
				limit: "50",
				offset: "0",
			});
			return api.get<PortfolioFindingsResponse>(`/findings?${q.toString()}`);
		},
		enabled: advisory !== null,
	});

	const matchingFindings = (findingsQuery.data?.findings ?? []).filter(
		(f) => !advisory || f.vulnerability_id === advisory.vulnerability_id,
	);

	return (
		<SlideDrawer
			open={advisory !== null}
			onClose={onClose}
			testId="advisory-inspector-drawer"
			title={
				advisory ? (
					<span className="inline-flex items-center gap-2 flex-wrap">
						<span className="mono">{advisory.vulnerability_id}</span>
						<Severity
							value={advisory.effective_severity || advisory.severity}
							baseSeverity={advisory.severity}
						/>
						{advisory.kev_exploited && <Tag tone="err">CISA KEV</Tag>}
					</span>
				) : (
					"Advisory inspector"
				)
			}
			subtitle={
				advisory && (
					<>
						{advisory.finding_count} {advisory.finding_count === 1 ? "finding" : "findings"} across{" "}
						{advisory.project_count} {advisory.project_count === 1 ? "repository" : "repositories"}{" "}
						· {advisory.package_count} {advisory.package_count === 1 ? "package" : "packages"}
					</>
				)
			}
		>
			{advisory && (
				<>
					<div className="figures">
						<div className="figure">
							<span>Max severity</span>
							<strong className="figure-text">
								<Severity
									value={advisory.effective_severity || advisory.severity}
									baseSeverity={advisory.severity}
								/>
							</strong>
						</div>
						<div className="figure">
							<span>Affected repos</span>
							<strong>{advisory.project_count.toLocaleString()}</strong>
						</div>
						<div className="figure">
							<span>Packages</span>
							<strong>{advisory.package_count.toLocaleString()}</strong>
						</div>
						<div className="figure">
							<span>Max EPSS</span>
							<strong className="figure-text">
								<EPSSMeter score={advisory.max_epss} compact />
							</strong>
						</div>
						<div className="figure" data-tone={advisory.fixable_count > 0 ? "ok" : undefined}>
							<span>Fixable findings</span>
							<strong>{advisory.fixable_count.toLocaleString()}</strong>
						</div>
					</div>

					{advisory.summary && <p className="note">{advisory.summary}</p>}

					{advisory.aliases.length > 0 && (
						<div className="row-actions">
							{advisory.aliases.map((al) => (
								<Tag key={al}>{al}</Tag>
							))}
						</div>
					)}

					<div className="row-actions">
						<Button
							size="sm"
							variant="primary"
							onClick={() => {
								onFilterToAdvisory(advisory.vulnerability_id);
								onClose();
							}}
						>
							Filter packages by advisory
						</Button>
						<a
							className="btn btn-sm"
							href={`https://osv.dev/vulnerability/${encodeURIComponent(advisory.vulnerability_id)}`}
							target="_blank"
							rel="noreferrer"
						>
							OSV advisory
							<ExternalLink size={12} strokeWidth={1.8} aria-hidden="true" />
						</a>
					</div>

					{advisory.source_keys.length > 0 && (
						<div className="stack-xs">
							<div className="section-label">Corroborating intelligence sources</div>
							<div className="row-actions">
								{advisory.source_keys.map((sk) => (
									<Link
										key={sk}
										className="tag mono text-[11px]"
										to={`/intelligence?tab=feed&source=${encodeURIComponent(sk)}&q=${encodeURIComponent(advisory.vulnerability_id)}`}
									>
										{sk}
									</Link>
								))}
							</div>
						</div>
					)}

					{advisory.project_ids.length > 0 && (
						<div className="stack-xs">
							<div className="section-label">
								Affected repositories ({advisory.project_ids.length})
							</div>
							<div className="row-actions">
								{advisory.project_ids.map((pid, idx) => (
									<Link
										key={pid}
										className="tag"
										to={`/vulnerabilities?project=${encodeURIComponent(pid)}&q=${encodeURIComponent(advisory.vulnerability_id)}&view=grouped`}
									>
										{advisory.project_names[idx] ?? shortSHA(pid, 8)}
									</Link>
								))}
							</div>
						</div>
					)}

					<div className="section-label">
						Affected findings ({findingsQuery.isLoading ? "loading…" : matchingFindings.length})
					</div>

					{findingsQuery.isLoading ? (
						<PageLoading />
					) : findingsQuery.isError ? (
						<Notice tone="err">Could not load individual findings for this advisory.</Notice>
					) : (
						<div>
							{matchingFindings.map((f) => (
								<div key={f.id} className="drawer-item">
									<div className="row-actions">
										<Link className="link font-medium" to={`/projects/${f.project_id}`}>
											{f.project_name}
										</Link>
										<code className="muted text-[12px]">
											{f.package_name}@{f.package_version}
										</code>
										<Severity
											value={f.effective_severity || f.severity}
											baseSeverity={f.severity}
											source={f.severity_source}
										/>
									</div>
									<div className="cell-sub">
										{ecosystemLabel(f.ecosystem)} · <code className="path">{f.source_path}</code>
									</div>
									<div className="row-actions">
										<span className="cell-sub mono">
											Fixed:{" "}
											{f.fixed_versions.length > 0 ? f.fixed_versions.join(", ") : "none reported"}
										</span>
										{f.open_pr_url && (
											<a
												className="tag"
												data-tone="ok"
												href={f.open_pr_url}
												target="_blank"
												rel="noreferrer"
											>
												PR #{f.open_pr_number}
											</a>
										)}
										<PortfolioAssessmentControl finding={f} onSaved={onSaved} />
									</div>
								</div>
							))}
						</div>
					)}
				</>
			)}
		</SlideDrawer>
	);
}

export { AdvisoryInspectorDrawer as AdvisoryDrawer };

export function AdvisoryGroupsTable({
	advisoryGroups,
	onInspect,
	onFilterToPackages,
}: {
	advisoryGroups: AdvisoryGroup[];
	onInspect: (a: AdvisoryGroup) => void;
	onFilterToPackages: (a: AdvisoryGroup) => void;
}) {
	return (
		<Table<AdvisoryGroup>
			testId="advisory-groups-table"
			rows={advisoryGroups}
			rowKey={(a) => a.vulnerability_id}
			minWidth={0}
			columns={[
				{
					key: "advisory",
					label: "Advisory",
					primary: true,
					render: (a) => (
						<>
							<div className="row-actions">
								<button
									type="button"
									className="link mono text-left bg-transparent border-0 p-0 cursor-pointer"
									onClick={() => onInspect(a)}
								>
									{a.vulnerability_id}
								</button>
								<Severity value={a.effective_severity || a.severity} baseSeverity={a.severity} />
								{a.kev_exploited && <Tag tone="err">KEV</Tag>}
							</div>
							{a.summary && (
								<div className="cell-sub max-w-[42ch]" title={a.summary}>
									{a.summary}
								</div>
							)}
							{a.aliases.length > 0 && (
								<div className="cell-sub mono max-w-[42ch]">
									{a.aliases.slice(0, 3).join(" · ")}
									{a.aliases.length > 3 ? ` +${a.aliases.length - 3}` : ""}
								</div>
							)}
						</>
					),
				},
				{
					key: "blast",
					label: "Blast radius",
					render: (a) => (
						<>
							<div className="cell-main num">
								{a.project_count} {a.project_count === 1 ? "repo" : "repos"} · {a.package_count}{" "}
								{a.package_count === 1 ? "pkg" : "pkgs"} · {a.finding_count}{" "}
								{a.finding_count === 1 ? "finding" : "findings"}
							</div>
							<div className="cell-sub max-w-[30ch]">
								{a.package_names.slice(0, 3).join(", ")}
								{a.package_names.length > 3 ? ` +${a.package_names.length - 3}` : ""}
							</div>
						</>
					),
				},
				{
					key: "epss",
					label: "EPSS",
					nowrap: true,
					render: (a) => <EPSSMeter score={a.max_epss} compact />,
				},
				{
					key: "sources",
					label: "Sources & PRs",
					render: (a) => (
						<div className="stack-xs">
							<div className="row-actions">
								{a.source_keys.slice(0, 3).map((sk) => (
									<Link
										key={sk}
										className="tag mono text-[11px]"
										to={`/intelligence?tab=feed&source=${encodeURIComponent(sk)}&q=${encodeURIComponent(a.vulnerability_id)}`}
									>
										{sk}
									</Link>
								))}
								{a.source_keys.length > 3 && (
									<span className="muted mono text-[11px]">+{a.source_keys.length - 3}</span>
								)}
							</div>
							<div className="cell-sub num">
								{a.open_pr_count > 0 ? `${a.open_pr_count} PRs` : "no open PRs"} · {a.fixable_count}{" "}
								fixable
							</div>
						</div>
					),
				},
				{
					key: "actions",
					label: "Actions",
					align: "right" as const,
					nowrap: true,
					render: (a) => (
						<div className="actions-row">
							<Button
								size="sm"
								variant="ghost"
								data-testid={`inspect-adv-${a.vulnerability_id}`}
								onClick={() => onInspect(a)}
							>
								<Eye size={13} strokeWidth={1.8} aria-hidden="true" />
								Inspect
							</Button>
							<Button size="sm" variant="ghost" onClick={() => onFilterToPackages(a)}>
								Packages
							</Button>
						</div>
					),
				},
			]}
		/>
	);
}

export function FindingsTable({
	findings,
	onSaved,
}: {
	findings: PortfolioFinding[];
	onSaved: () => void;
}) {
	return (
		<Table<PortfolioFinding>
			testId="findings"
			rows={findings}
			rowKey={(f) => f.id}
			minWidth={0}
			columns={[
				{
					key: "vuln",
					label: "Vulnerability",
					primary: true,
					render: (f) => (
						<>
							<div className="row-actions">
								<a
									className="link mono"
									href={`https://osv.dev/vulnerability/${encodeURIComponent(f.vulnerability_id)}`}
									target="_blank"
									rel="noreferrer"
								>
									{f.vulnerability_id}
								</a>
								{f.kev_exploited && <Tag tone="err">KEV</Tag>}
								{f.max_epss !== null && f.max_epss !== undefined && (
									<EPSSMeter score={f.max_epss} compact />
								)}
							</div>
							{f.summary && (
								<div className="cell-sub max-w-[34ch]" title={f.summary}>
									{f.summary}
								</div>
							)}
							{f.aliases.length > 0 && (
								<div className="cell-sub mono max-w-[34ch]">
									{f.aliases.slice(0, 2).join(" · ")}
								</div>
							)}
							{(f.source_keys?.length ?? 0) > 0 && (
								<div className="row-actions mt-1">
									{(f.source_keys ?? []).slice(0, 3).map((sk) => (
										<Link
											key={sk}
											className="tag mono text-[11px]"
											to={`/intelligence?tab=feed&source=${encodeURIComponent(sk)}&q=${encodeURIComponent(f.vulnerability_id)}`}
										>
											{sk}
										</Link>
									))}
								</div>
							)}
						</>
					),
				},
				{
					key: "repo",
					label: "Repository",
					render: (f) => (
						<>
							<Link className="link" to={`/projects/${f.project_id}`}>
								{f.project_name}
							</Link>
							<div className="cell-sub max-w-[24ch]" title={f.source_path}>
								<code className="path">{f.source_path}</code>
							</div>
						</>
					),
				},
				{
					key: "sev",
					label: "Severity",
					render: (f) => (
						<Severity
							value={f.effective_severity || f.severity}
							baseSeverity={f.severity}
							source={f.severity_source}
						/>
					),
				},
				{
					key: "pkg",
					label: "Package",
					render: (f) => (
						<>
							<div className="cell-main">
								{f.package_name} <ExposureTag exposure={f.exposure} />{" "}
								{f.reachability && f.reachability !== "unknown" && (
									<ReachabilityBadge value={f.reachability} source={f.reachability_source} />
								)}
							</div>
							<div className="cell-sub mono" title={f.package_version}>
								{compactVersion(f.package_version)} · {f.ecosystem}
							</div>
						</>
					),
				},
				{
					key: "fixed",
					label: "Fixed in",
					render: (f) =>
						f.fixed_versions.length > 0 ? (
							<code
								className="inline-block max-w-[20ch] truncate align-bottom"
								title={f.fixed_versions.join(", ")}
							>
								{f.fixed_versions.join(", ")}
							</code>
						) : (
							<span className="muted">none</span>
						),
				},
				{
					key: "gh",
					label: "PR / Issue",
					render: (f) => (
						<div className="row-actions">
							{f.open_pr_url ? (
								<a
									className="tag"
									data-tone="ok"
									href={f.open_pr_url}
									target="_blank"
									rel="noreferrer"
								>
									PR #{f.open_pr_number}
								</a>
							) : null}
							{f.open_issue_url ? (
								<a
									className="tag"
									data-tone="live"
									href={f.open_issue_url}
									target="_blank"
									rel="noreferrer"
								>
									Issue #{f.open_issue_number}
								</a>
							) : null}
							{!f.open_pr_url && !f.open_issue_url && <span className="muted">—</span>}
						</div>
					),
				},
				{
					key: "vex",
					label: "VEX / triage",
					render: (f) => <PortfolioAssessmentControl finding={f} onSaved={onSaved} />,
				},
			]}
		/>
	);
}
