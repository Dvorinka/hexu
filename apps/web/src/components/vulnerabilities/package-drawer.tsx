import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Download, Eye, GitPullRequest, ShieldAlert, Wrench } from "lucide-react";
import { api, APIError, type ResponseOf } from "../../lib/api";
import { compactVersion } from "../../lib/format";
import { EvidenceSummary, ReachabilityBadge, Severity } from "../findings";
import { EPSSMeter, ecosystemLabel } from "../telemetry";
import {
	Button,
	ButtonLink,
	Card,
	CopyButton,
	Notice,
	PageLoading,
	SlideDrawer,
	Table,
	Tag,
} from "../ui";
import { assessmentTone, JUSTIFICATIONS, type Assessment } from "./risk-acceptances";

export type PortfolioFindingsResponse = ResponseOf<"/findings", "get">;
export type PortfolioFinding = PortfolioFindingsResponse["findings"][number];
export type PortfolioPackagesResponse = ResponseOf<"/findings/packages", "get">;
export type PackageGroup = PortfolioPackagesResponse["packages"][number];
export type Exposure = PackageGroup["exposure"];

type UpsertAssessment = { assessment: Assessment };

export function ExposureTag({ exposure }: { exposure: Exposure }) {
	if (exposure !== "development") return null;
	return (
		<Tag
			tone="outline"
			title="Only a development, test, or build dependency: it does not ship with the application"
		>
			dev only
		</Tag>
	);
}

/** Human-readable fix readiness derived only from server-reported capability flags. */
export function fixReadiness(g: PackageGroup): string {
	if (g.can_try_pr) return "Ready for a direct Fix PR";
	if (g.can_plan_update) return "Needs a lockfile update (Update Worker)";
	if (g.can_track_issue) return "Track with an issue until a lockfile patch is possible";
	return "Blocked — see the reason below";
}

export function PortfolioAssessmentControl({
	finding,
	onSaved,
}: {
	finding: PortfolioFinding;
	onSaved: () => void;
}) {
	const save = useMutation({
		mutationFn: (form: FormData) => {
			const expires = String(form.get("expires_at") || "");
			return api.put<UpsertAssessment>(
				`/projects/${encodeURIComponent(finding.project_id)}/finding-assessments`,
				{
					vulnerability_id: finding.vulnerability_id,
					package_purl: finding.package_purl,
					source_path: finding.source_path,
					state: form.get("state"),
					justification: form.get("justification") || "",
					detail: form.get("detail") || "",
					impact_statement: "",
					action_statement: "",
					expires_at: expires ? new Date(expires + "T23:59:59Z").toISOString() : null,
				},
			);
		},
		onSuccess: onSaved,
	});
	return (
		<details className="assess">
			<summary>
				<Tag tone={assessmentTone(finding.assessment_state || undefined)}>
					{finding.assessment_state ? finding.assessment_state.replaceAll("_", " ") : "unassessed"}
				</Tag>
			</summary>
			<form
				className="assess-form"
				onSubmit={(e) => {
					e.preventDefault();
					save.mutate(new FormData(e.currentTarget));
				}}
			>
				<label>
					State
					<select
						className="input"
						name="state"
						defaultValue={finding.assessment_state || "under_investigation"}
					>
						<option value="under_investigation">Under investigation</option>
						<option value="affected">Affected</option>
						<option value="fixed">Fixed</option>
						<option value="not_affected">Not affected</option>
					</select>
				</label>
				<label>
					Justification for not affected
					<select className="input" name="justification" defaultValue="">
						<option value="">Not applicable</option>
						{JUSTIFICATIONS.map(([value, label]) => (
							<option key={value} value={value}>
								{label}
							</option>
						))}
					</select>
				</label>
				<label>
					Detail
					<textarea
						className="input"
						name="detail"
						rows={2}
						placeholder="Evidence, exploitability, reachability, or remediation note"
					/>
				</label>
				<label>
					Expires
					<input className="input" name="expires_at" type="date" />
				</label>
				{save.isError && <Notice tone="err">{save.error.message}</Notice>}
				<Button variant="primary" size="sm" type="submit" disabled={save.isPending}>
					{save.isPending ? "Saving…" : "Save assessment"}
				</Button>
			</form>
		</details>
	);
}

export function PackageInspectorDrawer({
	pkg,
	canAdmin,
	activeActionKey,
	actionBusy,
	onOpenPR,
	onOpenIssue,
	onSaved,
	onClose,
}: {
	pkg: PackageGroup | null;
	canAdmin: boolean;
	activeActionKey: string | null;
	actionBusy: boolean;
	onOpenPR: (g: PackageGroup) => void;
	onOpenIssue: (g: PackageGroup) => void;
	onSaved: () => void;
	onClose: () => void;
}) {
	const advisoriesQuery = useQuery({
		queryKey: [
			"portfolio-findings",
			"inspector",
			pkg?.project_id ?? "",
			pkg?.package_name ?? "",
			pkg?.source_path ?? "",
		],
		queryFn: () => {
			if (!pkg) return Promise.resolve<PortfolioFindingsResponse | null>(null);
			const q = new URLSearchParams({
				project_id: pkg.project_id,
				package_name: pkg.package_name,
				source_path: pkg.source_path,
				limit: "200",
				offset: "0",
			});
			return api.get<PortfolioFindingsResponse>(`/findings?${q.toString()}`);
		},
		enabled: pkg !== null,
	});

	const advisories = (advisoriesQuery.data?.findings ?? []).filter(
		(f) => !pkg || f.package_version === pkg.package_version,
	);
	const prBusy = pkg !== null && activeActionKey === `pr:${pkg.key}`;
	const issBusy = pkg !== null && activeActionKey === `issue:${pkg.key}`;

	return (
		<SlideDrawer
			open={pkg !== null}
			onClose={onClose}
			testId="package-inspector-drawer"
			title={
				pkg ? (
					<span className="wrap-break-word">
						{pkg.package_name} <code className="muted">@{pkg.package_version}</code>
					</span>
				) : (
					"Package inspector"
				)
			}
			subtitle={
				pkg && (
					<>
						<Link className="link" to={`/projects/${pkg.project_id}`}>
							{pkg.project_name}
						</Link>{" "}
						· <code className="path">{pkg.source_path}</code> · {pkg.ecosystem}
					</>
				)
			}
		>
			{pkg && (
				<>
					<div className="figures">
						<div className="figure">
							<span>Max severity</span>
							<strong className="figure-text">
								<Severity
									value={pkg.effective_severity || pkg.max_severity}
									baseSeverity={pkg.max_severity}
								/>
							</strong>
						</div>
						<div className="figure">
							<span>Advisories</span>
							<strong>{pkg.finding_count}</strong>
						</div>
						<div className="figure">
							<span>Max EPSS</span>
							<strong className="figure-text">
								<EPSSMeter score={pkg.max_epss} compact />
							</strong>
						</div>
						<div className="figure" data-tone={pkg.suggested_version ? "ok" : undefined}>
							<span>Safe upgrade</span>
							<strong className="figure-text">
								{pkg.suggested_version ? (
									<code className="mono text-[12px] break-all text-(--ok)">
										→ {pkg.suggested_version}
									</code>
								) : (
									<span className="muted">none reported</span>
								)}
							</strong>
						</div>
					</div>

					<div className="row-actions">
						<code className="mono text-[12px] wrap-break-word">{pkg.package_purl}</code>
						<CopyButton value={pkg.package_purl} label="Copy PURL" />
					</div>

					<div className="row-actions">
						{pkg.kev_exploited && <Tag tone="err">CISA KEV exploited</Tag>}
						{pkg.reachability && pkg.reachability !== "unknown" && (
							<ReachabilityBadge value={pkg.reachability} source={pkg.reachability_source} />
						)}
						<code className="mono text-[12px]" title={pkg.package_version}>
							{pkg.package_version}
							{pkg.suggested_version ? (
								<span style={{ color: "var(--ok)" }}> → {pkg.suggested_version}</span>
							) : (
								""
							)}
						</code>
						{pkg.suggested_version && (
							<CopyButton value={pkg.suggested_version} label="Copy target" />
						)}
						{pkg.open_pr_url && (
							<a
								className="tag"
								data-tone="ok"
								href={pkg.open_pr_url}
								target="_blank"
								rel="noreferrer"
							>
								PR #{pkg.open_pr_number}
							</a>
						)}
						{pkg.open_issue_url && (
							<a
								className="tag"
								data-tone="live"
								href={pkg.open_issue_url}
								target="_blank"
								rel="noreferrer"
							>
								Issue #{pkg.open_issue_number}
							</a>
						)}
						{canAdmin && pkg.suggested_version && pkg.can_try_pr && (
							<Button
								size="sm"
								variant="primary"
								disabled={actionBusy}
								onClick={() => onOpenPR(pkg)}
							>
								<GitPullRequest size={13} strokeWidth={1.8} aria-hidden="true" />
								{prBusy ? "Opening…" : pkg.open_pr_url ? "Update PR" : "Open Fix PR"}
							</Button>
						)}
						{canAdmin && pkg.can_plan_update && (
							<ButtonLink to={`/updates?project=${pkg.project_id}`} size="sm" variant="ghost">
								<Wrench size={13} strokeWidth={1.8} aria-hidden="true" />
								Plan update
							</ButtonLink>
						)}
						{canAdmin && pkg.can_track_issue && (
							<Button size="sm" disabled={actionBusy} onClick={() => onOpenIssue(pkg)}>
								<ShieldAlert size={13} strokeWidth={1.8} aria-hidden="true" />
								{issBusy ? "Opening…" : pkg.open_issue_url ? "Update Issue" : "Open Issue"}
							</Button>
						)}
					</div>
					<div className="row-actions" data-testid="package-fix-readiness">
						<Tag
							tone={
								pkg.can_try_pr ? "ok" : pkg.can_plan_update || pkg.can_track_issue ? "warn" : "err"
							}
						>
							{fixReadiness(pkg)}
						</Tag>
						<span className="cell-sub">
							Disclosed per this repository's automation policy — confidential repositories keep PRs
							and tracking issues private.
						</span>
					</div>
					{pkg.suggested_version && !pkg.can_try_pr && (
						<Notice tone="warn">
							No direct PR: {pkg.pr_blocker}.
							{pkg.can_plan_update
								? " Queue an update plan so the worker regenerates the lockfile."
								: ""}
						</Notice>
					)}

					<div className="section-label">
						Persisted advisories ({advisoriesQuery.isLoading ? "loading…" : advisories.length})
					</div>

					{advisoriesQuery.isLoading ? (
						<PageLoading />
					) : advisoriesQuery.isError ? (
						<Notice tone="err">Could not load individual advisories for this package.</Notice>
					) : (
						<div data-testid={`group-advisories-${pkg.package_name}`}>
							{advisories.map((f) => (
								<div key={f.id} className="drawer-item">
									<div className="row-actions">
										<a
											className="link mono font-semibold"
											href={`https://osv.dev/vulnerability/${encodeURIComponent(f.vulnerability_id)}`}
											target="_blank"
											rel="noreferrer"
										>
											{f.vulnerability_id}
										</a>
										<Severity
											value={f.effective_severity || f.severity}
											baseSeverity={f.severity}
											source={f.severity_source}
										/>
										{f.kev_exploited && <Tag tone="err">KEV</Tag>}
										{f.max_epss !== null && f.max_epss !== undefined && (
											<span className="muted text-[12px] num">
												EPSS {(f.max_epss * 100).toFixed(1)}%
											</span>
										)}
									</div>
									{f.aliases.length > 0 && (
										<div className="cell-sub mono">{f.aliases.slice(0, 4).join(" · ")}</div>
									)}
									{f.summary && <div className="note">{f.summary}</div>}
									{(f.source_keys?.length ?? 0) > 0 && (
										<div className="row-actions">
											{(f.source_keys ?? []).map((sk) => (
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
									<div className="row-actions">
										<span className="cell-sub mono">
											Fixed:{" "}
											{f.fixed_versions.length > 0 ? f.fixed_versions.join(", ") : "none reported"}
										</span>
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

export { PackageInspectorDrawer as PackageDrawer };

export function SelectAllCheckbox({
	checked,
	indeterminate,
	disabled,
	onChange,
	ariaLabel,
}: {
	checked: boolean;
	indeterminate: boolean;
	disabled: boolean;
	onChange: (checked: boolean) => void;
	ariaLabel: string;
}) {
	const ref = useRef<HTMLInputElement>(null);
	useEffect(() => {
		if (ref.current) ref.current.indeterminate = indeterminate;
	}, [indeterminate]);
	return (
		<input
			ref={ref}
			type="checkbox"
			aria-label={ariaLabel}
			checked={checked}
			disabled={disabled}
			onChange={(e) => onChange(e.target.checked)}
		/>
	);
}

export function GroupedPackagesTable({
	groups,
	canAdmin,
	selectedGroups,
	selectableOnPage,
	allPageSelected,
	somePageSelected,
	mutationBusy,
	activeActionKey,
	onToggleGroup,
	onTogglePage,
	onInspect,
	onOpenPR,
	onOpenIssue,
}: {
	groups: PackageGroup[];
	canAdmin: boolean;
	selectedGroups: Record<string, PackageGroup>;
	selectableOnPage: PackageGroup[];
	allPageSelected: boolean;
	somePageSelected: boolean;
	mutationBusy: boolean;
	activeActionKey: string | null;
	onToggleGroup: (g: PackageGroup, checked: boolean) => void;
	onTogglePage: (checked: boolean) => void;
	onInspect: (g: PackageGroup) => void;
	onOpenPR: (g: PackageGroup) => void;
	onOpenIssue: (g: PackageGroup) => void;
}) {
	return (
		<Table<PackageGroup>
			testId="grouped-findings-table"
			rows={groups}
			rowKey={(g) => g.key}
			minWidth={0}
			columns={[
				...(canAdmin
					? [
							{
								key: "select",
								label: "Select package",
								hideLabel: true,
								header: (
									<SelectAllCheckbox
										ariaLabel="Select all patchable packages on this page"
										checked={allPageSelected}
										indeterminate={somePageSelected}
										disabled={selectableOnPage.length === 0}
										onChange={onTogglePage}
									/>
								),
								render: (g: PackageGroup) => {
									const disabled = !g.can_try_pr;
									return (
										<input
											type="checkbox"
											aria-label={`Select ${g.package_name} in ${g.project_name}`}
											checked={Boolean(selectedGroups[g.key])}
											disabled={disabled}
											title={
												disabled
													? g.pr_blocker || "No fixed version reported for grouped PR patching"
													: "Include in grouped PR"
											}
											onChange={(e) => onToggleGroup(g, e.target.checked)}
										/>
									);
								},
							},
						]
					: []),
				{
					key: "pkg",
					label: "Package",
					primary: true,
					render: (g) => (
						<>
							<div className="row-actions">
								<button
									type="button"
									className="link text-left wrap-break-word bg-transparent border-0 p-0 cursor-pointer"
									onClick={() => onInspect(g)}
								>
									{g.package_name}
								</button>
								<code className="muted" title={g.package_version}>
									{compactVersion(g.package_version)}
								</code>
								<ExposureTag exposure={g.exposure} />
								{g.reachability && g.reachability !== "unknown" && (
									<ReachabilityBadge value={g.reachability} source={g.reachability_source} />
								)}
							</div>
							<div className="cell-sub">
								<Link className="link text-(--text-2)" to={`/projects/${g.project_id}`}>
									{g.project_name}
								</Link>{" "}
								· {ecosystemLabel(g.ecosystem)} ·{" "}
								<code
									className="path inline-block max-w-[22ch] truncate align-bottom"
									title={g.source_path}
								>
									{g.source_path}
								</code>
							</div>
						</>
					),
				},
				{
					key: "adv",
					label: "Advisories",
					render: (g) => {
						const primaryID = g.vulnerability_ids[0];
						return (
							<>
								<div className="row-actions">
									<Severity
										value={g.effective_severity || g.max_severity}
										baseSeverity={g.max_severity}
									/>
									<span className="muted text-[12px] num">
										{g.finding_count} {g.finding_count === 1 ? "advisory" : "advisories"}
									</span>
									{g.kev_exploited && <Tag tone="err">KEV</Tag>}
								</div>
								{primaryID && (
									<div className="cell-sub mono">
										<a
											className="link text-(--text-2)"
											href={`https://osv.dev/vulnerability/${encodeURIComponent(primaryID)}`}
											target="_blank"
											rel="noreferrer"
										>
											{primaryID}
										</a>
										{g.vulnerability_ids.length > 1 ? ` +${g.vulnerability_ids.length - 1}` : ""}
									</div>
								)}
							</>
						);
					},
				},
				{
					key: "epss",
					label: "EPSS",
					nowrap: true,
					render: (g) => <EPSSMeter score={g.max_epss} compact />,
				},
				{
					key: "fix",
					label: "Upgrade",
					nowrap: true,
					render: (g) =>
						g.suggested_version ? (
							<code
								className="mono text-[12.5px] font-medium"
								style={{ color: "var(--ok)" }}
								title={g.suggested_version}
							>
								→ {compactVersion(g.suggested_version)}
							</code>
						) : (
							<span className="muted">—</span>
						),
				},
				{
					key: "actions",
					label: "Actions",
					align: "right" as const,
					nowrap: true,
					render: (g) => {
						const prBusy = activeActionKey === `pr:${g.key}`;
						const issBusy = activeActionKey === `issue:${g.key}`;
						return (
							<div className="actions-row">
								{g.open_pr_url && (
									<a
										className="tag"
										data-tone="ok"
										href={g.open_pr_url}
										target="_blank"
										rel="noreferrer"
									>
										PR #{g.open_pr_number}
									</a>
								)}
								{g.open_issue_url && (
									<a
										className="tag"
										data-tone="live"
										href={g.open_issue_url}
										target="_blank"
										rel="noreferrer"
									>
										Issue #{g.open_issue_number}
									</a>
								)}
								<Button
									size="sm"
									variant="ghost"
									data-testid={`inspect-pkg-${g.package_name}`}
									onClick={() => onInspect(g)}
								>
									<Eye size={13} strokeWidth={1.8} aria-hidden="true" />
									Inspect
								</Button>
								{canAdmin && g.suggested_version && g.can_try_pr && (
									<Button
										size="sm"
										variant="accent"
										disabled={mutationBusy}
										onClick={() => onOpenPR(g)}
									>
										<GitPullRequest size={13} strokeWidth={1.8} aria-hidden="true" />
										{prBusy ? "Opening…" : g.open_pr_url ? "Update PR" : "Fix PR"}
									</Button>
								)}
								{canAdmin && g.can_plan_update && (
									<ButtonLink to={`/updates?project=${g.project_id}`} size="sm" variant="ghost">
										<Wrench size={13} strokeWidth={1.8} aria-hidden="true" />
										Plan update
									</ButtonLink>
								)}
								{canAdmin && g.can_track_issue && (!g.suggested_version || !g.can_try_pr) && (
									<Button
										size="sm"
										variant="ghost"
										title={g.pr_blocker || undefined}
										disabled={mutationBusy}
										onClick={() => onOpenIssue(g)}
									>
										<ShieldAlert size={13} strokeWidth={1.8} aria-hidden="true" />
										{issBusy
											? "Opening…"
											: g.open_issue_url
												? "Update issue"
												: g.suggested_version
													? "Track fix"
													: "Issue"}
									</Button>
								)}
							</div>
						);
					},
				},
			]}
		/>
	);
}

export function BulkDock({
	selectedList,
	selectedProjects,
	singleSelectedProjectId,
	singleSelectedProjectName,
	mutationBusy,
	activeActionKey,
	onClear,
	onOpenGrouped,
}: {
	selectedList: PackageGroup[];
	selectedProjects: string[];
	singleSelectedProjectId: string;
	singleSelectedProjectName: string;
	mutationBusy: boolean;
	activeActionKey: string | null;
	onClear: () => void;
	onOpenGrouped: (input: {
		projectId: string;
		projectName: string;
		packages: PackageGroup[];
	}) => void;
}) {
	if (selectedList.length === 0) return null;
	return (
		<div className="bulk-dock" role="region" aria-label="Selected package remediation">
			<div className="row-actions">
				<strong className="num">{selectedList.length}</strong>{" "}
				<span>
					{selectedList.length === 1 ? "package" : "packages"} selected across{" "}
					<strong className="num">{selectedProjects.length}</strong>{" "}
					{selectedProjects.length === 1 ? "repository" : "repositories"}
				</span>
				{selectedProjects.length > 1 && (
					<span className="muted text-[12.5px]">
						(select packages within one repository to bundle into one PR)
					</span>
				)}
			</div>
			<div className="actions-row">
				<Button size="sm" onClick={onClear}>
					Clear
				</Button>
				<Button
					size="sm"
					variant="primary"
					disabled={selectedProjects.length !== 1 || mutationBusy}
					onClick={() =>
						onOpenGrouped({
							projectId: singleSelectedProjectId,
							projectName: singleSelectedProjectName,
							packages: selectedList,
						})
					}
				>
					<GitPullRequest size={13} strokeWidth={1.8} aria-hidden="true" />
					{activeActionKey === "pr:grouped"
						? "Opening…"
						: `Open Grouped PR (${selectedList.length})`}
				</Button>
			</div>
		</div>
	);
}

export type OpenPRResponse = ResponseOf<"/projects/{id}/automation/open-pr", "post">;
export type OpenIssueResponse = ResponseOf<"/projects/{id}/automation/open-issue", "post">;
export type SyncAutomationResponse = ResponseOf<"/automation/sync", "post">;
export type GroupedPRInput =
	| { projectId: string; projectName: string; packages: PackageGroup[]; groupEcosystem?: undefined }
	| { projectId: string; projectName: string; groupEcosystem: string; packages?: undefined };
export type ActionFeedback = {
	tone: "ok" | "warn" | "err";
	message: string;
	url?: string;
	linkLabel?: string;
};

export function useVulnerabilityActions({
	selectedProjectId,
	invalidateAll,
	onGroupedOpened,
}: {
	selectedProjectId: string;
	invalidateAll: () => void;
	onGroupedOpened?: () => void;
}) {
	const [activeActionKey, setActiveActionKey] = useState<string | null>(null);
	const [actionFeedback, setActionFeedback] = useState<ActionFeedback | null>(null);
	const fail = (err: unknown, fallback: string) =>
		err instanceof APIError ? err.message : err instanceof Error ? err.message : fallback;

	const openPR = useMutation({
		mutationFn: async (g: PackageGroup) => {
			setActiveActionKey(`pr:${g.key}`);
			return api.post<OpenPRResponse>(
				`/projects/${encodeURIComponent(g.project_id)}/automation/open-pr`,
				{
					package_name: g.package_name,
					ecosystem: g.ecosystem,
					source_path: g.source_path,
					target_version: g.suggested_version || undefined,
					vulnerability_ids: g.vulnerability_ids,
				},
			);
		},
		onSuccess: (res, g) => {
			setActiveActionKey(null);
			setActionFeedback({
				tone: "ok",
				message: `${res.updated ? "Updated" : "Opened"} security PR #${res.item.external_number} for ${g.package_name} in ${g.project_name}${res.patch_note ? ` (${res.patch_note})` : ""}.`,
				url: res.item.external_url,
				linkLabel: `View PR #${res.item.external_number}`,
			});
			invalidateAll();
		},
		onError: (err, g) => {
			setActiveActionKey(null);
			const hint =
				err instanceof APIError && err.code === "manifest_not_directly_patchable"
					? " Open a tracking Issue instead so the lockfile update can be scheduled."
					: "";
			setActionFeedback({
				tone: "err",
				message: `${g.project_name} (${g.package_name}): ${fail(err, "Could not open GitHub security PR.")}${hint}`,
			});
		},
	});

	const openGroupedPR = useMutation({
		mutationFn: async (input: GroupedPRInput) => {
			setActiveActionKey(input.groupEcosystem ? `pr:eco:${input.groupEcosystem}` : "pr:grouped");
			const body = input.groupEcosystem
				? { group_ecosystem: input.groupEcosystem }
				: {
						packages: (input.packages ?? []).map((g) => ({
							package_name: g.package_name,
							ecosystem: g.ecosystem,
							source_path: g.source_path,
							target_version: g.suggested_version || undefined,
							vulnerability_ids: g.vulnerability_ids,
						})),
					};
			return api.post<OpenPRResponse>(
				`/projects/${encodeURIComponent(input.projectId)}/automation/open-pr`,
				body,
			);
		},
		onSuccess: (res, input) => {
			setActiveActionKey(null);
			onGroupedOpened?.();
			const patchedCount = res.patched_packages?.length ?? input.packages?.length ?? 1;
			const skippedCount = res.skipped_packages?.length ?? 0;
			setActionFeedback({
				tone: skippedCount > 0 ? "warn" : "ok",
				message: `${res.updated ? "Updated" : "Opened"} grouped security PR #${res.item.external_number} in ${input.projectName} (${patchedCount} updated${skippedCount > 0 ? `, ${skippedCount} skipped` : ""}).`,
				url: res.item.external_url,
				linkLabel: `View PR #${res.item.external_number}`,
			});
			invalidateAll();
		},
		onError: (err, input) => {
			setActiveActionKey(null);
			setActionFeedback({
				tone: "err",
				message: `${input.projectName}: ${fail(err, "Could not open grouped GitHub security PR.")}`,
			});
		},
	});

	const openIssue = useMutation({
		mutationFn: async (g: PackageGroup) => {
			setActiveActionKey(`issue:${g.key}`);
			return api.post<OpenIssueResponse>(
				`/projects/${encodeURIComponent(g.project_id)}/automation/open-issue`,
				{
					mode: "package",
					package_name: g.package_name,
					ecosystem: g.ecosystem,
					source_path: g.source_path,
					vulnerability_ids: g.vulnerability_ids,
				},
			);
		},
		onSuccess: (res, g) => {
			setActiveActionKey(null);
			setActionFeedback({
				tone: "ok",
				message: `${res.updated ? "Updated" : "Opened"} tracking issue #${res.item.external_number} for ${g.package_name} in ${g.project_name}.`,
				url: res.item.external_url,
				linkLabel: `View Issue #${res.item.external_number}`,
			});
			invalidateAll();
		},
		onError: (err, g) => {
			setActiveActionKey(null);
			setActionFeedback({
				tone: "err",
				message: `${g.project_name} (${g.package_name}): ${fail(err, "Could not open GitHub issue.")}`,
			});
		},
	});

	const syncAutomation = useMutation({
		mutationFn: () =>
			api.post<SyncAutomationResponse>("/automation/sync", {
				project_id: selectedProjectId || undefined,
			}),
		onSuccess: (res) => {
			setActionFeedback({
				tone: res.errors.length > 0 ? "warn" : "ok",
				message: `Synchronized ${res.synced} open GitHub items (${res.merged} merged PRs, ${res.closed} auto-closed issues).`,
			});
			invalidateAll();
		},
		onError: (err) =>
			setActionFeedback({
				tone: "err",
				message: fail(err, "Could not sync GitHub automation items."),
			}),
	});

	return {
		openPR,
		openGroupedPR,
		openIssue,
		syncAutomation,
		activeActionKey,
		setActiveActionKey,
		actionFeedback,
		setActionFeedback,
	};
}

export type PackageSort = "risk" | "impact" | "epss" | "package";
export type AdvisorySort = "risk" | "repos" | "packages" | "epss" | "advisory";
export type FindingSort = "risk" | "epss" | "severity" | "package" | "repo";
export type PortfolioAdvisoriesResponseLocal = ResponseOf<"/findings/advisories", "get">;

export function appendSharedFilterParams(
	q: URLSearchParams,
	f: {
		selectedProjectId: string;
		severityFilter: string;
		ecosystemFilter: string;
		fixableOnly: boolean;
		kevOnly: boolean;
		unassessedOnly: boolean;
		hasPRFilter: string;
		sourceFilter: string;
		exposureFilter: string;
		reachabilityFilter?: string;
		debouncedSearch: string;
	},
) {
	if (f.selectedProjectId) q.set("project_id", f.selectedProjectId);
	if (f.severityFilter) q.set("severity", f.severityFilter);
	if (f.ecosystemFilter) q.set("ecosystem", f.ecosystemFilter);
	if (f.fixableOnly) q.set("fixable", "true");
	if (f.kevOnly) q.set("kev", "true");
	if (f.unassessedOnly) q.set("unassessed", "true");
	if (f.hasPRFilter) q.set("has_pr", f.hasPRFilter);
	if (f.sourceFilter) q.set("source", f.sourceFilter);
	if (f.exposureFilter) q.set("exposure", f.exposureFilter);
	if (f.reachabilityFilter) q.set("reachability", f.reachabilityFilter);
	if (f.debouncedSearch) q.set("q", f.debouncedSearch);
}

export function usePortfolioQueries(args: {
	selectedProjectId: string;
	severityFilter: string;
	ecosystemFilter: string;
	fixableOnly: boolean;
	kevOnly: boolean;
	unassessedOnly: boolean;
	hasPRFilter: string;
	sourceFilter: string;
	exposureFilter: string;
	reachabilityFilter?: string;
	debouncedSearch: string;
	pageSize: number;
	offset: number;
	viewMode: "grouped" | "advisories" | "findings";
	packageSortBy: PackageSort;
	advisorySortBy: AdvisorySort;
	findingSortBy: FindingSort;
}) {
	const shared = args;
	const append = (q: URLSearchParams) => appendSharedFilterParams(q, shared);
	const baseKey = [
		args.selectedProjectId,
		args.severityFilter,
		args.ecosystemFilter,
		args.fixableOnly,
		args.kevOnly,
		args.unassessedOnly,
		args.hasPRFilter,
		args.sourceFilter,
		args.exposureFilter,
		args.reachabilityFilter ?? "",
		args.debouncedSearch,
	] as const;
	const packageLimit = args.viewMode === "grouped" ? args.pageSize : 1;
	const packageOffset = args.viewMode === "grouped" ? args.offset : 0;

	const packagesQuery = useQuery({
		queryKey: ["portfolio-packages", ...baseKey, args.packageSortBy, packageLimit, packageOffset],
		queryFn: () => {
			const q = new URLSearchParams({
				limit: String(packageLimit),
				offset: String(packageOffset),
				sort: args.packageSortBy,
			});
			append(q);
			return api.get<PortfolioPackagesResponse>(`/findings/packages?${q.toString()}`);
		},
	});
	const advisoriesQuery = useQuery({
		queryKey: ["portfolio-advisories", ...baseKey, args.advisorySortBy, args.pageSize, args.offset],
		queryFn: () => {
			const q = new URLSearchParams({
				limit: String(args.pageSize),
				offset: String(args.offset),
				sort: args.advisorySortBy,
			});
			append(q);
			return api.get<PortfolioAdvisoriesResponseLocal>(`/findings/advisories?${q.toString()}`);
		},
		enabled: args.viewMode === "advisories",
	});
	const findingsQuery = useQuery({
		queryKey: ["portfolio-findings", ...baseKey, args.findingSortBy, args.pageSize, args.offset],
		queryFn: () => {
			const q = new URLSearchParams({
				limit: String(args.pageSize),
				offset: String(args.offset),
				sort: args.findingSortBy,
			});
			append(q);
			return api.get<PortfolioFindingsResponse>(`/findings?${q.toString()}`);
		},
		enabled: args.viewMode === "findings",
	});
	return { packagesQuery, advisoriesQuery, findingsQuery, appendSharedFilterParams: append };
}

export function EvidenceExportCard({
	evidence,
	encodedProjectId,
}: {
	evidence: NonNullable<ResponseOf<"/projects/{id}/findings", "get">["evidence"]>;
	encodedProjectId: string;
}) {
	return (
		<Card title="Evidence provenance & compliance exports" sub="Latest succeeded scan">
			<EvidenceSummary evidence={evidence} />
			<div className="section-label">Compliance exports</div>
			<div className="pad">
				<div className="actions-row">
					<a className="btn btn-sm" href={`/api/v1/projects/${encodedProjectId}/vex`} download>
						<Download size={13} strokeWidth={1.8} aria-hidden="true" />
						OpenVEX 0.2.0
					</a>
					<a
						className="btn btn-sm"
						href={`/api/v1/projects/${encodedProjectId}/report?format=json&download=true`}
						download
					>
						<Download size={13} strokeWidth={1.8} aria-hidden="true" />
						Report JSON
					</a>
					<a
						className="btn btn-sm"
						href={`/api/v1/projects/${encodedProjectId}/report?format=csv`}
						download
					>
						<Download size={13} strokeWidth={1.8} aria-hidden="true" />
						Report CSV
					</a>
				</div>
			</div>
		</Card>
	);
}

export const TRIAGE_PRESETS: { id: string; label: string; patch: Record<string, string | null> }[] =
	[
		{
			id: "prod-kev",
			label: "Production KEV",
			patch: { exposure: "runtime", kev: "true", fixable: null, severity: null },
		},
		{
			id: "fixable-runtime-high",
			label: "Fixable Runtime High+",
			patch: { exposure: "runtime", fixable: "true", severity: "HIGH", kev: null },
		},
		{
			id: "dev-only",
			label: "Dev-Only Noise",
			patch: { exposure: "development", kev: null, fixable: null, severity: null },
		},
		{
			id: "critical",
			label: "Critical",
			patch: { severity: "CRITICAL", exposure: null, kev: null, fixable: null },
		},
	];

export function TriagePresets({
	activePreset,
	showKeysHelp,
	onApply,
	onReset,
	onToggleHelp,
}: {
	activePreset: string | null;
	showKeysHelp: boolean;
	onApply: (patch: Record<string, string | null>) => void;
	onReset: () => void;
	onToggleHelp: () => void;
}) {
	return (
		<>
			<div
				className="toolbar-facets"
				role="group"
				aria-label="Saved triage presets"
				data-testid="triage-presets"
			>
				<span className="section-label">Saved triage presets</span>
				{TRIAGE_PRESETS.map((chip) => (
					<button
						key={chip.id}
						type="button"
						className="facet-chip"
						aria-pressed={activePreset === chip.id}
						data-preset={chip.id}
						onClick={() => onApply(chip.patch)}
					>
						<span>{chip.label}</span>
					</button>
				))}
				{activePreset && (
					<Button size="sm" variant="ghost" onClick={onReset}>
						Reset presets
					</Button>
				)}
				<Button size="sm" variant="ghost" onClick={onToggleHelp} aria-pressed={showKeysHelp}>
					Keyboard shortcuts (?)
				</Button>
			</div>
			{showKeysHelp && (
				<Notice>
					<span className="row-actions" data-testid="keyboard-help">
						<span>
							<kbd>j</kbd>/<kbd>k</kbd> move row
						</span>
						<span>
							<kbd>Enter</kbd> inspect
						</span>
						<span>
							<kbd>x</kbd> select (packages)
						</span>
						<span>
							<kbd>/</kbd> search
						</span>
						<span>
							<kbd>?</kbd> toggle this help
						</span>
					</span>
				</Notice>
			)}
		</>
	);
}

const SEVERITY_PILLS: { key: string; label: string; color: string }[] = [
	{ key: "", label: "All", color: "var(--text-3)" },
	{ key: "CRITICAL", label: "Critical", color: "var(--sev-critical)" },
	{ key: "HIGH", label: "High", color: "var(--sev-high)" },
	{ key: "MEDIUM", label: "Medium", color: "var(--sev-medium)" },
	{ key: "LOW", label: "Low", color: "var(--sev-low)" },
	{ key: "UNKNOWN", label: "Unknown", color: "var(--sev-unknown)" },
];

export function SeverityPills({
	severityFilter,
	severityCount,
	onSelect,
}: {
	severityFilter: string;
	severityCount: (sevKey: string) => number | undefined;
	onSelect: (key: string) => void;
}) {
	return (
		<div className="tab-strip" role="group" aria-label="Filter by severity">
			{SEVERITY_PILLS.map((pill) => {
				const cnt = severityCount(pill.key);
				return (
					<button
						key={pill.key || "all"}
						type="button"
						className="tab-btn"
						aria-pressed={severityFilter === pill.key}
						onClick={() => onSelect(pill.key)}
					>
						{pill.key !== "" && (
							<span className="sev-dot" style={{ background: pill.color }} aria-hidden="true" />
						)}
						<span>{pill.label}</span>
						{cnt !== undefined && <span className="tab-count">{cnt.toLocaleString()}</span>}
					</button>
				);
			})}
		</div>
	);
}
