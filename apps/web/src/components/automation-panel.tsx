import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, GitPullRequest, Play, RefreshCw, ShieldAlert } from "lucide-react";
import { Link } from "react-router-dom";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { shortSHA } from "../lib/format";
import { Severity } from "./findings";
import {
	Button,
	Card,
	EmptyState,
	Notice,
	PageLoading,
	Segmented,
	Table,
	Tag,
	Time,
	type Tone,
} from "./ui";

type AutomationItemsResponse = ResponseOf<"/automation/items", "get">;
type AutomationItem = AutomationItemsResponse["items"][number];
type AutomationPolicyResponse = ResponseOf<"/projects/{id}/automation/policy", "get">;
type OpenIssueResponse = ResponseOf<"/projects/{id}/automation/open-issue", "post">;
type SyncAutomationResponse = ResponseOf<"/automation/sync", "post">;
type ReconcileAutomationResponse = ResponseOf<"/projects/{id}/automation/reconcile", "post">;
type AutomationPoliciesResponse = ResponseOf<"/automation/policies", "get">;
type ApplyAllAutomationPolicyResponse = ResponseOf<"/automation/policies/apply-all", "put">;
type ReconcileAllAutomationResponse = ResponseOf<"/automation/reconcile-all", "post">;
type Disclosure = AutomationPolicyResponse["policy"]["disclosure"];

const disclosureOptions: { value: Disclosure; label: string }[] = [
	{ value: "auto", label: "Auto (confidential when public)" },
	{ value: "confidential", label: "Confidential" },
	{ value: "public", label: "Full detail on GitHub" },
];

function automationStatusTone(status: AutomationItem["status"]): Tone {
	switch (status) {
		case "open":
			return "live";
		case "merged":
			return "ok";
		case "failed":
			return "err";
		default:
			return "outline";
	}
}

function errMsg(err: unknown, fallback = "Request failed."): string {
	return err instanceof APIError ? err.message : err instanceof Error ? err.message : fallback;
}

export function ProjectAutomationPanel({
	projectId,
	repoFullName,
	archived,
}: {
	projectId: string;
	repoFullName: string;
	archived: boolean;
}) {
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const qc = useQueryClient();
	const encoded = encodeURIComponent(projectId);

	const itemsQuery = useQuery({
		queryKey: ["automation-items", projectId],
		queryFn: () =>
			api.get<AutomationItemsResponse>(`/automation/items?project_id=${encoded}&limit=50`),
		enabled: projectId !== "",
	});

	const policyQuery = useQuery({
		queryKey: ["automation-policy", projectId],
		queryFn: () => api.get<AutomationPolicyResponse>(`/projects/${encoded}/automation/policy`),
		enabled: projectId !== "",
	});

	const [autoPRDraft, setAutoPRDraft] = useState<boolean | null>(null);
	const [autoIssueDraft, setAutoIssueDraft] = useState<boolean | null>(null);
	const [kevOnlyDraft, setKevOnlyDraft] = useState<boolean | null>(null);
	const [minSevDraft, setMinSevDraft] = useState<string | null>(null);
	const [groupingDraft, setGroupingDraft] = useState<string | null>(null);
	const [maxPRsDraft, setMaxPRsDraft] = useState<number | null>(null);
	const [labelsDraft, setLabelsDraft] = useState<string | null>(null);
	const [disclosureDraft, setDisclosureDraft] = useState<Disclosure | null>(null);
	const [feedback, setFeedback] = useState<{ tone: "ok" | "warn" | "err"; message: string } | null>(
		null,
	);

	const policy = policyQuery.data?.policy;
	const disclosure = disclosureDraft ?? policy?.disclosure ?? "auto";
	const confidential = policyQuery.data?.effective_disclosure === "confidential";
	const autoPR = autoPRDraft ?? policy?.auto_pr_enabled ?? false;
	const autoIssue = autoIssueDraft ?? policy?.auto_issue_enabled ?? false;
	const kevOnly = kevOnlyDraft ?? policy?.kev_only ?? false;
	const minSeverity = minSevDraft ?? policy?.min_severity ?? "high";
	const grouping = groupingDraft ?? policy?.grouping ?? "package";
	const maxOpenPRs = maxPRsDraft ?? policy?.max_open_prs ?? 5;
	const labelsText =
		labelsDraft ?? (policy?.labels ?? ["hexu", "security", "dependencies"]).join(", ");

	const invalidate = () => {
		void qc.invalidateQueries({ queryKey: ["automation-items"] });
		void qc.invalidateQueries({ queryKey: ["automation-policy", projectId] });
		void qc.invalidateQueries({ queryKey: ["portfolio-findings"] });
	};

	const savePolicy = useMutation({
		mutationFn: () => {
			const labels = labelsText
				.split(",")
				.map((s) => s.trim())
				.filter(Boolean);
			return api.put<AutomationPolicyResponse>(`/projects/${encoded}/automation/policy`, {
				auto_pr_enabled: autoPR,
				auto_issue_enabled: autoIssue,
				kev_only: kevOnly,
				min_severity: minSeverity,
				grouping,
				max_open_prs: maxOpenPRs,
				labels,
				disclosure,
			});
		},
		onSuccess: () => {
			setAutoPRDraft(null);
			setAutoIssueDraft(null);
			setKevOnlyDraft(null);
			setMinSevDraft(null);
			setGroupingDraft(null);
			setMaxPRsDraft(null);
			setLabelsDraft(null);
			setDisclosureDraft(null);
			setFeedback({
				tone: "ok",
				message: `Saved GitHub security automation policy for ${repoFullName}.`,
			});
			invalidate();
		},
		onError: (err) =>
			setFeedback({ tone: "err", message: errMsg(err, "Could not save automation policy.") }),
	});

	const openDigestIssue = useMutation({
		mutationFn: () =>
			api.post<OpenIssueResponse>(`/projects/${encoded}/automation/open-issue`, {
				mode: "digest",
				min_severity: minSeverity,
			}),
		onSuccess: (res) => {
			setFeedback({
				tone: "ok",
				message: `${res.updated ? "Updated" : "Opened"} GitHub issue #${res.item.external_number}: ${res.item.external_url}`,
			});
			invalidate();
		},
		onError: (err) =>
			setFeedback({ tone: "err", message: errMsg(err, "Could not open digest issue.") }),
	});

	const syncItems = useMutation({
		mutationFn: () =>
			api.post<SyncAutomationResponse>("/automation/sync", { project_id: projectId }),
		onSuccess: (res) => {
			setFeedback({
				tone: (res.errors ?? []).length > 0 ? "warn" : "ok",
				message: `Synced ${res.synced} open items (${res.merged} merged PRs, ${res.closed} auto-closed issues).`,
			});
			invalidate();
		},
		onError: (err) =>
			setFeedback({ tone: "err", message: errMsg(err, "Could not synchronize GitHub items.") }),
	});

	const reconcilePolicy = useMutation({
		mutationFn: () =>
			api.post<ReconcileAutomationResponse>(`/projects/${encoded}/automation/reconcile`, {}),
		onSuccess: (res) => {
			setFeedback({
				tone: (res.errors ?? []).length > 0 ? "warn" : "ok",
				message: `Policy reconcile complete: synced ${res.synced}, opened ${res.opened_prs} PR(s), updated ${res.updated_prs} PR(s), opened ${res.opened_issues} issue(s), redacted ${res.redacted}, skipped ${res.skipped}.`,
			});
			invalidate();
		},
		onError: (err) =>
			setFeedback({ tone: "err", message: errMsg(err, "Could not run automation policy.") }),
	});

	const items = itemsQuery.data?.items ?? [];

	return (
		<Card
			title="GitHub security automation"
			sub="Deterministic security fix PRs, deduplicated advisory tracking issues, and verification auto-close"
			testId="project-automation-panel"
			actions={
				canAdmin ? (
					<>
						<Button size="sm" disabled={syncItems.isPending} onClick={() => syncItems.mutate()}>
							<RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
							{syncItems.isPending ? "Syncing…" : "Sync PRs & issues"}
						</Button>
						<Button
							size="sm"
							disabled={archived || (!autoPR && !autoIssue) || reconcilePolicy.isPending}
							onClick={() => reconcilePolicy.mutate()}
						>
							<Play size={13} strokeWidth={1.8} aria-hidden="true" />
							{reconcilePolicy.isPending ? "Running…" : "Run policy now"}
						</Button>
						<Button
							size="sm"
							variant="primary"
							disabled={archived || confidential || openDigestIssue.isPending}
							title={
								confidential
									? "Confidential disclosure: HEXU opens no GitHub issues for this repository"
									: undefined
							}
							onClick={() => openDigestIssue.mutate()}
						>
							<ShieldAlert size={13} strokeWidth={1.8} aria-hidden="true" />
							{openDigestIssue.isPending ? "Opening…" : "Open digest issue"}
						</Button>
					</>
				) : undefined
			}
		>
			<div className="pad stack-sm">
				{feedback && <Notice tone={feedback.tone}>{feedback.message}</Notice>}
				{confidential && (
					<Notice>
						Confidential disclosure: fix PRs on {repoFullName} read as dependency bumps, with no
						advisory IDs, severities, or security labels. HEXU opens no GitHub issues here and keeps
						the details in this control plane.
					</Notice>
				)}
				{canAdmin && (
					<div className="schedule-box" data-testid="automation-policy-form">
						<div className="section-label">Automation policy</div>
						<div className="schedule-actions">
							<label className="check">
								<input
									type="checkbox"
									checked={autoPR}
									onChange={(e) => setAutoPRDraft(e.target.checked)}
								/>
								Auto-open security PRs after scans
							</label>
							<label className="check">
								<input
									type="checkbox"
									checked={autoIssue}
									onChange={(e) => setAutoIssueDraft(e.target.checked)}
								/>
								Auto-open digest issue after scans
								{confidential ? " (not on confidential repos)" : ""}
							</label>
							<label className="check">
								<input
									type="checkbox"
									checked={kevOnly}
									onChange={(e) => setKevOnlyDraft(e.target.checked)}
								/>
								KEV exploited only
							</label>
						</div>
						<div className="schedule-actions">
							<label className="field w-40 max-w-full">
								<span>Min severity</span>
								<select
									className="input"
									aria-label="Minimum severity for automation"
									value={minSeverity}
									onChange={(e) => setMinSevDraft(e.target.value)}
								>
									<option value="critical">critical</option>
									<option value="high">high</option>
									<option value="medium">medium</option>
									<option value="low">low</option>
								</select>
							</label>
							<label className="field w-52 max-w-full">
								<span>PR grouping</span>
								<select
									className="input"
									aria-label="PR grouping mode"
									value={grouping}
									onChange={(e) => setGroupingDraft(e.target.value)}
								>
									<option value="package">One PR per package</option>
									<option value="ecosystem">Grouped per ecosystem</option>
									<option value="all">Single PR (all ecosystems)</option>
								</select>
							</label>
							<label className="field w-28 max-w-full">
								<span>Max open PRs</span>
								<input
									className="input"
									type="number"
									min={1}
									max={25}
									value={maxOpenPRs}
									onChange={(e) =>
										setMaxPRsDraft(Math.min(25, Math.max(1, Number(e.target.value) || 5)))
									}
								/>
							</label>
							<label className="field w-64 max-w-full">
								<span>Labels</span>
								<input
									className="input"
									value={labelsText}
									onChange={(e) => setLabelsDraft(e.target.value)}
									placeholder="hexu, security, dependencies"
								/>
							</label>
							<label className="field w-64 max-w-full">
								<span>Disclosure on GitHub</span>
								<select
									className="input"
									aria-label="How much vulnerability detail HEXU writes to GitHub"
									value={disclosure}
									onChange={(e) => setDisclosureDraft(e.target.value as Disclosure)}
								>
									{disclosureOptions.map((o) => (
										<option key={o.value} value={o.value}>
											{o.label}
										</option>
									))}
								</select>
							</label>
							<Button
								size="sm"
								variant="primary"
								disabled={savePolicy.isPending}
								onClick={() => savePolicy.mutate()}
							>
								{savePolicy.isPending ? "Saving…" : "Save policy"}
							</Button>
						</div>
					</div>
				)}
			</div>

			{itemsQuery.isLoading ? (
				<PageLoading />
			) : items.length === 0 ? (
				<EmptyState
					icon={<GitPullRequest size={18} strokeWidth={1.6} />}
					title="No GitHub PRs or tracking issues yet"
					hint="Open fix PRs directly from Vulnerable Packages, or click Open digest issue above to track unresolved advisories on GitHub."
				/>
			) : (
				<AutomationItemsTable items={items} />
			)}
		</Card>
	);
}

export function PortfolioAutomationCard() {
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const qc = useQueryClient();
	const [kindFilter, setKindFilter] = useState<"" | "pull_request" | "issue">("");
	const [statusFilter, setStatusFilter] = useState<"" | "open" | "merged" | "closed">("open");
	const [showDefaults, setShowDefaults] = useState(false);
	const [autoPR, setAutoPR] = useState(false);
	const [autoIssue, setAutoIssue] = useState(false);
	const [minSeverity, setMinSeverity] = useState<"critical" | "high" | "medium" | "low">("high");
	const [kevOnly, setKevOnly] = useState(false);
	const [grouping, setGrouping] = useState<"package" | "ecosystem" | "all">("package");
	const [maxOpenPRs, setMaxOpenPRs] = useState(5);
	const [labelsText, setLabelsText] = useState("security,hexu");
	const [defaultDisclosure, setDefaultDisclosure] = useState<Disclosure>("auto");
	const [feedback, setFeedback] = useState<{ tone: "ok" | "warn" | "err"; message: string } | null>(
		null,
	);

	const query = useQuery({
		queryKey: ["automation-items", "portfolio", kindFilter, statusFilter],
		queryFn: () => {
			const params = new URLSearchParams({ limit: "100" });
			if (kindFilter) params.set("kind", kindFilter);
			if (statusFilter) params.set("status", statusFilter);
			return api.get<AutomationItemsResponse>(`/automation/items?${params.toString()}`);
		},
		refetchInterval: 20000,
	});

	const policiesQuery = useQuery({
		queryKey: ["automation-policies", "portfolio"],
		queryFn: () => api.get<AutomationPoliciesResponse>("/automation/policies"),
		refetchInterval: 30000,
	});

	const syncMutation = useMutation({
		mutationFn: () => api.post<SyncAutomationResponse>("/automation/sync", {}),
		onSuccess: (res) => {
			setFeedback({
				tone: (res.errors ?? []).length > 0 ? "warn" : "ok",
				message: `Synchronized ${res.synced} items across repositories (${res.merged} merged PRs, ${res.closed} closed issues).`,
			});
			void qc.invalidateQueries({ queryKey: ["automation-items"] });
			void qc.invalidateQueries({ queryKey: ["portfolio-findings"] });
		},
		onError: (err) => setFeedback({ tone: "err", message: errMsg(err, "Sync failed.") }),
	});

	const reconcileAllMutation = useMutation({
		mutationFn: () => api.post<ReconcileAllAutomationResponse>("/automation/reconcile-all", {}),
		onSuccess: (res) => {
			setFeedback({
				tone: res.queued > 0 ? "ok" : "warn",
				message: `Queued ${res.queued} automation reconciliation job(s) (${res.skipped} skipped).`,
			});
			void qc.invalidateQueries({ queryKey: ["automation-items"] });
			void qc.invalidateQueries({ queryKey: ["automation-policies"] });
			void qc.invalidateQueries({ queryKey: ["jobs"] });
		},
		onError: (err) => setFeedback({ tone: "err", message: errMsg(err, "Reconcile all failed.") }),
	});

	const applyAllMutation = useMutation({
		mutationFn: () => {
			const labels = labelsText
				.split(",")
				.map((s) => s.trim())
				.filter(Boolean);
			return api.put<ApplyAllAutomationPolicyResponse>("/automation/policies/apply-all", {
				auto_pr_enabled: autoPR,
				auto_issue_enabled: autoIssue,
				min_severity: minSeverity,
				kev_only: kevOnly,
				grouping,
				max_open_prs: Number.isFinite(maxOpenPRs) ? Math.min(25, Math.max(1, maxOpenPRs)) : 5,
				labels,
				disclosure: defaultDisclosure,
			});
		},
		onSuccess: (res) => {
			setFeedback({
				tone: "ok",
				message: `Applied automation defaults to ${res.updated} active GitHub repositories (${res.skipped} skipped).`,
			});
			setShowDefaults(false);
			void qc.invalidateQueries({ queryKey: ["automation-policies"] });
			void qc.invalidateQueries({ queryKey: ["automation-policy"] });
		},
		onError: (err) =>
			setFeedback({ tone: "err", message: errMsg(err, "Failed to update portfolio defaults.") }),
	});

	const items = query.data?.items ?? [];
	const policySummary = policiesQuery.data;

	return (
		<Card
			title="GitHub security PRs & tracking issues"
			sub="Direct manifest patch pull requests and idempotent advisory issues with post-scan auto-close"
			testId="portfolio-automation-card"
			actions={
				<div className="projects-toolbar">
					<Segmented<"" | "pull_request" | "issue">
						label="Filter automation items by kind"
						value={kindFilter}
						onChange={setKindFilter}
						options={[
							{ id: "", label: "All" },
							{ id: "pull_request", label: "Pull requests" },
							{ id: "issue", label: "Issues" },
						]}
					/>
					<select
						className="input w-auto max-w-full"
						aria-label="Filter automation items by status"
						value={statusFilter}
						onChange={(e) => setStatusFilter(e.target.value as "" | "open" | "merged" | "closed")}
					>
						<option value="">All states</option>
						<option value="open">open</option>
						<option value="merged">merged</option>
						<option value="closed">closed</option>
					</select>
					{canAdmin && (
						<>
							<Button
								size="sm"
								disabled={reconcileAllMutation.isPending}
								onClick={() => reconcileAllMutation.mutate()}
							>
								<Play size={13} strokeWidth={1.8} aria-hidden="true" />
								{reconcileAllMutation.isPending ? "Reconciling…" : "Reconcile all"}
							</Button>
							<Button
								size="sm"
								disabled={syncMutation.isPending}
								onClick={() => syncMutation.mutate()}
							>
								<RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
								{syncMutation.isPending ? "Syncing…" : "Sync PRs & issues"}
							</Button>
							<Button
								size="sm"
								onClick={() => {
									if (!showDefaults) {
										const policies = policiesQuery.data?.policies ?? [];
										const seed =
											policies.find((p) => p.auto_pr_enabled || p.auto_issue_enabled) ??
											policies[0];
										if (seed) {
											setAutoPR(seed.auto_pr_enabled);
											setAutoIssue(seed.auto_issue_enabled);
											if (
												seed.min_severity === "critical" ||
												seed.min_severity === "high" ||
												seed.min_severity === "medium" ||
												seed.min_severity === "low"
											) {
												setMinSeverity(seed.min_severity);
											}
											setKevOnly(seed.kev_only);
											if (
												seed.grouping === "package" ||
												seed.grouping === "ecosystem" ||
												seed.grouping === "all"
											) {
												setGrouping(seed.grouping);
											}
											setMaxOpenPRs(seed.max_open_prs);
											setLabelsText(seed.labels.join(", "));
											setDefaultDisclosure(seed.disclosure);
										}
									}
									setShowDefaults((v) => !v);
								}}
							>
								{showDefaults ? "Hide defaults" : "Configure portfolio defaults"}
							</Button>
						</>
					)}
				</div>
			}
		>
			{policySummary && (
				<div className="pad flex flex-wrap items-center justify-between gap-2 border-b border-(--line) text-[12.5px] text-(--text-2)">
					<span className="tabular-nums">
						{policySummary.total_github_projects} active GitHub repositories · Auto-PR enabled on{" "}
						<strong className="text-(--text)">{policySummary.auto_pr_enabled}</strong> · Auto-Issue
						enabled on <strong className="text-(--text)">{policySummary.auto_issue_enabled}</strong>
					</span>
					<span className="muted">
						PRs open under your connected GitHub App bot identity (`@hexu rebase`, `close`,
						`ignore`)
					</span>
				</div>
			)}
			{canAdmin && showDefaults && (
				<form
					className="pad stack-sm border-b border-(--line) bg-(--surface-2)"
					onSubmit={(e) => {
						e.preventDefault();
						applyAllMutation.mutate();
					}}
				>
					<div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
						<label className="field cursor-pointer">
							<span>Auto-PR mode</span>
							<span className="flex items-center gap-2 font-normal text-(--text-2)">
								<input
									type="checkbox"
									checked={autoPR}
									onChange={(e) => setAutoPR(e.target.checked)}
								/>
								Enable automatic fix PRs
							</span>
						</label>
						<label className="field cursor-pointer">
							<span>Auto-Issue digests</span>
							<span className="flex items-center gap-2 font-normal text-(--text-2)">
								<input
									type="checkbox"
									checked={autoIssue}
									onChange={(e) => setAutoIssue(e.target.checked)}
								/>
								Enable tracking digest issues
							</span>
						</label>
						<label className="field">
							<span>Minimum effective severity</span>
							<select
								className="input"
								value={minSeverity}
								onChange={(e) =>
									setMinSeverity(e.target.value as "critical" | "high" | "medium" | "low")
								}
							>
								<option value="critical">critical</option>
								<option value="high">high</option>
								<option value="medium">medium</option>
								<option value="low">low</option>
							</select>
						</label>
						<label className="field">
							<span>PR grouping</span>
							<select
								className="input"
								value={grouping}
								onChange={(e) => setGrouping(e.target.value as "package" | "ecosystem" | "all")}
							>
								<option value="package">One PR per package</option>
								<option value="ecosystem">Grouped per ecosystem</option>
								<option value="all">Single PR (all ecosystems)</option>
							</select>
						</label>
						<label className="field">
							<span>Max open PRs / repo</span>
							<input
								className="input"
								type="number"
								min={1}
								max={25}
								value={maxOpenPRs}
								onChange={(e) => setMaxOpenPRs(Number(e.target.value) || 5)}
							/>
						</label>
						<label className="field">
							<span>Labels (comma-separated)</span>
							<input
								className="input"
								type="text"
								value={labelsText}
								onChange={(e) => setLabelsText(e.target.value)}
								placeholder="security,hexu"
							/>
						</label>
						<label className="field cursor-pointer">
							<span>KEV gate</span>
							<span className="flex items-center gap-2 font-normal text-(--text-2)">
								<input
									type="checkbox"
									checked={kevOnly}
									onChange={(e) => setKevOnly(e.target.checked)}
								/>
								Only CISA KEV exploited
							</span>
						</label>
						<label className="field">
							<span>Disclosure on GitHub</span>
							<select
								className="input"
								value={defaultDisclosure}
								onChange={(e) => setDefaultDisclosure(e.target.value as Disclosure)}
							>
								{disclosureOptions.map((o) => (
									<option key={o.value} value={o.value}>
										{o.label}
									</option>
								))}
							</select>
						</label>
					</div>
					<div className="row-actions">
						<Button size="sm" type="submit" disabled={applyAllMutation.isPending}>
							{applyAllMutation.isPending ? "Applying…" : "Apply to all GitHub repos"}
						</Button>
						<Button size="sm" onClick={() => setShowDefaults(false)}>
							Cancel
						</Button>
					</div>
				</form>
			)}
			{feedback && (
				<div className="pad">
					<Notice tone={feedback.tone}>{feedback.message}</Notice>
				</div>
			)}
			{query.isLoading ? (
				<PageLoading />
			) : items.length === 0 ? (
				<EmptyState
					icon={<GitPullRequest size={18} strokeWidth={1.6} />}
					title="No tracked security PRs or issues"
					hint="Use Vulnerabilities to open 1-click fix PRs or advisory tracking issues directly against GitHub repositories."
				/>
			) : (
				<AutomationItemsTable items={items} showProject />
			)}
		</Card>
	);
}

function AutomationItemsTable({
	items,
	showProject = false,
}: {
	items: AutomationItem[];
	showProject?: boolean;
}) {
	return (
		<Table<AutomationItem>
			rows={items}
			rowKey={(it) => it.id}
			minWidth={0}
			columns={[
				{
					key: "item",
					label: "PR / Issue",
					primary: true,
					render: (it) => (
						<>
							<div className="cell-main row-actions">
								<span className="muted text-[12px] font-medium">
									{it.kind === "pull_request" ? "PR" : "Issue"}
								</span>
								{it.external_url ? (
									<a
										className="link inline-flex items-center gap-1"
										href={it.external_url}
										target="_blank"
										rel="noreferrer"
									>
										#{it.external_number} {it.title}
										<ExternalLink size={12} strokeWidth={1.8} aria-hidden="true" />
									</a>
								) : (
									<span>{it.title}</span>
								)}
							</div>
							<div className="cell-sub mono">
								{showProject && (
									<>
										<Link className="link" to={`/projects/${it.project_id}`}>
											{it.project_name || shortSHA(it.project_id, 8)}
										</Link>{" "}
										·{" "}
									</>
								)}
								{it.package_name}
								{it.target_version ? ` → ${it.target_version}` : ""}
								{it.source_path ? ` · ${it.source_path}` : ""}
							</div>
						</>
					),
				},
				{
					key: "sev",
					label: "Max severity",
					nowrap: true,
					render: (it) => <Severity value={it.max_severity} />,
				},
				{
					key: "advisories",
					label: "Advisories",
					nowrap: true,
					render: (it) => (
						<span className="muted num text-[13px]">
							{it.finding_count} {it.finding_count === 1 ? "finding" : "findings"}
						</span>
					),
				},
				{
					key: "status",
					label: "Status",
					nowrap: true,
					render: (it) => (
						<Tag tone={automationStatusTone(it.status)} dot>
							{it.status}
						</Tag>
					),
				},
				{
					key: "updated",
					label: "Updated",
					nowrap: true,
					render: (it) => <Time value={it.updated_at} />,
				},
			]}
		/>
	);
}
