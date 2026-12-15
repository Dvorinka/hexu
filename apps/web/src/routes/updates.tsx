import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { GitPullRequest, Layers, ShieldCheck, Wrench } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { shortSHA } from "../lib/format";
import { PortfolioAutomationCard } from "../components/automation-panel";
import {
	Button,
	ButtonLink,
	Card,
	Disclosure,
	CopyButton,
	EmptyState,
	Notice,
	PageHeader,
	PageLoading,
	Segmented,
	Stat,
	Stats,
	StatusTag,
	Table,
	Tag,
	Time,
	type Tone,
} from "../components/ui";

type UpdateRequestsResponse = ResponseOf<"/update-requests", "get">;
type UpdateRequest = UpdateRequestsResponse["update_requests"][number];
type UpdateRequestDetail = ResponseOf<"/update-requests/{id}", "get">;
type QueuePlanResponse = ResponseOf<"/projects/{id}/updates/plan", "post">;
type SecurityFixResponse = ResponseOf<"/projects/{id}/updates/security-fix", "post">;
type UpdateScheduleResponse = ResponseOf<"/projects/{id}/update-schedule", "get">;
type UpsertUpdateScheduleResponse = ResponseOf<"/projects/{id}/update-schedule", "put">;
type UpdateWorkersResponse = ResponseOf<"/update-workers", "get">;
type UpdateWorker = UpdateWorkersResponse["workers"][number];
type CreateWorkerResponse = ResponseOf<"/update-workers", "post">;
type CredentialGrantsResponse = ResponseOf<"/credential-grants", "get">;
type CredentialGrant = CredentialGrantsResponse["credential_grants"][number];
type ProjectsResponse = ResponseOf<"/projects", "get">;
type ProjectWorkspacesResponse = ResponseOf<"/projects/{id}/workspaces", "get">;
type PortfolioCampaignsResponse = ResponseOf<"/updates/portfolio/campaigns", "get">;
type PortfolioCampaignView = PortfolioCampaignsResponse["campaigns"][number];
type CreatePortfolioPlanResponse = ResponseOf<"/updates/portfolio/plan", "post">;
type PortfolioDecision = CreatePortfolioPlanResponse["decisions"][number];
type GroupingPolicy = "none" | "ecosystem" | "all";

const UPDATE_INTERVAL_OPTIONS = [
	{ value: 3600, label: "hourly" },
	{ value: 21600, label: "every 6 hours" },
	{ value: 86400, label: "daily" },
	{ value: 604800, label: "weekly" },
];

const GROUPING_OPTIONS: { value: GroupingPolicy; label: string }[] = [
	{ value: "none", label: "none (per package)" },
	{ value: "ecosystem", label: "ecosystem (by manager)" },
	{ value: "all", label: "all (single group)" },
];

function parsePolicyObject(
	raw: string,
): { ok: true; value: Record<string, unknown> } | { ok: false; error: string } {
	const trimmed = raw.trim();
	if (!trimmed) return { ok: true, value: {} };
	try {
		const parsed: unknown = JSON.parse(trimmed);
		if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
			return { ok: false, error: "Update policy must be a JSON object." };
		}
		return { ok: true, value: parsed as Record<string, unknown> };
	} catch {
		return { ok: false, error: "Update policy must be valid JSON." };
	}
}

function apiErrorMessage(err: unknown, fallback = "Request failed."): string {
	return err instanceof APIError ? err.message : err instanceof Error ? err.message : fallback;
}

function updateStatusTone(status: UpdateRequest["status"]): Tone {
	switch (status) {
		case "pr_opened":
			return "ok";
		case "proposed":
		case "approved":
			return "warn";
		case "queued":
		case "running":
			return "live";
		case "rejected":
		case "failed":
			return "err";
		default:
			return "outline";
	}
}

function workerPhases(capabilities: Record<string, unknown>): string[] {
	const raw = capabilities.phases;
	if (!Array.isArray(raw)) return [];
	return raw.filter((v): v is string => typeof v === "string");
}

export function UpdatesPage() {
	const qc = useQueryClient();
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";

	const [searchParams] = useSearchParams();
	const [statusFilter, setStatusFilter] = useState("");
	const [selectedProjectID, setSelectedProjectID] = useState(
		() => searchParams.get("project") ?? "",
	);
	const [planGrouping, setPlanGrouping] = useState<GroupingPolicy>("none");
	const [planIncremental, setPlanIncremental] = useState(false);
	const [selectedTargetPaths, setSelectedTargetPaths] = useState<string[]>([]);
	const [planPolicyText, setPlanPolicyText] = useState("{}");
	const [portfolioName, setPortfolioName] = useState("portfolio-incremental-sweep");
	const [portfolioGrouping, setPortfolioGrouping] = useState<GroupingPolicy>("ecosystem");
	const [portfolioIncremental, setPortfolioIncremental] = useState(true);
	const [portfolioMaxProjects, setPortfolioMaxProjects] = useState(50);
	const [lastDecisions, setLastDecisions] = useState<PortfolioDecision[] | null>(null);
	const [scheduleIntervalChoice, setScheduleIntervalChoice] = useState<number | null>(null);
	const [scheduleGroupingChoice, setScheduleGroupingChoice] = useState<GroupingPolicy | null>(null);
	const [scheduleEngineDraft, setScheduleEngineDraft] = useState<string | null>(null);
	const [schedulePolicyDraft, setSchedulePolicyDraft] = useState<string | null>(null);
	const [inspectedRequestID, setInspectedRequestID] = useState<string | null>(null);
	const [actionFeedback, setActionFeedback] = useState<{
		tone: "ok" | "warn" | "err";
		message: string;
	} | null>(null);
	const [fixPackage, setFixPackage] = useState(() => searchParams.get("package") ?? "");
	const [fixEcosystem, setFixEcosystem] = useState(() => searchParams.get("ecosystem") ?? "npm");
	const [fixTargetVersion, setFixTargetVersion] = useState(
		() => searchParams.get("target_version") ?? "",
	);
	const [fixSourcePath, setFixSourcePath] = useState(() => searchParams.get("source_path") ?? "");
	const [workerName, setWorkerName] = useState("");
	const [workerScope, setWorkerScope] = useState<"plan" | "plan,apply">("plan");
	const [issuedWorkerToken, setIssuedWorkerToken] = useState<string | null>(null);
	const [activeTab, setActiveTab] = useState<"requests" | "planning" | "workers">(() =>
		searchParams.get("project") || searchParams.get("package") ? "planning" : "requests",
	);

	const requestsQuery = useQuery({
		queryKey: ["update-requests", statusFilter],
		queryFn: () => {
			const params = new URLSearchParams({ limit: "100" });
			if (statusFilter) params.set("status", statusFilter);
			return api.get<UpdateRequestsResponse>(`/update-requests?${params.toString()}`);
		},
		refetchInterval: 15000,
	});

	const workersQuery = useQuery({
		queryKey: ["update-workers"],
		queryFn: () => api.get<UpdateWorkersResponse>("/update-workers"),
		refetchInterval: 10000,
	});

	const grantsQuery = useQuery({
		queryKey: ["credential-grants"],
		queryFn: () => api.get<CredentialGrantsResponse>("/credential-grants?limit=50"),
		refetchInterval: 10000,
	});

	const projectsQuery = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<ProjectsResponse>("/projects"),
	});

	const portfolioCampaignsQuery = useQuery({
		queryKey: ["portfolio-update-campaigns"],
		queryFn: () => api.get<PortfolioCampaignsResponse>("/updates/portfolio/campaigns?limit=15"),
		refetchInterval: 10000,
	});

	const detailQuery = useQuery({
		queryKey: ["update-request-detail", inspectedRequestID],
		enabled: Boolean(inspectedRequestID),
		queryFn: () => api.get<UpdateRequestDetail>(`/update-requests/${inspectedRequestID}`),
	});

	const refreshAll = () => {
		void qc.invalidateQueries({ queryKey: ["update-requests"] });
		void qc.invalidateQueries({ queryKey: ["update-workers"] });
		void qc.invalidateQueries({ queryKey: ["credential-grants"] });
		void qc.invalidateQueries({ queryKey: ["portfolio-update-campaigns"] });
		if (effectiveProjectID) {
			void qc.invalidateQueries({ queryKey: ["project-workspaces", effectiveProjectID] });
		}
		if (inspectedRequestID) {
			void qc.invalidateQueries({ queryKey: ["update-request-detail", inspectedRequestID] });
		}
	};

	const activeProjects = (projectsQuery.data?.projects ?? []).filter(
		(p) => p.status === "active" && !p.archived,
	);
	const effectiveProjectID = selectedProjectID || activeProjects[0]?.id || "";
	const projectNames = new Map(
		(projectsQuery.data?.projects ?? []).map((p) => [p.id, p.repo_full_name]),
	);

	useEffect(() => {
		setScheduleIntervalChoice(null);
		setScheduleGroupingChoice(null);
		setScheduleEngineDraft(null);
		setSchedulePolicyDraft(null);
		setSelectedTargetPaths([]);
	}, [effectiveProjectID]);

	const workspacesQuery = useQuery({
		queryKey: ["project-workspaces", effectiveProjectID],
		enabled: Boolean(effectiveProjectID),
		queryFn: () =>
			api.get<ProjectWorkspacesResponse>(
				`/projects/${encodeURIComponent(effectiveProjectID)}/workspaces`,
			),
		refetchInterval: 15000,
	});

	const scheduleQuery = useQuery({
		queryKey: ["update-schedule", effectiveProjectID],
		enabled: Boolean(effectiveProjectID),
		queryFn: () =>
			api.get<UpdateScheduleResponse>(
				`/projects/${encodeURIComponent(effectiveProjectID)}/update-schedule`,
			),
		refetchInterval: 15000,
	});

	const queuePlan = useMutation({
		mutationFn: ({
			projectID,
			grouping,
			incremental,
			targetPaths,
			policy,
		}: {
			projectID: string;
			grouping: GroupingPolicy;
			incremental: boolean;
			targetPaths: string[];
			policy: Record<string, unknown>;
		}) =>
			api.post<QueuePlanResponse>(`/projects/${projectID}/updates/plan`, {
				grouping,
				incremental,
				target_paths: targetPaths,
				policy,
			}),
		onSuccess: (res) => {
			const warnNote =
				res.sanitization_warnings.length > 0
					? ` Sanitizer applied: ${res.sanitization_warnings.join(" ")}`
					: "";
			const scopeNote =
				res.update_request.target_paths && res.update_request.target_paths.length > 0
					? ` Scoped to ${res.update_request.target_paths.join(", ")}.`
					: "";
			setActionFeedback({
				tone: res.sanitization_warnings.length > 0 ? "warn" : "ok",
				message: `Queued dry-run update plan ${shortSHA(res.update_request.id, 8)}.${scopeNote}${warnNote}`,
			});
			setInspectedRequestID(res.update_request.id);
			setActiveTab("requests");
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({ tone: "err", message: apiErrorMessage(err, "Could not queue plan.") });
		},
	});

	const queueSecurityFix = useMutation({
		mutationFn: () =>
			api.post<SecurityFixResponse>(`/projects/${effectiveProjectID}/updates/security-fix`, {
				package_name: fixPackage.trim(),
				ecosystem: fixEcosystem.trim(),
				target_version: fixTargetVersion.trim(),
				source_path: fixSourcePath.trim(),
			}),
		onSuccess: (res) => {
			setActionFeedback({
				tone: "ok",
				message: `Queued MIT lockfile-regen security fix ${shortSHA(res.update_request.id, 8)} for ${fixPackage.trim()}.`,
			});
			setInspectedRequestID(res.update_request.id);
			setActiveTab("requests");
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({
				tone: "err",
				message: apiErrorMessage(err, "Could not queue lockfile-regen security fix."),
			});
		},
	});

	const createPortfolioSweep = useMutation({
		mutationFn: () =>
			api.post<CreatePortfolioPlanResponse>("/updates/portfolio/plan", {
				name: portfolioName.trim() || "portfolio-incremental-sweep",
				grouping: portfolioGrouping,
				incremental: portfolioIncremental,
				max_projects: portfolioMaxProjects,
			}),
		onSuccess: (res) => {
			setLastDecisions(res.decisions);
			setActionFeedback({
				tone: res.campaign.queued_count > 0 ? "ok" : "warn",
				message: `Portfolio campaign "${res.campaign.name}": queued ${res.campaign.queued_count} of ${res.campaign.total_projects} projects (${res.campaign.skipped_unchanged_count} unchanged, ${res.campaign.skipped_active_count} active, ${res.campaign.skipped_ineligible_count} ineligible).`,
			});
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({
				tone: "err",
				message: apiErrorMessage(err, "Could not launch portfolio update sweep."),
			});
		},
	});

	const saveSchedule = useMutation({
		mutationFn: ({
			projectID,
			enabled,
			intervalSeconds,
			engineVersion,
			grouping,
			policy,
		}: {
			projectID: string;
			enabled: boolean;
			intervalSeconds: number;
			engineVersion: string;
			grouping: GroupingPolicy;
			policy: Record<string, unknown>;
		}) =>
			api.put<UpsertUpdateScheduleResponse>(
				`/projects/${encodeURIComponent(projectID)}/update-schedule`,
				{
					enabled,
					interval_seconds: intervalSeconds,
					engine_version: engineVersion,
					grouping,
					policy,
				},
			),
		onSuccess: (res) => {
			setScheduleIntervalChoice(null);
			setScheduleGroupingChoice(null);
			setScheduleEngineDraft(null);
			setSchedulePolicyDraft(null);
			const warnNote =
				res.sanitization_warnings.length > 0
					? ` Sanitizer applied: ${res.sanitization_warnings.join(" ")}`
					: "";
			setActionFeedback({
				tone: res.sanitization_warnings.length > 0 ? "warn" : "ok",
				message: `Saved update schedule (${res.update_schedule.enabled ? "enabled" : "disabled"}, grouping: ${res.update_schedule.grouping}).${warnNote}`,
			});
			void qc.invalidateQueries({ queryKey: ["update-schedule", effectiveProjectID] });
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({
				tone: "err",
				message: apiErrorMessage(err, "Could not save update schedule."),
			});
		},
	});

	const approveRequest = useMutation({
		mutationFn: ({ id, planDigest }: { id: string; planDigest: string }) =>
			api.post(`/update-requests/${id}/approve`, { plan_digest: planDigest }),
		onSuccess: (_res, vars) => {
			setActionFeedback({
				tone: "ok",
				message: `Approved plan digest ${shortSHA(vars.planDigest, 12)} for apply.`,
			});
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({ tone: "err", message: apiErrorMessage(err, "Approval failed.") });
		},
	});

	const rejectRequest = useMutation({
		mutationFn: (id: string) =>
			api.post(`/update-requests/${id}/reject`, { note: "Rejected from control plane UI" }),
		onSuccess: () => {
			setActionFeedback({ tone: "ok", message: "Proposed update rejected." });
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({ tone: "err", message: apiErrorMessage(err, "Rejection failed.") });
		},
	});

	const cancelRequest = useMutation({
		mutationFn: (id: string) =>
			api.post(`/update-requests/${id}/cancel`, { reason: "Cancelled from control plane UI" }),
		onSuccess: () => {
			setActionFeedback({ tone: "ok", message: "Update request cancelled." });
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({ tone: "err", message: apiErrorMessage(err, "Cancellation failed.") });
		},
	});

	const createWorker = useMutation({
		mutationFn: () =>
			api.post<CreateWorkerResponse>("/update-workers", {
				name: workerName.trim(),
				capabilities: { phases: workerScope === "plan,apply" ? ["plan", "apply"] : ["plan"] },
			}),
		onSuccess: (res) => {
			setIssuedWorkerToken(res.token);
			setWorkerName("");
			setActionFeedback({
				tone: "ok",
				message: `Registered isolated update worker "${res.worker.name}". Copy its token now.`,
			});
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({
				tone: "err",
				message: apiErrorMessage(err, "Could not register worker."),
			});
		},
	});

	const disableWorker = useMutation({
		mutationFn: (id: string) => api.post(`/update-workers/${id}/disable`),
		onSuccess: () => {
			setActionFeedback({ tone: "ok", message: "Update worker disabled." });
			refreshAll();
		},
		onError: (err) => {
			setActionFeedback({
				tone: "err",
				message: apiErrorMessage(err, "Could not disable worker."),
			});
		},
	});

	if (requestsQuery.isLoading || workersQuery.isLoading) {
		return <PageLoading />;
	}

	const requests = requestsQuery.data?.update_requests ?? [];
	const workers = workersQuery.data?.workers ?? [];
	const workspaces = workspacesQuery.data?.workspaces ?? [];
	const campaigns = portfolioCampaignsQuery.data?.campaigns ?? [];
	const credentialGrants = grantsQuery.data?.credential_grants ?? [];
	const proposedCount = requests.filter((r) => r.status === "proposed").length;
	const prOpenedCount = requests.filter((r) => r.status === "pr_opened").length;
	const onlineWorkersCount = workers.filter((w) => w.status === "online").length;
	const savedSchedule = scheduleQuery.data?.update_schedule ?? null;
	const shownInterval = scheduleIntervalChoice ?? savedSchedule?.interval_seconds ?? 86400;
	const shownGrouping: GroupingPolicy =
		scheduleGroupingChoice ?? (savedSchedule?.grouping as GroupingPolicy | undefined) ?? "none";
	const shownEngine = scheduleEngineDraft ?? savedSchedule?.engine_version ?? "39.0.0";
	const shownPolicyText =
		schedulePolicyDraft ?? (savedSchedule ? JSON.stringify(savedSchedule.policy, null, 2) : "{}");
	const intervalChoices = UPDATE_INTERVAL_OPTIONS.some((o) => o.value === shownInterval)
		? UPDATE_INTERVAL_OPTIONS
		: [{ value: shownInterval, label: `every ${shownInterval}s` }, ...UPDATE_INTERVAL_OPTIONS];
	const inspectedRequest = detailQuery.data?.update_request ?? null;

	return (
		<>
			<PageHeader
				title="Updates"
				desc="Automated security pull requests, update plans, and schedules."
				actions={
					<Segmented<"requests" | "planning" | "workers">
						label="Updates workspace tabs"
						value={activeTab}
						onChange={setActiveTab}
						options={[
							{ id: "requests", label: "Security PRs & requests", count: requests.length },
							{ id: "planning", label: "Planning & schedules" },
							{ id: "workers", label: "Workers & grants", count: workers.length },
						]}
					/>
				}
			/>

			{actionFeedback && <Notice tone={actionFeedback.tone}>{actionFeedback.message}</Notice>}

			<Stats label="Update orchestration summary">
				<Stat label="Update requests" value={requests.length} />
				<Stat
					label="Awaiting approval"
					value={proposedCount}
					tone={proposedCount > 0 ? "warn" : undefined}
				/>
				<Stat
					label="PRs opened"
					value={prOpenedCount}
					tone={prOpenedCount > 0 ? "ok" : undefined}
				/>
				<Stat
					label="Online workers"
					value={onlineWorkersCount}
					tone={onlineWorkersCount > 0 ? "ok" : undefined}
					hint={`${workers.length} registered`}
				/>
			</Stats>

			{activeTab === "requests" && <PortfolioAutomationCard />}

			{activeTab === "planning" && canAdmin && (
				<Card
					title="Queue dry-run update plan"
					sub="Queues a credential-free Renovate dry-run plan with explicit grouping and sanitized policy"
				>
					<form
						className="pad stack-sm"
						onSubmit={(event) => {
							event.preventDefault();
							if (!effectiveProjectID) return;
							const parsed = parsePolicyObject(planPolicyText);
							if (!parsed.ok) {
								setActionFeedback({ tone: "err", message: parsed.error });
								return;
							}
							queuePlan.mutate({
								projectID: effectiveProjectID,
								grouping: planGrouping,
								incremental: planIncremental,
								targetPaths: planIncremental ? [] : selectedTargetPaths,
								policy: parsed.value,
							});
						}}
					>
						<div className="inline-controls">
							<select
								className="input w-72 max-w-full"
								aria-label="Target project for update plan"
								value={effectiveProjectID}
								onChange={(event) => setSelectedProjectID(event.target.value)}
							>
								{activeProjects.length === 0 && <option value="">No active projects</option>}
								{activeProjects.map((p) => (
									<option key={p.id} value={p.id}>
										{p.repo_full_name}
									</option>
								))}
							</select>
							<select
								className="input"
								aria-label="Update grouping policy"
								data-testid="update-plan-grouping"
								value={planGrouping}
								onChange={(event) => setPlanGrouping(event.target.value as GroupingPolicy)}
							>
								{GROUPING_OPTIONS.map((option) => (
									<option key={option.value} value={option.value}>
										grouping: {option.label}
									</option>
								))}
							</select>
							<label className="inline-flex items-center gap-2 text-[12.5px]">
								<input
									type="checkbox"
									data-testid="update-plan-incremental"
									checked={planIncremental}
									onChange={(event) => setPlanIncremental(event.target.checked)}
								/>
								<span>Incremental (changed workspaces only)</span>
							</label>
							<Button
								type="submit"
								variant="primary"
								size="sm"
								disabled={!effectiveProjectID || queuePlan.isPending}
							>
								<ShieldCheck size={13} strokeWidth={1.8} aria-hidden="true" />
								{queuePlan.isPending ? "Queueing…" : "Queue dry-run plan"}
							</Button>
						</div>
						{workspaces.length > 0 && (
							<div className="stack-xs" data-testid="project-workspaces-selector">
								<span className="note">
									Monorepo workspaces detected ({workspaces.length}): leave unchecked for whole repo
									or select paths when incremental mode is off.
								</span>
								<div className="row-actions flex-wrap">
									{workspaces.map((ws) => {
										const checked = selectedTargetPaths.includes(ws.path);
										return (
											<label
												key={ws.path}
												className="inline-flex items-center gap-1.5 rounded border border-[var(--line)] bg-[var(--surface-2)] px-2 py-1 text-[12px]"
											>
												<input
													type="checkbox"
													disabled={planIncremental}
													checked={checked}
													onChange={(event) => {
														setSelectedTargetPaths((prev) =>
															event.target.checked
																? [...prev, ws.path]
																: prev.filter((p) => p !== ws.path),
														);
													}}
												/>
												<code className="mono">{ws.path}</code>
												<span className="muted">({ws.manifest_count})</span>
												<Tag tone={ws.changed_since_last_plan ? "warn" : "outline"}>
													{ws.changed_since_last_plan ? "changed" : "unchanged"}
												</Tag>
											</label>
										);
									})}
								</div>
							</div>
						)}
						<label className="stack-xs">
							<span className="note">
								Sanitized Renovate policy JSON (automerge and lifecycle hooks are forced off)
							</span>
							<textarea
								className="input mono text-[12px]"
								rows={3}
								aria-label="Update plan policy JSON"
								data-testid="update-plan-policy"
								value={planPolicyText}
								onChange={(event) => setPlanPolicyText(event.target.value)}
								placeholder="{}"
							/>
						</label>
					</form>
				</Card>
			)}

			{activeTab === "planning" && canAdmin && (
				<Card
					title="Queue MIT lockfile-regen security fix"
					sub="Dependency-free lockfile regeneration (scripts disabled) for one explicit package bump"
				>
					<form
						className="pad stack-sm"
						data-testid="security-fix-form"
						onSubmit={(event) => {
							event.preventDefault();
							if (!effectiveProjectID) return;
							queueSecurityFix.mutate();
						}}
					>
						<div className="inline-controls">
							<input
								className="input w-56 max-w-full"
								type="text"
								aria-label="Security fix package name"
								data-testid="security-fix-package"
								value={fixPackage}
								onChange={(event) => setFixPackage(event.target.value)}
								placeholder="package name (e.g. express)"
							/>
							<select
								className="input"
								aria-label="Security fix ecosystem"
								data-testid="security-fix-ecosystem"
								value={fixEcosystem}
								onChange={(event) => setFixEcosystem(event.target.value)}
							>
								{["npm", "pnpm", "yarn", "bun", "golang", "cargo", "uv", "poetry"].map((eco) => (
									<option key={eco} value={eco}>
										{eco}
									</option>
								))}
							</select>
							<input
								className="input w-40"
								type="text"
								aria-label="Security fix target version"
								data-testid="security-fix-target-version"
								value={fixTargetVersion}
								onChange={(event) => setFixTargetVersion(event.target.value)}
								placeholder="target version"
							/>
							<input
								className="input w-64 max-w-full"
								type="text"
								aria-label="Security fix source path"
								data-testid="security-fix-source-path"
								value={fixSourcePath}
								onChange={(event) => setFixSourcePath(event.target.value)}
								placeholder="source path (e.g. package-lock.json)"
							/>
							<Button
								type="submit"
								variant="primary"
								size="sm"
								data-testid="security-fix-submit"
								disabled={
									!effectiveProjectID ||
									queueSecurityFix.isPending ||
									!fixPackage.trim() ||
									!fixTargetVersion.trim() ||
									!fixSourcePath.trim()
								}
							>
								<ShieldCheck size={13} strokeWidth={1.8} aria-hidden="true" />
								{queueSecurityFix.isPending ? "Queueing…" : "Queue MIT lockfile-regen security fix"}
							</Button>
						</div>
						<span className="note">
							Queues a credential-free dry-run plan; review the unified diff before approving apply.
						</span>
					</form>
				</Card>
			)}

			{activeTab === "planning" && effectiveProjectID && (
				<Card
					title="Recurring update schedule & policy"
					sub={`Automated dry-run policy for ${projectNames.get(effectiveProjectID) ?? shortSHA(effectiveProjectID, 8)}`}
					testId="update-schedule-control"
				>
					<div className="pad stack-sm">
						{scheduleQuery.isLoading ? (
							<p className="note">Loading schedule…</p>
						) : scheduleQuery.error ? (
							<Notice tone="err">{apiErrorMessage(scheduleQuery.error)}</Notice>
						) : savedSchedule ? (
							<div className="schedule-state">
								<StatusTag
									status={savedSchedule.enabled ? "active" : "removed"}
									label={savedSchedule.enabled ? "recurring on" : "recurring off"}
								/>
								<Tag tone="outline">grouping: {savedSchedule.grouping}</Tag>
								<Tag tone="outline">renovate {savedSchedule.engine_version}</Tag>
								<span>
									next <Time value={savedSchedule.next_run_at} />
								</span>
								{savedSchedule.last_enqueued_at && (
									<span className="muted">
										last enqueued <Time value={savedSchedule.last_enqueued_at} />
									</span>
								)}
								{savedSchedule.last_update_request_id && (
									<Button
										size="sm"
										variant="ghost"
										onClick={() =>
											setInspectedRequestID(savedSchedule.last_update_request_id ?? null)
										}
									>
										Last request {shortSHA(savedSchedule.last_update_request_id, 8)}
									</Button>
								)}
							</div>
						) : (
							<p className="note">
								No recurring update schedule configured for this project. Manual dry-run plans
								remain available.
							</p>
						)}
						{savedSchedule?.last_error && <Notice tone="warn">{savedSchedule.last_error}</Notice>}
						{canAdmin && (
							<div className="stack-sm">
								<div className="schedule-actions">
									<select
										className="input"
										aria-label="Recurring update interval"
										value={shownInterval}
										onChange={(event) => setScheduleIntervalChoice(Number(event.target.value))}
									>
										{intervalChoices.map((option) => (
											<option key={option.value} value={option.value}>
												{option.label}
											</option>
										))}
									</select>
									<select
										className="input"
										aria-label="Recurring update grouping"
										data-testid="update-schedule-grouping"
										value={shownGrouping}
										onChange={(event) =>
											setScheduleGroupingChoice(event.target.value as GroupingPolicy)
										}
									>
										{GROUPING_OPTIONS.map((option) => (
											<option key={option.value} value={option.value}>
												grouping: {option.label}
											</option>
										))}
									</select>
									<input
										className="input w-32"
										type="text"
										aria-label="Renovate engine version"
										value={shownEngine}
										onChange={(event) => setScheduleEngineDraft(event.target.value)}
										placeholder="39.0.0"
									/>
									<Button
										size="sm"
										variant="primary"
										data-testid="update-schedule-save"
										disabled={saveSchedule.isPending}
										onClick={() => {
											const parsed = parsePolicyObject(shownPolicyText);
											if (!parsed.ok) {
												setActionFeedback({ tone: "err", message: parsed.error });
												return;
											}
											saveSchedule.mutate({
												projectID: effectiveProjectID,
												enabled: savedSchedule?.enabled ?? true,
												intervalSeconds: shownInterval,
												engineVersion: shownEngine.trim() || "39.0.0",
												grouping: shownGrouping,
												policy: parsed.value,
											});
										}}
									>
										{saveSchedule.isPending ? "Saving…" : "Save schedule & policy"}
									</Button>
									{savedSchedule && (
										<Button
											size="sm"
											data-testid="update-schedule-toggle"
											disabled={saveSchedule.isPending}
											onClick={() => {
												const parsed = parsePolicyObject(shownPolicyText);
												if (!parsed.ok) {
													setActionFeedback({ tone: "err", message: parsed.error });
													return;
												}
												saveSchedule.mutate({
													projectID: effectiveProjectID,
													enabled: !savedSchedule.enabled,
													intervalSeconds: shownInterval,
													engineVersion: shownEngine.trim() || "39.0.0",
													grouping: shownGrouping,
													policy: parsed.value,
												});
											}}
										>
											{savedSchedule.enabled ? "Disable recurring" : "Enable recurring"}
										</Button>
									)}
								</div>
								<label className="stack-xs">
									<span className="note">Schedule policy JSON (sanitized before persistence)</span>
									<textarea
										className="input mono text-[12px]"
										rows={3}
										aria-label="Recurring update policy JSON"
										data-testid="update-schedule-policy"
										value={shownPolicyText}
										onChange={(event) => setSchedulePolicyDraft(event.target.value)}
									/>
								</label>
							</div>
						)}
					</div>
				</Card>
			)}

			{activeTab === "planning" && (
				<Card
					title="Portfolio incremental monorepo sweeps"
					sub="Queue dry-run plans only for repositories and monorepo workspaces whose manifests changed since their last approved or proposed plan"
					testId="portfolio-update-card"
				>
					{canAdmin && (
						<div className="pad stack-sm">
							<form
								className="inline-controls"
								onSubmit={(event) => {
									event.preventDefault();
									createPortfolioSweep.mutate();
								}}
							>
								<input
									className="input w-64 max-w-full"
									type="text"
									aria-label="Portfolio campaign name"
									data-testid="portfolio-campaign-name"
									value={portfolioName}
									onChange={(event) => setPortfolioName(event.target.value)}
									placeholder="portfolio-incremental-sweep"
								/>
								<select
									className="input"
									aria-label="Portfolio grouping policy"
									value={portfolioGrouping}
									onChange={(event) => setPortfolioGrouping(event.target.value as GroupingPolicy)}
								>
									{GROUPING_OPTIONS.map((option) => (
										<option key={option.value} value={option.value}>
											grouping: {option.label}
										</option>
									))}
								</select>
								<input
									className="input w-24"
									type="number"
									min={1}
									max={100}
									aria-label="Max repositories"
									value={portfolioMaxProjects}
									onChange={(event) =>
										setPortfolioMaxProjects(
											Math.min(100, Math.max(1, Number(event.target.value) || 50)),
										)
									}
								/>
								<label className="inline-flex items-center gap-2 text-[12.5px]">
									<input
										type="checkbox"
										data-testid="portfolio-incremental-toggle"
										checked={portfolioIncremental}
										onChange={(event) => setPortfolioIncremental(event.target.checked)}
									/>
									<span>Changed workspaces only</span>
								</label>
								<Button
									type="submit"
									variant="primary"
									size="sm"
									data-testid="portfolio-sweep-submit"
									disabled={createPortfolioSweep.isPending || activeProjects.length === 0}
								>
									<Layers size={13} strokeWidth={1.8} aria-hidden="true" />
									{createPortfolioSweep.isPending ? "Planning…" : "Run portfolio sweep"}
								</Button>
							</form>
							{lastDecisions && lastDecisions.length > 0 && (
								<div className="row-actions flex-wrap" data-testid="portfolio-decisions-list">
									{lastDecisions.slice(0, 12).map((d) => (
										<Tag
											key={d.project_id}
											tone={
												d.outcome === "queued"
													? "ok"
													: d.outcome === "skipped_unchanged"
														? "outline"
														: "warn"
											}
										>
											{d.repo_full_name}: {d.outcome}
											{d.target_paths.length > 0 ? ` (${d.target_paths.join(", ")})` : ""}
										</Tag>
									))}
								</div>
							)}
						</div>
					)}
					{campaigns.length === 0 ? (
						<EmptyState
							icon={<Layers size={20} strokeWidth={1.6} aria-hidden="true" />}
							title="No portfolio update campaigns yet"
							hint="Launch an incremental sweep above to queue changed monorepo workspaces across active repositories."
							action={
								<ButtonLink to="/projects" size="sm">
									Open Projects
								</ButtonLink>
							}
						/>
					) : (
						<Table<PortfolioCampaignView>
							rows={campaigns}
							rowKey={(c) => c.id}
							minWidth={0}
							columns={[
								{
									key: "name",
									label: "Campaign",
									primary: true,
									render: (c) => (
										<>
											<div className="cell-main">{c.name}</div>
											<div className="cell-sub mono">
												{shortSHA(c.id, 8)} · grouping: {c.grouping} ·{" "}
												{c.incremental ? "incremental" : "full"}
											</div>
										</>
									),
								},
								{
									key: "counts",
									label: "Evaluation",
									render: (c) => (
										<div className="row-actions">
											<Tag tone={c.queued_count > 0 ? "ok" : "outline"}>
												queued {c.queued_count}
											</Tag>
											<Tag tone="outline">unchanged {c.skipped_unchanged_count}</Tag>
											{c.skipped_active_count > 0 && (
												<Tag tone="warn">active {c.skipped_active_count}</Tag>
											)}
											{c.skipped_ineligible_count > 0 && (
												<Tag tone="outline">ineligible {c.skipped_ineligible_count}</Tag>
											)}
										</div>
									),
								},
								{
									key: "progress",
									label: "Linked requests",
									render: (c) => (
										<div className="row-actions">
											<Tag tone="live">running/queued {c.active_requests}</Tag>
											<Tag tone="warn">proposed {c.proposed_requests}</Tag>
											<Tag tone="ok">PRs {c.pr_opened_requests}</Tag>
											{c.failed_requests > 0 && <Tag tone="err">failed {c.failed_requests}</Tag>}
										</div>
									),
								},
								{
									key: "created",
									label: "Created",
									nowrap: true,
									render: (c) => <Time value={c.created_at} />,
								},
							]}
						/>
					)}
				</Card>
			)}

			{activeTab === "requests" && (
				<Card
					title="Update requests"
					sub="Plan proposals, digest-pinned approvals, and PR apply outcomes"
					actions={
						<select
							className="input"
							aria-label="Filter update requests by status"
							value={statusFilter}
							onChange={(event) => setStatusFilter(event.target.value)}
						>
							<option value="">All statuses</option>
							<option value="queued">queued</option>
							<option value="running">running</option>
							<option value="proposed">proposed</option>
							<option value="approved">approved</option>
							<option value="pr_opened">pr_opened</option>
							<option value="rejected">rejected</option>
							<option value="failed">failed</option>
							<option value="cancelled">cancelled</option>
						</select>
					}
				>
					{requests.length === 0 ? (
						<EmptyState
							icon={<GitPullRequest size={20} strokeWidth={1.6} aria-hidden="true" />}
							title="No update requests yet"
							hint="Queue a dry-run update plan for an active repository or open a fix PR from Vulnerabilities."
							action={
								<ButtonLink to="/vulnerabilities" size="sm" variant="primary">
									Open Vulnerabilities
								</ButtonLink>
							}
						/>
					) : (
						<Table<UpdateRequest>
							rows={requests}
							rowKey={(r) => r.id}
							minWidth={0}
							columns={[
								{
									key: "project",
									label: "Repository",
									primary: true,
									render: (r) => (
										<>
											<Link className="link cell-main" to={`/projects/${r.project_id}`}>
												{projectNames.get(r.project_id) ?? shortSHA(r.project_id, 8)}
											</Link>
											<div className="cell-sub mono">
												commit {shortSHA(r.commit_sha, 10)} · {shortSHA(r.id, 8)}
											</div>
										</>
									),
								},
								{
									key: "state",
									label: "Phase & status",
									nowrap: true,
									render: (r) => (
										<div className="row-actions">
											<Tag tone="outline">{r.phase}</Tag>
											<Tag tone={updateStatusTone(r.status)} dot>
												{r.status.replaceAll("_", " ")}
											</Tag>
											<Tag tone="outline">group: {r.grouping ?? "none"}</Tag>
											<Tag tone={r.engine_name === "lockfile-regen" ? "ok" : "outline"}>
												{r.engine_name === "lockfile-regen" ? "MIT lockfile-regen" : "Renovate"}
											</Tag>
											{r.plan_diff && (r.status === "proposed" || r.status === "approved") && (
												<Tag tone="live">diff available</Tag>
											)}
											{r.incremental && <Tag tone="live">incremental</Tag>}
											{r.target_paths && r.target_paths.length > 0 && (
												<Tag tone="outline">paths: {r.target_paths.join(", ")}</Tag>
											)}
											{r.update_schedule_id && <Tag tone="live">scheduled</Tag>}
										</div>
									),
								},
								{
									key: "plan",
									label: "Plan & digest",
									render: (r) => {
										const candidates = r.plan_payload?.candidates ?? [];
										return (
											<div className="stack-xs">
												{candidates.length > 0 ? (
													candidates.slice(0, 3).map((c, idx) => (
														<div key={`${c.package_name}-${idx}`} className="cell-sub">
															<code>{c.package_name}</code> {c.from_version} →{" "}
															<code>{c.to_version}</code> <Tag tone="outline">{c.update_type}</Tag>
															{c.group_name && <Tag tone="outline">{c.group_name}</Tag>}
														</div>
													))
												) : (
													<span className="muted">
														{r.decision_note || r.cancellation_reason || "No candidates recorded"}
													</span>
												)}
												{candidates.length > 3 && (
													<div className="cell-sub muted">
														+{candidates.length - 3} more candidates
													</div>
												)}
												{r.plan_digest && (
													<div className="cell-sub mono" title={r.plan_digest}>
														digest {shortSHA(r.plan_digest, 12)}
													</div>
												)}
											</div>
										);
									},
								},
								{
									key: "pr",
									label: "Pull request",
									render: (r) =>
										r.pr_url ? (
											<>
												<a
													className="link cell-main"
													href={r.pr_url}
													target="_blank"
													rel="noreferrer"
												>
													{r.pr_number ? `PR #${r.pr_number}` : "Open PR"}
												</a>
												{r.pr_branch && <div className="cell-sub mono">{r.pr_branch}</div>}
											</>
										) : (
											<span className="muted">—</span>
										),
								},
								{
									key: "updated",
									label: "Updated",
									nowrap: true,
									render: (r) => <Time value={r.updated_at} />,
								},
								{
									key: "actions",
									label: "Actions",
									hideLabel: true,
									align: "right",
									render: (r) => (
										<div className="row-actions">
											<Button
												size="sm"
												onClick={() =>
													setInspectedRequestID(inspectedRequestID === r.id ? null : r.id)
												}
											>
												{inspectedRequestID === r.id ? "Hide runs" : "Runs"}
											</Button>
											{canAdmin && r.status === "proposed" && r.plan_digest && (
												<>
													<Button
														size="sm"
														variant="primary"
														disabled={approveRequest.isPending}
														onClick={() =>
															approveRequest.mutate({ id: r.id, planDigest: r.plan_digest })
														}
													>
														Approve apply
													</Button>
													<Button
														size="sm"
														variant="danger"
														disabled={rejectRequest.isPending}
														onClick={() => rejectRequest.mutate(r.id)}
													>
														Reject
													</Button>
												</>
											)}
											{canAdmin &&
												(r.status === "queued" ||
													r.status === "running" ||
													r.status === "approved") && (
													<Button
														size="sm"
														disabled={cancelRequest.isPending}
														onClick={() => cancelRequest.mutate(r.id)}
													>
														Cancel
													</Button>
												)}
										</div>
									),
								},
							]}
						/>
					)}
				</Card>
			)}

			{activeTab === "requests" && inspectedRequestID && (
				<Card
					title={`Update run attempts · ${shortSHA(inspectedRequestID, 8)}`}
					sub="Leased worker execution history (tokens and credentials omitted)"
					actions={
						<Button size="sm" onClick={() => setInspectedRequestID(null)}>
							Close
						</Button>
					}
				>
					{inspectedRequest && (
						<div className="pad stack-sm" data-testid="update-request-evidence">
							<div className="row-actions">
								<Tag tone="outline">grouping: {inspectedRequest.grouping ?? "none"}</Tag>
								{inspectedRequest.incremental && <Tag tone="live">incremental</Tag>}
								{inspectedRequest.target_paths && inspectedRequest.target_paths.length > 0 && (
									<Tag tone="outline">target_paths: {inspectedRequest.target_paths.join(", ")}</Tag>
								)}
								{inspectedRequest.update_schedule_id && (
									<Tag tone="live">schedule {shortSHA(inspectedRequest.update_schedule_id, 8)}</Tag>
								)}
								{typeof inspectedRequest.engine.version === "string" && (
									<Tag tone="outline">renovate {inspectedRequest.engine.version}</Tag>
								)}
								{inspectedRequest.approved_plan_digest && (
									<Tag tone="ok">
										approved {shortSHA(inspectedRequest.approved_plan_digest, 12)}
									</Tag>
								)}
							</div>
							<Tag tone={inspectedRequest.engine_name === "lockfile-regen" ? "ok" : "outline"}>
								{inspectedRequest.engine_name === "lockfile-regen"
									? "MIT lockfile-regen"
									: "Renovate"}
							</Tag>
							{inspectedRequest.plan_diff &&
								(inspectedRequest.status === "proposed" ||
									inspectedRequest.status === "approved") && (
									<Disclosure title="Proposed changes — unified diff">
										<pre className="pre">{inspectedRequest.plan_diff}</pre>
									</Disclosure>
								)}
							<pre className="mono text-[11.5px] overflow-x-auto max-w-full rounded border border-[var(--line)] bg-[var(--surface-2)] p-2">
								{JSON.stringify(inspectedRequest.policy, null, 2)}
							</pre>
						</div>
					)}
					{detailQuery.isLoading ? (
						<p className="pad note">Loading update runs…</p>
					) : detailQuery.error ? (
						<Notice tone="err">{apiErrorMessage(detailQuery.error)}</Notice>
					) : (detailQuery.data?.runs.length ?? 0) === 0 ? (
						<EmptyState
							title="No worker attempts claimed yet"
							hint="An external isolated update worker claims queued plan or approved apply runs."
						/>
					) : (
						<Table
							rows={detailQuery.data?.runs ?? []}
							rowKey={(run) => run.id}
							minWidth={0}
							columns={[
								{
									key: "phase",
									label: "Attempt",
									primary: true,
									render: (run) => (
										<div className="row-actions">
											<Tag tone="outline">{run.phase}</Tag>
											<span>#{run.attempt}</span>
										</div>
									),
								},
								{
									key: "status",
									label: "Status",
									nowrap: true,
									render: (run) => <StatusTag status={run.status} />,
								},
								{
									key: "worker",
									label: "Worker",
									render: (run) => <code className="mono">{shortSHA(run.worker_id, 8)}</code>,
								},
								{
									key: "started",
									label: "Started",
									nowrap: true,
									render: (run) => <Time value={run.started_at} />,
								},
								{
									key: "detail",
									label: "Errors / cancellation",
									render: (run) =>
										run.errors.length > 0 ? (
											<span className="muted">{run.errors.map((e) => e.message).join("; ")}</span>
										) : run.cancellation_reason ? (
											<span className="muted">{run.cancellation_reason}</span>
										) : (
											<span className="muted">—</span>
										),
								},
							]}
						/>
					)}
				</Card>
			)}

			{activeTab === "workers" && (
				<Card
					title="Isolated update workers"
					sub="External Renovate worker registrations authenticating via hexu_updateworker_* bearer tokens"
					foot="Plan phases run credential-free; apply phases require exact plan_digest approval with automerge disabled."
				>
					{canAdmin && (
						<div className="pad stack-sm">
							<form
								className="inline-controls"
								onSubmit={(event) => {
									event.preventDefault();
									if (workerName.trim()) createWorker.mutate();
								}}
							>
								<input
									className="input w-64 max-w-full"
									type="text"
									value={workerName}
									onChange={(event) => setWorkerName(event.target.value)}
									placeholder="renovate-isolated-01"
									aria-label="Update worker name"
								/>
								<select
									className="input"
									aria-label="Worker phase capabilities"
									value={workerScope}
									onChange={(event) => setWorkerScope(event.target.value as "plan" | "plan,apply")}
								>
									<option value="plan">plan only (no PR write)</option>
									<option value="plan,apply">plan + approved apply</option>
								</select>
								<Button
									type="submit"
									variant="primary"
									size="sm"
									disabled={workerName.trim().length < 2 || createWorker.isPending}
								>
									<Wrench size={13} strokeWidth={1.8} aria-hidden="true" />
									{createWorker.isPending ? "Registering…" : "Register worker"}
								</Button>
							</form>
							{issuedWorkerToken && (
								<div className="secret">
									<div className="secret-row">
										<span>Worker token (shown once, store in external worker environment):</span>
										<CopyButton value={issuedWorkerToken} label="Copy token" />
									</div>
									<code data-testid="update-worker-token">{issuedWorkerToken}</code>
								</div>
							)}
						</div>
					)}

					{workers.length === 0 ? (
						<EmptyState
							title="No update workers registered"
							hint="Register an isolated worker above to let external Renovate containers claim dry-run plans."
						/>
					) : (
						<Table<UpdateWorker>
							rows={workers}
							rowKey={(w) => w.id}
							minWidth={0}
							columns={[
								{
									key: "name",
									label: "Worker",
									primary: true,
									render: (w) => (
										<>
											<div className="cell-main">{w.name}</div>
											<div className="cell-sub mono">{w.token_prefix}…</div>
										</>
									),
								},
								{
									key: "status",
									label: "Status",
									nowrap: true,
									render: (w) => <StatusTag status={w.status} />,
								},
								{
									key: "phases",
									label: "Phases",
									render: (w) => (
										<div className="row-actions">
											{workerPhases(w.capabilities).map((p) => (
												<Tag key={p} tone="outline">
													{p}
												</Tag>
											))}
										</div>
									),
								},
								{
									key: "seen",
									label: "Last heartbeat",
									nowrap: true,
									render: (w) => <Time value={w.last_seen_at} />,
								},
								{
									key: "actions",
									label: "Actions",
									hideLabel: true,
									align: "right",
									render: (w) =>
										canAdmin && w.status !== "disabled" ? (
											<Button
												size="sm"
												variant="danger"
												disabled={disableWorker.isPending}
												onClick={() => disableWorker.mutate(w.id)}
											>
												Disable
											</Button>
										) : null,
								},
							]}
						/>
					)}
				</Card>
			)}

			{activeTab === "workers" && (
				<Card
					title="Brokered credential grants"
					sub="Secret-free audit log of per-attempt short-lived repository tokens (revoked automatically on completion, cancel, or expiry)"
					testId="credential-grants-card"
				>
					{grantsQuery.error ? (
						<div className="pad">
							<Notice tone="err">{apiErrorMessage(grantsQuery.error)}</Notice>
						</div>
					) : credentialGrants.length === 0 ? (
						<EmptyState
							title="No brokered credential grants yet"
							hint="Ephemeral GitHub installation tokens minted for approved apply runs or brokered scans appear here without token material."
						/>
					) : (
						<Table<CredentialGrant>
							rows={credentialGrants}
							rowKey={(g) => g.id}
							minWidth={0}
							columns={[
								{
									key: "repo",
									label: "Repository",
									primary: true,
									render: (g) => (
										<>
											<div className="cell-main">{g.repository}</div>
											<div className="cell-sub mono">
												{g.provider} · run {shortSHA(g.run_id, 8)}
											</div>
										</>
									),
								},
								{
									key: "mode",
									label: "Worker & mode",
									nowrap: true,
									render: (g) => (
										<div className="row-actions">
											<Tag tone="outline">{g.worker_kind}</Tag>
											<Tag tone="outline">{g.credential_mode}</Tag>
										</div>
									),
								},
								{
									key: "permissions",
									label: "Scoped permissions",
									render: (g) => (
										<div className="row-actions">
											{Object.entries(g.permissions).map(([scope, level]) => (
												<Tag key={scope} tone="outline">
													{scope}: {level}
												</Tag>
											))}
										</div>
									),
								},
								{
									key: "state",
									label: "Status",
									nowrap: true,
									render: (g) => (
										<Tag tone={g.revoked_at ? "outline" : "live"} dot>
											{g.revoked_at ? g.revoke_reason || "revoked" : "active"}
										</Tag>
									),
								},
								{
									key: "expires",
									label: "Expires",
									nowrap: true,
									render: (g) => <Time value={g.expires_at} />,
								},
							]}
						/>
					)}
				</Card>
			)}
		</>
	);
}
