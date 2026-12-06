import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, GitPullRequest, ShieldCheck, Wrench } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { shortSHA } from "../lib/format";
import {
	Button,
	Card,
	CopyButton,
	EmptyState,
	Input,
	KV,
	Notice,
	PageHeader,
	PageLoading,
	Stat,
	Stats,
	Table,
	Tag,
	Time,
	type Tone,
} from "../components/ui";

type AgentTasksResponse = ResponseOf<"/agent-tasks", "get">;
type AgentTask = AgentTasksResponse["agent_tasks"][number];
type AgentTaskDetailResponse = ResponseOf<"/agent-tasks/{id}", "get">;
type AgentRun = AgentTaskDetailResponse["runs"][number];
type CredentialGrant = AgentTaskDetailResponse["credential_grants"][number];
type AgentWorkersResponse = ResponseOf<"/agent-workers", "get">;
type AgentWorker = AgentWorkersResponse["workers"][number];
type CreateAgentWorkerResponse = ResponseOf<"/agent-workers", "post">;
type QueueAgentTaskResponse = ResponseOf<"/projects/{id}/agent-tasks", "post">;
type ProjectsResponse = ResponseOf<"/projects", "get">;
type RemediationPlansResponse = ResponseOf<"/remediation-plans", "get">;

type AgentProvider = "command" | "claude-code" | "codex";

const PROVIDERS: { value: AgentProvider; label: string }[] = [
	{ value: "command", label: "command (custom executable adapter)" },
	{ value: "claude-code", label: "claude-code (isolated Claude Code CLI)" },
	{ value: "codex", label: "codex (isolated Codex CLI)" },
];

function agentStatusTone(status: AgentTask["status"]): Tone {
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

function apiErrorMessage(err: unknown, fallback = "Request failed."): string {
	return err instanceof APIError ? err.message : err instanceof Error ? err.message : fallback;
}

function capabilityStrings(capabilities: Record<string, unknown>, key: string): string[] {
	const raw = capabilities[key];
	if (!Array.isArray(raw)) return [];
	return raw.filter((v): v is string => typeof v === "string");
}

export function AgentsPage() {
	const qc = useQueryClient();
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";

	const [statusFilter, setStatusFilter] = useState("");
	const [selectedProjectID, setSelectedProjectID] = useState("");
	const [provider, setProvider] = useState<AgentProvider>("command");
	const [remediationPlanID, setRemediationPlanID] = useState("");
	const [title, setTitle] = useState("");
	const [objective, setObjective] = useState("");
	const [targetPathsText, setTargetPathsText] = useState("");
	const [inspectedTaskID, setInspectedTaskID] = useState<string | null>(null);
	const [decisionNote, setDecisionNote] = useState("");
	const [feedback, setFeedback] = useState<{
		tone: "ok" | "warn" | "err";
		message: string;
	} | null>(null);

	const [workerName, setWorkerName] = useState("");
	const [workerPhases, setWorkerPhases] = useState<"propose" | "propose,apply">("propose,apply");
	const [workerProviders, setWorkerProviders] = useState<AgentProvider[]>(["command"]);
	const [issuedWorkerToken, setIssuedWorkerToken] = useState<string | null>(null);

	const tasksQuery = useQuery({
		queryKey: ["agent-tasks", statusFilter],
		queryFn: () => {
			const qs = statusFilter ? `?status=${encodeURIComponent(statusFilter)}` : "";
			return api.get<AgentTasksResponse>(`/agent-tasks${qs}`);
		},
		refetchInterval: 4000,
	});
	const workersQuery = useQuery({
		queryKey: ["agent-workers"],
		queryFn: () => api.get<AgentWorkersResponse>("/agent-workers"),
		refetchInterval: 10000,
	});
	const projectsQuery = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<ProjectsResponse>("/projects"),
	});
	const plansQuery = useQuery({
		queryKey: ["remediation-plans"],
		queryFn: () => api.get<RemediationPlansResponse>("/remediation-plans?limit=100"),
	});
	const detailQuery = useQuery({
		queryKey: ["agent-task-detail", inspectedTaskID],
		queryFn: () => api.get<AgentTaskDetailResponse>(`/agent-tasks/${inspectedTaskID}`),
		enabled: inspectedTaskID !== null,
		refetchInterval: 4000,
	});

	const refreshAll = () => {
		void qc.invalidateQueries({ queryKey: ["agent-tasks"] });
		void qc.invalidateQueries({ queryKey: ["agent-workers"] });
		void qc.invalidateQueries({ queryKey: ["agent-task-detail"] });
		void qc.invalidateQueries({ queryKey: ["observability-status"] });
	};

	const projects = (projectsQuery.data?.projects ?? []).filter((p) => p.status === "active");
	const effectiveProjectID = selectedProjectID || projects[0]?.id || "";
	const projectNames = new Map(
		(projectsQuery.data?.projects ?? []).map((p) => [p.id, p.repo_full_name]),
	);
	const projectPlans = (plansQuery.data?.remediation_plans ?? []).filter(
		(pl) => pl.project_id === effectiveProjectID,
	);

	const queueTask = useMutation({
		mutationFn: () => {
			const targetPaths = targetPathsText
				.split(",")
				.map((s) => s.trim())
				.filter(Boolean);
			const payload: Record<string, unknown> = {
				provider,
				title: title.trim(),
				objective: objective.trim(),
			};
			if (remediationPlanID) payload.remediation_plan_id = remediationPlanID;
			if (targetPaths.length > 0) payload.target_paths = targetPaths;
			return api.post<QueueAgentTaskResponse>(
				`/projects/${encodeURIComponent(effectiveProjectID)}/agent-tasks`,
				payload,
			);
		},
		onSuccess: (res) => {
			setTitle("");
			setObjective("");
			setTargetPathsText("");
			setInspectedTaskID(res.agent_task.id);
			const warnNote =
				res.sanitization_warnings.length > 0
					? ` Guardrails enforced: ${res.sanitization_warnings.join(" ")}`
					: "";
			setFeedback({
				tone: res.sanitization_warnings.length > 0 ? "warn" : "ok",
				message: `Queued propose-phase agent task "${res.agent_task.title}".${warnNote}`,
			});
			refreshAll();
		},
		onError: (err) => {
			setFeedback({
				tone: "err",
				message: apiErrorMessage(err, "Could not queue remediation agent task."),
			});
		},
	});

	const approveTask = useMutation({
		mutationFn: ({ id, proposalDigest }: { id: string; proposalDigest: string }) =>
			api.post(`/agent-tasks/${id}/approve`, {
				proposal_digest: proposalDigest,
				note: decisionNote.trim(),
			}),
		onSuccess: (_res, vars) => {
			setDecisionNote("");
			setFeedback({
				tone: "ok",
				message: `Approved proposal digest ${shortSHA(vars.proposalDigest, 12)} for isolated PR apply.`,
			});
			refreshAll();
		},
		onError: (err) => {
			setFeedback({ tone: "err", message: apiErrorMessage(err, "Approval failed.") });
		},
	});

	const rejectTask = useMutation({
		mutationFn: (id: string) =>
			api.post(`/agent-tasks/${id}/reject`, {
				note: decisionNote.trim() || "Rejected from control plane UI",
			}),
		onSuccess: () => {
			setDecisionNote("");
			setFeedback({ tone: "ok", message: "Proposed patch rejected." });
			refreshAll();
		},
		onError: (err) => {
			setFeedback({ tone: "err", message: apiErrorMessage(err, "Rejection failed.") });
		},
	});

	const cancelTask = useMutation({
		mutationFn: (id: string) =>
			api.post(`/agent-tasks/${id}/cancel`, { reason: "Cancelled from control plane UI" }),
		onSuccess: () => {
			setFeedback({ tone: "ok", message: "Agent task cancelled and active grants revoked." });
			refreshAll();
		},
		onError: (err) => {
			setFeedback({ tone: "err", message: apiErrorMessage(err, "Cancellation failed.") });
		},
	});

	const createWorker = useMutation({
		mutationFn: () =>
			api.post<CreateAgentWorkerResponse>("/agent-workers", {
				name: workerName.trim(),
				capabilities: {
					phases: workerPhases === "propose,apply" ? ["propose", "apply"] : ["propose"],
					providers: workerProviders,
				},
			}),
		onSuccess: (res) => {
			setIssuedWorkerToken(res.token);
			setWorkerName("");
			setFeedback({
				tone: "ok",
				message: `Registered isolated agent worker "${res.worker.name}". Copy its token now.`,
			});
			refreshAll();
		},
		onError: (err) => {
			setFeedback({
				tone: "err",
				message: apiErrorMessage(err, "Could not register agent worker."),
			});
		},
	});

	const disableWorker = useMutation({
		mutationFn: (id: string) => api.post(`/agent-workers/${id}/disable`),
		onSuccess: () => {
			setFeedback({ tone: "ok", message: "Agent worker disabled." });
			refreshAll();
		},
		onError: (err) => {
			setFeedback({ tone: "err", message: apiErrorMessage(err, "Could not disable worker.") });
		},
	});

	if (tasksQuery.isLoading || workersQuery.isLoading) {
		return <PageLoading />;
	}

	const tasks = tasksQuery.data?.agent_tasks ?? [];
	const workers = workersQuery.data?.workers ?? [];
	const activeCount = tasks.filter((t) =>
		["queued", "running", "approved"].includes(t.status),
	).length;
	const proposedCount = tasks.filter((t) => t.status === "proposed").length;
	const prOpenedCount = tasks.filter((t) => t.status === "pr_opened").length;
	const onlineWorkers = workers.filter((w) => w.status === "online").length;

	const detailTask = detailQuery.data?.agent_task;
	const detailRuns = detailQuery.data?.runs ?? [];
	const detailGrants = detailQuery.data?.credential_grants ?? [];

	const toggleProviderCapability = (value: AgentProvider) => {
		setWorkerProviders((prev) =>
			prev.includes(value)
				? prev.length > 1
					? prev.filter((item) => item !== value)
					: prev
				: [...prev, value],
		);
	};

	const onQueueSubmit = (e: FormEvent) => {
		e.preventDefault();
		if (effectiveProjectID && title.trim().length >= 3 && objective.trim().length >= 10) {
			queueTask.mutate();
		}
	};

	const onRegisterWorker = (e: FormEvent) => {
		e.preventDefault();
		if (workerName.trim().length >= 2 && workerProviders.length > 0) {
			createWorker.mutate();
		}
	};

	return (
		<>
			<PageHeader
				title="Remediation agents"
				desc="Approval-gated isolated remediation agents (hexu.agent.v1). Proposals run without repository credentials; PR creation requires exact human digest approval, isolated workspaces, and task-scoped brokered tokens."
			/>

			<Stats label="Agent summary">
				<Stat label="Active" value={activeCount} tone={activeCount > 0 ? "live" : undefined} />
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
					label="Workers online"
					value={`${onlineWorkers}/${workers.length}`}
					tone={onlineWorkers > 0 ? "ok" : undefined}
				/>
			</Stats>

			{feedback && <Notice tone={feedback.tone}>{feedback.message}</Notice>}

			<Notice tone="warn">
				MCP boundary: <code>hexu-mcp</code> exposes 34 read-only tools by default. Opt-in scoped
				writes require <code>HEXU_MCP_ENABLE_WRITE=true</code> plus an explicit{" "}
				<code>agent:write</code> API token (Settings) and can only queue or cancel proposals —
				approving apply runs stays restricted to interactive or <code>admin</code>-scoped operators.
			</Notice>

			<div className="grid-2">
				<Card
					title="Queue remediation agent task"
					sub="Credential-free propose phase over immutable repository blobs"
					testId="agent-task-composer"
				>
					<form className="pad stack-sm" onSubmit={onQueueSubmit}>
						<label className="stack-xs">
							<span className="note">Repository</span>
							<select
								className="input"
								aria-label="Target repository"
								value={effectiveProjectID}
								onChange={(e) => {
									setSelectedProjectID(e.target.value);
									setRemediationPlanID("");
								}}
								disabled={projects.length === 0}
							>
								{projects.length === 0 ? (
									<option value="">No active projects synchronized yet</option>
								) : (
									projects.map((p) => (
										<option key={p.id} value={p.id}>
											{p.repo_full_name}
										</option>
									))
								)}
							</select>
						</label>
						<div className="grid-2">
							<label className="stack-xs">
								<span className="note">Agent provider</span>
								<select
									className="input"
									aria-label="Agent provider"
									value={provider}
									onChange={(e) => setProvider(e.target.value as AgentProvider)}
								>
									{PROVIDERS.map((item) => (
										<option key={item.value} value={item.value}>
											{item.label}
										</option>
									))}
								</select>
							</label>
							<label className="stack-xs">
								<span className="note">Linked remediation plan (optional)</span>
								<select
									className="input"
									aria-label="Linked remediation plan"
									value={remediationPlanID}
									onChange={(e) => setRemediationPlanID(e.target.value)}
								>
									<option value="">None (ad-hoc remediation task)</option>
									{projectPlans.map((pl) => (
										<option key={pl.id} value={pl.id}>
											{pl.title} ({pl.status})
										</option>
									))}
								</select>
							</label>
						</div>
						<label className="stack-xs">
							<span className="note">Task title</span>
							<Input
								placeholder="Upgrade lodash and update lockfile"
								aria-label="Agent task title"
								value={title}
								onChange={(e) => setTitle(e.target.value)}
								minLength={3}
								maxLength={140}
								required
							/>
						</label>
						<label className="stack-xs">
							<span className="note">Remediation objective</span>
							<textarea
								className="input text-[13px]"
								rows={3}
								placeholder="Describe exact package/config changes, constraints, and checks…"
								aria-label="Remediation objective"
								value={objective}
								onChange={(e) => setObjective(e.target.value)}
								minLength={10}
								maxLength={4000}
								required
							/>
						</label>
						<label className="stack-xs">
							<span className="note">Target file paths (optional, comma-separated)</span>
							<Input
								placeholder="package.json, package-lock.json"
								aria-label="Target paths"
								value={targetPathsText}
								onChange={(e) => setTargetPathsText(e.target.value)}
								spellCheck={false}
							/>
						</label>
						<div className="row-actions">
							<Button
								type="submit"
								variant="primary"
								disabled={
									!effectiveProjectID ||
									title.trim().length < 3 ||
									objective.trim().length < 10 ||
									queueTask.isPending
								}
							>
								{queueTask.isPending ? "Queueing…" : "Queue propose task"}
							</Button>
							<span className="note">
								Workflow files (<code>.github/workflows</code>), hooks, and automerge are always
								forbidden.
							</span>
						</div>
					</form>
				</Card>

				<Card
					title="Isolated agent workers"
					sub={`${workers.length} registered external workers`}
					testId="agent-workers-card"
				>
					<div className="pad stack-sm">
						{canAdmin && (
							<form className="stack-sm" onSubmit={onRegisterWorker}>
								<div className="row-actions">
									<Input
										placeholder="agent-worker-prod-1"
										aria-label="Agent worker name"
										value={workerName}
										onChange={(e) => setWorkerName(e.target.value)}
										spellCheck={false}
										required
									/>
									<select
										className="input"
										aria-label="Agent worker phases"
										value={workerPhases}
										onChange={(e) => setWorkerPhases(e.target.value as "propose" | "propose,apply")}
									>
										<option value="propose,apply">propose + apply</option>
										<option value="propose">propose only</option>
									</select>
									<Button
										type="submit"
										variant="primary"
										disabled={workerName.trim().length < 2 || createWorker.isPending}
									>
										{createWorker.isPending ? "Registering…" : "Register worker"}
									</Button>
								</div>
								<div className="row-actions">
									<span className="note">Providers:</span>
									{(["command", "claude-code", "codex"] as const).map((p) => (
										<label key={p} className="inline-flex items-center gap-1.5 text-[12px]">
											<input
												type="checkbox"
												checked={workerProviders.includes(p)}
												onChange={() => toggleProviderCapability(p)}
											/>
											<code>{p}</code>
										</label>
									))}
								</div>
							</form>
						)}

						{issuedWorkerToken && (
							<div className="secret">
								<div className="secret-row">
									<span>
										One-time <code>hexu-agent-worker</code> token — store in mode-0600 file or
										secret manager.
									</span>
									<CopyButton value={issuedWorkerToken} label="Copy token" />
								</div>
								<code>{issuedWorkerToken}</code>
							</div>
						)}

						{workers.length === 0 ? (
							<EmptyState
								icon={<Wrench size={20} strokeWidth={1.6} aria-hidden="true" />}
								title="No isolated agent workers registered"
								hint="Register a worker to mint a scoped hexu_agentworker_ token for cmd/hexu-agent-worker."
							/>
						) : (
							<Table<AgentWorker>
								rows={workers}
								rowKey={(w) => w.id}
								minWidth={560}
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
										key: "capabilities",
										label: "Phases & providers",
										render: (w) => (
											<div className="row-actions">
												{capabilityStrings(w.capabilities, "phases").map((ph) => (
													<Tag key={ph} tone="outline">
														{ph}
													</Tag>
												))}
												{capabilityStrings(w.capabilities, "providers").map((pv) => (
													<Tag key={pv} tone="live">
														{pv}
													</Tag>
												))}
											</div>
										),
									},
									{
										key: "status",
										label: "Status",
										nowrap: true,
										render: (w) => (
											<Tag tone={w.status === "online" ? "ok" : "outline"} dot>
												{w.status}
											</Tag>
										),
									},
									{
										key: "seen",
										label: "Last seen",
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
					</div>
				</Card>
			</div>

			<Card
				title="Remediation agent tasks"
				sub="Immutable propose diffs, digest-pinned approvals, and PR outcomes"
				testId="agent-tasks-card"
				actions={
					<select
						className="input"
						aria-label="Filter agent tasks by status"
						value={statusFilter}
						onChange={(e) => setStatusFilter(e.target.value)}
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
				{tasks.length === 0 ? (
					<EmptyState
						icon={<Bot size={20} strokeWidth={1.6} aria-hidden="true" />}
						title="No agent tasks queued yet"
						hint="Queue a propose task above or via opt-in MCP tools with an agent:write token."
					/>
				) : (
					<Table<AgentTask>
						rows={tasks}
						rowKey={(t) => t.id}
						minWidth={980}
						columns={[
							{
								key: "task",
								label: "Repository & task",
								primary: true,
								render: (t) => (
									<>
										<div className="cell-main">{t.title}</div>
										<div className="cell-sub">
											<Link className="link" to={`/projects/${t.project_id}`}>
												{projectNames.get(t.project_id) ?? shortSHA(t.project_id, 8)}
											</Link>{" "}
											· <span className="mono">{shortSHA(t.commit_sha, 10)}</span>
										</div>
									</>
								),
							},
							{
								key: "state",
								label: "Provider, phase & status",
								nowrap: true,
								render: (t) => (
									<div className="row-actions">
										<Tag tone="outline">{t.provider}</Tag>
										<Tag tone="outline">{t.phase}</Tag>
										<Tag tone={agentStatusTone(t.status)} dot>
											{t.status.replaceAll("_", " ")}
										</Tag>
									</div>
								),
							},
							{
								key: "proposal",
								label: "Proposal digest",
								render: (t) =>
									t.proposal_digest ? (
										<>
											<div className="cell-sub mono" title={t.proposal_digest}>
												{shortSHA(t.proposal_digest, 16)}
											</div>
											<div className="cell-sub muted">
												{t.proposal_payload?.changes.length ?? 0} file change(s)
											</div>
										</>
									) : (
										<span className="muted">
											{t.cancellation_reason || t.decision_note || "Awaiting proposal"}
										</span>
									),
							},
							{
								key: "pr",
								label: "Pull request",
								render: (t) =>
									t.pr_url ? (
										<>
											<a
												className="link cell-main"
												href={t.pr_url}
												target="_blank"
												rel="noreferrer"
											>
												<GitPullRequest size={13} className="inline mr-1" aria-hidden="true" />
												{t.pr_number ? `PR #${t.pr_number}` : "Open PR"}
											</a>
											{t.pr_branch && <div className="cell-sub mono">{t.pr_branch}</div>}
										</>
									) : (
										<span className="muted">—</span>
									),
							},
							{
								key: "updated",
								label: "Updated",
								nowrap: true,
								render: (t) => <Time value={t.updated_at} />,
							},
							{
								key: "actions",
								label: "Actions",
								hideLabel: true,
								align: "right",
								render: (t) => (
									<div className="row-actions">
										<Button
											size="sm"
											onClick={() => setInspectedTaskID(inspectedTaskID === t.id ? null : t.id)}
										>
											{inspectedTaskID === t.id ? "Hide detail" : "Inspect"}
										</Button>
										{["queued", "running", "proposed", "approved"].includes(t.status) && (
											<Button
												size="sm"
												disabled={cancelTask.isPending}
												onClick={() => cancelTask.mutate(t.id)}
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

			{inspectedTaskID && (
				<Card
					title={detailTask ? `Task inspector · ${detailTask.title}` : "Task inspector"}
					sub={
						detailTask
							? `${detailTask.provider} · ${detailTask.phase} · ${detailTask.status}`
							: undefined
					}
					testId="agent-task-detail"
					actions={
						<Button size="sm" onClick={() => setInspectedTaskID(null)}>
							Close
						</Button>
					}
				>
					<div className="pad stack-sm">
						{detailQuery.isLoading || !detailTask ? (
							<PageLoading />
						) : (
							<>
								<KV
									rows={[
										["Task ID", <code key="id">{detailTask.id}</code>],
										["Input digest", <code key="in">{detailTask.input_digest}</code>],
										[
											"Proposal digest",
											detailTask.proposal_digest ? (
												<code key="pd">{detailTask.proposal_digest}</code>
											) : (
												<span key="pd" className="muted">
													pending
												</span>
											),
										],
										[
											"Approved digest",
											detailTask.approved_proposal_digest ? (
												<code key="ap">{detailTask.approved_proposal_digest}</code>
											) : (
												<span key="ap" className="muted">
													not approved
												</span>
											),
										],
										["Objective", detailTask.objective],
									]}
								/>

								{canAdmin && detailTask.status === "proposed" && detailTask.proposal_digest && (
									<div className="pad stack-sm rounded border border-[var(--border)]">
										<div className="row-actions">
											<ShieldCheck size={16} aria-hidden="true" />
											<strong>Operator review required before brokered PR apply</strong>
										</div>
										<div className="row-actions">
											<Input
												placeholder="Optional decision note…"
												aria-label="Decision note"
												value={decisionNote}
												onChange={(e) => setDecisionNote(e.target.value)}
											/>
											<Button
												variant="primary"
												disabled={approveTask.isPending}
												onClick={() =>
													approveTask.mutate({
														id: detailTask.id,
														proposalDigest: detailTask.proposal_digest,
													})
												}
											>
												Approve exact proposal
											</Button>
											<Button
												variant="danger"
												disabled={rejectTask.isPending}
												onClick={() => rejectTask.mutate(detailTask.id)}
											>
												Reject
											</Button>
										</div>
									</div>
								)}

								{detailTask.proposal_payload && (
									<div className="stack-xs">
										<strong>Proposed changes ({detailTask.proposal_payload.changes.length})</strong>
										<div className="note">{detailTask.proposal_payload.rationale}</div>
										{detailTask.proposal_payload.changes.map((ch) => (
											<div
												key={ch.path}
												className="stack-xs p-3 rounded border border-[var(--border)]"
											>
												<div className="row-actions">
													<code>{ch.path}</code>
													<Tag tone="outline">{ch.change_type}</Tag>
													<span className="note">{ch.summary}</span>
												</div>
												<pre className="mono text-[12px] overflow-x-auto max-w-full p-2 rounded bg-[var(--surface-2,transparent)]">
													{ch.diff}
												</pre>
											</div>
										))}
									</div>
								)}

								<div className="stack-xs">
									<strong>Execution history ({detailRuns.length})</strong>
									{detailRuns.length === 0 ? (
										<div className="note">No worker run attempts claimed yet.</div>
									) : (
										<Table<AgentRun>
											rows={detailRuns}
											rowKey={(r) => r.id}
											minWidth={720}
											columns={[
												{
													key: "attempt",
													label: "Phase & attempt",
													primary: true,
													render: (r) => (
														<>
															<Tag tone="outline">{r.phase}</Tag> attempt #{r.attempt}
														</>
													),
												},
												{
													key: "status",
													label: "Status",
													render: (r) => (
														<Tag
															tone={
																r.status === "succeeded"
																	? "ok"
																	: r.status === "running"
																		? "live"
																		: "err"
															}
														>
															{r.status}
														</Tag>
													),
												},
												{
													key: "worker",
													label: "Worker",
													render: (r) => <code>{shortSHA(r.worker_id, 12)}</code>,
												},
												{
													key: "started",
													label: "Started",
													render: (r) => <Time value={r.started_at} />,
												},
												{
													key: "finished",
													label: "Finished",
													render: (r) => <Time value={r.finished_at} />,
												},
											]}
										/>
									)}
								</div>

								<div className="stack-xs">
									<strong>Task-specific brokered credentials ({detailGrants.length})</strong>
									{detailGrants.length === 0 ? (
										<div className="note">
											Zero GitHub credentials issued (propose phase stays strictly uncredentialed).
										</div>
									) : (
										<Table<CredentialGrant>
											rows={detailGrants}
											rowKey={(g) => g.id}
											minWidth={720}
											columns={[
												{
													key: "mode",
													label: "Mode & repo",
													primary: true,
													render: (g) => (
														<>
															<code>{g.credential_mode}</code> · {g.repository}
														</>
													),
												},
												{
													key: "state",
													label: "Revocation",
													render: (g) =>
														g.revoked_at ? (
															<Tag tone="outline">revoked ({g.revoke_reason})</Tag>
														) : (
															<Tag tone="live">active</Tag>
														),
												},
												{
													key: "expires",
													label: "Expires",
													render: (g) => <Time value={g.expires_at} />,
												},
											]}
										/>
									)}
								</div>
							</>
						)}
					</div>
				</Card>
			)}
		</>
	);
}
