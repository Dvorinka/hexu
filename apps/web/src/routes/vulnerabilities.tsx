import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import {
	Download,
	ExternalLink,
	Eye,
	GitPullRequest,
	RefreshCw,
	ShieldAlert,
	ShieldCheck,
	Wrench,
} from "lucide-react";
import { api, APIError, type ResponseOf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { compactVersion, shortSHA } from "../lib/format";
import { useDebouncedValue } from "../lib/hooks";
import { EvidenceSummary, Severity } from "../components/findings";
import { EPSSMeter, ecosystemLabel } from "../components/telemetry";
import {
	Button,
	ButtonLink,
	Card,
	CopyButton,
	EmptyState,
	Input,
	Notice,
	PageHeader,
	PageLoading,
	Pager,
	Segmented,
	SlideDrawer,
	Table,
	Tag,
	Time,
	type Tone,
} from "../components/ui";

type Projects = ResponseOf<"/projects", "get">;
type ProjectFindings = ResponseOf<"/projects/{id}/findings", "get">;
type RiskAcceptancesResponse = ResponseOf<"/risk-acceptances", "get">;
type RiskAcceptanceDetailResponse = ResponseOf<"/risk-acceptances/{id}", "get">;
type RiskAcceptance = RiskAcceptancesResponse["risk_acceptances"][number];
type RemediationPlansResponse = ResponseOf<"/remediation-plans", "get">;
type RemediationPlanDetailResponse = ResponseOf<"/remediation-plans/{id}", "get">;
type RemediationPlan = RemediationPlansResponse["remediation_plans"][number];

type Assessment = NonNullable<ProjectFindings["findings"][number]["assessment"]>;
type Finding = ProjectFindings["findings"][number];
type UpsertAssessment = { assessment: Assessment };

const JUSTIFICATIONS: [string, string][] = [
	["component_not_present", "Component not present"],
	["vulnerable_code_not_present", "Vulnerable code not present"],
	["vulnerable_code_not_in_execute_path", "Not in execute path"],
	["vulnerable_code_cannot_be_controlled_by_adversary", "Cannot be controlled by adversary"],
	["inline_mitigations_already_exist", "Inline mitigation exists"],
];

function assessmentTone(state?: string) {
	if (state === "fixed" || state === "not_affected") return "ok" as const;
	if (state === "affected") return "err" as const;
	if (state === "under_investigation") return "warn" as const;
	return "outline" as const;
}

function apiErrorMessage(err: unknown, fallback = "Request failed."): string {
	return err instanceof APIError ? err.message : err instanceof Error ? err.message : fallback;
}

function remediationStatusTone(status: string): Tone {
	switch (status) {
		case "verified":
			return "ok";
		case "verifying":
		case "in_progress":
			return "live";
		case "failed":
			return "err";
		case "draft":
			return "warn";
		default:
			return "outline";
	}
}

function verificationStatusTone(status: string): Tone {
	switch (status) {
		case "passed":
			return "ok";
		case "running":
			return "live";
		case "failed":
			return "err";
		case "inconclusive":
			return "warn";
		default:
			return "outline";
	}
}

function outcomeTone(outcome: string): Tone {
	switch (outcome) {
		case "resolved":
			return "ok";
		case "persisted":
			return "err";
		case "inconclusive":
			return "warn";
		default:
			return "outline";
	}
}

function findingKey(f: Finding): string {
	return `${f.package_purl}\0${f.vulnerability_id}\0${f.source_path}`;
}

type RiskKind = "risk_acceptance" | "false_positive" | "bulk_triage";
type VexState = "under_investigation" | "affected" | "fixed" | "not_affected";

function defaultExpiryDate(days = 30): string {
	return new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
}

function riskStatusTone(status: string): Tone {
	switch (status) {
		case "approved":
			return "ok";
		case "pending":
			return "warn";
		case "rejected":
		case "revoked":
			return "err";
		default:
			return "outline";
	}
}

function allowedStatesForKind(kind: RiskKind): VexState[] {
	switch (kind) {
		case "risk_acceptance":
			return ["affected", "not_affected"];
		case "false_positive":
			return ["not_affected"];
		case "bulk_triage":
			return ["under_investigation", "affected", "fixed", "not_affected"];
	}
}

const VEX_STATE_LABELS: Record<VexState, string> = {
	under_investigation: "Under investigation",
	affected: "Affected",
	fixed: "Fixed",
	not_affected: "Not affected",
};

function RiskAcceptancesSection({
	projectId,
	findings,
	hasEvidence,
	onChanged,
}: {
	projectId: string;
	findings: Finding[];
	hasEvidence: boolean;
	onChanged: () => void;
}) {
	const qc = useQueryClient();
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const encodedProjectId = encodeURIComponent(projectId);

	const [composerOpen, setComposerOpen] = useState(false);
	const [title, setTitle] = useState("");
	const [kind, setKind] = useState<RiskKind>("risk_acceptance");
	const [state, setState] = useState<VexState>("affected");
	const [justification, setJustification] = useState("");
	const [expiresDate, setExpiresDate] = useState(() => defaultExpiryDate(30));
	const [reason, setReason] = useState("");
	const [actionStatement, setActionStatement] = useState("");
	const [selected, setSelected] = useState<Record<string, boolean>>({});
	const [expandedId, setExpandedId] = useState<string | null>(null);
	const [actionError, setActionError] = useState<string | null>(null);

	const visibleFindings = findings.slice(0, 50);

	const listQuery = useQuery({
		queryKey: ["risk-acceptances", projectId],
		queryFn: () =>
			api.get<RiskAcceptancesResponse>(`/risk-acceptances?project_id=${encodedProjectId}&limit=50`),
		enabled: projectId !== "",
	});

	const detailQuery = useQuery({
		queryKey: ["risk-acceptance", expandedId],
		queryFn: () => api.get<RiskAcceptanceDetailResponse>(`/risk-acceptances/${expandedId}`),
		enabled: expandedId !== null,
	});

	const invalidateRequests = (alsoFindings = false) => {
		void qc.invalidateQueries({ queryKey: ["risk-acceptances", projectId] });
		if (expandedId) {
			void qc.invalidateQueries({ queryKey: ["risk-acceptance", expandedId] });
		}
		if (alsoFindings) {
			onChanged();
		}
	};

	const handleKindChange = (nextKind: RiskKind) => {
		setKind(nextKind);
		if (nextKind === "risk_acceptance") {
			if (state !== "affected" && state !== "not_affected") {
				setState("affected");
				setJustification("");
			}
			if (!expiresDate) {
				setExpiresDate(defaultExpiryDate(30));
			}
		} else if (nextKind === "false_positive") {
			setState("not_affected");
			if (!justification) {
				setJustification("vulnerable_code_not_in_execute_path");
			}
		}
	};

	const handleStateChange = (nextState: VexState) => {
		setState(nextState);
		if (nextState !== "not_affected") {
			setJustification("");
		}
	};

	const createRequest = useMutation({
		mutationFn: async () => {
			const chosen = visibleFindings.filter((f) => selected[findingKey(f)]);
			if (chosen.length === 0) {
				throw new Error("Select at least one baseline finding to include.");
			}
			return api.post<RiskAcceptanceDetailResponse>(
				`/projects/${encodedProjectId}/risk-acceptances`,
				{
					title: title.trim(),
					kind,
					state,
					justification: state === "not_affected" ? justification : "",
					reason: reason.trim(),
					impact_statement: "",
					action_statement: actionStatement.trim(),
					expires_at: expiresDate ? new Date(`${expiresDate}T23:59:59Z`).toISOString() : null,
					items: chosen.map((f) => ({
						vulnerability_id: f.vulnerability_id,
						package_purl: f.package_purl,
						source_path: f.source_path,
					})),
				},
			);
		},
		onSuccess: (res) => {
			setTitle("");
			setReason("");
			setActionStatement("");
			setSelected({});
			setComposerOpen(false);
			setExpandedId(res.risk_acceptance.id);
			setActionError(null);
			invalidateRequests(false);
		},
	});

	const approveRequest = useMutation({
		mutationFn: (r: RiskAcceptance) =>
			api.post(`/risk-acceptances/${r.id}/approve`, {
				request_digest: r.request_digest,
				decision_note: "",
			}),
		onSuccess: () => {
			setActionError(null);
			invalidateRequests(true);
		},
		onError: (err) => setActionError(apiErrorMessage(err)),
	});

	const rejectRequest = useMutation({
		mutationFn: (id: string) => api.post(`/risk-acceptances/${id}/reject`, { decision_note: "" }),
		onSuccess: () => {
			setActionError(null);
			invalidateRequests(false);
		},
		onError: (err) => setActionError(apiErrorMessage(err)),
	});

	const cancelRequest = useMutation({
		mutationFn: (id: string) => api.post(`/risk-acceptances/${id}/cancel`, { decision_note: "" }),
		onSuccess: () => {
			setActionError(null);
			invalidateRequests(false);
		},
		onError: (err) => setActionError(apiErrorMessage(err)),
	});

	const revokeRequest = useMutation({
		mutationFn: (id: string) => api.post(`/risk-acceptances/${id}/revoke`, { revocation_note: "" }),
		onSuccess: () => {
			setActionError(null);
			invalidateRequests(true);
		},
		onError: (err) => setActionError(apiErrorMessage(err)),
	});

	const requests = listQuery.data?.risk_acceptances ?? [];
	const selectedCount = visibleFindings.filter((f) => selected[findingKey(f)]).length;
	const stateOptions = allowedStatesForKind(kind);

	return (
		<Card
			title="Bulk risk acceptance & suppression workflows"
			sub="Propose, approve, reject, or revoke multi-finding risk acceptances and false-positive suppressions backed by OpenVEX"
			testId="risk-acceptances-card"
			actions={
				hasEvidence && findings.length > 0 ? (
					<Button
						size="sm"
						variant={composerOpen ? "default" : "primary"}
						onClick={() => setComposerOpen((open) => !open)}
					>
						{composerOpen ? "Close form" : "New bulk request"}
					</Button>
				) : undefined
			}
		>
			{composerOpen && hasEvidence && findings.length > 0 && (
				<div className="pad">
					<form
						onSubmit={(e) => {
							e.preventDefault();
							createRequest.mutate();
						}}
					>
						<div className="actions-row">
							<label className="w-80 max-w-full">
								Title
								<input
									className="input"
									value={title}
									onChange={(e) => setTitle(e.target.value)}
									placeholder="e.g. Accept transient advisory with compensating WAF"
									required
									maxLength={200}
								/>
							</label>
							<label className="w-52 max-w-full">
								Workflow
								<select
									className="input"
									value={kind}
									onChange={(e) => handleKindChange(e.target.value as RiskKind)}
								>
									<option value="risk_acceptance">Risk acceptance</option>
									<option value="false_positive">False positive</option>
									<option value="bulk_triage">Bulk triage</option>
								</select>
							</label>
							<label className="w-52 max-w-full">
								OpenVEX state
								<select
									className="input"
									value={state}
									onChange={(e) => handleStateChange(e.target.value as VexState)}
								>
									{stateOptions.map((opt) => (
										<option key={opt} value={opt}>
											{VEX_STATE_LABELS[opt]}
										</option>
									))}
								</select>
							</label>
							<label className="w-64 max-w-full">
								Justification
								<select
									className="input"
									value={justification}
									disabled={state !== "not_affected"}
									required={state === "not_affected"}
									onChange={(e) => setJustification(e.target.value)}
								>
									<option value="">
										{state === "not_affected" ? "Select justification…" : "Not applicable"}
									</option>
									{JUSTIFICATIONS.map(([value, label]) => (
										<option key={value} value={value}>
											{label}
										</option>
									))}
								</select>
							</label>
							<label className="w-44 max-w-full">
								Expires
								<input
									className="input"
									type="date"
									value={expiresDate}
									required={kind === "risk_acceptance"}
									onChange={(e) => setExpiresDate(e.target.value)}
								/>
							</label>
						</div>
						<div className="actions-row">
							<label className="w-96 max-w-full">
								Reason
								<textarea
									className="input"
									rows={2}
									value={reason}
									onChange={(e) => setReason(e.target.value)}
									placeholder="Compensating controls, exploitability analysis, or audit justification"
									required
									maxLength={4000}
								/>
							</label>
							<label className="w-80 max-w-full">
								Action statement (optional)
								<input
									className="input"
									value={actionStatement}
									onChange={(e) => setActionStatement(e.target.value)}
									placeholder="Planned remediation or review milestone"
									maxLength={1000}
								/>
							</label>
						</div>
						<div className="section-label">
							Target findings ({selectedCount} selected of {visibleFindings.length} shown)
						</div>
						<div className="actions-row">
							<Button
								size="sm"
								onClick={() => {
									const next: Record<string, boolean> = {};
									for (const f of visibleFindings) next[findingKey(f)] = true;
									setSelected(next);
								}}
							>
								Select all shown
							</Button>
							<Button size="sm" onClick={() => setSelected({})}>
								Clear
							</Button>
						</div>
						<div className="actions-row">
							{visibleFindings.map((f) => {
								const key = findingKey(f);
								const checked = Boolean(selected[key]);
								return (
									<label key={key} className="tag tag-outline cursor-pointer max-w-full">
										<input
											type="checkbox"
											checked={checked}
											onChange={(e) =>
												setSelected((prev) => ({
													...prev,
													[key]: e.target.checked,
												}))
											}
										/>
										<span>
											{f.vulnerability_id} · {f.package_name}@{f.package_version}
										</span>
									</label>
								);
							})}
						</div>
						{createRequest.isError && (
							<div className="pad">
								<Notice tone="err">{apiErrorMessage(createRequest.error)}</Notice>
							</div>
						)}
						<div className="actions-row">
							<Button
								type="submit"
								variant="primary"
								size="sm"
								disabled={
									createRequest.isPending ||
									selectedCount === 0 ||
									title.trim() === "" ||
									reason.trim() === ""
								}
							>
								{createRequest.isPending ? "Submitting…" : "Submit bulk request"}
							</Button>
						</div>
					</form>
				</div>
			)}

			{actionError && (
				<div className="pad">
					<Notice tone="err">{actionError}</Notice>
				</div>
			)}

			{listQuery.isError ? (
				<div className="pad">
					<Notice tone="err">{apiErrorMessage(listQuery.error)}</Notice>
				</div>
			) : listQuery.isLoading ? (
				<PageLoading />
			) : requests.length === 0 ? (
				<EmptyState
					icon={<ShieldCheck size={18} strokeWidth={1.6} />}
					title="No bulk workflow requests yet"
					hint={
						hasEvidence && findings.length > 0
							? "Propose a bulk risk-acceptance or false-positive suppression request to govern multiple findings under OpenVEX."
							: "Bulk risk-acceptance requests attach to persisted dependency scan findings once a scan succeeds."
					}
				/>
			) : (
				<div className="pad">
					{requests.map((r: RiskAcceptance) => {
						const expanded = expandedId === r.id;
						const detail =
							expanded && detailQuery.data?.risk_acceptance.id === r.id ? detailQuery.data : null;
						const canCancel =
							r.status === "pending" && (canAdmin || (user?.id && r.requested_by === user.id));
						return (
							<div key={r.id} className="drawer-item">
								<div className="row-actions">
									<strong>{r.title}</strong>
									<Tag tone={riskStatusTone(r.status)}>{r.status}</Tag>
									<span className="muted text-[12px]">{r.kind.replaceAll("_", " ")}</span>
									<Tag tone={assessmentTone(r.state)}>{r.state.replaceAll("_", " ")}</Tag>
									<span className="muted text-[12px] num">{r.item_count} findings</span>
									<span className="cell-sub">
										{r.expires_at ? (
											<>
												Expires <Time value={r.expires_at} />
											</>
										) : (
											"No expiry"
										)}
									</span>
									<span className="cell-sub">
										<Time value={r.created_at} />
									</span>
								</div>
								<div className="actions-row">
									<Button size="sm" onClick={() => setExpandedId(expanded ? null : r.id)}>
										{expanded ? "Hide" : "Details"}
									</Button>
									{r.status === "pending" && canAdmin && (
										<Button
											size="sm"
											variant="primary"
											disabled={approveRequest.isPending}
											onClick={() => approveRequest.mutate(r)}
										>
											Approve
										</Button>
									)}
									{r.status === "pending" && canAdmin && (
										<Button
											size="sm"
											variant="danger"
											disabled={rejectRequest.isPending}
											onClick={() => rejectRequest.mutate(r.id)}
										>
											Reject
										</Button>
									)}
									{canCancel && (
										<Button
											size="sm"
											disabled={cancelRequest.isPending}
											onClick={() => cancelRequest.mutate(r.id)}
										>
											Cancel
										</Button>
									)}
									{r.status === "approved" && canAdmin && (
										<Button
											size="sm"
											variant="danger"
											disabled={revokeRequest.isPending}
											onClick={() => revokeRequest.mutate(r.id)}
										>
											Revoke
										</Button>
									)}
								</div>
								{expanded && detailQuery.isLoading && <PageLoading />}
								{expanded && detailQuery.isError && (
									<Notice tone="err">{apiErrorMessage(detailQuery.error)}</Notice>
								)}
								{detail && (
									<div className="pad">
										<div className="cell-sub">Reason: {detail.risk_acceptance.reason}</div>
										{detail.risk_acceptance.justification && (
											<div className="cell-sub">
												Justification: {detail.risk_acceptance.justification}
											</div>
										)}
										{detail.risk_acceptance.action_statement && (
											<div className="cell-sub">
												Action: {detail.risk_acceptance.action_statement}
											</div>
										)}
										{detail.risk_acceptance.decision_note && (
											<div className="cell-sub">
												Decision note: {detail.risk_acceptance.decision_note}
											</div>
										)}
										{detail.risk_acceptance.revocation_note && (
											<div className="cell-sub">
												Revocation note: {detail.risk_acceptance.revocation_note}
											</div>
										)}
										<div className="cell-sub mono">
											digest {shortSHA(detail.risk_acceptance.request_digest, 16)}
										</div>
										{detail.items.map((item) => (
											<div key={item.id} className="actions-row">
												<span className="mono">{item.vulnerability_id}</span>
												<span className="cell-sub mono">{item.package_purl}</span>
												<span className="cell-sub mono">{item.source_path}</span>
												{item.applied_assessment_id && <Tag tone="ok">Applied</Tag>}
											</div>
										))}
									</div>
								)}
							</div>
						);
					})}
				</div>
			)}
		</Card>
	);
}

function RemediationPlansSection({
	projectId,
	findings,
	hasEvidence,
}: {
	projectId: string;
	findings: Finding[];
	hasEvidence: boolean;
}) {
	const qc = useQueryClient();
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const encodedProjectId = encodeURIComponent(projectId);

	const [composerOpen, setComposerOpen] = useState(false);
	const [title, setTitle] = useState("");
	const [summary, setSummary] = useState("");
	const [selected, setSelected] = useState<Record<string, boolean>>({});
	const [expandedId, setExpandedId] = useState<string | null>(null);
	const [actionError, setActionError] = useState<string | null>(null);

	const plansQuery = useQuery({
		queryKey: ["remediation-plans", projectId],
		queryFn: () =>
			api.get<RemediationPlansResponse>(
				`/remediation-plans?project_id=${encodedProjectId}&limit=50`,
			),
		enabled: projectId !== "",
	});

	const detailQuery = useQuery({
		queryKey: ["remediation-plan", expandedId],
		queryFn: () => api.get<RemediationPlanDetailResponse>(`/remediation-plans/${expandedId}`),
		enabled: expandedId !== null,
	});

	const invalidatePlans = () => {
		void qc.invalidateQueries({ queryKey: ["remediation-plans", projectId] });
		if (expandedId) {
			void qc.invalidateQueries({ queryKey: ["remediation-plan", expandedId] });
		}
	};

	const createPlan = useMutation({
		mutationFn: async () => {
			const chosen = findings.filter((f) => selected[findingKey(f)]);
			if (chosen.length === 0) {
				throw new Error("Select at least one baseline finding to include.");
			}
			return api.post<RemediationPlanDetailResponse>(
				`/projects/${encodedProjectId}/remediation-plans`,
				{
					title: title.trim(),
					summary: summary.trim(),
					items: chosen.map((f) => ({
						vulnerability_id: f.vulnerability_id,
						package_purl: f.package_purl,
						source_path: f.source_path,
						target_version: f.fixed_versions[0] ?? "",
					})),
				},
			);
		},
		onSuccess: (res) => {
			setTitle("");
			setSummary("");
			setSelected({});
			setComposerOpen(false);
			setExpandedId(res.remediation_plan.id);
			setActionError(null);
			invalidatePlans();
		},
	});

	const queueUpdate = useMutation({
		mutationFn: (planId: string) =>
			api.post(`/remediation-plans/${planId}/queue-update`, { grouping: "ecosystem" }),
		onSuccess: () => {
			setActionError(null);
			invalidatePlans();
		},
		onError: (err) => setActionError(apiErrorMessage(err)),
	});

	const verifyPlan = useMutation({
		mutationFn: (planId: string) => api.post(`/remediation-plans/${planId}/verify`, {}),
		onSuccess: () => {
			setActionError(null);
			invalidatePlans();
		},
		onError: (err) => setActionError(apiErrorMessage(err)),
	});

	const cancelPlan = useMutation({
		mutationFn: (planId: string) => api.post(`/remediation-plans/${planId}/cancel`, {}),
		onSuccess: () => {
			setActionError(null);
			invalidatePlans();
		},
		onError: (err) => setActionError(apiErrorMessage(err)),
	});

	const plans = plansQuery.data?.remediation_plans ?? [];
	const selectedCount = findings.filter((f) => selected[findingKey(f)]).length;

	return (
		<Card
			title="Remediation plans & verification scans"
			sub="Track targeted findings across update orchestration and automated post-remediation scan reconciliation"
			testId="remediation-plans-card"
			actions={
				canAdmin && hasEvidence && findings.length > 0 ? (
					<Button
						size="sm"
						variant={composerOpen ? "default" : "primary"}
						onClick={() => setComposerOpen((open) => !open)}
					>
						{composerOpen ? "Close form" : "New remediation plan"}
					</Button>
				) : undefined
			}
		>
			{composerOpen && canAdmin && hasEvidence && findings.length > 0 && (
				<div className="pad">
					<form
						onSubmit={(e) => {
							e.preventDefault();
							createPlan.mutate();
						}}
					>
						<div className="actions-row">
							<label className="w-80 max-w-full">
								Plan title
								<input
									className="input"
									value={title}
									onChange={(e) => setTitle(e.target.value)}
									placeholder="e.g. Patch npm high-severity advisories"
									required
									maxLength={200}
								/>
							</label>
							<label className="w-96 max-w-full">
								Summary (optional)
								<input
									className="input"
									value={summary}
									onChange={(e) => setSummary(e.target.value)}
									placeholder="Remediation notes or rollout window"
									maxLength={1000}
								/>
							</label>
						</div>
						<div className="section-label">
							Baseline findings ({selectedCount} selected of {findings.length} shown)
						</div>
						<div className="actions-row">
							{findings.slice(0, 25).map((f) => {
								const key = findingKey(f);
								const checked = Boolean(selected[key]);
								const fix = f.fixed_versions[0];
								return (
									<label key={key} className="tag tag-outline cursor-pointer">
										<input
											type="checkbox"
											checked={checked}
											onChange={(e) =>
												setSelected((prev) => ({
													...prev,
													[key]: e.target.checked,
												}))
											}
										/>
										<span>
											{f.vulnerability_id} · {f.package_name}@{f.package_version}
											{fix ? ` -> ${fix}` : ""}
										</span>
									</label>
								);
							})}
						</div>
						{createPlan.isError && (
							<div className="pad">
								<Notice tone="err">{apiErrorMessage(createPlan.error)}</Notice>
							</div>
						)}
						<div className="actions-row">
							<Button
								type="submit"
								variant="primary"
								size="sm"
								disabled={createPlan.isPending || selectedCount === 0 || title.trim() === ""}
							>
								{createPlan.isPending ? "Creating…" : "Create remediation plan"}
							</Button>
						</div>
					</form>
				</div>
			)}

			{actionError && (
				<div className="pad">
					<Notice tone="err">{actionError}</Notice>
				</div>
			)}

			{plansQuery.isError ? (
				<div className="pad">
					<Notice tone="err">{apiErrorMessage(plansQuery.error)}</Notice>
				</div>
			) : plansQuery.isLoading ? (
				<PageLoading />
			) : plans.length === 0 ? (
				<EmptyState
					icon={<ShieldCheck size={18} strokeWidth={1.6} />}
					title="No remediation plans yet"
					hint={
						hasEvidence && findings.length > 0
							? "Create a remediation plan from baseline findings to track fix rollout and verify resolution with an automated dependency scan."
							: "Remediation plans link baseline dependency scan findings to update plans and verification scans once findings are present."
					}
				/>
			) : (
				<div className="pad">
					{plans.map((p: RemediationPlan) => {
						const expanded = expandedId === p.id;
						const terminal = p.status === "verified" || p.status === "cancelled";
						const detail =
							expanded && detailQuery.data?.remediation_plan.id === p.id ? detailQuery.data : null;
						return (
							<div key={p.id} className="drawer-item">
								<div className="row-actions">
									<strong>{p.title}</strong>
									<Tag tone={remediationStatusTone(p.status)}>{p.status.replaceAll("_", " ")}</Tag>
									<Tag tone={verificationStatusTone(p.verification_status)}>
										verify: {p.verification_status}
									</Tag>
									<span className="muted text-[12px] num">
										{p.resolved_count}/{p.item_count} resolved
									</span>
									<span className="cell-sub">
										baseline{" "}
										<Link className="link mono" to={`/scans/${p.baseline_scan_request_id}`}>
											{shortSHA(p.baseline_scan_request_id, 8)}
										</Link>
									</span>
									{p.update_request_id && (
										<span className="cell-sub">
											<Link className="link" to="/updates">
												update {shortSHA(p.update_request_id, 8)}
											</Link>
										</span>
									)}
									{p.verification_scan_request_id && (
										<span className="cell-sub">
											verify scan{" "}
											<Link className="link mono" to={`/scans/${p.verification_scan_request_id}`}>
												{shortSHA(p.verification_scan_request_id, 8)}
											</Link>
										</span>
									)}
									<span className="cell-sub">
										<Time value={p.updated_at} />
									</span>
								</div>
								{p.verification_summary && <div className="cell-sub">{p.verification_summary}</div>}
								<div className="actions-row">
									<Button size="sm" onClick={() => setExpandedId(expanded ? null : p.id)}>
										{expanded ? "Hide items" : "Inspect items"}
									</Button>
									{canAdmin && !terminal && !p.update_request_id && (
										<Button
											size="sm"
											disabled={queueUpdate.isPending}
											onClick={() => queueUpdate.mutate(p.id)}
										>
											Queue update plan
										</Button>
									)}
									{canAdmin && !terminal && (
										<Button
											size="sm"
											variant="primary"
											disabled={verifyPlan.isPending || p.status === "verifying"}
											onClick={() => verifyPlan.mutate(p.id)}
										>
											{p.status === "verifying" ? "Verification running…" : "Run verification scan"}
										</Button>
									)}
									{canAdmin && !terminal && (
										<Button
											size="sm"
											variant="danger"
											disabled={cancelPlan.isPending}
											onClick={() => cancelPlan.mutate(p.id)}
										>
											Cancel
										</Button>
									)}
								</div>
								{expanded && detailQuery.isLoading && <PageLoading />}
								{expanded && detailQuery.isError && (
									<Notice tone="err">{apiErrorMessage(detailQuery.error)}</Notice>
								)}
								{detail && (
									<div className="pad">
										{detail.items.map((item) => (
											<div key={item.id} className="actions-row">
												<span className="mono">{item.vulnerability_id}</span>
												<span>
													{item.package_name}@{item.package_version}
													{item.target_version ? ` -> ${item.target_version}` : ""}
												</span>
												<Severity value={item.baseline_severity} />
												<span className="cell-sub mono">{item.source_path}</span>
												<Tag tone={outcomeTone(item.verification_outcome)}>
													{item.verification_outcome}
												</Tag>
											</div>
										))}
									</div>
								)}
							</div>
						);
					})}
				</div>
			)}
		</Card>
	);
}

type PortfolioFindingsResponse = ResponseOf<"/findings", "get">;
type PortfolioFinding = PortfolioFindingsResponse["findings"][number];
type PortfolioPackagesResponse = ResponseOf<"/findings/packages", "get">;
type PackageGroup = PortfolioPackagesResponse["packages"][number];
type PortfolioAdvisoriesResponse = ResponseOf<"/findings/advisories", "get">;
type AdvisoryGroup = PortfolioAdvisoriesResponse["advisories"][number];
type IntelligenceSourcesResponse = ResponseOf<"/intelligence/sources", "get">;
type OpenPRResponse = ResponseOf<"/projects/{id}/automation/open-pr", "post">;
type OpenIssueResponse = ResponseOf<"/projects/{id}/automation/open-issue", "post">;
type SyncAutomationResponse = ResponseOf<"/automation/sync", "post">;

type ViewMode = "grouped" | "advisories" | "findings";
type PackageSort = "risk" | "impact" | "epss" | "package";
type AdvisorySort = "risk" | "repos" | "packages" | "epss" | "advisory";
type FindingSort = "risk" | "epss" | "severity" | "package" | "repo";
type Exposure = PortfolioFinding["exposure"];

const exposureOptions: {
	value: Exposure;
	label: string;
	count: "exposure_runtime" | "exposure_development" | "exposure_unknown";
}[] = [
	{ value: "runtime", label: "Runtime", count: "exposure_runtime" },
	{ value: "development", label: "Dev, test & build only", count: "exposure_development" },
	{ value: "unknown", label: "Scope unknown", count: "exposure_unknown" },
];

/** Marks a vulnerable package that never ships: development, test, or build only. */
function ExposureTag({ exposure }: { exposure: Exposure }) {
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
const PAGE_OPTIONS = [25, 50, 100];

function SelectAllCheckbox({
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

function PortfolioAssessmentControl({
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

function PackageInspectorDrawer({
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

function AdvisoryInspectorDrawer({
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

const SEVERITY_PILLS = [
	{ key: "", label: "All", color: "var(--text-3)" },
	{ key: "CRITICAL", label: "Critical", color: "var(--sev-critical)" },
	{ key: "HIGH", label: "High", color: "var(--sev-high)" },
	{ key: "MEDIUM", label: "Medium", color: "var(--sev-medium)" },
	{ key: "LOW", label: "Low", color: "var(--sev-low)" },
	{ key: "UNKNOWN", label: "Unknown", color: "var(--sev-unknown)" },
] as const;

export function VulnerabilitiesPage() {
	const qc = useQueryClient();
	const { user } = useAuth();
	const canAdmin = user?.role === "owner" || user?.role === "admin";
	const [params, setParams] = useSearchParams();
	const [offset, setOffset] = useState(0);
	const [pageSize, setPageSize] = useState(25);
	const [searchInput, setSearchInput] = useState(() => params.get("q") ?? "");
	const debouncedSearch = useDebouncedValue(searchInput.trim(), 220);
	const [inspectedGroup, setInspectedGroup] = useState<PackageGroup | null>(null);
	const [inspectedAdvisory, setInspectedAdvisory] = useState<AdvisoryGroup | null>(null);
	const [selectedGroups, setSelectedGroups] = useState<Record<string, PackageGroup>>({});
	const [activeActionKey, setActiveActionKey] = useState<string | null>(null);
	const [actionFeedback, setActionFeedback] = useState<{
		tone: "ok" | "warn" | "err";
		message: string;
		url?: string;
		linkLabel?: string;
	} | null>(null);

	const selectedProjectId = params.get("project") ?? "";
	const severityFilter = (params.get("severity") ?? "").toUpperCase();
	const ecosystemFilter = params.get("ecosystem") ?? "";
	const fixableOnly = params.get("fixable") === "true";
	const kevOnly = params.get("kev") === "true";
	const unassessedOnly = params.get("unassessed") === "true";
	const rawHasPR = params.get("has_pr");
	const hasPRFilter: "" | "true" | "false" =
		rawHasPR === "true" || rawHasPR === "false" ? rawHasPR : "";
	const sourceFilter = params.get("source") ?? "";
	const rawExposure = params.get("exposure");
	const exposureFilter: "" | Exposure =
		rawExposure === "runtime" || rawExposure === "development" || rawExposure === "unknown"
			? rawExposure
			: "";
	const rawView = params.get("view");
	const viewMode: ViewMode =
		rawView === "advisories" || rawView === "findings" ? rawView : "grouped";
	const rawSort = params.get("sort");
	const packageSortBy: PackageSort =
		rawSort === "impact" || rawSort === "epss" || rawSort === "package" ? rawSort : "risk";
	const advisorySortBy: AdvisorySort =
		rawSort === "repos" || rawSort === "packages" || rawSort === "epss" || rawSort === "advisory"
			? rawSort
			: "risk";
	const findingSortBy: FindingSort =
		rawSort === "epss" || rawSort === "severity" || rawSort === "package" || rawSort === "repo"
			? rawSort
			: "risk";
	const sortBy =
		viewMode === "grouped"
			? packageSortBy
			: viewMode === "advisories"
				? advisorySortBy
				: findingSortBy;

	const urlQ = params.get("q") ?? "";
	useEffect(() => {
		setSearchInput(urlQ);
	}, [urlQ]);

	useEffect(() => {
		setOffset(0);
	}, [
		selectedProjectId,
		severityFilter,
		ecosystemFilter,
		fixableOnly,
		kevOnly,
		unassessedOnly,
		hasPRFilter,
		sourceFilter,
		exposureFilter,
		sortBy,
		viewMode,
		debouncedSearch,
		pageSize,
	]);

	const updateParams = (patch: Record<string, string | null>) => {
		const next = new URLSearchParams(params);
		for (const [k, v] of Object.entries(patch)) {
			if (!v) next.delete(k);
			else next.set(k, v);
		}
		setOffset(0);
		setParams(next, { replace: true });
	};

	const projects = useQuery({
		queryKey: ["projects"],
		queryFn: () => api.get<Projects>("/projects"),
	});
	const list = projects.data?.projects ?? [];

	const sourcesQuery = useQuery({
		queryKey: ["intelligence-sources"],
		queryFn: () => api.get<IntelligenceSourcesResponse>("/intelligence/sources"),
	});
	const intelSources = sourcesQuery.data?.sources ?? [];

	const appendSharedFilterParams = (q: URLSearchParams) => {
		if (selectedProjectId) q.set("project_id", selectedProjectId);
		if (severityFilter) q.set("severity", severityFilter);
		if (ecosystemFilter) q.set("ecosystem", ecosystemFilter);
		if (fixableOnly) q.set("fixable", "true");
		if (kevOnly) q.set("kev", "true");
		if (unassessedOnly) q.set("unassessed", "true");
		if (hasPRFilter) q.set("has_pr", hasPRFilter);
		if (sourceFilter) q.set("source", sourceFilter);
		if (exposureFilter) q.set("exposure", exposureFilter);
		if (debouncedSearch) q.set("q", debouncedSearch);
	};

	const packageLimit = viewMode === "grouped" ? pageSize : 1;
	const packageOffset = viewMode === "grouped" ? offset : 0;
	const packagesQuery = useQuery({
		queryKey: [
			"portfolio-packages",
			selectedProjectId,
			severityFilter,
			ecosystemFilter,
			fixableOnly,
			kevOnly,
			unassessedOnly,
			hasPRFilter,
			sourceFilter,
			exposureFilter,
			packageSortBy,
			debouncedSearch,
			packageLimit,
			packageOffset,
		],
		queryFn: () => {
			const q = new URLSearchParams({
				limit: String(packageLimit),
				offset: String(packageOffset),
				sort: packageSortBy,
			});
			appendSharedFilterParams(q);
			return api.get<PortfolioPackagesResponse>(`/findings/packages?${q.toString()}`);
		},
	});

	const advisoriesQuery = useQuery({
		queryKey: [
			"portfolio-advisories",
			selectedProjectId,
			severityFilter,
			ecosystemFilter,
			fixableOnly,
			kevOnly,
			unassessedOnly,
			hasPRFilter,
			sourceFilter,
			exposureFilter,
			advisorySortBy,
			debouncedSearch,
			pageSize,
			offset,
		],
		queryFn: () => {
			const q = new URLSearchParams({
				limit: String(pageSize),
				offset: String(offset),
				sort: advisorySortBy,
			});
			appendSharedFilterParams(q);
			return api.get<PortfolioAdvisoriesResponse>(`/findings/advisories?${q.toString()}`);
		},
		enabled: viewMode === "advisories",
	});

	const findingsQuery = useQuery({
		queryKey: [
			"portfolio-findings",
			selectedProjectId,
			severityFilter,
			ecosystemFilter,
			fixableOnly,
			kevOnly,
			unassessedOnly,
			hasPRFilter,
			sourceFilter,
			exposureFilter,
			findingSortBy,
			debouncedSearch,
			pageSize,
			offset,
		],
		queryFn: () => {
			const q = new URLSearchParams({
				limit: String(pageSize),
				offset: String(offset),
				sort: findingSortBy,
			});
			appendSharedFilterParams(q);
			return api.get<PortfolioFindingsResponse>(`/findings?${q.toString()}`);
		},
		enabled: viewMode === "findings",
	});

	const singleProjectQuery = useQuery({
		queryKey: ["project-findings", selectedProjectId, 0],
		queryFn: () =>
			api.get<ProjectFindings>(
				`/projects/${encodeURIComponent(selectedProjectId)}/findings?limit=100&offset=0`,
			),
		enabled: selectedProjectId !== "",
	});

	const invalidateAll = () => {
		void qc.invalidateQueries({ queryKey: ["portfolio-packages"] });
		void qc.invalidateQueries({ queryKey: ["portfolio-advisories"] });
		void qc.invalidateQueries({ queryKey: ["portfolio-findings"] });
		void qc.invalidateQueries({ queryKey: ["project-findings"] });
		void qc.invalidateQueries({ queryKey: ["automation-items"] });
		void qc.invalidateQueries({ queryKey: ["portfolio-report"] });
	};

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
			const msg = apiErrorMessage(err, "Could not open GitHub security PR.");
			const hint =
				err instanceof APIError && err.code === "manifest_not_directly_patchable"
					? " Open a tracking Issue instead so the lockfile update can be scheduled."
					: "";
			setActionFeedback({
				tone: "err",
				message: `${g.project_name} (${g.package_name}): ${msg}${hint}`,
			});
		},
	});

	type GroupedPRInput =
		| {
				projectId: string;
				projectName: string;
				packages: PackageGroup[];
				groupEcosystem?: undefined;
		  }
		| {
				projectId: string;
				projectName: string;
				groupEcosystem: string;
				packages?: undefined;
		  };

	const openGroupedPR = useMutation({
		mutationFn: async (input: GroupedPRInput) => {
			const key = input.groupEcosystem ? `pr:eco:${input.groupEcosystem}` : "pr:grouped";
			setActiveActionKey(key);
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
			setSelectedGroups({});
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
			const msg = apiErrorMessage(err, "Could not open grouped GitHub security PR.");
			setActionFeedback({
				tone: "err",
				message: `${input.projectName}: ${msg}`,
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
				message: `${g.project_name} (${g.package_name}): ${apiErrorMessage(err, "Could not open GitHub issue.")}`,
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
		onError: (err) => {
			setActionFeedback({
				tone: "err",
				message: apiErrorMessage(err, "Could not sync GitHub automation items."),
			});
		},
	});

	if (projects.isLoading) return <PageLoading />;

	const header = (actions?: React.ReactNode, desc?: React.ReactNode) => (
		<PageHeader
			title="Vulnerabilities"
			desc={desc ?? "Affected packages prioritized by CISA KEV, EPSS, and OpenVEX state."}
			actions={actions}
		/>
	);
	if (list.length === 0) {
		return (
			<>
				{header()}
				<Card>
					<EmptyState
						title="No repositories imported"
						hint="Findings belong to scans of imported repositories."
						action={
							<ButtonLink to="/integrations" variant="primary">
								Open integrations
							</ButtonLink>
						}
					/>
				</Card>
			</>
		);
	}

	const csvParams = new URLSearchParams({ format: "csv" });
	appendSharedFilterParams(csvParams);
	if (viewMode === "findings" && findingSortBy !== "risk") {
		csvParams.set("sort", findingSortBy);
	} else if (rawSort === "epss") {
		csvParams.set("sort", "epss");
	}
	const csvExportUrl = `/api/v1/findings?${csvParams.toString()}`;

	const picker = (
		<div className="projects-toolbar">
			<Segmented<ViewMode>
				label="Vulnerabilities view mode"
				value={viewMode}
				onChange={(v) => {
					setSelectedGroups({});
					updateParams({ view: v === "grouped" ? null : v, sort: null });
				}}
				options={[
					{ id: "grouped", label: "By package" },
					{ id: "advisories", label: "By advisory" },
					{ id: "findings", label: "Individual findings" },
				]}
			/>
			{canAdmin && (
				<Button
					size="sm"
					disabled={syncAutomation.isPending}
					onClick={() => syncAutomation.mutate()}
				>
					<RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
					{syncAutomation.isPending ? "Syncing…" : "Sync PRs & issues"}
				</Button>
			)}
			<a className="btn btn-sm" href={csvExportUrl} download="hexu-findings.csv">
				<Download size={13} strokeWidth={1.8} aria-hidden="true" />
				Export CSV
			</a>
			<a className="btn btn-sm" href="/api/v1/reports/portfolio?download=true" download>
				<Download size={13} strokeWidth={1.8} aria-hidden="true" />
				Portfolio JSON
			</a>
		</div>
	);

	const pkgData = packagesQuery.data;
	const groups = pkgData?.packages ?? [];
	const totalPackages = pkgData?.page.total ?? 0;

	const advData = advisoriesQuery.data;
	const advisoryGroups = advData?.advisories ?? [];
	const totalAdvisories = advData?.page.total ?? 0;

	const findData = findingsQuery.data;
	const findings = findData?.findings ?? [];
	const totalFindings = findData?.page.total ?? 0;

	const activeSummary =
		viewMode === "grouped"
			? pkgData?.summary
			: viewMode === "advisories"
				? advData?.summary
				: findData?.summary;

	const activeTotal =
		viewMode === "grouped"
			? totalPackages
			: viewMode === "advisories"
				? totalAdvisories
				: totalFindings;

	const ecoItems = (pkgData?.summary.ecosystems ?? []).map((e) => ({
		ecosystem: e.ecosystem,
		count: e.findings,
		critical: e.critical,
		high: e.high,
	}));

	const singleData = singleProjectQuery.data;
	const singleEvidence = singleData?.evidence ?? null;
	const encodedProjectId = encodeURIComponent(selectedProjectId);
	const selectedList = Object.values(selectedGroups);
	const selectedProjects = Array.from(new Set(selectedList.map((g) => g.project_id)));
	const singleSelectedProjectId = selectedProjects.length === 1 ? (selectedProjects[0] ?? "") : "";
	const singleSelectedProjectName =
		selectedList.find((g) => g.project_id === singleSelectedProjectId)?.project_name ??
		singleSelectedProjectId;
	const selectedProjectName =
		list.find((p) => p.id === selectedProjectId)?.repo_full_name ?? selectedProjectId;
	const canOpenEcosystemPR =
		canAdmin &&
		viewMode === "grouped" &&
		selectedProjectId !== "" &&
		ecosystemFilter !== "" &&
		groups.some((g) => g.can_try_pr);
	const anyFilterActive =
		selectedProjectId !== "" ||
		severityFilter !== "" ||
		ecosystemFilter !== "" ||
		fixableOnly ||
		kevOnly ||
		unassessedOnly ||
		hasPRFilter !== "" ||
		sourceFilter !== "" ||
		exposureFilter !== "" ||
		sortBy !== "risk" ||
		searchInput.trim() !== "";
	const mutationBusy = openPR.isPending || openGroupedPR.isPending || openIssue.isPending;

	const selectableOnPage = groups.filter((g) => g.can_try_pr);
	const selectedOnPageCount = selectableOnPage.filter((g) => Boolean(selectedGroups[g.key])).length;
	const allPageSelected =
		selectableOnPage.length > 0 && selectedOnPageCount === selectableOnPage.length;
	const somePageSelected = selectedOnPageCount > 0 && !allPageSelected;

	const severityCount = (sevKey: string): number | undefined => {
		if (!activeSummary) return undefined;
		switch (sevKey) {
			case "":
				return activeSummary.total;
			case "CRITICAL":
				return activeSummary.critical;
			case "HIGH":
				return activeSummary.high;
			case "MEDIUM":
				return activeSummary.medium;
			case "LOW":
				return activeSummary.low;
			case "UNKNOWN":
				return activeSummary.unknown;
			default:
				return undefined;
		}
	};

	const subtitle =
		viewMode === "grouped"
			? `${totalPackages.toLocaleString()} affected packages across ${(activeSummary?.total ?? 0).toLocaleString()} findings`
			: viewMode === "advisories"
				? `${totalAdvisories.toLocaleString()} unique advisories across ${(activeSummary?.total ?? 0).toLocaleString()} findings`
				: `${totalFindings.toLocaleString()} matching findings`;

	return (
		<>
			{header(picker, subtitle)}

			{actionFeedback && (
				<Notice tone={actionFeedback.tone}>
					<div className="row-actions">
						<span>{actionFeedback.message}</span>
						{actionFeedback.url && (
							<a
								className="link inline-flex items-center gap-1"
								href={actionFeedback.url}
								target="_blank"
								rel="noreferrer"
							>
								{actionFeedback.linkLabel ?? "Open on GitHub"}
								<ExternalLink size={12} strokeWidth={1.8} aria-hidden="true" />
							</a>
						)}
					</div>
				</Notice>
			)}

			<Card
				title={
					<div className="tab-strip" role="group" aria-label="Filter by severity">
						{SEVERITY_PILLS.map((pill) => {
							const active = severityFilter === pill.key;
							const cnt = severityCount(pill.key);
							return (
								<button
									key={pill.key || "all"}
									type="button"
									className="tab-btn"
									aria-pressed={active}
									onClick={() => {
										setSelectedGroups({});
										updateParams({ severity: pill.key || null });
									}}
								>
									{pill.key !== "" && (
										<span
											className="sev-dot"
											style={{ background: pill.color }}
											aria-hidden="true"
										/>
									)}
									<span>{pill.label}</span>
									{cnt !== undefined && <span className="tab-count">{cnt.toLocaleString()}</span>}
								</button>
							);
						})}
					</div>
				}
				actions={
					<div className="projects-toolbar">
						{canOpenEcosystemPR && (
							<Button
								size="sm"
								variant={selectedList.length === 0 ? "primary" : "default"}
								disabled={mutationBusy}
								onClick={() =>
									openGroupedPR.mutate({
										projectId: selectedProjectId,
										projectName: selectedProjectName,
										groupEcosystem: ecosystemFilter,
									})
								}
							>
								<GitPullRequest size={13} strokeWidth={1.8} aria-hidden="true" />
								{activeActionKey === `pr:eco:${ecosystemFilter}`
									? "Opening…"
									: `Open ${ecosystemFilter} PR`}
							</Button>
						)}
						<Pager
							offset={offset}
							total={activeTotal}
							page={pageSize}
							onChange={setOffset}
							pageSizeOptions={PAGE_OPTIONS}
							onPageSizeChange={(n) => {
								setOffset(0);
								setPageSize(n);
							}}
						/>
					</div>
				}
			>
				<div className="card-toolbar">
					<div className="toolbar-row">
						<Input
							type="search"
							className="toolbar-search"
							aria-label="Search vulnerabilities"
							placeholder="Search CVE, GHSA, package, or repository…"
							value={searchInput}
							onChange={(e) => setSearchInput(e.target.value)}
						/>
						{ecoItems.length > 0 && (
							<select
								className="input"
								aria-label="Filter by ecosystem"
								value={ecosystemFilter}
								onChange={(e) => {
									setSelectedGroups({});
									updateParams({ ecosystem: e.target.value || null });
								}}
							>
								<option value="">All ecosystems</option>
								{ecoItems.map((eco) => (
									<option key={eco.ecosystem} value={eco.ecosystem}>
										{ecosystemLabel(eco.ecosystem)} ({eco.count.toLocaleString()})
									</option>
								))}
							</select>
						)}
						<select
							className="input"
							aria-label="Filter by dependency exposure"
							title="Runtime: shipped with the app, including optional and peer dependencies. Dev, test & build: never shipped. Unknown: the lockfile does not record a scope."
							value={exposureFilter}
							onChange={(e) => {
								setSelectedGroups({});
								updateParams({ exposure: e.target.value || null });
							}}
						>
							<option value="">All dependency scopes</option>
							{exposureOptions.map((opt) => (
								<option key={opt.value} value={opt.value}>
									{opt.label}
									{activeSummary && exposureFilter === ""
										? ` (${activeSummary[opt.count].toLocaleString()})`
										: ""}
								</option>
							))}
						</select>
						<select
							className="input"
							aria-label="Repository scope"
							value={selectedProjectId}
							onChange={(e) => {
								setSelectedGroups({});
								updateParams({ project: e.target.value || null });
							}}
						>
							<option value="">All repositories ({list.length})</option>
							{list.map((p) => (
								<option key={p.id} value={p.id}>
									{p.repo_full_name}
								</option>
							))}
						</select>
						{intelSources.length > 0 && (
							<select
								className="input"
								aria-label="Filter by intelligence source"
								value={sourceFilter}
								onChange={(e) => {
									setSelectedGroups({});
									updateParams({ source: e.target.value || null });
								}}
							>
								<option value="">All intel sources</option>
								{intelSources.map((src) => (
									<option key={src.key} value={src.key}>
										{src.name}
										{src.matched_findings > 0 ? ` (${src.matched_findings.toLocaleString()})` : ""}
									</option>
								))}
							</select>
						)}
						<select
							className="input"
							aria-label="Filter by PR status"
							value={hasPRFilter}
							onChange={(e) => {
								setSelectedGroups({});
								updateParams({ has_pr: e.target.value || null });
							}}
						>
							<option value="">All PR states</option>
							<option value="false">Needs PR</option>
							<option value="true">Has open PR</option>
						</select>
						<select
							className="input"
							aria-label="Sort results"
							value={sortBy}
							onChange={(e) =>
								updateParams({ sort: e.target.value === "risk" ? null : e.target.value })
							}
						>
							{viewMode === "grouped" && (
								<>
									<option value="risk">Sort: Risk priority</option>
									<option value="impact">Sort: Advisory count</option>
									<option value="epss">Sort: Highest EPSS</option>
									<option value="package">Sort: Package A-Z</option>
								</>
							)}
							{viewMode === "advisories" && (
								<>
									<option value="risk">Sort: Risk priority</option>
									<option value="repos">Sort: Most repos</option>
									<option value="packages">Sort: Most packages</option>
									<option value="epss">Sort: Highest EPSS</option>
									<option value="advisory">Sort: Advisory ID</option>
								</>
							)}
							{viewMode === "findings" && (
								<>
									<option value="risk">Sort: Risk priority</option>
									<option value="epss">Sort: Highest EPSS</option>
									<option value="severity">Sort: Severity</option>
									<option value="package">Sort: Package A-Z</option>
									<option value="repo">Sort: Repository A-Z</option>
								</>
							)}
						</select>
					</div>
					<div className="toolbar-facets">
						<button
							type="button"
							className="facet-chip"
							aria-pressed={fixableOnly}
							onClick={() => {
								setSelectedGroups({});
								updateParams({ fixable: fixableOnly ? null : "true" });
							}}
						>
							<span>Fixable</span>
							{activeSummary && (
								<span className="facet-count">{activeSummary.fixable.toLocaleString()}</span>
							)}
						</button>
						<button
							type="button"
							className="facet-chip"
							aria-pressed={kevOnly}
							onClick={() => {
								setSelectedGroups({});
								updateParams({ kev: kevOnly ? null : "true" });
							}}
						>
							<span>KEV</span>
							{activeSummary && (
								<span className="facet-count">{activeSummary.kev.toLocaleString()}</span>
							)}
						</button>
						<button
							type="button"
							className="facet-chip"
							aria-pressed={unassessedOnly}
							onClick={() => {
								setSelectedGroups({});
								updateParams({ unassessed: unassessedOnly ? null : "true" });
							}}
						>
							<span>Unassessed</span>
							{activeSummary && (
								<span className="facet-count">{activeSummary.unassessed.toLocaleString()}</span>
							)}
						</button>
						{anyFilterActive && (
							<Button
								size="sm"
								variant="ghost"
								onClick={() => {
									setSearchInput("");
									setSelectedGroups({});
									setParams(
										viewMode === "grouped"
											? new URLSearchParams()
											: new URLSearchParams({ view: viewMode }),
										{ replace: true },
									);
								}}
							>
								Reset
							</Button>
						)}
					</div>
				</div>

				{viewMode === "grouped" ? (
					packagesQuery.isLoading && !packagesQuery.data ? (
						<PageLoading />
					) : packagesQuery.isError ? (
						<EmptyState
							title="Vulnerable packages unavailable"
							hint="The control plane could not read grouped portfolio vulnerabilities."
						/>
					) : groups.length === 0 ? (
						<EmptyState
							icon={<ShieldCheck size={18} strokeWidth={1.6} />}
							title="No matching vulnerable packages"
							hint="Adjust filters above or run Quick OSV Scan from Projects to refresh dependency evidence."
						/>
					) : (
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
														onChange={(checked) =>
															setSelectedGroups((prev) => {
																const next = { ...prev };
																for (const g of selectableOnPage) {
																	if (checked) next[g.key] = g;
																	else delete next[g.key];
																}
																return next;
															})
														}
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
																	? g.pr_blocker ||
																		"No fixed version reported for grouped PR patching"
																	: "Include in grouped PR"
															}
															onChange={(e) =>
																setSelectedGroups((prev) => {
																	if (e.target.checked) return { ...prev, [g.key]: g };
																	const next = { ...prev };
																	delete next[g.key];
																	return next;
																})
															}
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
													onClick={() => setInspectedGroup(g)}
												>
													{g.package_name}
												</button>
												<code className="muted" title={g.package_version}>
													{compactVersion(g.package_version)}
												</code>
												<ExposureTag exposure={g.exposure} />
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
														{g.vulnerability_ids.length > 1
															? ` +${g.vulnerability_ids.length - 1}`
															: ""}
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
													onClick={() => setInspectedGroup(g)}
												>
													<Eye size={13} strokeWidth={1.8} aria-hidden="true" />
													Inspect
												</Button>
												{canAdmin && g.suggested_version && g.can_try_pr && (
													<Button
														size="sm"
														variant="accent"
														disabled={mutationBusy}
														onClick={() => openPR.mutate(g)}
													>
														<GitPullRequest size={13} strokeWidth={1.8} aria-hidden="true" />
														{prBusy ? "Opening…" : g.open_pr_url ? "Update PR" : "Fix PR"}
													</Button>
												)}
												{canAdmin && g.can_plan_update && (
													<ButtonLink
														to={`/updates?project=${g.project_id}`}
														size="sm"
														variant="ghost"
													>
														<Wrench size={13} strokeWidth={1.8} aria-hidden="true" />
														Plan update
													</ButtonLink>
												)}
												{canAdmin &&
													g.can_track_issue &&
													(!g.suggested_version || !g.can_try_pr) && (
														<Button
															size="sm"
															variant="ghost"
															title={g.pr_blocker || undefined}
															disabled={mutationBusy}
															onClick={() => openIssue.mutate(g)}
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
					)
				) : viewMode === "advisories" ? (
					advisoriesQuery.isLoading && !advisoriesQuery.data ? (
						<PageLoading />
					) : advisoriesQuery.isError ? (
						<EmptyState
							title="Advisories unavailable"
							hint="The control plane could not aggregate portfolio findings by advisory."
						/>
					) : advisoryGroups.length === 0 ? (
						<EmptyState
							icon={<ShieldCheck size={18} strokeWidth={1.6} />}
							title="No matching advisories"
							hint="Adjust filters above or run Quick OSV Scan from Projects to refresh dependency evidence."
						/>
					) : (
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
													onClick={() => setInspectedAdvisory(a)}
												>
													{a.vulnerability_id}
												</button>
												<Severity
													value={a.effective_severity || a.severity}
													baseSeverity={a.severity}
												/>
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
												{a.project_count} {a.project_count === 1 ? "repo" : "repos"} ·{" "}
												{a.package_count} {a.package_count === 1 ? "pkg" : "pkgs"} ·{" "}
												{a.finding_count} {a.finding_count === 1 ? "finding" : "findings"}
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
													<span className="muted mono text-[11px]">
														+{a.source_keys.length - 3}
													</span>
												)}
											</div>
											<div className="cell-sub num">
												{a.open_pr_count > 0 ? `${a.open_pr_count} PRs` : "no open PRs"} ·{" "}
												{a.fixable_count} fixable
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
												onClick={() => setInspectedAdvisory(a)}
											>
												<Eye size={13} strokeWidth={1.8} aria-hidden="true" />
												Inspect
											</Button>
											<Button
												size="sm"
												variant="ghost"
												onClick={() => {
													setSelectedGroups({});
													updateParams({ view: null, sort: null, q: a.vulnerability_id });
												}}
											>
												Packages
											</Button>
										</div>
									),
								},
							]}
						/>
					)
				) : findingsQuery.isLoading && !findingsQuery.data ? (
					<PageLoading />
				) : findingsQuery.isError ? (
					<EmptyState
						title="Findings unavailable"
						hint="The control plane could not load portfolio vulnerability findings."
					/>
				) : findings.length === 0 ? (
					<EmptyState
						icon={<ShieldCheck size={18} strokeWidth={1.6} />}
						title="No findings match"
						hint="Clear filters or run a Quick OSV Scan from Projects to inspect latest dependencies."
					/>
				) : (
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
											{f.package_name} <ExposureTag exposure={f.exposure} />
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
								render: (f) => <PortfolioAssessmentControl finding={f} onSaved={invalidateAll} />,
							},
						]}
					/>
				)}
			</Card>

			{canAdmin && viewMode === "grouped" && selectedList.length > 0 && (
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
						<Button size="sm" onClick={() => setSelectedGroups({})}>
							Clear
						</Button>
						<Button
							size="sm"
							variant="primary"
							disabled={selectedProjects.length !== 1 || mutationBusy}
							onClick={() =>
								openGroupedPR.mutate({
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
			)}

			<PackageInspectorDrawer
				pkg={inspectedGroup}
				canAdmin={canAdmin}
				activeActionKey={activeActionKey}
				actionBusy={mutationBusy}
				onOpenPR={(g) => openPR.mutate(g)}
				onOpenIssue={(g) => openIssue.mutate(g)}
				onSaved={() => {
					invalidateAll();
					void qc.invalidateQueries({ queryKey: ["portfolio-findings", "inspector"] });
					void qc.invalidateQueries({ queryKey: ["portfolio-findings", "advisory-inspector"] });
				}}
				onClose={() => setInspectedGroup(null)}
			/>

			<AdvisoryInspectorDrawer
				advisory={inspectedAdvisory}
				onSaved={() => {
					invalidateAll();
					void qc.invalidateQueries({ queryKey: ["portfolio-findings", "inspector"] });
					void qc.invalidateQueries({ queryKey: ["portfolio-findings", "advisory-inspector"] });
				}}
				onFilterToAdvisory={(vulnID) => {
					setSelectedGroups({});
					updateParams({ view: null, sort: null, q: vulnID });
				}}
				onClose={() => setInspectedAdvisory(null)}
			/>

			{selectedProjectId !== "" && (
				<>
					{singleEvidence && (
						<Card title="Evidence provenance & compliance exports" sub="Latest succeeded scan">
							<EvidenceSummary evidence={singleEvidence} />
							<div className="section-label">Compliance exports</div>
							<div className="pad">
								<div className="actions-row">
									<a
										className="btn btn-sm"
										href={`/api/v1/projects/${encodedProjectId}/vex`}
										download
									>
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
					)}
					<RiskAcceptancesSection
						projectId={selectedProjectId}
						findings={singleData?.findings ?? []}
						hasEvidence={Boolean(singleEvidence)}
						onChanged={invalidateAll}
					/>
					<RemediationPlansSection
						projectId={selectedProjectId}
						findings={singleData?.findings ?? []}
						hasEvidence={Boolean(singleEvidence)}
					/>
				</>
			)}
		</>
	);
}
